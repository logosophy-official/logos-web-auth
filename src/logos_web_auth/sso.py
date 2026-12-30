from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
import urllib.parse
from typing import Any, Mapping, Optional, Sequence

from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response

from logos_crypto.abstract import AbstractEphemeralTokenService, AbstractTokenFactory
from logos_crypto.errors import CryptoError
from logos_web_auth.abstract import AbstractAuthService, AbstractSingleUseStore, AbstractUserStore
from logos_web_auth.errors import AuthError, RateLimitError, RequestTooLargeError
from logos_web_auth.fingerprint import Fingerprinter
from logos_web_auth.abstract import AbstractRateLimiter as RateLimiter
from logos_web_auth.redis_store import InMemorySingleUseStore
from logos_web_auth.urls import safe_redirect_path


def _b64url(data: bytes) -> str:
    import base64

    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


class SsoClient:
    """App cliente registrada no nosso IdP. `redirect_uris` é allowlist (match
    exato — anti open redirect). `client_secret` vem do config ou da env
    `SSO_CLIENT_<CLIENT_ID>_SECRET`."""

    def __init__(self, client_id: str, client_secret: Optional[str] = None,
                 redirect_uris: Sequence[str] = (), scopes: Sequence[str] = ('openid',),
                 require_pkce: bool = True) -> None:
        self.client_id = client_id
        self.client_secret = client_secret or os.environ.get(f'SSO_CLIENT_{client_id.upper()}_SECRET')
        if not self.client_secret:
            raise AuthError(f'cliente SSO {client_id!r}: client_secret ausente (config ou env SSO_CLIENT_{client_id.upper()}_SECRET)')
        self.redirect_uris = tuple(redirect_uris)
        self.scopes = tuple(scopes) or ('openid',)
        self.require_pkce = require_pkce


class SsoService:
    """IdP OAuth2/OIDC (lado provedor): authorize (code + PKCE, single-use),
    token (troca code por access_token opaco + id_token assinado via
    crypto.token_factory 'signed') e userinfo (Bearer).

    O code é efêmero (TTL curto) sem AAD — ele viaja pelo browser; a vinculação
    ao client/redirect fica no payload e é conferida na troca. O access_token é
    opaco (ephemeral, TTL curto). O id_token carrega iss/sub/aud/exp/iat/nonce e
    é assinado pela signing_key do CryptoModule (clientes logos validam com
    crypto.token_factory 'signed')."""

    def __init__(self, context: Any, auth: AbstractAuthService, user_store: AbstractUserStore,
                 ephemeral: AbstractEphemeralTokenService, token_factory: AbstractTokenFactory,
                 prefix: str = '/oauth', issuer: str = '', code_ttl: int = 60, access_ttl: int = 3600,
                 login_path: str = '/auth/login', max_body_bytes: int = 16384,
                 limiter: Optional[RateLimiter] = None,
                 fingerprinter: Optional[Fingerprinter] = None,
                 single_use: Optional[AbstractSingleUseStore] = None) -> None:
        group = context.get('web.auth.sso.client')  # Group lazy: client_id -> Reference
        self._clients = {name: context.get(f'web.auth.sso.client:{name}') for name in group}
        self._auth = auth
        self._users = user_store
        self._ephemeral = ephemeral
        self._tokens = token_factory
        self._prefix = prefix.rstrip('/')
        self._issuer = issuer or prefix
        self._code_ttl = code_ttl
        self._access_ttl = access_ttl
        self._login_path = login_path
        self._max_body_bytes = max_body_bytes
        self._limiter = limiter
        self._fingerprinter = fingerprinter or Fingerprinter()
        # single-use do authorization code: compartilhado entre workers com Redis (CWE-367)
        self._single_use = single_use or InMemorySingleUseStore()

    def client(self, client_id: str) -> SsoClient:
        client = self._clients.get(client_id)
        if client is None:
            raise AuthError(f'client_id desconhecido: {client_id!r}')
        return client

    def _safe_next(self, value: Optional[str]) -> Optional[str]:
        """Só path relativo seguro (anti open redirect, CWE-601)."""
        safe = safe_redirect_path(value, default='')
        return safe or None

    async def authorize(self, request: Request) -> Response:
        if self._limiter is not None:
            # rate limit por IP no endpoint público de authorize (CWE-307)
            await self._limiter.hit(f'sso:auth:{self._fingerprinter.ip_of(request)}')
        # CWE-352: authorize é GET autenticado por cookie (SameSite=Lax envia em
        # navegação top-level) — um link cross-site injetaria um authorization
        # code na conta do atacante. Browsers modernos mandam Sec-Fetch-Site;
        # cross-site aqui é code injection, então bloqueamos.
        fetch_site = request.headers.get('sec-fetch-site', '')
        if fetch_site == 'cross-site':
            return JSONResponse({'error': 'invalid_request', 'error_description': 'authorize cross-site bloqueado'}, status_code=400)
        query = request.query_params
        client = self.client(query.get('client_id') or '')
        redirect_uri = query.get('redirect_uri') or ''
        if redirect_uri not in client.redirect_uris:
            return JSONResponse({'error': 'invalid_redirect_uri'}, status_code=400)
        if query.get('response_type') != 'code':
            return JSONResponse({'error': 'unsupported_response_type'}, status_code=400)
        scope = tuple((query.get('scope') or 'openid').split())
        if not set(scope) <= set(client.scopes):
            return JSONResponse({'error': 'invalid_scope'}, status_code=400)

        user, _payload = await self._auth.resolve_request(request)
        if user is None:
            # não autenticado: manda pro login voltando pra cá (next só path relativo)
            next_url = self._safe_next(request.url.path + (f'?{request.url.query}' if request.url.query else ''))
            login_url = self._login_path + (f'?next={urllib.parse.quote(next_url, safe="")}' if next_url else '')
            return RedirectResponse(login_url, status_code=303)

        state = query.get('state') or ''
        nonce = query.get('nonce') or ''
        challenge = query.get('code_challenge') or ''
        code = await self._ephemeral.issue({
            'kind': 'sso_code',
            'client_id': client.client_id,
            'redirect_uri': redirect_uri,
            'scope': list(scope),
            'sub': user.id,
            'nonce': nonce,
            'challenge': challenge,
            'require_pkce': client.require_pkce,
        }, ttl=self._code_ttl)
        sep = '&' if '?' in redirect_uri else '?'
        location = f'{redirect_uri}{sep}{urllib.parse.urlencode({"code": code, "state": state})}'
        return RedirectResponse(location, status_code=303)

    async def _read_form(self, request: Request) -> Mapping[str, str]:
        """Lê o form aplicando o limite `max_body_bytes` (413): via Content-Length
        quando presente, ou acumulando o stream até max+1 quando ausente
        (chunked) — body gigante nunca é lido por completo."""
        content_length = request.headers.get('content-length')
        if content_length is not None:
            try:
                length = int(content_length)
            except ValueError:
                # CWE-400: Content-Length malformado não pode virar "sem limite" —
                # reject 400 (request malformada) em vez de ler o body inteiro
                raise RequestTooLargeError('content-length inválido')
            if length < 0 or length > self._max_body_bytes:
                raise RequestTooLargeError(f'body excede {self._max_body_bytes} bytes')
            raw = (await request.body()).decode('utf-8')
        else:
            chunks = []
            size = 0
            async for chunk in request.stream():
                size += len(chunk)
                if size > self._max_body_bytes:
                    raise RequestTooLargeError(f'body excede {self._max_body_bytes} bytes')
                chunks.append(chunk)
            raw = b''.join(chunks).decode('utf-8')
        return {k: v[0] for k, v in urllib.parse.parse_qs(raw, keep_blank_values=True).items()}

    async def token(self, request: Request) -> Response:
        try:
            if self._limiter is not None:
                # rate limit por IP no endpoint público de troca de code (CWE-307)
                await self._limiter.attempt(f'sso:token:{self._fingerprinter.ip_of(request)}')
            form = await self._read_form(request)
            client = self.client(form.get('client_id') or '')
            if not hmac.compare_digest(form.get('client_secret') or '', client.client_secret):
                return JSONResponse({'error': 'invalid_client'}, status_code=401)
            if form.get('grant_type') != 'authorization_code':
                return JSONResponse({'error': 'unsupported_grant_type'}, status_code=400)
            code = form.get('code') or ''
            digest = hashlib.sha256(code.encode('utf-8')).hexdigest()
            # marca como usado atomicamente ANTES de qualquer await (CWE-367);
            # com Redis o store é compartilhado, então replay não passa em nenhum worker
            if not await self._single_use.mark_used(digest, self._code_ttl):
                return JSONResponse({'error': 'invalid_grant', 'error_description': 'code já utilizado'}, status_code=400)
            try:
                payload = await self._ephemeral.validate(code)
            except CryptoError:
                return JSONResponse({'error': 'invalid_grant'}, status_code=400)
            if payload.get('kind') != 'sso_code' or payload.get('client_id') != client.client_id:
                return JSONResponse({'error': 'invalid_grant'}, status_code=400)
            # RFC 6749 §4.1.3: redirect_uri usado no authorize é obrigatório e idêntico na troca
            if form.get('redirect_uri') != payload.get('redirect_uri'):
                return JSONResponse({'error': 'invalid_grant', 'error_description': 'redirect_uri não confere'}, status_code=400)
            challenge = payload.get('challenge') or ''
            verifier = form.get('code_verifier') or ''
            if challenge:
                if not verifier or not hmac.compare_digest(_b64url(hashlib.sha256(verifier.encode('ascii')).digest()), challenge):
                    return JSONResponse({'error': 'invalid_grant', 'error_description': 'PKCE falhou'}, status_code=400)
            elif payload.get('require_pkce'):
                return JSONResponse({'error': 'invalid_grant', 'error_description': 'PKCE obrigatório'}, status_code=400)

            access = await self._ephemeral.issue({
                'kind': 'sso_access', 'sub': payload['sub'], 'client_id': client.client_id,
                'scope': payload.get('scope', []),
            }, ttl=self._access_ttl)
            id_token = None
            claims = {
                'iss': self._issuer, 'sub': payload['sub'], 'aud': client.client_id,
                'iat': int(time.time()), 'exp': int(time.time()) + self._access_ttl,
                'scope': ' '.join(payload.get('scope', [])),
            }
            if payload.get('nonce'):
                claims['nonce'] = payload['nonce']
            try:
                id_token = await self._tokens.issue('signed', claims)
            except CryptoError:
                id_token = None  # sem signing_key no CryptoModule: só access_token (modo não-OIDC)
            response = {
                'access_token': access,
                'token_type': 'Bearer',
                'expires_in': self._access_ttl,
                'scope': ' '.join(payload.get('scope', [])),
            }
            if id_token:
                response['id_token'] = id_token
            if self._limiter is not None:
                await self._limiter.release(f'sso:token:{self._fingerprinter.ip_of(request)}')
            return JSONResponse(response)
        except RequestTooLargeError as error:
            return JSONResponse({'error': 'invalid_request', 'error_description': str(error)}, status_code=413)
        except RateLimitError as error:
            return JSONResponse({'error': 'temporarily_unavailable', 'error_description': str(error)}, status_code=429)
        except AuthError as error:
            return JSONResponse({'error': 'invalid_request', 'error_description': str(error)}, status_code=400)

    async def userinfo(self, request: Request) -> Response:
        if self._limiter is not None:
            # rate limit por IP no endpoint público de userinfo (CWE-307)
            await self._limiter.hit(f'sso:ui:{self._fingerprinter.ip_of(request)}')
        header = request.headers.get('authorization') or ''
        if not header.startswith('Bearer '):
            return JSONResponse({'error': 'invalid_token'}, status_code=401)
        try:
            payload = await self._ephemeral.validate(header[7:])
        except CryptoError:
            return JSONResponse({'error': 'invalid_token'}, status_code=401)
        if payload.get('kind') != 'sso_access':
            return JSONResponse({'error': 'invalid_token'}, status_code=401)
        user = await self._users.get_by_id(str(payload.get('sub') or ''))
        if user is None or user.disabled:
            return JSONResponse({'error': 'invalid_token'}, status_code=401)
        scope = set(payload.get('scope') or [])
        claims: dict[str, Any] = {'sub': user.id}
        if 'profile' in scope or 'openid' in scope:
            claims['preferred_username'] = user.username
        if 'email' in scope and user.email:
            claims['email'] = user.email
            # só afirma verificado se o email foi confirmado por provedor externo
            # (vínculo OAuth) — nunca hardcoded (CWE-345)
            claims['email_verified'] = bool(user.email_verified)
        return JSONResponse(claims)
