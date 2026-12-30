from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import secrets
import time
import urllib.parse
import uuid
import urllib.request
from typing import Any, Mapping, Optional

from starlette.requests import Request
from starlette.responses import RedirectResponse, Response

from logos_crypto.abstract import AbstractEphemeralTokenService
from logos_web_auth.abstract import AbstractOAuthIdentityStore, AbstractSessionService, AbstractSingleUseStore, AbstractUser, AbstractUserStore
from logos_web_auth.errors import AuthError
from logos_web_auth.fingerprint import Fingerprinter
from logos_web_auth.abstract import AbstractRateLimiter as RateLimiter
from logos_web_auth.redis_store import InMemorySingleUseStore
from logos_web_auth.urls import safe_redirect_path
from logos_web_auth.users import UserRecord, normalize_email

STATE_COOKIE = 'logos_oauth_state'
STATE_TTL = 600


class OAuthProvider:
    """Config de um provedor OAuth2/OIDC. `client_secret` nunca vai para o
    browser — só na troca de code server-to-server. Se ausente, lê da env
    `OAUTH_<NAME>_CLIENT_SECRET` (falha explícita se não houver)."""

    def __init__(self, name: str, client_id: str, client_secret: Optional[str] = None,
                 authorize_url: str = '', token_url: str = '', userinfo_url: str = '',
                 jwks_url: str = '', issuer: str = '', scopes: str = 'openid email profile',
                 redirect_uri: str = '') -> None:
        import os

        self.name = name
        self.client_id = client_id
        self.client_secret = client_secret or os.environ.get(f'OAUTH_{name.upper()}_CLIENT_SECRET')
        if not self.client_secret:
            raise AuthError(f'provedor {name!r}: client_secret ausente (passe no config ou na env OAUTH_{name.upper()}_CLIENT_SECRET)')
        self.authorize_url = authorize_url
        self.token_url = token_url
        self.userinfo_url = userinfo_url
        self.jwks_url = jwks_url
        self.issuer = issuer
        self.scopes = scopes
        self.redirect_uri = redirect_uri


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


_MAX_RESPONSE_BYTES = 1_048_576  # 1 MiB: resposta do provedor nunca é maior que isso (CWE-400)


def _http_json(method: str, url: str, data: Optional[Mapping[str, str]] = None,
               headers: Optional[Mapping[str, str]] = None, timeout: int = 10) -> Any:
    """HTTP mínimo (stdlib) para falar com o provedor — roda em thread via to_thread.

    A resposta é lida em chunks de 64 KiB até no máximo `_MAX_RESPONSE_BYTES`:
    um provedor comprometido não consegue drenar a memória do servidor com uma
    resposta gigante (CWE-400).
    """
    body = None
    hdrs = dict(headers or {})
    if data is not None:
        body = urllib.parse.urlencode(data).encode('utf-8')
        hdrs['Content-Type'] = 'application/x-www-form-urlencoded'
    request = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        chunks: list[bytes] = []
        size = 0
        while True:
            chunk = response.read(65536)
            if not chunk:
                break
            size += len(chunk)
            if size > _MAX_RESPONSE_BYTES:
                raise AuthError(f'resposta do provedor excede {_MAX_RESPONSE_BYTES} bytes')
            chunks.append(chunk)
        return json.loads(b''.join(chunks).decode('utf-8'))


class OAuthService:
    """Fluxo OAuth2/OIDC Authorization Code + PKCE (S256):

    1. `start`: gera state efêmero (AES-256-GCM, AAD = fingerprint) com o
       code_verifier dentro, grava no cookie HttpOnly e redireciona ao provedor.
    2. `callback`: valida state (cookie == query, assinatura, TTL, single-use via
       denylist), troca o code server-to-server (client_secret nunca vai pro
       browser), valida id_token (JWKS, iss/aud/exp/nonce) ou cai no userinfo.
    3. Vincula por (provider, sub); se não houver vínculo, tenta por email
       VERIFICADO; se não, cria usuário novo (sem senha). Emite a sessão normal
       (cookie logos_session) e redireciona para `next` (só path relativo).
    """

    def __init__(self, context: Any, ephemeral: AbstractEphemeralTokenService,
                 sessions: AbstractSessionService, user_store: AbstractUserStore,
                 identities: AbstractOAuthIdentityStore, fingerprinter: Fingerprinter,
                 limiter: Optional[RateLimiter] = None, path_prefix: str = '/auth/oauth',
                 state_cookie: str = STATE_COOKIE, secure: bool = True,
                 single_use: Optional[AbstractSingleUseStore] = None,
                 base_url: str = '') -> None:
        group = context.get('web.auth.oauth.provider')  # Group lazy: name -> Reference
        self._providers = {name: context.get(f'web.auth.oauth.provider:{name}') for name in group}
        self._ephemeral = ephemeral
        self._sessions = sessions
        self._users = user_store
        self._identities = identities
        self._fingerprinter = fingerprinter
        self._limiter = limiter
        self._single_use = single_use or InMemorySingleUseStore()
        self._base_url = base_url.rstrip('/')
        self._prefix = path_prefix.rstrip('/')
        self._state_cookie = state_cookie
        self._secure = secure
        self._jwks_cache: dict[str, tuple[float, dict[str, Any]]] = {}

    # ---------- helpers ----------

    def provider(self, name: str) -> OAuthProvider:
        provider = self._providers.get(name)
        if provider is None:
            raise AuthError(f'provedor OAuth desconhecido: {name!r}')
        return provider

    def _redirect_uri(self, provider: OAuthProvider, request: Request) -> str:
        # CWE-601: nunca derivar o redirect_uri do Host header (spoofável) —
        # ou o provider configura redirect_uri, ou o módulo configura base_url;
        # sem nenhum dos dois, fail-closed.
        if provider.redirect_uri:
            return provider.redirect_uri
        if self._base_url:
            return f'{self._base_url.rstrip("/")}{self._prefix}/{provider.name}/callback'
        raise AuthError(
            f'provedor {provider.name!r}: redirect_uri não configurado e base_url do módulo vazio — '
            'configure redirect_uri no provider ou base_url no WebAuthModule (nunca derivamos do Host header)'
        )

    def _safe_next(self, value: Optional[str]) -> str:
        """Só path relativo seguro (anti open redirect, CWE-601): bloqueia
        '//', '/\\' (browser normaliza '\\' para '/') e caracteres de controle."""
        return safe_redirect_path(value, default='/')

    # ---------- fluxo ----------

    async def start(self, provider_name: str, request: Request) -> RedirectResponse:
        provider = self.provider(provider_name)
        fingerprint = self._fingerprinter.of(request)
        if self._limiter is not None:
            await self._limiter.check(f'oauth:{self._fingerprinter.ip_of(request)}')
        verifier = _b64url(secrets.token_bytes(48))
        challenge = _b64url(hashlib.sha256(verifier.encode('ascii')).digest())
        nonce = secrets.token_urlsafe(24)
        next_path = self._safe_next(request.query_params.get('next'))
        state = await self._ephemeral.issue(
            {'provider': provider.name, 'verifier': verifier, 'nonce': nonce, 'next': next_path},
            ttl=STATE_TTL, aad=fingerprint.encode('utf-8'),
        )
        params = {
            'response_type': 'code',
            'client_id': provider.client_id,
            'redirect_uri': self._redirect_uri(provider, request),
            'scope': provider.scopes,
            'state': state,
            'code_challenge': challenge,
            'code_challenge_method': 'S256',
            'nonce': nonce,
        }
        response = RedirectResponse(f'{provider.authorize_url}?{urllib.parse.urlencode(params)}', status_code=303)
        response.set_cookie(self._state_cookie, state, max_age=STATE_TTL, httponly=True,
                            samesite='lax', secure=self._secure, path='/')
        return response

    async def callback(self, provider_name: str, request: Request) -> Response:
        provider = self.provider(provider_name)
        if self._limiter is not None:
            # rate limit por IP no endpoint público de callback (CWE-307):
            # flood de states inválidos não deve custar AES-GCM por request
            await self._limiter.hit(f'oauth:cb:{self._fingerprinter.ip_of(request)}')
        query = request.query_params
        code = query.get('code') or ''
        state = query.get('state') or ''
        cookie_state = request.cookies.get(self._state_cookie) or ''
        import hmac

        if not code or not state or not hmac.compare_digest(state, cookie_state):
            raise AuthError('callback OAuth inválido (state ausente ou divergente)')
        fingerprint = self._fingerprinter.of(request)
        digest = hashlib.sha256(state.encode('utf-8')).hexdigest()
        # single-use atômico do state (CWE-367); com Redis, compartilhado entre workers
        if not await self._single_use.mark_used(digest, STATE_TTL):
            raise AuthError('state OAuth já utilizado (replay)')
        payload = await self._ephemeral.validate(state, aad=fingerprint.encode('utf-8'))
        if payload.get('provider') != provider.name:
            raise AuthError('state de outro provedor')

        tokens = await self._exchange_code(provider, code, request, payload['verifier'])
        claims = await self._resolve_claims(provider, tokens, payload['nonce'])

        subject = str(claims.get('sub') or '')
        if not subject:
            raise AuthError('provedor não devolveu sub')
        email = normalize_email(str(claims.get('email'))) if claims.get('email') else None
        email_verified = bool(claims.get('email_verified', False))

        user = await self._resolve_user(provider.name, subject, email, email_verified)
        session_token = await self._sessions.create(user, fingerprint)
        response = RedirectResponse(self._safe_next(payload.get('next')), status_code=303)
        self._sessions.apply_cookie(response, session_token)
        response.delete_cookie(self._state_cookie, path='/')
        return response

    async def _exchange_code(self, provider: OAuthProvider, code: str, request: Request, verifier: str) -> Mapping[str, Any]:
        data = {
            'grant_type': 'authorization_code',
            'code': code,
            'redirect_uri': self._redirect_uri(provider, request),
            'client_id': provider.client_id,
            'client_secret': provider.client_secret,
            'code_verifier': verifier,
        }
        try:
            result = await asyncio.to_thread(_http_json, 'POST', provider.token_url, data)
        except Exception as exc:
            raise AuthError(f'troca de code falhou no provedor {provider.name!r}: {exc}') from exc
        if 'access_token' not in result and 'id_token' not in result:
            raise AuthError(f'provedor {provider.name!r} não devolveu token')
        return result

    async def _resolve_claims(self, provider: OAuthProvider, tokens: Mapping[str, Any], nonce: str) -> Mapping[str, Any]:
        id_token = tokens.get('id_token')
        if id_token:
            return await self._validate_id_token(provider, id_token, nonce)
        if not provider.userinfo_url or not tokens.get('access_token'):
            raise AuthError('provedor não devolveu id_token nem userinfo+access_token')
        try:
            info = await asyncio.to_thread(
                _http_json, 'GET', provider.userinfo_url,
                headers={'Authorization': f'Bearer {tokens["access_token"]}'},
            )
        except Exception as exc:
            raise AuthError(f'userinfo falhou no provedor {provider.name!r}: {exc}') from exc
        return info

    async def _validate_id_token(self, provider: OAuthProvider, id_token: str, nonce: str) -> Mapping[str, Any]:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

        try:
            header_b64, payload_b64, sig_b64 = id_token.split('.')
            header = json.loads(base64.urlsafe_b64decode(header_b64 + '=='))
            payload = json.loads(base64.urlsafe_b64decode(payload_b64 + '=='))
            signature = base64.urlsafe_b64decode(sig_b64 + '==')
            signing_input = f'{header_b64}.{payload_b64}'.encode('ascii')
        except Exception as exc:
            raise AuthError('id_token malformado') from exc
        if not provider.jwks_url:
            raise AuthError(f'provedor {provider.name!r} devolveu id_token mas não tem jwks_url configurado')
        key = await self._jwks_key(provider, header.get('kid'))
        alg = header.get('alg')
        try:
            if alg == 'RS256':
                key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
            elif alg == 'ES256':
                key.verify(signature, signing_input, ec.ECDSA(hashes.SHA256()))
            else:
                raise AuthError(f'alg de id_token não suportado: {alg!r} (use RS256 ou ES256)')
        except InvalidSignature as exc:
            raise AuthError('assinatura do id_token inválida') from exc
        now = time.time()
        if provider.issuer and payload.get('iss') != provider.issuer:
            raise AuthError('iss do id_token não confere')
        if payload.get('aud') != provider.client_id:
            raise AuthError('aud do id_token não confere')
        if payload.get('exp', 0) <= now:
            raise AuthError('id_token expirado')
        if nonce and payload.get('nonce') != nonce:
            raise AuthError('nonce do id_token não confere')
        return payload

    async def _jwks_key(self, provider: OAuthProvider, kid: Optional[str]) -> Any:
        from cryptography.hazmat.primitives.asymmetric import ec, rsa

        now = time.time()
        cached = self._jwks_cache.get(provider.name)
        if cached and cached[0] > now:
            keys = cached[1]
        else:
            try:
                jwks = await asyncio.to_thread(_http_json, 'GET', provider.jwks_url)
            except Exception as exc:
                raise AuthError(f'JWKS do provedor {provider.name!r} indisponível: {exc}') from exc
            keys = {k.get('kid'): k for k in jwks.get('keys', [])}
            self._jwks_cache[provider.name] = (now + 3600, keys)
        jwk = keys.get(kid) if kid else (next(iter(keys.values())) if len(keys) == 1 else None)
        if jwk is None:
            raise AuthError(f'kid {kid!r} não encontrado no JWKS de {provider.name!r}')
        if jwk.get('kty') == 'RSA':
            numbers = rsa.RSAPublicNumbers(int.from_bytes(base64.urlsafe_b64decode(jwk['e'] + '=='), 'big'),
                                             int.from_bytes(base64.urlsafe_b64decode(jwk['n'] + '=='), 'big'))
            return numbers.public_key()
        if jwk.get('kty') == 'EC' and jwk.get('crv') == 'P-256':
            numbers = ec.EllipticCurvePublicNumbers(
                curve=ec.SECP256R1(),
                x=int.from_bytes(base64.urlsafe_b64decode(jwk['x'] + '=='), 'big'),
                y=int.from_bytes(base64.urlsafe_b64decode(jwk['y'] + '=='), 'big'),
            )
            return numbers.public_key()
        raise AuthError(f'kty não suportado no JWKS: {jwk.get("kty")!r}')

    async def _resolve_user(self, provider: str, subject: str, email: Optional[str],
                            email_verified: bool) -> AbstractUser:
        user_id = await self._identities.get_user_id(provider, subject)
        if user_id is not None:
            user = await self._users.get_by_id(user_id)
            if user is not None and not user.disabled:
                return user
            raise AuthError('conta vinculada está desabilitada ou sumiu')
        if email and email_verified:
            existing_id = await self._identities.find_by_email(email)
            if existing_id is None:
                existing_id = None
                user = await self._users.get_by_username(email)
                if user is not None:
                    existing_id = user.id
            if existing_id is not None:
                user = await self._users.get_by_id(existing_id)
                if user is not None and not user.disabled:
                    await self._identities.link(provider, subject, email, user.id)
                    changes = {}
                    if user.email is None:
                        changes['email'] = email
                    if changes.get('email', user.email) == email and not user.email_verified:
                        # email confirmado pelo provedor: marca como verificado
                        changes['email_verified'] = True
                    if changes:
                        await self._users.save(user.with_changes(**changes))
                    return user
        if not (email and email_verified):
            raise AuthError('provedor não confirmou o email (email_verified ausente/falso) — vínculo recusado')
        return await self._create_user_from_email(provider, subject, email)

    async def _create_user_from_email(self, provider: str, subject: str, email: str) -> AbstractUser:
        local = email.split('@', 1)[0]
        import re

        base = re.sub(r'[^A-Za-z0-9_.@-]', '_', local)[:60] or 'user'
        if len(base) < 3:
            base = (base + '_oauth')[:3].ljust(3, 'x')
        username = base
        suffix = 0
        while await self._users.get_by_username(username) is not None:
            suffix += 1
            username = f'{base}_{suffix}'
        user = UserRecord(id=uuid.uuid4().hex, username=username, password_hash='', scopes=(), email=email, email_verified=True)
        await self._users.save(user)
        await self._identities.link(provider, subject, email, user.id)
        return user
