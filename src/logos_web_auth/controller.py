from __future__ import annotations

import hmac
from typing import Any, Mapping, Optional

from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response

from logos_cdi.abstract import AbstractContext
from logos_crypto.abstract import AbstractCsrfService
from logos_web_auth.abstract import AbstractAuthService, AbstractSessionService, AbstractUser
from logos_web_auth.errors import AuthError, RateLimitError, RequestTooLargeError
from logos_web_auth.fingerprint import Fingerprinter
from logos_web_auth.urls import safe_redirect_path


class AuthController:
    """Endpoints JSON de autenticação: GET/POST login, POST logout, GET me.

    POSTs são protegidos por CSRF double-submit (cookie `logos_csrf` não-HttpOnly
    + campo `csrf_token`/header `X-CSRF-Token`, comparação em tempo constante +
    assinatura HMAC e janela temporal do `crypto.csrf`); o escopo do token CSRF
    leva o fingerprint do request, então o token só vale no contexto que o
    recebeu. O login limita o tamanho do body (413) e o número de falhas por
    fingerprint+username (429); emite o cookie de sessão `logos_session`
    (HttpOnly, SameSite=Lax) e um grant efêmero com os escopos do usuário. O
    logout revoga o token no servidor (denylist) e limpa os cookies.
    """

    def __init__(self, auth: AbstractAuthService, csrf: AbstractCsrfService,
                 sessions: AbstractSessionService,
                 user: Optional[AbstractUser], context: AbstractContext,
                 fingerprinter: Optional[Fingerprinter] = None,
                 csrf_enabled: bool = True, csrf_cookie: str = 'logos_csrf',
                 csrf_scope: str = 'auth:login', secure: bool = True,
                 max_body_bytes: int = 16384) -> None:
        self._auth = auth
        self._csrf = csrf
        self._sessions = sessions
        self._user = user
        self._context = context
        self._fingerprinter = fingerprinter or Fingerprinter()
        self._csrf_enabled = csrf_enabled
        self._csrf_cookie = csrf_cookie
        self._csrf_scope = csrf_scope
        self._secure = secure
        self._max_body_bytes = max_body_bytes

    def _csrf_scope_for(self, request: Request) -> str:
        """Escopo do CSRF amarrado ao fingerprint: token de um contexto não
        valida em outro (IP/UA divergente)."""
        return f'{self._csrf_scope}:{self._fingerprinter.of(request)}'

    async def _read_body(self, request: Request) -> bytes:
        """Lê o body inteiro aplicando o limite `max_body_bytes` (413): via
        Content-Length quando presente, ou acumulando o stream até max+1 quando
        ausente (chunked) — body gigante nunca é lido por completo."""
        content_length = request.headers.get('content-length')
        if content_length is not None:
            try:
                length = int(content_length)
            except ValueError:
                # CWE-400: Content-Length malformado não pode virar "sem limite"
                raise RequestTooLargeError('content-length inválido')
            if length < 0 or length > self._max_body_bytes:
                raise RequestTooLargeError(f'body excede {self._max_body_bytes} bytes')
            return await request.body()
        parts: list[bytes] = []
        size = 0
        async for chunk in request.stream():
            size += len(chunk)
            if size > self._max_body_bytes:
                raise RequestTooLargeError(f'body excede {self._max_body_bytes} bytes')
            parts.append(chunk)
        return b''.join(parts)

    async def _payload(self, request: Request) -> Mapping[str, Any]:
        """Body do pedido como mapping: JSON ou form urlencoded (parse manual,
        sem depender de python-multipart); limite de tamanho em `_read_body`."""
        body = await self._read_body(request)
        content_type = request.headers.get('content-type', '')
        if 'application/json' in content_type:
            import json

            parsed = json.loads(body.decode('utf-8')) if body else {}
            return parsed if isinstance(parsed, Mapping) else {}
        if 'application/x-www-form-urlencoded' in content_type:
            from urllib.parse import parse_qs

            return {key: values[0] for key, values in parse_qs(body.decode('utf-8'), keep_blank_values=True).items()}
        return dict(await request.form())

    async def _read_payload(self, request: Request) -> tuple[Optional[Mapping[str, Any]], Optional[JSONResponse]]:
        try:
            return await self._payload(request), None
        except RequestTooLargeError as error:
            return None, JSONResponse({'error': str(error)}, status_code=413)

    async def _csrf_error(self, request: Request, payload: Mapping[str, Any]) -> Optional[JSONResponse]:
        if not self._csrf_enabled:
            return None
        token = str(payload.get('csrf_token') or request.headers.get('X-CSRF-Token') or '')
        cookie = request.cookies.get(self._csrf_cookie) or ''
        if not token or not cookie or not hmac.compare_digest(token, cookie):
            return JSONResponse({'error': 'csrf inválido'}, status_code=400)
        if not await self._csrf.validate(token, self._csrf_scope_for(request)):
            return JSONResponse({'error': 'csrf inválido ou expirado'}, status_code=403)
        return None

    async def login_form(self, request: Request) -> Response:
        """GET <login_path>: emite token CSRF (double-submit, escopo amarrado ao
        fingerprint) no JSON + no cookie."""
        token = await self._csrf.generate(self._csrf_scope_for(request))
        response = JSONResponse({'csrf_token': token})
        response.set_cookie(self._csrf_cookie, token, httponly=False, samesite='lax',
                            secure=self._secure, path='/')
        return response

    async def login(self, request: Request) -> Response:
        """POST <login_path>: 413 se o body estourar o limite, valida CSRF,
        aplica rate limit (429) e autentica; emite o cookie de sessão."""
        payload, error_response = await self._read_payload(request)
        if error_response is not None:
            return error_response
        error = await self._csrf_error(request, payload)
        if error is not None:
            return error
        username = str(payload.get('username') or '')
        password = str(payload.get('password') or '')
        fingerprint = self._fingerprinter.of(request)
        # rate limit por IP real + username (UA não entra: seria spoofável).
        # O username vai como hash (CWE-20): delimitador ':' no username cru
        # poderia colidir com o separador ip:username; hash também bound o tamanho.
        import hashlib
        user_hash = hashlib.sha256(username.lower().encode('utf-8')).hexdigest()[:16]
        rate_key = f'{self._fingerprinter.ip_of(request)}:{user_hash}'
        rate_ip = self._fingerprinter.ip_of(request)
        try:
            user, token, grant = await self._auth.login(username, password, fingerprint, rate_key=rate_key, rate_ip=rate_ip)
        except RateLimitError as error:
            return JSONResponse({'error': str(error)}, status_code=429)
        except AuthError:
            return JSONResponse({'error': 'invalid_credentials'}, status_code=401)
        response = JSONResponse({'user': user.public_dict(), 'grant': grant})
        self._sessions.apply_cookie(response, token)
        # fluxo SSO: se veio ?next=<path relativo seguro>, volta pra lá após logar
        next_path = safe_redirect_path(request.query_params.get('next'), default='')
        if next_path:
            redirect = RedirectResponse(next_path, status_code=303)
            self._sessions.apply_cookie(redirect, token)
            return redirect
        return response

    async def logout(self, request: Request) -> Response:
        """POST <logout_path>: valida CSRF, revoga a sessão no servidor e limpa
        os cookies de sessão e CSRF."""
        payload, error_response = await self._read_payload(request)
        if error_response is not None:
            return error_response
        error = await self._csrf_error(request, payload)
        if error is not None:
            return error
        await self._auth.logout(request)
        response = JSONResponse({'ok': True})
        self._sessions.clear_cookie(response)
        response.delete_cookie(self._csrf_cookie, path='/', secure=self._secure)
        return response

    async def me(self, request: Request) -> Response:
        """GET <me_path>: devolve o usuário autenticado do request (401 se anônimo)."""
        if self._user is None:
            return JSONResponse({'error': 'authentication_required'}, status_code=401)
        return JSONResponse({'user': self._user.public_dict()})
