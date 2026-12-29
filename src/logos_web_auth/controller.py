from __future__ import annotations

import hmac
from typing import Any, Mapping, Optional

from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from logos_cdi.abstract import AbstractContext
from logos_crypto.abstract import AbstractCsrfService
from logos_web_auth.abstract import AbstractAuthService, AbstractSessionService, AbstractUser
from logos_web_auth.errors import AuthError
from logos_web_auth.fingerprint import request_fingerprint


class AuthController:
    """Endpoints JSON de autenticação: GET/POST login, POST logout, GET me.

    POSTs são protegidos por CSRF double-submit (cookie `logos_csrf` não-HttpOnly
    + campo `csrf_token`/header `X-CSRF-Token`, Comparação em tempo constante +
    assinatura HMAC e janela temporal do `crypto.csrf`). O login emite o cookie
    de sessão `logos_session` (HttpOnly, SameSite=Lax) e um grant efêmero com os
    escopos do usuário.
    """

    def __init__(self, auth: AbstractAuthService, csrf: AbstractCsrfService,
                 sessions: AbstractSessionService,
                 user: Optional[AbstractUser], context: AbstractContext,
                 csrf_enabled: bool = True, csrf_cookie: str = 'logos_csrf',
                 csrf_scope: str = 'auth:login', secure: bool = False) -> None:
        self._auth = auth
        self._csrf = csrf
        self._sessions = sessions
        self._user = user
        self._context = context
        self._csrf_enabled = csrf_enabled
        self._csrf_cookie = csrf_cookie
        self._csrf_scope = csrf_scope
        self._secure = secure

    async def _payload(self, request: Request) -> Mapping[str, Any]:
        """Body do pedido como mapping: JSON ou form urlencoded (parse manual,
        sem depender de python-multipart); outros content-types caem no
        request.form() do Starlette."""
        content_type = request.headers.get('content-type', '')
        if 'application/json' in content_type:
            body = await request.json()
            return body if isinstance(body, Mapping) else {}
        if 'application/x-www-form-urlencoded' in content_type:
            from urllib.parse import parse_qs

            raw = (await request.body()).decode('utf-8')
            return {key: values[0] for key, values in parse_qs(raw, keep_blank_values=True).items()}
        return dict(await request.form())

    async def _csrf_error(self, request: Request, payload: Mapping[str, Any]) -> Optional[JSONResponse]:
        if not self._csrf_enabled:
            return None
        token = str(payload.get('csrf_token') or request.headers.get('X-CSRF-Token') or '')
        cookie = request.cookies.get(self._csrf_cookie) or ''
        if not token or not cookie or not hmac.compare_digest(token, cookie):
            return JSONResponse({'error': 'csrf inválido'}, status_code=400)
        if not await self._csrf.validate(token, self._csrf_scope):
            return JSONResponse({'error': 'csrf inválido ou expirado'}, status_code=403)
        return None

    async def login_form(self, request: Request) -> Response:
        """GET <login_path>: emite token CSRF (double-submit) no JSON + no cookie."""
        token = await self._csrf.generate(self._csrf_scope)
        response = JSONResponse({'csrf_token': token})
        response.set_cookie(self._csrf_cookie, token, httponly=False, samesite='lax',
                            secure=self._secure, path='/')
        return response

    async def login(self, request: Request) -> Response:
        """POST <login_path>: valida CSRF, autentica e seta o cookie de sessão."""
        payload = await self._payload(request)
        error = await self._csrf_error(request, payload)
        if error is not None:
            return error
        username = str(payload.get('username') or '')
        password = str(payload.get('password') or '')
        try:
            user, token, grant = await self._auth.login(username, password, request_fingerprint(request))
        except AuthError:
            return JSONResponse({'error': 'invalid_credentials'}, status_code=401)
        response = JSONResponse({'user': user.public_dict(), 'grant': grant})
        self._sessions.apply_cookie(response, token)
        return response

    async def logout(self, request: Request) -> Response:
        """POST <logout_path>: valida CSRF e limpa os cookies de sessão e CSRF."""
        payload = await self._payload(request)
        error = await self._csrf_error(request, payload)
        if error is not None:
            return error
        response = JSONResponse({'ok': True})
        self._sessions.clear_cookie(response)
        response.delete_cookie(self._csrf_cookie, path='/', secure=self._secure)
        return response

    async def me(self, request: Request) -> Response:
        """GET <me_path>: devolve o usuário autenticado do request (401 se anônimo)."""
        if self._user is None:
            return JSONResponse({'error': 'authentication_required'}, status_code=401)
        return JSONResponse({'user': self._user.public_dict()})
