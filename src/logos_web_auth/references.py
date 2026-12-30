from __future__ import annotations

import functools
from typing import Optional, Sequence

from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response

from logos_cdi.references import Method
from logos_web_auth.errors import PermissionDeniedError


class ScopedMethod(Method):
    """Referência de rota com permissão declarada na própria rota.

    Se `require_auth` (ou `scopes`) for informado, o handler resolvido no
    contexto do request é embrulhado com a validação automática do
    `web.auth.guard`: anônimo → 401 JSON (ou redirect 303 para `login_path` em
    GET/HEAD, para apps HTML), autenticado sem escopo → 403 JSON, com escopo
    → chama o handler. Sem permissão declarada, devolve o handler puro.

    Fail-closed: sem `web.middleware.auth` na cadeia, `web.auth.user` não existe
    no contexto e o guard vê None → 401.
    """

    def __init__(self, resource_name: str, method_name: str,
                 scopes: Sequence[str] = (), require_auth: bool = False,
                 login_path: Optional[str] = None) -> None:
        super().__init__(resource_name, method_name)
        self._scopes = tuple(scopes)
        self._require_auth = require_auth or bool(self._scopes)
        self._login_path = login_path

    @property
    def scopes(self) -> tuple[str, ...]:
        return self._scopes

    @property
    def require_auth(self) -> bool:
        return self._require_auth

    @property
    def login_path(self) -> Optional[str]:
        return self._login_path

    def get(self, context, name):
        handler = super().get(context, name)
        if not self._require_auth:
            return handler
        guard = context.get('web.auth.guard')
        scopes = self._scopes
        login_path = self._login_path

        @functools.wraps(handler)
        async def guarded(request: Request) -> Response:
            if guard.user is None:
                if login_path and request.method in ('GET', 'HEAD'):
                    return RedirectResponse(login_path, status_code=303)
                return JSONResponse({'error': 'authentication_required'}, status_code=401)
            if scopes:
                try:
                    await guard.require(scopes)
                except PermissionDeniedError as exc:
                    return JSONResponse({'error': 'forbidden', 'detail': str(exc)}, status_code=403)
            return await handler(request)

        return guarded
