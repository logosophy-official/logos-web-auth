from __future__ import annotations

from typing import Optional, Sequence, Tuple

from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response

from logos_cdi.abstract import AbstractContext
from logos_cdi.container import Container
from logos_cdi.resources import Parameter
from logos_web.abstract import AbstractMiddleware
from logos_web_auth.abstract import AbstractAuthService, AbstractUser


class AuthenticationMiddleware(AbstractMiddleware):
    """Valida o cookie de sessão e injeta `web.auth.user` / `web.auth.session`
    no contexto filho do request (None quando anônimo), depois delega ao
    próximo elo da cadeia com esse contexto filho."""

    def __init__(self, nested: str, service: AbstractAuthService,
                 user_resource: str = 'web.auth.user', session_resource: str = 'web.auth.session') -> None:
        super().__init__(nested)
        self._service = service
        self._user_resource = user_resource
        self._session_resource = session_resource

    async def _resolve(self, request: Request) -> Tuple[Optional[AbstractUser], Optional[dict]]:
        return await self._service.resolve_request(request)

    def _child_context(self, context: AbstractContext, user: Optional[AbstractUser], payload: Optional[dict]) -> AbstractContext:
        return context.nested(Container({
            self._user_resource: Parameter(user),
            self._session_resource: Parameter(payload),
        }))

    async def handle(self, context: AbstractContext, request: Request) -> Response:
        user, payload = await self._resolve(request)
        child = self._child_context(context, user, payload)
        return await child.get(self.nested).handle(child, request)


class RequireAuthMiddleware(AuthenticationMiddleware):
    """Como o AuthenticationMiddleware, mas bloqueia anônimos: 401 JSON, ou
    redirect 303 para `login_path` em GET/HEAD quando `login_path` está ligado.
    `public_paths` (ex.: o próprio login) passa sem autenticação."""

    def __init__(self, nested: str, service: AbstractAuthService,
                 login_path: Optional[str] = None, public_paths: Sequence[str] = (),
                 user_resource: str = 'web.auth.user', session_resource: str = 'web.auth.session') -> None:
        super().__init__(nested, service, user_resource, session_resource)
        self._login_path = login_path
        self._public_paths = tuple(public_paths)

    def _is_public(self, request: Request) -> bool:
        path = request.url.path
        return any(path == public or path.startswith(public.rstrip('/') + '/') for public in self._public_paths)

    async def handle(self, context: AbstractContext, request: Request) -> Response:
        user, payload = await self._resolve(request)
        if user is None and not self._is_public(request):
            if self._login_path and request.method in ('GET', 'HEAD'):
                return RedirectResponse(self._login_path, status_code=303)
            return JSONResponse({'error': 'authentication_required'}, status_code=401)
        child = self._child_context(context, user, payload)
        return await child.get(self.nested).handle(child, request)
