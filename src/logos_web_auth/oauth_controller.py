from __future__ import annotations

from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from logos_web_auth.errors import AuthError, RateLimitError
from logos_web_auth.oauth import OAuthService


class OAuthController:
    """Endpoints OAuth (rotas literais por provider: /auth/oauth/<provider>/...):
    login redireciona ao provedor; callback valida state, troca code e emite sessão."""

    def __init__(self, service: OAuthService, prefix: str = '/auth/oauth') -> None:
        self._service = service
        self._prefix = prefix.rstrip('/')

    def _provider_of(self, request: Request) -> str:
        # /auth/oauth/<provider>/login|callback — rotas só existem para providers configurados
        parts = request.url.path.split('/')
        return parts[3] if len(parts) > 3 and parts[1] == 'auth' and parts[2] == self._prefix.split('/')[-1] else ''

    async def login(self, request: Request) -> Response:
        try:
            return await self._service.start(self._provider_of(request), request)
        except RateLimitError as error:
            return JSONResponse({'error': str(error)}, status_code=429)
        except AuthError as error:
            return JSONResponse({'error': str(error)}, status_code=404 if 'desconhecido' in str(error) else 400)

    async def callback(self, request: Request) -> Response:
        try:
            return await self._service.callback(self._provider_of(request), request)
        except RateLimitError as error:
            return JSONResponse({'error': str(error)}, status_code=429)
        except AuthError as error:
            return JSONResponse({'error': str(error)}, status_code=401)
