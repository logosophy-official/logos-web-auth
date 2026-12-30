from __future__ import annotations

from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from logos_web_auth.errors import AuthError, RateLimitError
from logos_web_auth.sso import SsoService


class SsoController:
    """Endpoints do IdP (lado provedor): GET /oauth/authorize, POST /oauth/token,
    GET /oauth/userinfo."""

    def __init__(self, service: SsoService) -> None:
        self._service = service

    async def authorize(self, request: Request) -> Response:
        try:
            return await self._service.authorize(request)
        except RateLimitError as error:
            return JSONResponse({'error': 'temporarily_unavailable', 'error_description': str(error)}, status_code=429)
        except AuthError as error:
            return JSONResponse({'error': 'invalid_request', 'error_description': str(error)}, status_code=400)

    async def token(self, request: Request) -> Response:
        return await self._service.token(request)

    async def userinfo(self, request: Request) -> Response:
        try:
            return await self._service.userinfo(request)
        except RateLimitError as error:
            return JSONResponse({'error': 'temporarily_unavailable', 'error_description': str(error)}, status_code=429)
