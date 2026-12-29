from __future__ import annotations

from typing import Optional

from logos_cdi.references import Method
from logos_web.abstract import AbstractRouteRegister, AbstractRouter


class AuthRouteRegister(AbstractRouteRegister):
    """Registra as rotas de autenticação no router, encadeando no `parent`
    (chain of responsibility do logos-web): /auth/login GET+POST,
    /auth/logout POST e /auth/me GET, todas no `web.auth.controller`."""

    def __init__(self, parent: Optional[AbstractRouteRegister] = None,
                 controller: str = 'web.auth.controller',
                 login_path: str = '/auth/login', logout_path: str = '/auth/logout',
                 me_path: str = '/auth/me') -> None:
        self._parent = parent
        self._controller = controller
        self._login_path = login_path
        self._logout_path = logout_path
        self._me_path = me_path

    def define_routes(self, router: AbstractRouter) -> AbstractRouter:
        router = router.add_route(self._login_path, ['GET'], Method(self._controller, 'login_form'), name='auth.login_form')
        router = router.add_route(self._login_path, ['POST'], Method(self._controller, 'login'), name='auth.login')
        router = router.add_route(self._logout_path, ['POST'], Method(self._controller, 'logout'), name='auth.logout')
        router = router.add_route(self._me_path, ['GET'], Method(self._controller, 'me'), name='auth.me')
        if self._parent is not None:
            router = self._parent.define_routes(router)
        return router
