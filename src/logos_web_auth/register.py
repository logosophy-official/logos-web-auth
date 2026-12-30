from __future__ import annotations

from pathlib import Path
from typing import Optional, Sequence

from logos_cdi.abstract import AbstractReference
from logos_cdi.references import Method, Reference
from logos_web.abstract import AbstractRouteRegister, AbstractRouter
from logos_web.register import YamlRouteRegister
from logos_web_auth.errors import AuthError
from logos_web_auth.references import ScopedMethod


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


class OAuthRouteRegister(AbstractRouteRegister):
    """Registra rotas OAuth literais por provider configurado:
    GET {prefix}/{provider}/login e GET {prefix}/{provider}/callback.
    Só providers declarados ganham rota (desconhecido -> 404 do roteador)."""

    def __init__(self, parent: Optional[AbstractRouteRegister] = None,
                 controller: str = 'web.auth.oauth.controller',
                 prefix: str = '/auth/oauth',
                 providers: Sequence[str] = ()) -> None:
        self._parent = parent
        self._controller = controller
        self._prefix = prefix.rstrip('/')
        self._providers = tuple(providers)

    def define_routes(self, router: AbstractRouter) -> AbstractRouter:
        for provider in self._providers:
            router = router.add_route(f'{self._prefix}/{provider}/login', ['GET'],
                                     Method(self._controller, 'login'), name=f'auth.oauth.{provider}.login')
            router = router.add_route(f'{self._prefix}/{provider}/callback', ['GET'],
                                     Method(self._controller, 'callback'), name=f'auth.oauth.{provider}.callback')
        if self._parent is not None:
            router = self._parent.define_routes(router)
        return router


class SsoRouteRegister(AbstractRouteRegister):
    """Rotas do IdP (lado provedor): GET {prefix}/authorize, POST {prefix}/token,
    GET {prefix}/userinfo — no `web.auth.sso.controller`."""

    def __init__(self, parent: Optional[AbstractRouteRegister] = None,
                 controller: str = 'web.auth.sso.controller',
                 prefix: str = '/oauth') -> None:
        self._parent = parent
        self._controller = controller
        self._prefix = prefix.rstrip('/')

    def define_routes(self, router: AbstractRouter) -> AbstractRouter:
        router = router.add_route(f'{self._prefix}/authorize', ['GET'],
                                 Method(self._controller, 'authorize'), name='sso.authorize')
        router = router.add_route(f'{self._prefix}/token', ['POST'],
                                 Method(self._controller, 'token'), name='sso.token')
        router = router.add_route(f'{self._prefix}/userinfo', ['GET'],
                                 Method(self._controller, 'userinfo'), name='sso.userinfo')
        if self._parent is not None:
            router = self._parent.define_routes(router)
        return router


class ScopedYamlRouteRegister(YamlRouteRegister):
    """YamlRouteRegister que lê `auth:` e `scopes:` de cada rota e devolve
    `ScopedMethod` — a permissão declarada no YAML é validada automaticamente
    no request (401 anônimo / 403 sem escopo / 303 para `login_path` em GET).

    ATENÇÃO: o `YamlRouteRegister` padrão do logos-web IGNORA os campos `auth` e
    `scopes` (a rota fica pública). Use este register para rotas com permissão.

    Formato por rota:
        path: /admin
        methods: [GET]            # opcional
        endpoint: pacote.recurso:metodo
        auth: true                 # opcional: só exige login
        scopes: [admin]            # opcional: exige login + escopos
        login_path: /auth/login    # opcional por rota; default do construtor
    """

    def __init__(self, path: str | Path, parent: Optional[AbstractRouteRegister] = None,
                 login_path: Optional[str] = None) -> None:
        super().__init__(path, parent)
        self._login_path = login_path

    def _parse_endpoint(self, value: str, route: dict) -> AbstractReference:
        scopes = tuple(route.get('scopes') or ())
        require_auth = bool(route.get('auth', False)) or bool(scopes)
        login_path = route.get('login_path', self._login_path)
        if ':' in value:
            resource, method = value.split(':', 1)
            if not require_auth:
                return Method(resource, method)  # sem permissão: Method puro
            return ScopedMethod(resource, method, scopes=scopes,
                                require_auth=True, login_path=login_path)
        if require_auth:
            # fail-closed (CWE-863): rota declaró auth/scopes mas o endpoint não é
            # 'recurso:metodo' — um Reference puro ignoraria a permissão declarada
            raise AuthError(
                f"rota com auth/scopes precisa de endpoint 'recurso:metodo', veio {value!r}"
            )
        return Reference(value)

    def define_routes(self, router: AbstractRouter) -> AbstractRouter:
        import yaml

        data = yaml.safe_load(self.path.read_text(encoding='utf-8')) or {}
        for name, route in (data.get('routes') or {}).items():
            router = router.add_route(
                route['path'],
                list(route.get('methods', ['GET'])),
                self._parse_endpoint(route['endpoint'], route),
                name=name,
            )
        if self._parent is not None:
            router = self._parent.define_routes(router)
        return router
