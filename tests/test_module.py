import pytest

from logos_cdi.application import Application
from logos_crypto import CryptoModule
from logos_web_auth import WebAuthModule
from logos_web_auth.authorizer import Authorizer, Guard
from logos_web_auth.controller import AuthController
from logos_web_auth.errors import AuthError
from logos_web_auth.hashing import HasherService
from logos_web_auth.middleware import AuthenticationMiddleware, RequireAuthMiddleware
from logos_web_auth.register import AuthRouteRegister
from logos_web_auth.service import AuthService
from logos_web_auth.sessions import SessionService
from logos_web_auth.users import MemoryUserStore, UserService


class StubRouter:

    def __init__(self):
        self.routes = []

    def add_route(self, path, methods, endpoint, name=None):
        self.routes.append((path, tuple(methods), name))
        return self


def test_module_registers_all_resources(app):
    assert isinstance(app.get('web.auth.user_store'), MemoryUserStore)
    assert isinstance(app.get('web.auth.hasher'), HasherService)
    assert isinstance(app.get('web.auth.users'), UserService)
    assert isinstance(app.get('web.auth.sessions'), SessionService)
    assert isinstance(app.get('web.auth.service'), AuthService)
    assert isinstance(app.get('web.auth.authorizer'), Authorizer)
    assert isinstance(app.get('web.auth.guard'), Guard)
    assert isinstance(app.get('web.auth.controller'), AuthController)


def test_singletons_are_shared(app):
    assert app.get('web.auth.user_store') is app.get('web.auth.user_store')
    assert app.get('web.auth.service') is app.get('web.auth.service')


def test_middlewares_registered_with_web_module(secret_key):
    from logos_web import WebModule

    app = Application(modules=[
        CryptoModule(secret_key=secret_key),
        WebModule(middlewares=['web.middleware.auth', 'web.middleware.auth.required']),
        WebAuthModule(),
    ])
    assert isinstance(app.get('web.middleware.auth'), AuthenticationMiddleware)
    assert isinstance(app.get('web.middleware.auth.required'), RequireAuthMiddleware)


def test_csrf_and_grants_are_crypto_references(app):
    from logos_crypto.csrf import CsrfService
    from logos_crypto.grants import GrantService

    assert isinstance(app.get('web.auth.csrf'), CsrfService)
    assert isinstance(app.get('web.auth.grants'), GrantService)


def test_router_register_is_auth_chain(app):
    register = app.get('web.router_register')
    assert isinstance(register, AuthRouteRegister)

    router = register.define_routes(StubRouter())
    paths = {(path, methods) for path, methods, name in router.routes}
    assert ('/auth/login', ('GET',)) in paths
    assert ('/auth/login', ('POST',)) in paths
    assert ('/auth/logout', ('POST',)) in paths
    assert ('/auth/me', ('GET',)) in paths
    names = {name for _, _, name in router.routes}
    assert {'auth.login_form', 'auth.login', 'auth.logout', 'auth.me'} <= names


def test_unknown_hasher_type_fails_fast(secret_key):
    app = Application(modules=[
        CryptoModule(secret_key=secret_key),
        WebAuthModule(hasher_type='md5'),
    ])
    with pytest.raises(AuthError, match='md5'):
        app.get('web.auth.hasher')


def test_missing_crypto_module_fails_explicitly():
    app = Application(modules=[WebAuthModule()])
    with pytest.raises(Exception):
        app.get('web.auth.sessions')


def test_register_routes_can_be_disabled(secret_key):
    from logos_web import WebModule
    from logos_web_auth.register import AuthRouteRegister as Register

    app = Application(modules=[
        CryptoModule(secret_key=secret_key),
        WebModule(debug=True),
        WebAuthModule(register_routes=False),
    ])
    assert not isinstance(app.get('web.router_register'), Register)


def test_secure_cookies_default_true():
    """Secure por padrão nos cookies (CWE-614): o default do módulo é True."""
    import inspect

    from logos_web_auth import WebAuthModule

    assert inspect.signature(WebAuthModule.__init__).parameters['secure_cookies'].default is True
