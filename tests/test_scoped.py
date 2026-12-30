import asyncio

import pytest
from starlette.responses import JSONResponse
from starlette.testclient import TestClient

from logos_cdi.application import AbstractModule, Application
from logos_cdi.builder import ContextBuilder
from logos_cdi.container import Container
from logos_cdi.context import Context
from logos_cdi.references import CurrentContext, Decorated, Method
from logos_cdi.resources import Parameter
from logos_crypto import CryptoModule
from logos_web import WebModule
from logos_web_auth import WebAuthModule
from logos_web_auth.authorizer import Authorizer, Guard
from logos_web_auth.references import ScopedMethod
from logos_web_auth.register import ScopedYamlRouteRegister
from logos_web_auth.users import UserRecord
from tests.conftest import make_request


class StubEndpoint:

    async def handle(self, request):
        return JSONResponse({'ok': True})


def user_with(scopes):
    return UserRecord(id='u1', username='alice', password_hash='x', scopes=tuple(scopes))


def make_context(endpoint, user):
    guard = Guard(user, Authorizer())
    return Context(Container({'ep': Parameter(endpoint), 'web.auth.guard': Parameter(guard)}))


async def test_sem_permissao_devolve_handler_puro():
    ref = ScopedMethod('ep', 'handle')
    handler = ref.get(make_context(StubEndpoint(), None), 'handler')
    assert getattr(handler, '__func__', handler) is StubEndpoint.handle
    response = await handler(make_request())
    assert response.status_code == 200


async def test_require_auth_anonimo_401():
    ref = ScopedMethod('ep', 'handle', require_auth=True)
    handler = ref.get(make_context(StubEndpoint(), None), 'handler')
    response = await handler(make_request(method='GET'))
    assert response.status_code == 401
    assert b'authentication_required' in response.body


async def test_login_path_redireciona_get_303():
    ref = ScopedMethod('ep', 'handle', require_auth=True, login_path='/auth/login')
    handler = ref.get(make_context(StubEndpoint(), None), 'handler')
    response = await handler(make_request(method='GET'))
    assert response.status_code == 303
    assert response.headers['location'] == '/auth/login'
    response = await handler(make_request(method='POST'))
    assert response.status_code == 401


async def test_scopes_sem_escopo_403_com_detalhe():
    ref = ScopedMethod('ep', 'handle', scopes=('admin',))
    handler = ref.get(make_context(StubEndpoint(), user_with(['profile:read'])), 'handler')
    response = await handler(make_request())
    assert response.status_code == 403
    assert b'forbidden' in response.body
    assert b'admin' in response.body


async def test_scopes_com_escopo_chama_handler():
    ref = ScopedMethod('ep', 'handle', scopes=('admin.catalog',))
    handler = ref.get(make_context(StubEndpoint(), user_with(['admin'])), 'handler')
    response = await handler(make_request())
    assert response.status_code == 200


async def test_scopes_anonimo_401_mesmo_com_scopes():
    ref = ScopedMethod('ep', 'handle', scopes=('admin',))
    handler = ref.get(make_context(StubEndpoint(), None), 'handler')
    response = await handler(make_request())
    assert response.status_code == 401


def test_scoped_yaml_register_parse(tmp_path):
    routes = tmp_path / 'routes.yml'
    routes.write_text(
        'routes:\n'
        '  admin:\n'
        '    path: /admin\n'
        '    methods: [GET]\n'
        '    endpoint: meu.ep:handle\n'
        '    scopes: [admin]\n'
        '  perfil:\n'
        '    path: /perfil\n'
        '    endpoint: meu.ep:perfil\n'
        '    auth: true\n'
        '  aberto:\n'
        '    path: /aberto\n'
        '    endpoint: meu.ep:aberto\n',
        encoding='utf-8',
    )
    register = ScopedYamlRouteRegister(str(routes), login_path='/auth/login')
    captured = {}

    class StubRouter:
        def add_route(self, path, methods, endpoint, name=None):
            captured[name] = (path, tuple(methods), endpoint)
            return self

    register.define_routes(StubRouter())

    admin = captured['admin'][2]
    assert isinstance(admin, ScopedMethod)
    assert admin._scopes == ('admin',)
    assert admin._require_auth
    assert admin._login_path == '/auth/login'

    perfil = captured['perfil'][2]
    assert isinstance(perfil, ScopedMethod)
    assert perfil._require_auth
    assert perfil._scopes == ()

    aberto = captured['aberto'][2]
    assert type(aberto) is Method  # sem auth/scopes: Method puro, handler passa reto


def test_yaml_register_padrao_ignora_scopes(tmp_path):
    """Prova do ajuste combinado: o YamlRouteRegister padrão do logos-web
    IGNORA auth/scopes — a rota fica sem validação. Use ScopedYamlRouteRegister."""
    from logos_web.register import YamlRouteRegister

    routes = tmp_path / 'routes.yml'
    routes.write_text(
        'routes:\n'
        '  admin:\n'
        '    path: /admin\n'
        '    endpoint: meu.ep:handle\n'
        '    scopes: [admin]\n',
        encoding='utf-8',
    )
    register = YamlRouteRegister(str(routes))
    captured = {}

    class StubRouter:
        def add_route(self, path, methods, endpoint, name=None):
            captured[name] = endpoint
            return self

    register.define_routes(StubRouter())
    endpoint = captured['admin']
    assert type(endpoint) is Method
    assert not isinstance(endpoint, ScopedMethod)


class ScopedEndpoints:

    async def admin(self, request):
        return JSONResponse({'ok': 'admin'})

    async def catalogo(self, request):
        return JSONResponse({'ok': 'catalogo'})

    async def perfil(self, request):
        return JSONResponse({'ok': 'perfil'})

    async def aberto(self, request):
        return JSONResponse({'ok': 'aberto'})


ROUTES_YML = (
    'routes:\n'
    '  admin:\n'
    '    path: /admin\n'
    '    methods: [GET]\n'
    '    endpoint: test_scoped.ep:admin\n'
    '    scopes: [admin]\n'
    '  catalogo:\n'
    '    path: /admin/catalogo\n'
    '    endpoint: test_scoped.ep:catalogo\n'
    '    scopes: [admin.catalog]\n'
    '  perfil:\n'
    '    path: /perfil\n'
    '    methods: [GET, POST]\n'
    '    endpoint: test_scoped.ep:perfil\n'
    '    auth: true\n'
    '  aberto:\n'
    '    path: /aberto\n'
    '    endpoint: test_scoped.ep:aberto\n'
)


def build_app(secret_key, routes_file, login_path=None):
    class ScopedModule(AbstractModule):
        def define_context(self, context):
            return (
                ContextBuilder(context)
                .add_service('test_scoped.ep', 'test_scoped.ScopedEndpoints', {})
                .add_service('web.router_register', 'logos_web_auth.register.ScopedYamlRouteRegister', {
                    'path': str(routes_file),
                    'parent': Decorated(context),
                    'login_path': login_path,
                })
                .build()
            )

    return Application(modules=[
        CryptoModule(secret_key=secret_key),
        WebModule(middlewares=['web.middleware.exception', 'web.middleware.auth'], debug=True),
        WebAuthModule(register_routes=False, secure_cookies=False),  # TestClient sobre http
        ScopedModule(),
    ])


def login_as(client, app, username, password):
    from logos_web_auth.fingerprint import request_fingerprint

    service = app.get('web.auth.service')
    request = make_request(client=('testclient', 50000), headers={'user-agent': client.headers['user-agent']})
    _, token, _ = asyncio.run(service.login(username, password, fingerprint=request_fingerprint(request)))
    client.cookies.set('logos_session', token)


@pytest.fixture
async def scoped(secret_key, tmp_path):
    routes = tmp_path / 'routes.yml'
    routes.write_text(ROUTES_YML, encoding='utf-8')
    app = build_app(secret_key, routes)
    users = app.get('web.auth.users')
    await users.create('alice', 'senha-segura-123', scopes=['profile:read'])
    await users.create('admin', 'senha-admin-789', scopes=['admin'])
    await users.create('root', 'senha-root-456', scopes=['*'])
    return {'client': TestClient(app.get('web.server')), 'app': app}


def test_e2e_rota_aberta_anonimo(scoped):
    assert scoped['client'].get('/aberto').status_code == 200


def test_e2e_auth_anonimo_401_logado_200(scoped):
    client = scoped['client']
    assert client.get('/perfil').status_code == 401
    login_as(client, scoped['app'], 'alice', 'senha-segura-123')
    assert client.get('/perfil').status_code == 200


def test_e2e_scopes_401_403_200(scoped):
    client = scoped['client']
    assert client.get('/admin').status_code == 401
    login_as(client, scoped['app'], 'alice', 'senha-segura-123')
    assert client.get('/admin').status_code == 403


def test_e2e_escopo_exato_e_wildcard(scoped):
    client = scoped['client']
    login_as(client, scoped['app'], 'admin', 'senha-admin-789')
    assert client.get('/admin').status_code == 200

    client2 = TestClient(scoped['app'].get('web.server'))
    login_as(client2, scoped['app'], 'root', 'senha-root-456')
    assert client2.get('/admin').status_code == 200


def test_e2e_hierarquia_pai_cobre_filho(scoped):
    """admin (escopo 'admin') acessa rota que pede 'admin.catalog'."""
    client = scoped['client']
    login_as(client, scoped['app'], 'admin', 'senha-admin-789')
    assert client.get('/admin/catalogo').status_code == 200
    login_as(client, scoped['app'], 'alice', 'senha-segura-123')
    assert client.get('/admin/catalogo').status_code == 403


@pytest.fixture
async def scoped_redirect(secret_key, tmp_path):
    routes = tmp_path / 'routes.yml'
    routes.write_text(ROUTES_YML, encoding='utf-8')
    app = build_app(secret_key, routes, login_path='/auth/login')
    users = app.get('web.auth.users')
    await users.create('alice', 'senha-segura-123', scopes=['profile:read'])
    return {'client': TestClient(app.get('web.server'), follow_redirects=False), 'app': app}


def test_e2e_anonimo_get_redireciona_pro_login(scoped_redirect):
    response = scoped_redirect['client'].get('/admin')
    assert response.status_code == 303
    assert response.headers['location'] == '/auth/login'
    response = scoped_redirect['client'].post('/perfil')
    assert response.status_code == 401


def test_yaml_auth_sem_dois_pontos_falha_fechado(secret_key, tmp_path):
    """Rota com auth/scopes e endpoint sem ':' é erro de config (fail-closed, CWE-863)."""
    import pytest

    from logos_web_auth.errors import AuthError

    routes = tmp_path / 'routes.yml'
    routes.write_text(
        'routes:\n  admin:\n    path: /admin\n    endpoint: meu.ep\n    auth: true\n',
        encoding='utf-8',
    )
    app = build_app(secret_key, routes)
    with pytest.raises(AuthError):
        app.get('web.server')  # montar o router dispara o parse do YAML
