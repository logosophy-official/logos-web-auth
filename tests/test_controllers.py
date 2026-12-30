import asyncio

import pytest
from starlette.responses import JSONResponse
from starlette.testclient import TestClient

from logos_cdi.application import AbstractModule, Application
from logos_cdi.builder import ContextBuilder
from logos_cdi.references import CurrentContext, Decorated, Method
from logos_crypto import CryptoModule
from logos_web import WebModule
from logos_web.abstract import AbstractRouteRegister
from logos_web_auth import WebAuthModule


class AdminEndpoint:

    def __init__(self, context):
        self._context = context

    async def handle(self, request):
        guard = self._context.get('web.auth.guard')
        if not await guard.allows(['admin']):
            return JSONResponse({'error': 'forbidden'}, status_code=403)
        return JSONResponse({'ok': True, 'user': guard.user.username})


class AdminRouteRegister(AbstractRouteRegister):

    def __init__(self, parent=None):
        self._parent = parent

    def define_routes(self, router):
        router = router.add_route('/admin', ['GET'], Method('test_controllers.AdminEndpoint', 'handle'), name='admin')
        if self._parent is not None:
            router = self._parent.define_routes(router)
        return router


class AdminModule(AbstractModule):

    def define_context(self, context):
        return (
            ContextBuilder(context)
            .add_service('test_controllers.AdminEndpoint', 'test_controllers.AdminEndpoint', {
                'context': CurrentContext(),
            })
            .add_service('web.router_register', 'test_controllers.AdminRouteRegister', {
                'parent': Decorated(context),
            })
            .build()
        )


def make_web_app(secret_key, middlewares, auth_module=None, extra_modules=()):
    return Application(modules=[
        CryptoModule(secret_key=secret_key),
        WebModule(middlewares=middlewares, debug=True),
        auth_module or WebAuthModule(secure_cookies=False),  # TestClient sobre http
        *extra_modules,
    ])


@pytest.fixture
async def client(web_app):
    users = web_app.get('web.auth.users')
    await users.create('alice', 'senha-segura-123', scopes=['profile:read'])
    return TestClient(web_app.get('web.server'))


@pytest.fixture
async def admin_client(secret_key):
    app = make_web_app(
        secret_key,
        middlewares=['web.middleware.exception', 'web.middleware.auth'],
        extra_modules=[AdminModule()],
    )
    users = app.get('web.auth.users')
    await users.create('alice', 'senha-segura-123', scopes=['profile:read'])
    await users.create('root', 'senha-root-456', scopes=['*'])
    return TestClient(app.get('web.server'))


def do_login(client, username='alice', password='senha-segura-123'):
    """Fluxo real: GET pega o CSRF, POST loga com o token."""
    form = client.get('/auth/login')
    assert form.status_code == 200
    csrf_token = form.json()['csrf_token']
    assert 'logos_csrf' in client.cookies
    return client.post('/auth/login', data={
        'username': username,
        'password': password,
        'csrf_token': csrf_token,
    })


def test_login_form_issues_csrf_token_and_cookie(client):
    response = client.get('/auth/login')
    assert response.status_code == 200
    token = response.json()['csrf_token']
    assert token
    assert client.cookies.get('logos_csrf') == token


def test_login_requires_csrf_token(client):
    response = client.post('/auth/login', data={'username': 'alice', 'password': 'senha-segura-123'})
    assert response.status_code == 400
    assert response.json()['error'] == 'csrf inválido'


def test_login_csrf_mismatch_with_cookie_rejected(client):
    client.get('/auth/login')
    response = client.post('/auth/login', data={
        'username': 'alice',
        'password': 'senha-segura-123',
        'csrf_token': 'token-adulterado',
    })
    assert response.status_code == 400


def test_login_wrong_password_returns_generic_401(client):
    response = do_login(client, password='senha-errada')
    assert response.status_code == 401
    assert response.json() == {'error': 'invalid_credentials'}
    assert 'logos_session' not in client.cookies


def test_login_success_sets_session_cookie_and_returns_grant(client, web_app):
    response = do_login(client)
    assert response.status_code == 200
    body = response.json()
    assert body['user']['username'] == 'alice'
    assert body['user']['scopes'] == ['profile:read']
    assert 'password_hash' not in body['user']
    assert body['grant']
    assert client.cookies.get('logos_session')

    set_cookie = response.headers['set-cookie']
    assert 'HttpOnly' in set_cookie

    # o grant emitido no login valida com o fingerprint do contexto do client
    grants = web_app.get('crypto.grants')
    from logos_web_auth.fingerprint import request_fingerprint
    from tests.conftest import make_request
    request = make_request(
        headers={'user-agent': client.headers['user-agent']},
        client=('testclient', 50000),
    )
    fingerprint = request_fingerprint(request)
    payload = asyncio.run(grants.validate(body['grant'], fingerprint))
    assert payload['scopes'] == ['profile:read']


def test_me_requires_session(client):
    response = client.get('/auth/me')
    assert response.status_code == 401
    assert response.json()['error'] == 'authentication_required'


def test_me_with_session_returns_user(client):
    assert do_login(client).status_code == 200
    response = client.get('/auth/me')
    assert response.status_code == 200
    assert response.json()['user']['username'] == 'alice'


def test_session_bound_to_fingerprint(client):
    assert do_login(client).status_code == 200
    ok = client.get('/auth/me')
    assert ok.status_code == 200
    # mesmo cookie, outro User-Agent -> AAD divergente -> anônimo
    outro = client.get('/auth/me', headers={'User-Agent': 'outro-navegador'})
    assert outro.status_code == 401


def test_logout_clears_cookies(client):
    assert do_login(client).status_code == 200
    csrf_token = client.cookies.get('logos_csrf')
    response = client.post('/auth/logout', data={'csrf_token': csrf_token})
    assert response.status_code == 200
    assert response.json() == {'ok': True}
    assert client.get('/auth/me').status_code == 401


def test_logout_revokes_token_server_side(client, web_app):
    """O token antigo, reapresentado por outro client, é recusado (denylist)."""
    assert do_login(client).status_code == 200
    token = client.cookies.get('logos_session')
    csrf_token = client.cookies.get('logos_csrf')
    assert client.post('/auth/logout', data={'csrf_token': csrf_token}).status_code == 200

    client2 = TestClient(web_app.get('web.server'))
    response = client2.get('/auth/me', headers={'cookie': f'logos_session={token}'})
    assert response.status_code == 401


def test_login_rate_limited_returns_429(secret_key):
    app = make_web_app(
        secret_key,
        middlewares=['web.middleware.exception', 'web.middleware.auth'],
        auth_module=WebAuthModule(max_login_attempts=3, login_window_seconds=900, secure_cookies=False),
    )
    users = app.get('web.auth.users')
    asyncio.run(users.create('alice', 'senha-segura-123', scopes=['profile:read']))
    limited = TestClient(app.get('web.server'))
    csrf_token = limited.get('/auth/login').json()['csrf_token']
    codes = [
        limited.post('/auth/login', data={'username': 'alice', 'password': 'errada', 'csrf_token': csrf_token}).status_code
        for _ in range(4)
    ]
    assert codes == [401, 401, 401, 429]


def test_login_body_too_large_returns_413(client):
    big = b'username=alice&password=' + b'x' * 20000
    response = client.post('/auth/login', content=big, headers={'content-type': 'application/x-www-form-urlencoded'})
    assert response.status_code == 413
    assert 'error' in response.json()


def test_login_chunked_body_without_content_length_also_413(client):
    """Sem Content-Length (chunked), o limite é aplicado lendo no máximo max+1."""
    chunks = iter([b'username=alice&password=' + b'x' * 10000, b'y' * 10000])
    response = client.post('/auth/login', content=chunks, headers={'content-type': 'application/x-www-form-urlencoded'})
    assert response.status_code == 413


def test_rate_limit_not_reset_by_changing_user_agent(secret_key):
    """Trocar o UA entre as falhas não reseta o limite (chave = IP+username)."""
    app = make_web_app(
        secret_key,
        middlewares=['web.middleware.exception', 'web.middleware.auth'],
        auth_module=WebAuthModule(max_login_attempts=3, login_window_seconds=900, secure_cookies=False),
    )
    users = app.get('web.auth.users')
    asyncio.run(users.create('alice', 'senha-segura-123', scopes=['profile:read']))
    client = TestClient(app.get('web.server'))
    codes = []
    for i in range(4):
        csrf_token = client.get('/auth/login', headers={'User-Agent': f'ua-{i}'}).json()['csrf_token']
        response = client.post(
            '/auth/login',
            data={'username': 'alice', 'password': 'errada', 'csrf_token': csrf_token},
            headers={'User-Agent': f'ua-{i}'},
        )
        codes.append(response.status_code)
    assert codes == [401, 401, 401, 429]


def test_csrf_token_bound_to_request_fingerprint(client):
    """Token CSRF emitido para um fingerprint não valida em outro (IP/UA)."""
    form = client.get('/auth/login', headers={'User-Agent': 'navegador-a'})
    csrf_token = form.json()['csrf_token']
    response = client.post(
        '/auth/login',
        data={'username': 'alice', 'password': 'senha-segura-123', 'csrf_token': csrf_token},
        headers={'User-Agent': 'navegador-b'},
    )
    assert response.status_code == 403


def test_admin_route_forbidden_without_scope(admin_client):
    assert do_login(admin_client, 'alice', 'senha-segura-123').status_code == 200
    response = admin_client.get('/admin')
    assert response.status_code == 403
    assert response.json()['error'] == 'forbidden'


def test_admin_route_forbidden_when_anonymous(admin_client):
    response = admin_client.get('/admin')
    assert response.status_code == 403


def test_admin_route_allowed_with_wildcard_scope(admin_client):
    assert do_login(admin_client, 'root', 'senha-root-456').status_code == 200
    response = admin_client.get('/admin')
    assert response.status_code == 200
    assert response.json() == {'ok': True, 'user': 'root'}


@pytest.fixture
def required_client(secret_key):
    app = make_web_app(
        secret_key,
        middlewares=['web.middleware.exception', 'web.middleware.auth.required'],
        auth_module=WebAuthModule(login_redirect=True),
    )
    return TestClient(app.get('web.server'), follow_redirects=False)


def test_required_middleware_redirects_anonymous_get_to_login(required_client):
    response = required_client.get('/auth/me')
    assert response.status_code == 303
    assert response.headers['location'] == '/auth/login'


def test_required_middleware_keeps_login_public(required_client):
    response = required_client.get('/auth/login')
    assert response.status_code == 200
    assert 'csrf_token' in response.json()


def test_required_middleware_401_on_anonymous_post(required_client):
    response = required_client.post('/auth/logout', data={})
    assert response.status_code == 401


def test_login_next_seguro_redireciona_303(client):
    csrf = client.get('/auth/login').json()['csrf_token']
    r = client.post('/auth/login?next=/painel', follow_redirects=False,
                  data={'username': 'alice', 'password': 'senha-segura-123', 'csrf_token': csrf})
    assert r.status_code == 303
    assert r.headers['location'] == '/painel'


def test_login_next_backslash_nao_redireciona(client):
    """next=/\\evil.example não pode virar open redirect (CWE-601)."""
    csrf = client.get('/auth/login').json()['csrf_token']
    r = client.post('/auth/login?next=/\\evil.example', follow_redirects=False,
                    data={'username': 'alice', 'password': 'senha-segura-123', 'csrf_token': csrf})
    assert r.status_code == 200
    assert 'location' not in r.headers


def test_login_next_protocol_relative_nao_redireciona(client):
    csrf = client.get('/auth/login').json()['csrf_token']
    r = client.post('/auth/login?next=//evil.example', follow_redirects=False,
                    data={'username': 'alice', 'password': 'senha-segura-123', 'csrf_token': csrf})
    assert r.status_code == 200
    assert 'location' not in r.headers
