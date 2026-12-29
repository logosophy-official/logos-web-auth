import pytest
from starlette.responses import JSONResponse

from logos_cdi.container import Container
from logos_cdi.context import Context
from logos_cdi.resources import Parameter
from logos_web_auth.middleware import AuthenticationMiddleware, RequireAuthMiddleware
from logos_web_auth.users import UserRecord
from tests.conftest import make_request


class StubNext:

    def __init__(self):
        self.seen_user = 'não chamado'
        self.seen_payload = 'não chamado'

    async def handle(self, context, request):
        self.seen_user = context.get('web.auth.user')
        self.seen_payload = context.get('web.auth.session')
        return JSONResponse({'ok': True})


class StubAuthService:

    def __init__(self, user, payload):
        self._user = user
        self._payload = payload

    async def resolve_request(self, request):
        return self._user, self._payload


def make_user():
    return UserRecord(id='u1', username='alice', password_hash='x', scopes=('profile:read',))


def make_context(next_mw):
    return Context(Container({'next': Parameter(next_mw)}))


async def test_authentication_middleware_injects_user_and_session():
    user = make_user()
    payload = {'sub': 'u1'}
    next_mw = StubNext()
    mw = AuthenticationMiddleware('next', StubAuthService(user, payload))
    response = await mw.handle(make_context(next_mw), make_request())
    assert response.status_code == 200
    assert next_mw.seen_user is user
    assert next_mw.seen_payload == payload


async def test_authentication_middleware_anonymous_injects_none():
    next_mw = StubNext()
    mw = AuthenticationMiddleware('next', StubAuthService(None, None))
    response = await mw.handle(make_context(next_mw), make_request())
    assert response.status_code == 200
    assert next_mw.seen_user is None
    assert next_mw.seen_payload is None


async def test_require_auth_returns_401_json_for_anonymous():
    next_mw = StubNext()
    mw = RequireAuthMiddleware('next', StubAuthService(None, None))
    response = await mw.handle(make_context(next_mw), make_request(method='POST'))
    assert response.status_code == 401
    assert b'authentication_required' in response.body
    assert next_mw.seen_user == 'não chamado'


async def test_require_auth_redirects_get_to_login():
    mw = RequireAuthMiddleware('next', StubAuthService(None, None), login_path='/auth/login')
    response = await mw.handle(make_context(StubNext()), make_request(method='GET', path='/admin'))
    assert response.status_code == 303
    assert response.headers['location'] == '/auth/login'


async def test_require_auth_public_paths_pass_anonymous():
    next_mw = StubNext()
    mw = RequireAuthMiddleware('next', StubAuthService(None, None), public_paths=('/auth/login',))
    response = await mw.handle(make_context(next_mw), make_request(method='POST', path='/auth/login'))
    assert response.status_code == 200
    assert next_mw.seen_user is None


async def test_require_auth_delegates_when_authenticated():
    user = make_user()
    next_mw = StubNext()
    mw = RequireAuthMiddleware('next', StubAuthService(user, {'sub': 'u1'}))
    response = await mw.handle(make_context(next_mw), make_request())
    assert response.status_code == 200
    assert next_mw.seen_user is user
