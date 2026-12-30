import asyncio
import base64
import json
import re
import time
from types import SimpleNamespace

import pytest

from logos_cdi.application import Application
from logos_crypto import CryptoModule
from logos_web import WebModule
from logos_web_auth import WebAuthModule

PROVIDER = {
    'client_id': 'cid-123',
    'client_secret': 'secret-abc',
    'authorize_url': 'https://fake.example/authorize',
    'token_url': 'https://fake.example/token',
    'userinfo_url': 'https://fake.example/userinfo',
    'jwks_url': 'https://fake.example/jwks',
    'issuer': 'https://fake.example',
}


def make_app(secret_key, **kwargs):
    kwargs.setdefault('oauth_providers', {'fake': PROVIDER})
    kwargs.setdefault('secure_cookies', False)  # AsgiClient sobre http
    kwargs.setdefault('base_url', 'http://testserver')  # redirect_uri OAuth derivado do base_url, não do Host
    return Application(modules=[
        CryptoModule(secret_key=secret_key),
        WebModule(middlewares=['web.middleware.exception', 'web.middleware.auth'], debug=True),
        WebAuthModule(**kwargs),
    ])


from tests.asgi_client import AsgiClient


@pytest.fixture
def oauth_app(secret_key):
    return make_app(secret_key)


@pytest.fixture
def client(oauth_app):
    return AsgiClient(oauth_app.get('web.server'))


def fake_http(monkeypatch, token_response=None, userinfo=None, jwks=None):
    """Monkeypatcha o HTTP do oauth.py: token/userinfo/jwks falsos."""
    def fake(method, url, data=None, headers=None, timeout=10):
        if url.endswith('/token'):
            assert data and data.get('grant_type') == 'authorization_code'
            assert data.get('code_verifier'), 'PKCE: code_verifier obrigatório'
            assert data.get('client_secret') == 'secret-abc', 'client_secret só server-side'
            return token_response or {'access_token': 'at-1'}
        if url.endswith('/userinfo'):
            assert headers and headers.get('Authorization') == 'Bearer at-1'
            return userinfo or {'sub': 's-1', 'email': 'alice@example.com', 'email_verified': True}
        if url.endswith('/jwks'):
            return jwks or {'keys': []}
        raise AssertionError(f'url inesperada: {url}')

    monkeypatch.setattr('logos_web_auth.oauth._http_json', fake)


def start_flow(client, next_path=None):
    from urllib.parse import urlencode

    query = urlencode({'next': next_path}) if next_path else ''
    response = client.get('/auth/oauth/fake/login', query=query)
    assert response.status_code == 303, response.text[:200]
    location = response.headers['location']
    assert location.startswith('https://fake.example/authorize?')
    state = client.cookies.get('logos_oauth_state')
    assert state
    from urllib.parse import urlparse, parse_qs

    params = parse_qs(urlparse(location).query)
    assert params['code_challenge_method'] == ['S256']
    assert params['state'] == [state]
    assert params['client_id'] == ['cid-123']
    return state, params


def do_callback(client, state, code='code-1'):
    from urllib.parse import urlencode

    return client.get('/auth/oauth/fake/callback', query=urlencode({'code': code, 'state': state}))


def test_login_redireciona_ao_provedor_com_pkce_e_state(client):
    state, params = start_flow(client)
    assert client.cookies.get('logos_oauth_state') == state
    assert params['response_type'] == ['code']


def test_callback_sem_state_ou_divergente_401(client):
    start_flow(client)
    from urllib.parse import urlencode

    assert client.get('/auth/oauth/fake/callback', query=urlencode({'code': 'x', 'state': 'errado'})).status_code == 401
    assert client.get('/auth/oauth/fake/callback', query=urlencode({'code': 'x'})).status_code == 401


def test_provider_desconhecido_404(client):
    assert client.get('/auth/oauth/naoexiste/login').status_code == 404


def test_callback_fluxo_completo_cria_usuario_e_sessao(client, oauth_app, monkeypatch):
    fake_http(monkeypatch, userinfo={'sub': 's-1', 'email': 'alice@example.com', 'email_verified': True})
    state, _ = start_flow(client)
    response = do_callback(client, state)
    assert response.status_code == 303
    assert response.headers['location'] == '/'
    assert client.cookies.get('logos_session')

    me = client.get('/auth/me')
    assert me.status_code == 200
    assert me.json()['user']['username'] == 'alice'  # derivado do email


def test_callback_replay_do_state_401(client, monkeypatch):
    fake_http(monkeypatch)
    state, _ = start_flow(client)
    assert do_callback(client, state).status_code == 303
    assert do_callback(client, state, code='code-2').status_code == 401  # single-use


def test_callback_email_nao_verificado_sem_vinculo_401(client, monkeypatch):
    fake_http(monkeypatch, userinfo={'sub': 's-9', 'email': 'eve@example.com', 'email_verified': False})
    state, _ = start_flow(client)
    assert do_callback(client, state).status_code == 401


def test_callback_nao_vincula_por_username_email_pre_hijacking_bloqueado(client, oauth_app, monkeypatch):
    """CWE-706: username não aceita mais '@', então o vínculo por email via
    get_by_username(email) nunca encontra conta local — um atacante não
    consegue pré-registrar 'vitima@example.com' e sequestrar o login OAuth."""
    asyncio.run(oauth_app.get('web.auth.users').create('bob', 'senha-bob-123', scopes=['profile:read']))
    fake_http(monkeypatch, userinfo={'sub': 's-2', 'email': 'bob@example.com', 'email_verified': True})
    state, _ = start_flow(client)
    assert do_callback(client, state).status_code == 303
    me = client.get('/auth/me')
    assert me.json()['user']['username'] != 'bob'
    assert me.json()['user']['username'].startswith('bob')
    identities = oauth_app.get('web.auth.oauth.identities')
    assert asyncio.run(identities.get_user_id('fake', 's-2')) is not None


def test_callback_vincula_por_email_quando_ha_vinculo_previo(client, oauth_app, monkeypatch):
    """Vínculo por email verificado só ocorre via identities store (vínculo já
    existente), nunca via username local."""
    user = asyncio.run(oauth_app.get('web.auth.users').create('bob', 'senha-bob-123', scopes=['profile:read']))
    identities = oauth_app.get('web.auth.oauth.identities')
    asyncio.run(identities.link('fake', 's-9', 'bob@example.com', user.id))
    fake_http(monkeypatch, userinfo={'sub': 's-9', 'email': 'bob@example.com', 'email_verified': True})
    state, _ = start_flow(client)
    assert do_callback(client, state).status_code == 303
    me = client.get('/auth/me')
    assert me.json()['user']['username'] == 'bob'


def test_next_open_redirect_bloqueado(client, monkeypatch):
    fake_http(monkeypatch)
    state, _ = start_flow(client, next_path='https://evil.example/')
    response = do_callback(client, state)
    assert response.status_code == 303
    assert response.headers['location'] == '/'


def _make_id_token(monkeypatch, nonce, **overrides):
    from cryptography.hazmat.primitives.asymmetric import rsa, padding
    from cryptography.hazmat.primitives import hashes

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = key.public_key().public_numbers()

    def b64u(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')

    jwk = {
        'kty': 'RSA', 'kid': 'k1', 'use': 'sig', 'alg': 'RS256',
        'n': b64u(pub.n.to_bytes((pub.n.bit_length() + 7) // 8, 'big')),
        'e': b64u(pub.e.to_bytes((pub.e.bit_length() + 7) // 8, 'big')),
    }
    now = int(time.time())
    claims = {'iss': 'https://fake.example', 'aud': 'cid-123', 'sub': 's-77',
              'email': 'oidc@example.com', 'email_verified': True, 'exp': now + 300, 'nonce': nonce}
    claims.update(overrides)
    header = b64u(json.dumps({'alg': 'RS256', 'kid': 'k1'}).encode())
    payload = b64u(json.dumps(claims).encode())
    sig = key.sign(f'{header}.{payload}'.encode(), padding.PKCS1v15(), hashes.SHA256())
    return f'{header}.{payload}.{b64u(sig)}', jwk


def test_id_token_valida_assinatura_e_nonce(client, monkeypatch):
    response = client.get('/auth/oauth/fake/login')
    state = client.cookies.get('logos_oauth_state')
    from urllib.parse import urlparse, parse_qs

    nonce = parse_qs(urlparse(response.headers['location']).query)['nonce'][0]
    id_token, jwk = _make_id_token(monkeypatch, nonce)
    fake_http(monkeypatch, token_response={'id_token': id_token, 'access_token': 'at-2'}, jwks={'keys': [jwk]})
    response = do_callback(client, state)
    assert response.status_code == 303
    me = client.get('/auth/me')
    assert me.status_code == 200
    assert me.json()['user']['username'] == 'oidc'


def test_id_token_nonce_errado_401(client, monkeypatch):
    client.get('/auth/oauth/fake/login')
    state = client.cookies.get('logos_oauth_state')
    id_token, jwk = _make_id_token(monkeypatch, 'nonce-errado')
    fake_http(monkeypatch, token_response={'id_token': id_token}, jwks={'keys': [jwk]})
    assert do_callback(client, state).status_code == 401


def test_sem_client_secret_falha_explicito(secret_key, monkeypatch):
    monkeypatch.delenv('OAUTH_FAKE_CLIENT_SECRET', raising=False)
    from logos_web_auth.errors import AuthError

    cfg = {k: v for k, v in PROVIDER.items() if k != 'client_secret'}
    app = make_app(secret_key, oauth_providers={'fake': cfg})
    with pytest.raises(AuthError, match='client_secret'):
        app.get('web.auth.oauth')  # monta os providers -> valida o secret


def test_next_backslash_bloqueado_no_callback(client, monkeypatch):
    """next=/\\evil.example no fluxo OAuth cai no default '/' (CWE-601)."""
    fake_http(monkeypatch)
    state, _ = start_flow(client, next_path='/\\evil.example')
    response = do_callback(client, state)
    assert response.status_code == 303
    assert response.headers['location'] == '/'


def test_callback_vinculo_email_case_diferente_via_identities(oauth_app, monkeypatch):
    """Vínculo por email é case-fold canônico (CWE-178) via blind index do
    identities store — 'BOB@EXAMPLE.COM' encontra vínculo de 'bob@example.com'."""
    user = asyncio.run(oauth_app.get('web.auth.users').create('bob', 'senha-bob-123'))
    identities = oauth_app.get('web.auth.oauth.identities')
    asyncio.run(identities.link('fake', 's-7', 'bob@example.com', user.id))
    fake_http(monkeypatch, userinfo={'sub': 's-7', 'email': 'BOB@EXAMPLE.COM', 'email_verified': True})
    client = AsgiClient(oauth_app.get('web.server'))
    state, _ = start_flow(client)
    assert do_callback(client, state).status_code == 303
    me = client.get('/auth/me')
    assert me.json()['user']['username'] == 'bob'


def test_vinculo_por_email_verificado_marca_email_verified(oauth_app, monkeypatch):
    """Vínculo OAuth por email verificado marca o usuário como verificado (CWE-345)."""
    user = asyncio.run(oauth_app.get('web.auth.users').create('bob', 'senha-bob-123'))
    identities = oauth_app.get('web.auth.oauth.identities')
    # vínculo só por EMAIL (subject outro): o callback com sub 's-8' cai no
    # ramo find_by_email, vincula e marca email_verified
    asyncio.run(identities.link('fake', 's-outro', 'bob@example.com', user.id))
    fake_http(monkeypatch, userinfo={'sub': 's-8', 'email': 'bob@example.com', 'email_verified': True})
    client = AsgiClient(oauth_app.get('web.server'))
    state, _ = start_flow(client)
    assert do_callback(client, state).status_code == 303
    user2 = asyncio.run(oauth_app.get('web.auth.user_store').get_by_username('bob'))
    assert user2.email_verified is True
