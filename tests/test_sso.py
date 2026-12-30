import asyncio
import base64
import hashlib
import secrets
from urllib.parse import urlencode, urlparse, parse_qs

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from logos_cdi.application import Application
from logos_crypto import CryptoModule
from logos_web import WebModule
from logos_web_auth import WebAuthModule
from tests.asgi_client import AsgiClient

CLIENT = {
    'client_secret': 'sso-secret-1',
    'redirect_uris': ['https://app1.example/cb'],
    'scopes': ['openid', 'profile', 'email'],
}


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def signing_key_der():
    key = ed25519.Ed25519PrivateKey.generate()
    return key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def make_app(secret_key, **kwargs):
    kwargs.setdefault('oauth_clients', {'app1': CLIENT})
    kwargs.setdefault('secure_cookies', False)  # AsgiClient sobre http
    return Application(modules=[
        CryptoModule(secret_key=secret_key, signing_key=signing_key_der()),
        WebModule(middlewares=['web.middleware.exception', 'web.middleware.auth'], debug=True),
        WebAuthModule(**kwargs),
    ])


@pytest.fixture
def sso(secret_key):
    app = make_app(secret_key)
    asyncio.run(app.get('web.auth.users').create('alice', 'senha-segura-123', scopes=['profile:read'], email='alice@example.com'))
    return {'app': app, 'client': AsgiClient(app.get('web.server'))}


def authorize_query(**overrides):
    verifier = 'verifier-' + secrets.token_urlsafe(32)
    challenge = b64u(hashlib.sha256(verifier.encode()).digest())
    params = {
        'client_id': 'app1',
        'redirect_uri': 'https://app1.example/cb',
        'response_type': 'code',
        'scope': 'openid profile email',
        'state': 'state-123',
        'code_challenge': challenge,
        'code_challenge_method': 'S256',
        'nonce': 'nonce-1',
    }
    params.update(overrides)
    return urlencode(params), verifier


def do_login(sso, password='senha-segura-123'):
    client = sso['client']
    csrf = client.get('/auth/login').json()['csrf_token']
    response = client.post_form('/auth/login', {'username': 'alice', 'password': password, 'csrf_token': csrf})
    assert response.status_code == 200, response.text[:200]
    return client


def test_authorize_sem_sessao_redireciona_pro_login(sso):
    query, _ = authorize_query()
    response = sso['client'].get('/oauth/authorize', query=query)
    assert response.status_code == 303
    location = response.headers['location']
    assert location.startswith('/auth/login?next=')
    assert '%2Foauth%2Fauthorize' in location


def test_fluxo_sso_completo(sso):
    client = sso['client']
    query, verifier = authorize_query()

    r = client.get('/oauth/authorize', query=query)
    assert r.status_code == 303
    do_login(sso)

    r = client.get('/oauth/authorize', query=query)
    assert r.status_code == 303
    location = r.headers['location']
    assert location.startswith('https://app1.example/cb?')
    params = parse_qs(urlparse(location).query)
    code = params['code'][0]
    assert params['state'] == ['state-123']

    r = client.post_form('/oauth/token', {
        'grant_type': 'authorization_code',
        'code': code,
        'redirect_uri': 'https://app1.example/cb',
        'client_id': 'app1',
        'client_secret': 'sso-secret-1',
        'code_verifier': verifier,
    })
    assert r.status_code == 200, r.text[:300]
    tokens = r.json()
    assert tokens['token_type'] == 'Bearer'
    assert tokens['access_token']
    assert tokens['id_token']

    claims = asyncio.run(sso['app'].get('crypto.token_factory').validate('signed', tokens['id_token']))
    assert claims['sub']
    assert claims['aud'] == 'app1'
    assert claims['nonce'] == 'nonce-1'

    r = client.request('GET', '/oauth/userinfo', headers={'authorization': f'Bearer {tokens["access_token"]}'})
    assert r.status_code == 200
    info = r.json()
    assert info['sub'] == claims['sub']
    assert info['preferred_username'] == 'alice'
    assert info['email'] == 'alice@example.com'
    assert info['email_verified'] is False  # usuário local: email não verificado por provedor


def test_redirect_uri_fora_da_allowlist_400(sso):
    query, _ = authorize_query(redirect_uri='https://evil.example/cb')
    r = sso['client'].get('/oauth/authorize', query=query)
    assert r.status_code == 400
    assert r.json()['error'] == 'invalid_redirect_uri'


def test_client_desconhecido_400(sso):
    query, _ = authorize_query(client_id='app2')
    r = sso['client'].get('/oauth/authorize', query=query)
    assert r.status_code == 400


def test_scope_fora_do_permitido_400(sso):
    query, _ = authorize_query(scope='openid admin')
    r = sso['client'].get('/oauth/authorize', query=query)
    assert r.status_code == 400
    assert r.json()['error'] == 'invalid_scope'


def exchange(sso, code, verifier, secret='sso-secret-1', **extra):
    data = {
        'grant_type': 'authorization_code', 'code': code,
        'redirect_uri': 'https://app1.example/cb', 'client_id': 'app1',
        'client_secret': secret, 'code_verifier': verifier,
    }
    data.update(extra)
    return sso['client'].post_form('/oauth/token', data)


def get_code(sso):
    client = do_login(sso)
    query, verifier = authorize_query()
    r = client.get('/oauth/authorize', query=query)
    code = parse_qs(urlparse(r.headers['location']).query)['code'][0]
    return code, verifier


def test_token_secret_errado_401(sso):
    code, verifier = get_code(sso)
    r = exchange(sso, code, verifier, secret='errado')
    assert r.status_code == 401
    assert r.json()['error'] == 'invalid_client'


def test_token_code_replay_400(sso):
    code, verifier = get_code(sso)
    assert exchange(sso, code, verifier).status_code == 200
    r = exchange(sso, code, verifier)
    assert r.status_code == 400
    assert r.json()['error'] == 'invalid_grant'


def test_token_pkce_errado_400(sso):
    code, _ = get_code(sso)
    r = exchange(sso, code, 'verifier-errado')
    assert r.status_code == 400
    assert 'PKCE' in r.json().get('error_description', '')


def test_userinfo_sem_bearer_401(sso):
    r = sso['client'].get('/oauth/userinfo')
    assert r.status_code == 401


def test_userinfo_token_invalido_401(sso):
    r = sso['client'].request('GET', '/oauth/userinfo', headers={'authorization': 'Bearer token-invalido'})
    assert r.status_code == 401


def test_token_body_grande_413(sso):
    big = 'x' * 20000
    r = sso['client'].post_form('/oauth/token', {'client_id': 'app1', 'code': big})
    assert r.status_code == 413


def test_token_body_chunked_grande_413(sso):
    big = 'x' * 20000
    r = sso['client'].request('POST', '/oauth/token', body=big.encode(), chunked=True,
                              headers={'content-type': 'application/x-www-form-urlencoded'})
    assert r.status_code == 413


def test_sem_signing_key_omite_id_token(secret_key):
    app = Application(modules=[
        CryptoModule(secret_key=secret_key),  # sem signing_key
        WebModule(middlewares=['web.middleware.auth'], debug=True),
        WebAuthModule(oauth_clients={'app1': CLIENT}),
    ])
    asyncio.run(app.get('web.auth.users').create('alice', 'senha-segura-123', email='alice@example.com'))
    client = AsgiClient(app.get('web.server'))
    csrf = client.get('/auth/login').json()['csrf_token']
    client.post_form('/auth/login', {'username': 'alice', 'password': 'senha-segura-123', 'csrf_token': csrf})
    query, verifier = authorize_query()
    r = client.get('/oauth/authorize', query=query)
    code = parse_qs(urlparse(r.headers['location']).query)['code'][0]
    r = client.post_form('/oauth/token', {
        'grant_type': 'authorization_code', 'code': code, 'redirect_uri': 'https://app1.example/cb',
        'client_id': 'app1', 'client_secret': 'sso-secret-1', 'code_verifier': verifier,
    })
    assert r.status_code == 200
    body = r.json()
    assert body['access_token']
    assert 'id_token' not in body  # sem signing_key: modo access-only


def test_token_sem_redirect_uri_400(sso):
    """RFC 6749 §4.1.3: redirect_uri usado no authorize é obrigatório e idêntico na troca."""
    code, verifier = get_code(sso)
    r = sso['client'].post_form('/oauth/token', {
        'grant_type': 'authorization_code', 'code': code,
        'client_id': 'app1', 'client_secret': 'sso-secret-1', 'code_verifier': verifier,
    })
    assert r.status_code == 400
    assert r.json()['error'] == 'invalid_grant'


def test_token_redirect_uri_divergente_400(sso):
    code, verifier = get_code(sso)
    r = exchange(sso, code, verifier, redirect_uri='https://app1.example/outro')
    assert r.status_code == 400
    assert r.json()['error'] == 'invalid_grant'


def test_token_endpoint_rate_limited_429(secret_key):
    """POST /oauth/token tem rate limit por IP (CWE-307: sem brute force de secret/code)."""
    app = make_app(secret_key, max_login_attempts=2, login_window_seconds=900)
    asyncio.run(app.get('web.auth.users').create('alice', 'senha-segura-123'))
    client = AsgiClient(app.get('web.server'))
    codes = []
    for _ in range(3):
        r = client.post_form('/oauth/token', {'grant_type': 'authorization_code', 'code': 'x',
                                              'client_id': 'app1', 'client_secret': 'errado'})
        codes.append(r.status_code)
    assert codes == [401, 401, 429]


def test_userinfo_email_verified_somente_se_verificado(sso):
    """userinfo não afirma email_verified=True para email não verificado (CWE-345)."""
    client = do_login(sso)  # alice criada com email, sem vínculo OAuth verificado
    query, verifier = authorize_query()
    r = client.get('/oauth/authorize', query=query)
    code = parse_qs(urlparse(r.headers['location']).query)['code'][0]
    r = client.post_form('/oauth/token', {
        'grant_type': 'authorization_code', 'code': code, 'redirect_uri': 'https://app1.example/cb',
        'client_id': 'app1', 'client_secret': 'sso-secret-1', 'code_verifier': verifier,
    })
    access = r.json()['access_token']
    info = client.request('GET', '/oauth/userinfo', headers={'authorization': f'Bearer {access}'}).json()
    assert info['email'] == 'alice@example.com'
    assert info['email_verified'] is False  # criado local, sem vínculo verificado
