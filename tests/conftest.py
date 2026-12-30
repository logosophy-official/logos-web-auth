import secrets
import sys

import pytest


@pytest.fixture(autouse=True)
def clean_argv(monkeypatch):
    monkeypatch.setattr(sys, 'argv', ['logos'])


@pytest.fixture
def secret_key():
    return secrets.token_bytes(32)


@pytest.fixture
def app(secret_key):
    from logos_cdi.application import Application
    from logos_crypto import CryptoModule
    from logos_web_auth import WebAuthModule

    return Application(modules=[CryptoModule(secret_key=secret_key), WebAuthModule()])


@pytest.fixture
async def seeded_user(app):
    users = app.get('web.auth.users')
    return await users.create('alice', 'senha-segura-123', scopes=['profile:read'])


@pytest.fixture
def web_app(secret_key):
    from logos_cdi.application import Application
    from logos_crypto import CryptoModule
    from logos_web import WebModule
    from logos_web_auth import WebAuthModule

    return Application(modules=[
        CryptoModule(secret_key=secret_key),
        WebModule(middlewares=['web.middleware.exception', 'web.middleware.auth'], debug=True),
        WebAuthModule(secure_cookies=False),  # TestClient roda sobre http://testserver
    ])


def make_request(cookies=None, headers=None, method='GET', path='/', client=None):
    from starlette.requests import Request

    raw_headers = []
    for name, value in (cookies or {}).items():
        raw_headers.append((b'cookie', f'{name}={value}'.encode('latin-1')))
    for name, value in (headers or {}).items():
        raw_headers.append((name.lower().encode('latin-1'), value.encode('latin-1')))
    scope = {
        'type': 'http',
        'method': method,
        'path': path,
        'headers': raw_headers,
        'query_string': b'',
    }
    if client is not None:
        scope['client'] = client
    return Request(scope)
