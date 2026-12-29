import asyncio

import pytest

from logos_crypto.errors import CryptoError
from logos_web_auth.errors import AuthError
from tests.conftest import make_request


async def test_authenticate_ok(app, seeded_user):
    service = app.get('web.auth.service')
    user = await service.authenticate('alice', 'senha-segura-123')
    assert user.id == seeded_user.id


async def test_authenticate_wrong_password(app, seeded_user):
    service = app.get('web.auth.service')
    with pytest.raises(AuthError, match='credenciais inválidas'):
        await service.authenticate('alice', 'senha-errada')


async def test_authenticate_unknown_user_same_error(app, seeded_user):
    """Usuário inexistente levanta o MESMO erro genérico (não vaza existência)."""
    service = app.get('web.auth.service')
    with pytest.raises(AuthError, match='credenciais inválidas'):
        await service.authenticate('ninguem', 'senha-segura-123')


async def test_authenticate_disabled_user(app, seeded_user):
    store = app.get('web.auth.user_store')
    await store.save(seeded_user.with_changes(disabled=True))
    service = app.get('web.auth.service')
    with pytest.raises(AuthError, match='desabilitado'):
        await service.authenticate('alice', 'senha-segura-123')


async def test_login_returns_session_token_and_grant(app, seeded_user):
    service = app.get('web.auth.service')
    user, token, grant = await service.login('alice', 'senha-segura-123', fingerprint='fp-1')
    assert user.id == seeded_user.id
    assert token

    grants = app.get('crypto.grants')
    payload = await grants.validate(grant, 'fp-1')
    assert payload['sub'] == user.id
    assert payload['scopes'] == ['profile:read']
    with pytest.raises(CryptoError):
        await grants.validate(grant, 'fp-de-outro-contexto')


async def test_login_wrong_password_raises(app, seeded_user):
    service = app.get('web.auth.service')
    with pytest.raises(AuthError, match='credenciais inválidas'):
        await service.login('alice', 'errada', fingerprint='fp-1')


async def test_resolve_request_without_cookie(app):
    service = app.get('web.auth.service')
    user, payload = await service.resolve_request(make_request())
    assert user is None and payload is None


async def test_resolve_request_with_valid_cookie(app, seeded_user):
    from logos_web_auth.fingerprint import request_fingerprint

    service = app.get('web.auth.service')
    request = make_request()
    fingerprint = request_fingerprint(request)
    _, token, _ = await service.login('alice', 'senha-segura-123', fingerprint=fingerprint)
    request = make_request(cookies={'logos_session': token})
    user, payload = await service.resolve_request(request)
    assert user is not None and user.id == seeded_user.id
    assert payload['sub'] == seeded_user.id


async def test_resolve_request_with_tampered_cookie_is_anonymous(app, seeded_user):
    service = app.get('web.auth.service')
    _, token, _ = await service.login('alice', 'senha-segura-123', fingerprint='')
    adulterado = token[:-4] + 'AAAA'
    user, payload = await service.resolve_request(make_request(cookies={'logos_session': adulterado}))
    assert user is None and payload is None


async def test_resolve_request_fingerprint_divergence_is_anonymous(app, seeded_user):
    from logos_web_auth.fingerprint import request_fingerprint

    service = app.get('web.auth.service')
    fingerprint = request_fingerprint(make_request(headers={'user-agent': 'navegador-a'}))
    _, token, _ = await service.login('alice', 'senha-segura-123', fingerprint=fingerprint)
    outro = make_request(cookies={'logos_session': token}, headers={'user-agent': 'navegador-b'})
    user, payload = await service.resolve_request(outro)
    assert user is None and payload is None


def test_resolve_request_is_async_safe():
    """Sanidade: o contrato é assíncrono (assinatura async def)."""
    import inspect

    from logos_web_auth.abstract import AbstractAuthService

    assert inspect.iscoroutinefunction(AbstractAuthService.resolve_request)
    assert inspect.iscoroutinefunction(AbstractAuthService.login)
