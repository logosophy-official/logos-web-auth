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
    with pytest.raises(AuthError, match='credenciais inválidas'):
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


async def test_login_rate_limited_after_failures(secret_key):
    from logos_cdi.application import Application
    from logos_crypto import CryptoModule
    from logos_web_auth import WebAuthModule
    from logos_web_auth.errors import RateLimitError

    app = Application(modules=[
        CryptoModule(secret_key=secret_key),
        WebAuthModule(max_login_attempts=3, login_window_seconds=900),
    ])
    users = app.get('web.auth.users')
    await users.create('alice', 'senha-segura-123')
    service = app.get('web.auth.service')
    for _ in range(3):
        with pytest.raises(AuthError, match='credenciais inválidas'):
            await service.login('alice', 'errada', fingerprint='fp')
    # estourado o limite: até a senha correta é recusada com RateLimitError
    with pytest.raises(RateLimitError, match='limite'):
        await service.login('alice', 'senha-segura-123', fingerprint='fp')


async def test_rate_limit_keyed_by_ip_not_spoofable_ua(secret_key):
    """Trocar o User-Agent (muda o fingerprint) NÃO pode resetar o rate limit:
    a chave é rate_key (IP+username), não o fingerprint."""
    from logos_cdi.application import Application
    from logos_crypto import CryptoModule
    from logos_web_auth import WebAuthModule
    from logos_web_auth.errors import RateLimitError

    app = Application(modules=[
        CryptoModule(secret_key=secret_key),
        WebAuthModule(max_login_attempts=2, login_window_seconds=900),
    ])
    users = app.get('web.auth.users')
    await users.create('alice', 'senha-segura-123')
    service = app.get('web.auth.service')
    rate_key = '1.2.3.4:alice'
    for fp in ('fp-ua-a', 'fp-ua-b'):  # fingerprint (UA) muda, IP não
        with pytest.raises(AuthError, match='credenciais inválidas'):
            await service.login('alice', 'errada', fingerprint=fp, rate_key=rate_key)
    with pytest.raises(RateLimitError, match='limite'):
        await service.login('alice', 'senha-segura-123', fingerprint='fp-ua-c', rate_key=rate_key)


async def test_successful_login_does_not_consume_window(app, seeded_user):
    """Só falhas contam: logar certo várias vezes não bloqueia a chave."""
    service = app.get('web.auth.service')
    for _ in range(6):  # mais que o limite padrão (5)
        user, token, _ = await service.login('alice', 'senha-segura-123', fingerprint='fp')
        assert user.id == seeded_user.id
        assert token


async def test_logout_revokes_session_server_side(app, seeded_user):
    from logos_web_auth.fingerprint import request_fingerprint

    service = app.get('web.auth.service')
    request = make_request()
    fingerprint = request_fingerprint(request)
    _, token, _ = await service.login('alice', 'senha-segura-123', fingerprint=fingerprint)
    req = make_request(cookies={'logos_session': token})
    user, _ = await service.resolve_request(req)
    assert user is not None and user.id == seeded_user.id

    await service.logout(req)
    user2, payload2 = await service.resolve_request(req)
    assert user2 is None and payload2 is None


async def test_logout_without_cookie_is_noop(app):
    service = app.get('web.auth.service')
    await service.logout(make_request())


def test_resolve_request_is_async_safe():
    """Sanidade: o contrato é assíncrono (assinatura async def)."""
    import inspect

    from logos_web_auth.abstract import AbstractAuthService

    assert inspect.iscoroutinefunction(AbstractAuthService.resolve_request)
    assert inspect.iscoroutinefunction(AbstractAuthService.login)


async def test_disabled_user_responde_credenciais_invalidas(app, seeded_user):
    """Usuário desabilitado não vaza por mensagem nem por timing (CWE-208)."""
    store = app.get('web.auth.user_store')
    await store.save(seeded_user.with_changes(disabled=True))
    service = app.get('web.auth.service')
    with pytest.raises(AuthError, match='credenciais inválidas'):
        await service.login('alice', 'senha-segura-123', fingerprint='fp')
