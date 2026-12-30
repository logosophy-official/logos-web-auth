import pytest
from starlette.responses import Response

from logos_crypto.errors import CryptoError
from logos_web_auth.errors import AuthError
from logos_web_auth.sessions import SessionService
from logos_web_auth.users import MemoryUserStore


async def test_create_and_resolve_roundtrip(app, seeded_user):
    sessions = app.get('web.auth.sessions')
    token = await sessions.create(seeded_user, fingerprint='fp-1')
    assert isinstance(token, str) and len(token) > 20

    payload, user = await sessions.resolve(token, fingerprint='fp-1')
    assert payload['sub'] == seeded_user.id
    assert payload['username'] == 'alice'
    assert payload['scopes'] == ['profile:read']
    assert payload['sid']
    assert user.id == seeded_user.id


async def test_wrong_fingerprint_rejected_by_aad(app, seeded_user):
    sessions = app.get('web.auth.sessions')
    token = await sessions.create(seeded_user, fingerprint='fp-1')
    with pytest.raises(CryptoError):
        await sessions.resolve(token, fingerprint='fp-outro')


async def test_fingerprint_binding_can_be_disabled(app, seeded_user):
    sessions = SessionService(
        app.get('crypto.ephemeral'), app.get('web.auth.user_store'),
        bind_to_fingerprint=False,
    )
    token = await sessions.create(seeded_user, fingerprint='fp-1')
    payload, user = await sessions.resolve(token, fingerprint='fp-totalmente-outro')
    assert user.id == seeded_user.id


async def test_expired_token_rejected(app, seeded_user):
    sessions = SessionService(
        app.get('crypto.ephemeral'), app.get('web.auth.user_store'),
        ttl=-1, bind_to_fingerprint=False,
    )
    token = await sessions.create(seeded_user)
    with pytest.raises(CryptoError, match='expirado'):
        await sessions.resolve(token)


async def test_tampered_token_rejected(app, seeded_user):
    sessions = app.get('web.auth.sessions')
    token = await sessions.create(seeded_user, fingerprint='fp-1')
    adulterado = token[:-4] + ('AAAA' if not token.endswith('AAAA') else 'BBBB')
    with pytest.raises(CryptoError):
        await sessions.resolve(adulterado, fingerprint='fp-1')


async def test_session_without_user_rejected(app, seeded_user):
    store_vazio = MemoryUserStore()
    sessions = SessionService(
        app.get('crypto.ephemeral'), store_vazio, bind_to_fingerprint=False,
    )
    token = await sessions.create(seeded_user)
    with pytest.raises(AuthError, match='mapea'):
        await sessions.resolve(token)


async def test_disabled_user_session_rejected(app, seeded_user):
    store = app.get('web.auth.user_store')
    await store.save(seeded_user.with_changes(disabled=True))
    sessions = app.get('web.auth.sessions')
    token = await sessions.create(seeded_user, fingerprint='fp-1')
    with pytest.raises(AuthError, match='desabilitado'):
        await sessions.resolve(token, fingerprint='fp-1')


async def test_revoked_session_rejected(app, seeded_user):
    sessions = app.get('web.auth.sessions')
    token = await sessions.create(seeded_user, fingerprint='fp-1')
    payload, user = await sessions.resolve(token, fingerprint='fp-1')
    assert user.id == seeded_user.id

    await sessions.revoke(token, fingerprint='fp-1')
    assert await sessions.is_revoked(token)
    with pytest.raises(AuthError, match='revogada'):
        await sessions.resolve(token, fingerprint='fp-1')


async def test_revoke_requires_valid_token(app):
    sessions = app.get('web.auth.sessions')
    with pytest.raises(CryptoError):
        await sessions.revoke('token-invalido', fingerprint='fp-1')
    assert not await sessions.is_revoked('token-invalido')


async def test_other_tokens_still_work_after_revoke(app, seeded_user):
    sessions = app.get('web.auth.sessions')
    t1 = await sessions.create(seeded_user, fingerprint='fp-1')
    t2 = await sessions.create(seeded_user, fingerprint='fp-1')
    await sessions.revoke(t1, fingerprint='fp-1')
    payload, user = await sessions.resolve(t2, fingerprint='fp-1')
    assert user.id == seeded_user.id


async def test_revoked_entry_expires_from_denylist(app, seeded_user):
    import time

    sessions = app.get('web.auth.sessions')
    token = await sessions.create(seeded_user, fingerprint='fp-1')
    await sessions.revoke(token, fingerprint='fp-1')
    assert await sessions.is_revoked(token)
    for digest in list(sessions._revoked._revoked):
        sessions._revoked._revoked[digest] = time.monotonic() - 1
    assert not await sessions.is_revoked(token)


async def test_apply_cookie_sets_httponly_and_clear_removes(app):
    sessions = app.get('web.auth.sessions')
    response = Response()
    sessions.apply_cookie(response, 'token-123')
    set_cookie = response.headers['set-cookie']
    assert 'logos_session=token-123' in set_cookie
    assert 'HttpOnly' in set_cookie
    assert 'SameSite=lax' in set_cookie.lower() or 'samesite=lax' in set_cookie.lower()

    response2 = Response()
    sessions.clear_cookie(response2)
    cleared = response2.headers['set-cookie']
    assert 'logos_session=' in cleared
    assert 'Max-Age=0' in cleared or 'max-age=0' in cleared.lower()
