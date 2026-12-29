import pytest

from logos_web_auth.authorizer import Authorizer, Guard
from logos_web_auth.errors import PermissionDeniedError
from logos_web_auth.users import UserRecord


def user_with(scopes, disabled=False):
    return UserRecord(id='u1', username='alice', password_hash='x', scopes=tuple(scopes), disabled=disabled)


async def test_allows_matching_scope():
    authorizer = Authorizer()
    assert await authorizer.allows(user_with(['profile:read', 'admin']), ['admin'])
    assert not await authorizer.allows(user_with(['profile:read']), ['admin'])


async def test_allows_requires_all_scopes():
    authorizer = Authorizer()
    assert await authorizer.allows(user_with(['a', 'b']), ['a', 'b'])
    assert not await authorizer.allows(user_with(['a']), ['a', 'b'])


async def test_wildcard_scope_is_superuser():
    authorizer = Authorizer()
    assert await authorizer.allows(user_with(['*']), ['qualquer', 'coisa'])


async def test_anonymous_and_disabled_never_allowed():
    authorizer = Authorizer()
    assert not await authorizer.allows(None, [])
    assert not await authorizer.allows(user_with(['*'], disabled=True), ['admin'])


async def test_require_returns_user_or_raises():
    authorizer = Authorizer()
    user = user_with(['admin'])
    assert await authorizer.require(user, ['admin']) is user
    with pytest.raises(PermissionDeniedError, match='escopos insuficientes'):
        await authorizer.require(user_with(['profile:read']), ['admin'])
    with pytest.raises(PermissionDeniedError):
        await authorizer.require(None, ['admin'])


async def test_guard_reads_user_and_delegates():
    authorizer = Authorizer()
    guard = Guard(user_with(['admin']), authorizer)
    assert guard.user.username == 'alice'
    assert await guard.allows(['admin'])
    assert not await guard.allows(['root'])
    await guard.require(['admin'])
    with pytest.raises(PermissionDeniedError):
        await guard.require(['root'])

    anon = Guard(None, authorizer)
    assert anon.user is None
    assert not await anon.allows([])
