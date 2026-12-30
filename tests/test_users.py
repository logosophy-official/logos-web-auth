import pytest

from logos_web_auth.errors import AuthError
from logos_web_auth.users import MemoryUserStore, UserRecord


async def test_create_user_hashes_password_with_scrypt(app, seeded_user):
    assert isinstance(seeded_user, UserRecord)
    assert seeded_user.username == 'alice'
    assert seeded_user.password_hash.startswith('scrypt$')
    assert list(seeded_user.scopes) == ['profile:read']
    assert not seeded_user.disabled

    hasher = app.get('web.auth.hasher')
    assert await hasher.verify('senha-segura-123', seeded_user.password_hash)
    assert not await hasher.verify('senha-errada', seeded_user.password_hash)


async def test_public_dict_never_exposes_password_hash(seeded_user):
    data = seeded_user.public_dict()
    assert 'password_hash' not in data
    assert data == {
        'id': seeded_user.id,
        'username': 'alice',
        'scopes': ['profile:read'],
        'disabled': False,
    }


async def test_create_short_password_rejected(app):
    users = app.get('web.auth.users')
    with pytest.raises(AuthError, match='senha muito curta'):
        await users.create('bob', 'curta', scopes=[])


async def test_create_invalid_username_rejected(app):
    users = app.get('web.auth.users')
    with pytest.raises(AuthError, match='username inválido'):
        await users.create('ab', 'senha-segura-123')
    with pytest.raises(AuthError, match='username inválido'):
        await users.create('com espaço', 'senha-segura-123')


async def test_duplicate_username_rejected(app, seeded_user):
    users = app.get('web.auth.users')
    with pytest.raises(AuthError, match='já existe'):
        await users.create('alice', 'outra-senha-456')


async def test_store_get_by_username_and_id(app, seeded_user):
    store = app.get('web.auth.user_store')
    assert (await store.get_by_username('alice')).id == seeded_user.id
    assert (await store.get_by_id(seeded_user.id)).username == 'alice'
    assert await store.get_by_username('ninguem') is None
    assert await store.get_by_id('id-inexistente') is None


async def test_save_is_upsert(app, seeded_user):
    store = app.get('web.auth.user_store')
    updated = await store.save(seeded_user.with_changes(password_hash='scrypt$novo'))
    assert (await store.get_by_id(seeded_user.id)).password_hash == 'scrypt$novo'
    assert updated.id == seeded_user.id


async def test_store_rejects_username_of_another_user(app, seeded_user):
    from dataclasses import replace

    store = app.get('web.auth.user_store')
    outro = UserRecord(id='outro-id', username='alice', password_hash='x')
    with pytest.raises(AuthError, match='já existe'):
        await store.save(outro)


async def test_memory_store_list_all(app, seeded_user):
    users = app.get('web.auth.users')
    await users.create('bob', 'senha-segura-456', scopes=['admin'])
    store = app.get('web.auth.user_store')
    all_users = await store.list_all()
    assert {u.username for u in all_users} == {'alice', 'bob'}


async def test_memory_store_isolated_instances():
    a = MemoryUserStore()
    b = MemoryUserStore()
    user = UserRecord(id='u1', username='alice', password_hash='x')
    await a.save(user)
    assert await b.get_by_username('alice') is None


def test_normalize_email_casefold_nfkc():
    from logos_web_auth.users import normalize_email

    assert normalize_email('User@Example.COM') == 'user@example.com'
    assert normalize_email('K@example.com') == 'k@example.com'  # U+212A KELVIN SIGN -> k
    assert normalize_email('ﬁ@example.com') == 'fi@example.com'  # ligature U+FB01 -> fi


async def test_email_guardado_normalizado(app):
    users = app.get('web.auth.users')
    user = await users.create('carol', 'senha-segura-123', email='Carol@Example.COM')
    assert user.email == 'carol@example.com'


async def test_email_verified_default_false(app):
    users = app.get('web.auth.users')
    user = await users.create('dave', 'senha-segura-123', email='dave@example.com')
    assert user.email_verified is False  # criação local não verifica email
