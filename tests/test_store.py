import asyncio
import json
import secrets
import sqlite3
import stat

import pytest

from logos_cdi.application import Application
from logos_crypto import CryptoModule
from logos_crypto.errors import CryptoError
from logos_web_auth import WebAuthModule
from logos_web_auth.errors import AuthError
from logos_web_auth.store import SqliteUserStore
from logos_web_auth.users import UserRecord


def make_vault(secret_key):
    app = Application(modules=[CryptoModule(secret_key=secret_key)])
    return app.get('crypto.vault')


def make_user(username='alice', scopes=('profile:read',), disabled=False):
    return UserRecord(id='u-' + secrets.token_hex(8), username=username,
                      password_hash='scrypt$x', scopes=tuple(scopes), disabled=disabled)


@pytest.fixture
def vault(secret_key):
    return make_vault(secret_key)


async def test_persiste_entre_instancias(tmp_path, vault):
    db = tmp_path / 'users.db'
    store1 = SqliteUserStore(db, vault)
    user = await store1.save(make_user())
    store1.close()

    store2 = SqliteUserStore(db, vault)  # "restart": nova conexão no mesmo arquivo
    by_name = await store2.get_by_username('alice')
    by_id = await store2.get_by_id(user.id)
    assert by_name is not None and by_name.id == user.id
    assert by_name.username == 'alice'
    assert by_name.password_hash == 'scrypt$x'
    assert list(by_name.scopes) == ['profile:read']
    assert by_id is not None and by_id.username == 'alice'
    store2.close()


async def test_username_nao_fica_em_texto_claro_no_arquivo(tmp_path, vault):
    db = tmp_path / 'users.db'
    store = SqliteUserStore(db, vault)
    await store.save(make_user('alice'))
    store.close()

    raw = db.read_bytes()
    assert b'alice' not in raw
    conn = sqlite3.connect(str(db))
    row = conn.execute('SELECT username_blind, username_record FROM users').fetchone()
    conn.close()
    assert row[0]  # blind index presente
    assert 'alice' not in row[1]  # record é envelope cifrado


async def test_dump_nao_abre_sem_a_kek(secret_key, tmp_path):
    """Banco vazado não revela username: abrir o record exige a KEK do runtime."""
    db = tmp_path / 'users.db'
    store = SqliteUserStore(db, make_vault(secret_key))
    await store.save(make_user('alice'))
    store.close()

    conn = sqlite3.connect(str(db))
    record = json.loads(conn.execute('SELECT username_record FROM users').fetchone()[0])
    conn.close()

    outro_vault = make_vault(secrets.token_bytes(32))  # outra secret → outra KEK
    with pytest.raises(CryptoError):
        await outro_vault.open('user:' + record.get('kid', ''), record)
    # e o blind index de outra chave não acha a linha
    store2 = SqliteUserStore(db, outro_vault)
    assert await store2.get_by_username('alice') is None
    store2.close()


async def test_duplicidade_de_username_rejeitada(tmp_path, vault):
    store = SqliteUserStore(tmp_path / 'users.db', vault)
    await store.save(make_user('alice'))
    with pytest.raises(AuthError, match='já existe'):
        await store.save(make_user('alice'))
    store.close()


async def test_save_e_upsert(tmp_path, vault):
    store = SqliteUserStore(tmp_path / 'users.db', vault)
    user = await store.save(make_user('alice'))
    updated = await store.save(user.with_changes(disabled=True, password_hash='scrypt$novo'))
    again = await store.get_by_id(user.id)
    assert again.disabled is True
    assert again.password_hash == 'scrypt$novo'
    assert updated.id == user.id
    store.close()


async def test_arquivo_com_permissao_0600(tmp_path, vault):
    db = tmp_path / 'users.db'
    store = SqliteUserStore(db, vault)
    store.close()
    mode = stat.S_IMODE(db.stat().st_mode)
    assert mode == 0o600


async def test_sqlite_list_all(tmp_path, vault):
    store = SqliteUserStore(tmp_path / 'users.db', vault)
    await store.save(make_user('alice', scopes=('profile:read',)))
    await store.save(make_user('bob', scopes=('admin',)))
    all_users = await store.list_all()
    assert {u.username for u in all_users} == {'alice', 'bob'}
    by_name = {u.username: u for u in all_users}
    assert list(by_name['bob'].scopes) == ['admin']
    store.close()


async def test_get_inexistente_retorna_none(tmp_path, vault):
    store = SqliteUserStore(tmp_path / 'users.db', vault)
    assert await store.get_by_username('ninguem') is None
    assert await store.get_by_id('id-x') is None
    store.close()


def test_module_com_user_store_path_registra_sqlite(secret_key, tmp_path):
    app = Application(modules=[
        CryptoModule(secret_key=secret_key),
        WebAuthModule(user_store_path=str(tmp_path / 'users.db')),
    ])
    assert isinstance(app.get('web.auth.user_store'), SqliteUserStore)


def test_module_sem_path_usa_memoria(secret_key):
    from logos_web_auth.users import MemoryUserStore

    app = Application(modules=[
        CryptoModule(secret_key=secret_key),
        WebAuthModule(),
    ])
    assert isinstance(app.get('web.auth.user_store'), MemoryUserStore)


async def test_e2e_usuarios_sobrevivem_a_restart(secret_key, tmp_path):
    """App1 cria o usuário; app2 (nova Application, mesma secret) loga com ele."""
    db = str(tmp_path / 'users.db')

    app1 = Application(modules=[
        CryptoModule(secret_key=secret_key),
        WebAuthModule(user_store_path=db),
    ])
    await app1.get('web.auth.users').create('alice', 'senha-segura-123', scopes=['profile:read'])

    app2 = Application(modules=[
        CryptoModule(secret_key=secret_key),
        WebAuthModule(user_store_path=db),
    ])
    service = app2.get('web.auth.service')
    user, token, grant = await service.login('alice', 'senha-segura-123', fingerprint='fp')
    assert user.username == 'alice'
    assert token and grant
    with pytest.raises(AuthError):
        await service.login('alice', 'senha-errada', fingerprint='fp')
