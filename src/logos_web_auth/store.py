from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Optional, Union

from logos_crypto.abstract import AbstractVault
from logos_web_auth.abstract import AbstractUser, AbstractUserStore
from logos_web_auth.errors import AuthError
from logos_web_auth.users import UserRecord

def _harden_db_file(path: Path) -> None:
    """chmod 0600 no arquivo principal e nos sidecars WAL/SHM (CWE-732):
    `PRAGMA journal_mode=WAL` cria <db>-wal e <db>-shm com a permissão padrão
    do processo — eles contêm páginas do banco (hashes, blind indexes)."""
    for candidate in (path, Path(str(path) + '-wal'), Path(str(path) + '-shm')):
        try:
            candidate.chmod(0o600)
        except OSError:
            pass  # sidecar pode não existir ainda


_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username_blind TEXT NOT NULL UNIQUE,
    username_record TEXT NOT NULL,
    email_blind TEXT NOT NULL DEFAULT '',
    email_record TEXT NOT NULL DEFAULT '',
    email_verified INTEGER NOT NULL DEFAULT 0,
    password_hash TEXT NOT NULL,
    scopes TEXT NOT NULL,
    disabled INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL
)
"""


class SqliteUserStore(AbstractUserStore):
    """Store persistente de usuários em SQLite (arquivo único, WAL, permissão 0600).

    À prova de dump de banco (filosofia do logos-crypto): o username NÃO fica em
    texto claro — guardamos o blind index (HMAC via `crypto.vault.blind_index`)
    para busca exata e o valor cifrado (`vault.seal`, AAD = id do usuário, que
    impede swapping de envelope entre linhas). A senha fica só como hash
    scrypt. Nunca pickle: desserializar pickle executa código (CWE-502).

    Escrita com `threading.Lock` + `BEGIN IMMEDIATE` (padrão de persistência
    SQLite do ecossistema logos).
    """

    def __init__(self, path: Union[str, Path], vault: AbstractVault) -> None:
        self._path = Path(path)
        self._vault = vault
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self._path), isolation_level=None)
        self._conn.execute('PRAGMA journal_mode=WAL')
        with self._lock:
            self._conn.execute(_SCHEMA)
            try:
                # migração de bancos existentes: coluna nova
                self._conn.execute('ALTER TABLE users ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 0')
            except sqlite3.OperationalError:
                pass  # coluna já existe
        _harden_db_file(self._path)

    def _credential_id(self, user_id: str) -> str:
        return f'user:{user_id}'

    def _aad(self, user_id: str) -> bytes:
        return f'user:{user_id}'.encode('utf-8')

    async def get_by_username(self, username: str) -> Optional[AbstractUser]:
        blind = self._vault.blind_index(username)
        with self._lock:
            row = self._conn.execute(
                'SELECT id, username_record, email_record, email_verified, password_hash, scopes, disabled, created_at'
                ' FROM users WHERE username_blind = ?',
                (blind,),
            ).fetchone()
        if row is None:
            return None
        return await self._row_to_user(row)

    async def get_by_id(self, user_id: str) -> Optional[AbstractUser]:
        with self._lock:
            row = self._conn.execute(
                'SELECT id, username_record, email_record, email_verified, password_hash, scopes, disabled, created_at'
                ' FROM users WHERE id = ?',
                (user_id,),
            ).fetchone()
        if row is None:
            return None
        return await self._row_to_user(row)

    async def _row_to_user(self, row) -> AbstractUser:
        user_id, record_json, email_record_json, email_verified, password_hash, scopes_json, disabled, created_at = row
        record = json.loads(record_json)
        username = (await self._vault.open(
            self._credential_id(user_id), record, aad=self._aad(user_id),
        )).decode('utf-8')
        email = None
        if email_record_json:
            email = (await self._vault.open(
                f'email:{user_id}', json.loads(email_record_json), aad=self._aad(user_id),
            )).decode('utf-8')
        return UserRecord(
            id=user_id,
            username=username,
            email=email,
            email_verified=bool(email_verified),
            password_hash=password_hash,
            scopes=tuple(json.loads(scopes_json)),
            disabled=bool(disabled),
            created_at=created_at,
        )

    async def save(self, user: AbstractUser) -> AbstractUser:
        blind = self._vault.blind_index(user.username)
        record = await self._vault.seal(
            self._credential_id(user.id), user.username.encode('utf-8'), aad=self._aad(user.id),
        )
        email_blind = self._vault.blind_index(user.email) if user.email else ''
        email_record = ''
        if user.email:
            sealed_email = await self._vault.seal(
                f'email:{user.id}', user.email.encode('utf-8'), aad=self._aad(user.id),
            )
            email_record = json.dumps(sealed_email)
        with self._lock:
            existing = self._conn.execute(
                'SELECT id FROM users WHERE username_blind = ?', (blind,),
            ).fetchone()
            if existing is not None and existing[0] != user.id:
                raise AuthError(f'username já existe: {user.username!r}')
            self._conn.execute('BEGIN IMMEDIATE')
            try:
                self._conn.execute(
                    'INSERT INTO users (id, username_blind, username_record, email_blind, email_record, email_verified, password_hash, scopes, disabled, created_at)'
                    ' VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
                    ' ON CONFLICT(id) DO UPDATE SET'
                    ' username_blind=excluded.username_blind, username_record=excluded.username_record,'
                    ' email_blind=excluded.email_blind, email_record=excluded.email_record, email_verified=excluded.email_verified,'
                    ' password_hash=excluded.password_hash, scopes=excluded.scopes,'
                    ' disabled=excluded.disabled, created_at=excluded.created_at',
                    (
                        user.id, blind, json.dumps(record), email_blind, email_record, int(user.email_verified), user.password_hash,
                        json.dumps(list(user.scopes)), int(user.disabled), user.created_at,
                    ),
                )
                self._conn.execute('COMMIT')
            except Exception:
                self._conn.execute('ROLLBACK')
                raise
        return user

    async def list_all(self) -> list[AbstractUser]:
        with self._lock:
            rows = self._conn.execute(
                'SELECT id, username_record, email_record, email_verified, password_hash, scopes, disabled, created_at FROM users'
            ).fetchall()
        return [await self._row_to_user(row) for row in rows]

    def close(self) -> None:
        with self._lock:
            self._conn.close()
