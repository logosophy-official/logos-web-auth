from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Optional, Union

from logos_crypto.abstract import AbstractVault
from logos_web_auth.abstract import AbstractOAuthIdentityStore
from logos_web_auth.errors import AuthError
from logos_web_auth.users import normalize_email

_SCHEMA = """
CREATE TABLE IF NOT EXISTS oauth_identities (
    provider TEXT NOT NULL,
    subject TEXT NOT NULL,
    user_id TEXT NOT NULL,
    email_blind TEXT NOT NULL,
    email_record TEXT NOT NULL,
    created_at REAL NOT NULL,
    PRIMARY KEY (provider, subject)
)
"""


class MemoryOAuthIdentityStore(AbstractOAuthIdentityStore):
    """Vínculos OAuth em memória: (provider, subject) -> user_id e email -> user_id."""

    def __init__(self) -> None:
        self._by_subject: dict[tuple[str, str], str] = {}
        self._by_email: dict[str, str] = {}

    async def get_user_id(self, provider: str, subject: str) -> Optional[str]:
        return self._by_subject.get((provider, subject))

    async def find_by_email(self, email: str) -> Optional[str]:
        return self._by_email.get(normalize_email(email))

    async def link(self, provider: str, subject: str, email: Optional[str], user_id: str) -> None:
        self._by_subject[(provider, subject)] = user_id
        if email:
            self._by_email[normalize_email(email)] = user_id


class SqliteOAuthIdentityStore(AbstractOAuthIdentityStore):
    """Vínculos OAuth em SQLite (mesmo arquivo do user store quando user_store_path).

    Email não fica em texto claro: blind index (HMAC via crypto.vault) para busca
    + valor cifrado (vault.seal, AAD = provider:subject, anti-swapping)."""

    def __init__(self, path: Union[str, Path], vault: AbstractVault) -> None:
        self._path = Path(path)
        self._vault = vault
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self._path), isolation_level=None)
        self._conn.execute('PRAGMA journal_mode=WAL')
        with self._lock:
            self._conn.execute(_SCHEMA)
        from logos_web_auth.store import _harden_db_file
        _harden_db_file(self._path)

    def _aad(self, provider: str, subject: str) -> bytes:
        return f'oauth:{provider}:{subject}'.encode('utf-8')

    async def get_user_id(self, provider: str, subject: str) -> Optional[str]:
        with self._lock:
            row = self._conn.execute(
                'SELECT user_id FROM oauth_identities WHERE provider = ? AND subject = ?',
                (provider, subject),
            ).fetchone()
        return row[0] if row else None

    async def find_by_email(self, email: str) -> Optional[str]:
        blind = self._vault.blind_index(normalize_email(email))
        with self._lock:
            row = self._conn.execute(
                'SELECT user_id FROM oauth_identities WHERE email_blind = ?', (blind,),
            ).fetchone()
        return row[0] if row else None

    async def link(self, provider: str, subject: str, email: Optional[str], user_id: str) -> None:
        normalized = normalize_email(email) if email else ''
        email_blind = self._vault.blind_index(normalized) if normalized else ''
        email_record = ''
        if normalized:
            sealed = await self._vault.seal(
                f'oauth:{provider}:{subject}', normalized.encode('utf-8'), aad=self._aad(provider, subject),
            )
            email_record = json.dumps(sealed)
        with self._lock:
            self._conn.execute('BEGIN IMMEDIATE')
            try:
                self._conn.execute(
                    'INSERT INTO oauth_identities (provider, subject, user_id, email_blind, email_record, created_at)'
                    ' VALUES (?, ?, ?, ?, ?, ?)'
                    ' ON CONFLICT(provider, subject) DO UPDATE SET user_id=excluded.user_id, email_blind=excluded.email_blind, email_record=excluded.email_record',
                    (provider, subject, user_id, email_blind, email_record, time.time()),
                )
                self._conn.execute('COMMIT')
            except Exception:
                self._conn.execute('ROLLBACK')
                raise

    def close(self) -> None:
        with self._lock:
            self._conn.close()
