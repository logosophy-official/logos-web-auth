from __future__ import annotations

import re
import time
import unicodedata
import uuid
from typing import Any, Mapping, Optional, Sequence

from logos_web_auth.abstract import AbstractHasher, AbstractUser, AbstractUserService, AbstractUserStore
from logos_web_auth.errors import AuthError

# Sem '@': username nunca pode ser um email (CWE-706) — o vínculo OAuth por
# email (oauth.py) faz get_by_username(email); se username aceitasse '@', um
# atacante criaria conta local com o email da vítima e o login OAuth dela
# cairia nessa conta (pre-hijacking). Usernames derivados de email no OAuth
# usam só o local-part (sem '@').
_USERNAME_RE = re.compile(r'^[A-Za-z0-9_.-]{3,64}$')
_EMAIL_RE = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')

# Denylist mínima de senhas obviamente fracas (CWE-521): rejeitadas
# independent do length — passar no length não torna "password" aceitável.
_COMMON_PASSWORDS = frozenset({
    'password', 'password1', '12345678', '123456789', '12345678910',
    'qwertyuiop', 'abcdefgh', '111111111', '123123123', 'senha12345',
    'admin123', 'letmein123', 'iloveyou1', 'dragonball', 'brasil123',
})


def normalize_email(email: str) -> str:
    """Forma canônica de um email para busca/vínculo (CWE-178).

    NFKC + casefold: cobre não só maiúsculas, mas também dobramentos Unicode
    (ex.: U+212A KELVIN SIGN vira 'k'), que `str.lower()` sozinho não cobre e
    que colidiriam no blind index do vínculo OAuth por email.
    """
    return unicodedata.normalize('NFKC', email).casefold()


class UserRecord(AbstractUser):
    """Usuário concreto e imutável: identidade, hash da senha (scrypt/PBKDF2)
    e escopos. `public_dict()` nunca expõe o hash — é a representação segura
    para JSON. Mude estado com `with_changes(...)` (retorna outro registro)."""

    __slots__ = ('_id', '_username', '_email', '_email_verified', '_password_hash', '_scopes', '_disabled', '_created_at')

    def __init__(self, id: str, username: str, password_hash: str,
                 scopes: Sequence[str] = (), disabled: bool = False,
                 created_at: Optional[float] = None, email: Optional[str] = None,
                 email_verified: bool = False) -> None:
        self._id = id
        self._username = username
        self._email = normalize_email(email) if email else None
        self._email_verified = bool(email_verified) if email else False
        self._password_hash = password_hash
        self._scopes = tuple(scopes)
        self._disabled = disabled
        self._created_at = time.time() if created_at is None else created_at

    @property
    def id(self) -> str:
        return self._id

    @property
    def username(self) -> str:
        return self._username

    @property
    def email(self) -> Optional[str]:
        return self._email

    @property
    def email_verified(self) -> bool:
        """True só quando o email foi confirmado por um provedor externo (vínculo OAuth)."""
        return self._email_verified

    @property
    def password_hash(self) -> str:
        return self._password_hash

    @property
    def scopes(self) -> tuple[str, ...]:
        return self._scopes

    @property
    def disabled(self) -> bool:
        return self._disabled

    @property
    def created_at(self) -> float:
        return self._created_at

    def public_dict(self) -> Mapping[str, Any]:
        data = {
            'id': self._id,
            'username': self._username,
            'scopes': list(self._scopes),
            'disabled': self._disabled,
        }
        if self._email:
            data['email'] = self._email
        return data

    def with_changes(self, **changes: Any) -> 'UserRecord':
        state = {
            'id': self._id,
            'username': self._username,
            'email': self._email,
            'email_verified': self._email_verified,
            'password_hash': self._password_hash,
            'scopes': self._scopes,
            'disabled': self._disabled,
            'created_at': self._created_at,
        }
        state.update(changes)
        return UserRecord(**state)

    def __repr__(self) -> str:
        return f'UserRecord(id={self._id!r}, username={self._username!r}, scopes={list(self._scopes)!r}, disabled={self._disabled!r})'


class MemoryUserStore(AbstractUserStore):
    """Store padrão em memória (útil para testes e apps pequenas).

    Sobrescreva registrando outro recurso `web.auth.user_store` num módulo
    depois do WebAuthModule (ex.: store backed por SQLite/banco).
    """

    def __init__(self) -> None:
        self._by_username: dict[str, AbstractUser] = {}
        self._by_id: dict[str, AbstractUser] = {}

    async def get_by_username(self, username: str) -> Optional[AbstractUser]:
        return self._by_username.get(username)

    async def get_by_id(self, user_id: str) -> Optional[AbstractUser]:
        return self._by_id.get(user_id)

    async def save(self, user: AbstractUser) -> AbstractUser:
        existing = self._by_username.get(user.username)
        if existing is not None and existing.id != user.id:
            raise AuthError(f'username já existe: {user.username!r}')
        self._by_username[user.username] = user
        self._by_id[user.id] = user
        return user

    async def list_all(self) -> list[AbstractUser]:
        return list(self._by_id.values())


class UserService(AbstractUserService):
    """Criação de usuários: valida username/senha, faz o hash e persiste no store."""

    def __init__(self, store: AbstractUserStore, hasher: AbstractHasher, min_password_length: int = 8) -> None:
        self._store = store
        self._hasher = hasher
        self._min_password_length = min_password_length

    async def create(self, username: str, password: str, scopes: Sequence[str] = (),
                     email: Optional[str] = None) -> AbstractUser:
        if not _USERNAME_RE.match(username or ''):
            raise AuthError('username inválido: use 3-64 caracteres de [A-Za-z0-9_.-] (sem @)')
        if len(password) < self._min_password_length:
            raise AuthError(f'senha muito curta: mínimo de {self._min_password_length} caracteres')
        if password.casefold() in _COMMON_PASSWORDS:
            raise AuthError('senha está em lista de senhas comuns — escolha outra')
        if email and (not _EMAIL_RE.match(email) or len(email) > 254):
            raise AuthError('email inválido')
        if await self._store.get_by_username(username) is not None:
            raise AuthError(f'username já existe: {username!r}')
        user = UserRecord(
            id=uuid.uuid4().hex,
            username=username,
            password_hash=await self._hasher.hash(password),
            scopes=tuple(scopes),
            email=email,
        )
        return await self._store.save(user)
