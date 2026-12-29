from __future__ import annotations

from typing import Any

from logos_web_auth.abstract import AbstractHasher
from logos_web_auth.errors import AuthError


class HasherService(AbstractHasher):
    """Resolve a CLASSE do group lazy `crypto.hasher_type:<tipo>` e a instancia.

    O hasher concreto (scrypt padrão, pbkdf2) vem do logos-crypto via CDI —
    este serviço só escolhe o tipo e delega hash/verify/needs_rehash.
    """

    def __init__(self, context: Any, hasher_type: str = 'scrypt') -> None:
        resource = f'crypto.hasher_type:{hasher_type}'
        if not context.has(resource):
            raise AuthError(
                f'tipo de hasher desconhecido: {hasher_type!r} '
                f'(o CryptoModule registra crypto.hasher_type:scrypt e :pbkdf2)'
            )
        hasher_class = context.get(resource)
        self._hasher: AbstractHasher = hasher_class() if isinstance(hasher_class, type) else hasher_class

    async def hash(self, password: str) -> str:
        return await self._hasher.hash(password)

    async def verify(self, password: str, hashed: str) -> bool:
        return await self._hasher.verify(password, hashed)

    def needs_rehash(self, hashed: str) -> bool:
        return self._hasher.needs_rehash(hashed)
