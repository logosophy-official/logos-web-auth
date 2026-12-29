from __future__ import annotations

from typing import Optional, Sequence

from logos_web_auth.abstract import AbstractAuthorizer, AbstractUser
from logos_web_auth.errors import PermissionDeniedError

WILDCARD_SCOPE = '*'


class Authorizer(AbstractAuthorizer):
    """Autorização por escopos carregados na sessão do usuário.

    O escopo coringa '*' (superusuário) cobre qualquer pedido. A sessão carrega
    só metadados (sub, username, scopes, sid) — nunca a senha nem o hash.
    """

    async def allows(self, user: Optional[AbstractUser], scopes: Sequence[str]) -> bool:
        if user is None or user.disabled:
            return False
        if WILDCARD_SCOPE in user.scopes:
            return True
        return all(scope in user.scopes for scope in scopes)

    async def require(self, user: Optional[AbstractUser], scopes: Sequence[str]) -> AbstractUser:
        if not await self.allows(user, scopes):
            have = list(user.scopes) if user is not None else []
            raise PermissionDeniedError(
                f'escopos insuficientes: precisa de {list(scopes)}, usuário tem {have}'
            )
        return user


class Guard:
    """Recurso por request: lê `web.auth.user` do contexto do request e delega
    ao Authorizer. Registrado como `web.auth.guard` (Service, não singleton)."""

    def __init__(self, user: Optional[AbstractUser], authorizer: AbstractAuthorizer) -> None:
        self._user = user
        self._authorizer = authorizer

    @property
    def user(self) -> Optional[AbstractUser]:
        return self._user

    async def allows(self, scopes: Sequence[str]) -> bool:
        return await self._authorizer.allows(self._user, scopes)

    async def require(self, scopes: Sequence[str]) -> AbstractUser:
        return await self._authorizer.require(self._user, scopes)
