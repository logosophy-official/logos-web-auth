from __future__ import annotations

import secrets
from typing import Any, Mapping, Optional, Tuple

from starlette.requests import Request

from logos_crypto.abstract import AbstractGrantService
from logos_crypto.errors import CryptoError
from logos_web_auth.abstract import AbstractAuthService, AbstractHasher, AbstractSessionService, AbstractUser, AbstractUserStore
from logos_web_auth.errors import AuthError
from logos_web_auth.fingerprint import request_fingerprint


class AuthService(AbstractAuthService):
    """Orquestra autenticação: verifica senha (tempo constante, com hash dummy
    para usuário inexistente), emite sessão efêmera e grant com os escopos.

    `resolve_request` converte cookie ausente/inválido em anônimo (None, None):
    sessão inválida não deve derrubar página pública — o bloqueio é do
    `web.middleware.auth.required` ou do guard de escopos.
    """

    def __init__(self, user_store: AbstractUserStore, hasher: AbstractHasher,
                 sessions: AbstractSessionService,
                 grants: Optional[AbstractGrantService] = None,
                 cookie_name: str = 'logos_session', grant_ttl: int = 300) -> None:
        self._store = user_store
        self._hasher = hasher
        self._sessions = sessions
        self._grants = grants
        self._cookie_name = cookie_name
        self._grant_ttl = grant_ttl
        self._dummy_hash: Optional[str] = None

    async def _dummy_verify(self, password: str) -> None:
        """Verify contra hash dummy cacheado: equaliza o tempo de resposta e não
        vaza a existência (ou não) do username."""
        if self._dummy_hash is None:
            self._dummy_hash = await self._hasher.hash(secrets.token_urlsafe(16))
        await self._hasher.verify(password, self._dummy_hash)

    async def authenticate(self, username: str, password: str) -> AbstractUser:
        user = await self._store.get_by_username(username)
        if user is None:
            await self._dummy_verify(password)
            raise AuthError('credenciais inválidas')
        if user.disabled:
            raise AuthError('usuário desabilitado')
        if not await self._hasher.verify(password, user.password_hash):
            raise AuthError('credenciais inválidas')
        if self._hasher.needs_rehash(user.password_hash):
            await self._store.save(user.with_changes(password_hash=await self._hasher.hash(password)))
        return user

    async def login(self, username: str, password: str, fingerprint: str = '') -> Tuple[AbstractUser, str, Optional[str]]:
        user = await self.authenticate(username, password)
        token = await self._sessions.create(user, fingerprint)
        grant = None
        if self._grants is not None:
            grant = await self._grants.issue(
                {'sub': user.id, 'username': user.username, 'scopes': list(user.scopes)},
                fingerprint, ttl=self._grant_ttl,
            )
        return user, token, grant

    async def resolve_request(self, request: Request) -> Tuple[Optional[AbstractUser], Optional[Mapping[str, Any]]]:
        token = request.cookies.get(self._cookie_name)
        if not token:
            return None, None
        try:
            payload, user = await self._sessions.resolve(token, request_fingerprint(request))
        except (AuthError, CryptoError):
            return None, None
        return user, payload
