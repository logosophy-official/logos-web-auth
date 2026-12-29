from __future__ import annotations

import secrets
from typing import Any, Mapping, Optional, Tuple

from starlette.requests import Request

from logos_crypto.abstract import AbstractGrantService
from logos_crypto.errors import CryptoError
from logos_web_auth.abstract import AbstractAuthService, AbstractHasher, AbstractSessionService, AbstractUser, AbstractUserStore
from logos_web_auth.errors import AuthError
from logos_web_auth.fingerprint import Fingerprinter
from logos_web_auth.ratelimit import RateLimiter


class AuthService(AbstractAuthService):
    """Orquestra autenticação: verifica senha (tempo constante, com hash dummy
    para usuário inexistente), aplica rate limit por fingerprint+username nas
    falhas de login, emite sessão efêmera e grant com os escopos, e revoga a
    sessão no logout.

    `resolve_request` converte cookie ausente/inválido/revogado em anônimo
    (None, None): sessão inválida não deve derrubar página pública — o bloqueio
    é do `web.middleware.auth.required` ou do guard de escopos.
    """

    def __init__(self, user_store: AbstractUserStore, hasher: AbstractHasher,
                 sessions: AbstractSessionService,
                 grants: Optional[AbstractGrantService] = None,
                 cookie_name: str = 'logos_session', grant_ttl: int = 300,
                 limiter: Optional[RateLimiter] = None,
                 fingerprinter: Optional[Fingerprinter] = None) -> None:
        self._store = user_store
        self._hasher = hasher
        self._sessions = sessions
        self._grants = grants
        self._cookie_name = cookie_name
        self._grant_ttl = grant_ttl
        self._limiter = limiter
        self._fingerprinter = fingerprinter or Fingerprinter()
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

    async def login(self, username: str, password: str, fingerprint: str = '',
                    rate_key: Optional[str] = None) -> Tuple[AbstractUser, str, Optional[str]]:
        # a chave do rate limit usa o IP (não o fingerprint, que inclui o
        # User-Agent spoofável) — trocar de UA não pode resetar o limite
        key = rate_key if rate_key is not None else f'{fingerprint}:{username.lower()}'
        if self._limiter is not None:
            await self._limiter.check(key)
        try:
            user = await self.authenticate(username, password)
        except AuthError:
            # só falhas contam: login com sucesso não consome a janela
            if self._limiter is not None:
                await self._limiter.hit(key)
            raise
        token = await self._sessions.create(user, fingerprint)
        grant = None
        if self._grants is not None:
            grant = await self._grants.issue(
                {'sub': user.id, 'username': user.username, 'scopes': list(user.scopes)},
                fingerprint, ttl=self._grant_ttl,
            )
        return user, token, grant

    async def logout(self, request: Request) -> None:
        """Revoga o token da sessão no servidor (denylist) além de limpar o cookie."""
        token = request.cookies.get(self._cookie_name)
        if not token:
            return
        try:
            await self._sessions.revoke(token, self._fingerprinter.of(request))
        except (AuthError, CryptoError):
            pass  # token já inválido/expirado: nada a revogar

    async def resolve_request(self, request: Request) -> Tuple[Optional[AbstractUser], Optional[Mapping[str, Any]]]:
        token = request.cookies.get(self._cookie_name)
        if not token:
            return None, None
        try:
            payload, user = await self._sessions.resolve(token, self._fingerprinter.of(request))
        except (AuthError, CryptoError):
            return None, None
        return user, payload
