from __future__ import annotations

import secrets
from typing import Any, Mapping, Optional, Tuple

from starlette.requests import Request

from logos_crypto.abstract import AbstractGrantService
from logos_crypto.errors import CryptoError
from logos_web_auth.abstract import AbstractAuthService, AbstractHasher, AbstractRateLimiter, AbstractSessionService, AbstractUser, AbstractUserStore
from logos_web_auth.errors import AuthError
from logos_web_auth.fingerprint import Fingerprinter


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
                 limiter: Optional[AbstractRateLimiter] = None,
                 ip_limiter: Optional[AbstractRateLimiter] = None,
                 fingerprinter: Optional[Fingerprinter] = None) -> None:
        self._store = user_store
        self._hasher = hasher
        self._sessions = sessions
        self._grants = grants
        self._cookie_name = cookie_name
        self._grant_ttl = grant_ttl
        self._limiter = limiter
        self._ip_limiter = ip_limiter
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
            # mesmo trabalho de hash do ramo de credenciais inválidas: não vaza
            # por timing que o username existe (CWE-208), e a mensagem é genérica
            await self._dummy_verify(password)
            raise AuthError('credenciais inválidas')
        if not await self._hasher.verify(password, user.password_hash):
            raise AuthError('credenciais inválidas')
        if self._hasher.needs_rehash(user.password_hash):
            await self._store.save(user.with_changes(password_hash=await self._hasher.hash(password)))
        return user

    async def login(self, username: str, password: str, fingerprint: str = '',
                    rate_key: Optional[str] = None,
                    rate_ip: Optional[str] = None) -> Tuple[AbstractUser, str, Optional[str]]:
        # a chave do rate limit usa o IP (não o fingerprint, que inclui o
        # User-Agent spoofável) — trocar de UA não pode resetar o limite
        key = rate_key if rate_key is not None else f'{fingerprint}:{username.lower()}'
        reservation: Optional[str] = None
        ip_reservation: Optional[str] = None
        if self._limiter is not None:
            # reserva atômica antes do trabalho caro: concorrentes não furam o limite
            reservation = await self._limiter.attempt(key)
        if self._ip_limiter is not None and rate_ip:
            # 2º nível por IP puro (CWE-770): bound o nº de chaves ip:username
            # que um único IP pode criar variando o username no body do login
            ip_reservation = await self._ip_limiter.attempt(f'loginip:{rate_ip}')
        try:
            user = await self.authenticate(username, password)
        except AuthError:
            # só falhas contam: a reserva fica; sucesso é devolvida abaixo
            raise
        if self._limiter is not None:
            await self._limiter.release(key, reservation)
        if self._ip_limiter is not None and ip_reservation is not None:
            await self._ip_limiter.release(f'loginip:{rate_ip}', ip_reservation)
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
        if self._limiter is not None:
            # CWE-770: rate limit por IP no logout — sem isso, um flood de
            # cookies falsos encheria a denylist de revogação (8h TTL cada)
            await self._limiter.hit(f'logout:{self._fingerprinter.ip_of(request)}')
        # revoke_any: denylist pelo digest sem exigir o AAD do request — se o
        # fingerprint mudou desde o login, o revoke normal falharia no AAD e o
        # token não seria revogado mesmo assim (CWE-613). Logout é bearer.
        revoke_any = getattr(self._sessions, 'revoke_any', None)
        if revoke_any is not None:
            await revoke_any(token)
        else:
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
