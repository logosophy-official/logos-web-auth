from __future__ import annotations

import hashlib
import time
import uuid
from typing import Any, Mapping, Tuple

from starlette.responses import Response

from logos_crypto.abstract import AbstractEphemeralTokenService
from logos_web_auth.abstract import AbstractSessionService, AbstractUser, AbstractUserStore
from logos_web_auth.errors import AuthError


def _token_digest(token: str) -> str:
    """Hash do token para a denylist: nunca guardamos o token em si."""
    return hashlib.sha256(token.encode('utf-8')).hexdigest()


class SessionService(AbstractSessionService):
    """Sessão stateless sobre o `crypto.ephemeral` do logos-crypto, com denylist
    de revogação em memória.

    O cookie carrega um token AES-256-GCM com `sub`/`scopes`/`sid` no envelope
    cifrado; quando `bind_to_fingerprint` está ligado, o AAD é o fingerprint do
    request (IP+UA), então o token só vale no contexto que o recebeu. O logout
    revoga o token (denylist de hash do token até o TTL da sessão) — a denylist
    é em memória, vale por processo; produção multi-worker exige store
    compartilhado (Redis/banco).
    """

    def __init__(self, ephemeral: AbstractEphemeralTokenService, user_store: AbstractUserStore,
                 cookie_name: str = 'logos_session', ttl: int = 8 * 3600, secure: bool = False,
                 bind_to_fingerprint: bool = True) -> None:
        self._ephemeral = ephemeral
        self._store = user_store
        self._cookie_name = cookie_name
        self._ttl = ttl
        self._secure = secure
        self._bind = bind_to_fingerprint
        self._revoked: dict[str, float] = {}

    def _aad(self, fingerprint: str) -> bytes:
        return fingerprint.encode('utf-8') if (self._bind and fingerprint) else b''

    def _purge_revoked(self, now: float) -> None:
        expired = [digest for digest, expires_at in self._revoked.items() if expires_at <= now]
        for digest in expired:
            del self._revoked[digest]

    async def create(self, user: AbstractUser, fingerprint: str = '') -> str:
        payload = {
            'sub': user.id,
            'username': user.username,
            'scopes': list(user.scopes),
            'sid': uuid.uuid4().hex,
        }
        return await self._ephemeral.issue(payload, ttl=self._ttl, aad=self._aad(fingerprint))

    async def revoke(self, token: str, fingerprint: str = '') -> None:
        """Revoga o token: valida antes (só revogamos token íntegro) e entra na
        denylist até o fim do TTL da sessão."""
        await self._ephemeral.validate(token, aad=self._aad(fingerprint))
        now = time.monotonic()
        self._purge_revoked(now)
        self._revoked[_token_digest(token)] = now + self._ttl

    def is_revoked(self, token: str) -> bool:
        now = time.monotonic()
        self._purge_revoked(now)
        return _token_digest(token) in self._revoked

    async def resolve(self, token: str, fingerprint: str = '') -> Tuple[Mapping[str, Any], AbstractUser]:
        if self.is_revoked(token):
            raise AuthError('sessão revogada')
        payload = await self._ephemeral.validate(token, aad=self._aad(fingerprint))
        user = await self._store.get_by_id(str(payload.get('sub', '')))
        if user is None:
            raise AuthError('sessão não mapeia para nenhum usuário')
        if user.disabled:
            raise AuthError('usuário da sessão está desabilitado')
        return payload, user

    def apply_cookie(self, response: Response, token: str) -> None:
        response.set_cookie(
            self._cookie_name, token,
            max_age=self._ttl, httponly=True, samesite='lax',
            secure=self._secure, path='/',
        )

    def clear_cookie(self, response: Response) -> None:
        response.delete_cookie(self._cookie_name, path='/', secure=self._secure)
