from __future__ import annotations

import hashlib
import uuid
from typing import Any, Mapping, Optional, Tuple

from starlette.responses import Response

from logos_crypto.abstract import AbstractEphemeralTokenService
from logos_web_auth.abstract import AbstractRevocationStore, AbstractSessionService, AbstractUser, AbstractUserStore
from logos_web_auth.errors import AuthError
from logos_web_auth.redis_store import InMemoryRevocationStore


def _token_digest(token: str) -> str:
    """Hash do token para a denylist: nunca guardamos o token em si."""
    return hashlib.sha256(token.encode('utf-8')).hexdigest()


class SessionService(AbstractSessionService):
    """Sessão stateless sobre o `crypto.ephemeral` do logos-crypto, com denylist
    de revogação em store dedicado (memória por processo por padrão; Redis
    compartilhado quando `revocation_store` é um RedisRevocationStore).

    O cookie carrega um token AES-256-GCM com `sub`/`scopes`/`sid` no envelope
    cifrado; quando `bind_to_fingerprint` está ligado, o AAD é o fingerprint do
    request (IP+UA), então o token só vale no contexto que o recebeu. O logout
    revoga o token (denylist de hash do token até o TTL da sessão).
    """

    def __init__(self, ephemeral: AbstractEphemeralTokenService, user_store: AbstractUserStore,
                 cookie_name: str = 'logos_session', ttl: int = 8 * 3600, secure: bool = True,
                 bind_to_fingerprint: bool = True,
                 revocation_store: Optional[AbstractRevocationStore] = None) -> None:
        self._ephemeral = ephemeral
        self._store = user_store
        self._cookie_name = cookie_name
        self._ttl = ttl
        self._secure = secure
        self._bind = bind_to_fingerprint
        self._revoked = revocation_store or InMemoryRevocationStore()

    def _aad(self, fingerprint: str) -> bytes:
        return fingerprint.encode('utf-8') if (self._bind and fingerprint) else b''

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
        await self._revoked.revoke(_token_digest(token), self._ttl)

    async def revoke_any(self, token: str) -> None:
        """Revoga o token na denylist pelo digest, sem validar AAD (CWE-613).

        O logout é bearer: quem tem o cookie pode revogar. Validar o token aqui
        não funciona quando o fingerprint do request divergiu do bound ao token
        (AES-GCM falha no AAD) — e não é necessário: a denylist guarda só o
        sha256 do token, então basta apresentar o cookie para revogar. O TTL
        da entrada é o da sessão, então a denylist não acumula lixo.
        """
        # só denylista token com cara de token (tamanho plausível): cookie falso
        # gigante não vira entrada na denylist (CWE-770)
        if token and 16 <= len(token) <= 8192:
            await self._revoked.revoke(_token_digest(token), self._ttl)

    async def is_revoked(self, token: str) -> bool:
        return await self._revoked.is_revoked(_token_digest(token))

    async def resolve(self, token: str, fingerprint: str = '') -> Tuple[Mapping[str, Any], AbstractUser]:
        if await self.is_revoked(token):
            raise AuthError('sessão revogada')
        payload = await self._ephemeral.validate(token, aad=self._aad(fingerprint))
        user = await self._store.get_by_id(str(payload.get('sub', '')))
        if user is None:
            raise AuthError('sessão não mapea para nenhum usuário')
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
