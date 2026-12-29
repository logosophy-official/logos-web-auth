from __future__ import annotations

import uuid
from typing import Any, Mapping, Optional, Tuple

from starlette.responses import Response

from logos_crypto.abstract import AbstractEphemeralTokenService
from logos_web_auth.abstract import AbstractSessionService, AbstractUser, AbstractUserStore
from logos_web_auth.errors import AuthError


class SessionService(AbstractSessionService):
    """Sessão stateless sobre o `crypto.ephemeral` do logos-crypto.

    O cookie carrega um token AES-256-GCM com `sub`/`scopes`/`sid` no envelope
    cifrado; quando `bind_to_fingerprint` está ligado, o AAD é o fingerprint do
    request (IP+UA), então o token só vale no contexto que o recebeu. A segurança
    vem do TTL curto, não de one-time-use — revogação imediata por denylist de
    `jti` é extensão store-backed (futuro logos-security).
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

    async def resolve(self, token: str, fingerprint: str = '') -> Tuple[Mapping[str, Any], AbstractUser]:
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
