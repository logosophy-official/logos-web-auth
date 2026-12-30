from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Awaitable, Mapping, Optional, Sequence, Tuple

from starlette.requests import Request
from starlette.responses import Response


class AbstractUser(ABC):
    """Contrato de um usuário do sistema: identidade + hash da senha + escopos."""

    @property
    @abstractmethod
    def id(self) -> str: ...

    @property
    @abstractmethod
    def username(self) -> str: ...

    @property
    @abstractmethod
    def email(self) -> Optional[str]:
        """Email verificado (se houver) — usado no userinfo do SSO."""

    @property
    @abstractmethod
    def password_hash(self) -> str: ...

    @property
    @abstractmethod
    def scopes(self) -> Sequence[str]: ...

    @property
    @abstractmethod
    def disabled(self) -> bool: ...

    @abstractmethod
    def public_dict(self) -> Mapping[str, Any]:
        """Representação sem o hash da senha (segura para serializar em JSON)."""


class AbstractUserStore(ABC):
    """Contrato do repositório de usuários: busca por username/id e upsert."""

    @abstractmethod
    async def get_by_username(self, username: str) -> Awaitable[Optional[AbstractUser]]: ...

    @abstractmethod
    async def get_by_id(self, user_id: str) -> Awaitable[Optional[AbstractUser]]: ...

    @abstractmethod
    async def save(self, user: AbstractUser) -> Awaitable[AbstractUser]:
        """Upsert: cria ou atualiza (ex.: rehash de senha)."""

    @abstractmethod
    async def list_all(self) -> Awaitable[Sequence[AbstractUser]]:
        """Lista todos os usuários (para auditoria/comandos, ex.: logos auth:scopes)."""


class AbstractUserService(ABC):
    """Contrato do serviço de usuários: criação com hash de senha."""

    @abstractmethod
    async def create(self, username: str, password: str, scopes: Sequence[str] = ()) -> Awaitable[AbstractUser]: ...


class AbstractHasher(ABC):
    """Espelha o contrato do hasher do logos-crypto (hash/verify/needs_rehash)."""

    @abstractmethod
    async def hash(self, password: str) -> Awaitable[str]: ...

    @abstractmethod
    async def verify(self, password: str, hashed: str) -> Awaitable[bool]: ...

    @abstractmethod
    def needs_rehash(self, hashed: str) -> bool: ...


class AbstractSessionService(ABC):
    """Contrato de sessão stateless: token efêmero + cookie + AAD de fingerprint."""

    @abstractmethod
    async def create(self, user: AbstractUser, fingerprint: str = '') -> Awaitable[str]:
        """Emite o token de sessão (cookie) para o usuário."""

    @abstractmethod
    async def resolve(self, token: str, fingerprint: str = '') -> Awaitable[Tuple[Mapping[str, Any], AbstractUser]]:
        """Valida o token e devolve (payload, usuário); levanta AuthError/CryptoError se inválido ou revogado."""

    @abstractmethod
    async def revoke(self, token: str, fingerprint: str = '') -> Awaitable[None]:
        """Revoga o token (denylist) até o fim do TTL; logout chama isso."""

    @abstractmethod
    def apply_cookie(self, response: Response, token: str) -> None: ...

    @abstractmethod
    def clear_cookie(self, response: Response) -> None: ...


class AbstractAuthService(ABC):
    """Contrato do serviço de autenticação: authenticate/login/resolve_request."""

    @abstractmethod
    async def authenticate(self, username: str, password: str) -> Awaitable[AbstractUser]:
        """Verifica credenciais; levanta AuthError('credenciais inválidas') em falha."""

    @abstractmethod
    async def login(self, username: str, password: str, fingerprint: str = '', rate_key: Optional[str] = None) -> Awaitable[Tuple[AbstractUser, str, Optional[str]]]:
        """Autentica e emite (usuário, token de sessão, grant efêmero opcional).
        `rate_key` é a chave do rate limit (IP+username); se None, usa o fingerprint."""

    @abstractmethod
    async def resolve_request(self, request: Request) -> Awaitable[Tuple[Optional[AbstractUser], Optional[Mapping[str, Any]]]]:
        """Resolve o usuário do request a partir do cookie; (None, None) se anônimo."""

    @abstractmethod
    async def logout(self, request: Request) -> Awaitable[None]:
        """Revoga a sessão do cookie no servidor (denylist) — logout real, não só limpar cookie."""


class AbstractOAuthIdentityStore(ABC):
    """Contrato do store de vínculos OAuth: (provider, subject) -> user_id e
    email -> user_id (para vincular conta existente por email verificado)."""

    @abstractmethod
    async def get_user_id(self, provider: str, subject: str) -> Awaitable[Optional[str]]: ...

    @abstractmethod
    async def find_by_email(self, email: str) -> Awaitable[Optional[str]]: ...

    @abstractmethod
    async def link(self, provider: str, subject: str, email: Optional[str], user_id: str) -> Awaitable[None]: ...


class AbstractAuthorizer(ABC):
    """Contrato de autorização por escopos: allows/require. Hierarquia por '.':
    escopo pai cobre filho ('admin' cobre 'admin.catalog'); '*' é coringa."""

    @abstractmethod
    async def allows(self, user: Optional[AbstractUser], scopes: Sequence[str]) -> Awaitable[bool]: ...

    @abstractmethod
    async def require(self, user: Optional[AbstractUser], scopes: Sequence[str]) -> Awaitable[AbstractUser]:
        """Devolve o usuário se autorizado; levanta PermissionDeniedError caso contrário."""
