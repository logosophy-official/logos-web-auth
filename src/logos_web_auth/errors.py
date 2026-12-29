from __future__ import annotations


class AuthError(ValueError):
    """Erro de domínio do logos-web-auth.

    Levantado em falha de autenticação (credenciais inválidas, usuário
    desabilitado, sessão inválida ou revogada), configuração inválida (tipo de
    hasher desconhecido) e dados inválidos (username duplicado, senha abaixo do
    mínimo). Nunca há fallback silencioso em autenticação.
    """


class PermissionDeniedError(AuthError):
    """Usuário autenticado (ou anônimo) não tem os escopos exigidos."""


class RateLimitError(AuthError):
    """Limite de tentativas de login excedido para a chave (fingerprint+username)."""


class RequestTooLargeError(AuthError):
    """Body do request excede o limite configurado (max_body_bytes)."""
