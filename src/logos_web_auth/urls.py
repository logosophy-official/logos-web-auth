from __future__ import annotations

from typing import Optional


def safe_redirect_path(value: Optional[str], default: str = '/') -> str:
    """Path relativo seguro para redirect (anti open redirect, CWE-601).

    Aceita só valores que começam com '/' e cujo segundo caractere não é
    '/' nem '\\' — browsers normalizam '\\' para '/' em URLs, então
    '/\\evil.com' (ou '/%5Cevil.com', decodificado pelos query_params)
    viraria '//evil.com' e redirecionaria para domínio externo. Caracteres
    de controle (tab/CR/LF etc.) também são rejeitados, pois podem enganar
    parsers de URL. Qualquer outra coisa cai no `default`.
    """
    if not value or not value.startswith('/') or len(value) < 2:
        return default
    if value[1] in ('/', '\\'):
        return default
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        return default
    return value
