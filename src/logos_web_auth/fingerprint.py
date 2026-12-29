from __future__ import annotations

import hashlib

from starlette.requests import Request


def request_fingerprint(request: Request) -> str:
    """Fingerprint canônico do contexto do request (sha256 de `ip|user-agent`).

    Usado como AAD do token de sessão e do grant: um token roubado e reapresentado
    de outro contexto (outro IP/UA) é rejeitado pelo AES-256-GCM — a sessão não é
    um bearer token puro.
    """
    ip = request.client.host if request.client else ''
    user_agent = request.headers.get('user-agent', '')
    return hashlib.sha256(f'{ip}|{user_agent}'.encode('utf-8')).hexdigest()
