import logging
import os

from logos_cdi.application import Application
from logos_cli import CLIModule
from logos_crypto import CryptoModule
from logos_web import WebModule
from logos_web_auth import WebAuthModule

logging.basicConfig(
    level=os.environ.get('LOG_LEVEL', 'INFO').upper(),
    format='%(asctime)s %(levelname)s %(name)s: %(message)s',
)


def _secret_key() -> bytes:
    """LOGOS_SECRET_KEY (hex, 32 bytes) — obrigatório.

    Fail-closed (CWE-1188): sem a env, um secret aleatório por processo
    invalidaria sessões/denylist a cada restart e divergiria entre workers;
    o servidor não sobe em vez de operar com chave efêmera.
    """
    raw = os.environ.get('LOGOS_SECRET_KEY')
    if not raw:
        raise RuntimeError(
            'LOGOS_SECRET_KEY não definido (hex de 32 bytes, ex.: '
            "python -c \"import secrets; print(secrets.token_hex(32))\")"
        )
    try:
        key = bytes.fromhex(raw)
    except ValueError:
        raise RuntimeError('LOGOS_SECRET_KEY inválido: esperado hex de 32 bytes') from None
    if len(key) != 32:
        raise RuntimeError('LOGOS_SECRET_KEY deve ter 32 bytes (64 hex)')
    return key


_debug_requested = os.environ.get('LOGOS_DEBUG', 'False') == 'True'
if _debug_requested and os.environ.get('LOGOS_ENV', '').lower() == 'production':
    # fail-closed (CWE-489): debug nunca sobe em produção, mesmo com a env setada
    raise RuntimeError(
        'LOGOS_DEBUG=True é incompatível com LOGOS_ENV=production — '
        'debug expõe stack traces e detalhes internos nas respostas de erro'
    )

app = Application(
    modules=[
        CLIModule(),
        CryptoModule(secret_key=_secret_key()),
        WebModule(
            middlewares=[
                'web.middleware.exception',
                'web.middleware.logging',
                'web.middleware.auth',
            ],
            debug=_debug_requested,
        ),
        WebAuthModule(),
    ]
)
