import logging
import os
import secrets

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
    """LOGOS_SECRET_KEY (hex) em produção; em dev local gera um aleatório e avisa."""
    raw = os.environ.get('LOGOS_SECRET_KEY')
    if raw:
        return bytes.fromhex(raw)
    logging.getLogger('logos_web_auth.main').warning(
        'LOGOS_SECRET_KEY não definido: usando secret aleatório (só dev local)'
    )
    return secrets.token_bytes(32)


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
            debug=os.environ.get('LOGOS_DEBUG', 'False') == 'True',
        ),
        WebAuthModule(),
    ]
)
