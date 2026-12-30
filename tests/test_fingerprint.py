import hashlib

from logos_web_auth.fingerprint import Fingerprinter, request_fingerprint
from tests.conftest import make_request


def fp(ip, ua):
    return hashlib.sha256(f'{ip}|{ua}'.encode('utf-8')).hexdigest()


def test_uses_socket_ip_and_ignores_xff_without_trusted_proxy():
    fpter = Fingerprinter()
    req = make_request(headers={'user-agent': 'UA', 'x-forwarded-for': '9.9.9.9'}, client=('1.2.3.4', 5000))
    assert fpter.of(req) == fp('1.2.3.4', 'UA')


def test_trusted_proxy_uses_first_x_forwarded_for():
    fpter = Fingerprinter(trusted_proxies=['10.0.0.0/8'])
    req = make_request(
        headers={'user-agent': 'UA', 'x-forwarded-for': '1.2.3.4, 10.0.0.1'},
        client=('10.0.0.1', 5000),
    )
    assert fpter.of(req) == fp('1.2.3.4', 'UA')


def test_untrusted_source_ignores_spoofed_xff():
    fpter = Fingerprinter(trusted_proxies=['10.0.0.0/8'])
    req = make_request(headers={'user-agent': 'UA', 'x-forwarded-for': '9.9.9.9'}, client=('8.8.8.8', 5000))
    assert fpter.of(req) == fp('8.8.8.8', 'UA')


def test_no_client_uses_empty_ip():
    req = make_request(headers={'user-agent': 'UA'})
    assert Fingerprinter().of(req) == fp('', 'UA')


def test_request_fingerprint_alias_matches_default_fingerprinter():
    req = make_request(headers={'user-agent': 'UA'}, client=('1.1.1.1', 1))
    assert request_fingerprint(req) == Fingerprinter().of(req)


async def test_module_trusted_proxies_reach_the_fingerprinter(secret_key):
    from logos_cdi.application import Application
    from logos_crypto import CryptoModule
    from logos_web_auth import WebAuthModule

    app = Application(modules=[
        CryptoModule(secret_key=secret_key),
        WebAuthModule(trusted_proxies=['192.168.0.0/16']),
    ])
    fingerprinter = app.get('web.auth.fingerprinter')
    assert isinstance(fingerprinter, Fingerprinter)
    req = make_request(
        headers={'user-agent': 'UA', 'x-forwarded-for': '5.6.7.8'},
        client=('192.168.1.10', 1),
    )
    assert fingerprinter.of(req) == fp('5.6.7.8', 'UA')


def test_trusted_proxy_ignores_spoofed_leftmost_xff():
    """O leftmost de XFF é spoofável pelo cliente original; vale o rightmost-untrusted."""
    fpter = Fingerprinter(trusted_proxies=['10.0.0.0/8'])
    req = make_request(
        headers={'user-agent': 'UA', 'x-forwarded-for': '9.9.9.9, 1.2.3.4'},
        client=('10.0.0.1', 5000),
    )
    assert fpter.of(req) == fp('1.2.3.4', 'UA')


def test_trusted_proxy_chain_walks_right_to_left():
    """Cadeia de proxies confiáveis: descarta da direita até achar o cliente."""
    fpter = Fingerprinter(trusted_proxies=['10.0.0.0/8'])
    req = make_request(
        headers={'user-agent': 'UA', 'x-forwarded-for': '9.9.9.9, 1.2.3.4, 10.0.0.1, 10.0.0.2'},
        client=('10.0.0.2', 5000),
    )
    assert fpter.of(req) == fp('1.2.3.4', 'UA')


def test_malformed_xff_entry_not_trusted():
    """Elemento malformado na cadeia: não confia nos anteriores (usa o socket)."""
    fpter = Fingerprinter(trusted_proxies=['10.0.0.0/8'])
    req = make_request(
        headers={'user-agent': 'UA', 'x-forwarded-for': '9.9.9.9, garbage'},
        client=('10.0.0.1', 5000),
    )
    assert fpter.of(req) == fp('10.0.0.1', 'UA')
