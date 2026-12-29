from __future__ import annotations

import hashlib
import ipaddress
from typing import Sequence

from starlette.requests import Request


class Fingerprinter:
    """Calcula o fingerprint canônico do request (sha256 de `ip|user-agent`).

    O IP é o do socket (`request.client.host`) — não spoofável por header. Se
    `trusted_proxies` está configurado (IPs/CIDRs do proxy reverso), um request
    vindo desses IPs usa o primeiro IP de `X-Forwarded-For`; de qualquer outro
    IP o header é ignorado. Sem proxies confiáveis, o fingerprint nunca lê
    headers — atrás de proxy não configurado ele degenera para o IP do proxy
    (e o User-Agent passa a ser o único vínculo de contexto).
    """

    def __init__(self, trusted_proxies: Sequence[str] = ()) -> None:
        self._networks = tuple(ipaddress.ip_network(p, strict=False) for p in trusted_proxies)

    def ip_of(self, request: Request) -> str:
        """IP efektivo do cliente: o do socket, ou o primeiro de X-Forwarded-For
        quando o socket é de um proxy em `trusted_proxies` (header spoofado de
        qualquer outra origem é ignorado)."""
        ip = request.client.host if request.client else ''
        if self._networks and ip:
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                addr = None
            if addr is not None and any(addr in network for network in self._networks):
                forwarded = request.headers.get('x-forwarded-for', '')
                if forwarded:
                    ip = forwarded.split(',')[0].strip()
        return ip

    def of(self, request: Request) -> str:
        user_agent = request.headers.get('user-agent', '')
        return hashlib.sha256(f'{self.ip_of(request)}|{user_agent}'.encode('utf-8')).hexdigest()


def request_fingerprint(request: Request) -> str:
    """Fingerprint sem proxies confiáveis (atalho equivalente a Fingerprinter())."""
    return Fingerprinter().of(request)
