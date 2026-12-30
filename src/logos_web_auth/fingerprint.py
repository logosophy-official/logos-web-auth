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

    def _is_trusted(self, ip: str) -> bool:
        """True se o IP é válido e está em `trusted_proxies`."""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in network for network in self._networks)

    def _valid_ip(self, value: str) -> bool:
        try:
            ipaddress.ip_address(value)
        except ValueError:
            return False
        return True

    def ip_of(self, request: Request) -> str:
        """IP efetivo do cliente: o do socket, ou o da ponta direita de
        X-Forwarded-For que não é proxy confiável (rightmost-untrusted) quando
        o socket é de um proxy em `trusted_proxies`.

        Cada proxy confiável faz append do IP do peer na direita, então o
        primeiro IP válido da direita que NÃO é proxy confiável é o cliente
        real; o primeiro da esquerda (leftmost) é justamente o spoofável pelo
        cliente original. Header vindo de socket não-confiável é ignorado.
        Se a lista tiver elemento malformado, não se confia nos anteriores.
        Se todos forem proxies confiáveis, vale o mais à esquerda."""
        ip = request.client.host if request.client else ''
        if self._networks and ip and self._is_trusted(ip):
            forwarded = request.headers.get('x-forwarded-for', '')
            candidates = [part.strip() for part in forwarded.split(',') if part.strip()]
            for candidate in reversed(candidates):
                if not self._valid_ip(candidate):
                    break  # malformado: não confia no resto da cadeia
                if not self._is_trusted(candidate):
                    ip = candidate  # rightmost-untrusted: o cliente real
                    break
            else:
                # todos os IPs válidos são proxies confiáveis: cliente original
                # é o mais à esquerda (convenção de append dos proxies)
                if candidates:
                    ip = candidates[0]
        return ip

    def of(self, request: Request) -> str:
        user_agent = request.headers.get('user-agent', '')
        return hashlib.sha256(f'{self.ip_of(request)}|{user_agent}'.encode('utf-8')).hexdigest()


def request_fingerprint(request: Request) -> str:
    """Fingerprint sem proxies confiáveis (atalho equivalente a Fingerprinter())."""
    return Fingerprinter().of(request)
