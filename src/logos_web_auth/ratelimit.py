from __future__ import annotations

import time
import uuid
from typing import Mapping

from logos_web_auth.abstract import AbstractRateLimiter
from logos_web_auth.errors import RateLimitError


class RateLimiter(AbstractRateLimiter):
    """Janela deslizante em memória por chave (ex.: `ip:username`).

    `attempt` registra a tentativa (reserva) e devolve o id da reserva;
    levanta quando o limite estoura. `release(key, reservation)` devolve a
    reserva de uma tentativa que deu certo (login com sucesso não consome a
    janela). `check`/`hit` (só-falhas) continuam disponíveis, mas o fluxo de
    login usa attempt/release: sem nenhum await interno, attempt é atômico no
    event loop single-threaded, então requisições concorrentes não furam o
    limite (CWE-362).

    As chaves expiram sozinhas: a cada janela, um purge varre as entradas
    expiradas, então o dict não cresce sem limite com chaves controladas por
    atacante (CWE-770). Em produção multi-worker, use `redis_url` no
    WebAuthModule para um RedisRateLimiter compartilhado — a janela em memória
    vale por processo.
    """

    _MAX_KEYS = 10_000  # teto de chaves vivas: dispara purge mesmo dentro da janela
    _MAX_BUCKET = 1_000  # teto de stamps por chave dentro da janela (CWE-400: bucket não cresce sem limite)

    def __init__(self, max_attempts: int = 5, window_seconds: float = 900) -> None:
        if max_attempts < 1 or window_seconds <= 0:
            raise RateLimitError('max_attempts deve ser >= 1 e window_seconds > 0')
        self._max_attempts = max_attempts
        self._window_seconds = window_seconds
        self._hits: dict[str, list[tuple[float, str]]] = {}
        self._last_purge = time.monotonic()

    def _purge_all(self, now: float) -> None:
        """Remove todas as chaves cuja janela já expirou (limita a memória)."""
        expired = [
            key for key, stamps in self._hits.items()
            if not any(now - ts < self._window_seconds for ts, _ in stamps)
        ]
        for key in expired:
            del self._hits[key]
        self._last_purge = now

    def _bucket(self, key: str, now: float) -> list[tuple[float, str]]:
        # purge por tempo (janela) e por tamanho (teto de chaves atacante-controladas)
        if now - self._last_purge >= self._window_seconds or len(self._hits) >= self._MAX_KEYS:
            self._purge_all(now)
        existing = key in self._hits
        bucket = [(ts, res) for ts, res in self._hits.get(key, []) if now - ts < self._window_seconds]
        if not existing and len(self._hits) >= self._MAX_KEYS:
            # teto duro (CWE-770): todas as _MAX_KEYS chaves vivas dentro da janela e
            # esta chave é nova — recusar (fail-closed) em vez de crescer sem limite
            raise RateLimitError('limite global de chaves de rate limit atingido; tente de novo em alguns segundos')
        if len(bucket) >= self._MAX_BUCKET:
            # teto por chave: descarta os stamps mais antigos (janela continua válida)
            del bucket[:len(bucket) - self._MAX_BUCKET + 1]
        self._hits[key] = bucket  # sempre mantém: o caller faz append nesta lista
        return bucket

    async def check(self, key: str) -> None:
        """Levanta RateLimitError se a chave já está no limite da janela."""
        if len(self._bucket(key, time.monotonic())) >= self._max_attempts:
            raise RateLimitError(
                f'limite de {self._max_attempts} tentativas em {self._window_seconds}s excedido'
            )

    async def hit(self, key: str) -> None:
        """Registra uma tentativa; levanta RateLimitError ao estourar o limite."""
        now = time.monotonic()
        bucket = self._bucket(key, now)
        bucket.append((now, uuid.uuid4().hex))
        if len(bucket) > self._max_attempts:
            raise RateLimitError(
                f'limite de {self._max_attempts} tentativas em {self._window_seconds}s excedido'
            )

    async def attempt(self, key: str) -> str:
        """Reserva uma tentativa e levanta se o limite já estourou.

        Sem awaits internos: atômico no event loop single-threaded, então N
        requisições concorrentes não passam do limite de uma vez (CWE-362).
        A reserva só é gravada se passar no limite — tentativas rejeitadas não
        inflam o bucket (CWE-400). Devolve o id da reserva para `release`.
        Chame antes do trabalho caro; em sucesso, chame `release(key, reservation)`.
        """
        now = time.monotonic()
        bucket = self._bucket(key, now)
        if len(bucket) >= self._max_attempts:
            raise RateLimitError(
                f'limite de {self._max_attempts} tentativas em {self._window_seconds}s excedido'
            )
        reservation = uuid.uuid4().hex
        bucket.append((now, reservation))
        return reservation

    async def release(self, key: str, reservation: str | None = None) -> None:
        """Devolve a reserva de uma tentativa que deu certo (não consome a janela).

        Se `reservation` for informado, remove exatamente aquele membro; senão,
        remove o mais recente.
        """
        bucket = self._hits.get(key)
        if not bucket:
            return
        if reservation is not None:
            for i in range(len(bucket) - 1, -1, -1):
                if bucket[i][1] == reservation:
                    bucket.pop(i)
                    break
        else:
            bucket.pop()
        if not bucket:
            self._hits.pop(key, None)

    def _live(self, key: str, now: float) -> list[tuple[float, str]]:
        """Stamps válidos da chave sem gravar nada no dict (leitura pura)."""
        return [(ts, res) for ts, res in self._hits.get(key, []) if now - ts < self._window_seconds]

    async def remaining(self, key: str) -> int:
        """Tentativas restantes na janela (para testes e headers informativos)."""
        return max(0, self._max_attempts - len(self._live(key, time.monotonic())))

    async def snapshot(self) -> Mapping[str, int]:
        now = time.monotonic()
        return {key: len(self._live(key, now)) for key in list(self._hits)}
