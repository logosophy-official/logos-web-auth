from __future__ import annotations

import time
from typing import Mapping

from logos_web_auth.errors import RateLimitError


class RateLimiter:
    """Janela deslizante em memória por chave (ex.: `fingerprint:username`).

    `check` bloqueia sem registrar (a tentativa corrente não conta); `hit`
    registra uma falha e levanta quando o limite estoura. Sem awaits internos:
    num event loop single-threaded a sequência check/hit é atômica por chave.
    Em produção multi-worker, trocar por store compartilhado (Redis/banco) —
    a janela em memória vale por processo.
    """

    def __init__(self, max_attempts: int = 5, window_seconds: float = 900) -> None:
        if max_attempts < 1 or window_seconds <= 0:
            raise RateLimitError('max_attempts deve ser >= 1 e window_seconds > 0')
        self._max_attempts = max_attempts
        self._window_seconds = window_seconds
        self._hits: dict[str, list[float]] = {}

    def _bucket(self, key: str, now: float) -> list[float]:
        bucket = [ts for ts in self._hits.get(key, []) if now - ts < self._window_seconds]
        self._hits[key] = bucket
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
        bucket.append(now)
        if len(bucket) > self._max_attempts:
            raise RateLimitError(
                f'limite de {self._max_attempts} tentativas em {self._window_seconds}s excedido'
            )

    def remaining(self, key: str) -> int:
        """Tentativas restantes na janela (para testes e headers informativos)."""
        return max(0, self._max_attempts - len(self._bucket(key, time.monotonic())))

    def snapshot(self) -> Mapping[str, int]:
        now = time.monotonic()
        return {key: len(self._bucket(key, now)) for key in list(self._hits)}
