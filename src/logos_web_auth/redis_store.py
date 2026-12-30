from __future__ import annotations

import math
import time
import uuid
from typing import Any, Mapping, Optional

from logos_web_auth.abstract import AbstractRateLimiter, AbstractRevocationStore, AbstractSingleUseStore
from logos_web_auth.errors import AuthError, RateLimitError


# Lua atômico para attempt: remove entradas fora da janela, conta, e só
# adiciona se houver vaga. Devolve {adicionou(0/1), count_depois}.
# Isso garante que N requisições concorrentes não furam o limite (CWE-362):
# o script roda atomicamente no Redis single-threaded.
_ATTEMPT_SCRIPT = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local max = tonumber(ARGV[3])
local member = ARGV[4]
redis.call('ZREMRANGEBYSCORE', key, '-inf', now - window)
local count = redis.call('ZCARD', key)
if count >= max then
    redis.call('EXPIRE', key, math.ceil(window))
    return {0, count}
end
redis.call('ZADD', key, now, member)
redis.call('EXPIRE', key, math.ceil(window))
return {1, count + 1}
"""

# Lua atômico para hit: adiciona só se o ZSET não estourou o teto por chave
# (CWE-400: flood no endpoint público não enche o ZSET sem limite), devolve o
# count depois (o caller levanta se count > max, como o RateLimiter em memória).
_HIT_SCRIPT = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local member = ARGV[3]
local max_bucket = tonumber(ARGV[4])
redis.call('ZREMRANGEBYSCORE', key, '-inf', now - window)
local count = redis.call('ZCARD', key)
if count < max_bucket then
    redis.call('ZADD', key, now, member)
    count = count + 1
end
redis.call('EXPIRE', key, math.ceil(window))
return count
"""

_PREFIX = 'logos:auth'
_MAX_BUCKET = 1_000  # teto de membros por ZSET de rate limit (CWE-400)


def _import_redis():
    """Importa o cliente redis async; falha explícita se o extra não instalou."""
    try:
        import redis.asyncio as aioredis
    except ImportError:
        raise AuthError(
            'redis_url foi configurado mas o pacote redis não está instalado — '
            'instale com: uv add logos-web-auth[redis] (ou pip install redis>=5)'
        ) from None
    return aioredis


def make_redis_client(url: str) -> Any:
    """Cria um cliente Redis assíncrono a partir da URL (ex.: redis://localhost:6379/0)."""
    aioredis = _import_redis()
    return aioredis.Redis.from_url(url, decode_responses=True)


class RedisRateLimiter(AbstractRateLimiter):
    """Rate limiter com janela deslizante em Redis (sorted set por chave).

    Compartilhado entre todos os workers: o limite é global, não por processo.
    A atomicidade vem de scripts Lua (Redis executa single-threaded), então
    requisições concorrentes em workers diferentes não furam o limite (CWE-362).

    Cada chave vira um ZSET `logos:auth:rl:<key>` com score = timestamp da
    tentativa e member = uuid da reserva; a chave recebe EXPIRE = window, então
    nada fica para trás (CWE-770). `release` faz ZREM do member exato (ou
    ZPOPMAX quando a reserva não é informada).
    """

    def __init__(self, client: Any, max_attempts: int = 5, window_seconds: float = 900,
                 prefix: str = _PREFIX) -> None:
        if max_attempts < 1 or window_seconds <= 0:
            raise RateLimitError('max_attempts deve ser >= 1 e window_seconds > 0')
        self._client = client
        self._max_attempts = max_attempts
        self._window_seconds = window_seconds
        self._prefix = prefix

    def _key(self, key: str) -> str:
        # Chaves longas (ex.: ip:username com username atacante de 64 chars) são
        # hasheadas para bound o tamanho da chave no Redis (CWE-770); curtas
        # ficam legíveis para debug.
        if len(key) > 128:
            import hashlib
            key = hashlib.sha256(key.encode('utf-8')).hexdigest()
        return f'{self._prefix}:rl:{key}'

    async def _eval_attempt(self, key: str, member: str) -> tuple[int, int]:
        now = time.time()
        result = await self._client.eval(
            _ATTEMPT_SCRIPT, 1, self._key(key),
            repr(now), repr(self._window_seconds), str(self._max_attempts), member,
        )
        return int(result[0]), int(result[1])

    async def check(self, key: str) -> None:
        """Levanta RateLimitError se a chave já está no limite da janela."""
        now = time.time()
        k = self._key(key)
        await self._client.zremrangebyscore(k, '-inf', now - self._window_seconds)
        count = await self._client.zcard(k)
        if count >= self._max_attempts:
            raise RateLimitError(
                f'limite de {self._max_attempts} tentativas em {self._window_seconds}s excedido'
            )

    async def hit(self, key: str) -> None:
        """Registra uma tentativa; levanta RateLimitError ao estourar o limite."""
        now = time.time()
        result = await self._client.eval(
            _HIT_SCRIPT, 1, self._key(key),
            repr(now), repr(self._window_seconds), uuid.uuid4().hex, str(_MAX_BUCKET),
        )
        if int(result) > self._max_attempts:
            raise RateLimitError(
                f'limite de {self._max_attempts} tentativas em {self._window_seconds}s excedido'
            )

    async def attempt(self, key: str) -> str:
        """Reserva uma tentativa atomicamente (Lua no Redis); devolve o id da reserva."""
        reservation = uuid.uuid4().hex
        added, _count = await self._eval_attempt(key, reservation)
        if not added:
            raise RateLimitError(
                f'limite de {self._max_attempts} tentativas em {self._window_seconds}s excedido'
            )
        return reservation

    async def release(self, key: str, reservation: Optional[str] = None) -> None:
        """Devolve a reserva: ZREM do member exato, ou ZPOPMAX se não informado."""
        k = self._key(key)
        if reservation is not None:
            await self._client.zrem(k, reservation)
        else:
            await self._client.zpopmax(k, 1)

    async def remaining(self, key: str) -> int:
        """Tentativas restantes na janela."""
        now = time.time()
        k = self._key(key)
        await self._client.zremrangebyscore(k, '-inf', now - self._window_seconds)
        count = await self._client.zcard(k)
        return max(0, self._max_attempts - count)

    async def snapshot(self) -> Mapping[str, int]:
        """Parcial: SCAN limitado das chaves de rate limit (informativo)."""
        now = time.time()
        out: dict[str, int] = {}
        cursor = 0
        while len(out) < 1000:
            cursor, keys = await self._client.scan(cursor, match=f'{self._prefix}:rl:*', count=200)
            for k in keys:
                await self._client.zremrangebyscore(k, '-inf', now - self._window_seconds)
                out[k.removeprefix(f'{self._prefix}:rl:')] = await self._client.zcard(k)
            if cursor == 0:
                break
        return out


class RedisRevocationStore(AbstractRevocationStore):
    """Denylist de revogação em Redis: SETEX com TTL = ttl da sessão.

    Compartilhada entre workers: um logout em qualquer worker revoga o token
    para todos (CWE-613 resolvido em deploy multi-worker). A chave expira
    sozinha no fim do TTL, então a denylist não cresce sem limite.
    """

    def __init__(self, client: Any, prefix: str = _PREFIX) -> None:
        self._client = client
        self._prefix = prefix

    def _key(self, digest: str) -> str:
        return f'{self._prefix}:revoked:{digest}'

    async def revoke(self, digest: str, ttl_seconds: int) -> None:
        await self._client.set(self._key(digest), '1', ex=max(1, int(math.ceil(ttl_seconds))))

    async def is_revoked(self, digest: str) -> bool:
        return bool(await self._client.exists(self._key(digest)))


class RedisSingleUseStore(AbstractSingleUseStore):
    """Single-use em Redis: SET NX EX — atômico e compartilhado entre workers.

    `mark_used` devolve True só na primeira vez (SET NX devolve None se a
    chave já existe). A chave expira sozinha no TTL (CWE-367 + CWE-770).
    """

    def __init__(self, client: Any, prefix: str = _PREFIX) -> None:
        self._client = client
        self._prefix = prefix

    async def mark_used(self, digest: str, ttl_seconds: int) -> bool:
        ok = await self._client.set(
            f'{self._prefix}:used:{digest}', '1',
            nx=True, ex=max(1, int(math.ceil(ttl_seconds))),
        )
        return bool(ok)


class InMemorySingleUseStore(AbstractSingleUseStore):
    """Single-use em memória (por processo) — purge por TTL como o revocation."""

    def __init__(self) -> None:
        self._used: dict[str, float] = {}

    async def mark_used(self, digest: str, ttl_seconds: int) -> bool:
        now = time.monotonic()
        for d in [d for d, exp in self._used.items() if exp <= now]:
            del self._used[d]
        if digest in self._used:
            return False
        self._used[digest] = now + ttl_seconds
        return True


class InMemoryRevocationStore(AbstractRevocationStore):
    """Denylist em memória (padrão, por processo) — extraída do SessionService."""

    def __init__(self) -> None:
        self._revoked: dict[str, float] = {}

    def _purge(self, now: float) -> None:
        for digest in [d for d, exp in self._revoked.items() if exp <= now]:
            del self._revoked[digest]

    async def revoke(self, digest: str, ttl_seconds: int) -> None:
        now = time.monotonic()
        self._purge(now)
        self._revoked[digest] = now + ttl_seconds

    async def is_revoked(self, digest: str) -> bool:
        now = time.monotonic()
        self._purge(now)
        return digest in self._revoked
