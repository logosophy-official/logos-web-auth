"""Testes do RedisRateLimiter / RedisRevocationStore com um FakeRedis async.

O fake implementa em Python a mesma lógica dos scripts Lua (janela deslizante
com ZSET), então os testes verificam o contrato do limiter sem precisar de um
servidor Redis real. Em CI com Redis disponível, trocar o fake por um cliente
real (redis.asyncio.Redis.from_url) cobre o Lua de verdade.
"""
import math
import time

import pytest

from logos_web_auth.errors import AuthError, RateLimitError
from logos_web_auth.redis_store import (
    _ATTEMPT_SCRIPT,
    _HIT_SCRIPT,
    InMemoryRevocationStore,
    RedisRateLimiter,
    RedisRevocationStore,
)


class FakeRedis:
    """Mínimo assíncrono: zset como dict[str, dict[member, score]] + kv + ttl."""

    def __init__(self):
        self.zsets: dict[str, dict[str, float]] = {}
        self.kv: dict[str, tuple[str, float | None]] = {}

    async def eval(self, script, numkeys, *args):
        key = args[0]
        if _ATTEMPT_SCRIPT.strip() in script.strip() or 'ZREMRANGEBYSCORE' in script and 'ZADD' in script and 'return {1' in script:
            now, window, maximo, member = float(args[1]), float(args[2]), int(args[3]), args[4]
            z = self.zsets.setdefault(key, {})
            for m, s in list(z.items()):
                if s <= now - window:
                    del z[m]
            count = len(z)
            if count >= maximo:
                return [0, count]
            z[member] = now
            return [1, count + 1]
        if _HIT_SCRIPT.strip() in script.strip():
            now, window, member = float(args[1]), float(args[2]), args[3]
            z = self.zsets.setdefault(key, {})
            for m, s in list(z.items()):
                if s <= now - window:
                    del z[m]
            z[member] = now
            return len(z)
        raise AssertionError(f'script não reconhecido pelo fake: {script[:60]}')

    async def zremrangebyscore(self, key, min_s, max_s):
        z = self.zsets.get(key, {})
        lo = float('-inf') if min_s == '-inf' else float(min_s)
        hi = float('inf') if max_s == '+inf' else float(max_s)
        for m, s in list(z.items()):
            if lo <= s <= hi:
                del z[m]

    async def zcard(self, key):
        return len(self.zsets.get(key, {}))

    async def zrem(self, key, member):
        self.zsets.get(key, {}).pop(member, None)

    async def zpopmax(self, key, count=1):
        z = self.zsets.get(key, {})
        out = []
        for _ in range(min(count, len(z))):
            if not z:
                break
            m = max(z, key=z.get)
            out.append((m, z.pop(m)))
        return out

    async def set(self, key, value, ex=None):
        self.kv[key] = (value, (time.time() + ex) if ex else None)

    async def exists(self, key):
        if key in self.kv:
            value, exp = self.kv[key]
            if exp is not None and exp <= time.time():
                del self.kv[key]
                return 0
            return 1
        return 0

    async def scan(self, cursor, match=None, count=100):
        import fnmatch
        keys = [k for k in list(self.zsets) + list(self.kv) if fnmatch.fnmatch(k, match or '*')]
        return (0, keys)


@pytest.fixture
def fake():
    return FakeRedis()


@pytest.fixture
def limiter(fake):
    return RedisRateLimiter(fake, max_attempts=3, window_seconds=60)


async def test_attempt_up_to_max_then_raises(limiter):
    r1 = await limiter.attempt('k')
    r2 = await limiter.attempt('k')
    r3 = await limiter.attempt('k')
    assert len({r1, r2, r3}) == 3
    assert await limiter.remaining('k') == 0
    with pytest.raises(RateLimitError, match='limite'):
        await limiter.attempt('k')


async def test_release_with_reservation_frees_slot(limiter):
    r1 = await limiter.attempt('k')
    await limiter.attempt('k')
    await limiter.attempt('k')
    await limiter.release('k', r1)
    assert await limiter.remaining('k') == 1
    await limiter.attempt('k')  # não levanta


async def test_release_without_reservation_pops_latest(limiter):
    # max_attempts=3: 2 attempts -> remaining 1; release sem reservation -> remaining 2
    await limiter.attempt('k')
    await limiter.attempt('k')
    assert await limiter.remaining('k') == 1
    await limiter.release('k')
    assert await limiter.remaining('k') == 2


async def test_check_does_not_consume(limiter):
    await limiter.check('k')
    assert await limiter.remaining('k') == 3


async def test_hit_registers_and_raises_over_max(limiter):
    await limiter.hit('k')
    await limiter.hit('k')
    await limiter.hit('k')
    with pytest.raises(RateLimitError):
        await limiter.hit('k')


async def test_window_expires(fake):
    limiter = RedisRateLimiter(fake, max_attempts=1, window_seconds=0.05)
    await limiter.hit('k')
    with pytest.raises(RateLimitError):
        await limiter.check('k')
    time.sleep(0.1)
    await limiter.check('k')
    assert await limiter.remaining('k') == 1


async def test_keys_are_independent(limiter):
    await limiter.attempt('a')
    await limiter.attempt('a')
    await limiter.attempt('a')
    with pytest.raises(RateLimitError):
        await limiter.attempt('a')
    await limiter.attempt('b')  # outra chave passa


async def test_attempt_is_atomic_across_concurrent(limiter):
    """N attempts concorrentes: no máximo max_attempts passam (CWE-362)."""
    import asyncio
    results = await asyncio.gather(
        *(limiter.attempt('k') for _ in range(10)), return_exceptions=True,
    )
    ok = [r for r in results if not isinstance(r, RateLimitError)]
    assert len(ok) == 3


async def test_invalid_config_rejected(fake):
    with pytest.raises(RateLimitError):
        RedisRateLimiter(fake, max_attempts=0, window_seconds=60)
    with pytest.raises(RateLimitError):
        RedisRateLimiter(fake, max_attempts=5, window_seconds=0)


async def test_revocation_store_roundtrip(fake):
    store = RedisRevocationStore(fake)
    assert not await store.is_revoked('abc')
    await store.revoke('abc', ttl_seconds=60)
    assert await store.is_revoked('abc')
    assert not await store.is_revoked('outro')


async def test_revocation_store_expires(fake):
    store = RedisRevocationStore(fake)
    await store.revoke('abc', ttl_seconds=1)
    assert await store.is_revoked('abc')
    fake.kv[store._key('abc')] = ('1', time.time() - 1)  # simula expiração
    assert not await store.is_revoked('abc')


async def test_in_memory_revocation_store():
    store = InMemoryRevocationStore()
    assert not await store.is_revoked('x')
    await store.revoke('x', ttl_seconds=60)
    assert await store.is_revoked('x')
    store._revoked['x'] = time.monotonic() - 1
    assert not await store.is_revoked('x')


def test_make_redis_client_requires_package(monkeypatch):
    """Sem o pacote redis instalado, make_redis_client falha explícito (fail-closed)."""
    import builtins
    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name.startswith('redis'):
            raise ImportError('No module named redis')
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, '__import__', fake_import)
    from logos_web_auth.redis_store import make_redis_client
    with pytest.raises(AuthError, match='redis'):
        make_redis_client('redis://localhost:6379/0')


async def test_module_with_redis_url_registers_redis_resources(secret_key, monkeypatch):
    """WebAuthModule(redis_url=...) registra rate limiter e revocation Redis."""
    import logos_web_auth.redis_store as rs

    class _FakeClient:
        pass

    monkeypatch.setattr(rs, 'make_redis_client', lambda url: _FakeClient())
    from logos_cdi.application import Application
    from logos_crypto import CryptoModule
    from logos_web_auth import WebAuthModule

    app = Application(modules=[
        CryptoModule(secret_key=secret_key),
        WebAuthModule(redis_url='redis://fake:6379/0'),
    ])
    assert isinstance(app.get('web.auth.rate_limiter'), rs.RedisRateLimiter)
    assert isinstance(app.get('web.auth.revocation_store'), rs.RedisRevocationStore)
    sessions = app.get('web.auth.sessions')
    assert isinstance(sessions._revoked, rs.RedisRevocationStore)


async def test_module_without_redis_uses_memory(app):
    """Sem redis_url, o padrão continua em memória (retrocompatível)."""
    from logos_web_auth.ratelimit import RateLimiter
    assert isinstance(app.get('web.auth.rate_limiter'), RateLimiter)
    sessions = app.get('web.auth.sessions')
    assert isinstance(sessions._revoked, InMemoryRevocationStore)
