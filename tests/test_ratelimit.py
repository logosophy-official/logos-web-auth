import time

import pytest

from logos_web_auth.errors import RateLimitError
from logos_web_auth.ratelimit import RateLimiter


async def test_hit_up_to_max_then_raises():
    limiter = RateLimiter(max_attempts=3, window_seconds=60)
    await limiter.hit('k')
    await limiter.hit('k')
    await limiter.hit('k')
    assert limiter.remaining('k') == 0
    with pytest.raises(RateLimitError, match='limite'):
        await limiter.hit('k')
    with pytest.raises(RateLimitError, match='limite'):
        await limiter.check('k')


async def test_check_does_not_consume_attempts():
    limiter = RateLimiter(max_attempts=2, window_seconds=60)
    await limiter.check('k')
    await limiter.check('k')
    assert limiter.remaining('k') == 2
    await limiter.hit('k')
    await limiter.hit('k')
    assert limiter.remaining('k') == 0


async def test_keys_are_independent():
    limiter = RateLimiter(max_attempts=1, window_seconds=60)
    await limiter.hit('a')
    with pytest.raises(RateLimitError):
        await limiter.hit('a')
    await limiter.hit('b')
    assert limiter.remaining('b') == 0


async def test_window_expires():
    limiter = RateLimiter(max_attempts=1, window_seconds=0.05)
    await limiter.hit('k')
    with pytest.raises(RateLimitError):
        await limiter.check('k')
    time.sleep(0.2)
    await limiter.check('k')
    assert limiter.remaining('k') == 1


def test_invalid_config_rejected():
    with pytest.raises(RateLimitError):
        RateLimiter(max_attempts=0, window_seconds=60)
    with pytest.raises(RateLimitError):
        RateLimiter(max_attempts=5, window_seconds=0)
    with pytest.raises(RateLimitError):
        RateLimiter(max_attempts=5, window_seconds=-10)


async def test_rate_limiter_registered_in_module(app):
    assert isinstance(app.get('web.auth.rate_limiter'), RateLimiter)
    assert app.get('web.auth.rate_limiter') is app.get('web.auth.rate_limiter')


async def test_module_params_reach_the_limiter(secret_key):
    from logos_cdi.application import Application
    from logos_crypto import CryptoModule
    from logos_web_auth import WebAuthModule

    app = Application(modules=[
        CryptoModule(secret_key=secret_key),
        WebAuthModule(max_login_attempts=2, login_window_seconds=60),
    ])
    limiter = app.get('web.auth.rate_limiter')
    assert limiter._max_attempts == 2
    assert limiter._window_seconds == 60
