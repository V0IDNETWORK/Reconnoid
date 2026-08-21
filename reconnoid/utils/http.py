"""Shared HTTP session handling: pooling, retries, timeouts, rate limiting.

Every module that talks HTTP goes through `build_session()` /
`RateLimiter` instead of rolling its own `requests` config, so
timeout and retry behavior stays consistent across the toolkit.
"""
from __future__ import annotations

import threading
import time
from typing import Optional

import requests
from requests.adapters import HTTPAdapter

try:
    from urllib3.util.retry import Retry
    HAS_URLLIB3_RETRY = True
except ImportError:
    HAS_URLLIB3_RETRY = False


def build_session(user_agent: str, retries: int = 2, pool_size: int = 20) -> requests.Session:
    session = requests.Session()
    session.headers.update({"User-Agent": user_agent})

    if HAS_URLLIB3_RETRY:
        retry = Retry(
            total=retries,
            backoff_factor=0.5,
            status_forcelist=(500, 502, 503, 504),
            allowed_methods=frozenset(["GET", "HEAD"]),
            raise_on_status=False,
        )
        adapter = HTTPAdapter(max_retries=retry, pool_connections=pool_size, pool_maxsize=pool_size)
    else:
        adapter = HTTPAdapter(pool_connections=pool_size, pool_maxsize=pool_size)

    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session


class RateLimiter:
    """Simple thread-safe token-bucket-ish limiter (requests/sec)."""

    def __init__(self, rate_per_sec: Optional[float]):
        self.min_interval = (1.0 / rate_per_sec) if rate_per_sec else 0.0
        self._lock = threading.Lock()
        self._last = 0.0

    def wait(self) -> None:
        if self.min_interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            elapsed = now - self._last
            sleep_for = self.min_interval - elapsed
            if sleep_for > 0:
                time.sleep(sleep_for)
            self._last = time.monotonic()


def safe_get(session: requests.Session, url: str, timeout: int = 8,
             limiter: Optional[RateLimiter] = None, **kwargs) -> Optional[requests.Response]:
    """GET that turns network failures into None instead of raising."""
    if limiter:
        limiter.wait()
    try:
        return session.get(url, timeout=timeout, **kwargs)
    except requests.RequestException:
        return None
