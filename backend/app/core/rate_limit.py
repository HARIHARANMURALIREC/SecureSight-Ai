import time
from collections import defaultdict, deque
from threading import Lock

from app.core.config import get_settings
from app.core.exceptions import RateLimitError


class SlidingWindowLimiter:
    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def check(self, key: str, limit: int | None = None, window: int | None = None) -> None:
        settings = get_settings()
        limit = limit if limit is not None else settings.rate_limit
        window = window if window is not None else settings.rate_limit_window_seconds
        now = time.time()
        with self._lock:
            bucket = self._hits[key]
            while bucket and now - bucket[0] > window:
                bucket.popleft()
            if len(bucket) >= limit:
                raise RateLimitError()
            bucket.append(now)


scan_limiter = SlidingWindowLimiter()
