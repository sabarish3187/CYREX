"""
Offline-safe rate limiting + concurrency control for the Cyrex API.

No external services (Redis etc.) — pure in-process sliding-window counters so
the platform stays 100% offline. Two layers:

1. RateLimitMiddleware — per-client sliding-window request cap across the API,
   with a stricter cap for the expensive /api/chat endpoint.
2. AGENT_SEMAPHORE — bounds how many heavy agent/graph runs execute at once so a
   burst of investigations can't exhaust CPU / Ollama and stall every session.

All limits are configurable via environment variables (see defaults below).
"""
from __future__ import annotations

import asyncio
import os
import time
from collections import defaultdict, deque
from typing import Deque, Dict, Tuple

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse


def _int_env(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


# ── Tunables (env-overridable) ───────────────────────────────
RATE_WINDOW_SECONDS = _int_env("CYREX_RATE_WINDOW", 60)
RATE_MAX_REQUESTS = _int_env("CYREX_RATE_MAX", 120)          # global per-IP / window
CHAT_MAX_REQUESTS = _int_env("CYREX_CHAT_RATE_MAX", 20)      # /api/chat per-IP / window
MAX_CONCURRENT_AGENTS = _int_env("CYREX_MAX_CONCURRENT_AGENTS", 3)

# Bounds concurrent heavy agent runs. Imported by api.main.
AGENT_SEMAPHORE = asyncio.Semaphore(MAX_CONCURRENT_AGENTS)

# Paths that must never be throttled (health probes, SSE reads).
_EXEMPT_PREFIXES: Tuple[str, ...] = ("/api/health", "/api/stream", "/api/report")

# Endpoints with their own, stricter budget.
_EXPENSIVE_PATHS: Tuple[str, ...] = ("/api/chat",)


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Fixed-cost sliding-window limiter keyed on client IP + bucket."""

    def __init__(self, app):
        super().__init__(app)
        # bucket -> ip -> deque[timestamps]
        self._hits: Dict[str, Dict[str, Deque[float]]] = defaultdict(lambda: defaultdict(deque))
        self._lock = asyncio.Lock()
        self._last_gc = 0.0

    @staticmethod
    def _client_ip(request: Request) -> str:
        fwd = request.headers.get("x-forwarded-for")
        if fwd:
            return fwd.split(",")[0].strip()
        return request.client.host if request.client else "unknown"

    def _bucket_for(self, path: str) -> Tuple[str, int]:
        if any(path.startswith(p) for p in _EXPENSIVE_PATHS):
            return "chat", CHAT_MAX_REQUESTS
        return "global", RATE_MAX_REQUESTS

    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        if request.method == "OPTIONS" or any(path.startswith(p) for p in _EXEMPT_PREFIXES):
            return await call_next(request)

        ip = self._client_ip(request)
        bucket, limit = self._bucket_for(path)
        now = time.monotonic()
        cutoff = now - RATE_WINDOW_SECONDS

        async with self._lock:
            dq = self._hits[bucket][ip]
            while dq and dq[0] < cutoff:
                dq.popleft()
            if len(dq) >= limit:
                retry_after = max(1, int(dq[0] + RATE_WINDOW_SECONDS - now))
                return JSONResponse(
                    status_code=429,
                    content={
                        "detail": "Rate limit exceeded. Please slow down.",
                        "limit": limit,
                        "window_seconds": RATE_WINDOW_SECONDS,
                        "retry_after_seconds": retry_after,
                    },
                    headers={"Retry-After": str(retry_after)},
                )
            dq.append(now)
            # Opportunistic GC so idle clients don't leak memory.
            if now - self._last_gc > RATE_WINDOW_SECONDS:
                self._last_gc = now
                for b in list(self._hits.keys()):
                    for cip in list(self._hits[b].keys()):
                        d = self._hits[b][cip]
                        while d and d[0] < cutoff:
                            d.popleft()
                        if not d:
                            del self._hits[b][cip]

        response = await call_next(request)
        remaining = max(0, limit - len(self._hits[bucket][ip]))
        response.headers["X-RateLimit-Limit"] = str(limit)
        response.headers["X-RateLimit-Remaining"] = str(remaining)
        response.headers["X-RateLimit-Window"] = str(RATE_WINDOW_SECONDS)
        return response
