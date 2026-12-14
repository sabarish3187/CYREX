import json
import logging
from typing import List, Optional

# ── ENTERPRISE REDIS MEMORY (HARDENED) ──────────────────────────────
REDIS_URL = "redis://localhost:6379/0"

_client = None
REDIS_AVAILABLE = False

try:
    import redis
    _client = redis.from_url(REDIS_URL, decode_responses=True, socket_connect_timeout=1)
    _client.ping()
    REDIS_AVAILABLE = True
except (ImportError, Exception):
    REDIS_AVAILABLE = False
    _client = None

def get_redis_client():
    return _client if REDIS_AVAILABLE else None

class RedisSessionStore:
    def __init__(self, session_id: str):
        self.session_id = session_id
        self.key = f"cyberwing:session:{session_id}"
        self.history_key = f"cyberwing:history:{session_id}"
        self.client = get_redis_client()

    def save_session(self, data: dict):
        if not self.client: return
        try:
            self.client.set(self.key, json.dumps(data))
        except Exception: pass

    def get_session(self) -> Optional[dict]:
        if not self.client: return None
        try:
            val = self.client.get(self.key)
            return json.loads(val) if val else None
        except Exception:
            return None

    def add_message(self, role: str, content: str, metadata: dict = None):
        if not self.client: return
        try:
            msg = {"role": role, "content": content, "metadata": metadata or {}}
            self.client.rpush(self.history_key, json.dumps(msg))
        except Exception: pass

    def get_history(self, limit: int = 20) -> List[dict]:
        if not self.client: return []
        try:
            messages = self.client.lrange(self.history_key, -limit, -1)
            return [json.loads(m) for m in messages]
        except Exception:
            return []

    def clear(self):
        if not self.client: return
        try:
            self.client.delete(self.key)
            self.client.delete(self.history_key)
        except Exception: pass

def is_redis_available() -> bool:
    return REDIS_AVAILABLE
