import json
import logging
import os
import queue
import threading
from contextlib import contextmanager
from pathlib import Path

from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent / ".env")

logger = logging.getLogger("aegis.queue")

QUEUE_KEY = "aegis:scan_queue"
CHANNEL_PREFIX = "aegis:progress:"

_redis_client = None
_redis_lock = threading.Lock()
_local_lock = threading.Lock()
_local_subscribers: dict[int, list[queue.Queue]] = {}


def redis_url() -> str:
    return os.getenv("REDIS_URL", "").strip()


def redis_configured() -> bool:
    return bool(redis_url())


def get_redis():
    global _redis_client
    url = redis_url()
    if not url:
        return None
    with _redis_lock:
        if _redis_client is None:
            import redis
            _redis_client = redis.Redis.from_url(
                url,
                decode_responses=True,
                socket_timeout=30,
                socket_connect_timeout=5,
                health_check_interval=30,
                retry_on_timeout=True,
            )
        return _redis_client


def enqueue_scan(project_id: int, repo_path: str) -> None:
    client = get_redis()
    if client is None:
        raise RuntimeError("REDIS_URL is not configured")
    payload = json.dumps({"project_id": project_id, "repo_path": repo_path})
    client.rpush(QUEUE_KEY, payload)


def dequeue_scan(timeout: int = 5) -> dict | None:
    client = get_redis()
    if client is None:
        raise RuntimeError("REDIS_URL is not configured")
    item = client.blpop(QUEUE_KEY, timeout=timeout)
    if not item:
        return None
    _, raw = item
    return json.loads(raw)


def publish_progress(project_id: int, stage: str, status: str, message: str | None = None) -> None:
    payload = {"project_id": project_id, "stage": stage, "status": status, "message": message}
    client = get_redis()
    if client is not None:
        try:
            client.publish(f"{CHANNEL_PREFIX}{project_id}", json.dumps(payload))
        except Exception as exc:  # noqa: BLE001 - progress updates must not abort a scan
            logger.warning("Redis publish failed for project %s: %s", project_id, exc)
    with _local_lock:
        queues = list(_local_subscribers.get(project_id, []))
    for q in queues:
        q.put(payload)


@contextmanager
def local_subscription(project_id: int):
    q: queue.Queue = queue.Queue()
    with _local_lock:
        _local_subscribers.setdefault(project_id, []).append(q)
    try:
        yield q
    finally:
        with _local_lock:
            subs = _local_subscribers.get(project_id, [])
            if q in subs:
                subs.remove(q)
            if not subs:
                _local_subscribers.pop(project_id, None)
