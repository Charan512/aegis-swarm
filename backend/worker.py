import logging
import signal
import sys
import time

from db.database import init_db
from orchestrator.graph import run_scan
from queue_client import dequeue_scan, redis_configured

logging.basicConfig(
    level=logging.INFO,
    format="%(levelname)s:     [%(name)s] %(message)s",
)
logger = logging.getLogger("aegis.worker")

_running = True


def _stop(_signum, _frame):
    global _running
    logger.info("Shutting down worker...")
    _running = False


def main() -> int:
    if not redis_configured():
        logger.error("REDIS_URL is not set; worker requires Redis.")
        return 1

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)
    init_db()
    logger.info("Aegis Swarm worker ready and listening for scan jobs.")

    while _running:
        try:
            job = dequeue_scan(timeout=5)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Redis dequeue error (retrying in 2s): %s", exc)
            time.sleep(2)
            continue

        if not job:
            continue

        project_id = job["project_id"]
        repo_path = job["repo_path"]
        logger.info("Starting scan for project %s (%s)", project_id, repo_path)
        try:
            run_scan(project_id, repo_path)
            logger.info("Completed scan for project %s", project_id)
        except Exception:  # noqa: BLE001
            logger.exception("Unhandled error while scanning project %s", project_id)

    return 0


if __name__ == "__main__":
    sys.exit(main())
