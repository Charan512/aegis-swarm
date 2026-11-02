import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from api.routes import UPLOAD_DIR, router
from db.database import init_db

# Show the agents' INFO/WARNING lines (e.g. "provider: groq") next to uvicorn's own log.
_aegis_logger = logging.getLogger("aegis")
if not _aegis_logger.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(logging.Formatter("%(levelname)s:     [%(name)s] %(message)s"))
    _aegis_logger.addHandler(_handler)
_aegis_logger.setLevel(logging.INFO)


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    yield


app = FastAPI(title="Aegis Swarm", version="0.1.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(router)


if __name__ == "__main__":
    import uvicorn

    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    # Must be absolute: uvicorn compares excluded dirs against absolute watched paths.
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True, reload_excludes=[str(UPLOAD_DIR)])
