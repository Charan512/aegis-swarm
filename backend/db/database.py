import os
from pathlib import Path

from dotenv import load_dotenv
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import declarative_base, sessionmaker

BACKEND_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BACKEND_DIR / ".env")

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./aegis.db")

# Resolve relative sqlite paths against backend/ so the DB location doesn't depend on the cwd.
if DATABASE_URL.startswith("sqlite:///./"):
    DATABASE_URL = "sqlite:///" + (BACKEND_DIR / DATABASE_URL[len("sqlite:///./"):]).as_posix()
elif DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = "postgresql+psycopg://" + DATABASE_URL[len("postgres://"):]
elif DATABASE_URL.startswith("postgresql://"):
    DATABASE_URL = "postgresql+psycopg://" + DATABASE_URL[len("postgresql://"):]

_is_sqlite = DATABASE_URL.startswith("sqlite")
engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False} if _is_sqlite else {},
    pool_pre_ping=not _is_sqlite,
)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    from db import models  # noqa: F401  (registers tables on Base)

    Base.metadata.create_all(bind=engine)
    _add_missing_columns()


# create_all never alters an existing table, so columns added to a model later are added here.
NEW_COLUMNS = {
    "projects": {"current_stage": "VARCHAR", "progress_message": "VARCHAR", "source_url": "VARCHAR"},
    "findings": {"status": "VARCHAR DEFAULT 'open'", "fix_before": "TEXT", "fix_after": "TEXT", "fix_explanation": "TEXT", "fix_effort": "TEXT"},
}


def _add_missing_columns() -> None:
    inspector = inspect(engine)
    with engine.begin() as conn:
        for table, columns in NEW_COLUMNS.items():
            existing = {c["name"] for c in inspector.get_columns(table)}
            for name, ddl in columns.items():
                if name not in existing:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}"))
