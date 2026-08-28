from collections.abc import Generator

from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.core.config import get_settings


class Base(DeclarativeBase):
    pass


def _make_engine():
    settings = get_settings()
    connect_args = {}
    if settings.is_sqlite:
        connect_args["check_same_thread"] = False
    engine = create_engine(
        settings.database_url,
        connect_args=connect_args,
        pool_pre_ping=True,
    )
    if settings.is_sqlite:
        @event.listens_for(engine, "connect")
        def _fk_on(dbapi_connection, _):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()
    return engine


engine = _make_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    from app import models  # noqa: F401

    Base.metadata.create_all(bind=engine)
    _ensure_columns("websites", [
        ("tls_expires_at", "DATETIME" if get_settings().is_sqlite else "TIMESTAMPTZ"),
        ("tls_days_remaining", "INTEGER"),
        ("last_uptime_ok", "BOOLEAN"),
        ("stack_hints", "VARCHAR(255)"),
        ("notify_on_critical", "BOOLEAN DEFAULT TRUE"),
    ])
    _ensure_columns("users", [
        ("scan_complete_emails", "BOOLEAN DEFAULT 1"),
        ("digest_emails", "BOOLEAN DEFAULT 1"),
        ("digest_frequency", "VARCHAR(16) DEFAULT 'weekly'"),
        ("nudge_emails", "BOOLEAN DEFAULT 1"),
        ("last_digest_at", "DATETIME" if get_settings().is_sqlite else "TIMESTAMPTZ"),
    ])
    _ensure_columns("alerts", [
        ("action_status", "VARCHAR(32) DEFAULT 'open'"),
        ("snoozed_until", "DATETIME" if get_settings().is_sqlite else "TIMESTAMPTZ"),
        ("actioned_at", "DATETIME" if get_settings().is_sqlite else "TIMESTAMPTZ"),
    ])


def _ensure_columns(table: str, additions: list[tuple[str, str]]) -> None:
    settings = get_settings()
    with engine.begin() as conn:
        if settings.is_sqlite:
            existing = {row[1] for row in conn.execute(text(f"PRAGMA table_info({table})")).fetchall()}
            for name, col_type in additions:
                if name not in existing:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {col_type}"))
        else:
            for name, col_type in additions:
                conn.execute(text(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {name} {col_type}"))
