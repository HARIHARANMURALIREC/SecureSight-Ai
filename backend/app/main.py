from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import api_router
from app.core.config import get_settings
from app.core.exceptions import register_exception_handlers
from app.core.logging import setup_logging
from app.db.session import init_db


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    settings = get_settings()
    if settings.is_demo_enabled:
        from app.db.session import SessionLocal
        from app.services.demo_service import ensure_demo_user, ensure_demo_website

        db = SessionLocal()
        try:
            user = ensure_demo_user(db)
            ensure_demo_website(db, user)
        finally:
            db.close()
    yield


def create_app() -> FastAPI:
    setup_logging()
    settings = get_settings()
    app = FastAPI(
        title="SecureSight AI",
        description=(
            "Authorized defensive website security posture scanner. "
            "Only scan websites you own or are authorized to assess. "
            "This API does not perform exploitation, credential attacks, or denial of service."
        ),
        version="1.0.0",
        docs_url="/docs",
        redoc_url="/redoc",
        lifespan=lifespan,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list(),
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    register_exception_handlers(app)
    app.include_router(api_router)
    return app


app = create_app()
