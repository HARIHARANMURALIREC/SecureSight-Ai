from functools import lru_cache
from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_env: str = "development"
    demo_mode: bool = True
    app_name: str = "SecureSight AI"
    scanner_version: str = "1.0.0"

    database_url: str = "sqlite:///./securesight.db"

    jwt_secret: str = "change-me-to-a-long-random-secret"
    jwt_expire_minutes: int = 60 * 24 * 7
    jwt_algorithm: str = "HS256"

    groq_api_key: str = ""
    groq_model: str = "openai/gpt-oss-20b"
    groq_timeout_seconds: int = 30
    groq_api_url: str = "https://api.groq.com/openai/v1/chat/completions"

    resend_api_key: str = ""
    email_from: str = "onboarding@resend.dev"
    email_from_name: str = "SecureSight AI"
    email_reply_to: str = ""
    email_force_to: str = ""

    frontend_url: str = "http://localhost:5173"
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    scan_timeout: int = 15
    max_redirects: int = 5
    max_response_bytes: int = 1_048_576
    third_party_html_bytes: int = 100_000
    third_party_domain_cap: int = 15
    third_party_cache_ttl_hours: int = 48

    rate_limit: int = 8
    rate_limit_window_seconds: int = 60
    max_websites_per_user: int = 25
    max_bulk_import_rows: int = 100
    max_bulk_import_bytes: int = 5 * 1024 * 1024

    score_critical: int = 25
    score_high: int = 15
    score_medium: int = 8
    score_low: int = 3
    score_info: int = 1
    score_drop_alert_threshold: int = 10

    worker_heartbeat_path: str = "./.heartbeat"
    worker_heartbeat_stale_seconds: int = 90

    demo_user_email: str = "demo@securesight.local"
    demo_user_password: str = "DemoPass123!"
    demo_hostname: str = "demo-business.securesight.local"

    def cors_origin_list(self) -> List[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def is_sqlite(self) -> bool:
        return self.database_url.startswith("sqlite")

    @property
    def is_demo_enabled(self) -> bool:
        return self.demo_mode or self.app_env == "development"

    @property
    def is_production(self) -> bool:
        return self.app_env == "production"


@lru_cache
def get_settings() -> Settings:
    return Settings()
