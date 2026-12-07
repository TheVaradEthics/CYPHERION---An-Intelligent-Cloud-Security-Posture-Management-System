"""Application settings (pydantic-settings).

DATABASE_URL defaults to a local SQLite file for dev; point it at Postgres
in production. SECRET_KEY must be changed from the default when
ENVIRONMENT=production — the app fails loudly at startup otherwise.
"""
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    DATABASE_URL: str = "sqlite:///./cypherion.db"
    SECRET_KEY: str = "change-me-to-a-long-random-secret-in-production"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    ENVIRONMENT: str = "development"
    CORS_ORIGINS: str = "http://localhost:3000,http://localhost:5173,http://localhost:4173,http://127.0.0.1:4173,http://127.0.0.1:5173"
    REDIS_URL: str = "redis://localhost:6379/0"
    CELERY_BROKER_URL: str = "redis://localhost:6379/0"
    CELERY_RESULT_BACKEND: str = "redis://localhost:6379/0"
    AWS_DEFAULT_REGION: str = "ap-south-1"

    @property
    def cors_origins(self) -> list[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]

    @property
    def is_production(self) -> bool:
        return self.ENVIRONMENT.lower() == "production"

    def validate_secret(self) -> None:
        if self.is_production and self.SECRET_KEY in (
            "change-me-to-a-long-random-secret-in-production",
            "secret",
            "",
        ):
            raise RuntimeError(
                "SECRET_KEY must be set to a strong random value when ENVIRONMENT=production"
            )


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    settings.validate_secret()
    return settings
