"""
Pydantic BaseSettings configuration for MYX AI (Windows Edition) FastAPI backend.
"""
import base64
import binascii
from typing import List

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    APP_ENV: str = "development"
    HOST: str = "127.0.0.1"
    PORT: int = 8000
    CORS_ALLOWED_ORIGINS: str = "http://localhost:3000,http://127.0.0.1:3000,http://localhost:5173"

    DATABASE_URL: str = "sqlite:///./runtime/myx_local_test.db"
    # Required. No default: the key must come from the environment or backend/.env.
    ENCRYPTION_MASTER_KEY: str

    SESSION_COOKIE_NAME: str = "myx_session"
    SESSION_COOKIE_SECURE: bool = False
    SESSION_TTL_HOURS: int = 24
    CSRF_SECRET_KEY: str = "dev-csrf-secret-change-in-production"

    ALLOW_CONTROLLED_LAB_TARGETS: bool = False
    OUTBOUND_HTTP_TIMEOUT_SECONDS: int = 10
    OUTBOUND_HTTP_MAX_REDIRECTS: int = 5
    OUTBOUND_HTTP_MAX_BYTES: int = 5_242_880
    MAX_SCANNER_UPLOAD_MB: int = 25

    GEMINI_API_KEY: str = ""
    GEMINI_API_KEY_2: str = ""
    GROQ_API_KEY: str = ""
    GEMINI_PRIMARY_MODEL: str = "gemini-2.5-flash"
    GEMINI_ADVANCED_MODEL: str = "gemini-2.5-pro"
    GEMINI_FAST_MODEL: str = "gemini-2.5-flash-lite"
    GEMINI_EMBEDDING_MODEL: str = "gemini-embedding-001"

    RESEND_API_KEY: str = ""
    RESEND_FROM_EMAIL: str = "security-noreply@myx-security.io"

    GOOGLE_SAFE_BROWSING_API_KEY: str = ""
    VIRUSTOTAL_API_KEY: str = ""
    URLHAUS_AUTH_KEY: str = ""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    @field_validator("ENCRYPTION_MASTER_KEY")
    @classmethod
    def _validate_encryption_master_key(cls, value: str) -> str:
        """Require a Fernet key: 32 bytes, url-safe base64 encoded."""
        value = value.strip()
        if not value:
            raise ValueError(
                "ENCRYPTION_MASTER_KEY is empty. Set it in backend/.env. Generate one with: "
                'python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"'
            )
        try:
            decoded = base64.urlsafe_b64decode(value.encode("ascii"))
        except (binascii.Error, ValueError, UnicodeEncodeError) as exc:
            raise ValueError("ENCRYPTION_MASTER_KEY must be url-safe base64 (a Fernet key).") from exc
        if len(decoded) != 32:
            raise ValueError("ENCRYPTION_MASTER_KEY must decode to 32 bytes (a Fernet key).")
        return value

    @property
    def cors_origins_list(self) -> List[str]:
        return [o.strip() for o in self.CORS_ALLOWED_ORIGINS.split(",") if o.strip()]


settings = Settings()
