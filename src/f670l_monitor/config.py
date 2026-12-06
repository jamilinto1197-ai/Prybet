from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Local settings loaded from environment variables or .env."""

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    router_base_url: str = "http://192.168.1.1"
    router_username: str = ""
    router_password: SecretStr = SecretStr("")
    request_timeout_seconds: float = 8.0
    verify_tls: bool = True
