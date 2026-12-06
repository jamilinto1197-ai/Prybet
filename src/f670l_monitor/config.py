import os
from dataclasses import dataclass
from pathlib import Path


def _load_dotenv(path: Path = Path(".env")) -> None:
    """Load simple KEY=VALUE entries without overriding existing environment values."""
    if not path.is_file():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


@dataclass(frozen=True)
class Settings:
    """Local settings loaded from environment variables or a simple .env file."""

    router_base_url: str = "https://192.168.1.1"
    router_username: str = ""
    router_password: str = ""
    request_timeout_seconds: float = 8.0
    # The router commonly uses a self-signed certificate on the local network.
    # Set VERIFY_TLS=true when using a certificate trusted by this device.
    verify_tls: bool = False

    def __post_init__(self) -> None:
        _load_dotenv()
        object.__setattr__(self, "router_base_url", os.getenv("ROUTER_BASE_URL", self.router_base_url))
        object.__setattr__(self, "router_username", os.getenv("ROUTER_USERNAME", self.router_username))
        object.__setattr__(self, "router_password", os.getenv("ROUTER_PASSWORD", self.router_password))
        object.__setattr__(
            self,
            "request_timeout_seconds",
            float(os.getenv("REQUEST_TIMEOUT_SECONDS", self.request_timeout_seconds)),
        )
        verify = os.getenv("VERIFY_TLS")
        if verify is not None:
            object.__setattr__(self, "verify_tls", verify.strip().lower() not in {"0", "false", "no"})
