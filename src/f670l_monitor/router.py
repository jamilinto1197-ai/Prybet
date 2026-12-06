from dataclasses import dataclass
from urllib.parse import urljoin, urlparse

import httpx


@dataclass(frozen=True)
class ProbeResult:
    reachable: bool
    status_code: int | None
    title: str | None
    login_form_detected: bool
    final_path: str | None
    note: str


class RouterClient:
    """Minimal read-only HTTP client. No configuration or state-changing requests."""

    def __init__(self, base_url: str, timeout_seconds: float = 8.0, verify_tls: bool = True):
        parsed = urlparse(base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("ROUTER_BASE_URL must be an absolute HTTP(S) URL")
        self.base_url = base_url.rstrip("/") + "/"
        self._client = httpx.AsyncClient(
            timeout=timeout_seconds,
            verify=verify_tls,
            follow_redirects=True,
            headers={"User-Agent": "F670L-Household-Monitor/0.1 (read-only)"},
        )

    async def close(self) -> None:
        await self._client.aclose()

    async def probe(self) -> ProbeResult:
        """Fetch only the router root page and report basic reachability."""
        try:
            response = await self._client.get(urljoin(self.base_url, ""))
            body = response.text[:200_000]
            lower = body.lower()
            title = None
            if "<title" in lower:
                start = lower.find("<title")
                content_start = lower.find(">", start)
                content_end = lower.find("</title>", content_start)
                if content_start >= 0 and content_end > content_start:
                    title = body[content_start + 1:content_end].strip()[:160]
            markers = ("password", "login", "用户名", "密码")
            return ProbeResult(
                reachable=True,
                status_code=response.status_code,
                title=title,
                login_form_detected=any(marker in lower for marker in markers),
                final_path=urlparse(str(response.url)).path or "/",
                note="Root page fetched using GET only; no login attempted.",
            )
        except httpx.HTTPError as exc:
            return ProbeResult(False, None, None, False, None, f"Router request failed: {type(exc).__name__}")
