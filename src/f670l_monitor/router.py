from dataclasses import dataclass
import re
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
    """Read-only HTTP client for the router web interface."""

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
            response = await self._client.get(self.base_url)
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

    async def reconnaissance(self) -> list[str]:
        """Inspect the root HTML and same-origin JavaScript references using GET only."""
        response = await self._client.get(self.base_url)
        response.raise_for_status()
        html = response.text[:500_000]
        origin = urlparse(self.base_url).netloc

        scripts = re.findall(
            r'<script\b[^>]*\bsrc\s*=\s*["\']([^"\']+)["\']',
            html,
            re.IGNORECASE,
        )
        lines = [
            f"HTTP status: {response.status_code}",
            f"HTML characters inspected: {len(html)}",
            f"Script references found: {len(scripts)}",
            "",
            "JavaScript files (same-origin only):",
        ]

        candidates: set[str] = set()
        inspected = 0
        for script_ref in scripts[:12]:
            script_url = urljoin(str(response.url), script_ref)
            if urlparse(script_url).netloc != origin:
                continue
            try:
                script_response = await self._client.get(script_url)
                if script_response.is_success:
                    source = script_response.text[:500_000]
                    inspected += 1
                    lines.append(f"- {urlparse(script_url).path} ({len(source)} characters)")
                    # Collect path-like references, not parameter values, cookies, or tokens.
                    for match in re.findall(
                        r"""["']((?:/|\\./)[A-Za-z0-9_./?=&%-]{1,180})["']""",
                        source,
                    ):
                        value = match.split("?", 1)[0]
                        if re.search(r"\.(?:gch|asp|cgi|json|xml)$", value, re.I):
                            candidates.add(value)
                    for match in re.findall(
                        r"""(?:url|action|\.get|\.post)\s*[:=(]\s*["']([^"']{1,180})["']""",
                        source,
                        re.I,
                    ):
                        value = match.split("?", 1)[0]
                        if value.startswith("/") and re.search(
                            r"\.(?:gch|asp|cgi|json|xml)$", value, re.I
                        ):
                            candidates.add(value)
            except httpx.HTTPError:
                lines.append(f"- {urlparse(script_url).path} (fetch failed)")

        lines.extend(["", f"Same-origin scripts inspected: {inspected}", "", "Candidate data/API paths:"])
        lines.extend(f"- {path}" for path in sorted(candidates)[:80])
        if not candidates:
            lines.append("- No obvious endpoint paths found in inspected script text.")
        lines.append("")
        lines.append("Safety: GET requests only; no authentication, form submission, or settings changes.")
        return lines
