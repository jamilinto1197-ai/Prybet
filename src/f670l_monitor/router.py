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
        """Inspect root HTML and same-origin scripts for endpoint hints using GET only."""
        response = await self._client.get(self.base_url)
        response.raise_for_status()
        html = response.text[:500_000]
        origin = urlparse(self.base_url).netloc
        script_refs = re.findall(
            r'<script\b[^>]*\bsrc\s*=\s*["\']([^"\']+)["\']',
            html,
            re.IGNORECASE,
        )
        inline_scripts = re.findall(
            r'<script\b(?![^>]*\bsrc\s*=)[^>]*>(.*?)</script\s*>',
            html,
            re.IGNORECASE | re.DOTALL,
        )

        lines = [
            f"HTTP status: {response.status_code}",
            f"HTML characters inspected: {len(html)}",
            f"External script references: {len(script_refs)}",
            f"Inline script blocks: {len(inline_scripts)}",
        ]
        sources: list[tuple[str, str]] = [
            (f"inline script {index + 1}", source)
            for index, source in enumerate(inline_scripts)
        ]

        for script_ref in script_refs[:16]:
            script_url = urljoin(str(response.url), script_ref)
            if urlparse(script_url).netloc != origin:
                continue
            try:
                script_response = await self._client.get(script_url)
                if script_response.is_success:
                    source = script_response.text[:750_000]
                    sources.append((urlparse(script_url).path, source))
                    lines.append(
                        f"Fetched script: {urlparse(script_url).path} "
                        f"({len(source)} characters)"
                    )
                else:
                    lines.append(
                        f"Script unavailable: {urlparse(script_url).path} "
                        f"(HTTP {script_response.status_code})"
                    )
            except httpx.HTTPError:
                lines.append(f"Script fetch failed: {urlparse(script_url).path}")

        candidates: set[str] = set()
        helper_hints: set[str] = set()
        endpoint_pattern = re.compile(
            r"""[A-Za-z0-9_./-]{1,160}\.(?:gch|asp|cgi|php|json|xml)(?:\?[A-Za-z0-9_=&%-]{1,100})?""",
            re.IGNORECASE,
        )
        for source_name, source in sources:
            for match in endpoint_pattern.findall(source):
                path = match.split("?", 1)[0]
                if path.lower().endswith((".gch", ".asp", ".cgi", ".php", ".json", ".xml")):
                    candidates.add(path)

            # Capture names of request helpers, not their arguments or runtime values.
            for match in re.findall(
                r"(?:function\s+([A-Za-z_$][\w$]*)\s*\(|"
                r"([A-Za-z_$][\w$]*)\s*=\s*function\s*\()",
                source,
            ):
                name = next((part for part in match if part), "")
                if re.search(r"ajax|request|post|get|send|load|page", name, re.I):
                    helper_hints.add(name)

        lines.extend(["", "Candidate endpoint paths (static text matches):"])
        lines.extend(f"- {path}" for path in sorted(candidates)[:100])
        if not candidates:
            lines.append("- No endpoint filenames found in inspected static text.")

        lines.extend(["", "Request-helper function names:"])
        lines.extend(f"- {name}" for name in sorted(helper_hints)[:40])
        if not helper_hints:
            lines.append("- No obvious named request helpers found.")

        lines.extend([
            "",
            "Note: dynamic string construction and server-generated routes may not appear "
            "as static text. This scan does not execute JavaScript.",
            "Safety: same-origin GET requests only; no authentication, form submission, "
            "or settings changes.",
        ])
        return lines
