import argparse
import asyncio

from f670l_monitor.config import Settings
from f670l_monitor.router import RouterClient


def _client() -> RouterClient:
    settings = Settings()
    return RouterClient(
        settings.router_base_url,
        settings.request_timeout_seconds,
        settings.verify_tls,
    )


async def _run_probe() -> int:
    client = _client()
    try:
        result = await client.probe()
    finally:
        await client.close()

    print("F670L router probe")
    print(f"Reachable:          {result.reachable}")
    print(f"HTTP status:        {result.status_code or '—'}")
    print(f"Page title:         {result.title or '—'}")
    print(f"Login form marker:  {result.login_form_detected}")
    print(f"Final path:         {result.final_path or '—'}")
    print(result.note)
    return 0 if result.reachable else 1


async def _run_recon() -> int:
    client = _client()
    try:
        lines = await client.reconnaissance()
    except Exception as exc:
        print(f"Reconnaissance failed: {type(exc).__name__}: {exc}")
        return 1
    finally:
        await client.close()

    print("F670L read-only reconnaissance")
    print("\n".join(lines))
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="f670l-monitor",
        description="Read-only PLDT ZTE ZXHN F670L monitoring tools.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("probe", help="Check router web UI using a read-only GET.")
    subparsers.add_parser(
        "recon",
        help="Inspect router HTML and same-origin JavaScript for candidate paths (GET only).",
    )
    args = parser.parse_args()

    if args.command == "probe":
        raise SystemExit(asyncio.run(_run_probe()))
    if args.command == "recon":
        raise SystemExit(asyncio.run(_run_recon()))


if __name__ == "__main__":
    main()
