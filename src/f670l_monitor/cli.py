import asyncio

import typer
from rich.console import Console
from rich.table import Table

from f670l_monitor.config import Settings
from f670l_monitor.router import RouterClient

app = typer.Typer(help="Read-only PLDT ZTE ZXHN F670L monitoring tools.")
console = Console()


@app.command()
def probe() -> None:
    """Check whether the router web interface responds to a read-only GET."""
    settings = Settings()
    client = RouterClient(settings.router_base_url, settings.request_timeout_seconds, settings.verify_tls)

    async def run_probe():
        try:
            return await client.probe()
        finally:
            await client.close()

    result = asyncio.run(run_probe())
    table = Table(title="F670L router probe")
    table.add_column("Property")
    table.add_column("Result")
    table.add_row("Reachable", str(result.reachable))
    table.add_row("HTTP status", str(result.status_code or "—"))
    table.add_row("Page title", result.title or "—")
    table.add_row("Login form marker", str(result.login_form_detected))
    table.add_row("Final path", result.final_path or "—")
    console.print(table)
    console.print(result.note)
    if not result.reachable:
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
