# F670L Household Network Monitor

A consent-based, read-only monitoring platform for the PLDT ZTE ZXHN F670L.

## Current status

**Phase 1 — project foundation and safe router reconnaissance.** The collector is deliberately read-only. It does not change WAN, VLAN, GPON, TR-069, Wi-Fi, DHCP, DNS, firewall, or router configuration.

Router firmware and ISP customizations vary. This project does not assume that endpoints documented for other ZTE F670 variants are available on the F670L. Capabilities must be discovered and verified against the target device before they are enabled.

## Goals

- Identify connected devices using router-provided DHCP/client information where available.
- Record online/offline observations and connection sessions.
- Collect DNS metadata only where clients use a monitored resolver.
- Add per-device traffic accounting only when the router or a local sensor exposes reliable attribution.
- Provide a dashboard, alerting, and configurable 90-day raw-event retention.

## Privacy and technical limits

- Use only with the knowledge and authorization of household members.
- HTTPS page contents, credentials, messages, and URL paths are not collected.
- DNS-based domain visibility is incomplete when clients use encrypted DNS, VPNs, or another resolver.
- A router-wide byte counter is not per-device usage.
- No TLS interception, credential capture, stealth monitoring, or security-control bypass is part of this project.

## Architecture

1. **Router adapter:** read-only HTTP session and capability probes for the F670L web UI.
2. **Collector:** scheduled observations with timestamps and normalized device records.
3. **Telemetry:** optional monitored DNS resolver and, if needed, a separate local traffic sensor.
4. **Storage:** PostgreSQL for devices, sessions, DNS events, traffic samples, and aggregates.
5. **Dashboard:** device inventory, timelines, domain summaries, and usage views.

## Development

Python 3.11 or newer is required.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest
f670l-monitor probe
```

Copy `.env.example` to `.env` and set the router URL and credentials locally. Never commit credentials or router exports.

See [docs/router-reconnaissance.md](docs/router-reconnaissance.md) and [docs/data-model.md](docs/data-model.md).
