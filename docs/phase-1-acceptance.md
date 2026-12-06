# Phase 1 acceptance

Phase 1 establishes a safe and testable foundation. It does not claim the router has been fully integrated.

## Deliverables

- [x] Repository structure and local configuration template
- [x] Read-only root-page reachability probe
- [x] Explicit capability registry defaulting to UNKNOWN
- [x] Unit tests for the HTTP probe and capability registry
- [x] GitHub Actions test workflow
- [x] Router reconnaissance and telemetry model documentation

## Exit criteria

- [ ] CI passes on supported Python versions
- [ ] Probe is run from a device on the household LAN
- [ ] Router UI pages and data sources are verified on firmware V10P.0.11P2N3
- [ ] No router settings are changed during discovery

## Important

A capability remains UNKNOWN until actual evidence from this exact firmware is collected. Candidate endpoints from other ZTE models are not accepted as proof. Interface-wide counters are never treated as per-device counters.
