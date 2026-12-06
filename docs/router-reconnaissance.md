# F670L router reconnaissance

## Known target

- Device: PLDT ZTE ZXHN F670L
- Firmware observed in the supplied router UI: V10P.0.11P2N3
- Router UI: local address 192.168.1.1
- WAN configuration previously observed: Internet_tr069_wan, NAT enabled, VLAN 1030

These details identify the target only. They are not permission to modify WAN, VLAN, GPON, TR-069, DHCP, DNS, firewall, or Wi-Fi settings.

## Established versus unknown

The router LAN status page exposed interface-level counters. These are not individual device usage counters.

A third-party integration documents candidate pages for other ZTE F670 firmware families. That does not prove the paths work on this F670L firmware. Test candidates read-only and verify response formats before implementing them.

## Reconnaissance sequence

1. Confirm the root page responds to a GET request.
2. Inspect the normal UI locally while logged in.
3. Record availability of DHCP leases, WLAN associated clients, ARP/neighbors, system logs, DNS logs, SNMP/syslog support, and per-client traffic counters.
4. Record sanitized page names and response structures only. Do not export passwords, cookies, tokens, serial numbers, GPON identifiers, or public IP addresses.
5. Implement adapters only for confirmed endpoints.
6. Use a low polling frequency and one router session; stop if the UI reports session conflicts or connectivity changes.

## Capability acceptance criteria

| Capability | Evidence required | Status |
|---|---|---|
| Router reachability | Successful read-only GET | Not tested from local network |
| DHCP leases | Actual lease records from this firmware | Unknown |
| Wi-Fi clients | Actual associated-client records | Unknown |
| Per-device traffic | Counters keyed to stable device identity | Unknown |
| DNS query history | Query log or monitored resolver telemetry | Unknown |
| System log export | Read-only log page or supported export | Unknown |

## Safety rules

- Never submit configuration forms or invoke reboot/reset actions.
- Do not change WAN, VLAN 1030, GPON, TR-069, NAT, DHCP, DNS, firewall, or wireless settings.
- Do not brute-force paths or credentials.
- Keep credentials in local environment variables only.
- Do not represent router-wide interface counters as per-device usage.
