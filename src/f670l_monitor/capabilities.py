from dataclasses import dataclass
from enum import StrEnum


class CapabilityStatus(StrEnum):
    UNKNOWN = "unknown"
    CONFIRMED = "confirmed"
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True)
class Capability:
    key: str
    description: str
    status: CapabilityStatus = CapabilityStatus.UNKNOWN
    evidence: str | None = None


DEFAULT_CAPABILITIES = (
    Capability("dhcp_leases", "DHCP lease table and client identity"),
    Capability("wifi_clients", "Associated Wi-Fi clients per radio"),
    Capability("arp_neighbors", "ARP or IPv6 neighbor table"),
    Capability("dns_query_log", "Router-side DNS query history"),
    Capability("per_device_traffic", "Upload/download counters attributed to a device"),
    Capability("system_logs", "Read-only system log access"),
    Capability("snmp", "Read-only SNMP telemetry"),
)


def capability_report() -> tuple[Capability, ...]:
    """Return conservative defaults until each feature is evidenced on this firmware."""
    return DEFAULT_CAPABILITIES
