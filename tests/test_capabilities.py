from f670l_monitor.capabilities import CapabilityStatus, capability_report


def test_router_capabilities_start_unknown():
    report = capability_report()
    assert report
    assert all(item.status is CapabilityStatus.UNKNOWN for item in report)
    assert {item.key for item in report} >= {
        "dhcp_leases",
        "wifi_clients",
        "per_device_traffic",
        "dns_query_log",
    }
