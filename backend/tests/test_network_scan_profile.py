"""
Network assessment profiles must match the UI and the integrated server:
Quick Web is 6 ports, Windows Enterprise is 18, and the UI host field is targetHost.
"""
from app.routers.assessments import (
    IN_MEMORY_ASSESSMENTS,
    IN_MEMORY_TARGETS,
    QUICK_WEB_PORTS,
    WINDOWS_ENTERPRISE_PORTS,
    NetworkScanRequest,
    scan_network_endpoint,
    select_network_ports,
)


def test_named_profiles_select_the_documented_port_sets():
    assert select_network_ports("QUICK_WEB", None) == QUICK_WEB_PORTS
    assert len(QUICK_WEB_PORTS) == 6

    # A custom list sent alongside a named profile must not replace that profile.
    enterprise = select_network_ports("WINDOWS_ENTERPRISE", "22, 80")
    assert enterprise == WINDOWS_ENTERPRISE_PORTS
    assert len(enterprise) == 18
    assert 3389 in enterprise

    custom = select_network_ports("CUSTOM_BOUNDED", "22, 80, 443, 99999, 0, abc, 22")
    assert custom == [22, 80, 443]

    # Empty or invalid custom input falls back to the enterprise set.
    assert select_network_ports("CUSTOM_BOUNDED", "nope") == WINDOWS_ENTERPRISE_PORTS


def test_scan_endpoint_accepts_target_host_and_quick_web_profile():
    before_targets = len(IN_MEMORY_TARGETS)
    before_runs = len(IN_MEMORY_ASSESSMENTS)
    try:
        quick_scan = scan_network_endpoint(
            NetworkScanRequest(targetHost="portal.myx-defense-demo.org", profile="QUICK_WEB")
        )
        assert quick_scan.get("error") is None
        assert [row["port"] for row in quick_scan["results"]] == QUICK_WEB_PORTS
        assert quick_scan["stats"]["scanned"] == 6

        # The previous request used the UI field. A bare target with QUICK_WEB
        # must not expand to the old 23-port default.
        named_target = scan_network_endpoint(
            NetworkScanRequest(target="api.myx-defense-demo.org", profile="QUICK_WEB", customPorts="21,23")
        )
        assert [row["port"] for row in named_target["results"]] == QUICK_WEB_PORTS
    finally:
        # New records are inserted at the front of these lists.
        added_targets = len(IN_MEMORY_TARGETS) - before_targets
        added_runs = len(IN_MEMORY_ASSESSMENTS) - before_runs
        if added_targets:
            del IN_MEMORY_TARGETS[:added_targets]
        if added_runs:
            del IN_MEMORY_ASSESSMENTS[:added_runs]
