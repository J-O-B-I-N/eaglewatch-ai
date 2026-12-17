import ipaddress
from pathlib import Path

# Linux hands ports in this range to client programs automatically.
EPHEMERAL_RANGE_FILE = Path("/proc/sys/net/ipv4/ip_local_port_range")
DEFAULT_EPHEMERAL_RANGE = (32768, 60999)

# DHCPv4 and DHCPv6 client ports: normal address assignment, not a service.
DHCP_CLIENT_PORTS = {68, 546}

ALL_IPV4 = "all IPv4 interfaces"
ALL_IPV6 = "all IPv6 interfaces"
SPECIFIC_ADDRESS = "a specific non-loopback address"


def detect_process_anomalies(processes):

    alerts = []

    for process in processes:

        if process["cpu_percent"] > 80:

            alerts.append({
                "type": "HIGH_CPU",
                "process": process["name"],
                "pid": process["pid"],
                "severity": "WARNING",
                "message": "Process has high CPU usage."
            })

        if process["memory_mb"] > 1024:

            alerts.append({
                "type": "HIGH_MEMORY",
                "process": process["name"],
                "pid": process["pid"],
                "severity": "WARNING",
                "message": "Process is using more than 1 GB memory."
            })

    return alerts


def get_ephemeral_port_range():
    """Return the (low, high) range of automatically assigned client ports."""
    try:
        low, high = EPHEMERAL_RANGE_FILE.read_text().split()
        return int(low), int(high)
    except (OSError, ValueError):
        return DEFAULT_EPHEMERAL_RANGE


def classify_bind_address(address):
    """Describe where a socket is bound, or None for loopback/invalid values."""
    if not isinstance(address, str):
        return None

    try:
        # Drop an IPv6 zone such as the "%eth0" in "fe80::1%eth0".
        parsed = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return None

    # Treat "::ffff:127.0.0.1" as the IPv4 address it represents.
    parsed = getattr(parsed, "ipv4_mapped", None) or parsed

    if parsed.is_loopback:
        return None

    if parsed.is_unspecified:
        return ALL_IPV4 if parsed.version == 4 else ALL_IPV6

    return SPECIFIC_ADDRESS


def is_reviewable_udp_socket(port, ephemeral_range):
    """Return True only when the evidence suggests more than a UDP client."""
    # Reports without this field cannot separate services from clients.
    if port.get("remote_connected") is not False:
        return False

    if port["port"] in DHCP_CLIENT_PORTS:
        return False

    low, high = ephemeral_range
    return not low <= port["port"] <= high


def build_exposure_message(protocol, scopes):
    """Describe the binding without claiming that outsiders can reach it."""
    location = " and ".join(
        scope for scope in (ALL_IPV4, ALL_IPV6, SPECIFIC_ADDRESS)
        if scope in scopes
    )

    if protocol == "TCP":
        return (
            f"TCP service is listening on {location}. "
            "Review whether this exposure is necessary. "
            "External accessibility has not been confirmed."
        )

    return (
        f"UDP socket is bound on {location}. "
        "UDP has no listening state, so this may not be a service. "
        "Review whether it is necessary. "
        "External accessibility has not been confirmed."
    )


def detect_network_anomalies(ports):

    ephemeral_range = get_ephemeral_port_range()
    services = {}

    for port in ports:

        protocol = port["protocol"]
        scope = classify_bind_address(port["local_address"])

        if protocol not in ("TCP", "UDP") or scope is None:
            continue

        if protocol == "UDP" and not is_reviewable_udp_socket(
            port, ephemeral_range
        ):
            continue

        # One alert per service, even if it is bound to several addresses.
        key = (protocol, port["port"], port["process"])
        services.setdefault(key, set()).add(scope)

    alerts = []

    for (protocol, port_number, process), scopes in services.items():

        alerts.append({
            "type": "NETWORK_EXPOSURE",
            "protocol": protocol,
            "port": port_number,
            "process": process,
            "severity": "WARNING" if protocol == "TCP" else "INFO",
            "message": build_exposure_message(protocol, scopes)
        })

    return alerts
