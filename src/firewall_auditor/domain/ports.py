"""Catalogue of ports that should rarely be reachable from untrusted networks.

This is a small, opinionated teaching catalogue — not a vendor threat feed.
Management ports (SSH/RDP/VNC) are handled by their own check so they are not
double-reported as generic dangerous ports.
"""

from __future__ import annotations

# port -> (service name, why exposure is risky)
DANGEROUS_PORTS: dict[int, tuple[str, str]] = {
    21: ("FTP", "cleartext credentials and file transfer"),
    23: ("Telnet", "cleartext remote administration"),
    69: ("TFTP", "unauthenticated file transfer"),
    111: ("RPCbind", "service enumeration and amplification risk"),
    135: ("MS RPC", "Windows RPC endpoint mapper exposure"),
    137: ("NetBIOS name service", "legacy Windows name resolution exposure"),
    138: ("NetBIOS datagram", "legacy Windows browsing exposure"),
    139: ("NetBIOS session", "legacy SMB session exposure"),
    445: ("SMB", "file-sharing protocol with a long exploitation history"),
    1433: ("Microsoft SQL Server", "database should never face untrusted networks"),
    1521: ("Oracle Database", "database listener exposure"),
    2049: ("NFS", "network file system export exposure"),
    3306: ("MySQL", "database should never face untrusted networks"),
    5432: ("PostgreSQL", "database should never face untrusted networks"),
    6379: ("Redis", "in-memory store often deployed without authentication"),
    9200: ("Elasticsearch", "search index exposure and data leakage"),
    11211: ("Memcached", "unauthenticated cache and UDP amplification risk"),
    27017: ("MongoDB", "database should never face untrusted networks"),
}

# Remote-administration ports: reachable only via VPN / jump host in a
# well-run network, so any public exposure is reported separately.
MANAGEMENT_PORTS: dict[int, str] = {
    22: "SSH",
    3389: "RDP",
    5900: "VNC",
}

# Cleartext services worth calling out in report wording.
CLEARTEXT_PORTS: dict[int, str] = {
    21: "FTP",
    23: "Telnet",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
}


def dangerous_ports_in_range(
    start: int, end: int, *, exclude_management: bool = True
) -> list[tuple[int, str, str]]:
    """Dangerous ports inside ``[start, end]`` as (port, service, reason)."""
    found = []
    for port, (service, reason) in sorted(DANGEROUS_PORTS.items()):
        if exclude_management and port in MANAGEMENT_PORTS:
            continue
        if start <= port <= end:
            found.append((port, service, reason))
    return found


def management_ports_in_range(start: int, end: int) -> list[tuple[int, str]]:
    """Management ports inside ``[start, end]`` as (port, service)."""
    return [
        (port, service)
        for port, service in sorted(MANAGEMENT_PORTS.items())
        if start <= port <= end
    ]


def service_name(port: int) -> str:
    """Best-known service name for a port, or an empty string."""
    if port in DANGEROUS_PORTS:
        return DANGEROUS_PORTS[port][0]
    if port in MANAGEMENT_PORTS:
        return MANAGEMENT_PORTS[port]
    return CLEARTEXT_PORTS.get(port, "")
