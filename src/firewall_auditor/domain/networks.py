"""CIDR and port-range maths built on the standard-library ``ipaddress`` module.

Exposure classification is deliberately explicit rather than relying on
``ipaddress`` private/global flags: the documentation ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) used throughout the synthetic
sample data are treated as *public* example addresses, which is how they are
meant to be read in this teaching project.
"""

from __future__ import annotations

import ipaddress

Network = ipaddress.IPv4Network | ipaddress.IPv6Network

ANY_IPV4 = ipaddress.ip_network("0.0.0.0/0")
ANY_IPV6 = ipaddress.ip_network("::/0")

# RFC 1918 private ranges plus loopback, link-local and IPv6 ULA.
_PRIVATE_RANGES: tuple[Network, ...] = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "fc00::/7",
        "fe80::/10",
        "::1/128",
    )
)

ANY_ALIASES = {"any", "*", "all", "0.0.0.0/0", "::/0"}


def parse_network(value: str) -> Network:
    """Parse a CIDR, a bare IP address, or an ``any`` alias into a network.

    Host bits are normalised away (``10.0.1.10/24`` becomes ``10.0.1.0/24``),
    matching how most firewall platforms store the rule.
    """
    if value is None:
        raise ValueError("network value is required")
    text = str(value).strip().lower()
    if not text:
        raise ValueError("network value is empty")
    if text in ANY_ALIASES:
        return ANY_IPV4
    try:
        if "/" in text:
            return ipaddress.ip_network(text, strict=False)
        address = ipaddress.ip_address(text)
        return ipaddress.ip_network(f"{address}/{address.max_prefixlen}")
    except ValueError as exc:
        raise ValueError(f"invalid network or address: {value!r}") from exc


def is_any_network(network: Network) -> bool:
    """True for 0.0.0.0/0 or ::/0 — the whole address space."""
    return network.prefixlen == 0


def _same_version(a: Network, b: Network) -> bool:
    return a.version == b.version


def network_contains(outer: Network, inner: Network) -> bool:
    """True when every address in ``inner`` is also in ``outer``."""
    if not _same_version(outer, inner):
        return False
    return inner.subnet_of(outer)


def networks_overlap(a: Network, b: Network) -> bool:
    """True when the two networks share at least one address."""
    if not _same_version(a, b):
        return False
    return a.overlaps(b)


def is_private_network(network: Network) -> bool:
    """True when the network sits entirely inside a private/special range."""
    if is_any_network(network):
        return False
    return any(
        _same_version(network, private) and network.subnet_of(private)
        for private in _PRIVATE_RANGES
    )


def exposure(network: Network) -> str:
    """Classify a network as ``any``, ``private``, ``mixed`` or ``public``.

    ``mixed`` means the block spans both private and public space (for
    example 0.0.0.0/1), which is almost always a configuration mistake.
    """
    if is_any_network(network):
        return "any"
    if is_private_network(network):
        return "private"
    overlaps_private = any(
        _same_version(network, private) and network.overlaps(private)
        for private in _PRIVATE_RANGES
    )
    if overlaps_private:
        return "mixed"
    return "public"


def cidr_breadth(network: Network) -> str:
    """Bucket a network by size: any / very_broad / broad / moderate / narrow / host."""
    if is_any_network(network):
        return "any"
    prefix = network.prefixlen
    if network.version == 4:
        if prefix <= 8:
            return "very_broad"
        if prefix < 16:
            return "broad"
        if prefix < 24:
            return "moderate"
        if prefix < 32:
            return "narrow"
        return "host"
    if prefix <= 32:
        return "very_broad"
    if prefix < 48:
        return "broad"
    if prefix < 64:
        return "moderate"
    if prefix < 128:
        return "narrow"
    return "host"


def address_count(network: Network) -> int:
    """Number of addresses in the network."""
    return network.num_addresses


# --------------------------------------------------------------------------
# Port ranges
# --------------------------------------------------------------------------

MIN_PORT = 1
MAX_PORT = 65535


def _validate_port(port: int) -> int:
    if not MIN_PORT <= port <= MAX_PORT:
        raise ValueError(f"port out of range (1-65535): {port}")
    return port


def parse_port_spec(spec: str | int | None) -> list[tuple[int, int]]:
    """Parse a port specification into a list of ``(start, end)`` ranges.

    Accepts ``any`` / ``*`` (all ports), a single port (``443``), a range
    (``8000-8100``) and comma-separated lists (``22,80,443``). A rule stores
    one range, so the importer expands a list into one rule per range.
    """
    if spec is None:
        return [(MIN_PORT, MAX_PORT)]
    if isinstance(spec, int):
        return [(_validate_port(spec), _validate_port(spec))]
    text = str(spec).strip().lower()
    if text in {"", "any", "*", "all"}:
        return [(MIN_PORT, MAX_PORT)]
    ranges: list[tuple[int, int]] = []
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_text, _, end_text = part.partition("-")
            try:
                start, end = int(start_text), int(end_text)
            except ValueError as exc:
                raise ValueError(f"invalid port range: {part!r}") from exc
            _validate_port(start)
            _validate_port(end)
            if start > end:
                raise ValueError(f"port range start exceeds end: {part!r}")
            ranges.append((start, end))
        else:
            try:
                port = int(part)
            except ValueError as exc:
                raise ValueError(f"invalid port: {part!r}") from exc
            ranges.append((_validate_port(port), _validate_port(port)))
    if not ranges:
        raise ValueError(f"invalid port specification: {spec!r}")
    return ranges


def format_port_range(start: int | None, end: int | None) -> str:
    """Human-readable port range: ``any``, ``443`` or ``8000-8100``."""
    if start is None or end is None:
        return "any"
    if start == MIN_PORT and end == MAX_PORT:
        return "any"
    if start == end:
        return str(start)
    return f"{start}-{end}"


def ports_overlap(a_start: int, a_end: int, b_start: int, b_end: int) -> bool:
    return a_start <= b_end and b_start <= a_end


def port_range_contains(
    outer_start: int, outer_end: int, inner_start: int, inner_end: int
) -> bool:
    return outer_start <= inner_start and inner_end <= outer_end


def covers_all_ports(start: int | None, end: int | None) -> bool:
    return start is not None and start <= MIN_PORT and (end or 0) >= MAX_PORT


def port_count(start: int, end: int) -> int:
    return end - start + 1
