import ipaddress


def normalize_ip(value: str) -> str:
    """Canonical text for a single IP, or raise ValueError."""
    addr = ipaddress.ip_address(value.strip())
    if addr.version == 6:
        if getattr(addr, "scope_id", None):
            raise ValueError("IPv6 scope ids are not supported")
        if addr.ipv4_mapped:
            addr = addr.ipv4_mapped   # ::ffff:1.2.3.4 is the same host as 1.2.3.4
    return str(addr)