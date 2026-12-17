"""Interface and client address rules shared by configuration and runtime code."""

import re
from ipaddress import IPv4Interface
from typing import TypeGuard


def is_interface_name(value: object) -> TypeGuard[str]:
    return (
        isinstance(value, str)
        and value not in (".", "..")
        and re.fullmatch(r"[A-Za-z0-9_.][A-Za-z0-9_.-]{0,14}", value) is not None
    )


def client_address(address: str, server: IPv4Interface) -> str:
    """Normalize a bare IPv4 address or /32 and exclude reserved pool addresses."""
    client = IPv4Interface(address)
    network = server.network
    if (
        client.network.prefixlen != 32
        or client.ip not in network
        or client.ip in (server.ip, network.network_address, network.broadcast_address)
    ):
        raise ValueError("Expected an available IPv4 client address")
    return str(client.ip)
