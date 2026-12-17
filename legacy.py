"""Validate an entire legacy inventory without modifying its original file."""

import json
import os
import stat
from ipaddress import IPv4Interface
from pathlib import Path

from errors import StorageError
from keys import validate_nonzero_key
from networking import client_address


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("Duplicate legacy JSON key")
        result[name] = value
    return result


def read_legacy(path: Path | None, server: IPv4Interface) -> list[tuple[str, str]]:
    if path is None:
        return []
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, encoding="utf-8") as stream:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise StorageError("Cannot read legacy inventory")
            text = stream.read()
    except FileNotFoundError:
        return []
    except OSError, UnicodeError:
        raise StorageError("Cannot read legacy inventory") from None
    try:
        inventory = json.loads(text, object_pairs_hook=_unique_object)
        if not isinstance(inventory, dict):
            raise ValueError("Expected a legacy inventory object")
        peers: list[tuple[str, str]] = []
        addresses: set[str] = set()
        for public_key, data in inventory.items():
            validate_nonzero_key(public_key)
            if not isinstance(data, dict) or set(data) != {"allowed_ips"}:
                raise ValueError("Invalid legacy peer record")
            ips = data["allowed_ips"]
            if not isinstance(ips, list) or len(ips) != 1:
                raise ValueError("Expected one legacy client address")
            if not isinstance(ips[0], str) or not ips[0].endswith("/32"):
                raise ValueError("Expected an IPv4 /32")
            address = client_address(ips[0], server)
            if address in addresses:
                raise ValueError("Duplicate legacy client address")
            addresses.add(address)
            peers.append((public_key, address))
        return peers
    except ValueError, RecursionError:
        raise StorageError("Invalid legacy inventory; original preserved") from None
