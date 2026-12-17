"""Read-only node diagnostics. Only fixed check names and statuses leave here."""

import os
import sqlite3
import stat
from collections.abc import Callable
from typing import Literal

from pydantic import ValidationError

from backup import REQUIRED, server_identity, store_at
from bootstrap import NetworkCommands, egress_device, forwarding_rules
from errors import ControlPlaneError
from psk import load_cipher
from settings import Settings

type Results = dict[str, Literal["ok", "warning", "error"]]


def _permissions(settings: Settings) -> bool:
    root = settings.data_dir
    files = REQUIRED | ({"psk_master.key"} & set(os.listdir(root)))
    return (
        stat.S_ISDIR(root.lstat().st_mode)
        and not root.stat().st_mode & 0o022
        and all((root / name).lstat().st_mode == stat.S_IFREG | 0o600 for name in files)
    )


def _interface(settings: Settings, commands: NetworkCommands) -> bool:
    interface = settings.interface
    rows = commands.json(["ip", "-j", "address", "show", "dev", interface])
    (row,) = rows
    (address,) = row["addr_info"]
    expected = settings.server_address
    return bool(
        "UP" in row["flags"]
        and row["mtu"] == settings.mtu
        and address["family"] == "inet"
        and address["local"] == str(expected.ip)
        and address["prefixlen"] == expected.network.prefixlen
        and commands.run(["wg", "show", interface, "listen-port"]).strip()
        == str(settings.listen_port)
        and commands.run(["wg", "show", interface, "public-key"]).strip()
        == server_identity(settings.data_dir, settings)
    )


def diagnose(environment: dict[str, str] | None = None) -> Results:
    """An explicit environment denotes an offline, read-only helper mount."""
    try:
        settings = (
            Settings.load()
            if environment is None
            else Settings.from_environment(environment)
        )
    except ValidationError as exc:
        return {f"configuration.{error['loc'][0]}": "error" for error in exc.errors()}
    results: Results = {"configuration": "ok"}

    def check(
        name: str, probe: Callable[[], object], *, optional: bool = False
    ) -> None:
        try:
            if probe() is False:
                raise ValueError
            results[name] = "ok"
        except (
            ControlPlaneError,
            OSError,
            sqlite3.Error,
            ValueError,
            KeyError,
            TypeError,
        ):
            results[name] = "warning" if optional else "error"

    root = settings.data_dir
    check("storage.permissions", lambda: _permissions(settings))
    check("storage.sqlite", store_at(root, settings).inspect)
    check("server.identity", lambda: server_identity(root, settings))
    if (root / "psk_master.key").exists():
        check(
            "storage.psk_master",
            lambda: load_cipher(root / "psk_master.key", repair=False),
        )
    if environment is not None:
        results["network.offline"] = "warning"
        return results

    commands = NetworkCommands(settings.command_timeout)
    check("wireguard.interface", lambda: _interface(settings, commands))
    check(
        "ipv4.forwarding",
        lambda: commands.run(["sysctl", "-n", "net.ipv4.ip_forward"]).strip() == "1",
    )
    try:
        links = commands.json(["ip", "-j", "-details", "link", "show"])
        egress = egress_device(settings, commands, links)
    except ControlPlaneError:
        results["network.egress"] = "error"
        return results
    results["network.egress"] = "ok"
    for rule in forwarding_rules(settings, egress):
        check(
            rule.name,
            lambda rule=rule: commands.matches(rule),
            optional=rule.table == "mangle",
        )
    return results
