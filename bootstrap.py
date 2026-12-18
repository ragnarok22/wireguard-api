"""The sole owner of container interface, server identity, and IPv4 forwarding."""

import json
import os
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING, Any, NamedTuple

from commands import run_command
from errors import ControlPlaneError, StorageError, WireGuardError
from keys import (
    publish_private,
    read_private,
    read_private_text,
    staged_private,
    unique_fields,
    validate_nonzero_key,
)
from networking import is_interface_name
from storage_lock import StorageLock, directory_lock

if TYPE_CHECKING:
    from settings import Settings


class Rule(NamedTuple):
    name: str
    table: str
    chain: str
    args: list[str]
    enabled: bool = True

    def command(self, operation: str) -> list[str]:
        return [
            "iptables",
            "-w",
            "5",
            "-t",
            self.table,
            operation,
            self.chain,
            *self.args,
        ]


class NetworkCommands:
    def __init__(self, timeout: float) -> None:
        self.timeout = timeout

    def run(self, args: list[str], input_text: str | None = None) -> str:
        try:
            return run_command(args, timeout=self.timeout, input_text=input_text)
        except subprocess.CalledProcessError as error:
            # Only iptables -C's documented "rule absent" exit is recoverable.
            if args[0] == "iptables" and "-C" in args and error.returncode == 1:
                return "absent"
            raise WireGuardError("Bootstrap command failed") from None
        except OSError, subprocess.TimeoutExpired:
            raise WireGuardError("Bootstrap command failed") from None

    def json(self, args: list[str]) -> list[dict[str, Any]]:
        try:
            value = json.loads(self.run(args))
            if not isinstance(value, list) or any(
                not isinstance(item, dict) for item in value
            ):
                raise ValueError
            return value
        except ValueError, TypeError:
            raise WireGuardError("Invalid bootstrap command response") from None

    def matches(self, rule: Rule) -> bool:
        return (self.run(rule.command("-C")) != "absent") == rule.enabled


def pinned_key(
    path: Path, binding: dict[str, str], *, repair: bool = True
) -> str | None:
    """Return None only for the exact pre-pin manifest."""

    value = json.loads(
        read_private_text(path, 512, repair=repair), object_pairs_hook=unique_fields
    )
    if value == binding:
        return None
    if not isinstance(value, dict):
        raise ValueError
    public = value.pop("server_public_key", None)
    if value != binding or not isinstance(public, str):
        raise ValueError
    return validate_nonzero_key(public)


def _load_identity(
    settings: Settings, commands: NetworkCommands, files: set[str]
) -> tuple[str, str]:
    binding = {
        "interface": settings.interface,
        "server_address": str(settings.server_address),
    }
    manifest = settings.data_dir / "bootstrap.json"
    key = settings.data_dir / "server_private.key"
    has_manifest = manifest.name in files
    if has_manifest:
        pinned = pinned_key(manifest, binding)
    else:
        pinned = None
        # SQLite nodes always had a manifest. Only a pre-SQLite volume or a
        # first boot interrupted after key publication can lack one.
        if "psk_master.key" in files or any(
            name.startswith("peers.sqlite3") for name in files
        ):
            raise ValueError
        if key.name not in files and "peers.json" not in files:
            generated = validate_nonzero_key(commands.run(["wg", "genkey"]).strip())
            publish_private(key, generated + "\n")

    private = read_private(key)
    public = validate_nonzero_key(
        commands.run(["wg", "pubkey"], private + "\n").strip()
    )
    if pinned is None:
        content = json.dumps({**binding, "server_public_key": public}) + "\n"
        with staged_private(manifest, content) as temporary:
            # Recheck the inputs after fsync, immediately before publication.
            if read_private(key) != private:
                raise ValueError
            if has_manifest:
                if pinned_key(manifest, binding) is not None:
                    raise ValueError
                os.replace(temporary, manifest)
            else:
                os.link(temporary, manifest)
    elif pinned != public:
        raise ValueError
    if pinned_key(manifest, binding) != public or read_private(key) != private:
        raise ValueError
    return private, public


def _identity(settings: Settings, commands: NetworkCommands) -> tuple[str, str]:
    try:
        settings.data_dir.mkdir(parents=True, exist_ok=True)
        # Serialize manifest publication separately from the service lifetime.
        lock = StorageLock(settings.data_dir / ".bootstrap.lock", 0)
        with directory_lock(settings.data_dir) as directory, lock.acquire():
            return _load_identity(settings, commands, set(os.listdir(directory)))
    except OSError, ValueError, StorageError:
        raise ControlPlaneError("Invalid or inaccessible bootstrap identity") from None


def inspect_interface(
    settings: Settings,
    commands: NetworkCommands,
    public: str,
    *,
    allow_unconfigured: bool = False,
) -> dict[str, Any]:
    """Check the entire address list and live identity before trusting the link."""
    interface = settings.interface
    rows = commands.json(["ip", "-j", "address", "show", "dev", interface])
    if len(rows) != 1 or not isinstance(rows[0].get("addr_info"), list):
        raise ControlPlaneError("Invalid bootstrap interface addresses")
    actual = rows[0]["addr_info"]
    expected = settings.server_address
    if actual or not allow_unconfigured:
        if (
            len(actual) != 1
            or not isinstance(actual[0], dict)
            or actual[0].get("family") != "inet"
            or actual[0].get("local") != str(expected.ip)
            or actual[0].get("prefixlen") != expected.network.prefixlen
        ):
            raise ControlPlaneError("Bootstrap interface address mismatch")
    current = commands.run(["wg", "show", interface, "public-key"]).strip()
    if current != public and not (allow_unconfigured and current == "(none)"):
        raise ControlPlaneError("Bootstrap interface key mismatch")
    return rows[0]


def bootstrap(settings: Settings) -> str:
    """Configure the network and return the validated server public key.

    The volume pins interface, address and public key. Intentional migrations
    require an explicit volume migration rather than silently rekeying or moving
    an existing control plane. No peer keys or subprocess output enter errors.
    """
    commands = NetworkCommands(settings.command_timeout)
    private, public = _identity(settings, commands)
    interface = settings.interface
    links = commands.json(["ip", "-j", "-details", "link", "show"])
    selected = [link for link in links if link.get("ifname") == interface]
    if selected:
        info = selected[0].get("linkinfo")
        if (
            len(selected) != 1
            or not isinstance(info, dict)
            or info.get("info_kind") != "wireguard"
        ):
            raise ControlPlaneError("Bootstrap interface is not WireGuard")
    else:
        commands.run(["ip", "link", "add", "dev", interface, "type", "wireguard"])

    link = inspect_interface(settings, commands, public, allow_unconfigured=True)
    egress = egress_device(settings, commands, links)

    if not link["addr_info"]:
        commands.run(
            ["ip", "address", "add", str(settings.server_address), "dev", interface]
        )
    commands.run(
        [
            "wg",
            "set",
            interface,
            "listen-port",
            str(settings.listen_port),
            "private-key",
            "/dev/stdin",
        ],
        private + "\n",
    )
    commands.run(
        ["ip", "link", "set", "dev", interface, "mtu", str(settings.mtu), "up"]
    )
    if commands.run(["sysctl", "-n", "net.ipv4.ip_forward"]).strip() != "1":
        commands.run(["sysctl", "-w", "net.ipv4.ip_forward=1"])
    for rule in forwarding_rules(settings, egress):
        if not commands.matches(rule):
            commands.run(rule.command("-A" if rule.enabled else "-D"))
    return public


def egress_device(
    settings: Settings, commands: NetworkCommands, links: list[dict[str, Any]]
) -> str:
    egress = settings.egress_interface
    if egress is None:
        routes = commands.json(["ip", "-j", "route", "get", "1.1.1.1"])
        if len(routes) != 1:
            raise ControlPlaneError("No unambiguous bootstrap egress route")
        egress = routes[0].get("dev")
    if not is_interface_name(egress) or egress == settings.interface:
        raise ControlPlaneError("Invalid bootstrap egress interface")
    if not any(link.get("ifname") == egress for link in links):
        raise ControlPlaneError("Bootstrap egress interface does not exist")
    return egress


def forwarding_rules(settings: Settings, egress: str) -> list[Rule]:
    network = str(settings.server_address.network)
    interface = settings.interface
    rules = []
    # Both SYN and SYN-ACK advertise an MSS. Only manage our tagged rules
    # on the two forwarding paths between this pool and the egress interface.
    for name, incoming, outgoing, selector in (
        ("mss.out", interface, egress, "-s"),
        ("mss.in", egress, interface, "-d"),
    ):
        rules.append(
            Rule(
                name,
                "mangle",
                "FORWARD",
                [
                    "-i",
                    incoming,
                    "-o",
                    outgoing,
                    selector,
                    network,
                    "-p",
                    "tcp",
                    "--tcp-flags",
                    "SYN,RST",
                    "SYN",
                    "-m",
                    "comment",
                    "--comment",
                    "wireguard-api-mss",
                    "-j",
                    "TCPMSS",
                    "--clamp-mss-to-pmtu",
                ],
                enabled=settings.mss_clamping,
            )
        )
    rules.append(
        Rule(
            "nat.masquerade",
            "nat",
            "POSTROUTING",
            ["-s", network, "-o", egress, "-j", "MASQUERADE"],
        )
    )
    rules.append(
        Rule(
            "forward.out",
            "filter",
            "FORWARD",
            ["-i", interface, "-o", egress, "-s", network, "-j", "ACCEPT"],
        )
    )
    rules.append(
        Rule(
            "forward.in",
            "filter",
            "FORWARD",
            [
                "-i",
                egress,
                "-o",
                interface,
                "-d",
                network,
                "-m",
                "conntrack",
                "--ctstate",
                "ESTABLISHED,RELATED",
                "-j",
                "ACCEPT",
            ],
        )
    )
    return rules
