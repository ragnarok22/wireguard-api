"""The sole owner of container interface, server identity, and IPv4 forwarding."""

import json
import subprocess
from typing import TYPE_CHECKING, Any

from commands import run_command
from errors import ControlPlaneError, WireGuardError
from keys import publish_private, read_private, validate_key
from networking import is_interface_name

if TYPE_CHECKING:
    from settings import Settings


class _Commands:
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

    def rule(
        self, table: str, chain: str, args: list[str], *, enabled: bool = True
    ) -> None:
        prefix = ["iptables", "-w", "5", "-t", table]
        present = self.run([*prefix, "-C", chain, *args]) != "absent"
        if present != enabled:
            self.run([*prefix, "-A" if enabled else "-D", chain, *args])


def _identity(settings: Settings, commands: _Commands) -> tuple[str, str]:
    try:
        settings.data_dir.mkdir(parents=True, exist_ok=True)
        binding = {
            "interface": settings.interface,
            "server_address": str(settings.server_address),
        }
        identity_file = settings.data_dir / "bootstrap.json"
        if not identity_file.exists():
            publish_private(identity_file, json.dumps(binding) + "\n")
        if json.loads(identity_file.read_text(encoding="ascii")) != binding:
            raise ValueError("Bootstrap identity mismatch")
        path = settings.data_dir / "server_private.key"
        try:
            private = read_private(path)
        except FileNotFoundError:
            private = validate_key(commands.run(["wg", "genkey"]).strip())
            publish_private(path, private + "\n")
            private = read_private(path)
        public = validate_key(commands.run(["wg", "pubkey"], private + "\n").strip())
        return private, public
    except OSError, ValueError:
        raise ControlPlaneError("Invalid or inaccessible bootstrap identity") from None


def bootstrap(settings: Settings) -> None:
    """Ensure the configured identity and network, repairing partial startup.

    The volume pins interface/address in bootstrap.json. Intentional migrations
    require an explicit volume migration rather than silently rekeying or moving
    an existing control plane. No peer keys or subprocess output enter errors.
    """
    commands = _Commands(settings.command_timeout)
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

    # Inspect every address, including IPv6: the interface is IPv4-exclusive.
    addresses = commands.json(["ip", "-j", "address", "show", "dev", interface])
    expected = settings.server_address
    if len(addresses) != 1 or not isinstance(addresses[0].get("addr_info"), list):
        raise ControlPlaneError("Invalid bootstrap interface addresses")
    actual = addresses[0]["addr_info"]
    if actual:
        if (
            len(actual) != 1
            or not isinstance(actual[0], dict)
            or actual[0].get("family") != "inet"
            or actual[0].get("local") != str(expected.ip)
            or actual[0].get("prefixlen") != expected.network.prefixlen
        ):
            raise ControlPlaneError("Bootstrap interface address mismatch")
    current = commands.run(["wg", "show", interface, "public-key"]).strip()
    if current not in ("(none)", public):
        raise ControlPlaneError("Bootstrap interface key mismatch")

    egress = settings.egress_interface
    if egress is None:
        routes = commands.json(["ip", "-j", "route", "get", "1.1.1.1"])
        if len(routes) != 1:
            raise ControlPlaneError("No unambiguous bootstrap egress route")
        egress = routes[0].get("dev")
    if not is_interface_name(egress) or egress == interface:
        raise ControlPlaneError("Invalid bootstrap egress interface")
    if not any(link.get("ifname") == egress for link in links):
        raise ControlPlaneError("Bootstrap egress interface does not exist")

    if not actual:
        commands.run(["ip", "address", "add", str(expected), "dev", interface])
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
    network = str(expected.network)
    # Both SYN and SYN-ACK advertise an MSS. Only manage our tagged rules
    # on the two forwarding paths between this pool and the egress interface.
    for incoming, outgoing, selector in (
        (interface, egress, "-s"),
        (egress, interface, "-d"),
    ):
        commands.rule(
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
    commands.rule(
        "nat", "POSTROUTING", ["-s", network, "-o", egress, "-j", "MASQUERADE"]
    )
    commands.rule(
        "filter",
        "FORWARD",
        ["-i", interface, "-o", egress, "-s", network, "-j", "ACCEPT"],
    )
    commands.rule(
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
