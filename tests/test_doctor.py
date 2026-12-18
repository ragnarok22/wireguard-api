"""Read-only network and persistence diagnostics, including partial failure."""

import json
import subprocess

from conftest import public_key

from backup import store_at
from doctor import diagnose
from settings import NodeBinding, Settings


def test_live_doctor_never_repairs_or_prints_secrets(node_dir, monkeypatch):
    store_at(node_dir, NodeBinding()).create_peer(
        public_key(2), "10.13.13.2", psk=public_key(3)
    )
    settings = Settings(
        data_dir=node_dir, api_token="secret-token", server_endpoint="node.test"
    )
    monkeypatch.setattr(Settings, "load", lambda: settings)
    public = json.loads((node_dir / "bootstrap.json").read_text())["server_public_key"]
    live_key = public
    addresses = [{"family": "inet", "local": "10.13.13.1", "prefixlen": 24}]
    valid = True
    egress = "eth0"
    calls = []

    def command(args, **kwargs):
        calls.append(args)
        if args[:3] == ["ip", "-j", "address"]:
            output = json.dumps(
                [
                    {
                        "flags": ["UP"],
                        "mtu": 1420,
                        "addr_info": addresses,
                    }
                ]
            )
        elif args[:3] == ["ip", "-j", "-details"]:
            output = '[{"ifname":"eth0"}]'
        elif args[:3] == ["ip", "-j", "route"]:
            output = json.dumps([{"dev": egress}])
        elif args[0] == "wg":
            output = live_key if args[-1] == "public-key" else "51820"
        elif args[0] == "sysctl":
            output = "1" if valid else "0"
        else:
            assert args[0] == "iptables" and "-C" in args
            if not valid and args[4] != "filter":
                raise subprocess.CalledProcessError(1, args, stderr="secret-command")
            output = ""
        return subprocess.CompletedProcess(args, 0, stdout=output)

    monkeypatch.setattr(subprocess, "run", command)
    assert set(diagnose().values()) == {"ok"}
    # Only bootstrap can accept and complete a partially configured interface.
    live_key = "(none)"
    assert diagnose()["wireguard.interface"] == "error"
    live_key = public
    address = addresses.pop()
    assert diagnose()["wireguard.interface"] == "error"
    addresses.append(address)
    valid = False
    for name in ("psk_master.key", "server_private.key", "bootstrap.json"):
        (node_dir / name).chmod(0o644)
    before = {p: (p.stat().st_mode, p.read_bytes()) for p in node_dir.iterdir()}
    checks = diagnose()
    assert checks["storage.permissions"] == checks["ipv4.forwarding"] == "error"
    assert checks["nat.masquerade"] == "error"
    assert checks["mss.out"] == checks["mss.in"] == "warning"
    egress = "missing"
    assert diagnose()["network.egress"] == "error"
    assert "secret" not in str(checks)
    assert all("-w" not in args for args in calls if args[0] == "sysctl")
    assert before == {p: (p.stat().st_mode, p.read_bytes()) for p in node_dir.iterdir()}


def test_offline_diagnostics_identify_invalid_settings_and_corruption(node_dir):
    env = {"WG_DATA_DIR": str(node_dir), "API_TOKEN": "secret", "SERVER_ENDPOINT": "x"}
    assert diagnose(env | {"WG_MTU": "invalid-secret"}) == {
        "configuration.mtu": "error"
    }
    assert diagnose(env)["network.offline"] == "warning"
    (node_dir / "peers.sqlite3").write_bytes(b"corrupt")
    (node_dir / "server_private.key").unlink()
    result = diagnose(env)
    assert result["storage.sqlite"] == result["server.identity"] == "error"
    assert not (node_dir / "server_private.key").exists()
