"""Real v0.4.2 upgrade, crash recovery, offline backups, restore, and rollback.

Run as a module: python3 -m scripts.smoke_lifecycle CANDIDATE PREVIOUS_IMAGE.
Both images must already be present and use the same native architecture.
"""

import argparse
import base64
import json
import uuid

from scripts.smoke_helpers import DockerCommandError, DockerSmoke, cleanup_docker

SNAPSHOT_SCRIPT = """
import hashlib
import json
import stat
from pathlib import Path

root = Path('/source')
snapshot = {}
for path in sorted(root.rglob('*')):
    info = path.lstat()
    entry = {'mode': stat.S_IMODE(info.st_mode), 'uid': info.st_uid, 'gid': info.st_gid}
    if path.is_symlink():
        entry['link'] = str(path.readlink())
    elif path.is_file():
        entry['sha256'] = hashlib.sha256(path.read_bytes()).hexdigest()
    snapshot[str(path.relative_to(root))] = entry
print(json.dumps(snapshot))
"""


class LifecycleSmoke(DockerSmoke):
    def __init__(self, candidate: str, previous: str) -> None:
        super().__init__("Lifecycle test", 600)
        self.candidate, self.previous = candidate, previous
        self.name = f"wireguard-api-lifecycle-{uuid.uuid4().hex[:12]}"
        self.server, self.client, self.target = (
            f"{self.name}-{role}" for role in ("server", "client", "target")
        )
        self.transport, self.egress = f"{self.name}-net", f"{self.name}-egress"
        self.original, self.restored, self.recovery, self.archives = (
            f"{self.name}-{role}"
            for role in ("config", "restored", "recovery", "backups")
        )
        self.token = uuid.uuid4().hex
        self.stage = "initialization"

    def request(
        self,
        path: str,
        method: str = "GET",
        body: dict | None = None,
        request_key: str = "lifecycle",
    ) -> tuple[int, str]:
        return self.api_request(
            self.server, path, method, body, token=self.token, request_key=request_key
        )

    def helper(
        self,
        volume: str,
        *args: str,
        readonly: bool = False,
        input_text: str | None = None,
    ) -> str:
        mount = f"type=volume,source={volume},target=/source"
        if readonly:
            mount += ",readonly"
        return self.command(
            "run",
            "--rm",
            "-i",
            "--name",
            f"{self.name}-helper",
            "--network",
            "none",
            "--platform",
            self.platform,
            "--mount",
            mount,
            "--mount",
            f"type=volume,source={self.archives},target=/backup",
            "--entrypoint",
            args[0],
            self.candidate,
            *args[1:],
            input_text=input_text,
        )

    def online_backup(self) -> None:
        status = self.command(
            "exec",
            self.server,
            "python",
            "-c",
            "from admin import main; raise SystemExit(main('doctor'))",
        )
        checks = json.loads(status)
        assert checks["nat.masquerade"] == checks["wireguard.interface"] == "ok"
        assert "error" not in checks.values()
        self.password = uuid.uuid4().hex
        self.helper(
            self.original,
            "python",
            "-c",
            "from pathlib import Path; from admin import run; import os; "
            "os.environ.update(WG_INTERFACE='wg0', WG_SERVER_ADDRESS='10.13.13.1/24'); "
            "os.umask(0o077); run('backup', Path('/source'), "
            "Path('/backup/live.tar.enc'), Path('/tmp'))",
            input_text=self.password,
            readonly=True,
        )
        assert self.request("/readyz")[0] == 200
        self.helper(
            self.original,
            "python",
            "-c",
            "from pathlib import Path; from admin import run; "
            "run('verify', Path('/source'), Path('/backup/live.tar.enc'), "
            "Path('/tmp'))",
            input_text=self.password,
            readonly=True,
        )

    def snapshot(self, volume: str) -> dict:
        return json.loads(
            self.helper(volume, "python", "-c", SNAPSHOT_SCRIPT, readonly=True)
        )

    def backup(self, volume: str, filename: str) -> dict:
        # The server is stopped/removed before every backup: copy ALL of /config.
        assert (
            self.command("ps", "--quiet", "--filter", f"name=^{self.server}$") == ""
        ), "Never archive a running server"
        snapshot = self.snapshot(volume)
        self.helper(
            volume,
            "sh",
            "-c",
            'umask 077; tar -cpf "/backup/$1" -C /source .',
            "backup",
            filename,
            readonly=True,
        )
        assert (
            self.helper(
                volume, "stat", "-c", "%a", f"/backup/{filename}", readonly=True
            )
            == "600"
        ), "Backup archive must be private"
        assert self.snapshot(volume) == snapshot, "Backup modified its source"
        return snapshot

    def restore(self, volume: str, filename: str, expected: dict) -> None:
        assert self.snapshot(volume) == {}, "Restore requires an empty volume"
        self.helper(
            volume,
            "sh",
            "-c",
            'tar -xpf "/backup/$1" -C /source',
            "restore",
            filename,
        )
        assert self.snapshot(volume) == expected, (
            "Restore must preserve all bytes, modes and ownership"
        )

    def stop(self, *, crash: bool = False) -> None:
        if crash:
            self.command("kill", "--signal", "KILL", self.server)
        else:
            self.command("stop", "--time", "10", self.server)
        self.command("rm", self.server)

    def start(
        self,
        image: str,
        volume: str,
        *,
        legacy: bool = False,
        readonly: bool = False,
        ready: bool = True,
    ) -> None:
        mount = f"type=volume,source={volume},target=/config"
        if readonly:
            mount += ",readonly"
        platform = self.previous_platform if legacy else self.platform
        self.command(
            "run",
            "--detach",
            "--name",
            self.server,
            "--platform",
            platform,
            "--network",
            self.egress,
            "--cap-add",
            "NET_ADMIN",
            "--sysctl",
            "net.ipv4.conf.all.src_valid_mark=1",
            "--sysctl",
            "net.ipv4.ip_forward=1",
            "--env",
            f"API_TOKEN={self.token}",
            "--env",
            "SERVER_ENDPOINT=node.smoke.test:51820",
            "--env",
            "WG_INTERFACE=wg0",
            "--env",
            "WG_SERVER_ADDRESS=10.13.13.1/24",
            "--env",
            f"CLIENT_DNS={self.target_ip}",
            "--env",
            "WG_EGRESS_INTERFACE=eth0",
            "--env",
            "WG_RECONCILE_INTERVAL=0.25",
            "--mount",
            mount,
            image,
        )
        self.command(
            "network",
            "connect",
            "--alias",
            "node.smoke.test",
            self.transport,
            self.server,
        )
        if ready:
            route = "/health" if legacy else "/readyz"
            self.wait_for(lambda: self.request(route)[0] == 200, f"{route} readiness")
            # Assert the running image, not merely a differing CLI tag.
            actual = self.command("inspect", self.server, "--format", "{{.Image}}")
            expected = self.command("image", "inspect", image, "--format", "{{.Id}}")
            assert actual == expected, "Unexpected server image"

    def configure_client(self, *, reconnect: bool = False) -> None:
        if reconnect:
            self.command("exec", self.client, "wg-quick", "down", "/tmp/wgc.conf")
        else:
            self.write_config(self.client, self.client_config)
        self.command("exec", self.client, "wg-quick", "up", "/tmp/wgc.conf")
        self.command("exec", self.server, "iptables", "-P", "FORWARD", "DROP")
        assert "dev wgc" in self.command(
            "exec", self.client, "ip", "route", "get", self.target_ip
        ), "Client egress must traverse the tunnel"
        server_ip = self.ip(self.server, self.egress)

        def traffic() -> bool:
            source = self.http_source(self.client, "egress.smoke.test")
            return source == server_ip and self.has_handshake(
                self.server, "wg0", self.active_key
            )

        self.wait_for(traffic, "client handshake, configured DNS and tunneled HTTP/NAT")

    def peers(self) -> list[dict]:
        status, content = self.request("/v1/peers")
        assert status == 200, "Peer list unavailable"
        return json.loads(content)["items"]

    def verify_identity(self) -> None:
        status, content = self.request("/v1/server")
        assert status == 200 and json.loads(content)["public_key"] == self.server_key, (
            "Server identity changed"
        )

    def verify_migration(self, active: dict) -> dict:
        self.verify_identity()
        (peer,) = self.peers()
        assert peer["public_key"] == self.active_key and not peer["psk_enabled"]
        assert [peer["address"] + "/32"] == active["allowed_ips"]
        return peer

    def start_and_verify(
        self, volume: str, expected: dict[str, tuple[str, str]]
    ) -> None:
        self.start(self.candidate, volume)
        self.verify_identity()
        actual = {
            peer["public_key"]: (peer["id"], peer["address"]) for peer in self.peers()
        }
        assert actual == expected, "Peer identities or allocations changed"
        status, content = self.request(self.usage_path)
        assert status == 200
        usage = json.loads(content)
        for field in ("rx_bytes_total", "tx_bytes_total", "last_handshake_at"):
            assert usage[field] >= self.usage_before_crash[field], f"Lost {field}"
        kernel = set(
            self.command("exec", self.server, "wg", "show", "wg0", "peers").splitlines()
        )
        assert kernel == set(expected), "Kernel inventory differs from desired state"
        for filename in (
            "server_private.key",
            "psk_master.key",
            "bootstrap.json",
            "peers.sqlite3",
            "peers.sqlite3.initialized",
        ):
            mode = self.command(
                "exec", self.server, "stat", "-c", "%a", f"/config/{filename}"
            )
            assert mode == "600", "Persisted identity/database must remain private"
        assert self.request(f"/v1/peers/{self.deleted_id}")[0] == 404
        status, content = self.request(f"/v1/operations/{self.delete_operation}")
        assert status == 200 and json.loads(content)["status"] == "complete"
        status, content = self.request(
            "/v1/peers", "POST", self.pending_body, "pending-create"
        )
        replay = json.loads(content)
        assert status == 200 and replay["peer"]["id"] == self.pending_id
        assert replay["operation"]["id"] == self.pending_operation
        assert replay["operation"]["status"] == "complete"
        assert replay["private_key"] is None and replay["client_config"] is None

    def expect_blocked(
        self, reason: str, *, readonly: bool = False, empty_query: tuple[str, ...] = ()
    ) -> None:
        """A rejected restore must leave the entire volume untouched."""
        before = self.snapshot(self.restored)
        self.start(self.candidate, self.restored, readonly=readonly, ready=False)
        self.wait_for(
            lambda: reason in self.command("logs", self.server),
            f"startup to reject {reason}",
            30,
        )
        try:
            status, _ = self.request("/readyz")
        except DockerCommandError:
            pass  # Rejected before the API started.
        else:
            assert status != 200, "Invalid storage must never be ready"
        if empty_query:
            assert not self.command("exec", self.server, "wg", "show", *empty_query)
        self.stop()
        assert self.snapshot(self.restored) == before, (
            "Rejected startup modified storage"
        )

    def run(self) -> None:
        self.platform = self.image_platform(self.candidate)
        self.previous_platform = self.image_platform(self.previous)
        assert self.platform == self.previous_platform, (
            "Use a native v0.4.2 image rebuilt from its release source on arm64"
        )
        assert self.command(
            "image", "inspect", self.candidate, "--format", "{{.Id}}"
        ) != (self.command("image", "inspect", self.previous, "--format", "{{.Id}}")), (
            "Upgrade requires different image bytes"
        )
        for volume in (self.original, self.restored, self.recovery, self.archives):
            self.command("volume", "create", volume)
        for network in (self.transport, self.egress):
            self.command("network", "create", network)
        self.target_ip = self.start_target(
            self.candidate, self.platform, self.target, self.egress
        )
        self.start_client(self.candidate, self.platform, self.client, self.transport)

        self.stage = "v0.4.2 live peers and pre-upgrade backup"
        self.start(self.previous, self.original, legacy=True)
        status, content = self.request("/openapi.json")
        assert status == 200 and json.loads(content)["info"]["version"] == "0.4.2"
        self.server_key = self.command(
            "exec", self.server, "wg", "show", "wg0", "public-key"
        )
        status, content = self.request("/peers", "POST", {})
        assert status == 201, "Legacy peer creation failed"
        active = json.loads(content)
        self.active_key = active["public_key"]
        self.client_config = (
            f"[Interface]\nPrivateKey = {active['private_key']}\n"
            f"Address = {active['allowed_ips'][0]}\nDNS = {self.target_ip}\n\n"
            f"[Peer]\nPublicKey = {self.server_key}\n"
            "Endpoint = node.smoke.test:51820\nAllowedIPs = 0.0.0.0/0\n"
            "PersistentKeepalive = 25\n"
        )
        self.configure_client()
        # A URL-safe legacy key exercises a deletion before the migration checkpoint.
        deleted_key = base64.b64encode(bytes([1]) * 32).decode()
        status, _ = self.request(
            "/peers",
            "POST",
            {"public_key": deleted_key, "allowed_ips": ["10.13.13.9/32"]},
        )
        assert status == 201
        assert self.request(f"/peers/{deleted_key}", "DELETE")[0] == 204
        self.stop()
        # Repair old permissive secret-file modes before creating the backup.
        self.helper(
            self.original,
            "chmod",
            "600",
            "/source/server_private.key",
            "/source/peers.json",
        )
        legacy_snapshot = self.backup(self.original, "pre-upgrade.tar")

        self.stage = "old-image to candidate-image upgrade"
        self.start(self.candidate, self.original)
        migrated = self.verify_migration(active)
        assert (
            self.snapshot(self.original)["peers.json"] == legacy_snapshot["peers.json"]
        )
        expected = {self.active_key: (migrated["id"], migrated["address"])}
        self.configure_client(reconnect=True)
        self.usage_path = f"/v1/peers/{migrated['id']}/stats"

        def usage_recorded() -> bool:
            status, content = self.request(self.usage_path)
            self.usage_before_crash = json.loads(content)
            return status == 200 and all(
                self.usage_before_crash[field]
                for field in ("rx_bytes_total", "tx_bytes_total", "last_handshake_at")
            )

        self.wait_for(usage_recorded, "durable traffic for the migrated peer")
        print(
            "v0.4.2 → candidate: identity, migrated peer, DNS and tunnel traffic passed"
        )

        self.stage = "durable pending create/delete and abrupt termination"
        doomed_key = base64.b64encode(bytes([2]) * 32).decode()
        status, content = self.request(
            "/v1/peers",
            "POST",
            {"key_mode": "external", "public_key": doomed_key, "address": "10.13.13.9"},
            "doomed-create",
        )
        assert status in (201, 202)
        self.deleted_id = json.loads(content)["peer"]["id"]
        # Fail only kernel mutations, keeping observations and key generation real.
        # This exercises the API's durable-202 boundary before abrupt termination.
        self.command(
            "exec",
            "-i",
            self.server,
            "python",
            "-c",
            "import os, sys; from pathlib import Path; "
            "p = Path('/app/.venv/bin/wg'); assert not p.exists(); "
            "p.write_text(sys.stdin.read()); os.chmod(p, 0o700)",
            input_text="#!/bin/sh\n"
            'if [ "$1" = set ] && [ "$3" = peer ]; then exit 1; fi\n'
            'exec /usr/bin/wg "$@"\n',
        )
        self.pending_body = {"key_mode": "generated", "address": "10.13.13.8"}
        status, content = self.request(
            "/v1/peers", "POST", self.pending_body, "pending-create"
        )
        assert status == 202, "Failed kernel mutation must leave a durable creation"
        pending = json.loads(content)
        self.pending_id = pending["peer"]["id"]
        self.pending_operation = pending["operation"]["id"]
        expected[pending["peer"]["public_key"]] = (self.pending_id, "10.13.13.8")
        status, content = self.request(f"/v1/peers/{self.deleted_id}", "DELETE")
        assert status == 202, "Failed kernel mutation must leave a durable deletion"
        self.delete_operation = json.loads(content)["id"]
        assert self.request("/readyz")[0] == 503
        assert self.request("/livez")[0] == 200
        # Kill with a real SQLite transaction open: uncommitted damage must roll back.
        self.command(
            "exec",
            "--detach",
            self.server,
            "python",
            "-c",
            "import sqlite3, time; from pathlib import Path; "
            "db = sqlite3.connect('/config/peers.sqlite3'); "
            "db.execute('BEGIN IMMEDIATE'); db.execute('DELETE FROM peers'); "
            "Path('/tmp/uncommitted').touch(); time.sleep(600)",
        )
        self.wait_for(
            lambda: (
                self.command("exec", self.server, "test", "-f", "/tmp/uncommitted")
                == ""
            ),
            "an interrupted, uncommitted database write",
        )
        self.stop(crash=True)
        self.start_and_verify(self.original, expected)
        self.configure_client(reconnect=True)

        self.stage = "candidate recreation and offline backup"
        self.stop()
        self.start_and_verify(self.original, expected)
        self.stage = "live diagnostics and encrypted backup"
        self.online_backup()
        self.configure_client(reconnect=True)
        self.stop()
        self.stage = "offline full-directory backup and restore"
        candidate_snapshot = self.backup(self.original, "candidate.tar")
        self.restore(self.restored, "candidate.tar", candidate_snapshot)
        self.start_and_verify(self.restored, expected)
        self.configure_client(reconnect=True)
        self.stop()
        print("Crash recovery, recreation and fresh-volume backup restoration passed")

        self.stage = "read-only storage rejection and recovery"
        before = self.snapshot(self.restored)
        self.expect_blocked("Invalid or inaccessible bootstrap identity", readonly=True)

        self.stage = "missing or substituted server key on a recreated interface"
        key_file = "/source/server_private.key"
        saved_key = "/source/original.key"
        self.helper(self.restored, "mv", key_file, saved_key)
        for substitute in (False, True):
            if substitute:
                self.helper(
                    self.restored,
                    "sh",
                    "-ec",
                    'umask 077; wg genkey > "$1"',
                    "replacement",
                    key_file,
                )
            self.expect_blocked(
                "Invalid or inaccessible bootstrap identity",
                empty_query=("interfaces",),
            )
        self.helper(self.restored, "mv", saved_key, key_file)
        assert self.snapshot(self.restored) == before
        self.start_and_verify(self.restored, expected)
        self.stop()
        print("Lost and substituted server keys blocked; original identity restored")

        self.stage = "incompatible schema rejection"
        self.helper(
            self.restored,
            "python",
            "-c",
            "import sqlite3; "
            "db = sqlite3.connect('/source/peers.sqlite3'); "
            "db.execute('UPDATE metadata SET version = 99'); db.commit(); db.close()",
        )
        self.expect_blocked("Peer storage schema or network identity mismatch")

        self.stage = "corrupted database rejection and restore"
        self.helper(
            self.restored,
            "python",
            "-c",
            "from pathlib import Path; "
            "Path('/source/peers.sqlite3').write_bytes(b'corrupt')",
        )
        self.expect_blocked("Peer storage unavailable")
        self.stage = "restore encrypted live snapshot into an empty volume"
        assert self.snapshot(self.recovery) == {}
        self.helper(
            self.recovery,
            "python",
            "-c",
            "from pathlib import Path; from admin import run; import os; "
            "os.environ.update(WG_INTERFACE='wg0', WG_SERVER_ADDRESS='10.13.13.1/24'); "
            "run('restore', Path('/source'), Path('/backup/live.tar.enc'), "
            "Path('/source'))",
            input_text=self.password,
        )
        self.start_and_verify(self.recovery, expected)
        self.configure_client(reconnect=True)
        self.stop()
        print(
            "Read-only/incompatible/corrupt storage rejected; "
            "backup recovery preserved live peers"
        )

        self.stage = "rollback to v0.4.2 with its pre-upgrade checkpoint"
        # Reuse the damaged restore volume only after replacing it in its entirety.
        self.command("volume", "rm", self.restored)
        self.command("volume", "create", self.restored)
        self.restore(self.restored, "pre-upgrade.tar", legacy_snapshot)
        self.start(self.previous, self.restored, legacy=True)
        assert (
            self.command("exec", self.server, "wg", "show", "wg0", "public-key")
            == self.server_key
        ), "Rollback changed server identity"
        status, content = self.request("/peers")
        legacy_peers = json.loads(content)
        assert status == 200 and len(legacy_peers) == 1
        assert legacy_peers[0]["public_key"] == self.active_key
        assert legacy_peers[0]["allowed_ips"] == active["allowed_ips"]
        self.configure_client(reconnect=True)
        self.stop()
        # Re-upgrading that checkpoint is also a supported recovery operation.
        legacy_input = self.snapshot(self.restored)["peers.json"]
        self.start(self.candidate, self.restored)
        peer = self.verify_migration(active)
        self.configure_client(reconnect=True)
        print(
            "Pre-upgrade backup rollback and re-upgrade: "
            "identity and connectivity passed"
        )

        self.stage = "opt-in PSK migration of the original client"
        path = f"/v1/peers/{peer['id']}/psk"
        status, content = self.request(f"{path}/prepare", "POST")
        assert status == 200
        prepared = json.loads(content)
        assert "PresharedKey = " in prepared["client_config"]
        assert not self.peers()[0]["psk_enabled"]
        self.configure_client(reconnect=True)
        status, content = self.request(
            path, "PUT", {"preparation_id": prepared["preparation_id"]}
        )
        updated = json.loads(content)
        assert status == 200 and updated["applied"] and updated["psk_enabled"]
        assert updated["id"] == peer["id"] and updated["address"] == peer["address"]
        assert updated["public_key"] == self.active_key
        self.command("exec", self.client, "wg-quick", "down", "/tmp/wgc.conf")
        self.client_config = prepared["client_config"].replace(
            "<YOUR_PRIVATE_KEY>", active["private_key"]
        )
        self.configure_client()
        print("Original client reconnected with a PSK and its retained private key")

        self.stage = "incomplete restore after revoking a migrated peer"
        assert self.request(f"/v1/peers/{peer['id']}", "DELETE")[0] == 204
        status, _ = self.request(
            "/v1/peers", "POST", {"key_mode": "generated"}, "replacement"
        )
        assert status == 201
        self.stop()
        assert self.snapshot(self.restored)["peers.json"] == legacy_input
        for command in (("truncate", "-s", "0"), ("rm",)):
            self.helper(self.restored, *command, "/source/peers.sqlite3")
            self.expect_blocked(
                "Peer database missing or empty; restore a complete backup",
                empty_query=("wg0", "peers"),
            )
        print("Missing and truncated databases blocked before legacy peer reactivation")

    def cleanup(self) -> None:
        cleanup_docker(
            (
                "rm",
                "--force",
                "--volumes",
                self.server,
                self.client,
                self.target,
                f"{self.name}-helper",
            ),
            ("network", "rm", self.transport),
            ("network", "rm", self.egress),
            (
                "volume",
                "rm",
                self.original,
                self.restored,
                self.recovery,
                self.archives,
            ),
        )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "candidate", help="Candidate image already built/pulled locally"
    )
    parser.add_argument(
        "previous", help="Native v0.4.2 release image or source rebuild"
    )
    args = parser.parse_args()
    smoke = LifecycleSmoke(args.candidate, args.previous)
    try:
        smoke.run()
    except Exception:
        # Only the stage enters diagnostics; no legacy logs/commands may expose keys.
        print(f"Lifecycle smoke failed during: {smoke.stage}", flush=True)
        raise
    finally:
        smoke.cleanup()


if __name__ == "__main__":
    main()
