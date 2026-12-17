"""Bootstrap contracts use a stateful, unprivileged kernel/command simulator."""

import base64
import json
import os
import subprocess
from ipaddress import IPv4Interface
from types import SimpleNamespace

import pytest

from bootstrap import bootstrap
from errors import ControlPlaneError

PRIVATE = base64.b64encode(bytes(range(32))).decode()
PUBLIC = base64.b64encode(bytes(range(32, 64))).decode()
OTHER = base64.b64encode(bytes(range(64, 96))).decode()
BINDING = {"interface": "wgtest", "server_address": "10.77.0.1/24"}
INVALID_IDENTITY = "^Invalid or inaccessible bootstrap identity$"


class Host:
    def __init__(self):
        self.exists = False
        self.mtu = None
        self.kind = "wireguard"
        self.addresses = []
        self.public_key = "(none)"
        self.route = [{"dev": "ens5", "gateway": "172.22.0.1"}]
        self.forward = "0"
        self.rules = set()
        self.calls = []
        self.fail = None
        self.generated = PRIVATE
        self.egress_links = [{"ifname": "ens5"}, {"ifname": "wan0"}]

    def run(self, command, **kwargs):
        assert isinstance(command, list)
        assert kwargs["check"] is True
        assert kwargs["shell"] is False
        assert kwargs["timeout"] == 0.25
        assert kwargs["capture_output"] is True
        assert kwargs["text"] is True
        self.calls.append((command, kwargs.get("input")))
        if self.fail and self.fail(command):
            raise subprocess.CalledProcessError(2, command, stderr=PRIVATE)
        output = ""
        if command == ["ip", "-j", "-details", "link", "show"]:
            output = json.dumps(
                self.egress_links
                + (
                    [{"ifname": "wgtest", "linkinfo": {"info_kind": self.kind}}]
                    if self.exists
                    else []
                )
            )
        elif command[:4] == ["ip", "link", "add", "dev"]:
            self.exists = True
        elif command[:4] == ["ip", "-j", "address", "show"]:
            output = json.dumps([{"addr_info": self.addresses}])
        elif command[:3] == ["ip", "address", "add"]:
            self.addresses.append(
                {"family": "inet", "local": "10.77.0.1", "prefixlen": 24}
            )
        elif command == ["wg", "genkey"]:
            output = self.generated + "\n"
        elif command == ["wg", "pubkey"]:
            assert kwargs["input"] in (PRIVATE + "\n", OTHER + "\n")
            output = (PUBLIC if kwargs["input"] == PRIVATE + "\n" else OTHER) + "\n"
        elif command == ["wg", "show", "wgtest", "public-key"]:
            output = self.public_key + "\n"
        elif command[:2] == ["wg", "set"]:
            assert command == [
                "wg",
                "set",
                "wgtest",
                "listen-port",
                "51900",
                "private-key",
                "/dev/stdin",
            ]
            assert kwargs["input"] == PRIVATE + "\n"
            self.public_key = PUBLIC
        elif command == ["ip", "-j", "route", "get", "1.1.1.1"]:
            output = json.dumps(self.route)
        elif command == ["sysctl", "-n", "net.ipv4.ip_forward"]:
            output = self.forward + "\n"
        elif command == ["sysctl", "-w", "net.ipv4.ip_forward=1"]:
            self.forward = "1"
        elif command[0] == "iptables":
            rule = tuple(arg for arg in command if arg not in ("-C", "-A", "-D"))
            if "-C" in command and rule not in self.rules:
                raise subprocess.CalledProcessError(1, command)
            if "-A" in command:
                assert rule not in self.rules
                self.rules.add(rule)
            if "-D" in command:
                self.rules.remove(rule)
        else:
            assert command[:6] == ["ip", "link", "set", "dev", "wgtest", "mtu"]
            assert command[7:] == ["up"]
            self.mtu = int(command[6])
        return subprocess.CompletedProcess(command, 0, stdout=output, stderr="")


@pytest.fixture
def setup(tmp_path, monkeypatch):
    settings = SimpleNamespace(
        interface="wgtest",
        server_address=IPv4Interface("10.77.0.1/24"),
        listen_port=51900,
        mtu=1420,
        mss_clamping=True,
        data_dir=tmp_path,
        egress_interface=None,
        command_timeout=0.25,
    )
    host = Host()
    monkeypatch.setattr(subprocess, "run", host.run)
    return settings, host


def test_bootstrap_repairs_without_duplicates_and_preserves_key(setup):
    settings, host = setup
    bootstrap(settings)
    key_file = settings.data_dir / "server_private.key"
    assert key_file.read_text().strip() == PRIVATE
    assert key_file.stat().st_mode & 0o777 == 0o600
    assert host.public_key == PUBLIC
    assert host.mtu == 1420
    assert len(host.rules) == 5
    assert any(
        "-s 10.77.0.0/24 -o ens5 -j MASQUERADE" in " ".join(rule) for rule in host.rules
    )
    assert any(
        "-i wgtest -o ens5 -s 10.77.0.0/24 -j ACCEPT" in " ".join(rule)
        for rule in host.rules
    )
    assert any(
        "-i ens5 -o wgtest -d 10.77.0.0/24 -m conntrack "
        "--ctstate ESTABLISHED,RELATED -j ACCEPT" in " ".join(rule)
        for rule in host.rules
    )
    first_calls = len(host.calls)
    bootstrap(settings)
    assert len(host.rules) == 5
    assert ["wg", "genkey"] not in [call[0] for call in host.calls[first_calls:]]
    assert key_file.read_text().strip() == PRIVATE
    host.rules.clear()
    bootstrap(settings)
    assert len(host.rules) == 5


@pytest.mark.parametrize("damage", ["missing", "replaced"])
def test_recreated_interface_requires_original_server_key(setup, monkeypatch, damage):
    settings, _ = setup
    bootstrap(settings)
    manifest = settings.data_dir / "bootstrap.json"
    original = manifest.read_bytes()
    key = settings.data_dir / "server_private.key"
    if damage == "missing":
        key.unlink()
    else:
        key.write_text(OTHER + "\n")
    host = Host()
    monkeypatch.setattr(subprocess, "run", host.run)
    with pytest.raises(ControlPlaneError, match=INVALID_IDENTITY) as exc:
        bootstrap(settings)
    assert PRIVATE not in str(exc.value) and OTHER not in str(exc.value)
    assert not host.exists
    assert not any(cmd == ["wg", "genkey"] for cmd, _ in host.calls)
    assert manifest.read_bytes() == original
    assert json.loads(original)["server_public_key"] == PUBLIC
    if damage == "missing":
        assert not key.exists()
    else:
        assert key.read_text() == OTHER + "\n"
    key.write_text(PRIVATE + "\n")
    bootstrap(settings)
    assert host.public_key == PUBLIC


@pytest.mark.parametrize(
    "artifact",
    [
        "peers.sqlite3",
        "peers.sqlite3.initialized",
        "peers.sqlite3.lock",
        "peers.sqlite3-wal",
        "peers.sqlite3-shm",
        "peers.sqlite3-journal",
        "peers.json",
        "psk_master.key",
    ],
)
def test_partial_node_without_manifest_never_generates_key(setup, artifact):
    settings, host = setup
    (settings.data_dir / artifact).touch()
    with pytest.raises(ControlPlaneError, match=INVALID_IDENTITY):
        bootstrap(settings)
    assert not host.calls
    assert not (settings.data_dir / "server_private.key").exists()
    assert not (settings.data_dir / "bootstrap.json").exists()


@pytest.mark.parametrize("artifact", ["peers.sqlite3", "peers.sqlite3.initialized"])
def test_missing_sqlite_manifest_cannot_rebind_even_with_legacy_files(setup, artifact):
    settings, host = setup
    (settings.data_dir / "peers.json").write_text("{}")
    (settings.data_dir / "server_private.key").write_text(OTHER + "\n")
    (settings.data_dir / artifact).touch()
    with pytest.raises(ControlPlaneError, match=INVALID_IDENTITY):
        bootstrap(settings)
    assert not host.calls
    assert not (settings.data_dir / "bootstrap.json").exists()


def test_old_manifest_without_key_is_not_a_new_node(setup):
    settings, host = setup
    manifest = settings.data_dir / "bootstrap.json"
    manifest.write_text(json.dumps(BINDING))
    with pytest.raises(ControlPlaneError, match=INVALID_IDENTITY):
        bootstrap(settings)
    assert not host.calls
    assert json.loads(manifest.read_text()) == BINDING
    assert not (settings.data_dir / "server_private.key").exists()


@pytest.mark.parametrize("sqlite", [False, True])
def test_upgrade_pins_the_existing_server_key_once(setup, sqlite):
    settings, host = setup
    key = settings.data_dir / "server_private.key"
    key.write_text(PRIVATE + "\n")
    manifest = settings.data_dir / "bootstrap.json"
    legacy = settings.data_dir / "peers.json"
    legacy.write_text("{}\n")
    old_inode = None
    if sqlite:
        (settings.data_dir / "peers.sqlite3").touch()
        manifest.write_text(json.dumps(BINDING) + "\n")
        old_inode = manifest.stat().st_ino

    bootstrap(settings)
    assert json.loads(manifest.read_text()) == {**BINDING, "server_public_key": PUBLIC}
    assert manifest.stat().st_mode & 0o777 == 0o600
    inode = manifest.stat().st_ino
    if old_inode is not None:
        assert inode != old_inode
    bootstrap(settings)
    assert manifest.stat().st_ino == inode
    assert legacy.read_text() == "{}\n"
    assert key.read_text() == PRIVATE + "\n"
    assert not any(cmd == ["wg", "genkey"] for cmd, _ in host.calls)


@pytest.mark.parametrize("change", ["create", "upgrade", "replace_key"])
def test_manifest_publication_never_overwrites_concurrent_changes(
    setup, monkeypatch, change
):
    settings, host = setup
    key = settings.data_dir / "server_private.key"
    key.write_text(PRIVATE + "\n")
    manifest = settings.data_dir / "bootstrap.json"
    if change != "create":
        manifest.write_text(json.dumps(BINDING))
    competing = {**BINDING, "server_public_key": OTHER}
    fsync = os.fsync

    def race(descriptor):
        fsync(descriptor)
        if change == "replace_key":
            key.write_text(OTHER + "\n")
        else:
            manifest.write_text(json.dumps(competing))

    monkeypatch.setattr(os, "fsync", race)
    with pytest.raises(ControlPlaneError, match=INVALID_IDENTITY):
        bootstrap(settings)
    if change == "replace_key":
        assert json.loads(manifest.read_text()) == BINDING
        assert key.read_text() == OTHER + "\n"
    else:
        assert json.loads(manifest.read_text()) == competing
    assert not list(settings.data_dir.glob(".bootstrap-*"))
    assert not host.exists


@pytest.mark.parametrize(
    "filename,replacement",
    [
        ("bootstrap.json", json.dumps({**BINDING, "server_public_key": OTHER})),
        ("server_private.key", OTHER),
    ],
)
def test_restart_rechecks_identity_after_public_key_derivation(
    setup, filename, replacement
):
    settings, host = setup
    manifest = settings.data_dir / "bootstrap.json"
    manifest.write_text(json.dumps({**BINDING, "server_public_key": PUBLIC}))
    (settings.data_dir / "server_private.key").write_text(PRIVATE)

    def change_identity(command):
        if command == ["wg", "pubkey"]:
            (settings.data_dir / filename).write_text(replacement)
        return False

    host.fail = change_identity
    with pytest.raises(ControlPlaneError, match=INVALID_IDENTITY):
        bootstrap(settings)
    assert not host.exists


def test_mss_clamps_both_syn_directions_and_only_removes_owned_rules(setup):
    settings, host = setup
    settings.mss_clamping = False
    bootstrap(settings)
    assert len(host.rules) == 3
    assert not any("TCPMSS" in rule for rule in host.rules)
    host.rules.add(("unrelated", "TCPMSS"))
    original = host.rules.copy()
    settings.mss_clamping = True
    settings.mtu = 1280
    bootstrap(settings)
    assert host.mtu == 1280
    added = host.rules - original
    assert len(added) == 2
    assert all(
        "-t mangle FORWARD" in " ".join(rule)
        and "-p tcp --tcp-flags SYN,RST SYN" in " ".join(rule)
        and "wireguard-api-mss -j TCPMSS --clamp-mss-to-pmtu" in " ".join(rule)
        for rule in added
    )
    for path in ("-i wgtest -o ens5 -s", "-i ens5 -o wgtest -d"):
        assert any(f"{path} 10.77.0.0/24" in " ".join(rule) for rule in added)
    settings.mss_clamping = False
    bootstrap(settings)
    assert host.rules == original


def test_existing_key_permission_repair_and_explicit_egress(setup):
    settings, host = setup
    key_file = settings.data_dir / "server_private.key"
    key_file.write_text(PRIVATE + "\n")
    key_file.chmod(0o644)
    settings.egress_interface = "wan0"
    bootstrap(settings)
    assert key_file.stat().st_mode & 0o777 == 0o600
    assert not any(command[:3] == ["ip", "-j", "route"] for command, _ in host.calls)
    assert all("wan0" in rule for rule in host.rules)


@pytest.mark.parametrize(
    "addresses",
    [
        [{"family": "inet", "local": "10.77.0.9", "prefixlen": 24}],
        [{"family": "inet", "local": "10.77.0.1", "prefixlen": 32}],
        [
            {"family": "inet", "local": "10.77.0.1", "prefixlen": 24},
            {"family": "inet", "local": "192.168.3.1", "prefixlen": 24},
        ],
        [{"family": "inet6", "local": "fe80::1", "prefixlen": 64}],
    ],
)
def test_rejects_all_conflicting_interface_addresses(setup, addresses):
    settings, host = setup
    host.exists = True
    host.addresses = addresses
    with pytest.raises(ControlPlaneError):
        bootstrap(settings)
    assert not host.rules


@pytest.mark.parametrize("kind,key", [("bridge", "(none)"), ("wireguard", OTHER)])
def test_never_rekeys_or_takes_over_foreign_interface(setup, kind, key):
    settings, host = setup
    host.exists, host.kind, host.public_key = True, kind, key
    with pytest.raises(ControlPlaneError):
        bootstrap(settings)
    assert not any(command[:2] == ["wg", "set"] for command, _ in host.calls)


@pytest.mark.parametrize(
    "field,value",
    [
        ("interface", "wgother"),
        ("server_address", IPv4Interface("10.78.0.1/24")),
    ],
)
def test_persistent_identity_cannot_accidentally_migrate(setup, field, value):
    settings, host = setup
    bootstrap(settings)
    host.calls.clear()
    setattr(settings, field, value)
    with pytest.raises(ControlPlaneError):
        bootstrap(settings)
    assert not host.calls


@pytest.mark.parametrize(
    "route",
    [
        [],
        [{}],
        [{"dev": "wgtest"}],
        [{"dev": "bad name"}],
        [{"dev": "a"}, {"dev": "b"}],
    ],
)
def test_route_must_identify_one_real_egress_without_guessing(setup, route):
    settings, host = setup
    host.route = route
    with pytest.raises(ControlPlaneError):
        bootstrap(settings)
    assert not host.rules


@pytest.mark.parametrize(
    "prefix",
    [
        ["ip", "link", "add"],
        ["ip", "address", "add"],
        ["wg", "set"],
        ["ip", "link", "set"],
        ["sysctl", "-w"],
        ["iptables", "-w"],
    ],
)
def test_stage_failure_is_safe_and_recoverable(setup, prefix):
    settings, host = setup
    host.fail = lambda command: command[: len(prefix)] == prefix
    with pytest.raises(ControlPlaneError) as error:
        bootstrap(settings)
    assert PRIVATE not in str(error.value)
    assert error.value.__cause__ is None
    host.fail = None
    bootstrap(settings)
    assert host.public_key == PUBLIC and len(host.rules) == 5


@pytest.mark.parametrize(
    "key", ["invalid", "", PRIVATE + "\n" + OTHER, PRIVATE + " " * 128 + OTHER]
)
def test_invalid_persistent_keys_fail_closed(setup, key):
    settings, host = setup
    (settings.data_dir / "server_private.key").write_text(key)
    with pytest.raises(ControlPlaneError):
        bootstrap(settings)
    assert not host.calls


@pytest.mark.parametrize(
    "failure", [OSError("secret"), subprocess.TimeoutExpired("wg", 0.25, PRIVATE)]
)
def test_spawn_and_timeout_errors_never_expose_output(setup, monkeypatch, failure):
    settings, _ = setup

    def fail(*args, **kwargs):
        raise failure

    monkeypatch.setattr(subprocess, "run", fail)
    with pytest.raises(ControlPlaneError) as error:
        bootstrap(settings)
    assert "secret" not in str(error.value) and PRIVATE not in str(error.value)
    assert error.value.__cause__ is None


@pytest.mark.parametrize("response", ["not-json", "null", "{}", "[null]"])
def test_malformed_command_json_fails_closed(setup, monkeypatch, response):
    settings, host = setup

    def run(command, **kwargs):
        if command[:3] == ["ip", "-j", "-details"]:
            return subprocess.CompletedProcess(command, 0, stdout=response)
        return host.run(command, **kwargs)

    monkeypatch.setattr(subprocess, "run", run)
    with pytest.raises(ControlPlaneError):
        bootstrap(settings)
    assert not host.rules


@pytest.mark.parametrize("response", [[], [{}], [{"addr_info": None}]])
def test_malformed_address_query_fails_closed(setup, monkeypatch, response):
    settings, host = setup

    def run(command, **kwargs):
        if command[:4] == ["ip", "-j", "address", "show"]:
            return subprocess.CompletedProcess(command, 0, stdout=json.dumps(response))
        return host.run(command, **kwargs)

    monkeypatch.setattr(subprocess, "run", run)
    with pytest.raises(ControlPlaneError):
        bootstrap(settings)
    assert not host.rules


def test_key_creation_race_preserves_winning_identity(setup, monkeypatch):
    settings, host = setup
    host.generated = OTHER
    link = os.link

    def race(source, destination):
        if destination.name == "server_private.key":
            destination.write_text(PRIVATE + "\n")
        link(source, destination)

    monkeypatch.setattr(os, "link", race)
    bootstrap(settings)
    assert (settings.data_dir / "server_private.key").read_text().strip() == PRIVATE
    assert host.public_key == PUBLIC
    assert not list(settings.data_dir.glob(".bootstrap-*"))


@pytest.mark.parametrize("filename", ["server_private.key", "bootstrap.json"])
@pytest.mark.parametrize("kind", ["fifo", "symlink"])
def test_identity_files_must_be_regular_and_not_symlinks(setup, filename, kind):
    settings, host = setup
    path = settings.data_dir / filename
    if filename == "bootstrap.json":
        (settings.data_dir / "server_private.key").write_text(PRIVATE)
    if kind == "fifo":
        os.mkfifo(path)
    else:
        target = settings.data_dir / "target"
        target.write_text(
            json.dumps(BINDING) if filename == "bootstrap.json" else PRIVATE
        )
        path.symlink_to(target)
    with pytest.raises(ControlPlaneError, match=INVALID_IDENTITY):
        bootstrap(settings)
    assert not host.calls


@pytest.mark.parametrize("command", ["genkey", "pubkey"])
def test_key_command_failure_during_first_boot_allows_retry(setup, command):
    settings, host = setup
    host.fail = lambda args: args == ["wg", command]
    with pytest.raises(ControlPlaneError, match="^Bootstrap command failed$"):
        bootstrap(settings)
    key = settings.data_dir / "server_private.key"
    assert key.exists() == (command == "pubkey")
    assert not (settings.data_dir / "bootstrap.json").exists()
    assert not host.exists
    host.fail = None
    host.calls.clear()
    bootstrap(settings)
    assert any(cmd == ["wg", "genkey"] for cmd, _ in host.calls) == (
        command == "genkey"
    )
    assert host.public_key == PUBLIC


@pytest.mark.parametrize("upgrade", [False, True])
@pytest.mark.parametrize("stage", ["file", "directory"])
def test_manifest_fsync_failure_is_safe_and_allows_retry(
    setup, monkeypatch, stage, upgrade
):
    settings, host = setup
    manifest = settings.data_dir / "bootstrap.json"
    key = settings.data_dir / "server_private.key"
    if upgrade:
        manifest.write_text(json.dumps(BINDING))
        key.write_text(PRIVATE + "\n")
    fsync = os.fsync

    def fail(descriptor):
        is_directory = os.fstat(descriptor).st_mode & 0o170000 == 0o040000
        if host.calls[-1][0] == ["wg", "pubkey"] and is_directory == (
            stage == "directory"
        ):
            raise OSError(PRIVATE)
        fsync(descriptor)

    monkeypatch.setattr(os, "fsync", fail)
    with pytest.raises(ControlPlaneError, match=INVALID_IDENTITY) as error:
        bootstrap(settings)
    assert PRIVATE not in str(error.value)
    assert not host.exists
    assert key.read_text() == PRIVATE + "\n"
    if stage == "directory":
        assert json.loads(manifest.read_text())["server_public_key"] == PUBLIC
    elif upgrade:
        assert json.loads(manifest.read_text()) == BINDING
    else:
        assert not manifest.exists()
    assert not list(settings.data_dir.glob(".bootstrap-*"))
    monkeypatch.setattr(os, "fsync", fsync)
    host.calls.clear()
    bootstrap(settings)
    assert not any(cmd == ["wg", "genkey"] for cmd, _ in host.calls)
    assert host.public_key == PUBLIC


def test_invalid_generated_key_is_never_persisted(setup):
    settings, host = setup
    host.generated = "not-a-key"
    with pytest.raises(ControlPlaneError):
        bootstrap(settings)
    assert not (settings.data_dir / "server_private.key").exists()


@pytest.mark.parametrize("stage", ["file", "directory"])
def test_private_key_publication_is_private_and_cleans_up_on_failure(
    setup, monkeypatch, stage
):
    settings, host = setup
    fsync = os.fsync
    inspected = False
    key_file = settings.data_dir / "server_private.key"

    def fail(descriptor):
        nonlocal inspected
        for temporary in settings.data_dir.glob(".bootstrap-*"):
            if temporary.read_text().strip() == PRIVATE:
                info = temporary.stat()
                assert info.st_mode & 0o777 == 0o600
                assert info.st_uid == os.geteuid()
                assert info.st_gid == os.getegid()
                inspected = True
        is_directory = os.fstat(descriptor).st_mode & 0o170000 == 0o040000
        if inspected and is_directory == (stage == "directory"):
            raise OSError(PRIVATE)
        fsync(descriptor)

    monkeypatch.setattr(os, "fsync", fail)
    with pytest.raises(ControlPlaneError) as error:
        bootstrap(settings)
    assert inspected, "Must inspect the key-bearing file before publication cleanup"
    assert PRIVATE not in str(error.value)
    assert not list(settings.data_dir.glob(".bootstrap-*"))
    assert key_file.exists() == (stage == "directory")
    assert not any(command[:2] == ["wg", "set"] for command, _ in host.calls)
    monkeypatch.setattr(os, "fsync", fsync)
    bootstrap(settings)
    assert key_file.read_text().strip() == PRIVATE
    assert host.public_key == PUBLIC


@pytest.mark.parametrize(
    "content",
    [
        "corrupt",
        "null",
        json.dumps(BINDING) + " " * 512,
        json.dumps({**BINDING, "extra": "value"}),
        json.dumps({**BINDING, "server_public_key": None}),
        json.dumps({**BINDING, "server_public_key": "not-a-key"}),
        json.dumps({**BINDING, "server_public_key": "YQ=="}),
        '{"interface":"other",' + json.dumps(BINDING)[1:],
    ],
)
def test_corrupt_identity_manifest_prevents_mutation(setup, content):
    settings, host = setup
    (settings.data_dir / "server_private.key").write_text(PRIVATE)
    manifest = settings.data_dir / "bootstrap.json"
    manifest.write_text(content)
    with pytest.raises(ControlPlaneError, match=INVALID_IDENTITY):
        bootstrap(settings)
    assert manifest.read_text() == content
    assert not host.calls


def test_missing_explicit_egress_cannot_report_success(setup):
    settings, host = setup
    settings.egress_interface = "absent"
    with pytest.raises(ControlPlaneError):
        bootstrap(settings)
    assert not host.rules
    assert not host.addresses
