"""Host command contracts with real storage, archive worker and directory swap."""

import io
import json
import subprocess
import sys
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import public_key

import admin
import cli
from errors import StorageError
from storage_lock import directory_lock


@pytest.fixture
def compose(node_dir, monkeypatch):
    monkeypatch.chdir(node_dir.parent)
    environment = {
        "API_TOKEN": "test-api-secret",
        "SERVER_ENDPOINT": "node.test",
        "WG_SERVER_ADDRESS": "10.13.13.1/24",
        "WG_INTERFACE": "wg0",
        "WG_DATA_DIR": "/config",
    }
    service = {
        "image": "test:local",
        "environment": environment,
        "volumes": [{"type": "bind", "source": str(node_dir), "target": "/config"}],
    }
    state = SimpleNamespace(status="running", service=service, calls=[], stale=1)
    worker = admin.run

    def docker(args, **kwargs):
        state.calls.append(args)
        assert kwargs["shell"] is False and kwargs["timeout"] > 0
        assert "secret" not in " ".join(args)
        code = 0
        if args[1:3] == ["compose", "config"]:
            output = json.dumps({"services": {"app": service}})
        elif args[1:3] == ["compose", "ps"]:
            output = "container" if state.status else ""
        elif args[1] == "inspect":
            output = state.status + " sha256:123"
        elif args[1] == "exec":
            assert args[-1] == "doctor"
            output = '{"network.egress":"ok"}'
        elif args[-1].startswith(".restore-"):
            assert (node_dir / Path(args[-1]).name).is_file()
            output = str(state.stale == 0)
            state.stale -= 1
        else:
            assert args[1] == "run" and "--network" in args and "none" in args
            paths = {}
            for mount in args:
                if mount.startswith("type=bind,"):
                    _, src, dst, *options = mount.split(",")
                    paths[dst[4:]] = Path(src[4:])
                    if dst == "dst=/source":
                        assert options == ["readonly"]

            def run(action, source, archive, stage):
                if action == "offline":
                    monkeypatch.setattr(
                        sys,
                        "stdin",
                        io.StringIO(
                            json.dumps({**environment, "WG_DATA_DIR": str(node_dir)})
                        ),
                    )
                worker(
                    action,
                    paths.get("/source", source),
                    paths.get("/archive", archive),
                    paths.get("/stage", stage),
                )

            with (
                monkeypatch.context() as context,
                redirect_stdout(io.StringIO()) as result,
            ):
                for name, value in environment.items():
                    context.setenv(name, value)
                context.setattr(admin, "run", run)
                context.setattr(
                    sys, "stdin", io.TextIOWrapper(io.BytesIO(kwargs["input"]))
                )
                code = admin.main(args[-1])
            output = result.getvalue()
        return subprocess.CompletedProcess(args, code, stdout=output.encode())

    monkeypatch.setattr(subprocess, "run", docker)
    monkeypatch.setattr(cli.time, "sleep", lambda delay: None)
    password = node_dir.parent / "passphrase"
    password.write_bytes(b"test-backup-secret\n")
    password.chmod(0o600)
    return state


PASSWORD = ["--passphrase-file", "passphrase"]


def test_compose_live_backup_and_restore(compose, node_dir, capsys, monkeypatch):
    assert cli.main(["doctor", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == {"network.egress": "ok"}
    assert cli.main(["backup", *PASSWORD]) == 0
    (archive,) = Path("backups").glob("*.tar.enc")
    assert archive.stat().st_mode & 0o777 == 0o600
    before = archive.read_bytes()
    assert cli.main(["backup", "--output", str(archive), *PASSWORD]) == 2
    assert archive.read_bytes() == before
    assert (
        cli.main(["backup", "verify", str(archive), "--image", "test", *PASSWORD]) == 0
    )
    assert "/source" not in " ".join(compose.calls[-1])
    recover = ["restore", str(archive), *PASSWORD]
    assert cli.main(recover + ["--dry-run"]) == 0
    assert cli.main(recover + ["--yes"]) == 2
    assert not list(Path.cwd().glob("config-before-restore-*"))
    compose.status = "exited"
    assert cli.main(["doctor"]) == 1
    monkeypatch.setattr("builtins.input", lambda *_: "n")
    assert cli.main(recover) == 2
    assert not list(Path.cwd().glob("config-before-restore-*"))
    (node_dir / "peers.sqlite3-wal").write_bytes(b"stale")
    original = node_dir.stat().st_ino
    compose.status = ""
    assert cli.main(recover + ["--yes"]) == 0
    (previous,) = Path.cwd().glob("config-before-restore-*")
    assert original == previous.stat().st_ino
    assert (previous / "peers.sqlite3-wal").is_file()
    assert not (node_dir / "peers.sqlite3-wal").exists()
    assert compose.stale == -1
    assert not list(node_dir.glob(".restore-*"))
    assert "secret" not in str(capsys.readouterr())


def test_unconfirmed_docker_mount_retains_both_directories(compose, node_dir, capsys):
    assert cli.main(["backup", "--output", "test.enc", *PASSWORD]) == 0
    (node_dir / "old-marker").touch()
    compose.status = ""
    compose.stale = 5
    assert cli.main(["restore", "test.enc", "--yes", *PASSWORD]) == 2
    assert "keep the service stopped" in capsys.readouterr().err
    (previous,) = Path.cwd().glob("config-before-restore-*")
    assert (previous / "old-marker").exists()
    assert (node_dir / "peers.sqlite3").is_file()
    assert not list(node_dir.glob(".restore-*"))


def test_target_identity_and_password_errors_keep_original(compose, node_dir, capsys):
    assert cli.main(["backup", "--output", "test.enc", *PASSWORD]) == 0
    compose.status = ""
    original = node_dir.stat().st_ino
    recover = ["restore", "test.enc", "--yes", *PASSWORD]
    with directory_lock(node_dir):
        assert cli.main(recover) == 2
    binding = node_dir / "bootstrap.json"
    binding.write_text(
        json.dumps(
            {**json.loads(binding.read_text()), "server_public_key": public_key(3)}
        )
    )
    assert cli.main(recover) == 2
    assert "Different server" in capsys.readouterr().err
    binding.write_text("invalid-secret")
    assert cli.main(recover) == 2
    Path("passphrase").write_text("bad-secret")
    assert cli.main(recover) == 2
    assert "secret" not in str(capsys.readouterr())
    assert node_dir.stat().st_ino == original
    assert not list(Path.cwd().glob("config-before-restore-*"))


def test_password_sources_and_unsafe_paths(compose, monkeypatch, capsys):
    passwords = iter(["secret", "different-secret", "secret", "secret"])
    monkeypatch.setattr(cli.getpass, "getpass", lambda *_: next(passwords))
    assert cli.main(["backup"]) == 2
    assert cli.main(["backup", "--output", "config/backup.enc"]) == 2
    assert cli.main(["backup", "verify", "config", *PASSWORD]) == 2
    Path("passphrase").write_bytes(b"\n")
    assert cli.main(["backup", *PASSWORD]) == 2
    Path("passphrase").chmod(0o644)
    assert cli.main(["backup", *PASSWORD]) == 2
    assert "secret" not in str(capsys.readouterr())
    with pytest.raises(StorageError):
        cli._mount(Path("a,b"), "source")


def test_configuration_and_worker_failure(compose, monkeypatch, capsys):
    compose.status = "paused"
    assert cli.main(["doctor"]) == 2
    compose.status = "running"
    monkeypatch.setattr(cli, "_worker", lambda *args: "")
    assert cli.main(["backup", *PASSWORD]) == 2
    assert not list(Path("backups").iterdir())
    compose.status = ""
    Path("test.enc").touch()
    assert cli.main(["restore", "test.enc", "--yes", *PASSWORD]) == 2
    assert "Local restore data missing" in capsys.readouterr().err
    compose.service["volumes"] = []
    assert cli.main(["backup", *PASSWORD]) == 2
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *args, **kw: subprocess.CompletedProcess(
            [], 1, stdout=b"secret", stderr=b"secret"
        ),
    )
    assert cli.main(["doctor"]) == 2

    def interrupted(args):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "_run", interrupted)
    assert cli.main(["doctor"]) == 2
    assert "secret" not in str(capsys.readouterr())


def test_doctor_worker(monkeypatch, capsys):
    monkeypatch.setattr(admin, "diagnose", lambda environment: {"network": "ok"})
    assert admin.main("doctor") == 0
    assert json.loads(capsys.readouterr().out) == {"network": "ok"}
