"""Standard-library-only launcher for the local Compose deployment."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import stat
import subprocess
import sys
import tempfile
import time
import warnings
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from errors import StorageError
from restore import restore
from storage_lock import directory_lock

WORKER = "import sys; from admin import main; sys.exit(main(sys.argv[1]))"


def _arguments(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="wireguard-api")
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("backup", help="create an encrypted online snapshot")
    create.add_argument("--output", type=Path, help="new file (default: ./backups/)")
    verify = create.add_subparsers(dest="operation").add_parser(
        "verify", help="authenticate and validate a backup in isolation"
    )
    verify.add_argument("--image", help="local image to use without a Compose project")
    recover = commands.add_parser("restore", help="restore a stopped node")
    for action in (verify, recover):
        action.add_argument("archive", type=Path)
    for action in (create, verify, recover):
        action.add_argument("--passphrase-file", type=Path, default=argparse.SUPPRESS)
    choice = recover.add_mutually_exclusive_group()
    choice.add_argument(
        "--yes", action="store_true", help="skip interactive confirmation"
    )
    choice.add_argument(
        "--dry-run", action="store_true", help="check without replacing"
    )
    doctor = commands.add_parser("doctor", help="diagnose the node without changing it")
    doctor.add_argument("--json", action="store_true")
    return parser.parse_args(argv)


def _password(path: Path | None, *, creating: bool) -> bytes:
    if path is not None:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or stat.S_IMODE(info.st_mode) not in (0o400, 0o600)
                or info.st_size > 4098
            ):
                raise StorageError(
                    "Use a private, regular passphrase file (0400 or 0600)"
                )
            password = stream.read(4099).removesuffix(b"\n").removesuffix(b"\r")
    else:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            password = getpass.getpass("Backup passphrase: ").encode()
            if creating and getpass.getpass("Repeat passphrase: ").encode() != password:
                raise StorageError("Passphrases do not match")
    if not password.strip() or len(password) > 4096 or b"\n" in password:
        raise StorageError("Expected one nonempty passphrase (max 4096 bytes)")
    return password


def _docker(*args: str, data: bytes = b"", worker: bool = False) -> str:
    process = subprocess.run(
        ["docker", *args],
        shell=False,
        input=data,
        capture_output=True,
        timeout=600 if worker else 15,
        check=False,
    )
    output = process.stdout.decode().strip()
    if process.returncode:
        if worker and process.returncode == 2 and output.startswith("Error: "):
            raise StorageError(output[7:])
        raise StorageError(
            "Docker command failed; check Compose settings and local image"
        )
    return output


def _container() -> tuple[str, str]:
    container = _docker("compose", "ps", "--all", "--quiet", "app")
    if not container:
        return "", ""
    status, image = _docker(
        "inspect", "--format", "{{.State.Status}} {{.Image}}", container
    ).split()
    if status in ("created", "exited"):
        return "", ""
    if status != "running":
        raise StorageError("Unexpected service state; stop app before maintenance")
    return container, image


def _stopped() -> None:
    if _container()[0]:
        raise StorageError("Service is active; run docker compose stop app first")


def _mount(path: Path, target: str, *, writable: bool = False) -> list[str]:
    source = path.absolute()
    if "," in str(source) or source.is_symlink():
        raise StorageError("Unsafe bind mount path")
    mode = "" if writable else ",readonly"
    return ["--mount", f"type=bind,src={source},dst=/{target}{mode}"]


def _worker(image: str, action: str, mounts: list[str], data: bytes) -> str:
    return _docker(
        "run",
        "--rm",
        "-i",
        "--pull=never",
        "--network",
        "none",
        "--entrypoint",
        "python",
        *mounts,
        "--",
        image,
        "-c",
        WORKER,
        action,
        data=data,
        worker=True,
    )


def _report(output: str, as_json: bool) -> int:
    checks = json.loads(output)
    if as_json:
        print(output)
    else:
        for name, status in checks.items():
            print(f"[{status.upper()}] {name}")
    return max({"ok": 0, "warning": 1, "error": 2}[s] for s in checks.values())


def _check_mount(image: str, root: Path) -> None:
    # Some Docker file sharing implementations cache the old directory across
    # a host rename. A successful check must see a file unique to the new inode.
    for delay in (0, 0.25, 0.5, 1, 2):
        time.sleep(delay)
        with tempfile.NamedTemporaryFile(dir=root, prefix=".restore-") as probe:
            visible = _docker(
                "run",
                "--rm",
                "--pull=never",
                "--network",
                "none",
                "--entrypoint",
                "python",
                *_mount(root, "source"),
                "--",
                image,
                "-c",
                "import os,sys; print(sys.argv[1] in os.listdir('/source'))",
                Path(probe.name).name,
            )
            if visible == "True":
                return
    raise StorageError(
        "Directories swapped but Docker still sees the old mount; "
        "keep the service stopped"
    )


def _create(
    image: str, mounts: list[str], password: bytes, output: Path | None
) -> None:
    if output is None:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        output = Path("backups") / f"wireguard-{stamp}.tar.enc"
    if output.resolve().is_relative_to(Path.cwd() / "config"):
        raise StorageError("Keep backups outside the data directory")
    output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=output.parent, prefix=".backup-") as temp:
        path = Path(temp.name)
        _worker(
            image, "backup", mounts + _mount(path, "archive", writable=True), password
        )
        if not path.stat().st_size:
            raise StorageError("Empty backup output")
        os.link(path, output)  # Atomically publish without replacing a prior backup.
        with directory_lock(output.parent) as parent:
            os.fsync(parent)
    print(f"Encrypted backup: {output}")


def _run(args: argparse.Namespace) -> int:
    action = getattr(args, "operation", None) or args.command
    image = getattr(args, "image", None)
    root = Path.cwd() / "config"
    mounts: list[str] = []
    service: dict[str, Any] = {}
    if not image:
        service = json.loads(_docker("compose", "config", "--format", "json"))[
            "services"
        ]["app"]
        image = service["image"]
    if action != "verify":
        environment = service["environment"]
        if not any(
            v["type"] == "bind"
            and v["source"] == str(root)
            and v["target"] == environment["WG_DATA_DIR"]
            for v in service["volumes"]
        ):
            raise StorageError("Expected the Compose ./config bind mount")
        mounts = _mount(root, "source")
        container, running_image = _container()
        if action == "doctor":
            if container:
                report = _docker(
                    "exec", container, "python", "-c", WORKER, "doctor", worker=True
                )
            else:
                settings = {k: v for k, v in environment.items() if v is not None}
                settings["WG_DATA_DIR"] = "/source"
                report = _worker(
                    image, "offline", mounts, json.dumps(settings).encode()
                )
            return _report(report, args.json)
        image = running_image or image
        for name in ("WG_INTERFACE", "WG_SERVER_ADDRESS"):
            mounts.extend(["-e", f"{name}={environment[name]}"])
    password = _password(
        getattr(args, "passphrase_file", None), creating=action == "backup"
    )
    if action == "backup":
        _create(image, mounts, password, args.output)
        return 0
    if not stat.S_ISREG(args.archive.lstat().st_mode):
        raise StorageError("Expected a regular encrypted backup file")
    mounts.extend(_mount(args.archive, "archive"))
    if action == "verify" or args.dry_run:
        print(
            _worker(
                image, "verify" if action == "verify" else "check", mounts, password
            )
        )
        return 0

    def prepare(stage: Path) -> None:
        target = mounts + _mount(stage, "stage", writable=True)
        print(_worker(image, "restore", target, password))
        # Refuse a remote or misconfigured Docker bind that didn't populate this host.
        if not (stage / "peers.sqlite3.initialized").is_file():
            raise StorageError("Local restore data missing; check Docker context")

        print("Restoring can reactivate peers revoked after this backup.")
        if not args.yes and input("Replace ./config? Type RESTORE: ") != "RESTORE":
            raise StorageError("Restore cancelled")

    previous = restore(root, prepare, _stopped, lambda: _check_mount(image, root))
    print(f"Restored. Previous directory: {previous}")
    print("Service left stopped. Review revocations before reopening access.")
    return 0


def main(argv: list[str] | None = None) -> int:
    try:
        return _run(_arguments(argv))
    except StorageError as exc:
        print(f"Error: {exc}", file=sys.stderr)
    except (KeyboardInterrupt, EOFError, getpass.GetPassWarning):
        print("Cancelled or secure terminal unavailable", file=sys.stderr)
    except (
        OSError,
        subprocess.SubprocessError,
        LookupError,
        ValueError,
        AttributeError,
    ):
        print(
            "Check paths, permissions, Docker and Compose configuration",
            file=sys.stderr,
        )
    return 2
