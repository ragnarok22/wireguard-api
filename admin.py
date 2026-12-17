"""Private worker invoked by the host launcher in the deployed image."""

import json
import os
import sys
import tempfile
from pathlib import Path

from backup import DATABASE, backup, verify
from bootstrap import pinned_key
from doctor import diagnose
from errors import StorageError
from settings import NodeBinding


def run(action: str, source: Path, archive: Path, stage: Path) -> None:
    if action in ("doctor", "offline"):
        environment = json.load(sys.stdin) if action == "offline" else None
        print(json.dumps(diagnose(environment)))
        return
    password = sys.stdin.buffer.read(4097)
    binding = None
    if action != "verify":
        binding = NodeBinding.model_validate(
            {
                "interface": os.environ["WG_INTERFACE"],
                "server_address": os.environ["WG_SERVER_ADDRESS"],
            }
        )
        if action == "backup":
            with archive.open("wb") as output:
                backup(source, binding, password, output)
                output.flush()
                os.fsync(output.fileno())
            return
    with archive.open("rb") as stream:
        manifest = verify(stream, password, stage, binding)
    if binding is not None and any(source.iterdir()):
        current = pinned_key(
            source / "bootstrap.json", binding.model_dump(mode="json"), repair=False
        )
        if current != manifest.server_public_key:
            raise StorageError("Different server identity; use an empty directory")
    if action == "restore":
        # An immediate offline backup must work even before the first restart.
        (stage / f"{DATABASE}.lock").touch(mode=0o600, exist_ok=False)
    print(
        f"Verified backup from {manifest.created_at.isoformat()} "
        f"(application {manifest.app_version}, SQLite schema {manifest.schema_version})"
    )


def main(action: str) -> int:
    try:
        with tempfile.TemporaryDirectory() as scratch:
            stage = Path("/stage") if action == "restore" else Path(scratch)
            run(action, Path("/source"), Path("/archive"), stage)
        return 0
    except StorageError as error:
        print(f"Error: {error}")
    except Exception:
        # Never forward validation inputs, SQL text, secrets, or subprocess output.
        print("Error: invalid or inaccessible node data, settings or backup")
    return 2
