"""WireGuard keys are canonical Base64-encoded 32-byte values."""

import base64
import binascii
import os
import stat
import tempfile
from pathlib import Path


def validate_key(value: str) -> str:
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError("Expected a Base64-encoded 32-byte WireGuard key") from exc
    if len(raw) != 32 or base64.b64encode(raw).decode("ascii") != value:
        raise ValueError("Expected a canonical Base64-encoded 32-byte WireGuard key")
    return value


def read_private(path: Path) -> str:
    # Do not follow symlinks or permit device/FIFO reads. Repair old permissions
    # through the same descriptor used for reading, without a path-based race.
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "r", encoding="ascii") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > 128:
            raise ValueError("Invalid key file")
        os.fchmod(stream.fileno(), 0o600)
        return validate_key(stream.read(128).strip())


def publish_private(path: Path, content: str) -> None:
    # Publish a complete, fsynced 0600 file exclusively. A competing creator
    # wins without replacement; the caller always rereads the winning identity.
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="ascii", dir=path.parent, prefix=".bootstrap-", delete=False
    ) as stream:
        temporary = Path(stream.name)
        try:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
            try:
                os.link(temporary, path)
            except FileExistsError:
                pass
            descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        finally:
            temporary.unlink()
