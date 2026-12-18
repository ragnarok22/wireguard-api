"""WireGuard key validation and safe handling of node identity files."""

import base64
import os
import stat
import tempfile
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path

_ZERO_KEY = base64.b64encode(bytes(32)).decode("ascii")


def unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Reject duplicate JSON fields at every level of a node identity file."""
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Duplicate JSON field")
    return fields


def validate_key(value: str) -> str:
    try:
        raw = base64.b64decode(value, validate=True)
    except ValueError:
        raise ValueError("Expected a Base64-encoded 32-byte WireGuard key") from None
    if len(raw) != 32 or base64.b64encode(raw).decode("ascii") != value:
        raise ValueError("Expected a canonical Base64-encoded 32-byte WireGuard key")
    return value


def validate_nonzero_key(value: str) -> str:
    """The zero sentinel cannot identify a peer and clears WireGuard secrets."""
    if validate_key(value) == _ZERO_KEY:
        raise ValueError("Expected a nonzero WireGuard key")
    return value


def read_private_text(path: Path, limit: int, *, repair: bool = True) -> str:
    # Do not follow symlinks or permit device/FIFO reads. Repair old permissions
    # through the same descriptor used for reading, without a path-based race.
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "r", encoding="ascii") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError("Invalid private file")
        if repair and stat.S_IMODE(info.st_mode) != 0o600:
            os.fchmod(stream.fileno(), 0o600)
        return stream.read(limit)


def read_private(path: Path, *, repair: bool = True) -> str:
    return validate_nonzero_key(read_private_text(path, 128, repair=repair).strip())


@contextmanager
def staged_private(path: Path, content: str) -> Generator[Path]:
    """Stage a complete 0600 file and sync its directory after publication."""
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="ascii", dir=path.parent, prefix=".bootstrap-", delete=False
    ) as stream:
        temporary = Path(stream.name)
        try:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
            yield temporary
            descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        finally:
            temporary.unlink(missing_ok=True)


def publish_private(path: Path, content: str) -> None:
    # A competing creator wins; the caller rereads the winning identity.
    with staged_private(path, content) as temporary:
        try:
            os.link(temporary, path)
        except FileExistsError:
            pass
