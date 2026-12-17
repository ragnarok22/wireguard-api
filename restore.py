"""Host-side atomic replacement for the Compose bind mount."""

from __future__ import annotations

import ctypes
import os
import shutil
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path

from errors import StorageError
from storage_lock import directory_lock


def exchange(left: Path, right: Path) -> None:
    """Swap directory names atomically, including on interruption or disk failure."""
    libc = ctypes.CDLL(None, use_errno=True)
    paths = os.fsencode(left), os.fsencode(right)
    if sys.platform == "darwin":
        result = libc.renamex_np(*paths, 2)  # RENAME_SWAP
    else:
        result = libc.renameat2(-100, paths[0], -100, paths[1], 2)  # RENAME_EXCHANGE
    if result != 0:
        raise StorageError("Atomic directory exchange failed; original data retained")


def restore(
    root: Path,
    prepare: Callable[[Path], None],
    check_stopped: Callable[[], None],
    check_mount: Callable[[], None],
) -> Path:
    """Never remove the old node, even if interrupted immediately after exchange."""
    check_stopped()
    with directory_lock(root, exclusive=True) as original:
        stage = Path(tempfile.mkdtemp(prefix="config-before-restore-", dir=root.parent))
        with directory_lock(stage, exclusive=True) as candidate:
            try:
                prepare(stage)
                os.fsync(candidate)
                check_stopped()
                if not os.path.samestat(os.fstat(original), root.lstat()) or not (
                    os.path.samestat(os.fstat(candidate), stage.lstat())
                ):
                    raise StorageError("Restore directory changed; aborting")
                exchange(root, stage)
                with directory_lock(root.parent) as parent:
                    os.fsync(parent)
                check_mount()
                return stage
            finally:
                if os.path.samestat(os.fstat(candidate), stage.lstat()):
                    shutil.rmtree(stage)
