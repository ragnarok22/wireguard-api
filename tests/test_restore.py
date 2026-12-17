"""Current and staged directories remain protected across the swap."""

import os
import sys
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient

import api
import restore
import storage_lock
from errors import StorageError
from storage_lock import directory_lock


def test_node_guards_before_bootstrap_until_shutdown(monkeypatch, http_node):
    root = http_node.settings.data_dir

    def assert_blocked():
        with pytest.raises(StorageError, match="running"):
            restore.restore(root, pytest.fail, lambda: None, pytest.fail)

    monkeypatch.setattr(api, "bootstrap", lambda settings: assert_blocked())
    monkeypatch.setattr(api.Settings, "load", lambda: http_node.settings)
    monkeypatch.setattr(api, "WireGuard", lambda *args: http_node.backend)
    with TestClient(api.create_node()):
        assert_blocked()
    with directory_lock(root, exclusive=True):
        with (
            pytest.raises(StorageError, match="maintenance"),
            TestClient(api.create_app(service=http_node)),
        ):
            pytest.fail("startup should be blocked")


def test_changed_directory_during_acquisition(node_dir, monkeypatch):
    flock = storage_lock.fcntl.flock

    def race(fd, flags):
        flock(fd, flags)
        node_dir.rename(node_dir.with_name("other"))
        node_dir.mkdir()

    monkeypatch.setattr(storage_lock.fcntl, "flock", race)
    with pytest.raises(StorageError, match="changed"), directory_lock(node_dir):
        pytest.fail("stale directory lock")


def test_restore_detects_replaced_target(node_dir):
    def race(stage):
        node_dir.rename(node_dir.with_name("other"))
        node_dir.mkdir()

    with pytest.raises(StorageError, match="changed"):
        restore.restore(node_dir, race, lambda: None, lambda: None)
    assert not list(node_dir.iterdir())


def test_restore_interrupted_after_exchange_keeps_previous_node(node_dir, monkeypatch):
    original = node_dir.stat()
    exchange = restore.exchange

    def interrupted(left, right):
        exchange(left, right)
        raise KeyboardInterrupt

    monkeypatch.setattr(restore, "exchange", interrupted)
    with pytest.raises(KeyboardInterrupt):
        restore.restore(
            node_dir, lambda p: (p / "new").touch(), lambda: None, lambda: None
        )
    (previous,) = node_dir.parent.glob("config-before-restore-*")
    assert os.path.samestat(original, previous.stat())
    assert (node_dir / "new").exists()


def test_no_nonatomic_fallback_on_unsupported_filesystem(node_dir, monkeypatch):
    other = "linux" if sys.platform == "darwin" else "darwin"
    monkeypatch.setattr(sys, "platform", other)
    libc = Mock()
    libc.renamex_np.return_value = libc.renameat2.return_value = -1
    monkeypatch.setattr(restore.ctypes, "CDLL", lambda *args, **kwargs: libc)
    with pytest.raises(StorageError, match="Atomic"):
        restore.restore(node_dir, lambda p: None, lambda: None, lambda: None)
    assert not list(node_dir.parent.glob("config-before-restore-*"))
