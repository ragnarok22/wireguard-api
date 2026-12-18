"""Shared WireGuard simulator and fixtures backed by real durable storage."""

import base64
import json
import sqlite3
from collections.abc import Callable
from contextlib import closing
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from httpx2 import Response
from pydantic import SecretStr

from cgroups import CgroupReader, CpuReading, MemoryReading, Resources
from errors import WireGuardError
from keys import publish_private
from models import PeerCreate
from psk import psk_digest
from service import PeerService
from settings import Settings
from storage import Store
from wireguard import PeerStats, Snapshot, WireGuard

AUTH = {"X-API-Token": "test-secret"}
GENERATED = PeerCreate(key_mode="generated")
PLAIN = PeerCreate(key_mode="generated", use_psk=False)


def public_key(number: int = 1) -> str:
    return base64.b64encode(number.to_bytes(32, "big")).decode("ascii")


def assert_error(response: Response, status: int, code: str) -> None:
    assert response.status_code == status
    assert set(response.json()) == {"code", "detail"}
    assert response.json()["code"] == code
    assert isinstance(response.json()["detail"], str)


def peer_stats(public_key: str, address: str) -> PeerStats:
    return PeerStats(public_key, (address,), "192.0.2.1:4567", 123, 100, 200, 25)


class FakeWireGuard(WireGuard):
    def __init__(self) -> None:
        super().__init__()
        self.peers: dict[str, PeerStats] = {}
        self.server_key = public_key(1)
        self.generated = 0
        self.generated_psks = 0
        self.psks: dict[str, str] = {}
        self.observations = 0
        self.events: list[tuple[str, str]] = []
        self.fail_observe = False
        self.fail_add = False
        self.fail_remove = False
        self.noop_add = False
        self.noop_remove = False
        self.before_add: Callable[[str, str], None] | None = None
        self.before_remove: Callable[[str], None] | None = None
        self.after_add: Callable[[], None] | None = None

    def snapshot(self) -> Snapshot:
        self.observations += 1
        if self.fail_observe:
            raise WireGuardError("WireGuard observation unavailable")
        return Snapshot(
            self.server_key,
            dict(self.peers),
            {key: psk_digest(value) for key, value in self.psks.items()},
        )

    def gen_keys(self) -> tuple[str, str]:
        self.generated += 1
        return public_key(1000 + self.generated), public_key(2000 + self.generated)

    def gen_psk(self) -> str:
        self.generated_psks += 1
        return public_key(3000 + self.generated_psks)

    def add_peer(self, public_key: str, address: str, psk: str | None = None) -> None:
        self.events.append(("add", public_key))
        if self.before_add is not None:
            self.before_add(public_key, address)
        if self.fail_add:
            raise WireGuardError("Private subprocess diagnostic")
        if not self.noop_add:
            self.peers[public_key] = peer_stats(public_key, address)
            if psk is None:
                self.psks.pop(public_key, None)
            else:
                self.psks[public_key] = psk
        if self.after_add is not None:
            self.after_add()

    def remove_peer(self, public_key: str) -> None:
        self.events.append(("remove", public_key))
        if self.before_remove is not None:
            self.before_remove(public_key)
        if self.fail_remove:
            raise WireGuardError("Private subprocess diagnostic")
        if not self.noop_remove:
            self.peers.pop(public_key, None)
            self.psks.pop(public_key, None)


class ResourceReader(CgroupReader):
    def __init__(self) -> None:
        self.resources = Resources(
            "cgroup_v2", CpuReading("group", 2, 0.5), MemoryReading(64, 256, 256)
        )

    def read(self) -> Resources:
        return self.resources


@pytest.fixture
def http_kernel() -> FakeWireGuard:
    return FakeWireGuard()


def node_settings(tmp_path: Path) -> Settings:
    return Settings(
        api_token=SecretStr(AUTH["X-API-Token"]),
        server_endpoint="node.example.org",
        data_dir=tmp_path,
    )


def start_node(settings: Settings, backend: WireGuard) -> PeerService:
    store = Store(
        settings.data_dir / "peers.sqlite3",
        settings.interface,
        str(settings.server_address),
    )
    node = PeerService(settings, store, backend)
    node.initialize()
    return node


@pytest.fixture
def http_node(tmp_path: Path, http_kernel: FakeWireGuard) -> PeerService:
    settings = node_settings(tmp_path).model_copy(update={"snapshot_ttl": 0})
    return start_node(settings, http_kernel)


def restart(node: PeerService, **overrides: object) -> PeerService:
    """Reopen the same inventory against the existing simulated interface."""
    return start_node(node.settings.model_copy(update=overrides), node.backend)


def use_older_schema(store: Store, version: int) -> None:
    """Recreate an older layout with the fixture's existing reservations."""
    with closing(sqlite3.connect(store.path)) as db, db:
        db.execute("ALTER TABLE peers DROP COLUMN dns")
        if version < 5:
            db.execute("DROP INDEX peer_state_id")
            db.execute("DROP INDEX peer_access")
            db.execute("ALTER TABLE peers DROP COLUMN access_state")
        if version < 4:
            db.execute("DROP INDEX peer_external_id")
            db.execute("ALTER TABLE peers DROP COLUMN external_id")
            db.execute("ALTER TABLE peers DROP COLUMN description")
            db.execute("ALTER TABLE peers DROP COLUMN name")
        if version < 3:
            db.execute("DROP TABLE peer_usage")
        if version < 2:
            db.execute("DROP TABLE peer_psks")
        db.execute("UPDATE metadata SET version = ?", (version,))


@pytest.fixture
def node_dir(tmp_path: Path) -> Path:
    root = tmp_path / "config"
    root.mkdir(mode=0o700)
    private = X25519PrivateKey.generate()
    public = base64.b64encode(private.public_key().public_bytes_raw()).decode()
    publish_private(
        root / "server_private.key",
        base64.b64encode(private.private_bytes_raw()).decode(),
    )
    binding = {"interface": "wg0", "server_address": "10.13.13.1/24"}
    publish_private(
        root / "bootstrap.json", json.dumps({**binding, "server_public_key": public})
    )
    Store(root / "peers.sqlite3", **binding).initialize()
    return root
