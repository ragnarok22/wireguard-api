"""Shared WireGuard simulator and fixtures backed by real durable storage."""

import base64
from collections.abc import Callable
from pathlib import Path

import pytest
from httpx2 import Response
from pydantic import SecretStr

from errors import WireGuardError
from psk import psk_digest
from service import PeerService
from settings import Settings
from storage import Store
from wireguard import PeerStats, Snapshot, WireGuard


def public_key(number: int) -> str:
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


@pytest.fixture
def http_kernel() -> FakeWireGuard:
    return FakeWireGuard()


@pytest.fixture
def http_node(tmp_path: Path, http_kernel: FakeWireGuard) -> PeerService:
    settings = Settings(
        api_token=SecretStr("test-secret"),
        server_endpoint="node.example.org",
        data_dir=tmp_path,
        snapshot_ttl=0,
    )
    node = PeerService(
        settings,
        Store(tmp_path / "peers.sqlite3", "wg0", str(settings.server_address)),
        http_kernel,
    )
    node.initialize()
    return node
