"""Readiness proves durable, observed convergence and preserves failure codes."""

from pathlib import Path
from unittest.mock import Mock

import pytest
from conftest import (
    AUTH,
    GENERATED,
    FakeWireGuard,
    node_settings,
    public_key,
    start_node,
)
from fastapi.testclient import TestClient

import api
import health
from errors import StorageError, WireGuardError
from service import PeerService
from version import VERSION
from wireguard import PeerStats, WireGuard


def test_empty_observed_inventory_is_ready(
    http_node: PeerService, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(health.time, "monotonic", lambda: http_node.started_at + 12.34)
    result = health.readiness(http_node)
    assert result.model_dump() == {
        "status": "ready",
        "version": VERSION,
        "uptime_seconds": 12.3,
        "interface": "wg0",
        "reason": None,
    }


@pytest.mark.parametrize("failure", ["pending", "unknown", "mismatched"])
def test_unconverged_inventory_is_not_ready(
    http_node: PeerService, http_kernel: FakeWireGuard, failure: str
) -> None:
    http_kernel.fail_add = failure == "pending"
    created = http_node.create(GENERATED, "health-peer")
    if failure == "unknown":
        http_kernel.peers[public_key(999)] = PeerStats(
            public_key(999), ("10.13.13.99/32",), None, None, 0, 0, 0
        )
    elif failure == "mismatched":
        http_kernel.peers[created.peer.public_key] = PeerStats(
            created.peer.public_key, ("0.0.0.0/0",), None, None, 0, 0, 0
        )
    result = health.readiness(http_node)
    assert result.status == "not_ready"
    assert result.reason == "state_not_converged"
    http_kernel.fail_add = False
    http_node.reconcile()
    assert health.readiness(http_node).status == "ready"


def test_real_wireguard_observation_failure_is_not_an_empty_healthy_inventory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = WireGuard()
    command = Mock(side_effect=WireGuardError("WireGuard unavailable"))
    monkeypatch.setattr(backend, "_run", command)
    node = start_node(node_settings(tmp_path), backend)
    result = health.readiness(node)
    assert result.status == "not_ready"
    assert result.reason == "wireguard_unavailable"
    command.assert_called()


def test_failed_storage_readiness_preserves_safe_code(
    http_node: PeerService, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        http_node.store,
        "health_check",
        Mock(side_effect=StorageError("private database diagnostic")),
    )
    result = health.readiness(http_node)
    assert result.status == "not_ready"
    assert result.reason == "storage_unavailable"
    assert "private" not in result.model_dump_json()


def test_container_detects_live_server_key_drift(tmp_path, http_kernel, monkeypatch):
    # Keep the normal snapshot cache enabled for the template request.
    http_node = start_node(node_settings(tmp_path), http_kernel)
    expected = http_kernel.server_key
    monkeypatch.setattr(api, "bootstrap", lambda settings: expected)
    with TestClient(
        api.create_app(service=http_node, bootstrap_network=True)
    ) as client:
        peer = http_node.create(GENERATED, "first").peer
        assert client.get("/readyz").status_code == 200
        http_kernel.server_key = public_key(42)
        result = client.get("/readyz")
        assert result.status_code == 503
        assert result.json()["reason"] == "wireguard_unavailable"
        assert client.get("/livez").status_code == 200
        path = f"/v1/peers/{peer.id}/config-template"
        assert client.get(path, headers=AUTH).status_code == 503
        http_kernel.server_key = expected
        assert client.get("/readyz").status_code == 200


@pytest.mark.parametrize("damage", ["missing", "changed"])
def test_readiness_authenticates_psk_master_without_repair(
    http_node, http_kernel, damage
):
    http_node.create(GENERATED, "first")
    master = http_node.settings.data_dir / "psk_master.key"
    original = master.read_bytes()
    if damage == "missing":
        master.unlink()
    else:
        master.write_text(public_key(9))
        master.chmod(0o400)
    events = list(http_kernel.events)
    result = health.readiness(http_node)
    assert result.status == "not_ready" and result.reason == "storage_unavailable"
    assert http_kernel.events == events
    assert master.exists() == (damage == "changed")
    if damage == "changed":
        assert master.stat().st_mode & 0o777 == 0o400
        master.chmod(0o600)
    master.write_bytes(original)
    master.chmod(0o600)
    assert http_node.is_ready()
