"""Per-UUID accounting with real SQLite checkpoints and a simulated interface."""

import sqlite3
from contextlib import closing
from dataclasses import replace
from uuid import uuid4

import pytest
from conftest import assert_error, public_key
from fastapi.testclient import TestClient

from api import create_app
from errors import TelemetryError
from models import PeerCreate
from service import PeerService
from storage import Store
from telemetry import Telemetry

AUTH = {"X-API-Token": "test-secret"}
PLAIN = PeerCreate(key_mode="generated", use_psk=False)


def restart(node):
    store = Store(
        node.store.path, node.settings.interface, str(node.settings.server_address)
    )
    restarted = PeerService(node.settings, store, node.backend)
    restarted.initialize()
    return Telemetry(restarted)


def test_usage_http_contract_window_and_revocation(http_node, http_kernel, monkeypatch):
    http_node.settings = http_node.settings.model_copy(
        update={"telemetry_interval": 30}
    )
    sampler = Telemetry(http_node)
    with TestClient(create_app(service=http_node, telemetry=sampler)) as client:
        peer = http_node.create(PLAIN, "first").peer
        path = f"/v1/peers/{peer.id}/stats"
        assert client.get(path).status_code == 401
        assert client.get(path, headers={"X-API-Token": "wrong"}).status_code == 403
        for suffix in ("0", "3601", "bad"):
            assert_error(
                client.get(f"{path}?activity_window_seconds={suffix}", headers=AUTH),
                422,
                "invalid_input",
            )
        assert_error(
            client.get("/v1/peers/x/stats", headers=AUTH), 422, "invalid_input"
        )
        assert_error(
            client.get(f"/v1/peers/{uuid4()}/stats", headers=AUTH), 404, "not_found"
        )
        assert_error(client.get(path, headers=AUTH), 503, "telemetry_unavailable")
        with monkeypatch.context() as clock:
            clock.setattr("service.time.time", lambda: 303)
            sampler.sample_vpn()
        observations = http_kernel.observations
        response = client.get(path, headers=AUTH)
        assert response.status_code == 200
        assert response.headers["Cache-Control"] == "no-store"
        assert response.json() == {
            "last_handshake_at": 123,
            "last_seen_at": 123,
            "rx_bytes_total": 100,
            "tx_bytes_total": 200,
            "rx_bytes_per_second": None,
            "tx_bytes_per_second": None,
            "recently_active": True,
        }
        assert not client.get(
            f"{path}?activity_window_seconds=179", headers=AUTH
        ).json()["recently_active"]
        assert http_kernel.observations == observations
        http_kernel.fail_remove = True
        assert http_node.delete(peer.id).status == "pending"
        assert client.get(path, headers=AUTH).status_code == 200
        http_kernel.fail_remove = False
        http_node.reconcile()
        assert_error(client.get(path, headers=AUTH), 404, "not_found")
        with closing(sqlite3.connect(http_node.store.path)) as db:
            assert db.execute("SELECT COUNT(*) FROM peer_usage").fetchone() == (0,)
        new = http_node.create(
            PeerCreate(key_mode="external", public_key=peer.public_key, use_psk=False),
            "replacement",
        ).peer
        sampler.sample_vpn()
        assert new.id != peer.id and new.address == peer.address
        assert sampler.peer_stats(new.id).rx_bytes_total == 100
        assert sampler.peer_stats(new.id).rx_bytes_per_second is None


def test_rates_are_independent_and_tx_alone_does_not_refresh_activity(
    http_node, http_kernel, monkeypatch
):
    sampler = Telemetry(http_node)
    peer = http_node.create(PLAIN, "one").peer
    key = peer.public_key
    http_kernel.peers[key] = replace(
        http_kernel.peers[key], latest_handshake=None, transfer_rx=0, transfer_tx=0
    )
    sampler.sample_vpn()
    first = sampler.peer_stats(peer.id)
    assert first.last_seen_at is first.last_handshake_at is None
    assert not first.recently_active
    start = sampler._vpn.sample.monotonic_at
    http_node.create(PLAIN, "two")
    monkeypatch.setattr("service.time.monotonic", lambda: start + 2)
    http_kernel.peers[key] = replace(http_kernel.peers[key], transfer_tx=55)
    sampler.sample_vpn()
    second = sampler.peer_stats(peer.id)
    assert second.tx_bytes_per_second == 27.5
    assert second.rx_bytes_per_second == 0
    assert second.last_seen_at is None and not second.recently_active
    assert sampler.stats().traffic.tx_bytes_per_second is None
    monkeypatch.setattr("service.time.monotonic", lambda: start + 4)
    http_kernel.peers[key] = replace(http_kernel.peers[key], transfer_rx=42)
    sampler.sample_vpn()
    third = sampler.peer_stats(peer.id)
    assert third.rx_bytes_per_second == 21 and third.tx_bytes_per_second == 0
    assert third.last_seen_at == sampler.stats().sample.sampled_at
    assert third.recently_active
    monkeypatch.setattr("service.time.monotonic", lambda: start + 6)
    http_kernel.server_key = public_key(99)
    sampler.sample_vpn()
    assert sampler.peer_stats(peer.id).rx_bytes_per_second is None
    assert sampler.peer_stats(peer.id).last_seen_at == third.last_seen_at
    monkeypatch.setattr("service.time.monotonic", lambda: start + 10)
    with pytest.raises(TelemetryError, match="stale"):
        sampler.peer_stats(peer.id)


@pytest.mark.parametrize("reinstall", ["restart", "psk", "sample"])
def test_reinstall_detected_even_if_new_counters_exceed_old(
    http_node, http_kernel, reinstall
):
    peer = http_node.create(PLAIN, "one").peer
    sampler = Telemetry(http_node)
    key = peer.public_key
    http_kernel.peers[key] = replace(
        http_kernel.peers[key], transfer_rx=50, transfer_tx=90
    )
    sampler.sample_vpn()
    del http_kernel.peers[key]
    if reinstall == "restart":
        sampler = restart(http_node)
    elif reinstall == "psk":
        http_node.change_psk(peer.id, None)
    else:
        sampler.sample_vpn()
        absent = sampler.peer_stats(peer.id)
        assert (absent.rx_bytes_total, absent.tx_bytes_total) == (50, 90)
        assert absent.rx_bytes_per_second is None
        http_node.reconcile()
    sampler.sample_vpn()
    restored = sampler.peer_stats(peer.id)
    assert (restored.rx_bytes_total, restored.tx_bytes_total) == (150, 290)
    assert restored.rx_bytes_per_second is restored.tx_bytes_per_second is None
    assert sampler.stats().traffic.rx_bytes_per_second is None
    sampler.sample_vpn()
    assert sampler.peer_stats(peer.id).rx_bytes_per_second == 0
    assert sampler.peer_stats(peer.id).rx_bytes_total == 150


def test_intact_restart_counter_reset_and_missing_handshake(http_node, http_kernel):
    peer = http_node.create(PLAIN, "one").peer
    sampler = Telemetry(http_node)
    sampler.sample_vpn()
    key = peer.public_key
    http_kernel.peers[key] = replace(
        http_kernel.peers[key], transfer_rx=130, transfer_tx=260, latest_handshake=456
    )
    sampler = restart(http_node)
    sampler.sample_vpn()
    same = sampler.peer_stats(peer.id)
    assert (same.rx_bytes_total, same.tx_bytes_total) == (130, 260)
    assert same.rx_bytes_per_second is None
    http_kernel.peers[key] = replace(
        http_kernel.peers[key], transfer_rx=0, transfer_tx=5, latest_handshake=None
    )
    sampler.sample_vpn()
    reset = sampler.peer_stats(peer.id)
    assert (reset.rx_bytes_total, reset.tx_bytes_total) == (130, 265)
    assert reset.last_handshake_at == 456
    assert reset.last_seen_at == same.last_seen_at
    assert reset.rx_bytes_per_second is reset.tx_bytes_per_second is None
    sampler = restart(sampler.service)
    sampler.sample_vpn()
    assert sampler.peer_stats(peer.id) == reset


def test_v2_upgrade_preserves_psk_and_committed_usage(http_node):
    peer = http_node.create(PeerCreate(key_mode="generated"), "psk").peer
    with closing(sqlite3.connect(http_node.store.path)) as db, db:
        db.execute("DROP TABLE peer_usage")
        db.execute("UPDATE metadata SET version = 2")
    sampler = restart(http_node)
    assert sampler.service.get(peer.id) == peer
    assert sampler.service.is_ready()
    sampler.sample_vpn()
    with closing(sqlite3.connect(http_node.store.path)) as db:
        assert db.execute("SELECT version FROM metadata").fetchone() == (3,)
        assert db.execute("SELECT peer_id FROM peer_usage").fetchall() == [(peer.id,)]


def test_shutdown_checkpoints_full_width_counters_before_interface_loss(
    http_node, http_kernel
):
    peer = http_node.create(PLAIN, "one").peer
    key = peer.public_key
    maximum = 2**64 - 1
    with TestClient(create_app(service=http_node)):
        http_kernel.peers[key] = replace(
            http_kernel.peers[key], transfer_rx=maximum, transfer_tx=maximum - 1
        )
    del http_kernel.peers[key]
    sampler = restart(http_node)
    sampler.sample_vpn()
    # The simulator reinstalls the peer with 100 RX and 200 TX bytes.
    sampler = restart(sampler.service)
    sampler.sample_vpn()
    usage = sampler.peer_stats(peer.id)
    assert usage.rx_bytes_total == maximum + 100
    assert usage.tx_bytes_total == maximum + 199


def test_in_place_psk_change_and_idle_samples_keep_the_baseline(http_node, http_kernel):
    peer = http_node.create(PeerCreate(key_mode="generated"), "psk").peer
    sampler = Telemetry(http_node)
    sampler.sample_vpn()
    http_node.change_psk(peer.id, None)
    with closing(sqlite3.connect(http_node.store.path)) as db:
        before = db.execute("SELECT * FROM peer_usage").fetchall()
        sampler.sample_vpn()
        assert db.execute("SELECT * FROM peer_usage").fetchall() == before
    idle = sampler.peer_stats(peer.id)
    assert idle.rx_bytes_total == 100 and idle.rx_bytes_per_second == 0
    key = peer.public_key
    http_kernel.peers[key] = replace(http_kernel.peers[key], latest_handshake=456)
    sampler.sample_vpn()
    assert sampler.peer_stats(peer.id).last_seen_at == 456


def test_failed_batch_rolls_back_and_next_sample_recovers(http_node, http_kernel):
    peers = [http_node.create(PLAIN, name).peer for name in ("one", "two")]
    sampler = Telemetry(http_node)
    sampler.sample_vpn()
    with closing(sqlite3.connect(http_node.store.path)) as db:
        db.execute(
            """CREATE TRIGGER fail_usage BEFORE INSERT ON peer_usage
               WHEN NEW.last_rx_bytes = '150'
               AND EXISTS (SELECT 1 FROM peer_usage WHERE last_rx_bytes = '150')
               BEGIN SELECT RAISE(ABORT, 'private storage error'); END"""
        )
        for peer in peers:
            key = peer.public_key
            http_kernel.peers[key] = replace(http_kernel.peers[key], transfer_rx=150)
        sampler.sample_vpn()
        with pytest.raises(TelemetryError) as error:
            sampler.peer_stats(peers[0].id)
        assert error.value.code == "storage_unavailable"
        assert "private" not in str(error.value)
        assert db.execute("SELECT SUM(rx_bytes_total) FROM peer_usage").fetchone() == (
            200,
        )
        db.execute("DROP TRIGGER fail_usage")
    sampler.sample_vpn()
    for peer in peers:
        recovered = sampler.peer_stats(peer.id)
        assert recovered.rx_bytes_total == 150 and recovered.rx_bytes_per_second is None
    http_kernel.fail_observe = True
    sampler.sample_vpn()
    with pytest.raises(TelemetryError) as error:
        sampler.peer_stats(peers[0].id)
    assert error.value.code == "wireguard_unavailable"
