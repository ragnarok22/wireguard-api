"""Durable access changes use the existing reservation and client credentials."""

import sqlite3
from contextlib import closing
from dataclasses import replace

import pytest
from conftest import GENERATED, PLAIN, public_key, restart, use_older_schema

from errors import ConflictError, NotFoundError, StorageError, WireGuardError
from models import PeerCreate, PeerPatch
from stats import sample_rates


def test_v4_upgrade_and_suspension_keep_profile_reservations_and_usage(
    http_node, http_kernel
):
    body = PeerCreate(key_mode="generated", name="Laptop", external_id="asset-42")
    created = http_node.create(body, "original")
    peer = created.peer
    psk = http_kernel.psks[peer.public_key]
    before = http_node.stats_sample()
    use_older_schema(http_node.store, 4)
    node = restart(http_node)
    assert node.get(peer.id) == peer
    pool = node.server()
    template = node.template(peer.id)
    held = node.change_access(peer.id, suspend=True)
    assert held == peer.model_copy(update={"state": "suspended", "observation": None})
    assert not http_kernel.peers and node.is_ready()
    assert node.server() == pool
    assert node.template(peer.id) == template
    assert node.store.pending_count() == 0
    assert node.store.peer_psk(node.store.get_peer(peer.id)) == psk
    with pytest.raises(ConflictError) as duplicate:
        node.create(body, "other")
    assert duplicate.value.code == "external_id_already_reserved"
    for request, code in (
        (
            PeerCreate(key_mode="generated", address=peer.address),
            "address_already_reserved",
        ),
        (
            PeerCreate(key_mode="external", public_key=peer.public_key),
            "public_key_already_exists",
        ),
    ):
        with pytest.raises(ConflictError) as duplicate:
            node.create(request, "other")
        assert duplicate.value.code == code
    edited = node.patch(peer.id, PeerPatch(description="On hold"))
    replay = node.create(body, "original")
    assert replay.peer == edited and replay.operation == created.operation
    assert replay.private_key is replay.client_config is None
    node.store.inspect()
    node = restart(node)
    assert node.get(peer.id) == edited and not http_kernel.peers
    usage = node.stats_sample().usage[peer.id]
    assert usage == replace(
        before.usage[peer.id], last_rx_bytes=None, last_tx_bytes=None
    )
    restored = node.change_access(peer.id, suspend=False)
    assert restored == peer.model_copy(update={"description": "On hold"})
    assert http_kernel.psks == {peer.public_key: psk}
    assert node.is_ready()


@pytest.mark.parametrize("suspend", [True, False])
@pytest.mark.parametrize("failure", ["before_write", "after_write", "confirm"])
def test_interrupted_transition_recovers_without_repeating_kernel_write(
    http_node, http_kernel, monkeypatch, suspend, failure
):
    node = http_node
    peer = node.create(GENERATED, "first").peer
    if not suspend:
        node.change_access(peer.id, suspend=True)
    transition = "suspending" if suspend else "resuming"
    target = "suspended" if suspend else "active"
    http_kernel.events.clear()

    def check_intent(*args):
        assert node.store.get_peer(peer.id).state == transition
        assert node.store.pending_count() == 1
        http_kernel.fail_observe = failure == "after_write"
        if failure == "before_write":
            raise WireGuardError("simulated interruption")

    def failed_confirmation(peers):
        raise StorageError("simulated interruption")

    with monkeypatch.context() as patch:
        patch.setattr(
            http_kernel, "before_remove" if suspend else "before_add", check_intent
        )
        if failure == "confirm":
            patch.setattr(node.store, "confirm_access", failed_confirmation)
        result = node.change_access(peer.id, suspend=suspend)
    assert result.state == transition and not result.applied
    assert node.store.pending_count() == 1
    http_kernel.fail_observe = False
    assert not node.is_ready()
    http_kernel.events.clear()
    node = restart(node)
    assert len(http_kernel.events) == int(failure == "before_write")
    assert node.is_ready() and node.store.pending_count() == 0
    assert node.get(peer.id).state == target and node.get(peer.id).applied
    assert (peer.public_key not in http_kernel.peers) == suspend
    assert http_kernel.generated == http_kernel.generated_psks == 1


def test_mixed_batch_confirms_only_verified_access_and_repairs_drift(
    http_node, http_kernel
):
    node = http_node
    first, other = [node.create(GENERATED, name).peer for name in ("one", "two")]
    node.change_access(first.id, suspend=True)
    node.store.request_access(first.id, suspend=False)
    node.store.request_access(other.id, suspend=True)
    http_kernel.noop_add = True
    with pytest.raises(WireGuardError):
        node.reconcile()
    assert node.get(first.id).state == "resuming" and not node.get(first.id).applied
    assert node.get(other.id).state == "suspended" and node.get(other.id).applied
    assert node.store.pending_count() == 1 and not node.is_ready()
    http_kernel.noop_add = False
    node.reconcile()
    assert node.is_ready()
    # A hold must be enforced even after it was confirmed and no work is pending.
    http_kernel.peers[other.public_key] = other.observation
    assert not node.get(other.id).applied and not node.is_ready()
    http_kernel.noop_remove = True
    with pytest.raises(WireGuardError):
        node.reconcile()
    http_kernel.noop_remove = False
    node.reconcile()
    assert node.is_ready() and set(http_kernel.peers) == {first.public_key}
    http_kernel.peers[public_key(99)] = other.observation
    assert not node.is_ready()


def test_resume_treats_new_counters_as_fresh_even_between_samples(
    http_node, http_kernel
):
    peer = http_node.create(PLAIN, "one").peer
    first = http_node.stats_sample()
    http_node.change_access(peer.id, suspend=True)
    http_node.change_access(peer.id, suspend=False)
    http_kernel.peers[peer.public_key] = replace(peer.observation, transfer_rx=500)
    current = http_node.stats_sample()
    assert current.usage[peer.id].rx_bytes_total == 600
    assert current.usage[peer.id].tx_bytes_total == 400
    reading = sample_rates(current, first)
    assert reading.rx_rate is None and not reading.peer_rates
    assert sample_rates(http_node.stats_sample(), current).peer_rates[peer.id] == (0, 0)


def test_access_intent_retries_and_conflicts_share_one_reservation(http_node):
    store = http_node.store
    peer, operation = store.create_peer(public_key(8), "10.13.13.8")
    with pytest.raises(ConflictError) as error:
        store.request_access(peer.id, suspend=True)
    assert error.value.code == "peer_creation_pending"
    store.complete_operation(operation.id)
    hold = store.request_access(peer.id, suspend=True)
    assert store.request_access(peer.id, suspend=True) == hold
    with pytest.raises(ConflictError) as error:
        store.request_access(peer.id, suspend=False)
    assert error.value.code == "access_change_pending"
    assert store.pending_count() == 1
    store.confirm_access([hold])
    deletion = store.request_delete(peer.id)
    with pytest.raises(ConflictError) as error:
        store.request_access(peer.id, suspend=False)
    assert error.value.code == "peer_deleting"
    store.complete_operation(deletion.id)
    with pytest.raises(NotFoundError):
        store.request_access(peer.id, suspend=True)


def test_preparation_survives_hold_but_psk_transition_blocks_it(http_node, http_kernel):
    node = http_node
    peer = node.create(PLAIN, "first").peer
    preparation = node.prepare_psk(peer.id)
    node.change_access(peer.id, suspend=True)
    with pytest.raises(ConflictError) as error:
        node.change_psk(peer.id, preparation.preparation_id)
    assert error.value.code == "peer_not_active"
    assert node.change_access(peer.id, suspend=False) == peer
    http_kernel.noop_add = True
    assert not node.change_psk(peer.id, preparation.preparation_id).applied
    with pytest.raises(ConflictError) as error:
        node.change_access(peer.id, suspend=True)
    assert error.value.code == "psk_change_pending"
    assert node.store.pending_count() == 1
    http_kernel.noop_add = False
    node.reconcile()
    assert http_kernel.psks[peer.public_key] in preparation.client_config


@pytest.mark.parametrize("suspend", [True, False])
def test_deletion_supersedes_access_without_late_reactivation(
    http_node, http_kernel, suspend
):
    node = http_node
    peer = node.create(GENERATED, "first").peer
    if not suspend:
        node.change_access(peer.id, suspend=True)
    pending = node.store.request_access(peer.id, suspend=suspend)
    deletion = node.store.request_delete(peer.id)
    assert node.store.pending_count() == 1
    with pytest.raises(StorageError, match="confirmed"):
        node.store.confirm_access([pending])
    http_kernel.events.clear()
    node = restart(node)
    assert node.operation(deletion.id).status == "complete"
    assert node.store.get_peer(peer.id) is None
    assert not http_kernel.peers and not http_kernel.psks
    assert all(event == "remove" for event, _ in http_kernel.events)


@pytest.mark.parametrize("damage", ["invalid", "overlap", "pending"])
def test_startup_and_inspection_reject_invalid_access_state(http_node, damage):
    peer = http_node.create(GENERATED, "first").peer
    store = http_node.store
    if damage == "overlap":
        store.request_psk(peer.id, None)
    if damage == "pending":
        store.request_delete(peer.id)
    with closing(sqlite3.connect(store.path)) as db, db:
        db.execute("PRAGMA ignore_check_constraints = ON")
        db.execute(
            "UPDATE peers SET access_state = ?",
            ("bad" if damage == "invalid" else "suspended",),
        )
    for check in (store.inspect, store.initialize):
        with pytest.raises(StorageError):
            check()
