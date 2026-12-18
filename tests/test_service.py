"""Exercise durable service invariants with SQLite and a typed kernel simulator."""

import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from dataclasses import replace
from ipaddress import IPv4Interface
from pathlib import Path
from unittest.mock import patch

import pytest
from conftest import FakeWireGuard, node_settings, restart, start_node
from conftest import peer_stats as stats
from conftest import public_key as key

import service as service_module
import storage
import storage_psk
from errors import (
    ConflictError,
    InputError,
    NotFoundError,
    StorageError,
    WireGuardError,
)
from models import CreateResult, PeerCreate, PeerListQuery
from service import PeerService
from wireguard import Snapshot


@pytest.fixture
def node(tmp_path: Path) -> PeerService:
    return start_node(node_settings(tmp_path), FakeWireGuard())


def backend(node: PeerService) -> FakeWireGuard:
    assert isinstance(node.backend, FakeWireGuard)
    return node.backend


def create(
    node: PeerService, request_key: str = "request", **values: object
) -> CreateResult:
    return node.create(
        PeerCreate.model_validate({"key_mode": "generated"} | values), request_key
    )


def test_reservation_precedes_kernel_and_credentials_are_creation_only(
    node: PeerService,
) -> None:
    kernel = backend(node)

    def verify_reserved(public_key: str, address: str) -> None:
        records = node.store.list_peers()
        assert len(records) == 1
        assert records[0].public_key == public_key
        assert records[0].address + "/32" == address
        assert records[0].state == "pending"
        assert node.store.pending_count() == 1

    kernel.before_add = verify_reserved
    result = create(node)
    assert result.operation.status == "complete"
    assert result.peer.state == "active" and result.peer.applied
    assert result.private_key == key(1001)
    assert result.private_key is not None
    assert result.client_config is not None
    assert f"PrivateKey = {result.private_key}" in result.client_config
    assert "::/0" not in result.client_config
    assert result.peer.observation == stats(
        result.peer.public_key, result.peer.address + "/32"
    )
    assert node.get(result.peer.id) == result.peer
    assert node.operation(result.operation.id).status == "complete"
    assert node.is_ready()
    template = node.template(result.peer.id)
    assert "PrivateKey = <YOUR_PRIVATE_KEY>" in template
    assert result.private_key not in template
    assert result.private_key not in node.get(result.peer.id).model_dump_json()
    assert result.private_key not in node.store.path.read_bytes().decode("latin1")


def test_failed_reservation_never_mutates_kernel(
    node: PeerService, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unavailable(*args: object, **kwargs: object) -> None:
        raise StorageError("Storage unavailable")

    monkeypatch.setattr(node.store, "create_peer", unavailable)
    with pytest.raises(StorageError):
        create(node)
    assert backend(node).events == []
    assert node.store.list_peers() == []


@pytest.mark.parametrize("failure", ["fail_add", "noop_add"])
def test_failed_apply_retains_pending_and_credentials_then_recovers(
    node: PeerService, failure: str
) -> None:
    kernel = backend(node)
    setattr(kernel, failure, True)
    result = create(node)
    assert result.operation.status == "pending"
    assert result.operation.error == "wireguard_unavailable"
    assert result.peer.state == "pending" and not result.peer.applied
    assert result.private_key == key(1001)
    assert result.client_config is not None
    record = node.store.get_peer(result.peer.id)
    assert record is not None and record.state == "pending"
    assert node.operation(result.operation.id).error == "wireguard_unavailable"
    assert "Private subprocess" not in result.model_dump_json()
    assert not node.is_ready()
    replay = create(node)
    assert replay.replayed and replay.operation.id == result.operation.id
    assert replay.private_key is None and replay.client_config is None
    assert kernel.generated == 1
    setattr(kernel, failure, False)
    node.reconcile()
    assert node.is_ready()
    assert node.get(result.peer.id).applied
    assert node.operation(result.operation.id).status == "complete"


def test_post_apply_observation_failure_still_returns_pending_credentials(
    node: PeerService,
) -> None:
    kernel = backend(node)
    kernel.after_add = lambda: setattr(kernel, "fail_observe", True)
    result = create(node)
    assert result.operation.status == "pending"
    assert not result.peer.applied
    assert result.private_key is not None and result.client_config is not None
    assert f"PublicKey = {kernel.server_key}" in result.client_config
    assert result.peer.observation is None
    kernel.after_add = None
    kernel.fail_observe = False
    node.reconcile()
    assert node.is_ready()


@pytest.mark.parametrize("failure", ["fail_remove", "noop_remove", "fail_observe"])
def test_delete_pending_survives_restart_and_never_resurrects(
    node: PeerService, failure: str
) -> None:
    result = create(node)
    kernel = backend(node)
    kernel.events.clear()

    def verify_intent(public_key: str) -> None:
        assert public_key == result.peer.public_key
        record = node.store.get_peer(result.peer.id)
        assert record is not None and record.state == "deleting"

    kernel.before_remove = verify_intent
    setattr(kernel, failure, True)
    operation = node.delete(result.peer.id)
    assert operation.status == "pending"
    record = node.store.get_peer(result.peer.id)
    assert record is not None and record.state == "deleting"
    assert node.delete(result.peer.id).id == operation.id
    with pytest.raises(ConflictError, match="revoked"):
        create(node)
    kernel.before_remove = None
    setattr(kernel, failure, False)
    restarted = restart(node)
    restarted.reconcile()
    assert restarted.store.get_peer(result.peer.id) is None
    assert restarted.operation(operation.id).status == "complete"
    assert result.peer.public_key not in kernel.peers
    assert not any(action == "add" for action, _ in kernel.events)
    assert restarted.is_ready()
    with pytest.raises(ConflictError, match="revoked"):
        create(restarted)


@pytest.mark.parametrize("ttl", [1, 0])
def test_creation_observes_once_before_and_once_after_install(
    node: PeerService, ttl: int
) -> None:
    kernel = backend(node)
    node.settings = node.settings.model_copy(update={"snapshot_ttl": ttl})
    before = kernel.observations
    result = create(node)
    assert result.peer.applied
    assert kernel.observations - before == 2
    assert node.get(result.peer.id) == result.peer
    assert kernel.observations - before == 2 + int(ttl == 0)

    assert node.delete(result.peer.id).status == "complete"
    before = kernel.observations
    assert not node.list(PeerListQuery()).items
    assert kernel.observations - before == int(ttl == 0)


def test_template_reads_interface_once_with_cache_disabled(node: PeerService) -> None:
    kernel = backend(node)
    node.settings = node.settings.model_copy(update={"snapshot_ttl": 0})
    peer = create(node).peer
    before = kernel.observations
    template = node.template(peer.id)
    assert f"PublicKey = {kernel.server_key}" in template
    assert "PresharedKey = <YOUR_PRESHARED_KEY>" in template
    assert kernel.observations - before == 1


def test_converged_reconciliation_takes_one_fresh_snapshot(node: PeerService) -> None:
    kernel = backend(node)
    create(node)
    node.snapshot()
    before = kernel.observations
    kernel.events.clear()
    node.reconcile()
    assert kernel.observations - before == 1
    assert not kernel.events


@contextmanager
def trace_storage():
    """Count connections and committed writes without retaining SQL parameters."""
    connect = sqlite3.connect
    statements = []

    def traced(*args, **kwargs):
        connection = connect(*args, **kwargs)
        connection.set_trace_callback(lambda sql: statements.append(sql.split()[0]))
        return connection

    with patch.object(sqlite3, "connect", side_effect=traced) as connections:
        yield connections, statements


@pytest.mark.parametrize("use_psk", [False, True])
def test_creation_groups_initial_reads_and_keeps_separate_commits(node, use_psk):
    body = PeerCreate(key_mode="generated", external_id="office", use_psk=use_psk)
    with trace_storage() as (connections, statements):
        created = node.create(body, "first")
    # Read inventory, commit reservation, authenticate stored PSK if present,
    # then commit the verified operation.
    assert created.peer.applied and connections.call_count == 3 + int(use_psk)
    assert statements.count("COMMIT") == 2
    with trace_storage() as (connections, statements):
        replay = node.create(body, "first")
    assert replay.replayed and replay.peer == created.peer
    assert connections.call_count == 1
    assert statements.count("SELECT") == 2 and "COMMIT" not in statements


def test_filtered_page_reads_one_query_and_snapshot(http_node, http_kernel):
    body = PeerCreate(key_mode="generated", name="Laptop")
    for index in range(6):
        http_node.create(body, str(index))
    query = PeerListQuery(limit=4, name="top", state="active", psk_enabled=True)
    before = http_kernel.observations
    with trace_storage() as (connections, statements):
        result = http_node.list(query)
    assert len(result.items) == 4 and result.next_cursor == result.items[-1].id
    assert connections.call_count == statements.count("SELECT") == 1
    assert http_kernel.observations - before == 1


@pytest.mark.parametrize("lookup", ["get_peer", "list_peers"])
def test_read_never_attaches_replacement_traffic_to_revoked_uuid(
    node, monkeypatch, lookup
):
    original = create(node, use_psk=False).peer
    writer = PeerService(
        node.settings,
        storage.Store(
            node.store.path,
            node.store.interface,
            node.store.server_address,
            lock_timeout=0,
        ),
        node.backend,
    )

    def replace_peer():
        writer.delete(original.id)
        replacement = create(
            writer,
            "replacement",
            key_mode="external",
            public_key=original.public_key,
            use_psk=False,
        ).peer
        backend(writer).peers[replacement.public_key] = replace(
            replacement.observation, transfer_rx=9876
        )

    read = getattr(node.store, lookup)

    def read_then_race(*args, **kwargs):
        records = read(*args, **kwargs)
        with ThreadPoolExecutor(max_workers=1) as pool:
            try:
                pool.submit(replace_peer).result(timeout=2)
            except StorageError as exc:
                assert "timed out" in str(exc)
        return records

    monkeypatch.setattr(node.store, lookup, read_then_race)
    if lookup == "get_peer":
        result = node.get(original.id)
    else:
        (result,) = node.list(PeerListQuery()).items
    assert result == original


def test_reconcile_verifies_pending_creates_in_one_batch(node: PeerService) -> None:
    kernel = backend(node)
    pending = [
        node.store.create_peer(key(i), f"10.13.13.{i}", psk=key(i + 100))
        for i in range(2, 22)
    ]
    before = kernel.observations
    with (
        trace_storage() as (connections, statements),
        patch.object(
            storage_psk, "load_cipher", wraps=storage_psk.load_cipher
        ) as loads,
    ):
        node.reconcile()
    assert connections.call_count <= 4
    assert statements.count("COMMIT") <= 2
    assert statements.count("SELECT") <= 4
    assert loads.call_count == 1
    assert kernel.observations - before == 2
    assert len(kernel.events) == len(pending)
    assert all(node.operation(op.id).status == "complete" for _, op in pending)
    assert node.is_ready()


def test_mixed_psk_confirmations_use_one_transaction(node: PeerService) -> None:
    for i in range(2, 22):
        node.store.create_peer(
            key(i), f"10.13.13.{i}", psk=key(i + 100) if i % 2 else None
        )
    node.reconcile()
    for peer in node.store.list_peers():
        preparation = (
            None if peer.psk_digest else node.prepare_psk(peer.id).preparation_id
        )
        node.store.request_psk(peer.id, preparation)
    with trace_storage() as (connections, statements):
        node.reconcile()
    assert statements.count("COMMIT") == 1
    assert connections.call_count <= 3
    assert len(backend(node).psks) == 10
    assert node.is_ready()


def test_idle_observations_use_one_connection_each_and_no_writes(node):
    create(node)
    node.stats_sample()
    for observe in (node.stats_sample, node.reconcile, node.is_ready):
        with trace_storage() as (connections, statements):
            observe()
        assert connections.call_count == 1
        assert "COMMIT" not in statements


@pytest.mark.parametrize("damage", ["sealed", "master"])
def test_reconcile_never_installs_a_peer_with_an_unverified_psk(
    node: PeerService, damage: str
) -> None:
    kernel = backend(node)
    revoked = create(node).peer
    deletion = node.store.request_delete(revoked.id)
    bad, blocked = node.store.create_peer(key(2), "10.13.13.3", psk=key(20))
    good, protected = node.store.create_peer(key(3), "10.13.13.4", psk=key(21))
    plain, unprotected = node.store.create_peer(key(4), "10.13.13.5")
    if damage == "sealed":
        with closing(sqlite3.connect(node.store.path)) as db, db:
            db.execute(
                "UPDATE peer_psks SET sealed = zeroblob(72) WHERE peer_id = ?",
                (bad.id,),
            )
    else:
        (node.settings.data_dir / "psk_master.key").unlink()
    with pytest.raises(StorageError):
        node.reconcile()
    assert bad.public_key not in kernel.peers
    assert node.operation(blocked.id).error == "storage_unavailable"
    assert node.operation(deletion.id).status == "complete"
    assert node.operation(unprotected.id).status == "complete"
    assert plain.public_key in kernel.peers and not node.is_ready()
    if damage == "sealed":
        assert node.operation(protected.id).status == "complete"
        assert kernel.psks[good.public_key] == key(21)
    else:
        assert node.operation(protected.id).status == "pending"
        assert good.public_key not in kernel.peers


def test_reconcile_commit_failure_preserves_entire_batch_for_retry(
    node: PeerService,
) -> None:
    kernel = backend(node)
    peers = [node.store.create_peer(key(i), f"10.13.13.{i}") for i in range(2, 5)]
    with closing(sqlite3.connect(node.store.path)) as db:
        db.execute(
            """CREATE TRIGGER reject_second BEFORE UPDATE OF status ON operations
               WHEN EXISTS (SELECT 1 FROM operations WHERE status = 'complete')
               BEGIN SELECT RAISE(ABORT, 'private diagnostic'); END"""
        )
        with pytest.raises(StorageError, match="^Peer storage unavailable$"):
            node.reconcile()
        assert len(kernel.events) == len(peers)
        assert node.store.pending_count() == len(peers)
        assert all(peer.state == "pending" for peer in node.store.list_peers())
        db.execute("DROP TRIGGER reject_second")
    kernel.events.clear()
    node.reconcile()
    assert not kernel.events and node.is_ready()


def test_reconcile_completes_only_verified_changes_in_mixed_batch(
    node: PeerService,
) -> None:
    kernel = backend(node)
    revoked = create(node).peer
    deletion = node.store.request_delete(revoked.id)
    wrong, unverified = node.store.create_peer(key(2), "10.13.13.3", psk=key(20))
    _, valid = node.store.create_peer(key(3), "10.13.13.4")

    def corrupt_psk() -> None:
        kernel.psks[wrong.public_key] = key(21)

    kernel.after_add = corrupt_psk
    kernel.fail_remove = True
    before = kernel.observations
    with pytest.raises(WireGuardError):
        node.reconcile()
    assert kernel.observations - before == 2
    assert node.operation(valid.id).status == "complete"
    for operation in (unverified, deletion):
        pending = node.operation(operation.id)
        assert pending.status == "pending" and pending.error == "wireguard_unavailable"
    assert node.store.get_peer(revoked.id) is not None

    kernel.after_add = None
    kernel.fail_remove = False
    kernel.events.clear()
    node.reconcile()
    assert sorted(kernel.events) == [
        ("add", wrong.public_key),
        ("remove", revoked.public_key),
    ]
    assert node.is_ready()


def test_reconcile_retries_failed_batch_observation_without_rewriting(
    node: PeerService,
) -> None:
    kernel = backend(node)
    revoked = create(node).peer
    deletion = node.store.request_delete(revoked.id)
    peer, addition = node.store.create_peer(key(2), "10.13.13.3")
    kernel.after_add = lambda: setattr(kernel, "fail_observe", True)
    with pytest.raises(WireGuardError):
        node.reconcile()
    assert node.operation(addition.id).status == "pending"
    assert node.operation(deletion.id).status == "pending"
    assert node.store.is_address_reserved(revoked.address)

    kernel.after_add = None
    kernel.fail_observe = False
    kernel.events.clear()
    before = kernel.observations
    node.reconcile()
    assert kernel.observations - before == 1
    assert not kernel.events
    assert node.get(peer.id).applied
    assert node.store.get_peer(revoked.id) is None
    assert node.is_ready()


def test_exclusive_reconciliation_removes_unknown_and_repairs_mismatch(
    node: PeerService,
) -> None:
    result = create(node)
    kernel = backend(node)
    kernel.peers[key(999)] = stats(key(999), "10.13.13.99/32")
    kernel.peers[result.peer.public_key] = stats(result.peer.public_key, "0.0.0.0/0")
    assert not node.is_ready()
    node.reconcile()
    assert set(kernel.peers) == {result.peer.public_key}
    assert kernel.peers[result.peer.public_key].allowed_ips == (
        result.peer.address + "/32",
    )
    assert node.is_ready()
    kernel.peers.clear()
    assert not node.is_ready()
    node.reconcile()
    assert node.get(result.peer.id).applied


def test_reconcile_detects_nonconvergence(node: PeerService) -> None:
    kernel = backend(node)
    kernel.peers[key(999)] = stats(key(999), "10.13.13.99/32")
    kernel.noop_remove = True
    with pytest.raises(WireGuardError, match="converged"):
        node.reconcile()
    assert not node.is_ready()


def test_failed_observation_blocks_creation_and_readiness(node: PeerService) -> None:
    kernel = backend(node)
    kernel.fail_observe = True
    with pytest.raises(WireGuardError):
        create(node)
    with pytest.raises(WireGuardError):
        node.is_ready()
    assert kernel.generated == 0 and kernel.events == []
    assert node.store.list_peers() == []
    node.initialize()
    kernel.fail_observe = False
    node.reconcile()
    assert node.is_ready()


def test_pending_delete_does_not_release_address(node: PeerService) -> None:
    first = create(node)
    kernel = backend(node)
    kernel.fail_remove = True
    assert node.delete(first.peer.id).status == "pending"
    assert node.store.is_address_reserved(first.peer.address)
    with pytest.raises(WireGuardError):
        create(node, "requested", address=first.peer.address)
    with pytest.raises(WireGuardError):
        create(node, "automatic")
    assert kernel.generated == 1
    assert node.server().reserved == 1
    kernel.fail_remove = False
    node.reconcile()
    assert create(node, "after-revocation").peer.address == first.peer.address


def test_duplicate_requested_address_is_409_without_new_keys(node: PeerService) -> None:
    first = create(node)
    kernel = backend(node)
    events = list(kernel.events)
    with pytest.raises(ConflictError, match="reserved") as exc:
        create(node, "duplicate-address", address=first.peer.address)
    assert exc.value.status_code == 409
    assert kernel.generated == 1 and kernel.events == events
    assert len(node.store.list_peers()) == 1


def test_idempotency_replay_mismatch_and_revocation(node: PeerService) -> None:
    result = create(node)
    events = list(backend(node).events)
    replay = create(node)
    assert replay.replayed and replay.peer == result.peer
    assert replay.operation.id == result.operation.id
    assert replay.private_key is None and replay.client_config is None
    assert backend(node).generated == 1 and backend(node).events == events
    assert len(node.store.list_peers()) == 1
    with pytest.raises(ConflictError, match="different request") as exc:
        create(node, address="10.13.13.3")
    assert exc.value.status_code == 409
    assert node.delete(result.peer.id).status == "complete"
    with pytest.raises(ConflictError, match="revoked"):
        create(node)


def test_external_key_explicit_address_and_duplicate_key(node: PeerService) -> None:
    result = create(
        node,
        key_mode="external",
        public_key=key(10),
        address="10.13.13.5",
        use_psk=False,
    )
    assert result.peer.address == "10.13.13.5"
    assert result.peer.public_key == key(10)
    assert result.private_key is None and result.client_config is None
    assert backend(node).generated == 0
    events = list(backend(node).events)
    with pytest.raises(ConflictError) as exc:
        create(node, "other", key_mode="external", public_key=key(10))
    assert exc.value.status_code == 409
    assert backend(node).events == events


@pytest.mark.parametrize(
    "address", ["10.13.13.1", "10.13.13.0", "10.13.13.255", "10.13.14.1"]
)
def test_forbidden_addresses_are_422_without_keys_or_kernel_changes(
    node: PeerService, address: str
) -> None:
    with pytest.raises(InputError) as exc:
        create(node, address=address)
    assert exc.value.status_code == 422
    assert backend(node).generated == 0 and backend(node).events == []


def test_pool_exhaustion_is_409(tmp_path: Path) -> None:
    settings = node_settings(tmp_path).model_copy(
        update={"server_address": IPv4Interface("10.0.0.1/30")}
    )
    node = start_node(settings, FakeWireGuard())
    assert create(node).peer.address == "10.0.0.2"
    with pytest.raises(ConflictError) as exc:
        create(node, "second")
    assert exc.value.status_code == 409
    assert exc.value.code == "address_pool_exhausted"
    assert str(exc.value) == "No available addresses in the VPN pool"
    server = node.server()
    assert (server.capacity, server.reserved, server.available) == (1, 1, 0)
    assert server.endpoint == "node.example.org:51820"
    assert server.address == "10.0.0.1/30" and server.pool == "10.0.0.0/30"
    assert server.public_key == backend(node).server_key and server.interface == "wg0"


def test_automatic_address_skips_holds_and_reuses_only_verified_deletions(tmp_path):
    settings = node_settings(tmp_path).model_copy(
        update={"server_address": IPv4Interface("10.0.0.2/29")}
    )
    node = start_node(settings, FakeWireGuard())
    held = create(node, "held").peer
    node.change_access(held.id, suspend=True)
    peer = create(node, "active").peer
    assert (held.address, peer.address) == ("10.0.0.1", "10.0.0.3")
    backend(node).fail_remove = True
    assert node.delete(peer.id).status == "pending"
    with pytest.raises(WireGuardError):
        create(node, "next")
    backend(node).fail_remove = False
    assert create(node, "next").peer.address == peer.address


def test_snapshot_ttl_force_failure_and_cache_invalidation(
    node: PeerService, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = [100.0]
    monkeypatch.setattr(service_module.time, "monotonic", lambda: clock[0])
    kernel = backend(node)
    first = node.snapshot(force=True)
    count = kernel.observations
    clock[0] += node.settings.snapshot_ttl / 2
    assert node.snapshot() is first and kernel.observations == count
    clock[0] += node.settings.snapshot_ttl / 2
    assert node.snapshot() is not first and kernel.observations == count + 1
    kernel.fail_observe = True
    with pytest.raises(WireGuardError):
        node.snapshot(force=True)
    with pytest.raises(WireGuardError):
        node.snapshot()
    assert kernel.observations == count + 3
    kernel.fail_observe = False
    assert node.snapshot().public_key == kernel.server_key
    result = create(node)
    node.snapshot()
    assert node.delete(result.peer.id).status == "complete"
    assert result.peer.public_key not in node.snapshot().peers


def test_pagination_and_missing_resources(node: PeerService) -> None:
    query = PeerListQuery(limit=2)
    assert node.list(query).items == []
    created = [create(node, str(index)) for index in range(3)]
    expected = sorted(result.peer.id for result in created)
    first = node.list(query)
    assert [peer.id for peer in first.items] == expected[:2]
    assert first.next_cursor == expected[1]
    last = node.list(PeerListQuery(limit=2, after=first.next_cursor))
    assert [peer.id for peer in last.items] == expected[2:]
    assert last.next_cursor is None
    for lookup in (node.get, node.operation, node.delete, node.template):
        with pytest.raises(NotFoundError) as exc:
            lookup("missing")
        assert exc.value.status_code == 404


@pytest.mark.parametrize("kind", ["create", "delete"])
def test_storage_commit_failure_is_pending_and_retry_recovers(
    node: PeerService, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    original = node.store.complete_operation

    def failed_commit(operation_id: str) -> None:
        raise StorageError("commit-secret-stderr")

    initial = create(node) if kind == "delete" else None
    monkeypatch.setattr(node.store, "complete_operation", failed_commit)
    if initial is None:
        result = create(node)
        operation = result.operation
        peer_id = result.peer.id
        assert result.peer.state == "pending" and not result.peer.applied
        assert result.private_key is not None and result.client_config is not None
    else:
        operation = node.delete(initial.peer.id)
        peer_id = initial.peer.id
        record = node.store.get_peer(peer_id)
        assert record is not None and record.state == "deleting"
    assert operation.status == "pending" and operation.error == "storage_unavailable"
    assert node.operation(operation.id).status == "pending"
    assert "commit-secret" not in str(node.operation(operation.id))
    assert not node.is_ready()
    monkeypatch.setattr(node.store, "complete_operation", original)
    node.reconcile()
    assert node.operation(operation.id).status == "complete"
    assert node.is_ready()
    if kind == "create":
        assert node.get(peer_id).applied
    else:
        with pytest.raises(NotFoundError):
            node.get(peer_id)


def test_failure_to_record_error_preserves_original_pending_result(
    node: PeerService, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    backend(node).fail_add = True

    def failed_error_write(operation_id: str, error: str) -> None:
        raise StorageError("secret from database")

    monkeypatch.setattr(node.store, "fail_operation", failed_error_write)
    result = create(node)
    assert result.operation.status == "pending"
    assert result.operation.error == "wireguard_unavailable"
    assert node.store.pending_count() == 1
    assert "Pending operation" in caplog.text
    assert "secret" not in caplog.text


def test_concurrent_creates_across_services_share_exclusive_allocation(
    node: PeerService,
) -> None:
    services = [node] + [restart(node) for _ in range(3)]

    def allocate(index: int) -> CreateResult:
        return create(services[index % len(services)], f"concurrent-{index}")

    with ThreadPoolExecutor(max_workers=4) as executor:
        results = list(executor.map(allocate, range(12)))
    assert len({result.peer.address for result in results}) == 12
    assert len({result.peer.public_key for result in results}) == 12
    assert all(result.operation.status == "complete" for result in results)
    assert len(node.store.list_peers()) == len(backend(node).peers) == 12
    assert node.is_ready()


def test_slow_mutation_cannot_block_readiness_past_lock_timeout(tmp_path):
    settings = node_settings(tmp_path)
    store = storage.Store(
        tmp_path / "peers.sqlite3",
        settings.interface,
        str(settings.server_address),
        lock_timeout=0.025,
    )
    kernel = FakeWireGuard()
    node = PeerService(settings, store, kernel)
    node.initialize()
    started, release = threading.Event(), threading.Event()

    def slow_install(*args):
        started.set()
        assert release.wait(2)

    kernel.before_add = slow_install
    with ThreadPoolExecutor(max_workers=2) as pool:
        writer = pool.submit(create, node)
        try:
            assert started.wait(2)
            with pytest.raises(StorageError, match="timed out"):
                pool.submit(node.is_ready).result(timeout=1)
        finally:
            release.set()
        assert writer.result(timeout=2).peer.applied
    assert node.is_ready()


def test_applied_view_requires_active_state_and_exact_allowed_ips(
    node: PeerService,
) -> None:
    result = create(node)
    record = node.store.get_peer(result.peer.id)
    assert record is not None
    snapshot = node.snapshot(force=True)
    assert not node._view(replace(record, state="pending"), snapshot).applied
    assert not node._view(record, Snapshot(snapshot.public_key, {})).applied
    wrong = replace(
        snapshot.peers[record.public_key],
        allowed_ips=(record.address + "/32", "0.0.0.0/0"),
    )
    assert not node._view(
        record, Snapshot(snapshot.public_key, {record.public_key: wrong})
    ).applied
