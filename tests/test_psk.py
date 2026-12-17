"""PSK provisioning, backward-compatible upgrades and kernel recovery."""

import hashlib
import sqlite3
from contextlib import closing
from uuid import uuid4

import pytest
from conftest import AUTH, GENERATED, PLAIN, assert_error, public_key, restart
from fastapi.testclient import TestClient

from api import create_app
from errors import ConflictError, StorageError, WireGuardError
from models import PeerCreate
from stats import aggregate, sample_rates


def test_sqlite_v1_upgrade_preserves_plain_pending_peer_and_original_retry(
    http_node, http_kernel
):
    store = http_node.store
    original = b'{"key_mode":"generated","public_key":null,"address":null}'
    peer, op = store.create_peer(
        public_key(9), "10.13.13.9", "old", hashlib.sha256(original).hexdigest()
    )
    with closing(sqlite3.connect(store.path)) as db, db:
        db.execute("DROP TABLE peer_usage")
        db.execute("DROP TABLE peer_psks")
        db.execute("UPDATE metadata SET version = 1")
    node = restart(http_node)
    for body in (GENERATED, PLAIN):
        replay = node.create(body, "old")
        assert replay.replayed and replay.client_config is None
        assert replay.operation.id == op.id and replay.operation.status == "complete"
        assert replay.peer.id == peer.id and replay.peer.address == peer.address
        assert not replay.peer.psk_enabled and replay.peer.applied
    assert "PresharedKey" not in node.template(peer.id)
    assert not (node.settings.data_dir / "psk_master.key").exists()
    assert not http_kernel.psks and http_kernel.generated_psks == 0
    with pytest.raises(ConflictError):
        node.create(PeerCreate(key_mode="generated", use_psk=True), "old")
    new = node.create(GENERATED, "new")
    assert new.peer.psk_enabled and http_kernel.generated_psks == 1
    assert not node.get(peer.id).psk_enabled


def test_default_is_only_for_new_peers_and_explicit_choices_override_it(
    http_node, http_kernel
):
    first = http_node.create(GENERATED, "first")
    with pytest.raises(ConflictError):
        http_node.create(PLAIN, "first")
    node = restart(http_node, psk_default=False)
    assert node.create(GENERATED, "first").peer == first.peer
    second = node.create(GENERATED, "second")
    assert not second.peer.psk_enabled and "PresharedKey" not in second.client_config
    third = node.create(PeerCreate(key_mode="generated", use_psk=True), "third")
    assert third.peer.psk_enabled and third.peer.applied
    assert len(set(http_kernel.psks.values())) == 2
    assert (
        restart(node, psk_default=True).create(GENERATED, "second").peer == second.peer
    )
    assert http_kernel.generated_psks == 2


def test_staged_upgrade_is_one_time_peer_bound_and_reversible(http_node, http_kernel):
    peer = http_node.create(PLAIN, "plain").peer
    other = http_node.create(PLAIN, "other").peer
    path = f"/v1/peers/{peer.id}/psk"
    with TestClient(create_app(service=http_node)) as client:
        prepared = client.post(path + "/prepare", headers=AUTH)
        assert prepared.status_code == 200
        assert prepared.headers["Cache-Control"] == "no-store"
        config = prepared.json()["client_config"]
        assert "PrivateKey = <YOUR_PRIVATE_KEY>" in config
        assert f"Address = {peer.address}/32" in config
        psk = public_key(3001)
        assert f"PresharedKey = {psk}" in config
        assert psk.encode() not in http_node.store.path.read_bytes()
        duplicate = client.post(path + "/prepare", headers=AUTH)
        assert_error(duplicate, 409, "psk_already_prepared")
        assert psk not in duplicate.text
        assert http_kernel.generated_psks == 1
        body = {"preparation_id": prepared.json()["preparation_id"]}
        wrong = f"/v1/peers/{other.id}/psk"
        mismatch = client.put(wrong, headers=AUTH, json=body)
        assert_error(mismatch, 409, "psk_preparation_mismatch")
        assert body["preparation_id"] not in mismatch.text
        assert (
            client.put(path, headers=AUTH, json=body | {"psk": psk}).status_code == 422
        )
        http_node.initialize()
        assert http_node.get(peer.id) == peer and http_node.is_ready()
        assert http_kernel.psks == {}
        for _ in range(2):
            response = client.put(path, headers=AUTH, json=body)
            assert response.status_code == 200
            assert response.json() == peer.model_dump(mode="json") | {
                "psk_enabled": True
            }
            assert psk not in response.text
        assert http_kernel.psks == {peer.public_key: psk}
        assert http_node.get(other.id) == other
        assert_error(
            client.post(path + "/prepare", headers=AUTH), 409, "psk_already_enabled"
        )
        for url in (
            "/metrics",
            "/v1/stats",
            "/v1/peers",
            f"/v1/peers/{peer.id}/config-template",
        ):
            assert psk not in client.get(url, headers=AUTH).text
        for _ in range(2):
            response = client.delete(path, headers=AUTH)
            assert response.status_code == 200
            assert response.json() == peer.model_dump(mode="json")
        assert not http_kernel.psks
        assert_error(
            client.put(path, headers=AUTH, json=body), 409, "psk_preparation_mismatch"
        )


def test_lost_preparation_can_be_discarded_and_cannot_activate_replacement(
    http_node, http_kernel
):
    peer = http_node.create(PLAIN, "plain").peer
    old = http_node.prepare_psk(peer.id)
    assert http_node.change_psk(peer.id, None) == peer
    new = http_node.prepare_psk(peer.id)
    assert old.client_config != new.client_config
    with pytest.raises(ConflictError):
        http_node.change_psk(peer.id, old.preparation_id)
    assert http_node.get(peer.id) == peer and not http_kernel.psks
    assert http_node.change_psk(peer.id, new.preparation_id).applied


def test_psk_change_is_durable_when_wireguard_unavailable(http_node, http_kernel):
    peer = http_node.create(PLAIN, "plain").peer
    path = f"/v1/peers/{peer.id}/psk"
    prepared = http_node.prepare_psk(peer.id)
    body = {"preparation_id": str(prepared.preparation_id)}
    with TestClient(create_app(service=http_node)) as client:
        http_kernel.fail_add = True
        response = client.put(path, headers=AUTH, json=body)
        assert response.status_code == 202 and response.headers["Retry-After"] == "5"
        assert response.headers["Location"] == f"/v1/peers/{peer.id}"
        assert response.json()["psk_enabled"] and not response.json()["applied"]
        assert http_node.store.pending_count() == 1 and not http_node.is_ready()
        assert_error(
            client.post(path + "/prepare", headers=AUTH), 409, "psk_change_pending"
        )
    http_kernel.fail_add = False
    restarted = restart(http_node)
    assert restarted.is_ready() and restarted.get(peer.id).applied
    assert http_kernel.psks[peer.public_key] in prepared.client_config
    with TestClient(create_app(service=restarted)) as client:
        http_kernel.fail_observe = True
        response = client.delete(path, headers=AUTH)
        assert response.status_code == 202 and not response.json()["psk_enabled"]
        assert_error(
            client.post(path + "/prepare", headers=AUTH), 409, "psk_change_pending"
        )
        assert_error(
            client.put(path, headers=AUTH, json=body), 409, "psk_preparation_mismatch"
        )
        http_kernel.fail_observe = False
        restarted.reconcile()
        assert restarted.is_ready() and restarted.get(peer.id) == peer
        assert not http_kernel.psks


@pytest.mark.parametrize("activate", [True, False])
def test_verified_psk_change_is_independent_of_failed_deletion(
    http_node, http_kernel, activate
):
    peer = http_node.create(PLAIN if activate else GENERATED, "first").peer
    other = http_node.create(PLAIN, "other").peer
    preparation = http_node.prepare_psk(peer.id).preparation_id if activate else None
    http_kernel.noop_add = True
    assert not http_node.change_psk(peer.id, preparation).applied
    http_kernel.fail_remove = True
    deletion = http_node.delete(other.id)
    with pytest.raises(WireGuardError):
        http_node.reconcile()
    assert http_node.store.pending_count() == 2
    assert not http_node.get(peer.id).applied
    http_kernel.noop_add = False
    with pytest.raises(WireGuardError):
        http_node.reconcile()
    assert (peer.public_key in http_kernel.psks) is activate
    assert http_node.get(peer.id).applied
    assert http_node.operation(deletion.id).status == "pending"
    assert http_node.store.pending_count() == 1 and not http_node.is_ready()
    http_kernel.fail_remove = False
    http_node.reconcile()
    assert http_node.is_ready()


def test_verified_psk_change_survives_an_unreadable_key_on_another_peer(
    http_node, http_kernel
):
    peer = http_node.create(GENERATED, "first").peer
    other = http_node.create(PLAIN, "other").peer
    preparation = http_node.prepare_psk(other.id)
    store = http_node.store
    store.request_psk(peer.id, None)
    store.request_psk(other.id, preparation.preparation_id)
    with closing(sqlite3.connect(store.path)) as db, db:
        db.execute(
            "UPDATE peer_psks SET sealed = zeroblob(72) WHERE peer_id = ?", (other.id,)
        )
    with pytest.raises(StorageError):
        http_node.reconcile()
    assert http_node.get(peer.id).applied and not http_kernel.psks
    assert not http_node.get(other.id).applied
    assert store.pending_count() == 1 and not http_node.is_ready()


@pytest.mark.parametrize("failure", ["IGNORE", "ABORT, 'cannot update'"])
def test_unconfirmed_psk_does_not_block_other_verified_changes(http_node, failure):
    for key in ("first", "other"):
        http_node.create(PLAIN, key)
    first, other = http_node.store.list_peers()
    for peer in (first, other):
        preparation = http_node.prepare_psk(peer.id)
        http_node.store.request_psk(peer.id, preparation.preparation_id)
    with closing(sqlite3.connect(http_node.store.path)) as db, db:
        db.execute(
            f"""CREATE TRIGGER ignore_first BEFORE UPDATE OF status ON peer_psks
               WHEN OLD.peer_id = (SELECT min(peer_id) FROM peer_psks)
               BEGIN SELECT RAISE({failure}); END"""
        )
    with pytest.raises(StorageError):
        http_node.reconcile()
    assert not http_node.get(first.id).applied and http_node.get(other.id).applied
    assert http_node.store.pending_count() == 1 and not http_node.is_ready()


def test_rolled_back_psk_batch_never_continues_in_autocommit(http_node):
    peers = [http_node.create(GENERATED, name).peer for name in ("first", "other")]
    changes = [http_node.store.request_psk(peer.id, None) for peer in peers]
    with closing(sqlite3.connect(http_node.store.path)) as db:
        db.execute(
            f"""CREATE TRIGGER fail_first BEFORE DELETE ON peer_psks
               WHEN OLD.peer_id = '{changes[0].id}'
               BEGIN SELECT RAISE(ROLLBACK, 'cannot delete'); END"""
        )
        with pytest.raises(StorageError):
            http_node.store.confirm_psks(changes)
        assert http_node.store.pending_count() == 2
        db.execute("DROP TRIGGER fail_first")
    http_node.reconcile()
    assert http_node.is_ready()


@pytest.mark.parametrize("missing", [True, False])
def test_psk_read_failure_before_commit_rolls_back(
    http_node, http_kernel, monkeypatch, missing
):
    peer = http_node.create(PLAIN, "first").peer
    preparation = http_node.prepare_psk(peer.id)
    before = http_node.store.get_peer(peer.id)
    events = list(http_kernel.events)
    connect = sqlite3.connect

    class FailedRead(sqlite3.Connection):
        def execute(self, sql, *args):
            if self.total_changes and sql.startswith("SELECT"):
                if missing:
                    return super().execute("SELECT 1 WHERE 0")
                raise sqlite3.OperationalError("private diagnostic")
            return super().execute(sql, *args)

    def fail_after_write(*args, **kwargs):
        return connect(*args, **kwargs, factory=FailedRead)

    with TestClient(create_app(service=http_node)) as client:
        with monkeypatch.context() as patch:
            patch.setattr(sqlite3, "connect", fail_after_write)
            response = client.put(
                f"/v1/peers/{peer.id}/psk",
                headers=AUTH,
                json={"preparation_id": str(preparation.preparation_id)},
            )
        if missing:
            assert_error(response, 404, "not_found")
        else:
            assert_error(response, 503, "storage_unavailable")
        assert "private diagnostic" not in response.text
        assert http_node.store.get_peer(peer.id) == before
        assert http_kernel.events == events and http_node.is_ready()
        assert http_node.change_psk(peer.id, preparation.preparation_id).applied


@pytest.mark.parametrize("activate", [True, False])
@pytest.mark.parametrize("commit", ["request_psk", "confirm_psk"])
def test_psk_storage_outage_after_commit_reports_durable_state(
    http_node, monkeypatch, activate, commit
):
    peer = http_node.create(PLAIN if activate else GENERATED, "first").peer
    path = f"/v1/peers/{peer.id}/psk"
    if activate:
        body = {"preparation_id": str(http_node.prepare_psk(peer.id).preparation_id)}
    persist = getattr(http_node.store, commit)

    def unavailable(*args, **kwargs):
        raise sqlite3.OperationalError("private diagnostic")

    def commit_then_fail(*args):
        result = persist(*args)
        patch.setattr(sqlite3, "connect", unavailable)
        return result

    with TestClient(create_app(service=http_node)) as client:
        with monkeypatch.context() as patch:
            patch.setattr(http_node.store, commit, commit_then_fail)
            response = (
                client.put(path, headers=AUTH, json=body)
                if activate
                else client.delete(path, headers=AUTH)
            )
        assert response.json()["psk_enabled"] is activate
        assert "private diagnostic" not in response.text
        if commit == "request_psk":
            assert response.status_code == 202 and not response.json()["applied"]
            assert response.headers["Location"] == f"/v1/peers/{peer.id}"
            assert response.headers["Retry-After"] == "5"
            assert http_node.store.pending_count() == 1
            http_node.reconcile()
        else:
            assert response.status_code == 200 and response.json()["applied"]
            assert http_node.store.pending_count() == 0
        assert http_node.get(peer.id).applied and http_node.is_ready()


def test_pending_peer_cannot_prepare_or_activate_and_delete_cleans_keys(
    http_node, http_kernel
):
    http_kernel.fail_add = True
    created = http_node.create(GENERATED, "pending")
    assert created.operation.status == "pending"
    assert f"PresharedKey = {public_key(3001)}" in created.client_config
    assert http_node.create(GENERATED, "pending").client_config is None
    peer = created.peer
    with pytest.raises(ConflictError):
        http_node.prepare_psk(peer.id)
    http_kernel.fail_remove = True
    http_node.delete(peer.id)
    with pytest.raises(ConflictError):
        http_node.change_psk(peer.id, uuid4())
    http_kernel.fail_remove = False
    http_node.reconcile()
    assert http_node.is_ready()
    with closing(sqlite3.connect(http_node.store.path)) as db:
        assert db.execute("SELECT count(*) FROM peer_psks").fetchone() == (0,)
    assert http_node.operation(created.operation.id).status == "cancelled"


def test_drift_detects_wrong_missing_and_unexpected_psks(http_node, http_kernel):
    peer = http_node.create(GENERATED, "secured").peer
    plain = http_node.create(PLAIN, "plain").peer
    expected = dict(http_kernel.psks)
    for altered in (
        {peer.public_key: public_key(999)},
        {},
        {plain.public_key: public_key(8)},
    ):
        http_kernel.psks = altered
        assert not http_node.is_ready() and not http_node.get(peer.id).applied
        sample = http_node.stats_sample()
        stats = aggregate(sample_rates(sample, None), http_node.settings)
        assert stats.peers.applied == (0 if plain.public_key in altered else 1)
        http_node.reconcile()
        assert http_node.is_ready() and http_kernel.psks == expected
    assert http_kernel.generated_psks == 1


@pytest.mark.parametrize("damage", ["missing", "changed", "sealed", "digest"])
def test_tampering_blocks_startup_without_rekey_or_kernel_mutation(
    http_node, http_kernel, damage
):
    peer = http_node.create(GENERATED, "one").peer
    store = http_node.store
    master = store.path.with_name("psk_master.key")
    assert master.stat().st_mode & 0o777 == 0o600
    record = store.get_peer(peer.id)
    events = list(http_kernel.events)
    if damage == "missing":
        master.unlink()
    elif damage == "changed":
        master.write_text(public_key(111))
    else:
        with closing(sqlite3.connect(store.path)) as db, db:
            db.execute(
                "UPDATE peer_psks SET sealed = zeroblob(72)"
                if damage == "sealed"
                else "UPDATE peer_psks SET digest = zeroblob(32)"
            )
    with pytest.raises(StorageError) as exc:
        restart(http_node)
    assert http_kernel.psks[peer.public_key] not in str(exc.value)
    assert http_kernel.events == events
    with pytest.raises(StorageError):
        store.peer_psk(record)
    with pytest.raises(StorageError):
        http_node.create(GENERATED, "two")
    assert store.find_request("two") is None
    if damage == "missing":
        assert not master.exists()
