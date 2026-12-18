"""Peer metadata persists independently of tunnel identity and operation history."""

import hashlib
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from threading import Barrier
from uuid import uuid4

import pytest
from conftest import (
    AUTH,
    GENERATED,
    assert_error,
    public_key,
    restart,
    use_older_schema,
)
from fastapi.testclient import TestClient

from api import create_app
from errors import ConflictError, IdempotencyKeyMismatchError, StorageError
from models import PeerCreate, PeerPatch
from stats import sample_rates

HEADERS = AUTH | {"Idempotency-Key": "original"}
CREATE = {"key_mode": "generated", "external_id": "asset-42"}
EMPTY = {"name": None, "description": None, "external_id": None}


@pytest.fixture
def client(http_node):
    with TestClient(create_app(service=http_node), headers=AUTH) as client:
        yield client


def test_v3_upgrade_keeps_old_psk_fingerprint_and_usage_after_edit(http_node):
    original = (
        b'{"key_mode":"generated","public_key":null,"address":null,"use_psk":true}'
    )
    peer, operation = http_node.store.create_peer(
        public_key(9),
        "10.13.13.9",
        "old",
        hashlib.sha256(original).hexdigest(),
        public_key(10),
    )
    http_node.reconcile()
    usage = http_node.stats_sample().usage
    use_older_schema(http_node.store, 3)
    node = restart(http_node, psk_default=False)
    migrated = node.get(peer.id)
    assert migrated.name is migrated.description is migrated.external_id is None
    assert migrated.applied and migrated.psk_enabled
    assert node.stats_sample().usage == usage
    updated = node.patch(peer.id, PeerPatch(name="Laptop", external_id="asset-42"))
    for request in (
        GENERATED,
        PeerCreate(key_mode="generated", name=None, use_psk=True),
    ):
        replay = node.create(request, "old")
        assert replay.peer == updated and replay.operation.id == operation.id
        assert replay.replayed and replay.private_key is replay.client_config is None
    with pytest.raises(IdempotencyKeyMismatchError):
        node.create(PeerCreate(key_mode="generated", name="Laptop"), "old")
    node.store.inspect()


def test_failed_v3_upgrade_rolls_back_columns_and_version(http_node):
    store = http_node.store
    http_node.create(GENERATED, "first")
    http_node.stats_sample()
    use_older_schema(store, 3)
    with closing(sqlite3.connect(store.path)) as db, db:
        db.execute("UPDATE peer_usage SET rx_bytes_total = 'bad'")
    with pytest.raises(StorageError, match="inventory"):
        store.initialize()
    with closing(sqlite3.connect(store.path)) as db:
        assert db.execute("SELECT version FROM metadata").fetchone() == (3,)
        assert [row[1] for row in db.execute("PRAGMA table_info(peers)")] == [
            "id",
            "public_key",
            "address",
            "state",
            "created_at",
        ]


def test_edit_preserves_tunnel_usage_and_original_retry(client, http_node, http_kernel):
    body = CREATE | {"name": "  José’s phone  ", "description": "  Floor  2\n"}
    created = client.post("/v1/peers", headers=HEADERS, json=body)
    assert created.status_code == 201
    result = created.json()
    peer = result["peer"]
    assert peer["name"] == "José’s phone" and peer["description"] == "Floor  2"
    assert peer["external_id"] == "asset-42"
    assert "asset-42" not in result["client_config"]
    path = created.headers["Location"]
    before = http_node.stats_sample()
    psks = http_kernel.psks.copy()
    events = http_kernel.events.copy()
    edit = {"name": "  Tablet ", "description": None}
    response = client.patch(path, json=edit)
    assert response.status_code == 200
    expected = peer | {"name": "Tablet", "description": None}
    assert response.json() == expected
    assert client.get(path).json() == expected
    assert client.get("/v1/peers").json()["items"] == [expected]
    assert client.patch(path, json={"external_id": " asset-42 "}).json() == expected

    replay = client.post("/v1/peers", headers=HEADERS, json=body)
    assert replay.status_code == 200
    assert replay.json() == {
        "peer": expected,
        "operation": result["operation"],
        "private_key": None,
        "client_config": None,
        "replayed": True,
    }
    mismatch = client.post("/v1/peers", headers=HEADERS, json=body | edit)
    assert_error(mismatch, 409, "idempotency_key_mismatch")
    after = http_node.stats_sample()
    assert before.usage == after.usage
    assert sample_rates(after, before).peer_rates[peer["id"]] == (0, 0)
    assert http_kernel.generated == http_kernel.generated_psks == 1
    assert http_kernel.psks == psks and http_kernel.events == events
    assert restart(http_node).get(peer["id"]).model_dump(mode="json") == expected


def test_patch_requires_known_metadata_and_valid_peer(client, http_node):
    peer = http_node.create(GENERATED, "first").peer
    path = f"/v1/peers/{peer.id}"
    for bad in (
        {},
        {"name": True},
        {"description": ["submitted-secret"]},
        {"external_id": 42},
        {"name": "\t "},
        {"description": ""},
        {"external_id": "  "},
        {"external_id": "asset\0other"},
        {"name": "n" * 129},
        {"description": "d" * 1025},
        {"external_id": "i" * 129},
        {"name": "partial", "submitted-secret": "unknown"},
        {"address": "10.13.13.3"},
        {"public_key": public_key(2)},
        {"use_psk": False},
    ):
        response = client.patch(path, json=bad)
        assert_error(response, 422, "invalid_input")
        assert "submitted-secret" not in response.text
    assert client.get(path).json() == peer.model_dump(mode="json")
    assert_error(client.patch(f"/v1/peers/{uuid4()}", json=EMPTY), 404, "not_found")
    assert_error(client.patch("/v1/peers/invalid", json=EMPTY), 422, "invalid_input")
    limits = {"name": "é" * 128, "description": "d" * 1024, "external_id": "x" * 128}
    padded = {key: f" {value} " for key, value in limits.items()}
    assert (
        client.patch(path, json=padded).json() == peer.model_dump(mode="json") | limits
    )
    assert client.patch(path, json=EMPTY).json() == peer.model_dump(mode="json")


def test_external_id_conflict_is_atomic_and_released_ids_do_not_affect_replay(client):
    first = client.post("/v1/peers", headers=HEADERS, json=CREATE)
    path = first.headers["Location"]
    headers = AUTH | {"Idempotency-Key": "second"}
    body = {
        "key_mode": "external",
        "public_key": public_key(5),
        "external_id": "asset-42",
    }
    duplicate = client.post("/v1/peers", headers=headers, json=body)
    assert_error(duplicate, 409, "external_id_already_reserved")
    assert "asset-42" not in duplicate.text
    second = client.post(
        "/v1/peers", headers=headers, json=body | {"external_id": "ASSET-42"}
    )
    assert second.status_code == 201
    other = second.headers["Location"]
    duplicate = client.patch(
        other, json={"name": "partial", "external_id": " asset-42 "}
    )
    assert_error(duplicate, 409, "external_id_already_reserved")
    assert client.get(other).json() == second.json()["peer"]

    assert client.patch(path, json={"external_id": "next"}).status_code == 200
    assert client.patch(other, json={"external_id": "asset-42"}).status_code == 200
    replay = client.post("/v1/peers", headers=HEADERS, json=CREATE).json()
    assert replay["peer"] == first.json()["peer"] | {"external_id": "next"}
    assert replay["replayed"] and replay["client_config"] is None
    assert client.patch(other, json={"external_id": None}).status_code == 200
    assert client.patch(path, json={"external_id": "asset-42"}).status_code == 200


def test_pending_edits_and_deleting_reservations(client, http_node, http_kernel):
    other = http_node.create(GENERATED, "other").peer
    other_path = f"/v1/peers/{other.id}"
    http_kernel.fail_add = True
    response = client.post("/v1/peers", headers=HEADERS, json=CREATE)
    assert response.status_code == 202
    path = response.headers["Location"]
    claim = {"external_id": "asset-42"}
    assert_error(
        client.patch(other_path, json=claim), 409, "external_id_already_reserved"
    )
    http_kernel.fail_observe = True
    duplicate = client.post(
        "/v1/peers", headers={"Idempotency-Key": "duplicate"}, json=CREATE
    )
    assert_error(duplicate, 409, "external_id_already_reserved")
    edited = client.patch(path, json={"name": "pending"})
    assert edited.status_code == 200
    assert edited.json() == response.json()["peer"] | {"name": "pending"}
    replay = client.post("/v1/peers", headers=HEADERS, json=CREATE)
    assert replay.status_code == 202 and replay.json()["peer"] == edited.json()
    assert replay.json()["private_key"] is replay.json()["client_config"] is None
    http_kernel.fail_add = http_kernel.fail_observe = False
    http_node.reconcile()
    http_kernel.fail_remove = True
    assert client.delete(path).status_code == 202
    assert_error(client.patch(path, json=EMPTY), 409, "peer_deleting")
    assert_error(
        client.patch(other_path, json=claim), 409, "external_id_already_reserved"
    )
    http_kernel.fail_remove = False
    http_node.reconcile()
    assert client.patch(other_path, json=claim).status_code == 200


@pytest.mark.parametrize(
    "writers", [("create", "create"), ("create", "patch"), ("patch", "patch")]
)
def test_concurrent_external_id_claims_have_one_winner(http_node, writers):
    nodes = [http_node, restart(http_node)]
    targets = [
        node.create(GENERATED, f"peer-{i}").peer.id for i, node in enumerate(nodes)
    ]
    barrier = Barrier(2)

    def claim(i):
        barrier.wait(timeout=3)
        try:
            if writers[i] == "create":
                nodes[i].create(PeerCreate(**CREATE), f"request-{i}")
            else:
                nodes[i].patch(targets[i], PeerPatch(external_id="asset-42"))
        except ConflictError as exc:
            return exc.code
        return "ok"

    with ThreadPoolExecutor(max_workers=2) as executor:
        assert sorted(executor.map(claim, range(2))) == [
            "external_id_already_reserved",
            "ok",
        ]
    assert (
        sum(peer.external_id == "asset-42" for peer in http_node.store.list_peers())
        == 1
    )
