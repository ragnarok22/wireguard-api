"""Per-peer DNS changes profiles, not kernel state or credentials."""

import hashlib
import sqlite3
from contextlib import closing
from ipaddress import IPv4Address

import pytest
from conftest import (
    AUTH,
    GENERATED,
    PLAIN,
    assert_error,
    public_key,
    restart,
    use_older_schema,
)
from fastapi.testclient import TestClient

from api import create_app
from errors import IdempotencyKeyMismatchError, StorageError
from models import PeerCreate, PeerPatch

OVERRIDE = "10.13.13.53"
OTHER = "192.168.1.53"


def test_dns_edit_and_inheritance_preserve_original_retry(http_node, http_kernel):
    node = http_node
    body = PeerCreate(key_mode="generated", dns=OVERRIDE)
    created = node.create(body, "original")
    peer = created.peer
    assert peer.dns == peer.effective_dns == OVERRIDE
    assert f"DNS = {OVERRIDE}" in created.client_config.splitlines()
    events = http_kernel.events.copy()
    psks = http_kernel.psks.copy()
    updated = node.patch(peer.id, PeerPatch(dns=OTHER))
    assert updated == peer.model_copy(update={"dns": OTHER, "effective_dns": OTHER})
    assert node.get(peer.id) == updated
    assert f"DNS = {OTHER}" in node.template(peer.id).splitlines()
    assert node.patch(peer.id, PeerPatch(name="Laptop")).dns == OTHER
    replay = node.create(body, "original")
    assert replay.peer.dns == OTHER and replay.operation == created.operation
    assert replay.replayed and replay.private_key is replay.client_config is None
    with pytest.raises(IdempotencyKeyMismatchError):
        node.create(PeerCreate(key_mode="generated", dns=OTHER), "original")
    assert http_kernel.events == events and http_kernel.psks == psks
    node = restart(node, dns=IPv4Address("9.9.9.9"))
    assert node.get(peer.id).effective_dns == OTHER
    cleared = node.patch(peer.id, PeerPatch(dns=None))
    assert cleared.dns is None and cleared.effective_dns == "9.9.9.9"
    assert "DNS = 9.9.9.9" in node.template(peer.id).splitlines()
    node = restart(node, dns=IPv4Address("8.8.8.8"))
    assert node.get(peer.id).effective_dns == "8.8.8.8"
    assert "DNS = 8.8.8.8" in node.template(peer.id).splitlines()
    assert http_kernel.psks == psks
    assert http_kernel.generated == http_kernel.generated_psks == 1


@pytest.mark.parametrize("use_psk", [True, False])
def test_external_profiles_and_psk_preparation(http_node, use_psk):
    created = http_node.create(
        PeerCreate(
            key_mode="external", public_key=public_key(5), use_psk=use_psk, dns=OVERRIDE
        ),
        "external",
    )
    assert created.private_key is None
    if use_psk:
        assert f"DNS = {OVERRIDE}" in created.client_config.splitlines()
    else:
        assert created.client_config is None
        http_node.patch(created.peer.id, PeerPatch(dns=OTHER))
        prepared = http_node.prepare_psk(created.peer.id)
        assert f"DNS = {OTHER}" in prepared.client_config.splitlines()
        assert "<YOUR_PRIVATE_KEY>" in prepared.client_config
    template = http_node.template(created.peer.id)
    assert f"DNS = {OVERRIDE if use_psk else OTHER}" in template.splitlines()
    assert "<YOUR_PRIVATE_KEY>" in template
    assert ("<YOUR_PRESHARED_KEY>" in template) == use_psk


def test_v5_migration_keeps_suspension_metadata_and_original_hash(http_node):
    original = (
        b'{"name":"Laptop","key_mode":"generated","public_key":null,'
        b'"address":null,"use_psk":true}'
    )
    peer, operation = http_node.store.create_peer(
        public_key(9),
        "10.13.13.9",
        "old",
        hashlib.sha256(original).hexdigest(),
        public_key(10),
        metadata=PeerCreate(key_mode="generated", name="Laptop"),
    )
    http_node.reconcile()
    http_node.change_access(peer.id, suspend=True)
    use_older_schema(http_node.store, 5)
    node = restart(http_node, dns=IPv4Address("9.9.9.9"), psk_default=False)
    migrated = node.get(peer.id)
    assert migrated.name == "Laptop" and migrated.state == "suspended"
    assert migrated.psk_enabled and migrated.dns is None
    assert migrated.effective_dns == "9.9.9.9"
    edited = node.patch(peer.id, PeerPatch(dns=OVERRIDE))
    for body in (
        PeerCreate(key_mode="generated", name="Laptop"),
        PeerCreate(key_mode="generated", name="Laptop", dns=None, use_psk=True),
    ):
        replay = node.create(body, "old")
        assert replay.peer == edited and replay.operation.id == operation.id
        assert replay.private_key is replay.client_config is None
    node.store.inspect()


def test_v5_upgrade_rolls_back_on_invalid_inventory(http_node):
    store = http_node.store
    http_node.create(GENERATED, "first")
    use_older_schema(store, 5)
    with closing(sqlite3.connect(store.path)) as db, db:
        db.execute("UPDATE peers SET name = ''")
    with pytest.raises(StorageError, match="inventory"):
        store.initialize()
    with closing(sqlite3.connect(store.path)) as db:
        assert db.execute("SELECT version FROM metadata").fetchone() == (5,)
        assert "dns" not in [row[1] for row in db.execute("PRAGMA table_info(peers)")]


@pytest.mark.parametrize(
    "bad",
    [
        True,
        123,
        {},
        [],
        "",
        " ",
        " 1.1.1.1",
        "1.1.1.1 ",
        "1.1.1.1/32",
        "1.1.1.1:53",
        "1.1.1.1,8.8.8.8",
        "::1",
        "example.org",
        "256.1.1.1",
        "1.1.1.1\nPrivateKey = submitted-secret",
    ],
)
def test_invalid_dns_is_atomic_and_redacted(http_node, bad):
    with TestClient(create_app(service=http_node), headers=AUTH) as client:
        created = client.post(
            "/v1/peers",
            headers={"Idempotency-Key": "first"},
            json={"key_mode": "generated", "dns": OVERRIDE},
        )
        assert created.status_code == 201
        path = created.headers["Location"]
        response = client.post(
            "/v1/peers",
            headers={"Idempotency-Key": "bad"},
            json={"key_mode": "generated", "dns": bad},
        )
        assert_error(response, 422, "invalid_input")
        response = client.patch(path, json={"dns": bad, "name": "partial"})
        assert_error(response, 422, "invalid_input")
        assert "submitted-secret" not in response.text
        assert client.get(path).json() == created.json()["peer"]
        assert client.get("/v1/peers").json()["items"] == [created.json()["peer"]]


def test_http_dns_patch_and_clear(http_node):
    with TestClient(create_app(service=http_node), headers=AUTH) as client:
        created = client.post(
            "/v1/peers",
            headers={"Idempotency-Key": "plain"},
            json={"key_mode": "generated", "use_psk": False},
        )
        assert created.status_code == 201
        path = created.headers["Location"]
        assert created.json()["peer"]["dns"] is None
        assert created.json()["peer"]["effective_dns"] == "1.1.1.1"
        changed = client.patch(path, json={"dns": OVERRIDE})
        assert changed.status_code == 200
        assert changed.json()["dns"] == changed.json()["effective_dns"] == OVERRIDE
        assert client.get(path).json() == changed.json()
        assert client.get("/v1/peers").json()["items"] == [changed.json()]
        cleared = client.patch(path, json={"dns": None})
        assert cleared.status_code == 200
        assert cleared.json()["dns"] is None
        assert cleared.json()["effective_dns"] == "1.1.1.1"


def test_null_and_omitted_dns_are_same_fingerprint(http_node):
    created = http_node.create(PLAIN, "plain")
    assert created.peer.dns is None and created.peer.effective_dns == "1.1.1.1"
    replay = http_node.create(
        PeerCreate(key_mode="generated", use_psk=False, dns=None), "plain"
    )
    assert replay.replayed and replay.private_key is replay.client_config is None
    assert replay.operation == created.operation
