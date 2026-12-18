"""Peer filters operate on the public, desired state before UUID pagination."""

import pytest
from conftest import AUTH, GENERATED, PLAIN, assert_error, public_key
from fastapi.testclient import TestClient

from api import create_app
from models import PeerCreate, PeerPatch


@pytest.fixture
def client(http_node):
    with TestClient(create_app(service=http_node), headers=AUTH) as client:
        yield client


def page(client, **params):
    response = client.get("/v1/peers", params=params)
    assert response.status_code == 200
    return response.json()


def test_combined_filters_page_over_matches_only(client, http_node):
    body = PeerCreate(key_mode="generated", name="José’s street laptop")
    ids = sorted(http_node.create(body, str(i)).peer.id for i in range(8))
    # Nonmatches before, between and after hits must not consume page slots
    # or produce an extra cursor on a full final page.
    http_node.patch(ids[0], PeerPatch(name="Tablet"))
    http_node.change_psk(ids[2], None)
    http_node.change_access(ids[4], suspend=True)
    http_node.patch(ids[7], PeerPatch(name=None))
    filters = dict(name="  SÉ’S ST  ", state="active", psk_enabled="true", limit=2)
    first = page(client, **filters)
    assert [item["id"] for item in first["items"]] == [ids[1], ids[3]]
    assert first["next_cursor"] == ids[3]
    last = page(client, **filters, after=first["next_cursor"])
    assert [item["id"] for item in last["items"]] == [ids[5], ids[6]]
    assert last["next_cursor"] is None
    assert page(client, **filters) == first
    assert page(client, **filters, after=ids[3]) == last
    assert page(client, **filters, after=ids[6]) == {"items": [], "next_cursor": None}
    assert [item["id"] for item in page(client)["items"]] == ids


def test_exact_filters_and_literal_substrings(client, http_node):
    body = PeerCreate(
        key_mode="generated", name=r"Straße 50%_A\B", external_id="Asset_%42"
    )
    peer = http_node.create(body, "exact").peer
    http_node.create(
        PeerCreate(key_mode="generated", name="Strasse 500ZA", external_id="asset_%42"),
        "other",
    )
    http_node.create(PLAIN, "unset")
    one = {"items": [peer.model_dump(mode="json")], "next_cursor": None}
    for name in ("%", "_", "\\", r"STRASSE 50%_a\b"):
        assert page(client, name=name) == one
    assert page(client, external_id="  Asset_%42  ") == one
    assert page(client, address=peer.address) == one
    assert (
        page(
            client,
            name="strasse",
            external_id="Asset_%42",
            address=peer.address,
            state="active",
            psk_enabled="true",
        )
        == one
    )
    for filters in (
        {"name": "' OR 1=1 --"},
        {"external_id": "Asset"},
        {"external_id": "ASSET_%42"},
        {"address": "192.0.2.30"},
        {"address": peer.address, "external_id": "asset_%42"},
    ):
        assert page(client, **filters) == {"items": [], "next_cursor": None}


def test_state_includes_pending_creation_deletion_and_access_changes(client, http_node):
    node = http_node
    states = ("active", "suspending", "suspended", "resuming", "deleting")
    ids = {state: node.create(GENERATED, state).peer.id for state in states}
    for state in ("suspended", "resuming"):
        node.change_access(ids[state], suspend=True)
    node.store.request_access(ids["suspending"], suspend=True)
    node.store.request_access(ids["resuming"], suspend=False)
    node.store.request_delete(ids["deleting"])
    pending, _ = node.store.create_peer(public_key(22), "10.13.13.22")
    ids["pending"] = pending.id
    for state, peer_id in ids.items():
        result = page(client, state=state)
        assert result == {
            "items": [node.get(peer_id).model_dump(mode="json")],
            "next_cursor": None,
        }
        assert result["items"][0]["state"] == state


def test_psk_filter_matches_desired_setting_during_changes(client, http_node):
    node = http_node
    plain, prepared, enabling = [node.create(PLAIN, str(i)).peer for i in range(3)]
    enabled, disabling, held = [
        node.create(GENERATED, str(i)).peer for i in range(3, 6)
    ]
    node.change_access(held.id, suspend=True)
    node.prepare_psk(prepared.id)
    activation = node.prepare_psk(enabling.id)
    node.store.request_psk(enabling.id, activation.preparation_id)
    node.store.request_psk(disabling.id, None)
    for setting, expected in (
        (True, (enabled, enabling, held)),
        (False, (plain, prepared, disabling)),
    ):
        matches = page(client, psk_enabled=str(setting).lower())["items"]
        assert [p["id"] for p in matches] == sorted(p.id for p in expected)
        assert all(p["psk_enabled"] is setting for p in matches)


@pytest.mark.parametrize(
    "field,invalid",
    [
        ("name", ""),
        ("name", "  "),
        ("name", "n" * 129),
        ("name", "bad\0name"),
        ("external_id", "\t"),
        ("external_id", "i" * 129),
        ("external_id", "bad\0id"),
        ("address", "10.13.13.2/32"),
        ("address", "::1"),
        ("address", "10.0.0.999"),
        ("state", "ACTIVE"),
        ("state", "submitted-secret"),
        ("psk_enabled", ""),
        ("psk_enabled", "TRUE"),
        ("psk_enabled", "1"),
        ("psk_enabled", "off"),
    ],
)
def test_invalid_filter_reports_only_field(client, field, invalid):
    response = client.get("/v1/peers", params={field: invalid})
    assert_error(response, 422, "invalid_input")
    assert response.json()["detail"] == f"Invalid request: query.{field}"
