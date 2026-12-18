"""HTTP regression contracts over a real store and typed WireGuard simulator."""

import asyncio
import importlib
import json
import threading
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

import pytest
from conftest import AUTH, FakeWireGuard, assert_error, node_settings, public_key
from fastapi import FastAPI
from fastapi.responses import StreamingResponse
from fastapi.testclient import TestClient
from httpx2 import Response

import api
from errors import StorageError, WireGuardError
from models import PeerListQuery, PeerPage
from service import PeerService
from settings import Settings
from version import VERSION
from wireguard import PeerStats, Snapshot, WireGuard

CREATE_HEADERS = AUTH | {"Idempotency-Key": "request-1"}


def post_generated(client: TestClient) -> Response:
    return client.post(
        "/v1/peers", headers=CREATE_HEADERS, json={"key_mode": "generated"}
    )


@pytest.fixture
def app(http_node: PeerService) -> FastAPI:
    return api.create_app(service=http_node)


@pytest.fixture
def client(app: FastAPI) -> Iterator[TestClient]:
    with TestClient(app) as client:
        yield client


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/v1/peers"),
        ("POST", "/v1/peers"),
        ("GET", f"/v1/peers/{uuid4()}"),
        ("PATCH", f"/v1/peers/{uuid4()}"),
        ("POST", f"/v1/peers/{uuid4()}/suspend"),
        ("POST", f"/v1/peers/{uuid4()}/resume"),
        ("GET", f"/v1/peers/{uuid4()}/stats"),
        ("DELETE", f"/v1/peers/{uuid4()}"),
        ("GET", f"/v1/peers/{uuid4()}/config-template"),
        ("POST", f"/v1/peers/{uuid4()}/psk/prepare"),
        ("PUT", f"/v1/peers/{uuid4()}/psk"),
        ("DELETE", f"/v1/peers/{uuid4()}/psk"),
        ("GET", f"/v1/operations/{uuid4()}"),
        ("GET", "/v1/server"),
        ("GET", "/v1/stats"),
        ("GET", "/v1/system"),
    ],
)
@pytest.mark.parametrize("headers,status", [({}, 401), ({"X-API-Token": "wrong"}, 403)])
def test_management_requires_token_without_mutation(
    client: TestClient,
    http_kernel: FakeWireGuard,
    method: str,
    path: str,
    headers: dict[str, str],
    status: int,
) -> None:
    response = client.request(method, path, headers=headers)
    assert_error(response, status, "http_error")
    assert http_kernel.generated == 0 and http_kernel.events == []


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"key_mode": "external"},
        {"key_mode": "generated", "public_key": public_key(10)},
        {"key_mode": "external", "public_key": 123},
        {"key_mode": "external", "public_key": "submitted-secret"},
        {"key_mode": "external", "public_key": public_key(0)},
        {"key_mode": "external", "public_key": public_key(1)},
        {"key_mode": "generated", "submitted-secret": "unexpected"},
        {"key_mode": "generated", "allowed_ips": ["10.13.13.2/32"]},
        {"key_mode": "generated", "address": "10.13.13.1"},
        {"key_mode": "generated", "address": "10.13.13.255"},
        {"key_mode": "generated", "address": "10.13.14.2"},
        {"key_mode": "generated", "address": "2001:db8::1"},
        {"key_mode": "generated", "private_key": "submitted-secret"},
        {"key_mode": "generated", "use_psk": "false"},
        {"key_mode": "generated", "use_psk": 1},
        {"key_mode": "generated", "use_psk": None},
        {"key_mode": "generated", "name": "  "},
        {"key_mode": "generated", "description": "x" * 1025},
        {"key_mode": "generated", "external_id": 123},
    ],
)
def test_invalid_payload_never_generates_or_mutates(
    client: TestClient,
    http_node: PeerService,
    http_kernel: FakeWireGuard,
    payload: dict[str, object],
) -> None:
    response = client.post("/v1/peers", headers=CREATE_HEADERS, json=payload)
    assert_error(response, 422, "invalid_input")
    assert "submitted-secret" not in response.text
    assert "test-secret" not in response.text
    assert http_kernel.generated == 0 and http_kernel.events == []
    assert http_node.store.list_peers() == []
    assert http_node.store.find_request("request-1") is None
    assert http_kernel.generated_psks == 0


@pytest.mark.parametrize(
    "method,route",
    [
        ("POST", "/v1/peers"),
        ("PATCH", "/v1/peers/{peer_id}"),
        ("PUT", "/v1/peers/{peer_id}/psk"),
    ],
)
@pytest.mark.parametrize("headers,status", [({}, 401), ({"X-API-Token": "bad"}, 403)])
def test_authentication_precedes_json_parsing(
    client: TestClient,
    method: str,
    route: str,
    headers: dict[str, str],
    status: int,
) -> None:
    response = client.request(
        method,
        route.format(peer_id=uuid4()),
        headers={**headers, "Content-Type": "application/json"},
        content=b'{"key_mode":',
    )
    assert_error(response, status, "http_error")
    assert (
        f'wireguard_api_requests_total{{endpoint="{route}",'
        f'method="{method}",status_code="{status}"}} 1.0' in client.get("/metrics").text
    )


def test_authentication_only_runs_for_matched_operations(client: TestClient) -> None:
    assert_error(client.get("/v1/unknown"), 404, "http_error")
    response = client.post("/v1/server")
    assert_error(response, 405, "http_error")
    assert response.headers["Allow"] == "GET"


def test_validation_reports_only_known_locations_once(client: TestClient) -> None:
    response = client.post(
        "/v1/peers",
        headers=AUTH,
        json={
            "key_mode": "invalid",
            "preparation_id": "unexpected",
            **{f"submitted-secret-{i}": "value" for i in range(100)},
        },
    )
    assert_error(response, 422, "invalid_input")
    assert response.json()["detail"] == (
        "Invalid request: header.Idempotency-Key, body.key_mode, body"
    )
    malformed = client.post(
        "/v1/peers",
        headers={**CREATE_HEADERS, "Content-Type": "application/json"},
        content=b'{"submitted-secret":',
    )
    assert_error(malformed, 422, "invalid_input")
    assert malformed.json()["detail"] == "Invalid request: body"


@pytest.mark.parametrize("query", ["format=config", "format=json", "unknown=secret"])
def test_obsolete_query_never_generates_keys_or_mutates(
    client: TestClient,
    http_kernel: FakeWireGuard,
    query: str,
) -> None:
    response = client.post(
        f"/v1/peers?{query}", headers=CREATE_HEADERS, json={"key_mode": "generated"}
    )
    assert_error(response, 422, "invalid_input")
    assert http_kernel.generated == 0 and http_kernel.events == []


@pytest.mark.parametrize("request_key", [None, "submitted secret", "x" * 129])
def test_idempotency_header_is_required_and_validated_before_mutation(
    client: TestClient,
    http_kernel: FakeWireGuard,
    request_key: str | None,
) -> None:
    headers = AUTH if request_key is None else AUTH | {"Idempotency-Key": request_key}
    response = client.post("/v1/peers", headers=headers, json={"key_mode": "generated"})
    assert_error(response, 422, "invalid_input")
    assert "submitted secret" not in response.text
    assert "x" * 129 not in response.text
    assert http_kernel.generated == 0 and http_kernel.events == []


@pytest.mark.parametrize(
    "method,path",
    [
        ("GET", "/peers"),
        ("POST", "/peers?format=config"),
        ("DELETE", "/peers/pub"),
        ("GET", "/peers/pub/config"),
        ("GET", "/health"),
        ("GET", "/v1/peers/pub/config"),
    ],
)
def test_legacy_routes_are_404_without_mutation(
    client: TestClient,
    http_kernel: FakeWireGuard,
    method: str,
    path: str,
) -> None:
    response = client.request(method, path, headers=CREATE_HEADERS, json={})
    assert_error(response, 404, "http_error")
    assert http_kernel.generated == 0 and http_kernel.events == []


def test_generated_creation_defaults_replay_and_one_time_credentials(
    client: TestClient,
    http_node: PeerService,
    http_kernel: FakeWireGuard,
) -> None:
    created = post_generated(client)
    assert created.status_code == 201
    body = created.json()
    assert set(body) == {
        "peer",
        "operation",
        "private_key",
        "client_config",
        "replayed",
    }
    peer, operation = body["peer"], body["operation"]
    assert peer["address"] == "10.13.13.2"
    assert peer["state"] == "active" and peer["applied"] is True
    assert peer["psk_enabled"]
    psk = http_kernel.psks[peer["public_key"]]
    assert operation["status"] == "complete" and operation["peer_id"] == peer["id"]
    assert body["private_key"] == public_key(1001)
    config = body["client_config"]
    for line in [
        f"PrivateKey = {body['private_key']}",
        f"PresharedKey = {psk}",
        "Address = 10.13.13.2/32",
        "DNS = 1.1.1.1",
        "Endpoint = node.example.org:51820",
        "AllowedIPs = 0.0.0.0/0",
        "PersistentKeepalive = 25",
    ]:
        assert line in config.splitlines()
    assert "::/0" not in config
    assert created.headers["Cache-Control"] == "no-store"
    assert created.headers["Location"] == f"/v1/peers/{peer['id']}"
    events = list(http_kernel.events)
    replay = post_generated(client)
    assert replay.status_code == 200
    assert replay.headers["Cache-Control"] == "no-store"
    assert replay.json() == body | {
        "replayed": True,
        "private_key": None,
        "client_config": None,
    }
    assert http_kernel.generated == http_kernel.generated_psks == 1
    assert http_kernel.events == events
    reads = [
        client.get(created.headers["Location"], headers=AUTH),
        client.get("/v1/peers", headers=AUTH),
        client.get(f"/v1/operations/{operation['id']}", headers=AUTH),
        client.get(f"/v1/peers/{peer['id']}/config-template", headers=AUTH),
    ]
    for response in reads:
        assert response.status_code == 200
        assert body["private_key"] not in response.text
        assert '"preshared_key":' not in response.text.lower()
        assert psk not in response.text
    assert "PrivateKey = <YOUR_PRIVATE_KEY>" in reads[-1].json()["config"]
    assert "PresharedKey = <YOUR_PRESHARED_KEY>" in reads[-1].json()["config"]
    assert body["private_key"].encode() not in http_node.store.path.read_bytes()
    assert psk.encode() not in http_node.store.path.read_bytes()
    conflict = client.post(
        "/v1/peers",
        headers=CREATE_HEADERS,
        json={"key_mode": "generated", "address": "10.13.13.3"},
    )
    assert_error(conflict, 409, "idempotency_key_mismatch")
    assert CREATE_HEADERS["Idempotency-Key"] not in conflict.text
    assert http_kernel.generated == 1 and http_kernel.events == events


def test_peer_reservation_conflicts(
    client: TestClient, http_kernel: FakeWireGuard
) -> None:
    body = {"key_mode": "external", "public_key": public_key(10)}
    created = client.post("/v1/peers", headers=CREATE_HEADERS, json=body)
    assert created.status_code == 201
    address = created.json()["peer"]["address"]
    headers = AUTH | {"Idempotency-Key": "request-2"}
    reserved = client.post(
        "/v1/peers", headers=headers, json={"key_mode": "generated", "address": address}
    )
    assert_error(reserved, 409, "address_already_reserved")
    duplicate = client.post("/v1/peers", headers=headers, json=body)
    assert_error(duplicate, 409, "public_key_already_exists")
    assert body["public_key"] not in duplicate.text
    assert http_kernel.events == [("add", body["public_key"])]


def test_created_response_reuses_verified_observation(
    client: TestClient,
    http_kernel: FakeWireGuard,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    snapshot = http_kernel.snapshot

    def observe_once_after_add() -> Snapshot:
        observed = snapshot()
        if observed.peers:
            http_kernel.fail_observe = True
        return observed

    monkeypatch.setattr(http_kernel, "snapshot", observe_once_after_add)
    response = post_generated(client)
    assert response.status_code == 201
    body = response.json()
    assert body["operation"]["status"] == "complete"
    peer = body["peer"]
    assert peer["state"] == "active"
    assert peer["applied"] is True
    assert peer["observation"]["public_key"] == peer["public_key"]
    assert peer["observation"]["allowed_ips"] == [f"{peer['address']}/32"]


def test_external_slash_public_key_is_reachable_by_uuid_and_deletable(
    client: TestClient,
    http_kernel: FakeWireGuard,
) -> None:
    slash_key = public_key(2**256 - 1)
    assert "/" in slash_key
    response = client.post(
        "/v1/peers",
        headers=CREATE_HEADERS,
        json={"key_mode": "external", "public_key": slash_key, "address": "10.13.13.8"},
    )
    assert response.status_code == 201
    assert response.json()["peer"]["public_key"] == slash_key
    assert response.json()["private_key"] is None
    assert "PrivateKey = <YOUR_PRIVATE_KEY>" in response.json()["client_config"]
    assert (
        f"PresharedKey = {http_kernel.psks[slash_key]}"
        in response.json()["client_config"]
    )
    location = response.headers["Location"]
    assert slash_key not in location
    assert client.get(location, headers=AUTH).json() == response.json()["peer"]
    assert http_kernel.generated == 0
    deleted = client.delete(location, headers=AUTH)
    assert deleted.status_code == 204 and deleted.content == b""
    assert http_kernel.events == [("add", slash_key), ("remove", slash_key)]
    assert_error(client.get(location, headers=AUTH), 404, "not_found")


@pytest.mark.parametrize(("initial_status", "replay_status"), [(201, 200), (202, 202)])
def test_creation_replay_when_wireguard_is_unavailable(
    client: TestClient,
    http_kernel: FakeWireGuard,
    initial_status: int,
    replay_status: int,
) -> None:
    http_kernel.fail_add = initial_status == 202
    request = {"key_mode": "generated"}
    initial = client.post("/v1/peers", headers=CREATE_HEADERS, json=request)
    assert initial.status_code == initial_status
    original = initial.json()
    events = list(http_kernel.events)

    http_kernel.fail_observe = True
    replay = client.post("/v1/peers", headers=CREATE_HEADERS, json=request)
    assert replay.status_code == replay_status
    assert replay.headers["Location"] == initial.headers["Location"]
    assert replay.headers["Cache-Control"] == "no-store"
    assert replay.json() == {
        "peer": original["peer"] | {"applied": False, "observation": None},
        "operation": original["operation"],
        "replayed": True,
        "private_key": None,
        "client_config": None,
    }
    assert http_kernel.events == events
    assert http_kernel.generated == http_kernel.generated_psks == 1


def test_pending_creation_replay_and_recovery(
    client: TestClient,
    http_node: PeerService,
    http_kernel: FakeWireGuard,
) -> None:
    http_kernel.fail_add = True
    response = post_generated(client)
    assert response.status_code == 202
    assert response.headers["Retry-After"] == "5"
    assert response.headers["Cache-Control"] == "no-store"
    body = response.json()
    assert body["peer"]["state"] == "pending" and not body["peer"]["applied"]
    assert body["operation"]["error"] == "wireguard_unavailable"
    assert body["private_key"] and body["client_config"]
    assert "Private subprocess" not in response.text
    assert_error(
        client.post(response.headers["Location"] + "/psk/prepare", headers=AUTH),
        409,
        "peer_not_active",
    )
    replay = post_generated(client)
    assert replay.status_code == 202
    assert replay.json()["replayed"] is True
    assert (
        replay.json()["private_key"] is None and replay.json()["client_config"] is None
    )
    assert http_kernel.generated == 1
    assert client.get("/readyz").status_code == 503
    http_kernel.fail_add = False
    http_node.reconcile()
    operation = client.get(f"/v1/operations/{body['operation']['id']}", headers=AUTH)
    assert operation.json()["status"] == "complete"
    assert client.get(response.headers["Location"], headers=AUTH).json()["applied"]
    assert client.get("/readyz").status_code == 200


def test_pending_delete_operation_location_and_recovery(
    client: TestClient,
    http_node: PeerService,
    http_kernel: FakeWireGuard,
) -> None:
    created = post_generated(client)
    location = created.headers["Location"]
    http_kernel.fail_remove = True
    response = client.delete(location, headers=AUTH)
    assert response.status_code == 202
    assert response.headers["Retry-After"] == "5"
    assert response.headers["Location"] == f"/v1/operations/{response.json()['id']}"
    assert (
        client.get(response.headers["Location"], headers=AUTH).json() == response.json()
    )
    assert response.json()["kind"] == "delete"
    assert response.json()["status"] == "pending"
    assert response.json()["error"] == "wireguard_unavailable"
    assert "Private subprocess" not in response.text
    assert client.get(location, headers=AUTH).json()["state"] == "deleting"
    assert client.delete(location, headers=AUTH).json()["id"] == response.json()["id"]
    replay = post_generated(client)
    assert_error(replay, 409, "idempotency_peer_revoked")
    http_kernel.fail_remove = False
    http_node.reconcile()
    assert (
        client.get(response.headers["Location"], headers=AUTH).json()["status"]
        == "complete"
    )
    assert_error(client.get(location, headers=AUTH), 404, "not_found")
    replay = post_generated(client)
    assert_error(replay, 409, "idempotency_peer_revoked")


def test_pagination_uses_uuid_cursor_and_bounded_limit(client: TestClient) -> None:
    ids = sorted(
        client.post(
            "/v1/peers",
            headers=AUTH | {"Idempotency-Key": str(index)},
            json={"key_mode": "generated"},
        ).json()["peer"]["id"]
        for index in range(3)
    )
    first = client.get("/v1/peers?limit=2", headers=AUTH).json()
    assert [peer["id"] for peer in first["items"]] == ids[:2]
    assert first["next_cursor"] == ids[1]
    last = client.get(f"/v1/peers?limit=2&after={ids[1]}", headers=AUTH).json()
    assert [peer["id"] for peer in last["items"]] == ids[2:]
    assert last["next_cursor"] is None
    for query in ("limit=0", "limit=101", "limit=no", "after=not-a-uuid"):
        assert_error(
            client.get(f"/v1/peers?{query}", headers=AUTH), 422, "invalid_input"
        )
    assert client.get("/v1/peers", headers=AUTH).json()["next_cursor"] is None


@pytest.mark.parametrize(
    "path", ["/v1/peers/{id}", "/v1/peers/{id}/config-template", "/v1/operations/{id}"]
)
def test_missing_uuid_resources_have_typed_errors(
    client: TestClient, path: str
) -> None:
    assert_error(client.get(path.format(id=uuid4()), headers=AUTH), 404, "not_found")
    assert_error(
        client.get(path.format(id="secret-invalid-id"), headers=AUTH),
        422,
        "invalid_input",
    )


def test_server_defaults_and_capacity(client: TestClient) -> None:
    response = client.get("/v1/server", headers=AUTH)
    assert response.status_code == 200
    assert response.json() == {
        "public_key": public_key(1),
        "endpoint": "node.example.org:51820",
        "interface": "wg0",
        "address": "10.13.13.1/24",
        "pool": "10.13.13.0/24",
        "capacity": 253,
        "reserved": 0,
        "available": 253,
    }


def test_real_failed_observation_returns_ready_503_but_live_200(
    http_node: PeerService,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    backend = WireGuard()
    command = Mock(side_effect=WireGuardError("Interface unavailable"))
    monkeypatch.setattr(backend, "_run", command)
    http_node.backend = backend
    with TestClient(api.create_app(service=http_node)) as client:
        assert client.get("/livez").json() == {"status": "alive", "version": VERSION}
        response = client.get("/readyz")
        assert response.status_code == 503
        assert response.json()["reason"] == "wireguard_unavailable"
        assert_error(
            client.get("/v1/peers", headers=AUTH), 503, "wireguard_unavailable"
        )
    command.assert_called()


def test_suspend_resume_http_contract_and_monitoring(
    client, app, http_kernel, http_node
):
    result = post_generated(client)
    peer = result.json()["peer"]
    path = result.headers["Location"]
    template = client.get(path + "/config-template", headers=AUTH).json()
    sampler = app.state.telemetry
    sampler.sample_vpn()
    usage = sampler.peer_stats(peer["id"])
    held = peer | {"state": "suspended", "observation": None}
    for _ in range(2):
        response = client.post(path + "/suspend", headers=AUTH)
        assert response.status_code == 200 and response.json() == held
    assert http_kernel.events == [
        ("add", peer["public_key"]),
        ("remove", peer["public_key"]),
    ]
    assert client.get(path, headers=AUTH).json() == held
    assert client.get("/v1/peers", headers=AUTH).json()["items"] == [held]
    assert client.get("/readyz").status_code == 200
    sampler.sample_vpn()
    stats = client.get("/v1/stats", headers=AUTH).json()
    assert stats["peers"]["active"] == stats["peers"]["observed"] == 0
    assert stats["peers"]["suspended"] == stats["peers"]["applied"] == 1
    assert stats["peers"]["suspended_present"] == stats["pending_operations"] == 0
    assert stats["pool"]["reserved"] == 1 and stats["pool"]["available"] == 252
    saved = client.get(path + "/stats", headers=AUTH).json()
    assert saved["rx_bytes_total"] == usage.rx_bytes_total
    assert saved["rx_bytes_per_second"] is saved["tx_bytes_per_second"] is None
    metrics = client.get("/metrics").text
    assert "wireguard_suspended_peers 1.0\n" in metrics
    assert "wireguard_suspended_peers_present 0.0\n" in metrics
    assert "wireguard_peers_total 0.0\n" in metrics
    assert peer["public_key"] not in metrics

    # A suspended peer reappearing is drift even though its identity is registered.
    http_kernel.add_peer(peer["public_key"], peer["address"] + "/32")
    assert client.get("/readyz").status_code == 503
    sampler.sample_vpn()
    counts = client.get("/v1/stats", headers=AUTH).json()["peers"]
    assert (
        counts["suspended_present"] == 1
        and counts["unmanaged"] == counts["applied"] == 0
    )
    assert "wireguard_suspended_peers_present 1.0\n" in client.get("/metrics").text
    http_node.reconcile()
    http_kernel.events.clear()
    for _ in range(2):
        response = client.post(path + "/resume", headers=AUTH)
        assert response.status_code == 200 and response.json() == peer
    assert http_kernel.events == [("add", peer["public_key"])]
    assert http_kernel.generated_psks == http_kernel.generated == 1
    assert client.get(path + "/config-template", headers=AUTH).json() == template
    assert "wireguard_suspended_peers 0.0\n" in client.get("/metrics").text


@pytest.mark.parametrize(
    "action,opposite,transition,target",
    [
        ("suspend", "resume", "suspending", "suspended"),
        ("resume", "suspend", "resuming", "active"),
    ],
)
def test_access_retry_during_outage_and_conflicting_requests(
    app, client, http_kernel, action, opposite, transition, target
):
    path = post_generated(client).headers["Location"]
    if action == "resume":
        assert client.post(path + "/suspend", headers=AUTH).status_code == 200
    http_kernel.fail_observe = True
    for _ in range(2):
        pending = client.post(f"{path}/{action}", headers=AUTH)
        assert pending.status_code == 202 and pending.headers["Location"] == path
        assert pending.headers["Retry-After"] == "5"
        assert pending.json()["state"] == transition and not pending.json()["applied"]
        assert pending.json()["observation"] is None
    http_kernel.fail_observe = False
    assert_error(
        client.post(f"{path}/{opposite}", headers=AUTH), 409, "access_change_pending"
    )
    assert_error(client.delete(path + "/psk", headers=AUTH), 409, "peer_not_active")
    assert client.get("/readyz").status_code == 503
    app.state.telemetry.sample_vpn()
    stats = client.get("/v1/stats", headers=AUTH).json()
    assert stats["peers"][transition] == stats["pending_operations"] == 1
    assert stats["pool"]["reserved"] == 1
    assert "wireguard_pending_operations 1.0\n" in client.get("/metrics").text
    assert client.post(f"{path}/{action}", headers=AUTH).status_code == 200
    peer = client.get(path, headers=AUTH).json()
    assert peer["state"] == target and peer["applied"]
    assert client.get("/readyz").status_code == 200
    assert client.delete(path, headers=AUTH).status_code == 204
    assert_error(client.post(f"{path}/{action}", headers=AUTH), 404, "not_found")


def test_metrics_distinguish_observed_zero_from_failed_observation(
    client: TestClient,
    http_kernel: FakeWireGuard,
) -> None:
    response = client.get("/metrics")
    assert (
        response.status_code == 200 and "text/plain" in response.headers["Content-Type"]
    )
    assert "wireguard_available 1.0\n" in response.text
    assert "wireguard_peers_total 0.0\n" in response.text
    post_generated(client)
    observed = client.get("/metrics").text
    assert "wireguard_peers_total 1.0\n" in observed
    assert (
        f'wireguard_peer_transfer_rx_bytes{{public_key="{public_key(2001)}"}} 100.0'
        in observed
    )
    http_kernel.fail_observe = True
    failed = client.get("/metrics")
    assert failed.status_code == 200
    assert "wireguard_available 0.0\n" in failed.text
    assert "wireguard_peers_total NaN\n" in failed.text
    assert "wireguard_suspended_peers NaN\n" in failed.text
    assert "wireguard_suspended_peers_present NaN\n" in failed.text
    assert "wireguard_pending_operations -1.0\n" in failed.text
    assert "wireguard_peer_transfer_rx_bytes{" not in failed.text


def test_unhandled_500_logs_only_type_and_middleware_counts_failure(
    app: FastAPI,
    http_node: PeerService,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(
        http_node, "list", Mock(side_effect=RuntimeError("secret-token-and-key"))
    )
    # A re-raised exception would be logged by Uvicorn with its original message.
    with TestClient(app) as client:
        response = client.get("/v1/peers", headers=AUTH)
        assert_error(response, 500, "internal_error")
        assert response.json()["detail"] == "Internal Server Error"
        assert "secret-token-and-key" not in response.text + caplog.text
        assert "Unhandled control-plane error (RuntimeError)" in caplog.text
        assert (
            'wireguard_api_requests_total{endpoint="/v1/peers",'
            'method="GET",status_code="500"} 1.0' in client.get("/metrics").text
        )
    assert all(record.exc_info is None for record in caplog.records)


def test_stream_failure_logs_only_type_without_restarting_response(
    app: FastAPI, caplog: pytest.LogCaptureFixture
) -> None:
    def chunks() -> Iterator[bytes]:
        yield b"partial"
        raise RuntimeError("secret-stream-diagnostic")

    @app.get("/stream")
    async def stream() -> StreamingResponse:
        return StreamingResponse(chunks())

    with TestClient(app) as client:
        response = client.get("/stream")
        assert response.status_code == 200
        assert response.content == b"partial"
        assert (
            'wireguard_api_requests_total{endpoint="/stream",'
            'method="GET",status_code="500"} 1.0' in client.get("/metrics").text
        )
    assert "Unhandled control-plane error (RuntimeError)" in caplog.text
    assert "secret-stream-diagnostic" not in caplog.text
    assert all(record.exc_info is None for record in caplog.records)


def test_http_cancellation_propagates_without_sending_an_error() -> None:
    middleware = api.SafeErrorMiddleware(AsyncMock(side_effect=asyncio.CancelledError))
    send = AsyncMock()
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(middleware({"type": "http"}, AsyncMock(), send))
    send.assert_not_awaited()


def test_openapi_exact_response_models_and_error_schema(app: FastAPI) -> None:
    schema = app.openapi()
    paths = schema["paths"]
    expected = {
        ("/v1/peers", "get"): {"200": "PeerPage"},
        ("/v1/peers", "post"): {
            "201": "CreateResult",
            "200": "CreateResult",
            "202": "CreateResult",
        },
        ("/v1/peers/{peer_id}", "get"): {"200": "PeerView"},
        ("/v1/peers/{peer_id}", "patch"): {"200": "PeerView"},
        ("/v1/peers/{peer_id}/suspend", "post"): {"200": "PeerView", "202": "PeerView"},
        ("/v1/peers/{peer_id}/resume", "post"): {"200": "PeerView", "202": "PeerView"},
        ("/v1/peers/{peer_id}/stats", "get"): {"200": "PeerUsageStats"},
        ("/v1/peers/{peer_id}", "delete"): {"202": "OperationRecord"},
        ("/v1/peers/{peer_id}/config-template", "get"): {"200": "ConfigTemplate"},
        ("/v1/peers/{peer_id}/psk/prepare", "post"): {"200": "PskPreparation"},
        ("/v1/peers/{peer_id}/psk", "put"): {"200": "PeerView", "202": "PeerView"},
        ("/v1/peers/{peer_id}/psk", "delete"): {"200": "PeerView", "202": "PeerView"},
        ("/v1/operations/{operation_id}", "get"): {"200": "OperationRecord"},
        ("/v1/server", "get"): {"200": "ServerView"},
        ("/v1/stats", "get"): {"200": "VpnStats"},
        ("/v1/system", "get"): {"200": "SystemInfo"},
        ("/readyz", "get"): {"200": "ReadinessStatus", "503": "ReadinessStatus"},
        ("/metrics", "get"): {"503": "ErrorResponse"},
    }
    for (path, method), responses in expected.items():
        operation = paths[path][method]
        for status, model in responses.items():
            assert operation["responses"][status]["content"]["application/json"][
                "schema"
            ] == {"$ref": f"#/components/schemas/{model}"}
        if path.startswith("/v1"):
            assert operation["security"] == [{"APIKeyHeader": []}]
            for status in ("401", "403", "404", "409", "422", "503"):
                assert operation["responses"][status]["content"]["application/json"][
                    "schema"
                ] == {"$ref": "#/components/schemas/ErrorResponse"}
    assert "content" not in paths["/v1/peers/{peer_id}"]["delete"]["responses"]["204"]
    peer = schema["components"]["schemas"]["PeerView"]["properties"]
    assert peer["state"]["enum"] == [
        "pending",
        "active",
        "deleting",
        "suspending",
        "suspended",
        "resuming",
    ]
    assert set(peer) == {
        "id",
        "name",
        "description",
        "external_id",
        "dns",
        "effective_dns",
        "public_key",
        "address",
        "state",
        "created_at",
        "applied",
        "psk_enabled",
        "observation",
    }
    assert schema["components"]["schemas"]["ErrorResponse"]["properties"] == {
        "code": {"type": "string", "title": "Code"},
        "detail": {"type": "string", "title": "Detail"},
    }
    header = next(
        item
        for item in paths["/v1/peers"]["post"]["parameters"]
        if item["name"] == "Idempotency-Key"
    )
    assert header["required"] and header["in"] == "header"
    assert not any(path.startswith("/peers") for path in paths)


def test_openapi_peer_metadata_contract(app: FastAPI) -> None:
    schemas = app.openapi()["components"]["schemas"]
    for model in ("PeerCreate", "PeerPatch"):
        schema = schemas[model]
        assert schema["additionalProperties"] is False
        assert schema["examples"]
        for field, limit in (
            ("name", 128),
            ("description", 1024),
            ("external_id", 128),
        ):
            text, null = schema["properties"][field]["anyOf"]
            assert text["minLength"] == 1 and text["maxLength"] == limit
            assert null == {"type": "null"}
    patch = schemas["PeerPatch"]
    assert patch["minProperties"] == 1
    assert set(patch["properties"]) == {"name", "description", "external_id", "dns"}
    for model in ("PeerCreate", "PeerPatch", "PeerView"):
        resolver, null = schemas[model]["properties"]["dns"]["anyOf"]
        assert resolver["format"] == "ipv4"
        assert null == {"type": "null"}
    assert schemas["PeerView"]["properties"]["effective_dns"]["format"] == "ipv4"


def test_openapi_peer_query_matches_public_state_and_metadata(app: FastAPI) -> None:
    schema = app.openapi()
    params = schema["paths"]["/v1/peers"]["get"]["parameters"]
    assert all(p["in"] == "query" and not p["required"] for p in params)
    query = {p["name"]: p["schema"] for p in params}
    assert set(query) == {
        "limit",
        "after",
        "name",
        "external_id",
        "address",
        "state",
        "psk_enabled",
    }
    models = schema["components"]["schemas"]
    state = models["PeerView"]["properties"]["state"]
    assert query["state"]["anyOf"][0]["enum"] == state["enum"]
    assert query["psk_enabled"]["anyOf"][0]["type"] == "boolean"
    assert query["address"]["anyOf"][0]["format"] == "ipv4"
    for field in ("name", "external_id"):
        assert (
            query[field]["anyOf"] == models["PeerCreate"]["properties"][field]["anyOf"]
        )


def test_openapi_conflict_examples_by_operation(app: FastAPI) -> None:
    paths = app.openapi()["paths"]
    psk = "/v1/peers/{peer_id}/psk"
    access = {
        "peer_creation_pending",
        "peer_deleting",
        "psk_change_pending",
        "access_change_pending",
    }
    expected = {
        ("/v1/peers/{peer_id}/suspend", "post"): access,
        ("/v1/peers/{peer_id}/resume", "post"): access,
        ("/v1/peers", "post"): {
            "address_pool_exhausted",
            "address_already_reserved",
            "public_key_already_exists",
            "external_id_already_reserved",
            "idempotency_key_mismatch",
            "idempotency_peer_revoked",
        },
        ("/v1/peers/{peer_id}", "patch"): {
            "external_id_already_reserved",
            "peer_deleting",
        },
        (psk + "/prepare", "post"): {
            "peer_not_active",
            "psk_already_prepared",
            "psk_already_enabled",
            "psk_change_pending",
        },
        (psk, "put"): {"peer_not_active", "psk_preparation_mismatch"},
        (psk, "delete"): {"peer_not_active"},
    }
    for (path, method), codes in expected.items():
        content = paths[path][method]["responses"]["409"]["content"]
        examples = content["application/json"]["examples"]
        assert set(examples) == codes
        for code, example in examples.items():
            assert example["value"]["code"] == code
            assert example["value"]["detail"]


def test_import_does_not_load_settings_or_construct_storage(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with monkeypatch.context() as patch:
        load = Mock(side_effect=AssertionError("Import loaded settings"))
        store = Mock(side_effect=AssertionError("Import constructed storage"))
        backend = Mock(side_effect=AssertionError("Import constructed WireGuard"))
        patch.setattr(Settings, "load", load)
        patch.setattr("storage.Store", store)
        patch.setattr("wireguard.WireGuard", backend)
        importlib.reload(api)
        load.assert_not_called()
        store.assert_not_called()
        backend.assert_not_called()
    importlib.reload(api)


@pytest.mark.parametrize("explicit_settings", [False, True])
def test_factory_loads_settings_and_initializes_only_during_lifespan(
    http_node: PeerService,
    http_kernel: FakeWireGuard,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    explicit_settings: bool,
) -> None:
    settings = http_node.settings.model_copy(update={"data_dir": tmp_path / "factory"})
    load = Mock(return_value=settings)
    backend = Mock(return_value=http_kernel)
    monkeypatch.setattr(Settings, "load", load)
    monkeypatch.setattr(api, "WireGuard", backend)
    app = api.create_app(settings=settings if explicit_settings else None)
    assert not settings.data_dir.exists()
    assert load.call_count == int(not explicit_settings)
    backend.assert_called_once_with(settings.interface, settings.command_timeout)
    with TestClient(app) as client:
        assert client.get("/readyz").status_code == 200
        assert app.state.service.store.path == settings.data_dir / "peers.sqlite3"
        assert app.state.service.store.path.exists()


def test_bad_storage_fails_startup(
    http_node: PeerService,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        http_node.store,
        "initialize",
        Mock(side_effect=StorageError("Storage unavailable")),
    )
    with (
        pytest.raises(StorageError, match="Storage unavailable"),
        TestClient(api.create_app(service=http_node)),
    ):
        pytest.fail("Startup must not serve with unusable storage")


@pytest.mark.parametrize("missing", [True, False], ids=["missing", "truncated"])
def test_incomplete_restore_cannot_reactivate_revoked_legacy_peer(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    http_kernel: FakeWireGuard,
    missing: bool,
) -> None:
    settings = node_settings(tmp_path)
    monkeypatch.setattr(api, "WireGuard", Mock(return_value=http_kernel))
    legacy = tmp_path / "peers.json"
    revoked = public_key(9)
    original = json.dumps({revoked: {"allowed_ips": ["10.13.13.9/32"]}})
    legacy.write_text(original)
    with TestClient(api.create_app(settings)) as client:
        (peer,) = client.get("/v1/peers", headers=AUTH).json()["items"]
        assert peer["public_key"] == revoked and peer["applied"]
        path = f"/v1/peers/{peer['id']}"
        assert client.delete(path, headers=AUTH).status_code == 204
        response = post_generated(client)
        assert response.status_code == 201
        replacement = response.json()["peer"]

    database = tmp_path / "peers.sqlite3"
    checkpoint = database.read_bytes()
    if missing:
        database.unlink()
    else:
        database.write_bytes(b"")
    http_kernel.events.clear()
    with (
        pytest.raises(StorageError, match="restore"),
        TestClient(api.create_app(settings)) as client,
    ):
        pytest.fail(
            f"Unexpected readiness {client.get('/readyz').status_code}, "
            f"revoked peer applied: {revoked in http_kernel.peers}, "
            f"replacement applied: {replacement['public_key'] in http_kernel.peers}"
        )
    assert http_kernel.events == []
    assert legacy.read_text() == original
    if missing:
        assert not database.exists()
    else:
        assert database.read_bytes() == b""

    database.write_bytes(checkpoint)
    with TestClient(api.create_app(settings)) as client:
        assert client.get("/readyz").status_code == 200
        assert client.get(path, headers=AUTH).status_code == 404
        assert set(http_kernel.peers) == {replacement["public_key"]}
        (restored,) = client.get("/v1/peers", headers=AUTH).json()["items"]
        assert restored["id"] == replacement["id"] and restored["applied"]


def test_unavailable_startup_retries_in_worker_and_recovers(
    http_node: PeerService,
    http_kernel: FakeWireGuard,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    http_node.settings = http_node.settings.model_copy(
        update={"reconcile_interval": 0.01}
    )
    http_kernel.fail_observe = True
    with TestClient(api.create_app(service=http_node)) as client:
        assert client.get("/livez").status_code == 200
        assert client.get("/readyz").status_code == 503
        # Reconciliation also repairs an unexpected kernel peer after recovery.
        http_kernel.peers[public_key(999)] = PeerStats(
            public_key(999), ("10.13.13.99/32",), None, None, 0, 0, 0
        )
        recovered = threading.Event()
        original = http_kernel.remove_peer

        def remove(key: str) -> None:
            original(key)
            recovered.set()

        monkeypatch.setattr(http_kernel, "remove_peer", remove)
        http_kernel.fail_observe = False
        assert recovered.wait(2)
        assert client.get("/readyz").status_code == 200


def test_reconciliation_loop_retries_safe_failure_and_stops(
    http_node: PeerService,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    threads: list[int] = []

    async def exercise() -> None:
        stop = asyncio.Event()
        event_thread = threading.get_ident()
        calls = 0

        def reconcile() -> None:
            nonlocal calls
            calls += 1
            threads.append(threading.get_ident())
            if calls == 1:
                raise WireGuardError("secret-reconciliation-diagnostic")
            loop.call_soon_threadsafe(stop.set)

        monkeypatch.setattr(http_node, "reconcile", reconcile)
        http_node.settings = http_node.settings.model_copy(
            update={"reconcile_interval": 0.001}
        )
        loop = asyncio.get_running_loop()
        await asyncio.wait_for(api.reconciliation_loop(http_node, stop), timeout=2)
        assert calls == 2 and all(thread != event_thread for thread in threads)
        await api.reconciliation_loop(http_node, stop)

    asyncio.run(exercise())
    assert "WireGuard reconciliation will be retried" in caplog.text
    assert "secret-reconciliation-diagnostic" not in caplog.text


def test_shutdown_waits_for_pending_worker(
    http_node: PeerService,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    started, release, completed = (
        threading.Event(),
        threading.Event(),
        threading.Event(),
    )
    calls = 0

    def reconcile() -> None:
        nonlocal calls
        calls += 1
        if calls > 1:
            started.set()
            assert release.wait(2)
            completed.set()

    monkeypatch.setattr(http_node, "reconcile", reconcile)
    http_node.settings = http_node.settings.model_copy(
        update={"reconcile_interval": 0.001}
    )
    client = TestClient(api.create_app(service=http_node))
    client.__enter__()
    try:
        assert started.wait(2)
        with ThreadPoolExecutor(max_workers=1) as executor:
            closing = executor.submit(client.__exit__, None, None, None)
            try:
                assert not closing.done()
            finally:
                release.set()
            closing.result(timeout=2)
        assert completed.is_set()
    finally:
        release.set()


def test_blocking_lifecycle_and_http_service_calls_run_in_workers(
    http_node: PeerService,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: dict[str, list[int]] = {}

    def track(name: str, function: Callable[..., object]) -> Callable[..., object]:
        def invoke(*args: object, **kwargs: object) -> object:
            calls.setdefault(name, []).append(threading.get_ident())
            return function(*args, **kwargs)

        return invoke

    names = (
        "initialize",
        "is_ready",
        "snapshot",
        "list",
        "create",
        "get",
        "template",
        "server",
        "operation",
        "delete",
    )
    for name in names:
        monkeypatch.setattr(http_node, name, track(name, getattr(http_node, name)))
    app = api.create_app(service=http_node)

    @app.get("/execution-thread")
    async def execution_thread() -> dict[str, int]:
        return {"id": threading.get_ident()}

    with TestClient(app) as client:
        event_thread = client.get("/execution-thread").json()["id"]
        created = post_generated(client)
        assert created.status_code == 201
        location = created.headers["Location"]
        for path in (
            "/v1/peers",
            location,
            f"{location}/config-template",
            "/v1/server",
            f"/v1/operations/{created.json()['operation']['id']}",
            "/readyz",
            "/metrics",
        ):
            assert client.get(path, headers=AUTH).status_code == 200
        assert client.delete(location, headers=AUTH).status_code == 204
    assert set(calls) == set(names)
    assert all(
        thread != event_thread for threads in calls.values() for thread in threads
    )


def test_blocked_management_request_does_not_block_liveness(
    app: FastAPI,
    http_node: PeerService,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    started, release = threading.Event(), threading.Event()
    original = http_node.list

    def blocked_list(query: PeerListQuery) -> PeerPage:
        started.set()
        assert release.wait(2)
        return original(query)

    monkeypatch.setattr(http_node, "list", blocked_list)
    with TestClient(app) as client, ThreadPoolExecutor(max_workers=1) as executor:
        request = executor.submit(client.get, "/v1/peers", headers=AUTH)
        try:
            assert started.wait(2)
            assert client.get("/livez").status_code == 200
            assert not request.done()
        finally:
            release.set()
        assert request.result(timeout=2).status_code == 200
