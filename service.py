"""Serialize durable intent and kernel changes; reconcile after interruptions."""

import hashlib
import logging
import threading
import time
from collections.abc import Sequence
from dataclasses import replace
from ipaddress import IPv4Address
from uuid import UUID

from configuration import client_config
from errors import (
    AddressAlreadyReservedError,
    AddressPoolExhaustedError,
    ControlPlaneError,
    IdempotencyKeyMismatchError,
    IdempotencyPeerRevokedError,
    InputError,
    NotFoundError,
    PeerNotActiveError,
    PskAlreadyEnabledError,
    PskAlreadyPreparedError,
    PskChangePendingError,
    StorageError,
    WireGuardError,
)
from models import (
    CreateResult,
    PeerCreate,
    PeerPage,
    PeerView,
    PskPreparation,
    ServerView,
)
from networking import client_address
from settings import Settings
from stats import VpnSample, observe_usage
from storage import OperationRecord, PeerRecord, PeerUsage, Store
from wireguard import Snapshot, WireGuard

logger = logging.getLogger(__name__)


class PeerService:
    def __init__(self, settings: Settings, store: Store, backend: WireGuard) -> None:
        self.settings = settings
        self.store = store
        self.backend = backend
        self.started_at = time.monotonic()
        self._mutex = threading.RLock()
        self._snapshot: Snapshot | None = None
        self._observed_at = 0.0

    def snapshot(self, *, force: bool = False) -> Snapshot:
        with self._mutex:
            if (
                not force
                and self._snapshot is not None
                and time.monotonic() - self._observed_at < self.settings.snapshot_ttl
            ):
                return self._snapshot
            self._snapshot = None
            snapshot = self.backend.snapshot()
            self._snapshot = snapshot
            self._observed_at = time.monotonic()
            return snapshot

    def initialize(self) -> None:
        self.store.initialize()
        try:
            self.reconcile()
        except ControlPlaneError:
            # Liveness stays available; readiness reports failure and the loop retries.
            logger.warning("Initial WireGuard reconciliation is pending")

    def stats_sample(self) -> VpnSample:
        """Serialize accounting with inventory changes; publish only after commit."""
        with self._mutex, self.store.lock():
            snapshot = self.snapshot(force=True)
            sampled_at, monotonic_at = time.time(), time.monotonic()
            records = tuple(self.store.list_peers())
            pending = self.store.pending_count()
            usage = self.store.usage_by_peer()
            changes = []
            reinstalled = set()
            for record in records:
                observed = snapshot.peers.get(record.public_key)
                previous = usage.get(record.id)
                if previous is None:
                    previous = PeerUsage(record.id)
                elif previous.last_rx_bytes is None and observed is not None:
                    reinstalled.add(record.public_key)
                current = observe_usage(previous, observed, sampled_at)
                usage[record.id] = current
                if current != previous:
                    changes.append(current)
            self.store.save_usage(changes, sampled_at)
            return VpnSample(
                snapshot,
                records,
                pending,
                sampled_at,
                monotonic_at,
                usage,
                frozenset(reinstalled),
            )

    def _record(self, peer_id: str) -> PeerRecord:
        peer = self.store.get_peer(peer_id)
        if peer is None:
            raise NotFoundError("Peer not found")
        return peer

    def _write_peer(
        self,
        public_key: str,
        record: PeerRecord | None,
        psks: dict[str, str] | None = None,
    ) -> None:
        self._snapshot = None
        if record is None:
            self.backend.remove_peer(public_key)
            return
        self.backend.add_peer(
            record.public_key, f"{record.address}/32", self.store.peer_psk(record, psks)
        )

    def _view(self, record: PeerRecord, snapshot: Snapshot | None) -> PeerView:
        return PeerView(
            id=record.id,
            public_key=record.public_key,
            address=record.address,
            state=record.state,
            created_at=record.created_at,
            psk_enabled=record.psk_digest is not None,
            applied=snapshot is not None and snapshot.is_applied(record),
            observation=None
            if snapshot is None
            else snapshot.peers.get(record.public_key),
        )

    def _fail(self, operation: OperationRecord, code: str) -> OperationRecord:
        try:
            self.store.fail_operation(operation.id, code)
        except ControlPlaneError:
            logger.warning("Pending operation could not record its last error")
        return replace(operation, error=code)

    @staticmethod
    def _verified(
        operation: OperationRecord, peer: PeerRecord | None, snapshot: Snapshot
    ) -> bool:
        if operation.kind == "create":
            return peer is not None and snapshot.matches(peer)
        return operation.public_key not in snapshot.peers

    def _apply(
        self, operation: OperationRecord, peer: PeerRecord | None = None
    ) -> tuple[OperationRecord, Snapshot | None]:
        snapshot = None
        try:
            self._write_peer(operation.public_key, peer)
            snapshot = self.snapshot(force=True)
            if not self._verified(operation, peer, snapshot):
                return self._fail(operation, WireGuardError.code), snapshot
            self.store.complete_operation(operation.id)
            return replace(operation, status="complete", error=None), snapshot
        except ControlPlaneError as exc:
            return self._fail(operation, exc.code), snapshot
        finally:
            self._snapshot = None

    def _apply_changes(
        self, changes: Sequence[str], desired: dict[str, PeerRecord]
    ) -> dict[str, str]:
        """Keep authenticated PSKs local to this batch of kernel writes."""
        try:
            psks = self.store.peer_psks(
                desired[key] for key in changes if key in desired
            )
        except StorageError:
            # Missing keys fail closed in peer_psk; revocations can still proceed.
            psks = {}
        failures: dict[str, str] = {}
        for key in changes:
            try:
                self._write_peer(key, desired.get(key), psks)
            except ControlPlaneError as exc:
                failures[key] = exc.code
        return failures

    def reconcile(self) -> Snapshot:
        with self._mutex, self.store.lock():
            # Observe before applying anything: an unknown inventory is never empty.
            snapshot = self.snapshot(force=True)
            pending = self.store.pending_operations()
            desired = {
                peer.public_key: peer
                for peer in self.store.list_peers()
                if peer.state != "deleting"
            }
            # Reconciliation can restore a peer before telemetry ever sees the
            # empty interface. Changing an existing peer in place keeps counters.
            self.store.mark_absent(
                [desired[key].id for key in desired.keys() - snapshot.peers.keys()]
            )
            changes = [key for key in snapshot.peers if key not in desired]
            changes.extend(
                key for key, peer in desired.items() if not snapshot.matches(peer)
            )
            # A command can fail after taking effect, or succeed without applying.
            # Verify every pending operation against the same final inventory.
            failures = {}
            if changes:
                failures = self._apply_changes(changes, desired)
                try:
                    snapshot = self.snapshot(force=True)
                except ControlPlaneError as exc:
                    errors = {
                        op.id: failures.get(op.public_key, exc.code) for op in pending
                    }
                    self.store.finish_reconciliation([], errors)
                    raise
            completed = []
            errors = {}
            for operation in pending:
                key = operation.public_key
                if self._verified(operation, desired.get(key), snapshot):
                    completed.append(operation)
                else:
                    errors[operation.id] = failures.get(key, WireGuardError.code)
            storage_error = StorageError.code in failures.values()
            for record in desired.values():
                if record.psk_pending and snapshot.matches(record):
                    try:
                        self.store.confirm_psk(record)
                    except StorageError:
                        storage_error = True
            self.store.finish_reconciliation(completed, errors)
            if storage_error:
                raise StorageError("Cannot reconcile stored PSK")
            if changes and (
                snapshot.peers.keys() != desired.keys()
                or any(not snapshot.matches(record) for record in desired.values())
            ):
                raise WireGuardError("WireGuard state has not converged")
            return snapshot

    def is_ready(self) -> bool:
        with self._mutex, self.store.lock():
            self.store.health_check()
            snapshot = self.snapshot(force=True)
            records = self.store.list_peers()
            return (
                self.store.pending_count() == 0
                and set(snapshot.peers) == {record.public_key for record in records}
                and all(snapshot.matches(record) for record in records)
            )

    def _address(self, requested: IPv4Address | None) -> str:
        server = self.settings.server_address
        if requested is not None:
            try:
                address = client_address(str(requested), server)
            except ValueError:
                raise InputError(
                    "Address must be a usable client IP inside the pool"
                ) from None
            if self.store.is_address_reserved(address):
                raise AddressAlreadyReservedError()
            return address
        reserved = self.store.reserved_addresses()
        for address in server.network.hosts():
            if address != server.ip and str(address) not in reserved:
                return str(address)
        raise AddressPoolExhaustedError()

    def create(self, request: PeerCreate, request_key: str) -> CreateResult:
        # Preserve the original JSON fingerprint for peers created without a PSK.
        # An omitted flag on retry must follow the original node default.
        explicit = "use_psk" in request.model_fields_set
        use_psk = request.use_psk if explicit else self.settings.psk_default
        legacy = request.model_dump_json(exclude={"use_psk"})
        without_psk = hashlib.sha256(legacy.encode()).hexdigest()
        with_psk = hashlib.sha256(request.model_dump_json().encode()).hexdigest()
        fingerprint = with_psk if use_psk else without_psk
        with self._mutex, self.store.lock():
            previous = self.store.find_request(request_key)
            if previous is not None:
                if previous.fingerprint != fingerprint and (
                    explicit or previous.fingerprint not in (with_psk, without_psk)
                ):
                    raise IdempotencyKeyMismatchError()
                record = self.store.get_peer(previous.peer_id)
                if record is None or record.state == "deleting":
                    raise IdempotencyPeerRevokedError()
                try:
                    snapshot: Snapshot | None = self.snapshot(force=True)
                except WireGuardError:
                    snapshot = None
                return CreateResult(
                    peer=self._view(record, snapshot),
                    operation=previous,
                    replayed=True,
                )
            # Reconcile exclusivity before allocation; failures cannot free addresses.
            server_key = self.reconcile().public_key
            address = self._address(request.address)
            private_key = None
            public_key = request.public_key
            if public_key is None:
                private_key, public_key = self.backend.gen_keys()
            psk = self.backend.gen_psk() if use_psk else None
            peer, operation = self.store.create_peer(
                public_key, address, request_key, fingerprint, psk
            )
            operation, snapshot = self._apply(operation, peer)
            peer = replace(
                peer, state="active" if operation.status == "complete" else "pending"
            )
            return CreateResult(
                peer=self._view(peer, snapshot),
                operation=operation,
                private_key=private_key,
                client_config=None
                if private_key is None and psk is None
                else client_config(
                    self.settings,
                    address,
                    snapshot.public_key if snapshot is not None else server_key,
                    private_key or "<YOUR_PRIVATE_KEY>",
                    psk,
                ),
            )

    def _active_peer(self, peer_id: str) -> PeerRecord:
        peer = self._record(peer_id)
        if peer.state != "active":
            raise PeerNotActiveError()
        return peer

    def prepare_psk(self, peer_id: str) -> PskPreparation:
        with self._mutex, self.store.lock():
            peer = self._active_peer(peer_id)
            if peer.psk_status == "prepared":
                raise PskAlreadyPreparedError()
            if peer.psk_status == "enabled":
                raise PskAlreadyEnabledError()
            if peer.psk_pending:
                raise PskChangePendingError()
            server_key = self.snapshot(force=True).public_key
            psk = self.backend.gen_psk()
            return PskPreparation(
                preparation_id=self.store.prepare_psk(peer, psk),
                client_config=client_config(
                    self.settings, peer.address, server_key, "<YOUR_PRIVATE_KEY>", psk
                ),
            )

    def change_psk(self, peer_id: str, preparation_id: UUID | None) -> PeerView:
        with self._mutex, self.store.lock():
            self._active_peer(peer_id)
            peer = self.store.request_psk(peer_id, preparation_id)
            try:
                snapshot = self.snapshot(force=True)
                if not snapshot.matches(peer):
                    if peer.public_key not in snapshot.peers:
                        self.store.mark_absent([peer.id])
                    self._write_peer(peer.public_key, peer)
                    snapshot = self.snapshot(force=True)
                if peer.psk_pending and snapshot.matches(peer):
                    peer = self.store.confirm_psk(peer)
                return self._view(peer, snapshot)
            except ControlPlaneError:
                # The change is durable. Poll the peer while reconciliation retries.
                return self._view(peer, None)

    def delete(self, peer_id: str) -> OperationRecord:
        with self._mutex, self.store.lock():
            # Intent is stored even if the interface is currently unavailable.
            operation, _ = self._apply(self.store.request_delete(peer_id))
            return operation

    def get(self, peer_id: str) -> PeerView:
        return self._view(self._record(peer_id), self.snapshot())

    def list(self, limit: int, after: str | None) -> PeerPage:
        records = self.store.list_peers(limit=limit + 1, after=after)
        snapshot = self.snapshot()
        return PeerPage(
            items=[self._view(record, snapshot) for record in records[:limit]],
            next_cursor=records[limit - 1].id if len(records) > limit else None,
        )

    def operation(self, operation_id: str) -> OperationRecord:
        operation = self.store.get_operation(operation_id)
        if operation is None:
            raise NotFoundError("Operation not found")
        return operation

    def template(self, peer_id: str) -> str:
        peer = self._record(peer_id)
        return client_config(
            self.settings,
            peer.address,
            self.snapshot().public_key,
            "<YOUR_PRIVATE_KEY>",
            "<YOUR_PRESHARED_KEY>" if peer.psk_digest is not None else None,
        )

    def server(self) -> ServerView:
        reserved = self.store.peer_count()
        capacity = self.settings.pool_capacity
        return ServerView(
            public_key=self.snapshot().public_key,
            endpoint=self.settings.server_endpoint,
            interface=self.settings.interface,
            address=str(self.settings.server_address),
            pool=str(self.settings.server_address.network),
            capacity=capacity,
            reserved=reserved,
            available=capacity - reserved,
        )
