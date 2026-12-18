"""Serialize durable intent and kernel changes; reconcile after interruptions."""

import hashlib
import logging
import time
from collections.abc import Sequence
from dataclasses import replace
from ipaddress import IPv4Address
from socket import inet_ntoa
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
    PeerListQuery,
    PeerPage,
    PeerPatch,
    PeerView,
    PskPreparation,
    ServerView,
)
from networking import client_address
from peer_metadata import PeerMetadata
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
        self.expected_server_key: str | None = None
        self.started_at = time.monotonic()
        self._snapshot: Snapshot | None = None
        self._observed_at = 0.0

    def snapshot(self, *, force: bool = False) -> Snapshot:
        with self.store.lock():
            if (
                not force
                and self._snapshot is not None
                and time.monotonic() - self._observed_at < self.settings.snapshot_ttl
            ):
                return self._snapshot
            self._snapshot = None
            snapshot = self.backend.snapshot()
            if (
                self.expected_server_key is not None
                and snapshot.public_key != self.expected_server_key
            ):
                raise WireGuardError("WireGuard server public key mismatch")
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
        with self.store.lock():
            snapshot = self.snapshot(force=True)
            sampled_at, monotonic_at = time.time(), time.monotonic()
            records, pending, usage = self.store.accounting_state()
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
                if current is not previous:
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
            name=record.name,
            description=record.description,
            external_id=record.external_id,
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

    def _stored_view(self, record: PeerRecord) -> PeerView:
        """A replay or committed edit can succeed even if observation fails."""
        try:
            snapshot = self.snapshot(force=True)
        except WireGuardError:
            return self._view(record, None)
        return self._view(record, snapshot)

    def _fail(self, operation: OperationRecord, code: str) -> OperationRecord:
        self._snapshot = None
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
            # The post-write dump is safe to reuse until the usual snapshot TTL.
            return replace(operation, status="complete", error=None), snapshot
        except ControlPlaneError as exc:
            return self._fail(operation, exc.code), snapshot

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
        snapshot, _ = self._reconcile_inventory()
        return snapshot

    def _reconcile_inventory(self) -> tuple[Snapshot, Sequence[PeerRecord]]:
        """On success, the non-deleting records still own all their addresses."""
        with self.store.lock():
            # Observe before applying anything: an unknown inventory is never empty.
            snapshot = self.snapshot(force=True)
            records, pending = self.store.reconciliation_state()
            desired = {p.public_key: p for p in records if p.wants_access}
            # Reconciliation can restore a peer before telemetry ever sees the
            # empty interface. Changing an existing peer in place keeps counters.
            changes = [key for key in snapshot.peers if key not in desired]
            absent = []
            transitions = []
            for key, peer in desired.items():
                if not snapshot.matches(peer):
                    changes.append(key)
                    if key not in snapshot.peers:
                        absent.append(peer.id)
                if peer.psk_pending:
                    transitions.append(peer)
            self.store.mark_absent(absent)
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
            verified = [peer for peer in transitions if snapshot.matches(peer)]
            try:
                self.store.confirm_psks(verified)
            except StorageError:
                storage_error = True
            self.store.finish_reconciliation(completed, errors)
            self.store.confirm_access(
                [p for p in records if p.access_pending and snapshot.matches(p)]
            )
            if storage_error:
                raise StorageError("Cannot reconcile stored PSK")
            if changes and (
                snapshot.peers.keys() != desired.keys()
                or any(not snapshot.matches(record) for record in desired.values())
            ):
                raise WireGuardError("WireGuard state has not converged")
            return snapshot, records

    def is_ready(self) -> bool:
        with self.store.lock():
            records = self.store.health_check()
            snapshot = self.snapshot(force=True)
            return (
                records is not None
                and len(snapshot.peers) == sum(p.wants_access for p in records)
                and all(snapshot.is_applied(record) for record in records)
            )

    def metrics_snapshot(self) -> tuple[Snapshot, int, frozenset[str]]:
        with self.store.lock():
            snapshot = self.snapshot()
            pending, suspended = self.store.monitoring_state()
            return snapshot, pending, suspended

    def _address(
        self, requested: IPv4Address | None, records: Sequence[PeerRecord]
    ) -> str:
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
        # Include suspended reservations even though they are absent from wg.
        reserved = {peer.address for peer in records}
        reserved.add(str(server.ip))
        network = server.network
        # Compare dotted strings directly without constructing an IPv4Address
        # for every occupied host in a dense /16.
        for host in range(
            int(network.network_address) + 1, int(network.broadcast_address)
        ):
            address = inet_ntoa(host.to_bytes(4))
            if address not in reserved:
                return address
        raise AddressPoolExhaustedError()

    def _allocate(self, request: PeerCreate) -> tuple[str, str]:
        # The caller holds the lock through reservation. Failed reconciliation
        # cannot free an address, and we can release the inventory before writing.
        snapshot, records = self._reconcile_inventory()
        if request.public_key == snapshot.public_key:
            raise InputError("A peer cannot use the server public key")
        return snapshot.public_key, self._address(request.address, records)

    def create(self, request: PeerCreate, request_key: str) -> CreateResult:
        # Preserve the original JSON fingerprint for peers created without a PSK.
        # An omitted flag on retry must follow the original node default.
        explicit = "use_psk" in request.model_fields_set
        use_psk = request.use_psk if explicit else self.settings.psk_default
        # Exclude only unset metadata: older hashes include null address/public_key.
        absent = {
            key for key in PeerMetadata.model_fields if getattr(request, key) is None
        }
        legacy = request.model_dump_json(exclude=absent | {"use_psk"})
        without_psk = hashlib.sha256(legacy.encode()).hexdigest()
        with_psk = hashlib.sha256(
            request.model_dump_json(exclude=absent).encode()
        ).hexdigest()
        fingerprint = with_psk if use_psk else without_psk
        with self.store.lock():
            previous = self.store.find_request(request_key)
            if previous is not None:
                if previous.fingerprint != fingerprint and (
                    explicit or previous.fingerprint not in (with_psk, without_psk)
                ):
                    raise IdempotencyKeyMismatchError()
                record = self.store.get_peer(previous.peer_id)
                if record is None or record.state == "deleting":
                    raise IdempotencyPeerRevokedError()
                return CreateResult(
                    peer=self._stored_view(record),
                    operation=previous,
                    replayed=True,
                )
            if request.external_id is not None:
                self.store.check_external_id(request.external_id)
            server_key, address = self._allocate(request)
            private_key = None
            public_key = request.public_key
            if public_key is None:
                private_key, public_key = self.backend.gen_keys()
            psk = self.backend.gen_psk() if use_psk else None
            peer, operation = self.store.create_peer(
                public_key, address, request_key, fingerprint, psk, metadata=request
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

    def patch(self, peer_id: str, request: PeerPatch) -> PeerView:
        with self.store.lock():
            peer = self.store.update_metadata(peer_id, request)
            return self._stored_view(peer)

    def _active_peer(self, peer_id: str) -> PeerRecord:
        peer = self._record(peer_id)
        if peer.state != "active":
            raise PeerNotActiveError()
        return peer

    def prepare_psk(self, peer_id: str) -> PskPreparation:
        with self.store.lock():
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
        with self.store.lock():
            self._active_peer(peer_id)
            return self._apply_peer_change(
                self.store.request_psk(peer_id, preparation_id)
            )

    def change_access(self, peer_id: str, *, suspend: bool) -> PeerView:
        with self.store.lock():
            peer = self.store.request_access(peer_id, suspend=suspend)
            return self._apply_peer_change(peer)

    def _apply_peer_change(self, peer: PeerRecord) -> PeerView:
        """Verify a committed PSK or access change against a fresh observation."""
        try:
            snapshot = self.snapshot(force=True)
            if not snapshot.matches(peer):
                if peer.public_key not in snapshot.peers:
                    self.store.mark_absent([peer.id])
                self._write_peer(peer.public_key, peer if peer.wants_access else None)
                snapshot = self.snapshot(force=True)
            if snapshot.matches(peer):
                if peer.psk_pending:
                    peer = self.store.confirm_psk(peer)
                elif peer.access_pending:
                    self.store.confirm_access([peer])
                    peer = replace(
                        peer, state="active" if peer.wants_access else "suspended"
                    )
            return self._view(peer, snapshot)
        except ControlPlaneError:
            # The change is durable. Poll the peer while reconciliation retries.
            return self._view(peer, None)

    def delete(self, peer_id: str) -> OperationRecord:
        with self.store.lock():
            # Intent is stored even if the interface is currently unavailable.
            operation, _ = self._apply(self.store.request_delete(peer_id))
            return operation

    def get(self, peer_id: str) -> PeerView:
        with self.store.lock():
            peer = self._record(peer_id)
            snapshot = self.snapshot()
        return self._view(peer, snapshot)

    def list(self, query: PeerListQuery) -> PeerPage:
        limit = query.limit
        with self.store.lock():
            records = self.store.list_peers(
                limit=limit + 1,
                after=str(query.after) if query.after is not None else None,
                name=query.name,
                external_id=query.external_id,
                address=str(query.address) if query.address is not None else None,
                state=query.state,
                psk_enabled=query.psk_enabled,
            )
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
        with self.store.lock():
            peer = self._record(peer_id)
            server_key = self.snapshot().public_key
        return client_config(
            self.settings,
            peer.address,
            server_key,
            "<YOUR_PRIVATE_KEY>",
            "<YOUR_PRESHARED_KEY>" if peer.psk_digest is not None else None,
        )

    def server(self) -> ServerView:
        with self.store.lock():
            reserved = self.store.peer_count()
            server_key = self.snapshot().public_key
        capacity = self.settings.pool_capacity
        return ServerView(
            public_key=server_key,
            endpoint=self.settings.server_endpoint,
            interface=self.settings.interface,
            address=str(self.settings.server_address),
            pool=str(self.settings.server_address.network),
            capacity=capacity,
            reserved=reserved,
            available=capacity - reserved,
        )
