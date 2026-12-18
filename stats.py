"""Pure VPN aggregation and comparable per-peer counter sampling."""

from bisect import bisect_left, bisect_right
from collections import Counter
from dataclasses import dataclass, field, replace

from errors import TelemetryError
from models import (
    HandshakeSummary,
    PeerCounts,
    PeerUsageStats,
    PoolSummary,
    SampleInfo,
    TrafficSummary,
    VpnStats,
)
from settings import Settings
from storage import PeerRecord
from storage_usage import PeerUsage
from version import VERSION
from wireguard import PeerStats, Snapshot


def _increment(value: int, previous: int | None) -> int:
    return value if previous is None or value < previous else value - previous


def observe_usage(
    previous: PeerUsage, peer: PeerStats | None, sampled_at: float
) -> PeerUsage:
    """A missing peer loses its baseline, never its accumulated traffic."""
    if peer is None:
        if previous.last_rx_bytes is None:
            return previous
        return replace(previous, last_rx_bytes=None, last_tx_bytes=None)
    handshake = previous.last_handshake_at
    seen = previous.last_seen_at
    latest = peer.latest_handshake
    if latest is not None and (handshake or 0) < latest <= sampled_at:
        handshake = latest
        seen = max(seen or 0, latest)
    elif (
        peer.transfer_rx == previous.last_rx_bytes
        and peer.transfer_tx == previous.last_tx_bytes
    ):
        return previous
    rx = _increment(peer.transfer_rx, previous.last_rx_bytes)
    tx = _increment(peer.transfer_tx, previous.last_tx_bytes)
    # An initial nonzero counter has no timestamp. Only an observed increase
    # establishes activity at sample time; outbound packets alone do not.
    if rx and previous.last_rx_bytes is not None:
        seen = max(seen or 0, sampled_at)
    return PeerUsage(
        previous.peer_id,
        previous.rx_bytes_total + rx,
        previous.tx_bytes_total + tx,
        peer.transfer_rx,
        peer.transfer_tx,
        handshake,
        seen,
    )


@dataclass(frozen=True)
class VpnSample:
    snapshot: Snapshot
    records: tuple[PeerRecord, ...]
    pending_operations: int
    sampled_at: float
    monotonic_at: float
    usage: dict[str, PeerUsage] = field(default_factory=dict)
    reinstalled: frozenset[str] = frozenset()


@dataclass(frozen=True)
class StatsReading:
    sample: VpnSample
    interval_seconds: float | None
    rx_rate: float | None
    tx_rate: float | None
    peer_rates: dict[str, tuple[float, float]] = field(default_factory=dict)


def sample_rates(current: VpnSample, previous: VpnSample | None) -> StatsReading:
    if previous is None or current.monotonic_at <= previous.monotonic_at:
        return StatsReading(current, None, None, None)
    interval = current.monotonic_at - previous.monotonic_at
    if current.snapshot.public_key != previous.snapshot.public_key:
        return StatsReading(current, interval, None, None)
    peers, old = current.snapshot.peers, previous.snapshot.peers
    identities = {peer.public_key: peer.id for peer in current.records}
    old_identities = {peer.public_key: peer.id for peer in previous.records}
    comparable = peers.keys() == old.keys() and identities == old_identities
    rates = {}
    rx = tx = 0
    for key, peer in peers.items():
        peer_id = identities.get(key)
        if (
            key not in old
            or key in current.reinstalled
            or peer_id != old_identities.get(key)
        ):
            comparable = False
            continue
        rx_delta = peer.transfer_rx - old[key].transfer_rx
        tx_delta = peer.transfer_tx - old[key].transfer_tx
        if rx_delta < 0 or tx_delta < 0:
            comparable = False
            continue
        if peer_id is not None:
            rates[peer_id] = (rx_delta / interval, tx_delta / interval)
        rx += rx_delta
        tx += tx_delta
    return StatsReading(
        current,
        interval,
        rx / interval if comparable else None,
        tx / interval if comparable else None,
        rates,
    )


@dataclass(frozen=True)
class VpnSummary:
    """One published sample, with sorted handshake timestamps for window queries."""

    sample: VpnSample
    interval_seconds: float | None
    peers: PeerCounts
    handshakes: tuple[int, ...]
    traffic: TrafficSummary
    pool: PoolSummary
    peer_rates: dict[str, tuple[float, float]]

    def peer_response(self, peer_id: str, window_seconds: int) -> PeerUsageStats:
        usage = self.sample.usage.get(peer_id)
        if usage is None:
            raise TelemetryError("Peer statistics are warming up")
        rates = self.peer_rates.get(peer_id)
        seen = usage.last_seen_at
        return PeerUsageStats(
            last_handshake_at=usage.last_handshake_at,
            last_seen_at=seen,
            rx_bytes_total=usage.rx_bytes_total,
            tx_bytes_total=usage.tx_bytes_total,
            rx_bytes_per_second=None if rates is None else rates[0],
            tx_bytes_per_second=None if rates is None else rates[1],
            recently_active=seen is not None
            and 0 <= self.sample.sampled_at - seen <= window_seconds,
        )

    def response(self, started_at: float, now: float, window_seconds: int) -> VpnStats:
        # Both window boundaries are inclusive. Future timestamps only affect latest_at.
        sampled_at = self.sample.sampled_at
        end = bisect_right(self.handshakes, sampled_at)
        start = bisect_left(self.handshakes, sampled_at - window_seconds, hi=end)
        return VpnStats(
            version=VERSION,
            uptime_seconds=max(0, now - started_at),
            sample=SampleInfo(
                sampled_at=sampled_at,
                age_seconds=max(0, now - self.sample.monotonic_at),
                interval_seconds=self.interval_seconds,
            ),
            peers=self.peers.model_copy(),
            handshakes=HandshakeSummary(
                recent=end - start,
                never=self.peers.observed - len(self.handshakes),
                latest_at=self.handshakes[-1] if self.handshakes else None,
                window_seconds=window_seconds,
            ),
            traffic=self.traffic.model_copy(),
            pool=self.pool.model_copy(),
            pending_operations=self.sample.pending_operations,
        )


def aggregate(reading: StatsReading, settings: Settings) -> VpnSummary:
    sample = reading.sample
    observed = sample.snapshot.peers
    records = sample.records
    keys = {record.public_key for record in records}
    counts = Counter(record.state for record in records)
    handshakes = sorted(
        peer.latest_handshake
        for peer in observed.values()
        if peer.latest_handshake is not None
    )
    capacity = settings.pool_capacity
    return VpnSummary(
        sample=sample,
        interval_seconds=reading.interval_seconds,
        peer_rates=reading.peer_rates,
        peers=PeerCounts(
            registered=len(records),
            active=counts["active"],
            pending=counts["pending"],
            deleting=counts["deleting"],
            suspending=counts["suspending"],
            suspended=counts["suspended"],
            resuming=counts["resuming"],
            suspended_present=sum(
                record.state == "suspended" and record.public_key in observed
                for record in records
            ),
            applied=sum(sample.snapshot.is_applied(record) for record in records),
            observed=len(observed),
            unmanaged=len(observed.keys() - keys),
        ),
        handshakes=tuple(handshakes),
        traffic=TrafficSummary(
            rx_bytes=sum(peer.transfer_rx for peer in observed.values()),
            tx_bytes=sum(peer.transfer_tx for peer in observed.values()),
            rx_bytes_per_second=reading.rx_rate,
            tx_bytes_per_second=reading.tx_rate,
        ),
        pool=PoolSummary(
            network=str(settings.server_address.network),
            capacity=capacity,
            reserved=len(records),
            available=capacity - len(records),
        ),
    )
