"""Per-application sampling and independent, freshness-bounded read caches."""

import asyncio
import logging
import threading
import time
from typing import Literal

from starlette.concurrency import run_in_threadpool

from errors import ControlPlaneError, NotFoundError, TelemetryError
from models import PeerUsageStats, SystemInfo, VpnStats
from service import PeerService
from stats import VpnSummary, aggregate, sample_rates
from system_info import SystemCollector

logger = logging.getLogger(__name__)


def _failure_code(component: str, exception: Exception) -> str:
    logger.warning("%s sampling failed (%s)", component, type(exception).__name__)
    return (
        exception.code
        if isinstance(exception, ControlPlaneError)
        else TelemetryError.code
    )


def _unavailable(component: str, code: str | None) -> TelemetryError:
    # Never cache raised exceptions: their tracebacks retain request frames.
    if code is None:
        return TelemetryError(f"{component} statistics are warming up")
    error = TelemetryError(f"{component} statistics are unavailable")
    error.code = code
    return error


class Telemetry:
    def __init__(
        self, service: PeerService, system_collector: SystemCollector | None = None
    ) -> None:
        self.service = service
        self.system_collector = system_collector or SystemCollector(
            service.settings.data_dir, service.started_at
        )
        self.interval = service.settings.telemetry_interval
        self.max_age = max(3, self.interval * 3)
        self._lock = threading.Lock()
        self._vpn_sampling = threading.Lock()
        self._system_sampling = threading.Lock()
        self._vpn: VpnSummary | None = None
        self._system: tuple[SystemInfo, float] | None = None
        self._vpn_error: str | None = None
        self._system_error: str | None = None

    def sample_vpn(self) -> None:
        with self._vpn_sampling:
            # Only this sampler publishes VPN data. Keep peer scans off the read lock.
            previous = self._vpn.sample if self._vpn is not None else None
            try:
                sample = self.service.stats_sample()
                summary = aggregate(
                    sample_rates(sample, previous), self.service.settings
                )
            except Exception as exc:
                code = _failure_code("VPN", exc)
                with self._lock:
                    self._vpn = None
                    self._vpn_error = code
                return
            with self._lock:
                self._vpn = summary
                self._vpn_error = None

    def sample_system(self) -> None:
        with self._system_sampling:
            try:
                sample = self.system_collector.sample()
            except Exception as exc:
                self.system_collector.reset()
                code = _failure_code("System", exc)
                with self._lock:
                    self._system = None
                    self._system_error = code
                return
            with self._lock:
                self._system = (sample, time.monotonic())
                self._system_error = None

    def _fresh_vpn(self) -> tuple[VpnSummary, float]:
        with self._lock:
            summary = self._vpn
            if summary is None:
                raise _unavailable("VPN", self._vpn_error)
        now = time.monotonic()
        if now - summary.sample.monotonic_at > self.max_age:
            raise TelemetryError("VPN statistics sample is stale")
        return summary, now

    def stats(self, window_seconds: int = 180) -> VpnStats:
        summary, now = self._fresh_vpn()
        return summary.response(self.service.started_at, now, window_seconds)

    def peer_stats(self, peer_id: str, window_seconds: int = 180) -> PeerUsageStats:
        # A verified deletion must take effect even between published samples.
        if not self.service.store.peer_exists(peer_id):
            raise NotFoundError("Peer not found")
        summary, _ = self._fresh_vpn()
        return summary.peer_response(peer_id, window_seconds)

    def system(self) -> SystemInfo:
        with self._lock:
            if self._system is None:
                raise _unavailable("System", self._system_error)
            sample, observed_at = self._system
        now = time.monotonic()
        age = max(0, now - observed_at)
        if age > self.max_age:
            raise TelemetryError("System statistics sample is stale")
        result = sample.model_copy(deep=True)
        result.sample.age_seconds = age
        result.runtime.uptime_seconds = max(0, now - self.service.started_at)
        return result

    async def loop(
        self, component: Literal["vpn", "system"], stop: asyncio.Event
    ) -> None:
        sample = self.sample_vpn if component == "vpn" else self.sample_system
        while not stop.is_set():
            try:
                await asyncio.wait_for(stop.wait(), timeout=self.interval)
            except TimeoutError:
                await run_in_threadpool(sample)
