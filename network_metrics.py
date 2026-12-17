"""Scrape Linux network namespace counters without retaining stale samples."""

from collections.abc import Iterator
from itertools import batched
from pathlib import Path

from prometheus_client.core import CounterMetricFamily, GaugeMetricFamily, Metric

from counters import uint64

_SNMP = Path("/proc/net/snmp")
_INTERFACES = Path("/sys/class/net")

_COUNTERS = {
    ("Ip:", "ForwDatagrams"): (
        "ipv4_forwarded_datagrams",
        "IPv4 datagrams forwarded",
    ),
    ("Ip:", "FragOKs"): (
        "ipv4_fragmentations",
        "IPv4 datagrams successfully fragmented",
    ),
    ("Ip:", "FragFails"): (
        "ipv4_fragmentation_failures",
        "IPv4 datagrams that could not be fragmented",
    ),
    ("Ip:", "FragCreates"): (
        "ipv4_fragments_created",
        "IPv4 fragments created",
    ),
    ("Ip:", "ReasmFails"): (
        "ipv4_reassembly_failures",
        "IPv4 reassembly failures",
    ),
    ("Tcp:", "RetransSegs"): (
        "tcp_retransmitted_segments",
        "TCP segments retransmitted by local sockets",
    ),
}


def _read_counters() -> dict[tuple[str, str], int]:
    """Read paired protocol headers and values; kernel column order varies."""
    counters = {}
    try:
        rows = _SNMP.read_text(encoding="ascii").splitlines()
        for header, data in batched(rows, 2, strict=True):
            protocol, *names = header.split()
            source, *values = data.split()
            if protocol != source:
                return {}
            for name, value in zip(names, values, strict=True):
                key = (protocol, name)
                if key in _COUNTERS:
                    try:
                        counters[key] = uint64(value)
                    except ValueError:
                        continue
    except OSError, ValueError:
        return {}
    return counters


class NetworkMetrics:
    def __init__(self, interface: str) -> None:
        self.interface = interface

    def collect(self) -> Iterator[Metric]:
        try:
            path = _INTERFACES / self.interface / "mtu"
            mtu = uint64(path.read_text(encoding="ascii").strip())
        except OSError, ValueError:
            mtu = float("nan")
        yield GaugeMetricFamily(
            "wireguard_interface_mtu_bytes", "Observed WireGuard interface MTU", mtu
        )
        counters = _read_counters()
        yield GaugeMetricFamily(
            "wireguard_netns_stats_available",
            "Whether all monitored network namespace counters are available",
            int(len(counters) == len(_COUNTERS)),
        )
        # Export absolute kernel values. Prometheus handles resets on recreation.
        for key, value in counters.items():
            name, help_text = _COUNTERS[key]
            yield CounterMetricFamily(
                f"wireguard_netns_{name}_total",
                f"{help_text} in the current network namespace",
                value,
            )
