"""OpenFlow meter statistics folding for the LLM_MTD controller.

Before this module the controller installed meters but never read them back
(``grep OFPMeterStats controller_app.py`` returned zero hits), which is why
``throttled_traffic`` was never confirmed in any hybrid stage: there was simply
no evidence path from "a meter exists" to "the meter dropped packets".

The functions here are deliberately Ryu-free.  ``controller_app`` converts an
``OFPMeterStatsReply`` into the plain dicts consumed by :class:`MeterStatsStore`,
which then produces:

* per-meter input/drop counters and a drop **ratio** -- the physical-layer proof
  that rate limiting actually bit;
* Prometheus lines ``ryu_controller_meter_*`` scraped by ``state_builder``;
* deltas across polls, so a stage can attribute drops to *its own* action rather
  than to the whole run.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple


def _int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def normalise_meter_stats(stats: Any) -> Dict[str, Any]:
    """Turn one ``OFPMeterStats`` (object or dict) into a plain dict.

    Accepts either a Ryu object (attribute access) or an already-plain mapping,
    which is what makes this testable without Ryu.
    """

    def get(name: str, default: Any = 0) -> Any:
        if isinstance(stats, Mapping):
            return stats.get(name, default)
        return getattr(stats, name, default)

    bands_raw = get("band_stats", []) or []
    bands: List[Dict[str, int]] = []
    for band in bands_raw:
        if isinstance(band, Mapping):
            packet_band_count = band.get("packet_band_count", 0)
            byte_band_count = band.get("byte_band_count", 0)
        else:
            packet_band_count = getattr(band, "packet_band_count", 0)
            byte_band_count = getattr(band, "byte_band_count", 0)
        bands.append(
            {
                "packet_band_count": _int(packet_band_count),
                "byte_band_count": _int(byte_band_count),
            }
        )

    return {
        "meter_id": _int(get("meter_id")),
        "flow_count": _int(get("flow_count")),
        "packet_in_count": _int(get("packet_in_count")),
        "byte_in_count": _int(get("byte_in_count")),
        "duration_sec": _int(get("duration_sec")),
        "duration_nsec": _int(get("duration_nsec")),
        "band_stats": bands,
        "dropped_packets": sum(band["packet_band_count"] for band in bands),
        "dropped_bytes": sum(band["byte_band_count"] for band in bands),
    }


def drop_ratio(packet_in_count: int, dropped_packets: int) -> float:
    """Fraction of offered packets the meter dropped.

    ``packet_in_count`` in OpenFlow 1.3 counts packets *offered to* the meter,
    including the ones the band later dropped, so the ratio is
    ``dropped / offered``.
    """
    offered = _int(packet_in_count)
    dropped = _int(dropped_packets)
    if offered <= 0:
        return 0.0
    return max(0.0, min(1.0, dropped / offered))


@dataclass
class MeterSample:
    meter_id: int
    packet_in_count: int = 0
    byte_in_count: int = 0
    dropped_packets: int = 0
    dropped_bytes: int = 0
    flow_count: int = 0
    observed_at: float = field(default_factory=time.time)
    kbps: int = 0
    burst_size: int = 0
    target: str = ""
    action_id: str = ""

    @property
    def packet_drop_ratio(self) -> float:
        return drop_ratio(self.packet_in_count, self.dropped_packets)

    @property
    def byte_drop_ratio(self) -> float:
        return drop_ratio(self.byte_in_count, self.dropped_bytes)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "meter_id": self.meter_id,
            "packet_in_count": self.packet_in_count,
            "byte_in_count": self.byte_in_count,
            "dropped_packets": self.dropped_packets,
            "dropped_bytes": self.dropped_bytes,
            "flow_count": self.flow_count,
            "packet_drop_ratio": round(self.packet_drop_ratio, 6),
            "byte_drop_ratio": round(self.byte_drop_ratio, 6),
            "kbps": self.kbps,
            "burst_size": self.burst_size,
            "target": self.target,
            "action_id": self.action_id,
            "observed_at": self.observed_at,
        }


class MeterStatsStore:
    """Accumulates meter statistics across switches and polls.

    The same ``meter_id`` is installed on every switch, so a poll is summed
    across datapaths.  Counters are monotonic per switch, so the store keeps the
    maximum seen value; that survives a switch reconnect without going negative.
    """

    def __init__(self) -> None:
        self._latest: Dict[int, MeterSample] = {}
        self._baseline: Dict[int, MeterSample] = {}
        self._meta: Dict[int, Dict[str, Any]] = {}
        self.polls_total = 0
        self.last_poll_at = 0.0

    # ----------------------------------------------------------- metadata

    def register_meter(
        self,
        meter_id: int,
        *,
        kbps: int = 0,
        burst_size: int = 0,
        target: str = "",
        action_id: str = "",
    ) -> None:
        self._meta[_int(meter_id)] = {
            "kbps": _int(kbps),
            "burst_size": _int(burst_size),
            "target": str(target),
            "action_id": str(action_id),
        }

    def forget_meter(self, meter_id: int) -> None:
        meter_id = _int(meter_id)
        self._meta.pop(meter_id, None)
        self._latest.pop(meter_id, None)
        self._baseline.pop(meter_id, None)

    def known_meters(self) -> Tuple[int, ...]:
        return tuple(sorted(set(self._meta) | set(self._latest)))

    # -------------------------------------------------------------- ingest

    def ingest(self, rows: Iterable[Any], *, observed_at: Optional[float] = None) -> Dict[int, MeterSample]:
        """Fold one poll (possibly across several datapaths) into the store."""
        observed_at = time.time() if observed_at is None else float(observed_at)
        folded: Dict[int, Dict[str, int]] = {}
        for raw in rows:
            row = normalise_meter_stats(raw)
            meter_id = row["meter_id"]
            bucket = folded.setdefault(
                meter_id,
                {
                    "packet_in_count": 0,
                    "byte_in_count": 0,
                    "dropped_packets": 0,
                    "dropped_bytes": 0,
                    "flow_count": 0,
                },
            )
            bucket["packet_in_count"] += row["packet_in_count"]
            bucket["byte_in_count"] += row["byte_in_count"]
            bucket["dropped_packets"] += row["dropped_packets"]
            bucket["dropped_bytes"] += row["dropped_bytes"]
            bucket["flow_count"] += row["flow_count"]

        for meter_id, bucket in folded.items():
            meta = self._meta.get(meter_id, {})
            previous = self._latest.get(meter_id)
            sample = MeterSample(
                meter_id=meter_id,
                packet_in_count=max(bucket["packet_in_count"], previous.packet_in_count if previous else 0),
                byte_in_count=max(bucket["byte_in_count"], previous.byte_in_count if previous else 0),
                dropped_packets=max(bucket["dropped_packets"], previous.dropped_packets if previous else 0),
                dropped_bytes=max(bucket["dropped_bytes"], previous.dropped_bytes if previous else 0),
                flow_count=bucket["flow_count"],
                observed_at=observed_at,
                kbps=_int(meta.get("kbps")),
                burst_size=_int(meta.get("burst_size")),
                target=str(meta.get("target", "")),
                action_id=str(meta.get("action_id", "")),
            )
            self._latest[meter_id] = sample
            self._baseline.setdefault(meter_id, MeterSample(meter_id=meter_id, observed_at=observed_at))

        self.polls_total += 1
        self.last_poll_at = observed_at
        return dict(self._latest)

    def mark_baseline(self, meter_id: Optional[int] = None) -> None:
        """Freeze the current counters so later deltas are stage-attributable."""
        if meter_id is None:
            for key, sample in self._latest.items():
                self._baseline[key] = sample
            return
        meter_id = _int(meter_id)
        if meter_id in self._latest:
            self._baseline[meter_id] = self._latest[meter_id]

    # -------------------------------------------------------------- output

    def latest(self, meter_id: int) -> Optional[MeterSample]:
        return self._latest.get(_int(meter_id))

    def delta(self, meter_id: int) -> Dict[str, Any]:
        meter_id = _int(meter_id)
        current = self._latest.get(meter_id)
        if current is None:
            return {
                "meter_id": meter_id,
                "packet_in_count": 0,
                "byte_in_count": 0,
                "dropped_packets": 0,
                "dropped_bytes": 0,
                "packet_drop_ratio": 0.0,
                "byte_drop_ratio": 0.0,
            }
        base = self._baseline.get(meter_id, MeterSample(meter_id=meter_id))
        offered = max(current.packet_in_count - base.packet_in_count, 0)
        dropped = max(current.dropped_packets - base.dropped_packets, 0)
        offered_bytes = max(current.byte_in_count - base.byte_in_count, 0)
        dropped_bytes = max(current.dropped_bytes - base.dropped_bytes, 0)
        return {
            "meter_id": meter_id,
            "packet_in_count": offered,
            "byte_in_count": offered_bytes,
            "dropped_packets": dropped,
            "dropped_bytes": dropped_bytes,
            "packet_drop_ratio": round(drop_ratio(offered, dropped), 6),
            "byte_drop_ratio": round(drop_ratio(offered_bytes, dropped_bytes), 6),
            "kbps": current.kbps,
            "target": current.target,
            "action_id": current.action_id,
        }

    def snapshot(self) -> Dict[str, Any]:
        meters = {
            str(meter_id): sample.as_dict() for meter_id, sample in sorted(self._latest.items())
        }
        deltas = {str(meter_id): self.delta(meter_id) for meter_id in sorted(self._latest)}
        totals_offered = sum(sample.packet_in_count for sample in self._latest.values())
        totals_dropped = sum(sample.dropped_packets for sample in self._latest.values())
        return {
            "schema_version": "llm-mtd-meter-stats-v1",
            "polls_total": self.polls_total,
            "last_poll_at": self.last_poll_at,
            "meters": meters,
            "deltas": deltas,
            "totals": {
                "packet_in_count": totals_offered,
                "dropped_packets": totals_dropped,
                "byte_in_count": sum(sample.byte_in_count for sample in self._latest.values()),
                "dropped_bytes": sum(sample.dropped_bytes for sample in self._latest.values()),
                "packet_drop_ratio": round(drop_ratio(totals_offered, totals_dropped), 6),
            },
        }

    def metric_lines(self) -> List[Tuple[str, Any, Dict[str, str]]]:
        """``(name, value, labels)`` triples for the Prometheus exporter."""
        lines: List[Tuple[str, Any, Dict[str, str]]] = []
        totals_offered = 0
        totals_dropped = 0
        for meter_id, sample in sorted(self._latest.items()):
            labels = {
                "meter_id": str(meter_id),
                "target": sample.target,
                "kbps": str(sample.kbps),
            }
            lines.append(("ryu_controller_meter_in_packets_total", sample.packet_in_count, labels))
            lines.append(("ryu_controller_meter_in_bytes_total", sample.byte_in_count, labels))
            lines.append(
                ("ryu_controller_meter_dropped_packets_total", sample.dropped_packets, labels)
            )
            lines.append(
                ("ryu_controller_meter_dropped_bytes_total", sample.dropped_bytes, labels)
            )
            lines.append(
                (
                    "ryu_controller_meter_drop_ratio",
                    round(sample.packet_drop_ratio, 6),
                    labels,
                )
            )
            totals_offered += sample.packet_in_count
            totals_dropped += sample.dropped_packets
        lines.append(("ryu_controller_meter_polls_total", self.polls_total, {}))
        lines.append(
            ("ryu_controller_meter_dropped_packets", totals_dropped, {"scope": "all_meters"})
        )
        lines.append(
            ("ryu_controller_meter_in_packets", totals_offered, {"scope": "all_meters"})
        )
        lines.append(
            (
                "ryu_controller_meter_drop_ratio_overall",
                round(drop_ratio(totals_offered, totals_dropped), 6),
                {},
            )
        )
        return lines


def expected_drop_ratio(offered_kbps: float, meter_kbps: float) -> float:
    """Analytic drop ratio for a token bucket offered ``offered_kbps``.

    Used by the report layer to plot the measured curve against the theoretical
    one.  ``2000 requests x ~300 B / 0.005 s`` is about 480 kbit/s, so against
    the 128 kbps meter the model predicts ``1 - 128/480 = 0.733``.
    """
    offered = _float(offered_kbps)
    allowed = _float(meter_kbps)
    if offered <= 0:
        return 0.0
    if allowed <= 0:
        return 1.0
    return max(0.0, min(1.0, 1.0 - (allowed / offered)))


def attacker_delivery_ratio(accepted_requests: Any, failed_requests: Any) -> Optional[float]:
    """``accepted / (accepted + failed)`` -- the first attacker-side metric.

    Returns ``None`` when the ability reported nothing, so a missing value is
    never confused with a genuine zero.
    """
    accepted = _float(accepted_requests, default=float("nan"))
    failed = _float(failed_requests, default=float("nan"))
    if accepted != accepted or failed != failed:  # NaN check
        return None
    total = accepted + failed
    if total <= 0:
        return None
    return max(0.0, min(1.0, accepted / total))


__all__ = [
    "MeterSample",
    "MeterStatsStore",
    "attacker_delivery_ratio",
    "drop_ratio",
    "expected_drop_ratio",
    "normalise_meter_stats",
]
