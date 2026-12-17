"""Meter statistics: the evidence that rate limiting physically bit."""

from __future__ import annotations

import pytest

from environment.sdn.meter_stats import (
    MeterStatsStore,
    attacker_delivery_ratio,
    drop_ratio,
    expected_drop_ratio,
    normalise_meter_stats,
)


class FakeBandStats:
    def __init__(self, packets: int, byte_count: int) -> None:
        self.packet_band_count = packets
        self.byte_band_count = byte_count


class FakeMeterStats:
    """Shaped like ``ryu.ofproto.ofproto_v1_3_parser.OFPMeterStats``."""

    def __init__(self, meter_id: int, packets: int, byte_count: int, dropped: int) -> None:
        self.meter_id = meter_id
        self.flow_count = 1
        self.packet_in_count = packets
        self.byte_in_count = byte_count
        self.duration_sec = 12
        self.duration_nsec = 0
        self.band_stats = [FakeBandStats(dropped, dropped * 300)]


def test_normalise_accepts_ryu_objects_and_plain_dicts():
    from_object = normalise_meter_stats(FakeMeterStats(7, 100, 30000, 40))
    from_dict = normalise_meter_stats(
        {
            "meter_id": 7,
            "flow_count": 1,
            "packet_in_count": 100,
            "byte_in_count": 30000,
            "band_stats": [{"packet_band_count": 40, "byte_band_count": 12000}],
        }
    )
    assert from_object["dropped_packets"] == from_dict["dropped_packets"] == 40
    assert from_object["meter_id"] == from_dict["meter_id"] == 7


def test_counts_are_summed_across_switches():
    store = MeterStatsStore()
    store.register_meter(42, kbps=128, target="sen4", action_id="rate_limit:sen4:abc")
    store.ingest(
        [
            FakeMeterStats(42, 600, 180000, 420),
            FakeMeterStats(42, 400, 120000, 280),
        ],
        observed_at=1.0,
    )
    sample = store.latest(42)
    assert sample is not None
    assert sample.packet_in_count == 1000
    assert sample.dropped_packets == 700
    assert sample.packet_drop_ratio == pytest.approx(0.7)
    assert sample.target == "sen4" and sample.kbps == 128


def test_counters_never_go_backwards_when_a_switch_reconnects():
    store = MeterStatsStore()
    store.register_meter(42, kbps=128)
    store.ingest([FakeMeterStats(42, 1000, 300000, 700)], observed_at=1.0)
    store.ingest([FakeMeterStats(42, 5, 1500, 2)], observed_at=2.0)  # switch reset
    assert store.latest(42).dropped_packets == 700


def test_baseline_makes_drops_attributable_to_one_stage():
    store = MeterStatsStore()
    store.register_meter(42, kbps=128)
    store.ingest([FakeMeterStats(42, 1000, 300000, 700)], observed_at=1.0)
    store.mark_baseline()
    store.ingest([FakeMeterStats(42, 3000, 900000, 2300)], observed_at=2.0)

    delta = store.delta(42)
    assert delta["packet_in_count"] == 2000
    assert delta["dropped_packets"] == 1600
    assert delta["packet_drop_ratio"] == pytest.approx(0.8)


def test_unknown_meter_reports_zeros_rather_than_raising():
    store = MeterStatsStore()
    assert store.latest(999) is None
    assert store.delta(999)["dropped_packets"] == 0
    assert store.snapshot()["totals"]["packet_drop_ratio"] == 0.0


def test_metric_lines_carry_the_meter_setting_as_a_label():
    store = MeterStatsStore()
    store.register_meter(42, kbps=64, target="sen4")
    store.ingest([FakeMeterStats(42, 1000, 300000, 900)], observed_at=1.0)
    lines = {(name, tuple(sorted(labels.items()))): value for name, value, labels in store.metric_lines()}
    key = ("ryu_controller_meter_dropped_packets_total", (("kbps", "64"), ("meter_id", "42"), ("target", "sen4")))
    assert lines[key] == 900
    assert lines[("ryu_controller_meter_drop_ratio_overall", ())] == pytest.approx(0.9)


def test_forget_meter_clears_state_when_the_policy_is_released():
    store = MeterStatsStore()
    store.register_meter(42, kbps=128)
    store.ingest([FakeMeterStats(42, 10, 3000, 5)], observed_at=1.0)
    store.forget_meter(42)
    assert store.latest(42) is None
    assert store.known_meters() == ()


def test_expected_drop_ratio_reproduces_the_design_arithmetic():
    """~480 kbit/s of attack against a 128 kbps meter should shed about 73 %."""
    assert expected_drop_ratio(480, 128) == pytest.approx(0.7333, abs=0.001)
    assert expected_drop_ratio(20, 128) == 0.0, "the old 20 kbit/s attack never bit"
    assert expected_drop_ratio(480, 0) == 1.0
    assert expected_drop_ratio(0, 128) == 0.0


def test_drop_ratio_is_bounded():
    assert drop_ratio(0, 5) == 0.0
    assert drop_ratio(10, 50) == 1.0
    assert drop_ratio(10, 5) == pytest.approx(0.5)


def test_attacker_delivery_ratio_distinguishes_missing_from_zero():
    assert attacker_delivery_ratio(540, 1460) == pytest.approx(0.27)
    assert attacker_delivery_ratio(0, 2000) == 0.0
    assert attacker_delivery_ratio(None, None) is None
    assert attacker_delivery_ratio(0, 0) is None
