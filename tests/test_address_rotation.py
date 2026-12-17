"""Rotation policy: rule families, epochs, decoys and stale-probe accounting."""

from __future__ import annotations

import pytest

from environment.network.ip_pool import AddressPoolError, IPPool
from environment.sdn.address_rotation import (
    ARP_REPLY,
    ARP_REQUEST,
    ETH_TYPE_ARP,
    ETH_TYPE_IP,
    FORWARDING_TABLE,
    ROLE_ARP_PROXY,
    ROLE_ARP_SPA_TRANSLATE,
    ROLE_ARP_TPA_TRANSLATE,
    ROLE_DARK_REAL_ARP,
    ROLE_DARK_REAL_IP,
    ROLE_DECOY_ARP,
    ROLE_DECOY_VIP,
    ROLE_REAL_SRC_TRANSLATE,
    ROLE_VIP_DST_TRANSLATE,
    SCOPE_ALL_SWITCHES,
    SCOPE_TARGET_SWITCH,
    RotationController,
)


def make_controller() -> RotationController:
    return RotationController(pool=IPPool(seed="test-rotation"))


def roles(specs) -> list[str]:
    return [spec.role for spec in specs]


def test_start_installs_the_translation_rule_families():
    controller = make_controller()
    (plan,) = controller.start(
        "edge2_gw",
        ttl_seconds=30,
        grace_seconds=5,
        now=100.0,
        target_macs={"10.0.2.1": "aa:bb:cc:00:00:01"},
    )

    assert plan.epoch == 1
    assert plan.real_ip == "10.0.2.1"
    assert plan.switch == "s_edge2"
    assert roles(plan.adds) == [
        ROLE_VIP_DST_TRANSLATE,
        ROLE_REAL_SRC_TRANSLATE,
        ROLE_ARP_SPA_TRANSLATE,
        ROLE_ARP_PROXY,
        ROLE_ARP_TPA_TRANSLATE,
    ]
    assert plan.deletes == ()

    by_role = {spec.role: spec for spec in plan.adds}

    ingress = by_role[ROLE_VIP_DST_TRANSLATE]
    assert ingress.scope == SCOPE_TARGET_SWITCH and ingress.switch == "s_edge2"
    assert ingress.match == {"eth_type": ETH_TYPE_IP, "ipv4_dst": plan.virtual_ip}
    assert ("ipv4_dst", "10.0.2.1") in ingress.set_fields
    assert ("eth_dst", "aa:bb:cc:00:00:01") in ingress.set_fields
    # Ending in the forwarding table is what stops the drop rules from eating
    # the packet we just rewrote.
    assert ingress.goto_table == FORWARDING_TABLE

    egress = by_role[ROLE_REAL_SRC_TRANSLATE]
    assert egress.match == {"eth_type": ETH_TYPE_IP, "ipv4_src": "10.0.2.1"}
    assert egress.set_fields == (("ipv4_src", plan.virtual_ip),)
    assert egress.goto_table == FORWARDING_TABLE

    arp_spa = by_role[ROLE_ARP_SPA_TRANSLATE]
    assert arp_spa.match == {"eth_type": ETH_TYPE_ARP, "arp_spa": "10.0.2.1"}

    # Only ARP requests are proxied; a reply addressed to the virtual IP is the
    # peer answering the target's own request and must be delivered, not eaten.
    proxy = by_role[ROLE_ARP_PROXY]
    assert proxy.scope == SCOPE_ALL_SWITCHES and proxy.output_controller is True
    assert proxy.match == {
        "eth_type": ETH_TYPE_ARP,
        "arp_op": ARP_REQUEST,
        "arp_tpa": plan.virtual_ip,
    }
    assert proxy.priority > ingress.priority, "proxy ARP must win over translation"

    arp_reply = by_role[ROLE_ARP_TPA_TRANSLATE]
    assert arp_reply.scope == SCOPE_TARGET_SWITCH
    assert arp_reply.match == {
        "eth_type": ETH_TYPE_ARP,
        "arp_op": ARP_REPLY,
        "arp_tpa": plan.virtual_ip,
    }
    assert arp_reply.set_fields == (("arp_tpa", "10.0.2.1"),)
    assert arp_reply.goto_table == FORWARDING_TABLE


def test_translation_rules_live_only_on_the_targets_own_switch():
    controller = make_controller()
    (plan,) = controller.start("edge2_gw", now=0.0)
    for spec in plan.adds:
        if spec.role in (
            ROLE_VIP_DST_TRANSLATE,
            ROLE_REAL_SRC_TRANSLATE,
            ROLE_ARP_SPA_TRANSLATE,
            ROLE_ARP_TPA_TRANSLATE,
        ):
            assert spec.scope == SCOPE_TARGET_SWITCH
        else:
            assert spec.scope == SCOPE_ALL_SWITCHES


def test_real_address_goes_dark_only_after_the_grace_window():
    controller = make_controller()
    controller.start("edge2_gw", ttl_seconds=30, grace_seconds=5, now=0.0)

    assert controller.tick(now=3.0) == [], "grace window must keep the real IP alive"

    (plan,) = controller.tick(now=6.0)
    assert plan.reason == "grace_expired_real_ip_dark"
    assert roles(plan.adds) == [ROLE_DARK_REAL_IP, ROLE_DARK_REAL_ARP]
    dark_ip, dark_arp = plan.adds
    assert dark_ip.match == {"eth_type": ETH_TYPE_IP, "ipv4_dst": "10.0.2.1"}
    assert dark_arp.match == {"eth_type": ETH_TYPE_ARP, "arp_tpa": "10.0.2.1"}
    assert dark_ip.drop is True and dark_arp.drop is True

    assert controller.tick(now=7.0) == [], "the dark rule must be installed once"


def test_hide_real_ip_false_is_a_valid_ablation():
    controller = make_controller()
    controller.start("edge2_gw", ttl_seconds=30, grace_seconds=0, hide_real_ip=False, now=0.0)
    plans = controller.tick(now=100.0)
    installed = [spec.role for plan in plans for spec in plan.adds]
    assert ROLE_DARK_REAL_IP not in installed


def test_ttl_expiry_rotates_and_turns_the_old_address_into_a_decoy():
    controller = make_controller()
    (first,) = controller.start("edge2_gw", ttl_seconds=30, grace_seconds=5, now=0.0)
    controller.tick(now=6.0)  # install the dark rule

    (second,) = controller.tick(now=31.0)
    assert second.reason == "ttl_expired"
    assert second.epoch == 2
    assert second.virtual_ip != first.virtual_ip
    assert second.previous_virtual_ip == first.virtual_ip

    added = roles(second.adds)
    assert added[:5] == [
        ROLE_VIP_DST_TRANSLATE,
        ROLE_REAL_SRC_TRANSLATE,
        ROLE_ARP_SPA_TRANSLATE,
        ROLE_ARP_PROXY,
        ROLE_ARP_TPA_TRANSLATE,
    ]
    assert added[5:] == [ROLE_DECOY_VIP, ROLE_DECOY_ARP]
    decoy = [spec for spec in second.adds if spec.role == ROLE_DECOY_VIP][0]
    assert decoy.address == first.virtual_ip and decoy.drop is True

    # the old translation rules must be withdrawn, or the previous address would
    # keep working and rotation would confuse nobody
    assert roles(second.deletes) == [
        ROLE_VIP_DST_TRANSLATE,
        ROLE_REAL_SRC_TRANSLATE,
        ROLE_ARP_SPA_TRANSLATE,
        ROLE_ARP_PROXY,
        ROLE_ARP_TPA_TRANSLATE,
    ]
    assert all(spec.address == first.virtual_ip for spec in second.deletes)


def test_decoy_window_expires_the_oldest_addresses():
    controller = make_controller()
    controller.start("edge2_gw", ttl_seconds=10, grace_seconds=0, decoy_window=2, now=0.0)
    seen = []
    now = 0.0
    for _ in range(5):
        now += 11.0
        for plan in controller.tick(now=now):
            if plan.reason == "ttl_expired":
                seen.append(plan)

    rotation = controller.rotations[("edge2_gw", "10.0.2.1")]
    assert len(rotation.decoys) <= 2
    assert any(plan.expired_decoys for plan in seen), "old decoys must be withdrawn"


def test_stop_withdraws_every_rule_and_frees_the_address():
    controller = make_controller()
    controller.start("edge2_gw", ttl_seconds=30, grace_seconds=0, now=0.0)
    controller.tick(now=1.0)
    controller.tick(now=31.0)

    (plan,) = controller.stop("edge2_gw")
    withdrawn = set(roles(plan.deletes))
    assert {ROLE_VIP_DST_TRANSLATE, ROLE_ARP_PROXY, ROLE_DARK_REAL_IP, ROLE_DECOY_VIP} <= withdrawn
    assert controller.is_rotating("edge2_gw") is False
    assert controller.pool.lease_for("edge2_gw") is None


def test_dual_homed_node_rotates_both_interfaces_independently():
    controller = make_controller()
    plans = controller.start("sen6", now=0.0)
    assert len(plans) == 2
    switches = {plan.switch for plan in plans}
    assert switches == {"s_edge2", "s_edge3"}
    assert plans[0].virtual_ip != plans[1].virtual_ip
    assert {plan.real_ip for plan in plans} == {"10.0.2.16", "10.0.3.16"}


def test_addresses_for_covers_real_and_virtual_so_containment_still_lands():
    controller = make_controller()
    (plan,) = controller.start("edge2_gw", now=0.0)
    assert set(controller.addresses_for("edge2_gw")) == {"10.0.2.1", plan.virtual_ip}
    assert controller.resolve(plan.virtual_ip) == "10.0.2.1"
    assert controller.resolve("10.0.2.14") == "10.0.2.14"


def test_stale_probe_counters_split_dark_real_ip_from_expired_virtual_ip():
    controller = make_controller()
    (first,) = controller.start("edge2_gw", ttl_seconds=10, grace_seconds=0, now=0.0)
    controller.tick(now=1.0)   # dark rules
    controller.tick(now=11.0)  # rotate, first vIP becomes a decoy

    cookies = {info.role: cookie for cookie, info in controller.cookies.items()}
    samples = [
        {"cookie": cookies[ROLE_DARK_REAL_IP], "packet_count": 30, "byte_count": 3000},
        {"cookie": cookies[ROLE_DECOY_VIP], "packet_count": 12, "byte_count": 1200},
        {"cookie": 0xDEAD, "packet_count": 999, "byte_count": 999},  # unrelated rule
    ]
    summary = controller.record_flow_stats(samples)

    assert summary["dark_real_ip_probe_packets"] == 30
    assert summary["expired_virtual_ip_probe_packets"] == 12
    assert summary["stale_probe_packets_total"] == 42
    assert summary["by_node"]["edge2_gw"] == 42

    # counters are monotonic per switch: a lower reading must not go backwards
    again = controller.record_flow_stats(
        [{"cookie": cookies[ROLE_DARK_REAL_IP], "packet_count": 5, "byte_count": 500}]
    )
    assert again["dark_real_ip_probe_packets"] == 30


def test_address_book_is_what_the_services_resolve_through():
    controller = make_controller()
    (plan,) = controller.start("edge2_gw", ttl_seconds=30, now=0.0)
    book = controller.address_book(now=5.0)
    assert book["map"]["real_to_virtual"] == {"10.0.2.1": plan.virtual_ip}
    assert book["map"]["virtual_to_real"] == {plan.virtual_ip: "10.0.2.1"}
    interface = book["addresses"]["edge2_gw"]["interfaces"][0]
    assert interface["epoch"] == 1
    assert interface["seconds_until_rotation"] == pytest.approx(25.0)


def test_metric_lines_expose_rotation_and_stale_probe_evidence():
    controller = make_controller()
    controller.start("edge2_gw", now=0.0)
    names = {name for name, _value, _labels in controller.metric_lines()}
    assert "ryu_controller_address_rotations_total" in names
    assert "ryu_controller_stale_probe_packets_total" in names
    assert "ryu_controller_rotation_epoch" in names


def test_rotating_an_unknown_node_is_refused():
    controller = make_controller()
    with pytest.raises(AddressPoolError):
        controller.start("no_such_node")
    with pytest.raises(AddressPoolError):
        controller.rotate("edge2_gw")


def test_two_same_subnet_nodes_never_share_an_active_vip_and_a_live_decoy():
    """Regression: a decoy is an all-switches drop, so one node's active vIP
    colliding with another node's decoy would black-hole cross-switch traffic
    and miscount legitimate drops as stale probes. D10 (edge2_gw) and D11
    (edge2_vm_s4) rotate the same /24, so this is reachable in shipped runs."""
    controller = make_controller()
    controller.start("edge2_gw", ttl_seconds=10, grace_seconds=0, decoy_window=4, now=0.0)
    controller.start("edge2_vm_s4", ttl_seconds=10, grace_seconds=0, decoy_window=4, now=0.0)

    now = 0.0
    for _ in range(120):
        now += 11.0
        controller.tick(now=now)
        actives = {r.node_id: r.virtual_ip for r in controller.rotations.values()}
        for rotation in controller.rotations.values():
            decoys = {address for address, _epoch in rotation.decoys}
            for other_id, other_vip in actives.items():
                if other_id != rotation.node_id:
                    assert other_vip not in decoys, (
                        f"{other_id}'s active vIP {other_vip} collides with "
                        f"{rotation.node_id}'s live decoy"
                    )
