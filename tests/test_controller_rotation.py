"""Controller-level behaviour of the MTD extensions.

Uses ``tests/_ryu_stub.py`` to import ``controller_app`` without Ryu installed.
The rotation *policy* is asserted in ``test_address_rotation.py``; here we check
that the policy is turned into the right OpenFlow messages, on the right
switches, and that the REST surface reports it.
"""

from __future__ import annotations

import pytest

import _ryu_stub as stub

stub.install()

from environment.sdn.address_rotation import ARP_REQUEST, ETH_TYPE_ARP, ETH_TYPE_IP  # noqa: E402


ALL_SWITCHES = ("s_edge1", "s_edge2", "s_edge3", "s_core", "s_cloud")


@pytest.fixture()
def app():
    controller = stub.make_controller()
    # Pretend ARP discovery already ran, so the controller can pin eth_dst and
    # answer proxy ARP.
    controller.host_locations["10.0.2.1"] = {
        "dpid": 2,
        "port": 1,
        "mac": "aa:bb:cc:00:00:01",
        "node": "edge2_gw",
    }
    controller.host_locations["10.0.2.14"] = {
        "dpid": 2,
        "port": 2,
        "mac": "aa:bb:cc:00:00:14",
        "node": "sen4",
    }
    return controller


def matches(datapath):
    return [dict(message.fields["match"]) for message in datapath.flow_mods()]


def test_rotate_address_installs_translation_locally_and_proxy_arp_everywhere(app):
    payload, status = app.apply_defense_action(
        {"action": "rotate_address", "target": "edge2_gw", "ttl_seconds": 30, "grace_seconds": 5}
    )
    assert status == 202
    assert payload["status"] == "installed"
    virtual_ip = payload["virtual_ips"][0]
    assert virtual_ip != "10.0.2.1"
    assert virtual_ip.startswith("10.0.2."), "the virtual IP stays inside the node's own /24"

    target_switch = stub.datapath_for(app, "s_edge2")
    target_matches = matches(target_switch)
    assert {"eth_type": ETH_TYPE_IP, "ipv4_dst": virtual_ip} in target_matches
    assert {"eth_type": ETH_TYPE_IP, "ipv4_src": "10.0.2.1"} in target_matches
    assert {"eth_type": ETH_TYPE_ARP, "arp_spa": "10.0.2.1"} in target_matches

    # every other switch gets proxy ARP only -- translating mid-path would drop
    # the packet at the next hop
    for name in ALL_SWITCHES:
        if name == "s_edge2":
            continue
        other = matches(stub.datapath_for(app, name))
        assert other == [
            {"eth_type": ETH_TYPE_ARP, "arp_op": ARP_REQUEST, "arp_tpa": virtual_ip}
        ]

    assert payload["flow_rules_installed"] == 9  # 5 local + 4 remote proxy ARP


def test_translation_rewrites_the_destination_and_leaves_the_policy_table(app):
    payload, _status = app.apply_defense_action(
        {"action": "rotate_address", "target": "edge2_gw"}
    )
    virtual_ip = payload["virtual_ips"][0]
    target_switch = stub.datapath_for(app, "s_edge2")

    ingress = next(
        message
        for message in target_switch.flow_mods()
        if message.fields["match"] == {"eth_type": ETH_TYPE_IP, "ipv4_dst": virtual_ip}
    )
    instructions = ingress.fields["instructions"]
    set_fields = [
        action
        for instruction in instructions
        if instruction.kind == "OFPInstructionActions"
        for action in instruction.fields["actions"]
        if action.kind == "OFPActionSetField"
    ]
    assert {"ipv4_dst": "10.0.2.1"} in [action.fields for action in set_fields]
    assert {"eth_dst": "aa:bb:cc:00:00:01"} in [action.fields for action in set_fields]
    # Going to the forwarding table is what keeps the dark-real-IP drop rule from
    # eating the packet we just rewrote.
    assert any(item.kind == "OFPInstructionGotoTable" for item in instructions)


def test_drop_rules_carry_no_instructions(app):
    app.apply_defense_action(
        {"action": "rotate_address", "target": "edge2_gw", "grace_seconds": 5}
    )
    stub.clear_all(app)
    rotation = app.rotation.rotations[("edge2_gw", "10.0.2.1")]
    assert rotation.dark_installed is False, "the grace window must delay the dark rule"
    for plan in app.rotation.tick(now=rotation.dark_at + 1):
        app._install_rotation_plan(plan)

    core = stub.datapath_for(app, "s_core")
    dark = next(
        message
        for message in core.flow_mods()
        if message.fields["match"] == {"eth_type": ETH_TYPE_IP, "ipv4_dst": "10.0.2.1"}
    )
    assert dark.fields["instructions"] == [], "an empty instruction list is an OpenFlow drop"


def test_rotation_refuses_the_experiments_own_observation_plane(app):
    for node in ("cloud_logger", "cloud_metrics", "cloud_policy"):
        payload, status = app.apply_defense_action({"action": "rotate_address", "target": node})
        assert status == 409
        assert payload["status"] == "refused"
        assert node not in app.rotation.active_nodes()


def test_rotation_rejects_an_unknown_target(app):
    payload, status = app.apply_defense_action({"action": "rotate_address", "target": "nope"})
    assert status == 404
    assert "unknown target" in payload["error"]


def test_containment_still_lands_on_a_rotating_node(app):
    payload, _status = app.apply_defense_action({"action": "rotate_address", "target": "edge2_gw"})
    virtual_ip = payload["virtual_ips"][0]
    stub.clear_all(app)

    quarantine, status = app.apply_defense_action(
        {"action": "quarantine_sensor", "target": "edge2_gw"}
    )
    assert status == 202
    # A rotating node must not dodge its own containment rule.
    assert set(quarantine["target_ips"]) == {"10.0.2.1", virtual_ip}
    core_matches = matches(stub.datapath_for(app, "s_core"))
    assert {"eth_type": ETH_TYPE_IP, "ipv4_dst": virtual_ip} in core_matches


def test_clear_rotation_restores_the_real_address(app):
    app.apply_defense_action({"action": "rotate_address", "target": "edge2_gw"})
    assert app.rotation.is_rotating("edge2_gw")
    stub.clear_all(app)

    payload, status = app.apply_defense_action(
        {"action": "clear_rotation", "target": "edge2_gw"}
    )
    assert status == 202
    assert payload["status"] == "cleared"
    assert payload["flow_delete_commands"] > 0
    assert app.rotation.is_rotating("edge2_gw") is False
    assert app.rotation.address_book()["map"]["real_to_virtual"] == {}

    deletes = [
        message
        for message in stub.datapath_for(app, "s_edge2").flow_mods()
        if message.fields.get("command") == stub.FakeOFProto.OFPFC_DELETE
    ]
    assert deletes, "rotation rules must be withdrawn by cookie"


def test_clear_all_policies_also_stops_rotation(app):
    app.apply_defense_action({"action": "rotate_address", "target": "edge2_gw"})
    app.apply_defense_action({"action": "rate_limit", "target": "sen4", "kbps": 128})
    payload, status = app._clear_all_policies()
    assert status == 202
    assert app.rotation.active_nodes() == ()
    assert app.active_actions == {}
    assert payload["flow_delete_commands"] > 0


def test_proxy_arp_answers_for_the_virtual_address(app):
    payload, _status = app.apply_defense_action({"action": "rotate_address", "target": "edge2_gw"})
    virtual_ip = payload["virtual_ips"][0]
    datapath = stub.datapath_for(app, "s_edge2")
    datapath.clear()

    from ryu.lib.packet import arp as arp_module

    request = arp_module.arp(
        opcode=ARP_REQUEST,
        src_mac="aa:bb:cc:00:00:14",
        src_ip="10.0.2.14",
        dst_mac="00:00:00:00:00:00",
        dst_ip=virtual_ip,
    )
    ethernet_header = type("Eth", (), {"src": "aa:bb:cc:00:00:14"})()

    assert app._proxy_arp_reply(datapath, 2, request, ethernet_header, virtual_ip) is True
    packet_outs = [message for message in datapath.sent if message.kind == "OFPPacketOut"]
    assert len(packet_outs) == 1
    assert packet_outs[0].fields["actions"][0].fields["port"] == 2


def test_proxy_arp_defers_when_the_real_mac_is_not_learned_yet(app):
    payload, _status = app.apply_defense_action({"action": "rotate_address", "target": "edge2_vm_s4"})
    virtual_ip = payload["virtual_ips"][0]
    datapath = stub.datapath_for(app, "s_edge2")
    datapath.clear()

    from ryu.lib.packet import arp as arp_module

    request = arp_module.arp(opcode=ARP_REQUEST, src_mac="x", src_ip="10.0.2.14", dst_ip=virtual_ip)
    ethernet_header = type("Eth", (), {"src": "x"})()
    # Better to stay silent and let the client retry than to answer with a MAC
    # the switches cannot forward to.
    assert app._proxy_arp_reply(datapath, 2, request, ethernet_header, virtual_ip) is False
    assert [m for m in datapath.sent if m.kind == "OFPPacketOut"] == []


def test_meter_statistics_are_registered_and_reported(app):
    payload, _status = app.apply_defense_action(
        {"action": "rate_limit", "target": "sen4", "kbps": 128, "burst_size": 128}
    )
    meter_id = payload["meter_id"]
    assert meter_id in app.meter_stats.known_meters()

    class Band:
        packet_band_count = 1460
        byte_band_count = 438000

    class Stats:
        def __init__(self) -> None:
            self.meter_id = meter_id
            self.flow_count = 1
            self.packet_in_count = 2000
            self.byte_in_count = 600000
            self.duration_sec = 10
            self.duration_nsec = 0
            self.band_stats = [Band()]

    app.meter_stats_reply_handler(type("Ev", (), {"msg": type("Msg", (), {"body": [Stats()]})()})())

    snapshot = app.meter_stats.snapshot()
    assert snapshot["meters"][str(meter_id)]["dropped_packets"] == 1460
    assert snapshot["meters"][str(meter_id)]["packet_drop_ratio"] == pytest.approx(0.73)

    metrics = "\n".join(app.controller_metric_lines())
    assert "ryu_controller_meter_dropped_packets_total" in metrics
    assert "ryu_controller_meter_drop_ratio" in metrics


def test_flow_stats_reply_feeds_the_stale_probe_counters(app):
    app.apply_defense_action(
        {"action": "rotate_address", "target": "edge2_gw", "grace_seconds": 5}
    )
    rotation = app.rotation.rotations[("edge2_gw", "10.0.2.1")]
    for plan in app.rotation.tick(now=rotation.dark_at + 1):
        app._install_rotation_plan(plan)

    from environment.sdn.address_rotation import ROLE_DARK_REAL_IP

    cookie = next(
        cookie for cookie, info in app.rotation.cookies.items() if info.role == ROLE_DARK_REAL_IP
    )
    stat = type("Stat", (), {"cookie": cookie, "packet_count": 77, "byte_count": 7700})()
    app.flow_stats_reply_handler(type("Ev", (), {"msg": type("Msg", (), {"body": [stat]})()})())

    summary = app.rotation.stale_probe_summary()
    assert summary["dark_real_ip_probe_packets"] == 77
    metrics = "\n".join(app.controller_metric_lines())
    assert 'ryu_controller_stale_probe_packets{kind="dark_real_ip"} 77' in metrics


def test_harden_node_records_an_overlay_without_touching_the_data_plane(app):
    stub.clear_all(app)
    payload, status = app.apply_defense_action(
        {
            "action": "harden_node",
            "target": "edge2_vm_s4",
            "attack_cost_multiplier": 3.0,
            "vulnerability_id": "CVE-2021-44228",
        }
    )
    assert status == 202
    assert payload["flow_rules_installed"] == 0
    assert all(datapath.flow_mods() == [] for datapath in app.datapaths.values())
    assert app.hardened_nodes["edge2_vm_s4"]["attack_cost_multiplier"] == 3.0

    payload, status = app.apply_defense_action(
        {"action": "release_hardening", "target": "edge2_vm_s4"}
    )
    assert status == 202
    assert app.hardened_nodes == {}


def test_status_exposes_the_directory_meters_and_hardening(app):
    app.apply_defense_action({"action": "rotate_address", "target": "edge2_gw"})
    app.apply_defense_action({"action": "harden_node", "target": "edge2_vm_s4"})
    status = app.controller_status()

    assert status["address_directory"]["map"]["real_to_virtual"]["10.0.2.1"]
    assert status["address_rotation"]["rotations_total"] == 1
    assert status["address_rotation"]["pool"]["pool_sizes"]["edge2"] == 247
    assert "edge2_vm_s4" in status["hardened_nodes"]
    assert "meter_stats" in status


def test_action_aliases_cover_the_registry_names(app):
    payload, status = app.apply_defense_action({"action": "ip_hop", "target": "edge2_gw"})
    assert status == 202 and payload["action"] == "rotate_address"
    payload, status = app.apply_defense_action(
        {"action": "rate_limit_flow", "target": "sen4", "kbps": 64}
    )
    assert status == 202 and payload["action"] == "rate_limit"
