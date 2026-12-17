"""Address-pool invariants for virtual-IP rotation."""

from __future__ import annotations

from ipaddress import ip_address, ip_network

import pytest

from environment.network.ip_pool import (
    AddressPoolError,
    DEFAULT_EXCLUDED_NODES,
    IPPool,
    default_pool,
    describe_pools,
    excluded_nodes,
    statically_reserved,
    subnet_for_ip,
)
from environment.network.network_model import NODE_INTERFACE_IPS, SUBNETS


EXPECTED_FREE = {"edge1": 247, "edge2": 247, "edge3": 243, "cloud": 249}


def test_free_space_matches_the_design_document():
    """These four numbers drive the attacker's rescan time in the paper."""
    assert default_pool().pool_sizes() == EXPECTED_FREE


def test_reserved_set_covers_every_real_interface_address():
    for domain, subnet in SUBNETS.items():
        network = ip_network(subnet)
        reserved = set(statically_reserved(subnet))
        assert str(network.network_address) in reserved
        assert str(network.broadcast_address) in reserved
        for interfaces in NODE_INTERFACE_IPS.values():
            for _switch, cidr in interfaces:
                address = cidr.split("/", maxsplit=1)[0]
                if ip_address(address) in network:
                    assert address in reserved, f"{address} missing from {domain} reservations"


def test_allocation_never_collides_with_a_real_address():
    pool = default_pool()
    real = {
        cidr.split("/", maxsplit=1)[0]
        for interfaces in NODE_INTERFACE_IPS.values()
        for _switch, cidr in interfaces
    }
    for epoch in range(1, 60):
        lease = pool.allocate("edge2_gw", "10.0.2.1", epoch)
        assert lease.virtual_ip not in real
        assert lease.subnet == "10.0.2.0/24"
        assert lease.switch == "s_edge2"


def test_concurrent_rotations_do_not_share_an_address():
    pool = default_pool()
    seen = set()
    for epoch in range(1, 12):
        for node_id, real_ip in (
            ("edge2_gw", "10.0.2.1"),
            ("edge2_vm_s4", "10.0.2.24"),
            ("edge2_vm_s5", "10.0.2.25"),
        ):
            lease = pool.allocate(node_id, real_ip, epoch)
            seen.add((node_id, lease.virtual_ip))
        live = [lease.virtual_ip for lease in pool.leases()]
        assert len(live) == len(set(live)), "two nodes were leased the same virtual IP"


def test_allocation_is_deterministic_for_the_same_seed():
    first = [IPPool(seed="fixed").allocate("edge2_gw", "10.0.2.1", epoch).virtual_ip for epoch in range(1, 6)]
    second = [IPPool(seed="fixed").allocate("edge2_gw", "10.0.2.1", epoch).virtual_ip for epoch in range(1, 6)]
    assert first == second
    other = [IPPool(seed="other").allocate("edge2_gw", "10.0.2.1", epoch).virtual_ip for epoch in range(1, 6)]
    assert other != first


def test_avoid_list_keeps_decoys_out_of_circulation():
    pool = default_pool()
    first = pool.allocate("edge2_gw", "10.0.2.1", 1)
    second = pool.allocate("edge2_gw", "10.0.2.1", 2, avoid=[first.virtual_ip])
    third = pool.allocate("edge2_gw", "10.0.2.1", 3, avoid=[first.virtual_ip, second.virtual_ip])
    assert len({first.virtual_ip, second.virtual_ip, third.virtual_ip}) == 3


def test_evidence_channel_nodes_are_never_rotated():
    pool = default_pool()
    assert "cloud_logger" in DEFAULT_EXCLUDED_NODES
    for node_id in DEFAULT_EXCLUDED_NODES:
        with pytest.raises(AddressPoolError):
            pool.allocate(node_id, "10.0.10.14", 1)


def test_exclusion_list_can_be_overridden_by_environment():
    assert excluded_nodes({"ROTATION_EXCLUDED_NODES": "cloud_logger,edge3_gw"}) == (
        "cloud_logger",
        "edge3_gw",
    )
    assert excluded_nodes({"ROTATION_EXCLUDED_NODES": "  "}) == DEFAULT_EXCLUDED_NODES


def test_release_returns_the_address_to_the_pool():
    pool = default_pool()
    lease = pool.allocate("edge2_gw", "10.0.2.1", 1)
    assert lease.virtual_ip in pool.leased_in("10.0.2.0/24")
    pool.release("edge2_gw")
    assert lease.virtual_ip not in pool.leased_in("10.0.2.0/24")
    assert pool.lease_for("edge2_gw") is None


def test_rescan_time_matches_the_published_trade_off():
    """T = 30 s defeats a 1 probe/s sweep and loses to a 20 probe/s sweep."""
    pool = default_pool()
    assert pool.rescan_seconds("10.0.2.0/24", 20) == pytest.approx(6.175, abs=0.01)
    assert pool.rescan_seconds("10.0.2.0/24", 1) == pytest.approx(123.5, abs=0.1)
    assert pool.rotation_defeats_rescan("10.0.2.0/24", 30, 1) is True
    assert pool.rotation_defeats_rescan("10.0.2.0/24", 30, 20) is False
    assert pool.rescan_seconds("10.0.2.0/24", 0) == float("inf")


def test_subnet_lookup_rejects_addresses_outside_the_lab():
    assert subnet_for_ip("10.0.2.99") == "10.0.2.0/24"
    assert subnet_for_ip("172.17.0.1") == ""
    assert subnet_for_ip("not-an-ip") == ""


def test_describe_pools_is_report_ready():
    rows = {row["domain"]: row for row in describe_pools()}
    assert set(rows) == set(SUBNETS)
    assert rows["edge2"]["free_addresses"] == 247
    assert rows["edge2"]["gateway"] == "10.0.2.1"
