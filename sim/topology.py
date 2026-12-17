"""Edge-cloud topology and the lateral-spread indicator xi (old paper Eq. xi_total)."""

from __future__ import annotations

import random
from typing import Iterable

SENSORS = [f"sen{i}" for i in range(1, 11)]
GATEWAYS = ["edge1_gw", "edge2_gw", "edge3_gw"]
WORKERS = [f"edge{g}_vm_s{i}" for g, i in [(1, 1), (1, 2), (1, 3), (2, 4), (2, 5), (2, 6), (3, 6), (3, 7), (3, 8), (3, 9), (2, 10)]]
CLOUD = ["cloud_db", "cloud_policy", "cloud_logger", "cloud_metrics", "cloud_object"]
NODES = SENSORS + GATEWAYS + WORKERS + CLOUD


def _edges() -> set[tuple[str, str]]:
    edges: set[tuple[str, str]] = set()
    for index, sensor in enumerate(SENSORS):
        gateway = GATEWAYS[[0, 0, 0, 1, 1, 2, 2, 0, 1, 2][index]]
        edges.add((sensor, gateway))
    edges.add(("sen6", "edge2_gw"))  # dual-homed sensor
    for worker in WORKERS:
        edges.add((f"edge{worker[4]}_gw", worker))
        edges.add((worker, "cloud_policy"))
        edges.add((worker, "cloud_db"))
    for a in CLOUD:
        for b in CLOUD:
            if a < b:
                edges.add((a, b))
    edges.add(("edge2_vm_s4", "edge2_vm_s5"))  # east-west sidecar edges
    edges.add(("edge2_vm_s5", "edge2_vm_s6"))
    return edges


EDGES = _edges()


def lateral_spread(
    foothold: Iterable[str],
    rng: random.Random,
    removed_nodes: Iterable[str] = (),
    reachability_scale: float = 1.0,
    gamma: float = 0.6,
    z_max: int = 3,
    availability: float = 0.92,
) -> float:
    """xi_total = sum_z gamma^z * |nodes first reachable at hop z| / Z over active edges.

    Node availability b_i(t) ~ Bernoulli(availability); a defense removes nodes
    (isolation) or scales reachability (moving target, segmentation).
    """
    removed = set(removed_nodes)
    active = {node for node in NODES if node not in removed and rng.random() < availability}
    adjacency: dict[str, set[str]] = {node: set() for node in NODES}
    for a, b in EDGES:
        if a in active and b in active and rng.random() < reachability_scale:
            adjacency[a].add(b)
            adjacency[b].add(a)
    frontier = {node for node in foothold if node in active}
    seen = set(frontier)
    total = 0.0
    for hop in range(1, z_max + 1):
        nxt = {neighbor for node in frontier for neighbor in adjacency[node]} - seen
        total += (gamma ** hop) * len(nxt) / len(NODES) * 10.0
        seen |= nxt
        frontier = nxt
    return total
