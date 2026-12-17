"""Address pool for MTD virtual-IP rotation (IP shuffling / IP hopping).

The physical topology never changes: every container keeps the real interface
address it was built with in :mod:`environment.network.network_model`.  What
rotates is a *virtual* address (vIP) drawn from the free space of the node's own
/24, which the SDN controller translates back to the real address at the last
hop.  This module owns the address space bookkeeping only -- it has no Ryu, no
OpenFlow and no network dependency, so it is fully unit-testable.

Reserved addresses (never handed out as a vIP):

* the network address (``.0``) and the broadcast address (``.255``);
* every real interface address in ``NODE_INTERFACE_IPS`` -- which already
  covers the three edge domain gateways, because ``edge{1,2,3}_gw`` genuinely
  occupy ``10.0.{1,2,3}.1``.  The cloud domain has no router container, so
  ``10.0.10.1`` is legitimately free space;
* every address currently leased to another rotating node.

With the default topology this leaves:

===========  ==========  =====
Domain       Subnet      Free
===========  ==========  =====
edge1        10.0.1.0/24   247
edge2        10.0.2.0/24   247
edge3        10.0.3.0/24   243
cloud        10.0.10.0/24  249
===========  ==========  =====

These are exactly the counts quoted in ``MTD_EXTENSIONS_DESIGN.md`` section 1.1.

Those counts are what drives the attacker's rescan time in the paper:
``tau ~= (addresses to scan) / (probe rate)``.
"""

from __future__ import annotations

import hashlib
import os
import threading
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network, ip_address, ip_network
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

try:  # package import
    from environment.network.network_model import (
        NODE_INTERFACE_IPS,
        SUBNETS,
        SUBNET_BY_SWITCH,
    )
except ImportError:  # pragma: no cover - script-mode fallback
    from network_model import (  # type: ignore[no-redef]
        NODE_INTERFACE_IPS,
        SUBNETS,
        SUBNET_BY_SWITCH,
    )


#: Nodes whose address must never rotate.  ``cloud_logger`` carries the
#: attack-evidence channel, ``cloud_metrics`` the telemetry sink and
#: ``cloud_policy`` the decision service; rotating any of them would cut the
#: experiment's own observation plane, not the attacker's reachability.
DEFAULT_EXCLUDED_NODES: Tuple[str, ...] = (
    "cloud_logger",
    "cloud_metrics",
    "cloud_policy",
)

#: Environment override, comma separated node ids.
EXCLUDED_NODES_ENV = "ROTATION_EXCLUDED_NODES"


def excluded_nodes(environ: Optional[Mapping[str, str]] = None) -> Tuple[str, ...]:
    """Return the node ids that must not be rotated."""
    environ = os.environ if environ is None else environ
    raw = str(environ.get(EXCLUDED_NODES_ENV, "") or "").strip()
    if not raw:
        return DEFAULT_EXCLUDED_NODES
    values = tuple(item.strip() for item in raw.split(",") if item.strip())
    return values or DEFAULT_EXCLUDED_NODES


def strip_prefix(cidr_address: str) -> str:
    return str(cidr_address).split("/", maxsplit=1)[0]


def subnet_for_ip(value: str) -> str:
    """Return the configured /24 that contains ``value`` (or ``""``)."""
    try:
        address = ip_address(str(value))
    except ValueError:
        return ""
    for subnet in SUBNETS.values():
        if address in ip_network(subnet):
            return subnet
    return ""


def domain_for_ip(value: str) -> str:
    """Return the domain name (``edge1`` .. ``cloud``) that owns ``value``."""
    subnet = subnet_for_ip(value)
    for domain, candidate in SUBNETS.items():
        if candidate == subnet:
            return domain
    return ""


def real_addresses() -> Dict[str, Tuple[str, ...]]:
    """node id -> tuple of real interface addresses (no prefix)."""
    return {
        node_id: tuple(strip_prefix(cidr) for _switch, cidr in interfaces)
        for node_id, interfaces in NODE_INTERFACE_IPS.items()
    }


def node_switch_for_ip(node_id: str, value: str) -> str:
    """Return the switch the given real interface of ``node_id`` attaches to."""
    for switch_name, cidr in NODE_INTERFACE_IPS.get(node_id, ()):  # type: ignore[union-attr]
        if strip_prefix(cidr) == str(value):
            return switch_name
    return ""


def gateway_addresses() -> Tuple[str, ...]:
    """The ``.1`` address of every managed subnet."""
    values = []
    for subnet in SUBNETS.values():
        network = ip_network(subnet)
        values.append(str(network.network_address + 1))
    return tuple(sorted(set(values)))


def statically_reserved(subnet: str) -> Tuple[str, ...]:
    """Addresses in ``subnet`` that can never be leased as a virtual IP.

    The edge domain gateways already appear in ``NODE_INTERFACE_IPS`` at
    ``10.0.{1,2,3}.1``, so they need no special case.  ``10.0.10.1`` is not
    reserved: the cloud domain has no router container and the switch forwards
    at L2, so that address is genuine free space.
    """
    network = ip_network(subnet)
    reserved = {str(network.network_address), str(network.broadcast_address)}
    for interfaces in NODE_INTERFACE_IPS.values():
        for _switch, cidr in interfaces:
            address = strip_prefix(cidr)
            if ip_address(address) in network:
                reserved.add(address)
    return tuple(sorted(reserved, key=lambda item: int(ip_address(item))))


@dataclass(frozen=True)
class Lease:
    """One virtual address currently held by a node."""

    node_id: str
    real_ip: str
    virtual_ip: str
    subnet: str
    switch: str
    epoch: int

    def as_dict(self) -> Dict[str, object]:
        return {
            "node_id": self.node_id,
            "real_ip": self.real_ip,
            "virtual_ip": self.virtual_ip,
            "subnet": self.subnet,
            "switch": self.switch,
            "epoch": self.epoch,
        }


class AddressPoolError(RuntimeError):
    """Raised when an address cannot be allocated."""


@dataclass
class IPPool:
    """Free-address pool for one or more managed subnets.

    Allocation is *deterministic* for a given ``(seed, node_id, real_ip,
    epoch)`` so that a run can be replayed exactly, but it still looks like an
    unpredictable jump from the attacker's point of view: consecutive epochs
    land in unrelated parts of the /24.

    The pool is thread-safe: the Ryu rotation timer and the REST handler both
    touch it.
    """

    seed: str = "llm-mtd-ip-hop"
    excluded: Tuple[str, ...] = field(default_factory=excluded_nodes)
    _leases: Dict[Tuple[str, str], Lease] = field(default_factory=dict, init=False, repr=False)
    _lock: threading.RLock = field(default_factory=threading.RLock, init=False, repr=False)
    _reserved_cache: Dict[str, Tuple[str, ...]] = field(
        default_factory=dict, init=False, repr=False
    )

    # ------------------------------------------------------------------ pool

    def reserved_for(self, subnet: str) -> Tuple[str, ...]:
        with self._lock:
            if subnet not in self._reserved_cache:
                self._reserved_cache[subnet] = statically_reserved(subnet)
            return self._reserved_cache[subnet]

    def leased_in(self, subnet: str) -> Tuple[str, ...]:
        with self._lock:
            return tuple(
                sorted(
                    (lease.virtual_ip for lease in self._leases.values() if lease.subnet == subnet),
                    key=lambda item: int(ip_address(item)),
                )
            )

    def free_addresses(self, subnet: str) -> Tuple[str, ...]:
        """Every address in ``subnet`` that could be leased right now."""
        network = ip_network(subnet)
        blocked = set(self.reserved_for(subnet)) | set(self.leased_in(subnet))
        return tuple(
            str(host) for host in network.hosts() if str(host) not in blocked
        )

    def pool_size(self, subnet: str) -> int:
        """Static free-space size, ignoring live leases.

        This is the number the attacker's rescan time is derived from, so it is
        deliberately independent of how many nodes happen to be rotating.
        """
        network = ip_network(subnet)
        return sum(1 for host in network.hosts() if str(host) not in set(self.reserved_for(subnet)))

    def pool_sizes(self) -> Dict[str, int]:
        return {domain: self.pool_size(subnet) for domain, subnet in SUBNETS.items()}

    # ------------------------------------------------------------ allocation

    def _offset(self, node_id: str, real_ip: str, epoch: int, attempt: int) -> int:
        digest = hashlib.sha256(
            f"{self.seed}|{node_id}|{real_ip}|{epoch}|{attempt}".encode("utf-8")
        ).digest()
        return int.from_bytes(digest[:8], "big")

    def allocate(
        self,
        node_id: str,
        real_ip: str,
        epoch: int,
        *,
        avoid: Iterable[str] = (),
    ) -> Lease:
        """Lease a virtual address for ``node_id``'s interface ``real_ip``.

        ``avoid`` lets a caller exclude the node's own recent decoy addresses so
        a rotation never reuses an address the attacker may still be probing.
        """
        if node_id in self.excluded:
            raise AddressPoolError(
                f"{node_id} is on the rotation exclusion list ({', '.join(self.excluded)})"
            )
        subnet = subnet_for_ip(real_ip)
        if not subnet:
            raise AddressPoolError(f"{real_ip} is outside every managed subnet")

        network = ip_network(subnet)
        avoid_set = {str(item) for item in avoid}
        with self._lock:
            blocked = set(self.reserved_for(subnet)) | avoid_set
            for key, lease in self._leases.items():
                if lease.subnet != subnet:
                    continue
                if key == (node_id, real_ip):
                    continue  # our own current lease is replaceable
                blocked.add(lease.virtual_ip)

            candidates = [str(host) for host in network.hosts() if str(host) not in blocked]
            if not candidates:
                raise AddressPoolError(
                    f"no free address left in {subnet} for {node_id} "
                    f"({len(blocked)} addresses blocked)"
                )

            chosen = ""
            for attempt in range(8):
                chosen = candidates[self._offset(node_id, real_ip, epoch, attempt) % len(candidates)]
                if chosen not in blocked:
                    break
            if not chosen:  # pragma: no cover - defensive
                chosen = candidates[0]

            lease = Lease(
                node_id=node_id,
                real_ip=str(real_ip),
                virtual_ip=chosen,
                subnet=subnet,
                switch=node_switch_for_ip(node_id, real_ip),
                epoch=int(epoch),
            )
            self._leases[(node_id, lease.real_ip)] = lease
            return lease

    def release(self, node_id: str, real_ip: Optional[str] = None) -> Tuple[Lease, ...]:
        """Drop the lease(s) held by ``node_id`` and return what was released."""
        with self._lock:
            keys = [
                key
                for key in self._leases
                if key[0] == node_id and (real_ip is None or key[1] == str(real_ip))
            ]
            return tuple(self._leases.pop(key) for key in keys)

    def release_all(self) -> Tuple[Lease, ...]:
        with self._lock:
            released = tuple(self._leases.values())
            self._leases.clear()
            return released

    def leases(self) -> Tuple[Lease, ...]:
        with self._lock:
            return tuple(sorted(self._leases.values(), key=lambda lease: (lease.node_id, lease.real_ip)))

    def lease_for(self, node_id: str, real_ip: Optional[str] = None) -> Optional[Lease]:
        with self._lock:
            if real_ip is not None:
                return self._leases.get((node_id, str(real_ip)))
            for key, lease in self._leases.items():
                if key[0] == node_id:
                    return lease
            return None

    def virtual_to_real(self) -> Dict[str, str]:
        with self._lock:
            return {lease.virtual_ip: lease.real_ip for lease in self._leases.values()}

    def real_to_virtual(self) -> Dict[str, str]:
        with self._lock:
            return {lease.real_ip: lease.virtual_ip for lease in self._leases.values()}

    # ---------------------------------------------------------------- rescan

    def rescan_seconds(self, subnet: str, probe_rate_per_second: float) -> float:
        """Expected time for a sweep at ``probe_rate_per_second`` to relocate a
        rotated service in ``subnet`` (half the free space on average)."""
        rate = float(probe_rate_per_second)
        if rate <= 0:
            return float("inf")
        return (self.pool_size(subnet) / 2.0) / rate

    def rotation_defeats_rescan(
        self,
        subnet: str,
        ttl_seconds: float,
        probe_rate_per_second: float,
    ) -> bool:
        """``True`` when the rotation interval ``T`` is shorter than the
        attacker's expected rescan time ``tau`` -- the classic MTD condition."""
        return float(ttl_seconds) < self.rescan_seconds(subnet, probe_rate_per_second)

    # ------------------------------------------------------------- reporting

    def snapshot(self) -> Dict[str, object]:
        return {
            "seed": self.seed,
            "excluded_nodes": list(self.excluded),
            "subnets": dict(SUBNETS),
            "pool_sizes": self.pool_sizes(),
            "leases": [lease.as_dict() for lease in self.leases()],
            "free_counts": {
                domain: len(self.free_addresses(subnet)) for domain, subnet in SUBNETS.items()
            },
        }


def default_pool(seed: str = "llm-mtd-ip-hop") -> IPPool:
    return IPPool(seed=seed, excluded=excluded_nodes())


def describe_pools(pool: Optional[IPPool] = None) -> List[Dict[str, object]]:
    """Human/table-friendly description of the address space, used by reports."""
    pool = pool or default_pool()
    rows: List[Dict[str, object]] = []
    for domain, subnet in sorted(SUBNETS.items()):
        network: IPv4Network = ip_network(subnet)
        reserved = pool.reserved_for(subnet)
        rows.append(
            {
                "domain": domain,
                "subnet": subnet,
                "usable_hosts": network.num_addresses - 2,
                "reserved": len(reserved) - 2,  # network+broadcast are not "hosts"
                "free_addresses": pool.pool_size(subnet),
                "gateway": str(network.network_address + 1),
            }
        )
    return rows


def switches_for_subnet(subnet: str) -> Tuple[str, ...]:
    return tuple(
        sorted(name for name, value in SUBNET_BY_SWITCH.items() if value == subnet)
    )


__all__ = [
    "AddressPoolError",
    "DEFAULT_EXCLUDED_NODES",
    "IPPool",
    "Lease",
    "default_pool",
    "describe_pools",
    "domain_for_ip",
    "excluded_nodes",
    "gateway_addresses",
    "real_addresses",
    "statically_reserved",
    "strip_prefix",
    "subnet_for_ip",
    "switches_for_subnet",
]
