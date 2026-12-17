"""Virtual-IP rotation (IP shuffling / IP hopping) for the LLM_MTD defender.

This module is the *brain* of the ``rotate_address`` MTD action.  It owns
rotation epochs, virtual-address leases, decoy bookkeeping and the generation of
pure-data :class:`FlowSpec` objects.  It deliberately imports nothing from Ryu,
so the whole rotation policy is unit-testable in a plain Python environment;
``environment/sdn/controller_app.py`` only translates :class:`FlowSpec` into
OpenFlow messages.

Rule families installed per rotating interface
----------------------------------------------

For a node ``N`` with real address ``R``, MAC ``M``, attached to switch ``S``,
holding virtual address ``V_t`` at epoch ``t``:

=====  ==============  =====================================  ==============================================
Rule   Scope           Match                                  Action
=====  ==============  =====================================  ==============================================
R1     ``S`` only      ``ip, ipv4_dst=V_t``                   ``set ipv4_dst=R`` (+ ``eth_dst=M``) → table 1
R2     ``S`` only      ``ip, ipv4_src=R``                     ``set ipv4_src=V_t`` → table 1
R3     ``S`` only      ``arp, arp_spa=R``                     ``set arp_spa=V_t`` → table 1
R4     all switches    ``arp, arp_op=REQUEST, arp_tpa=V_t``   output to CONTROLLER (proxy ARP)
R4b    ``S`` only      ``arp, arp_op=REPLY, arp_tpa=V_t``     ``set arp_tpa=R`` → table 1
R5     all switches    ``ip, ipv4_dst=R``                     drop, counted   (real address goes dark)
R5b    all switches    ``arp, arp_tpa=R``                     drop, counted   (real address unresolvable)
R6     all switches    ``ip, ipv4_dst=V_k`` (k < t, decoy)    drop, counted   (stale-probe evidence)
R6b    all switches    ``arp, arp_tpa=V_k`` (k < t, decoy)    drop, counted
=====  ==============  =====================================  ==============================================

Why this does not loop and does not black-hole the mission:

* R1..R3 end with ``GotoTable(FORWARDING_TABLE)``, so a rewritten packet never
  re-enters the policy table where the drop rules live.
* R1..R3 exist **only on the target's own switch**.  Table 1 is an L2 learning
  switch and does not inspect the IP header, so the packet crosses the core
  carrying ``V_t`` and is de-translated exactly once, at the last hop.
* The physical topology, the container addresses and the routing table inside
  every container are untouched.

Why the attacker is confused: the Caldera abilities hardcode ``10.0.2.1`` and
friends.  R5/R5b make those addresses dark, so ``curl`` cannot even ARP for the
target; ``accepted=0``, ``gateway_seen=false`` and ``raw_path_stage`` stops
rising.  Meanwhile the sandcat C2 channel lives on ``172.17.0.1:8888``, outside
the rotated subnets, so the agent stays alive and the operation completes.

Why the mission survives: legitimate services resolve their destinations
through the controller's address directory (``GET /mtd/addresses``) before every
send -- see ``environment/services/shared/mtd_resolver.py``.  A configurable
*grace window* keeps ``R`` reachable for the first few seconds of a rotation so
in-flight clients converge on the directory before the address goes dark.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

try:  # package import
    from environment.network.ip_pool import (
        AddressPoolError,
        IPPool,
        Lease,
        default_pool,
        strip_prefix,
        subnet_for_ip,
    )
    from environment.network.network_model import NODE_INTERFACE_IPS
except ImportError:  # pragma: no cover - script-mode fallback
    from ip_pool import (  # type: ignore[no-redef]
        AddressPoolError,
        IPPool,
        Lease,
        default_pool,
        strip_prefix,
        subnet_for_ip,
    )
    from network_model import NODE_INTERFACE_IPS  # type: ignore[no-redef]


ETH_TYPE_IP = 0x0800
ETH_TYPE_ARP = 0x0806
ARP_REQUEST = 1
ARP_REPLY = 2

POLICY_TABLE = 0
FORWARDING_TABLE = 1
DEFENSE_PRIORITY = 40000

#: priority offsets, relative to ``DEFENSE_PRIORITY``
PRIORITY_ARP_PROXY = 40
PRIORITY_TRANSLATE = 30
PRIORITY_DROP = 20

ROTATION_COOKIE_BASE = 0xB0B0000000000000

DEFAULT_TTL_SECONDS = 30.0
DEFAULT_DECOY_WINDOW = 4
DEFAULT_GRACE_SECONDS = 5.0

#: rule roles, also used as the ``counter_key`` prefix for stale-probe stats
ROLE_VIP_DST_TRANSLATE = "vip_dst_translate"
ROLE_REAL_SRC_TRANSLATE = "real_src_translate"
ROLE_ARP_SPA_TRANSLATE = "arp_spa_translate"
ROLE_ARP_TPA_TRANSLATE = "arp_tpa_translate"
ROLE_ARP_PROXY = "arp_proxy"
ROLE_DARK_REAL_IP = "dark_real_ip"
ROLE_DARK_REAL_ARP = "dark_real_arp"
ROLE_DECOY_VIP = "expired_virtual_ip"
ROLE_DECOY_ARP = "expired_virtual_arp"

COUNTED_ROLES = (
    ROLE_DARK_REAL_IP,
    ROLE_DARK_REAL_ARP,
    ROLE_DECOY_VIP,
    ROLE_DECOY_ARP,
)

SCOPE_TARGET_SWITCH = "target_switch"
SCOPE_ALL_SWITCHES = "all_switches"


def _now() -> float:
    return time.monotonic()


@dataclass(frozen=True)
class FlowSpec:
    """A single OpenFlow rule expressed as plain data.

    ``controller_app`` turns this into ``OFPFlowMod``.  Keeping it as data means
    the entire rotation policy can be asserted in tests without Ryu.
    """

    op: str  # "add" | "delete"
    role: str
    scope: str
    priority: int
    table_id: int
    match: Mapping[str, Any]
    cookie: int
    set_fields: Tuple[Tuple[str, Any], ...] = ()
    goto_table: Optional[int] = None
    output_controller: bool = False
    drop: bool = False
    switch: str = ""
    node_id: str = ""
    address: str = ""
    epoch: int = 0

    @property
    def counted(self) -> bool:
        return self.role in COUNTED_ROLES

    def as_dict(self) -> Dict[str, Any]:
        return {
            "op": self.op,
            "role": self.role,
            "scope": self.scope,
            "switch": self.switch,
            "priority": self.priority,
            "table_id": self.table_id,
            "match": dict(self.match),
            "set_fields": [list(item) for item in self.set_fields],
            "goto_table": self.goto_table,
            "output_controller": self.output_controller,
            "drop": self.drop,
            "cookie": hex(self.cookie),
            "node_id": self.node_id,
            "address": self.address,
            "epoch": self.epoch,
        }


@dataclass(frozen=True)
class RotationPlan:
    """Everything the controller must do for one rotation event."""

    node_id: str
    real_ip: str
    switch: str
    epoch: int
    virtual_ip: str
    previous_virtual_ip: str
    reason: str
    adds: Tuple[FlowSpec, ...] = ()
    deletes: Tuple[FlowSpec, ...] = ()
    decoys: Tuple[str, ...] = ()
    expired_decoys: Tuple[str, ...] = ()
    ttl_seconds: float = DEFAULT_TTL_SECONDS
    action_id: str = ""

    @property
    def rule_count(self) -> int:
        return len(self.adds)

    @property
    def delete_count(self) -> int:
        return len(self.deletes)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "node_id": self.node_id,
            "real_ip": self.real_ip,
            "switch": self.switch,
            "epoch": self.epoch,
            "virtual_ip": self.virtual_ip,
            "previous_virtual_ip": self.previous_virtual_ip,
            "reason": self.reason,
            "ttl_seconds": self.ttl_seconds,
            "action_id": self.action_id,
            "flow_rules_installed": self.rule_count,
            "flow_delete_commands": self.delete_count,
            "decoys": list(self.decoys),
            "expired_decoys": list(self.expired_decoys),
            "adds": [spec.as_dict() for spec in self.adds],
            "deletes": [spec.as_dict() for spec in self.deletes],
        }


@dataclass
class CookieInfo:
    cookie: int
    role: str
    node_id: str
    address: str
    epoch: int


@dataclass
class InterfaceRotation:
    """Live rotation state for one interface of one node."""

    node_id: str
    real_ip: str
    switch: str
    subnet: str
    action_id: str
    ttl_seconds: float = DEFAULT_TTL_SECONDS
    decoy_window: int = DEFAULT_DECOY_WINDOW
    grace_seconds: float = DEFAULT_GRACE_SECONDS
    hide_real_ip: bool = True
    epoch: int = 0
    virtual_ip: str = ""
    rotations_total: int = 0
    started_at: float = field(default_factory=_now)
    rotated_at: float = field(default_factory=_now)
    next_rotation_at: float = 0.0
    dark_at: float = 0.0
    dark_installed: bool = False
    decoys: List[Tuple[str, int]] = field(default_factory=list)

    @property
    def key(self) -> Tuple[str, str]:
        return (self.node_id, self.real_ip)

    def seconds_until_rotation(self, now: Optional[float] = None) -> float:
        now = _now() if now is None else now
        return max(self.next_rotation_at - now, 0.0)

    def as_dict(self, now: Optional[float] = None) -> Dict[str, Any]:
        now = _now() if now is None else now
        return {
            "node_id": self.node_id,
            "real_ip": self.real_ip,
            "virtual_ip": self.virtual_ip,
            "switch": self.switch,
            "subnet": self.subnet,
            "epoch": self.epoch,
            "rotations_total": self.rotations_total,
            "ttl_seconds": self.ttl_seconds,
            "seconds_until_rotation": round(self.seconds_until_rotation(now), 3),
            "decoy_window": self.decoy_window,
            "decoys": [address for address, _epoch in self.decoys],
            "hide_real_ip": self.hide_real_ip,
            "real_ip_dark": bool(self.hide_real_ip and self.dark_installed),
            "grace_seconds": self.grace_seconds,
            "action_id": self.action_id,
            "uptime_seconds": round(now - self.started_at, 3),
        }


def _cookie(node_id: str, real_ip: str, epoch: int, role: str) -> int:
    """Deterministic, decodable cookie for a rotation rule.

    Bit layout (64-bit): base 0xB0B0 (bits 48-63) | node hash (24 bits, 24-47) |
    epoch (16 bits, 8-23) | role index (bits 0-7).  A 16-bit epoch tolerates
    65535 rotations of one interface before it could wrap -- far beyond any real
    run -- so distinct live rules never share a cookie.
    """
    node_hash = (hash((node_id, real_ip)) & 0xFFFFFF) if node_id else 0
    role_index = (
        ROLE_VIP_DST_TRANSLATE,
        ROLE_REAL_SRC_TRANSLATE,
        ROLE_ARP_SPA_TRANSLATE,
        ROLE_ARP_TPA_TRANSLATE,
        ROLE_ARP_PROXY,
        ROLE_DARK_REAL_IP,
        ROLE_DARK_REAL_ARP,
        ROLE_DECOY_VIP,
        ROLE_DECOY_ARP,
    ).index(role)
    return ROTATION_COOKIE_BASE | (node_hash << 24) | ((int(epoch) & 0xFFFF) << 8) | role_index


def interface_targets(node_id: str) -> Tuple[Tuple[str, str], ...]:
    """``(switch, real_ip)`` pairs for every interface of ``node_id``."""
    return tuple(
        (switch_name, strip_prefix(cidr))
        for switch_name, cidr in NODE_INTERFACE_IPS.get(node_id, ())
    )


class RotationController:
    """Owns every live virtual-IP rotation.

    Thread safety is provided by the caller (the Ryu app serialises REST and
    timer callbacks through its own green thread); the object itself keeps no
    locks so it stays trivially testable.
    """

    def __init__(
        self,
        pool: Optional[IPPool] = None,
        *,
        defense_priority: int = DEFENSE_PRIORITY,
        policy_table: int = POLICY_TABLE,
        forwarding_table: int = FORWARDING_TABLE,
    ) -> None:
        self.pool = pool if pool is not None else default_pool()
        self.defense_priority = int(defense_priority)
        self.policy_table = int(policy_table)
        self.forwarding_table = int(forwarding_table)
        self.rotations: Dict[Tuple[str, str], InterfaceRotation] = {}
        self.cookies: Dict[int, CookieInfo] = {}
        self.stale_probe_packets: Dict[int, int] = {}
        self.stale_probe_bytes: Dict[int, int] = {}
        self.rotations_total = 0
        self.flow_rules_installed_total = 0
        self.flow_deletes_total = 0
        self.last_rotation_duration_ms = 0.0

    # ------------------------------------------------------------- queries

    def is_rotating(self, node_id: str) -> bool:
        return any(key[0] == node_id for key in self.rotations)

    def active_nodes(self) -> Tuple[str, ...]:
        return tuple(sorted({key[0] for key in self.rotations}))

    def virtual_ips(self) -> Tuple[str, ...]:
        return tuple(
            sorted(rotation.virtual_ip for rotation in self.rotations.values() if rotation.virtual_ip)
        )

    def decoy_ips(self) -> Tuple[str, ...]:
        values: List[str] = []
        for rotation in self.rotations.values():
            values.extend(address for address, _epoch in rotation.decoys)
        return tuple(sorted(set(values)))

    def virtual_to_real(self) -> Dict[str, str]:
        return {
            rotation.virtual_ip: rotation.real_ip
            for rotation in self.rotations.values()
            if rotation.virtual_ip
        }

    def real_to_virtual(self) -> Dict[str, str]:
        return {
            rotation.real_ip: rotation.virtual_ip
            for rotation in self.rotations.values()
            if rotation.virtual_ip
        }

    def addresses_for(self, node_id: str) -> Tuple[str, ...]:
        """Real + current virtual addresses of ``node_id``.

        Other MTD actions (quarantine, rate limit) must target both, otherwise a
        rotating node could dodge its own containment rule.
        """
        values = [real_ip for _switch, real_ip in interface_targets(node_id)]
        values.extend(
            rotation.virtual_ip
            for key, rotation in self.rotations.items()
            if key[0] == node_id and rotation.virtual_ip
        )
        seen: List[str] = []
        for value in values:
            if value and value not in seen:
                seen.append(value)
        return tuple(seen)

    def resolve(self, address: str) -> str:
        """Map a virtual address back to its real address (identity otherwise)."""
        return self.virtual_to_real().get(str(address), str(address))

    def _subnet_avoid_set(
        self, subnet: str, exclude_key: Optional[Tuple[str, str]] = None
    ) -> set:
        """Every address in ``subnet`` that a new lease must not collide with.

        Covers all live virtual IPs and all live decoys across *every* rotating
        interface in the subnet, so no node's active address can equal another
        node's decoy drop.  The pool's own reserved/leased sets already cover
        real interface addresses and active leases; this adds decoys, which the
        pool does not track.
        """
        blocked = set()
        for key, rotation in self.rotations.items():
            if rotation.subnet != subnet:
                continue
            if rotation.virtual_ip and key != exclude_key:
                blocked.add(rotation.virtual_ip)
            for address, _epoch in rotation.decoys:
                blocked.add(address)
        return blocked

    # -------------------------------------------------------------- helpers

    def _register_cookie(self, spec: FlowSpec) -> None:
        if not spec.counted:
            return
        self.cookies[spec.cookie] = CookieInfo(
            cookie=spec.cookie,
            role=spec.role,
            node_id=spec.node_id,
            address=spec.address,
            epoch=spec.epoch,
        )
        self.stale_probe_packets.setdefault(spec.cookie, 0)
        self.stale_probe_bytes.setdefault(spec.cookie, 0)

    def _spec(
        self,
        *,
        op: str,
        role: str,
        scope: str,
        priority_offset: int,
        match: Mapping[str, Any],
        rotation: InterfaceRotation,
        epoch: int,
        address: str,
        set_fields: Sequence[Tuple[str, Any]] = (),
        goto_table: Optional[int] = None,
        output_controller: bool = False,
        drop: bool = False,
    ) -> FlowSpec:
        spec = FlowSpec(
            op=op,
            role=role,
            scope=scope,
            priority=self.defense_priority + priority_offset,
            table_id=self.policy_table,
            match=dict(match),
            cookie=_cookie(rotation.node_id, rotation.real_ip, epoch, role),
            set_fields=tuple(set_fields),
            goto_table=goto_table,
            output_controller=output_controller,
            drop=drop,
            switch=rotation.switch if scope == SCOPE_TARGET_SWITCH else "",
            node_id=rotation.node_id,
            address=address,
            epoch=epoch,
        )
        if op == "add":
            self._register_cookie(spec)
        return spec

    def _translation_specs(
        self,
        rotation: InterfaceRotation,
        epoch: int,
        virtual_ip: str,
        *,
        op: str,
        target_mac: str = "",
    ) -> List[FlowSpec]:
        set_dst: List[Tuple[str, Any]] = [("ipv4_dst", rotation.real_ip)]
        if target_mac:
            set_dst.append(("eth_dst", target_mac))
        return [
            self._spec(
                op=op,
                role=ROLE_VIP_DST_TRANSLATE,
                scope=SCOPE_TARGET_SWITCH,
                priority_offset=PRIORITY_TRANSLATE,
                match={"eth_type": ETH_TYPE_IP, "ipv4_dst": virtual_ip},
                rotation=rotation,
                epoch=epoch,
                address=virtual_ip,
                set_fields=set_dst,
                goto_table=self.forwarding_table,
            ),
            self._spec(
                op=op,
                role=ROLE_REAL_SRC_TRANSLATE,
                scope=SCOPE_TARGET_SWITCH,
                priority_offset=PRIORITY_TRANSLATE,
                match={"eth_type": ETH_TYPE_IP, "ipv4_src": rotation.real_ip},
                rotation=rotation,
                epoch=epoch,
                address=virtual_ip,
                set_fields=[("ipv4_src", virtual_ip)],
                goto_table=self.forwarding_table,
            ),
            self._spec(
                op=op,
                role=ROLE_ARP_SPA_TRANSLATE,
                scope=SCOPE_TARGET_SWITCH,
                priority_offset=PRIORITY_TRANSLATE,
                match={"eth_type": ETH_TYPE_ARP, "arp_spa": rotation.real_ip},
                rotation=rotation,
                epoch=epoch,
                address=virtual_ip,
                set_fields=[("arp_spa", virtual_ip)],
                goto_table=self.forwarding_table,
            ),
            # Only ARP *requests* are proxied.  An ARP reply addressed to the
            # virtual IP is a peer answering the target's own request, so it must
            # be translated back and delivered rather than swallowed.
            self._spec(
                op=op,
                role=ROLE_ARP_PROXY,
                scope=SCOPE_ALL_SWITCHES,
                priority_offset=PRIORITY_ARP_PROXY,
                match={
                    "eth_type": ETH_TYPE_ARP,
                    "arp_op": ARP_REQUEST,
                    "arp_tpa": virtual_ip,
                },
                rotation=rotation,
                epoch=epoch,
                address=virtual_ip,
                output_controller=True,
            ),
            self._spec(
                op=op,
                role=ROLE_ARP_TPA_TRANSLATE,
                scope=SCOPE_TARGET_SWITCH,
                priority_offset=PRIORITY_ARP_PROXY,
                match={
                    "eth_type": ETH_TYPE_ARP,
                    "arp_op": ARP_REPLY,
                    "arp_tpa": virtual_ip,
                },
                rotation=rotation,
                epoch=epoch,
                address=virtual_ip,
                set_fields=[("arp_tpa", rotation.real_ip)],
                goto_table=self.forwarding_table,
            ),
        ]

    def _decoy_specs(
        self,
        rotation: InterfaceRotation,
        epoch: int,
        virtual_ip: str,
        *,
        op: str,
    ) -> List[FlowSpec]:
        return [
            self._spec(
                op=op,
                role=ROLE_DECOY_VIP,
                scope=SCOPE_ALL_SWITCHES,
                priority_offset=PRIORITY_DROP,
                match={"eth_type": ETH_TYPE_IP, "ipv4_dst": virtual_ip},
                rotation=rotation,
                epoch=epoch,
                address=virtual_ip,
                drop=True,
            ),
            self._spec(
                op=op,
                role=ROLE_DECOY_ARP,
                scope=SCOPE_ALL_SWITCHES,
                priority_offset=PRIORITY_DROP,
                match={"eth_type": ETH_TYPE_ARP, "arp_tpa": virtual_ip},
                rotation=rotation,
                epoch=epoch,
                address=virtual_ip,
                drop=True,
            ),
        ]

    def _dark_specs(self, rotation: InterfaceRotation, *, op: str) -> List[FlowSpec]:
        return [
            self._spec(
                op=op,
                role=ROLE_DARK_REAL_IP,
                scope=SCOPE_ALL_SWITCHES,
                priority_offset=PRIORITY_DROP,
                match={"eth_type": ETH_TYPE_IP, "ipv4_dst": rotation.real_ip},
                rotation=rotation,
                epoch=0,
                address=rotation.real_ip,
                drop=True,
            ),
            self._spec(
                op=op,
                role=ROLE_DARK_REAL_ARP,
                scope=SCOPE_ALL_SWITCHES,
                priority_offset=PRIORITY_DROP,
                match={"eth_type": ETH_TYPE_ARP, "arp_tpa": rotation.real_ip},
                rotation=rotation,
                epoch=0,
                address=rotation.real_ip,
                drop=True,
            ),
        ]

    # -------------------------------------------------------------- actions

    def start(
        self,
        node_id: str,
        *,
        action_id: str = "",
        ttl_seconds: float = DEFAULT_TTL_SECONDS,
        decoy_window: int = DEFAULT_DECOY_WINDOW,
        grace_seconds: float = DEFAULT_GRACE_SECONDS,
        hide_real_ip: bool = True,
        interfaces: Optional[Sequence[Tuple[str, str]]] = None,
        target_macs: Optional[Mapping[str, str]] = None,
        now: Optional[float] = None,
    ) -> List[RotationPlan]:
        """Begin rotating every interface of ``node_id``.

        Returns one :class:`RotationPlan` per interface (``sen6`` is dual-homed,
        so it yields two).
        """
        now = _now() if now is None else now
        pairs = list(interfaces if interfaces is not None else interface_targets(node_id))
        if not pairs:
            raise AddressPoolError(f"unknown rotation target: {node_id}")

        plans: List[RotationPlan] = []
        for switch_name, real_ip in pairs:
            key = (node_id, real_ip)
            if key in self.rotations:
                plans.append(self.rotate(node_id, real_ip, reason="restart", now=now,
                                         target_macs=target_macs))
                continue
            rotation = InterfaceRotation(
                node_id=node_id,
                real_ip=real_ip,
                switch=switch_name,
                subnet=subnet_for_ip(real_ip),
                action_id=action_id,
                ttl_seconds=float(ttl_seconds),
                decoy_window=int(decoy_window),
                grace_seconds=float(grace_seconds),
                hide_real_ip=bool(hide_real_ip),
                started_at=now,
            )
            self.rotations[key] = rotation
            plans.append(
                self.rotate(
                    node_id,
                    real_ip,
                    reason="start",
                    now=now,
                    target_macs=target_macs,
                )
            )
        return plans

    def rotate(
        self,
        node_id: str,
        real_ip: Optional[str] = None,
        *,
        reason: str = "scheduled",
        now: Optional[float] = None,
        target_macs: Optional[Mapping[str, str]] = None,
    ) -> RotationPlan:
        """Move one interface to a fresh virtual address."""
        now = _now() if now is None else now
        started = time.monotonic()
        key = self._resolve_key(node_id, real_ip)
        rotation = self.rotations[key]
        target_macs = target_macs or {}

        previous_vip = rotation.virtual_ip
        previous_epoch = rotation.epoch
        # Avoid every *decoy* address still installed anywhere in this subnet,
        # not just this interface's own decoys.  A decoy is an all-switches drop
        # rule, so if a new vIP collided with another node's live decoy, that
        # node's drop would black-hole this node's traffic on every switch except
        # its own -- and count the lost legitimate packets as stale probes.  The
        # pool already blocks other nodes' *active* leases; decoys are the gap.
        avoid = list(self._subnet_avoid_set(rotation.subnet, exclude_key=rotation.key))
        if previous_vip:
            avoid.append(previous_vip)

        lease: Lease = self.pool.allocate(
            rotation.node_id,
            rotation.real_ip,
            rotation.epoch + 1,
            avoid=avoid,
        )
        rotation.epoch += 1
        rotation.virtual_ip = lease.virtual_ip
        rotation.rotations_total += 1
        rotation.rotated_at = now
        rotation.next_rotation_at = now + rotation.ttl_seconds
        if reason == "start":
            rotation.dark_at = now + rotation.grace_seconds

        adds: List[FlowSpec] = []
        deletes: List[FlowSpec] = []

        adds.extend(
            self._translation_specs(
                rotation,
                rotation.epoch,
                rotation.virtual_ip,
                op="add",
                target_mac=str(target_macs.get(rotation.real_ip, "")),
            )
        )

        if previous_vip:
            # Retire the old translation rules, then keep the old address as a
            # decoy so probes against it are counted instead of silently lost.
            deletes.extend(
                self._translation_specs(rotation, previous_epoch, previous_vip, op="delete")
            )
            adds.extend(self._decoy_specs(rotation, previous_epoch, previous_vip, op="add"))
            rotation.decoys.append((previous_vip, previous_epoch))

        expired: List[str] = []
        while len(rotation.decoys) > max(rotation.decoy_window, 0):
            address, epoch = rotation.decoys.pop(0)
            deletes.extend(self._decoy_specs(rotation, epoch, address, op="delete"))
            expired.append(address)

        if rotation.hide_real_ip and not rotation.dark_installed and now >= rotation.dark_at:
            adds.extend(self._dark_specs(rotation, op="add"))
            rotation.dark_installed = True

        self.rotations_total += 1
        self.flow_rules_installed_total += len(adds)
        self.flow_deletes_total += len(deletes)
        self.last_rotation_duration_ms = (time.monotonic() - started) * 1000.0

        return RotationPlan(
            node_id=rotation.node_id,
            real_ip=rotation.real_ip,
            switch=rotation.switch,
            epoch=rotation.epoch,
            virtual_ip=rotation.virtual_ip,
            previous_virtual_ip=previous_vip,
            reason=reason,
            adds=tuple(adds),
            deletes=tuple(deletes),
            decoys=tuple(address for address, _epoch in rotation.decoys),
            expired_decoys=tuple(expired),
            ttl_seconds=rotation.ttl_seconds,
            action_id=rotation.action_id,
        )

    def tick(self, now: Optional[float] = None, target_macs: Optional[Mapping[str, str]] = None) -> List[RotationPlan]:
        """Advance time: re-rotate expired leases, install deferred dark rules."""
        now = _now() if now is None else now
        plans: List[RotationPlan] = []
        for key in sorted(self.rotations):
            rotation = self.rotations.get(key)
            if rotation is None:  # pragma: no cover - defensive
                continue
            if now >= rotation.next_rotation_at:
                plans.append(
                    self.rotate(
                        rotation.node_id,
                        rotation.real_ip,
                        reason="ttl_expired",
                        now=now,
                        target_macs=target_macs,
                    )
                )
                continue
            if (
                rotation.hide_real_ip
                and not rotation.dark_installed
                and now >= rotation.dark_at
            ):
                adds = self._dark_specs(rotation, op="add")
                rotation.dark_installed = True
                self.flow_rules_installed_total += len(adds)
                plans.append(
                    RotationPlan(
                        node_id=rotation.node_id,
                        real_ip=rotation.real_ip,
                        switch=rotation.switch,
                        epoch=rotation.epoch,
                        virtual_ip=rotation.virtual_ip,
                        previous_virtual_ip=rotation.virtual_ip,
                        reason="grace_expired_real_ip_dark",
                        adds=tuple(adds),
                        ttl_seconds=rotation.ttl_seconds,
                        action_id=rotation.action_id,
                    )
                )
        return plans

    def stop(self, node_id: str, real_ip: Optional[str] = None) -> List[RotationPlan]:
        """Stop rotating and restore the real address everywhere."""
        keys = [
            key
            for key in sorted(self.rotations)
            if key[0] == node_id and (real_ip is None or key[1] == str(real_ip))
        ]
        plans: List[RotationPlan] = []
        for key in keys:
            rotation = self.rotations.pop(key)
            deletes: List[FlowSpec] = []
            if rotation.virtual_ip:
                deletes.extend(
                    self._translation_specs(rotation, rotation.epoch, rotation.virtual_ip, op="delete")
                )
            for address, epoch in rotation.decoys:
                deletes.extend(self._decoy_specs(rotation, epoch, address, op="delete"))
            if rotation.dark_installed:
                deletes.extend(self._dark_specs(rotation, op="delete"))
            self.pool.release(rotation.node_id, rotation.real_ip)
            self.flow_deletes_total += len(deletes)
            for spec in deletes:
                self.cookies.pop(spec.cookie, None)
            plans.append(
                RotationPlan(
                    node_id=rotation.node_id,
                    real_ip=rotation.real_ip,
                    switch=rotation.switch,
                    epoch=rotation.epoch,
                    virtual_ip="",
                    previous_virtual_ip=rotation.virtual_ip,
                    reason="stopped",
                    deletes=tuple(deletes),
                    ttl_seconds=rotation.ttl_seconds,
                    action_id=rotation.action_id,
                )
            )
        return plans

    def stop_all(self) -> List[RotationPlan]:
        plans: List[RotationPlan] = []
        for node_id in self.active_nodes():
            plans.extend(self.stop(node_id))
        self.pool.release_all()
        return plans

    def _resolve_key(self, node_id: str, real_ip: Optional[str]) -> Tuple[str, str]:
        if real_ip is not None:
            key = (node_id, str(real_ip))
            if key not in self.rotations:
                raise AddressPoolError(f"{node_id} {real_ip} is not rotating")
            return key
        for key in sorted(self.rotations):
            if key[0] == node_id:
                return key
        raise AddressPoolError(f"{node_id} is not rotating")

    # ------------------------------------------------------ stale probes

    def record_flow_stats(self, samples: Iterable[Mapping[str, Any]]) -> Dict[str, Any]:
        """Fold ``OFPFlowStats``-shaped rows into stale-probe counters.

        Each sample needs ``cookie``, ``packet_count`` and ``byte_count``.  The
        same cookie is installed on several switches, so counts are summed per
        cookie per poll and the *maximum observed* value is kept (counters are
        monotonic per switch and a switch may reconnect and reset).
        """
        per_cookie_packets: Dict[int, int] = {}
        per_cookie_bytes: Dict[int, int] = {}
        for sample in samples:
            cookie = int(sample.get("cookie", 0) or 0)
            if cookie not in self.cookies:
                continue
            per_cookie_packets[cookie] = per_cookie_packets.get(cookie, 0) + int(
                sample.get("packet_count", 0) or 0
            )
            per_cookie_bytes[cookie] = per_cookie_bytes.get(cookie, 0) + int(
                sample.get("byte_count", 0) or 0
            )
        for cookie, packets in per_cookie_packets.items():
            self.stale_probe_packets[cookie] = max(
                self.stale_probe_packets.get(cookie, 0), packets
            )
        for cookie, byte_count in per_cookie_bytes.items():
            self.stale_probe_bytes[cookie] = max(
                self.stale_probe_bytes.get(cookie, 0), byte_count
            )
        return self.stale_probe_summary()

    def stale_probe_summary(self) -> Dict[str, Any]:
        by_role: Dict[str, int] = {role: 0 for role in COUNTED_ROLES}
        by_node: Dict[str, int] = {}
        by_address: Dict[str, int] = {}
        bytes_by_role: Dict[str, int] = {role: 0 for role in COUNTED_ROLES}
        for cookie, info in self.cookies.items():
            packets = int(self.stale_probe_packets.get(cookie, 0))
            byte_count = int(self.stale_probe_bytes.get(cookie, 0))
            by_role[info.role] = by_role.get(info.role, 0) + packets
            bytes_by_role[info.role] = bytes_by_role.get(info.role, 0) + byte_count
            if packets:
                by_node[info.node_id] = by_node.get(info.node_id, 0) + packets
                by_address[info.address] = by_address.get(info.address, 0) + packets
        total = sum(by_role.values())
        return {
            "stale_probe_packets_total": total,
            "stale_probe_bytes_total": sum(bytes_by_role.values()),
            "dark_real_ip_probe_packets": by_role.get(ROLE_DARK_REAL_IP, 0)
            + by_role.get(ROLE_DARK_REAL_ARP, 0),
            "expired_virtual_ip_probe_packets": by_role.get(ROLE_DECOY_VIP, 0)
            + by_role.get(ROLE_DECOY_ARP, 0),
            "by_role": dict(sorted(by_role.items())),
            "by_node": dict(sorted(by_node.items())),
            "by_address": dict(sorted(by_address.items())),
        }

    # -------------------------------------------------------- reporting

    def address_book(self, now: Optional[float] = None) -> Dict[str, Any]:
        """Payload served at ``GET /mtd/addresses``.

        Legitimate services poll this and rewrite their destination URLs, which
        is what keeps the mission alive across rotations.
        """
        now = _now() if now is None else now
        addresses: Dict[str, Any] = {}
        for rotation in self.rotations.values():
            entry = addresses.setdefault(
                rotation.node_id,
                {"node_id": rotation.node_id, "interfaces": [], "rotating": True},
            )
            entry["interfaces"].append(
                {
                    "real_ip": rotation.real_ip,
                    "virtual_ip": rotation.virtual_ip,
                    "switch": rotation.switch,
                    "epoch": rotation.epoch,
                    "ttl_seconds": rotation.ttl_seconds,
                    "seconds_until_rotation": round(rotation.seconds_until_rotation(now), 3),
                    "real_ip_dark": bool(rotation.hide_real_ip and rotation.dark_installed),
                }
            )
        return {
            "schema_version": "llm-mtd-address-directory-v1",
            "generated_at_monotonic": round(now, 3),
            "epoch": max((r.epoch for r in self.rotations.values()), default=0),
            "rotations_total": self.rotations_total,
            "rotating_nodes": list(self.active_nodes()),
            "addresses": addresses,
            "map": {
                "real_to_virtual": self.real_to_virtual(),
                "virtual_to_real": self.virtual_to_real(),
            },
        }

    def status(self, now: Optional[float] = None) -> Dict[str, Any]:
        now = _now() if now is None else now
        return {
            "rotating_interfaces": [
                rotation.as_dict(now) for rotation in sorted(
                    self.rotations.values(), key=lambda item: (item.node_id, item.real_ip)
                )
            ],
            "rotations_total": self.rotations_total,
            "flow_rules_installed_total": self.flow_rules_installed_total,
            "flow_delete_commands_total": self.flow_deletes_total,
            "last_rotation_duration_ms": round(self.last_rotation_duration_ms, 3),
            "pool": self.pool.snapshot(),
            "stale_probes": self.stale_probe_summary(),
        }

    def metric_lines(self) -> List[Tuple[str, Any, Dict[str, str]]]:
        """``(name, value, labels)`` triples for the Prometheus exporter."""
        summary = self.stale_probe_summary()
        lines: List[Tuple[str, Any, Dict[str, str]]] = [
            ("ryu_controller_address_rotations_total", self.rotations_total, {}),
            (
                "ryu_controller_rotating_interfaces",
                len(self.rotations),
                {},
            ),
            (
                "ryu_controller_rotation_flow_rules_total",
                self.flow_rules_installed_total,
                {},
            ),
            (
                "ryu_controller_last_rotation_duration_ms",
                round(self.last_rotation_duration_ms, 3),
                {},
            ),
            (
                "ryu_controller_stale_probe_packets_total",
                summary["stale_probe_packets_total"],
                {},
            ),
            (
                "ryu_controller_stale_probe_packets",
                summary["dark_real_ip_probe_packets"],
                {"kind": "dark_real_ip"},
            ),
            (
                "ryu_controller_stale_probe_packets",
                summary["expired_virtual_ip_probe_packets"],
                {"kind": "expired_virtual_ip"},
            ),
            (
                "ryu_controller_stale_probe_bytes_total",
                summary["stale_probe_bytes_total"],
                {},
            ),
        ]
        for rotation in sorted(self.rotations.values(), key=lambda item: (item.node_id, item.real_ip)):
            labels = {
                "node": rotation.node_id,
                "real_ip": rotation.real_ip,
                "virtual_ip": rotation.virtual_ip,
                "switch": rotation.switch,
            }
            lines.append(("ryu_controller_rotation_epoch", rotation.epoch, labels))
            lines.append(
                ("ryu_controller_rotation_ttl_seconds", rotation.ttl_seconds, labels)
            )
        for node_id, packets in sorted(summary["by_node"].items()):
            lines.append(
                ("ryu_controller_stale_probe_packets_by_node", packets, {"node": node_id})
            )
        return lines


__all__ = [
    "ARP_REPLY",
    "ARP_REQUEST",
    "COUNTED_ROLES",
    "DEFAULT_DECOY_WINDOW",
    "DEFAULT_GRACE_SECONDS",
    "DEFAULT_TTL_SECONDS",
    "ETH_TYPE_ARP",
    "ETH_TYPE_IP",
    "FlowSpec",
    "InterfaceRotation",
    "ROLE_ARP_PROXY",
    "ROLE_ARP_SPA_TRANSLATE",
    "ROLE_ARP_TPA_TRANSLATE",
    "ROLE_DARK_REAL_ARP",
    "ROLE_DARK_REAL_IP",
    "ROLE_DECOY_ARP",
    "ROLE_DECOY_VIP",
    "ROLE_REAL_SRC_TRANSLATE",
    "ROLE_VIP_DST_TRANSLATE",
    "RotationController",
    "RotationPlan",
    "SCOPE_ALL_SWITCHES",
    "SCOPE_TARGET_SWITCH",
    "interface_targets",
]
