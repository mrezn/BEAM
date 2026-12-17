# IP hopping / address shuffling — design

This document describes the virtual-IP rotation MTD action added to LLM_MTD:
what it does, why it confuses the attacker without breaking the mission, and the
maths behind the rotation-interval trade-off. It is the design record for the
code in `environment/network/ip_pool.py`, `environment/sdn/address_rotation.py`,
`environment/sdn/controller_app.py`, and `environment/services/shared/mtd_resolver.py`.

---

## 1. Goal and invariants

Rotate the IP address of a target service so an attacker that hardcoded the old
address loses its target, **while**:

1. **the physical topology never changes** — no links added/removed, no
   container re-addressed, no route rewritten;
2. **legitimate connections stay correct** — the mission keeps flowing;
3. **the experiment's control/observation plane stays reachable** — Caldera C2,
   the cloud logger, metrics and policy services are never shuffled out.

The implementation is *RHM-style virtual-IP rotation* (design doc Option B),
chosen over port hopping (too small an effect) and real container re-addressing
(needs restarts, breaks the mission hard).

---

## 2. Mechanism

Only OpenFlow rules inside the five OVS switches change. For a node `N` with
real address `R`, MAC `M`, on switch `S`, holding virtual address `V_t` at
rotation epoch `t`:

```
R1  S only     ip,  ipv4_dst=V_t              -> set ipv4_dst=R (+eth_dst=M) -> table 1
R2  S only     ip,  ipv4_src=R                -> set ipv4_src=V_t            -> table 1
R3  S only     arp, arp_spa=R                 -> set arp_spa=V_t             -> table 1
R4  all        arp, op=REQUEST, arp_tpa=V_t   -> CONTROLLER (proxy ARP with M)
R4b S only     arp, op=REPLY,   arp_tpa=V_t   -> set arp_tpa=R               -> table 1
R5  all        ip,  ipv4_dst=R                -> drop  (real address goes dark, counted)
R5b all        arp, arp_tpa=R                 -> drop  (real address unresolvable, counted)
R6  all        ip,  ipv4_dst=V_k (k<t decoy)  -> drop  (stale-probe counter)
R6b all        arp, arp_tpa=V_k (k<t decoy)   -> drop  (stale-probe counter)
```

**No loop, no mid-path black hole.** R1–R3/R4b end with `GotoTable(1)`, so a
rewritten packet never re-enters the policy table where the drop rules live.
Translation rules exist **only on the target's own switch**; table 1 is an L2
learning switch that ignores the IP header, so the packet crosses the core
carrying `V_t` and is de-translated exactly once, at the last hop.

**Grace window.** For the first `grace_seconds` (default 5 s) of a rotation the
real address `R` stays reachable (R5/R5b are deferred). This lets in-flight
clients converge on the new address through the directory before `R` goes dark.

**Decoy window.** The previous `decoy_window` virtual addresses (default 4) are
kept as drop rules, so a probe against a just-expired vIP is *counted* as
attacker confusion rather than silently lost.

---

## 3. Why the attacker is confused, and the mission is not

The Caldera abilities hardcode targets like `http://10.0.2.1:8000/telemetry`.
After a rotation `10.0.2.1` is an R5 dark address:

* `curl` cannot even ARP for it → `accepted=0`, `success=false`,
  `gateway_seen=false`, `raw_path_stage` stops rising;
* every wasted probe lands on R5/R5b/R6 and increments
  `stale_probe_packets_total`, split into `dark_real_ip` and
  `expired_virtual_ip`.

Meanwhile the sandcat C2 channel is on `172.17.0.1:8888`, **outside** the
rotated `10.0.x.x` space, so the agent stays alive and the operation completes —
we degrade the attacker's *reachability* without cutting the experiment's
control plane. That asymmetry is the headline result.

The mission survives because every legitimate service resolves its destinations
through the **MTD address directory** (`GET /mtd/addresses` on the controller's
host-mapped port `172.17.0.1:8080`, also outside the rotated space) before every
send. `MtdAddressResolver`:

* caches the `real_to_virtual` map with a short TTL (default 2 s), so a rotation
  costs one HTTP round trip per TTL, not one per message;
* **fails open** — if the directory is unreachable it returns the last known
  mapping, or the original address if it never saw one. A broken directory
  degrades to pre-MTD behaviour, never to an outage;
* is a **no-op** unless `MTD_DIRECTORY_URL` is set, so an unmodified deployment
  is byte-for-byte unchanged.

It is wired in exactly one place — `post_json` in
`environment/services/shared/mtd_common.py` — which every mission service already
routes outbound telemetry through, so sensors, gateways, workers and the cloud
DB all follow a rotating address with no per-service code.

### Nodes that must never rotate

`cloud_logger` (attack-evidence channel), `cloud_metrics` (telemetry sink) and
`cloud_policy` (decision service) are on the hard exclusion list
(`ROTATION_EXCLUDED_NODES`), because rotating them would cut the experiment's own
observation plane. The controller refuses a `rotate_address` request against
them with HTTP 409.

---

## 4. The game-theoretic trade-off (T vs τ)

If shuffling were a pure win the game would be trivial. The attacker's
counter-move is `subnet_rescan`: sweep the /24 to relocate the service. With a
`curl -m 1` sweep at rate `r` probes/s over a /24 whose free space is `F`
addresses, the expected time to hit the new address (half the space on average)
is

```
tau  ~=  (F / 2) / r
```

The classic MTD condition is **rotate faster than the attacker can rescan**:

```
T  <  tau      =>  rotation defeats this scanner
```

With the real pool (`F = 247` free addresses in Edge 2):

| probe rate | τ (s) | defeated by |
|---|---:|---|
| 0.5 /s | 247.0 | T=10, 30, 120 |
| 1 /s | 123.5 | T=10, 30, 120 |
| 2 /s | 61.8 | T=10, 30 |
| 5 /s | 24.7 | T=10 |
| 20 /s | 6.2 | (none) |

So `T = 30 s` defeats a slow (≤2 /s) scanner and loses to a fast (≥5 /s) one.
That trade-off, plotted against the ~9 flow rules re-installed per rotation, is
the publishable `T`-vs-`τ` result (`f_ip2_rotation_tradeoff.png`; regenerate with
`python3 tools/rotation_interval_sweep.py`).

The defender's strategy space carries this dial directly:
`D12` (T=10 s, fast), `D10` (T=30 s), `D13` (T=120 s, slow).

---

## 5. Address-space bookkeeping

`IPPool` computes free space per subnet, reserving the network/broadcast
addresses and every real interface IP. The counts match the design document:

| domain | subnet | free |
|---|---|---:|
| Edge 1 | 10.0.1.0/24 | 247 |
| Edge 2 | 10.0.2.0/24 | 247 |
| Edge 3 | 10.0.3.0/24 | 243 |
| Cloud | 10.0.10.0/24 | 249 |

Allocation is deterministic for a given `(seed, node, real_ip, epoch)` so a run
can be replayed exactly, yet consecutive epochs land in unrelated parts of the
/24 so the jump looks unpredictable to the attacker. Concurrent rotations never
share an address, and a node's recent decoys are excluded from re-selection.

---

## 6. Cost accounting

Rotation is deliberately **non-cutting**: it is on the availability guard's
`NON_CUTTING_ACTIONS` list and can never trigger a mission veto, because the
directory keeps legitimate clients connected. Its strategy-space
`negative_service_impact` is `0.08`, versus `0.64–0.66` for isolating the
gateway — that low mission cost, at comparable security gain against recon
(mitigation 0.70 vs a drop rule's ~0.85), is the whole argument for shuffling
over blocking, and it shows up directly in the defender's `DC` term and utility.

---

## 7. REST surface

| endpoint | purpose |
|---|---|
| `POST /mtd/action {"action":"rotate_address","target":...,"ttl_seconds":...}` | start/step rotation |
| `POST /mtd/action {"action":"clear_rotation","target":...}` | stop and restore the real address |
| `GET /mtd/addresses` | the address directory services resolve through |
| `GET /mtd/rotations` | rotation state + stale-probe counters |
| `GET /mtd/meters` | meter drop statistics (rate-limit evidence) |
| `GET /mtd/status` | everything, including `address_rotation`, `meter_stats`, `hardened_nodes` |

---

## 8. Test coverage

* `tests/test_ip_pool.py` — free-space counts, reservation invariants,
  determinism, τ arithmetic.
* `tests/test_address_rotation.py` — rule families, epochs, grace window, decoy
  expiry, stale-probe accounting, dual-homed rotation.
* `tests/test_controller_rotation.py` — the pure-data plan translated into the
  right OpenFlow messages on the right switches, proxy ARP, containment still
  landing on a rotating node (via a Ryu stub, so no controller install needed).
* `tests/test_mtd_resolver.py` — rewrite, pass-through, fail-open, TTL, epoch
  change, malformed-directory safety.
