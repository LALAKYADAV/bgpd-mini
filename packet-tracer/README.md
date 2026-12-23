# Part A — Multi-AS BGP Network in Cisco Packet Tracer

Three autonomous systems connected with eBGP, with OSPF + iBGP inside AS 100,
and a redundant path so you can **watch BGP re-converge** when a link fails.

Packet Tracer is for *seeing* the protocol behave. The real engineering
(and the measured numbers) is in [`../bgp-speaker`](../bgp-speaker).

## Topology

```
              AS 100                              AS 300
  PC1 ── SW1 ── R1 ═══ R2 ─────────────────────── R4 ── SW2 ── PC2
             (OSPF+iBGP) \   10.0.24.0/30        /
                          \                     /
               10.0.23.0/30\                   /10.0.34.0/30
                            \                 /
                             R3 ─────────────┘
                             │     AS 200
                            SW3 ── PC3
```

* R2–R4 is the **direct** path between AS 100 and AS 300 (AS_PATH length 1).
* R2–R3–R4 is the **backup** path (AS_PATH length 2).
* BGP prefers the shorter AS_PATH, so traffic goes direct until you break that link.

## Devices

| Device | Model | Notes |
|---|---|---|
| R1–R4 | **2911** router | 3 × GigabitEthernet (Gi0/0, Gi0/1, Gi0/2) |
| SW1–SW3 | 2960 switch | no config needed |
| PC1–PC3 | PC | static IP |

Use **Copper Straight-Through** cables everywhere (router↔router also works in PT with auto-MDIX on 2911).

## Addressing

| Link / LAN | Subnet | Side A | Side B |
|---|---|---|---|
| AS100 LAN | 192.168.10.0/24 | R1 Gi0/0 `.1` | PC1 `.10` |
| R1–R2 | 10.0.12.0/30 | R1 Gi0/1 `.1` | R2 Gi0/0 `.2` |
| R2–R3 | 10.0.23.0/30 | R2 Gi0/1 `.1` | R3 Gi0/0 `.2` |
| R2–R4 | 10.0.24.0/30 | R2 Gi0/2 `.1` | R4 Gi0/0 `.2` |
| R3–R4 | 10.0.34.0/30 | R3 Gi0/1 `.1` | R4 Gi0/1 `.2` |
| AS200 LAN | 192.168.20.0/24 | R3 Gi0/2 `.1` | PC3 `.10` |
| AS300 LAN | 192.168.30.0/24 | R4 Gi0/2 `.1` | PC2 `.10` |

Router IDs: R1 `1.1.1.1`, R2 `2.2.2.2`, R3 `3.3.3.3`, R4 `4.4.4.4` (Loopback0).

PCs: gateway is the `.1` of their LAN. PC1 `192.168.10.10/24 gw .1`, PC2 `192.168.30.10/24 gw .1`, PC3 `192.168.20.10/24 gw .1`.

## Build steps

1. Place 4 × 2911 routers, 3 × 2960 switches, 3 × PCs; name them as in the diagram.
2. Cable exactly as in the **Addressing** table (interface names matter — the configs depend on them).
3. Set each PC's IP/gateway (Desktop → IP Configuration).
4. For each router: CLI tab → press Enter → paste the whole file from [`configs/`](configs/)
   (`R1.txt` into R1, etc.). The files start with `enable` / `configure terminal`.
5. Wait ~30–60 s for OSPF and BGP sessions to come up (press the *Fast Forward Time* button to speed up).
6. **File → Save As** `multi-as-bgp.pkt` in this folder.

## Verification

Run on the routers:

| Command | Where | What you should see |
|---|---|---|
| `show ip bgp summary` | R2 | 3 neighbors (10.0.12.1, 10.0.23.2, 10.0.24.2) with a prefix count, not `Active`/`Idle` |
| `show ip bgp` | R2 | `192.168.30.0` with **two** paths; `>` (best) on next hop `10.0.24.2`, path `300 i` |
| `show ip route bgp` | R1 | `B 192.168.20.0` and `B 192.168.30.0` via `10.0.12.2` (iBGP + next-hop-self) |
| `show ip ospf neighbor` | R1 | R2 in `FULL` state |
| `ping 192.168.30.10` | PC1 | replies |
| `tracert 192.168.30.10` | PC1 | 192.168.10.1 → 10.0.12.2 → 10.0.24.2 → 192.168.30.10 |

## Failover experiment (the interesting part)

1. Start a continuous ping on PC1: `ping -t 192.168.30.10`.
2. On R2: `configure terminal` → `interface Gi0/2` → `shutdown`.
3. Watch: pings drop for a short time, then resume.
4. `show ip bgp` on R2 → `192.168.30.0` best path is now via `10.0.23.2`, path `200 300 i`.
5. `tracert 192.168.30.10` from PC1 now goes through R3.
6. `no shutdown` on Gi0/2 → after the session re-establishes, the direct path wins again.

**Why it converges quickly here:** shutting the interface brings the eBGP session down
immediately (fast external fallover). If the link failed *silently* (e.g. a switch in the middle),
R2 would only notice when the **hold timer** expires (180 s default on Cisco) — that is exactly the
timer your own BGP speaker implements in Part B.

## Interview talking points

* Why does R2 pick `300 i` over `200 300 i`? → shortest AS_PATH (after weight / local-pref ties).
* Why does R1 need `next-hop-self` on R2? → iBGP does not change NEXT_HOP; R1 has no route to
  10.0.24.2 otherwise.
* What does the hold timer protect against? → silent failures where the interface stays up.
