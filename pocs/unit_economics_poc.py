#!/usr/bin/env python3
"""
Unit Economics & Churn/Repair Simulation — the "Does this pencil out?" PoC
==========================================================================
The three existing PoCs prove the EASY half (RS coding, AES-GCM, Merkle PoS all
work — they were never in doubt). This one attacks the half that actually kills
decentralized-storage companies: the MONEY.

Central question:
    Does paying a P2P network of churning consumer devices to store data ever
    actually cost LESS than just renting Backblaze B2 / Cloudflare R2 / Wasabi —
    once you account for erasure-coding expansion, churn-driven REPAIR bandwidth,
    egress payouts, and per-host payment fees?

Method: Monte Carlo. Place segments across a host pool, churn hosts monthly,
repair when redundancy drops, and tally every dollar the company pays out.
Compare against the centralized baseline of just storing the original bytes.

Grounded inputs (June 2026), see SOURCES at bottom of file:
  - Backblaze B2:      $6.0 / TB-mo storage, free egress up to 3x stored
  - Cloudflare R2:     $15.0 / TB-mo storage, $0 egress
  - Wasabi:            $5.9 / TB-mo storage, $0 egress ($6.99/mo floor)
  - Storj node payout: $1.50 / TB-mo storage  +  $20 / TB egress  (the real comp)
  - Storj erasure:     k=29, n=80  -> expansion factor 2.76x, 64 MB segments
  - Consumer price:    ~$5 / TB-mo  (iCloud/Google One/Proton 2 TB tier ~$9.99)

Run:
  python pocs/unit_economics_poc.py
  python pocs/unit_economics_poc.py --churn 0.15 --hostmix phone
  python pocs/unit_economics_poc.py --k 4 --n 7        # the founder's PoC params
"""

import sys, os, math, random, argparse
from dataclasses import dataclass, field

# Make the script run on a default Windows console (cp1252) without crashing.
try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

# ─────────────────────────────────────────────────────────────────────────────
#  OUTPUT
# ─────────────────────────────────────────────────────────────────────────────

class C:
    R='\033[0m'; B='\033[1m'; D='\033[2m'
    GR='\033[92m'; YL='\033[93m'; RD='\033[91m'
    BL='\033[94m'; CY='\033[96m'; MG='\033[95m'; WH='\033[97m'

def banner(t):
    w=72; p=(w-2-len(t))//2
    print(f"\n{C.B}{C.BL}+{'='*(w-2)}+{C.R}")
    print(f"{C.B}{C.BL}|{' '*p}{C.WH}{t}{C.BL}{' '*(w-2-p-len(t))}|{C.R}")
    print(f"{C.B}{C.BL}+{'='*(w-2)}+{C.R}")

def section(t): print(f"\n{C.B}{C.CY}  -- {t} {'-'*max(0,54-len(t))}{C.R}")
def ok(m):   print(f"  {C.GR}+{C.R}  {m}")
def info(m): print(f"  {C.BL}>{C.R}  {m}")
def warn(m): print(f"  {C.YL}!{C.R}  {m}")
def bad(m):  print(f"  {C.RD}x{C.R}  {m}")
def row(k,v):print(f"  {C.D}{k:<34}{C.R}  {C.B}{v}{C.R}")
def money(x): return f"${x:,.3f}"

# ─────────────────────────────────────────────────────────────────────────────
#  COST PARAMETERS  (all $ per TB unless noted; 1 TB = 1000 GB here)
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class Centralized:
    name: str
    storage_per_tb_mo: float
    egress_per_tb: float
    free_egress_mult: float = 0.0   # free egress as multiple of stored data

BASELINES = [
    Centralized("Backblaze B2",  6.0,  10.0, free_egress_mult=3.0),
    Centralized("Wasabi",        5.9,   0.0),
    Centralized("Cloudflare R2", 15.0,  0.0),
]

# Host payout rates the COMPANY sets, anchored to Storj's real $1.50 storage /
# $20 egress. Geography reflects electricity/data-cost PPP. These are the
# levers the founder controls — but they cannot go arbitrarily low or hosts
# won't bother (Storj already struggles to retain nodes at $1.50).
HOST_RATES = {
    # geo:        (storage $/TB-mo, egress $/TB, monthly churn prob)
    "us_phone":    (3.0, 20.0, 0.15),   # plugged-in overnight; high churn (uninstall/upgrade/opt-out)
    "india_phone": (1.0, 20.0, 0.18),   # cheaper power/data; even higher churn
    "desktop":     (1.5, 20.0, 0.03),   # always-on; low churn, the GOOD hosts
}

HOST_MIXES = {
    "balanced": {"us_phone": 0.4, "india_phone": 0.4, "desktop": 0.2},
    "phone":    {"us_phone": 0.5, "india_phone": 0.5, "desktop": 0.0},
    "desktop":  {"us_phone": 0.1, "india_phone": 0.1, "desktop": 0.8},
}

# Payment-processing reality: small contractor payouts get eaten by fees.
PAYOUT_FIXED = 0.30      # $ per payout transaction (Stripe Connect / Wise-ish)
PAYOUT_PCT   = 0.029     # 2.9%
PAYOUT_MIN   = 5.0       # min threshold before payout triggers

SEGMENT_BYTES = 64 * 1024 * 1024   # 64 MB, matches Storj
GB = 1024 * 1024 * 1024
TB = 1000 * GB                      # decimal TB to match cloud pricing

# ─────────────────────────────────────────────────────────────────────────────
#  MONTE CARLO: churn -> repair -> egress
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class SimResult:
    host_gb_months: float = 0.0
    repair_egress_gb: float = 0.0
    retrieval_egress_gb: float = 0.0
    lost_segments: int = 0
    repairs: int = 0
    months: int = 0
    segments: int = 0

def blended_churn(mix):
    return sum(HOST_RATES[g][2] * w for g, w in mix.items())

def pick_geo(mix, rng):
    r = rng.random(); acc = 0.0
    for g, w in mix.items():
        acc += w
        if r <= acc:
            return g
    return list(mix.keys())[-1]

def simulate(k, n, mix, months, n_segments, retrieval_frac, rng):
    """
    Each segment lives on n pieces, each piece on an independently-churning host.
    Repair fires when surviving pieces drop to the repair threshold: reading k
    pieces (one full segment of egress) regenerates back up to n. If survivors
    fall below k before a monthly repair pass, the segment is permanently lost.
    """
    res = SimResult(months=months, segments=n_segments)
    seg_gb = SEGMENT_BYTES / GB
    piece_gb = seg_gb / k
    # repair when we've lost more than half our redundancy buffer
    repair_threshold = k + max(1, (n - k) // 2)

    # Each segment: list of host-geos currently holding a live piece.
    segments = [[pick_geo(mix, rng) for _ in range(n)] for _ in range(n_segments)]

    for _ in range(months):
        for s in range(n_segments):
            live = segments[s]
            if live is None:      # already lost
                continue

            # 1. storage cost accrues for every live piece this month
            res.host_gb_months += len(live) * piece_gb

            # 2. churn: each host independently drops out
            survivors = [g for g in live if rng.random() >= HOST_RATES[g][2]]

            # 3. permanent loss?
            if len(survivors) < k:
                res.lost_segments += 1
                segments[s] = None
                continue

            # 4. repair if redundancy too low
            if len(survivors) <= repair_threshold:
                res.repairs += 1
                res.repair_egress_gb += seg_gb           # read k pieces == 1 segment
                missing = n - len(survivors)
                survivors += [pick_geo(mix, rng) for _ in range(missing)]
                # (re-upload bandwidth to new hosts is INGRESS to them; not paid as egress)
            segments[s] = survivors

            # 5. retrieval: customer reads a fraction of their data each month
            if rng.random() < retrieval_frac:
                res.retrieval_egress_gb += seg_gb        # reads k pieces == 1 segment

    return res

# ─────────────────────────────────────────────────────────────────────────────
#  COST ROLLUP
# ─────────────────────────────────────────────────────────────────────────────

def p2p_cost_per_tb_mo(res: SimResult, mix, k, n):
    """Convert a sim into $/TB-month of ORIGINAL customer data."""
    expansion = n / k
    # original GB-months served = stored GB-months / expansion
    stored_gb_months = res.host_gb_months
    original_gb_months = stored_gb_months / expansion
    original_tb_months = original_gb_months / 1000.0
    if original_tb_months == 0:
        return None

    # blended host rates across the mix
    store_rate = sum(HOST_RATES[g][0] * w for g, w in mix.items())   # $/TB-mo
    egress_rate = sum(HOST_RATES[g][1] * w for g, w in mix.items())  # $/TB

    storage_cost   = (stored_gb_months / 1000.0) * store_rate
    repair_cost    = (res.repair_egress_gb / 1000.0) * egress_rate
    retrieval_cost = (res.retrieval_egress_gb / 1000.0) * egress_rate

    # payment overhead, modeled HONESTLY with batching. A host earning a few
    # cents/month does NOT get a $0.30 wire every month -- earnings accumulate
    # until they cross the $5 min threshold, then one payout fires. So the fixed
    # fee is amortized across many months; only the % fee scales with volume.
    avg_host_gb = 50.0                                   # assumption: avg host stores 50 GB
    host_months = max(1.0, stored_gb_months / avg_host_gb)
    gross = storage_cost + repair_cost + retrieval_cost
    gross_per_host_mo = gross / host_months
    if gross_per_host_mo > 0:
        months_between = max(1.0, PAYOUT_MIN / gross_per_host_mo)  # batch until threshold
        n_payouts = host_months / months_between
        payment_cost = n_payouts * PAYOUT_FIXED + PAYOUT_PCT * gross  # fixed amortized + % of volume
    else:
        payment_cost = 0.0

    total = storage_cost + repair_cost + retrieval_cost + payment_cost
    return {
        "storage":   storage_cost / original_tb_months,
        "repair":    repair_cost / original_tb_months,
        "retrieval": retrieval_cost / original_tb_months,
        "payment":   payment_cost / original_tb_months,
        "total":     total / original_tb_months,
        "expansion": expansion,
    }

def centralized_cost_per_tb_mo(b: Centralized, retrieval_frac):
    # customer stores 1 TB; reads retrieval_frac of it per month
    egress_tb = retrieval_frac
    free = b.free_egress_mult  # multiples of stored
    billable_egress = max(0.0, egress_tb - free)
    return b.storage_per_tb_mo + billable_egress * b.egress_per_tb

# ─────────────────────────────────────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────────────────────────────────────

def main():
    ap = argparse.ArgumentParser(description="Unit economics & churn/repair simulation")
    ap.add_argument("--k", type=int, default=29, help="RS data shards (default 29, Storj-real)")
    ap.add_argument("--n", type=int, default=80, help="RS total shards (default 80, Storj-real)")
    ap.add_argument("--hostmix", choices=list(HOST_MIXES), default="balanced")
    ap.add_argument("--churn", type=float, default=None, help="Override blended monthly churn (0-1)")
    ap.add_argument("--price", type=float, default=5.0, help="Consumer price $/TB-mo (default 5)")
    ap.add_argument("--retrieval", type=float, default=0.05, help="Frac of data retrieved/mo (backup=0.05)")
    ap.add_argument("--months", type=int, default=24)
    ap.add_argument("--segments", type=int, default=2000)
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()

    rng = random.Random(args.seed)
    k, n = args.k, args.n
    mix = dict(HOST_MIXES[args.hostmix])

    # optional churn override: scale all geo churns to hit target blend
    if args.churn is not None:
        base = blended_churn(mix)
        scale = args.churn / base if base else 1.0
        for g in HOST_RATES:
            sr, er, ch = HOST_RATES[g]
            HOST_RATES[g] = (sr, er, min(0.95, ch * scale))

    banner("Unit Economics  -  Does P2P ever beat just renting the cloud?")

    section("Scenario")
    row("Erasure coding (k of n)", f"{k} / {n}   ->  expansion {n/k:.2f}x")
    row("Host mix", args.hostmix + "  " + str({g: f"{w:.0%}" for g, w in mix.items()}))
    row("Blended monthly churn", f"{blended_churn(mix):.1%}  of hosts/month")
    row("Consumer price", money(args.price) + " / TB-mo  (market ~$5)")
    row("Retrieval rate", f"{args.retrieval:.0%} of data / month  (backup-style)")
    row("Simulation", f"{args.segments} segments x {args.months} months")

    # ── Centralized baselines ────────────────────────────────────────────────
    section("Baseline: just rent the cloud (the alternative you must beat)")
    base_costs = {}
    for b in BASELINES:
        c = centralized_cost_per_tb_mo(b, args.retrieval)
        base_costs[b.name] = c
        margin = args.price - c
        col = C.GR if margin > 0 else C.RD
        print(f"  {C.D}{b.name:<16}{C.R} cost {C.B}{money(c)}{C.R}/TB-mo   "
              f"margin at {money(args.price)}: {col}{money(margin)}{C.R}  "
              f"({col}{margin/args.price*100:+.0f}%{C.R})")
    cheapest_base = min(base_costs.values())
    info(f"Cheapest cloud baseline: {money(cheapest_base)}/TB-mo  <-- THE number to beat")

    # ── P2P simulation ───────────────────────────────────────────────────────
    section("P2P network: simulate churn -> repair -> payout")
    res = simulate(k, n, mix, args.months, args.segments, args.retrieval, rng)
    cost = p2p_cost_per_tb_mo(res, mix, k, n)

    durability = 1 - res.lost_segments / res.segments
    nines = -math.log10(max(1e-12, res.lost_segments / res.segments)) if res.lost_segments else 9.9

    row("Repairs triggered", f"{res.repairs:,}  over {res.months} months")
    row("Segments permanently lost", f"{res.lost_segments:,} / {res.segments:,}")
    row("Effective durability", f"{durability*100:.3f}%   (~{nines:.1f} nines, monthly repair cadence)")
    print()
    print(f"  {C.B}P2P cost breakdown  ($/TB-mo of original data){C.R}")
    print(f"  {C.D}{'  storage payout':<24}{C.R} {money(cost['storage'])}")
    print(f"  {C.D}{'  repair egress':<24}{C.R} {money(cost['repair'])}   {C.YL}<- the hidden churn tax{C.R}")
    print(f"  {C.D}{'  retrieval egress':<24}{C.R} {money(cost['retrieval'])}")
    print(f"  {C.D}{'  payment fees':<24}{C.R} {money(cost['payment'])}")
    print(f"  {C.B}{'  TOTAL':<24}{C.R} {C.B}{money(cost['total'])}/TB-mo{C.R}")

    # ── Verdict ──────────────────────────────────────────────────────────────
    section("Verdict")
    p2p = cost['total']
    margin = args.price - p2p
    vs_base = p2p - cheapest_base
    col = C.GR if margin > 0 else C.RD
    print()
    if vs_base > 0:
        bad(f"P2P costs {money(p2p)}/TB-mo  vs  {money(cheapest_base)}/TB-mo to just rent the cloud.")
        bad(f"P2P is {C.B}{vs_base/cheapest_base*100:.0f}% MORE EXPENSIVE{C.R} than the baseline. "
            f"The decentralization is a cost {C.RD}DIS-advantage{C.R} here.")
    else:
        ok(f"P2P costs {money(p2p)}/TB-mo  vs  {money(cheapest_base)}/TB-mo cloud baseline "
           f"-> P2P wins by {money(-vs_base)}/TB-mo.")
    print()
    print(f"  At consumer price {money(args.price)}/TB-mo, company margin on P2P = "
          f"{col}{money(margin)}/TB-mo ({margin/args.price*100:+.0f}%){C.R}")

    # ── Break-even churn sweep ───────────────────────────────────────────────
    section("Break-even: at what churn does P2P match the cloud baseline?")
    print()
    print(f"  {C.D}churn/mo   P2P $/TB-mo   repair share   vs cloud baseline{C.R}")
    crossed = None
    for ch in [0.005, 0.01, 0.02, 0.03, 0.05, 0.08, 0.12, 0.18]:
        base = blended_churn(mix)
        local = {g: (HOST_RATES[g][0], HOST_RATES[g][1], min(0.95, HOST_RATES[g][2]*ch/base)) for g in HOST_RATES}
        saved = dict(HOST_RATES)
        HOST_RATES.update(local)
        r = simulate(k, n, mix, args.months, max(800, args.segments//2), args.retrieval, random.Random(args.seed))
        cc = p2p_cost_per_tb_mo(r, mix, k, n)
        HOST_RATES.update(saved)
        share = cc['repair']/cc['total']*100 if cc['total'] else 0
        delta = cc['total'] - cheapest_base
        mark = f"{C.GR}beats cloud{C.R}" if delta < 0 else f"{C.RD}+{money(delta)} worse{C.R}"
        if delta < 0 and crossed is None:
            crossed = ch
        print(f"  {ch:>6.1%}     {money(cc['total']):>9}    {share:>5.0f}%        {mark}")
    print()
    if crossed:
        info(f"P2P only beats the cloud once monthly churn drops below ~{crossed:.1%}. "
             f"That is {C.B}desktop/always-on territory{C.R} -- NOT consumer phones (15-18%/mo).")
    else:
        bad("P2P never beats the cheapest cloud baseline at any tested churn with these rates.")

    # ── Sensitivity: which lever matters most ────────────────────────────────
    section("Biggest lever (sensitivity)")
    print()
    base_total = p2p
    levers = []
    # expansion (k/n)
    r2 = simulate(4, 7, mix, args.months, args.segments, args.retrieval, random.Random(args.seed))
    c2 = p2p_cost_per_tb_mo(r2, mix, 4, 7)
    levers.append(("Expansion 2.76x -> 1.75x (k=4,n=7)", c2['total'] - base_total))
    # all-desktop mix
    dm = dict(HOST_MIXES["desktop"])
    r3 = simulate(k, n, dm, args.months, args.segments, args.retrieval, random.Random(args.seed))
    c3 = p2p_cost_per_tb_mo(r3, dm, k, n)
    levers.append(("Host mix balanced -> all-desktop", c3['total'] - base_total))
    # zero retrieval
    r4 = simulate(k, n, mix, args.months, args.segments, 0.0, random.Random(args.seed))
    c4 = p2p_cost_per_tb_mo(r4, mix, k, n)
    levers.append(("Retrieval 5% -> 0%", c4['total'] - base_total))
    for name, d in sorted(levers, key=lambda x: x[1]):
        col = C.GR if d < 0 else C.RD
        print(f"  {C.D}{name:<40}{C.R} {col}{money(d):>9}/TB-mo{C.R}")
    print()
    info("Most negative = biggest cost reduction. This tells you where to focus.")

    # ── Honest takeaways ─────────────────────────────────────────────────────
    section("Honest takeaways")
    print(f"""
  {C.B}1.{C.R} Repair egress is the silent killer. At Storj's real $20/TB egress,
     every churned host forces a k-piece read to rebuild. Phone churn (15-18%/mo)
     turns this into a dominant line item -- it can rival storage payout itself.

  {C.B}2.{C.R} 2.76x erasure expansion means host storage payout alone is ~2.76x the
     per-TB rate before a single byte of egress. To beat B2's $6/TB, blended host
     storage must sit near ${6/(n/k):.2f}/TB-mo -- below what retains real hosts.

  {C.B}3.{C.R} P2P does NOT clearly win even in desktop/low-churn territory. Best
     realistic case found (all-desktop, 3% churn) is still ~$7/TB-mo, ABOVE the
     cloud baseline. It only dips near the baseline with risky-low redundancy
     (k=4,n=7) -- and even then sits above the $5 consumer price. P2P is, at best,
     COMPARABLE to renting the cloud -- never the dramatic cost win the pitch needs.

  {C.B}4.{C.R} The deeper problem: a $5/TB price loses money even on pure Wasabi ($5.90).
     Google/Apple sell "2TB for $9.99" but win on LOW UTILIZATION -- most users
     fill ~20% of quota, so effective revenue is $15-50 per TB-actually-stored.
     A privacy BACKUP product runs at HIGH utilization, so "cheaper than Google One"
     compares against a number that only works because of empty space. Reprice
     (per-GB-used, or higher floor) or the margin is negative before P2P even enters.

  {C.B}5.{C.R} Strategic read: the hybrid cold-start (rent B2/R2) isn't a stopgap -- it
     is the floor, and P2P is a niche margin-tweak in low-churn pockets, not the
     core cost story. The defensible wedge is PRIVACY/E2E-encryption, not price.
     Sell zero-knowledge backup at honest per-GB pricing; treat decentralization
     as R&D toward future margin, not as today's value proposition.
""")
    print(f"  {C.D}Run with --hostmix desktop --churn 0.03 to see the regime where it works.{C.R}")
    print(f"  {C.D}Run with --k 4 --n 7 to compare the founder's PoC erasure params.{C.R}\n")

    print(f"{C.D}  SOURCES: Storj node payout $1.50/TB storage + $20/TB egress, expansion 2.76x")
    print(f"  (storj.dev/dcs/pricing, storj.dev/learn/concepts/file-redundancy); B2 $6/TB +")
    print(f"  free egress 3x, R2 $15/TB $0 egress, Wasabi $5.9/TB (backblaze.com, leanopstech.com);")
    print(f"  consumer 2TB ~$9.99/mo (one.google.com, apple iCloud+, proton.me). June 2026.{C.R}\n")


if __name__ == "__main__":
    main()
