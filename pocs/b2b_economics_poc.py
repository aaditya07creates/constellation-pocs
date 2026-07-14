#!/usr/bin/env python3
"""
B2B Economics Model — Zero-Knowledge Compliance Storage (per-seat SaaS)
======================================================================
The consumer P2P thesis failed three ways (see unit_economics_poc.py). This
models the pivot: sell zero-knowledge, data-residency-compliant storage to
REGULATED BUSINESSES on a per-seat plan, running on rented cloud (not P2P).

Why this escapes the cost floor that killed consumer:
  - Per-SEAT pricing ($/user/mo), not per-GB
  - Business users barely fill their quota -> low utilization works FOR you
  - Buyers compare you to a fine/breach, not to Dropbox's price

Grounded inputs (June 2026), SOURCES at bottom:
  - Tresorit Business: $19-24 / user / mo, 2-3 TB quota  (the direct comp)
  - Backblaze B2: $6 / TB-mo wholesale storage  (your real cost base)
  - Market: data-residency compliance tooling $72B (2025) -> $228B (2030), ~26%/yr
  - Wedge: India DPDPA just in force; APAC fastest-growing sovereignty market

Run:
  python pocs/b2b_economics_poc.py
  python pocs/b2b_economics_poc.py --price 12 --util 0.4   # cheaper India-SMB plan
"""

import sys, argparse

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

class C:
    R='\033[0m'; B='\033[1m'; D='\033[2m'
    GR='\033[92m'; YL='\033[93m'; RD='\033[91m'; BL='\033[94m'; CY='\033[96m'; WH='\033[97m'

def banner(t):
    w=72; p=(w-2-len(t))//2
    print(f"\n{C.B}{C.BL}+{'='*(w-2)}+{C.R}")
    print(f"{C.B}{C.BL}|{' '*p}{C.WH}{t}{C.BL}{' '*(w-2-p-len(t))}|{C.R}")
    print(f"{C.B}{C.BL}+{'='*(w-2)}+{C.R}")
def section(t): print(f"\n{C.B}{C.CY}  -- {t} {'-'*max(0,54-len(t))}{C.R}")
def ok(m):  print(f"  {C.GR}+{C.R}  {m}")
def warn(m):print(f"  {C.YL}!{C.R}  {m}")
def bad(m): print(f"  {C.RD}x{C.R}  {m}")
def info(m):print(f"  {C.BL}>{C.R}  {m}")
def row(k,v):print(f"  {C.D}{k:<36}{C.R}  {C.B}{v}{C.R}")
def usd(x): return f"${x:,.2f}"

def main():
    ap = argparse.ArgumentParser(description="B2B per-seat compliance storage economics")
    ap.add_argument("--price",   type=float, default=12.0, help="$/user/mo (Tresorit $19-24; India-SMB wedge cheaper)")
    ap.add_argument("--quota",   type=float, default=2.0,  help="TB quota per user")
    ap.add_argument("--util",    type=float, default=0.20, help="Fraction of quota actually used (biz ~15-25 pct)")
    ap.add_argument("--redund",  type=float, default=2.0,  help="Storage redundancy mult (multi-region/provider)")
    ap.add_argument("--cloud",   type=float, default=6.0,  help="$/TB-mo wholesale storage (B2=6)")
    ap.add_argument("--support", type=float, default=2.0,  help="$/user/mo support+app infra+payment")
    ap.add_argument("--seats",   type=int,   default=2000, help="Total paying seats to model")
    ap.add_argument("--fixed",   type=float, default=20000.0, help="$/mo fixed overhead (certs, salaries, audits)")
    ap.add_argument("--cac",     type=float, default=400.0, help="$ customer acquisition cost per seat")
    ap.add_argument("--churn",   type=float, default=0.02, help="Monthly logo churn (B2B SaaS ~1-3 pct)")
    args = ap.parse_args()

    banner("B2B Economics  -  Zero-Knowledge Compliance Storage (per seat)")

    section("Plan assumptions")
    row("Price per seat", usd(args.price) + " / user / mo")
    row("Quota per seat", f"{args.quota:.1f} TB")
    row("Actual utilization", f"{args.util:.0%}  -> {args.quota*args.util:.2f} TB stored/user")
    row("Storage redundancy", f"{args.redund:.1f}x  (multi-region for durability)")
    row("Wholesale cloud cost", usd(args.cloud) + " / TB-mo")
    row("Comp: Tresorit Business", "$19-24 / user / mo")

    # ── Per-seat unit economics ──────────────────────────────────────────────
    section("Per-seat unit economics (monthly)")
    stored_tb = args.quota * args.util
    storage_cost = stored_tb * args.redund * args.cloud
    variable_cost = storage_cost + args.support
    gross = args.price - variable_cost
    margin = gross / args.price if args.price else 0

    row("Revenue / seat", usd(args.price))
    print(f"  {C.D}{'  storage cost (used x redund x cloud)':<36}{C.R}  {usd(storage_cost)}")
    print(f"  {C.D}{'  support + infra + payment':<36}{C.R}  {usd(args.support)}")
    row("Variable cost / seat", usd(variable_cost))
    col = C.GR if gross > 0 else C.RD
    print(f"  {C.B}{'  Gross profit / seat':<36}{C.R}  {col}{usd(gross)}  ({margin*100:+.0f}% margin){C.R}")
    print()
    if margin >= 0.7:
        ok(f"~{margin*100:.0f}% gross margin — healthy SaaS economics. Per-seat + low utilization is the escape.")
    elif margin > 0:
        warn(f"{margin*100:.0f}% gross margin — positive but thin; price or utilization needs work.")
    else:
        bad("Negative gross margin — even per-seat doesn't close at these inputs.")

    # Worst case: user fills entire quota
    full_cost = args.quota * args.redund * args.cloud + args.support
    full_gross = args.price - full_cost
    fcol = C.GR if full_gross > 0 else C.RD
    print(f"  {C.D}Stress: if a seat FILLS the {args.quota:.0f}TB quota -> cost {usd(full_cost)}, "
          f"gross {fcol}{usd(full_gross)}{C.R}{C.D} (mitigate w/ overage pricing){C.R}")

    # ── Business rollup ──────────────────────────────────────────────────────
    section("Business at scale")
    mrr = args.price * args.seats
    gp_month = gross * args.seats
    net = gp_month - args.fixed
    breakeven_seats = args.fixed / gross if gross > 0 else float('inf')
    ncol = C.GR if net > 0 else C.RD

    row("Paying seats", f"{args.seats:,}")
    row("MRR (revenue)", usd(mrr))
    row("Gross profit / mo", usd(gp_month))
    row("Fixed overhead / mo", usd(args.fixed) + "  (certs, audits, salaries)")
    print(f"  {C.B}{'  Net / mo':<36}{C.R}  {ncol}{usd(net)}{C.R}")
    if gross > 0:
        info(f"Breakeven at ~{breakeven_seats:,.0f} paying seats "
             f"(~{breakeven_seats/8:,.0f} customers @ avg 8 seats).")

    # ── LTV / CAC sanity ─────────────────────────────────────────────────────
    section("LTV / CAC (is growth fundable?)")
    lifetime_mo = 1/args.churn if args.churn else 999
    ltv = gross * lifetime_mo
    ratio = ltv / args.cac if args.cac else 0
    payback = args.cac / gross if gross > 0 else float('inf')
    row("Monthly logo churn", f"{args.churn:.0%}  -> avg life {lifetime_mo:.0f} mo")
    row("LTV / seat (gross)", usd(ltv))
    row("CAC / seat", usd(args.cac))
    rcol = C.GR if ratio >= 3 else (C.YL if ratio >= 1 else C.RD)
    print(f"  {C.B}{'  LTV : CAC':<36}{C.R}  {rcol}{ratio:.1f} : 1{C.R}  "
          f"{C.D}(SaaS rule of thumb: >=3:1 good){C.R}")
    print(f"  {C.D}{'  CAC payback':<36}{C.R}  {payback:.1f} months")

    # ── Honest hard truths (the part that doesn't show up in the math) ───────
    section("Hard truths the spreadsheet hides")
    print(f"""
  {C.B}1.{C.R} The margin is real, but the MOAT is certifications, not code. Enterprises
     buy SOC 2 / ISO 27001 / audit trails / SSO / an SLA / a support line. That is
     time + money + a compliance hire — the {usd(args.fixed)}/mo fixed cost above is
     optimistic until those exist. The tech is the easy 20%.

  {C.B}2.{C.R} Your "digital dust = residency law doesn't apply" claim is now LOAD-BEARING
     for the sale and is currently overclaimed. Reframe to Tresorit's honest model:
     "compliant BY DESIGN" (certified), NOT "the law doesn't apply." Needs real
     privacy counsel BEFORE the first sales call. Selling non-compliance = lawsuit.

  {C.B}3.{C.R} Decentralization is a LIABILITY here, not a feature. "Your data is on
     strangers' phones" makes a compliance officer more nervous, not less. Run on
     rented cloud with residency-aware routing. Keep P2P as future R&D only.

  {C.B}4.{C.R} Enterprise sales = 6-18 mo cycles, security reviews, procurement. Different
     skill than building. You will need a sales/compliance co-founder. Start with
     SMBs (clinics, law firms, fintechs) in a fresh-regulation market (India DPDPA)
     where the urgency is high and incumbents (Tresorit) aren't focused.
""")
    print(f"  {C.D}Try: --price 19 --util 0.15  (Tresorit-level)  or  --price 9 --util 0.3 (aggressive India SMB){C.R}")
    print(f"\n{C.D}  SOURCES: Tresorit Business $19-24/user/mo (tresorit.com/m/pricing/business);")
    print(f"  B2 $6/TB (backblaze.com); residency-compliance market $72B->$228B 2025-30, 120+")
    print(f"  data-protection laws (mordorintelligence.com); BYOK/HYOK + Schrems II/CLOUD Act")
    print(f"  enterprise demand (kiteworks.com, Gartner). June 2026.{C.R}\n")

if __name__ == "__main__":
    main()
