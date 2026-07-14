#!/usr/bin/env python3
"""
Proof of Storage — Merkle Challenge-Response PoC
=================================================
Is it foolproof? No. Is it economically rational-proof? Yes.

Honest hosting cost:  ~0 (read one chunk, compute one hash)
Cheating cost:        cloud bill + server + latency risk + reward loss

The asymmetry makes honesty the dominant strategy.
This is the same security model as Bitcoin — not perfect,
but making attacks more expensive than any possible reward.

Four host types tested here:
  HonestHost    — stores full shard, always passes
  Fabricator    — deleted shard, returns random responses
  PartialHost   — kept 50% of chunks, deleted the rest
  LazyHost      — outsourced shard to cloud (~400ms latency)
"""

import os, hashlib, time, random
from dataclasses import dataclass

# ══════════════════════════════════════════════════════════════════════
#  TERMINAL OUTPUT
# ══════════════════════════════════════════════════════════════════════

class C:
    R='\033[0m'; B='\033[1m'; D='\033[2m'
    GR='\033[92m'; YL='\033[93m'; RD='\033[91m'
    BL='\033[94m'; CY='\033[96m'; MG='\033[95m'; WH='\033[97m'

def banner(t):
    w=64; p=(w-2-len(t))//2
    print(f"\n{C.B}{C.BL}╔{'═'*(w-2)}╗{C.R}")
    print(f"{C.B}{C.BL}║{' '*p}{C.WH}{t}{C.BL}{' '*(w-2-p-len(t))}║{C.R}")
    print(f"{C.B}{C.BL}╚{'═'*(w-2)}╝{C.R}")

def section(t): print(f"\n{C.B}{C.CY}  ┌─ {t}{C.R}")
def ok(m):    print(f"  {C.GR}✓{C.R}  {m}")
def info(m):  print(f"  {C.BL}→{C.R}  {m}")
def row(k,v): print(f"  {C.D}{k:<28}{C.R}  {C.B}{v}{C.R}")
def hs(n):
    for u in ('B','KB','MB'):
        if n < 1024: return f"{n:.0f} {u}"
        n /= 1024
    return f"{n:.1f} GB"

def sha8(d): return hashlib.sha256(d).hexdigest()[:8]

# ══════════════════════════════════════════════════════════════════════
#  MERKLE TREE
#
#  Each leaf   = SHA-256(chunk_bytes)
#  Each parent = SHA-256(left_child || right_child)
#  Tree padded to next power of 2 with zero-hash leaves.
#
#  Core security property:
#    To forge a valid proof for chunk C at position i you must either:
#      (a) possess the actual bytes of chunk C, OR
#      (b) find a SHA-256 preimage — computationally infeasible (2^256 ops)
# ══════════════════════════════════════════════════════════════════════

CHUNK_SIZE = 64   # bytes per chunk for demo; production: 512 B – 4 KB

_H = lambda d: hashlib.sha256(d).digest()

def chunk_shard(shard: bytes) -> list:
    n = CHUNK_SIZE
    chunks = [shard[i:i+n] for i in range(0, len(shard), n)]
    if chunks and len(chunks[-1]) < n:
        chunks[-1] = chunks[-1].ljust(n, b'\x00')
    return chunks

def build_tree(chunks: list) -> list:
    """
    Returns list-of-levels. levels[0] = leaf hashes, levels[-1] = [root].
    """
    p2 = 1
    while p2 < len(chunks): p2 <<= 1
    leaves = [_H(c) for c in chunks] + [bytes(32)] * (p2 - len(chunks))
    levels = [leaves[:]]
    cur = leaves
    while len(cur) > 1:
        cur = [_H(cur[i] + cur[i+1]) for i in range(0, len(cur), 2)]
        levels.append(cur[:])
    return levels

def root_hash(chunks: list) -> bytes:
    return build_tree(chunks)[-1][0]

def make_proof(chunks: list, idx: int) -> list:
    """
    Authentication path for chunk at idx.
    Returns [sibling_hash, …] — direction is derived from idx during verification,
    not stored here. This means check_proof(root, data, idx, proof) REQUIRES the
    correct idx to produce the right hash combinations.
    """
    levels = build_tree(chunks)
    proof, i = [], idx
    for level in levels[:-1]:
        sib = level[i + 1] if i % 2 == 0 else level[i - 1]
        proof.append(sib)
        i //= 2
    return proof

def check_proof(root: bytes, chunk_bytes: bytes, idx: int, proof: list) -> bool:
    """
    Verify chunk_bytes at position idx is in the tree with given root.
    Direction at each level is DERIVED from idx — not stored in proof —
    so passing the wrong idx genuinely changes the hash computation and fails.
    """
    current = _H(chunk_bytes)
    i = idx
    for sib in proof:
        if i % 2 == 0:
            current = _H(current + sib)   # current is left child
        else:
            current = _H(sib + current)   # current is right child
        i //= 2
    return current == root

# ══════════════════════════════════════════════════════════════════════
#  CHALLENGE-RESPONSE PROTOCOL
#
#  Three components work together:
#
#  1. Fresh nonce R  →  prevents precomputation
#       chunk_idx = int(SHA256(R)[:4]) mod N
#       Host cannot predict which chunk to fake before seeing R.
#
#  2. Response hash = SHA256(R || chunk_data)
#       Binds nonce to specific chunk bytes. Old responses are useless.
#       NOTE: this check alone is insufficient — see "why both" demo below.
#
#  3. Merkle proof  →  proves chunk sits at the correct position
#       in the exact shard the coordinator registered.
#       Without real shard data, the proof chain cannot connect to root.
# ══════════════════════════════════════════════════════════════════════

TIMEOUT_MS = 300   # 300ms for demo. Production: 30 seconds.

def gen_challenge(n_chunks: int) -> tuple:
    nonce = os.urandom(32)
    idx   = int.from_bytes(_H(nonce)[:4], 'big') % n_chunks
    return nonce, idx

def honest_respond(shard: bytes, nonce: bytes, idx: int) -> tuple:
    """Compute the correct challenge response."""
    chunks     = chunk_shard(shard)
    chunk      = chunks[idx]
    resp_hash  = _H(nonce + chunk)
    proof      = make_proof(chunks, idx)
    return resp_hash, chunk, proof

def verify_response(root: bytes, nonce: bytes, idx: int,
                    resp_hash: bytes, chunk: bytes, proof: list) -> tuple:
    """
    Coordinator verifies response. Returns (passed, reason).
    Both checks must pass — see why_both_checks_needed() below.
    """
    if _H(nonce + chunk) != resp_hash:
        return False, "hash mismatch: chunk data does not match nonce binding"
    if not check_proof(root, chunk, idx, proof):
        return False, "Merkle proof invalid: chunk not authenticated in shard tree"
    return True, "verified"

# ══════════════════════════════════════════════════════════════════════
#  SIMULATED HOSTS — four archetypes
# ══════════════════════════════════════════════════════════════════════

class HonestHost:
    label = "Honest host"
    color = C.GR
    desc  = "stores full shard, responds immediately and correctly"

    def __init__(self, shard):
        self.shard = shard

    def respond(self, nonce, idx, _timeout):
        return honest_respond(self.shard, nonce, idx)


class FabricatorHost:
    """
    Deleted shard immediately after setup. No data at all.
    Returns a random chunk with a self-consistent hash and a gibberish proof.

    Why hash check passes:   resp_hash = SHA256(nonce || fake_chunk) is internally
                             consistent — it's a valid hash OF THE FAKE CHUNK.
    Why Merkle check fails:  random proof hashes cannot connect to the real root.
                             This is why the Merkle proof is essential, not optional.
    """
    label = "Fabricator"
    color = C.RD
    desc  = "deleted shard, fabricates random response each time"

    def __init__(self, n_chunks):
        self.n = n_chunks

    def respond(self, nonce, idx, _timeout):
        fake       = os.urandom(CHUNK_SIZE)
        fake_hash  = _H(nonce + fake)                                  # consistent but fake
        fake_proof = [os.urandom(32) for _ in range(8)]  # gibberish
        return fake_hash, fake, fake_proof


class PartialHost:
    """
    Deleted half the chunks to reclaim space. Responds correctly for
    chunks it kept; fabricates for missing ones.

    Why it partially passes:   has real data + real Merkle tree for kept chunks.
    Why it partially fails:    Merkle proofs for deleted chunks require the full
                               tree — which it no longer has.
    """
    label = "Partial host"
    color = C.YL
    desc  = "kept 50% of chunks, deleted rest to save storage space"

    def __init__(self, shard):
        chunks    = chunk_shard(shard)
        n         = len(chunks)
        kept      = set(random.sample(range(n), n // 2))
        self.shard = shard    # needed to build proofs for kept chunks
        self.n     = n
        self.kept  = kept

    def respond(self, nonce, idx, _timeout):
        if idx in self.kept:
            return honest_respond(self.shard, nonce, idx)
        # Missing chunk — fabricate with zeros, will fail Merkle check
        fake = bytes(CHUNK_SIZE)
        return _H(nonce + fake), fake, [bytes(32)] * 8


class LazyHost:
    """
    Outsourced the shard to cheap cloud storage (e.g. S3 Glacier-style).
    Has the real data but must fetch it remotely — adds ~400ms round-trip.

    Why it fails here:       400ms fetch > 300ms timeout.
    Honest hosting cost:     ~0ms (local read).
    Cloud outsourcing cost:  cloud subscription + bandwidth + timeout risk.

    Important caveat:        With the production 30s timeout and small shards,
                             a very fast cloud host COULD pass. Mitigation:
                             bandwidth challenges + larger chunk sizes.
    """
    label = "Lazy host (outsourced)"
    color = C.MG
    desc  = f"shard stored remotely, ~400ms retrieval > {TIMEOUT_MS}ms limit"

    def __init__(self, shard, latency_ms=400):
        self.shard      = shard
        self.latency_ms = latency_ms

    def respond(self, nonce, idx, _timeout):
        time.sleep(self.latency_ms / 1000)   # simulate cloud round-trip
        return honest_respond(self.shard, nonce, idx)

# ══════════════════════════════════════════════════════════════════════
#  CHALLENGE RUNNER
# ══════════════════════════════════════════════════════════════════════

@dataclass
class Result:
    passed: bool
    reason: str
    ms:     float
    idx:    int

def run_challenges(host, root: bytes, n_chunks: int, rounds: int) -> list:
    results = []
    for _ in range(rounds):
        nonce, idx = gen_challenge(n_chunks)
        t0 = time.perf_counter()
        try:
            rh, chunk, proof = host.respond(nonce, idx, TIMEOUT_MS)
            ms = (time.perf_counter() - t0) * 1000
            if ms > TIMEOUT_MS:
                results.append(Result(False, f"timeout ({ms:.0f}ms > {TIMEOUT_MS}ms limit)", ms, idx))
                continue
            passed, reason = verify_response(root, nonce, idx, rh, chunk, proof)
            results.append(Result(passed, reason, ms, idx))
        except Exception as e:
            ms = (time.perf_counter() - t0) * 1000
            results.append(Result(False, f"exception: {e}", ms, idx))
    return results

def tier(score: float) -> str:
    if score >= 0.97: return f"{C.MG}Platinum  1.75×  pay rate{C.R}"
    if score >= 0.90: return f"{C.GR}Gold      1.50×  pay rate{C.R}"
    if score >= 0.75: return f"{C.BL}Silver    1.25×  pay rate{C.R}"
    if score >= 0.60: return f"{C.YL}Bronze    1.00×  pay rate{C.R}"
    return f"{C.RD}Suspended 0.00×  pay rate — shard redistributed{C.R}"

# ══════════════════════════════════════════════════════════════════════
#  MAIN
# ══════════════════════════════════════════════════════════════════════

N_ROUNDS = 20

def main():
    random.seed(7)
    banner("Proof of Storage  —  Merkle Challenge-Response PoC")

    # ── Shard setup ────────────────────────────────────────────────────
    section("Shard Setup")
    shard  = os.urandom(4 * 1024)   # 4 KB test shard
    chunks = chunk_shard(shard)
    root   = root_hash(chunks)
    n      = len(chunks)
    depth  = len(make_proof(chunks, 0))
    proof_bytes = depth * 32

    row("Shard size",              hs(len(shard)))
    row("Chunk size",              f"{CHUNK_SIZE} bytes  →  {n} total chunks")
    row("Merkle root stored at",   f"coordinator only  ({sha8(root)}…)")
    row("Merkle tree depth",       f"{depth} levels  (log₂ {n})")
    row("Proof size per challenge", f"{proof_bytes} bytes  ({depth} × 32 byte hashes)")
    row("Timeout window",          f"{TIMEOUT_MS} ms  (production: 30 seconds)")

    print(f"\n  {C.D}Proof grows as log₂(chunks). A 1 GB shard still needs only ~{int(round(1024*1024*1024/CHUNK_SIZE)).bit_length()*32} bytes.{C.R}")

    # ── Merkle self-test (tamper detection) ────────────────────────────
    section("Merkle Tamper Detection  —  Self-Test")
    ti = 17
    tp = make_proof(chunks, ti)

    r1 = check_proof(root, chunks[ti], ti, tp)
    ok(f"Correct chunk at idx {ti}         → {'PASS' if r1 else 'FAIL'}  (expected: PASS)")

    tampered = bytearray(chunks[ti]); tampered[0] ^= 0xFF
    r2 = check_proof(root, bytes(tampered), ti, tp)
    ok(f"Chunk {ti} with 1 flipped bit     → {'PASS' if r2 else 'FAIL'}  (expected: FAIL)  tamper detected")

    # Position binding: chunk[ti] data with chunk[ti+1]'s proof should fail
    proof_wrong = make_proof(chunks, (ti + 1) % n)
    r3 = check_proof(root, chunks[ti], (ti + 1) % n, proof_wrong)
    (ok if not r3 else warn)(f"Chunk {ti} data, chunk {(ti+1)%n} proof      → {'PASS' if r3 else 'FAIL'}  (expected: FAIL)  position binding works")

    # ── Why both checks are needed ─────────────────────────────────────
    section("Why Both Checks Are Necessary  —  Critical Demo")
    info("A cheater can always make a 'valid' hash for any fake chunk they invent:")
    nonce_x, idx_x = gen_challenge(n)
    fake         = os.urandom(CHUNK_SIZE)
    fake_hash    = _H(nonce_x + fake)       # perfectly valid hash binding...
    fake_proof   = [os.urandom(32)] * depth          # gibberish random hashes

    hash_ok   = _H(nonce_x + fake) == fake_hash   # this PASSES
    merkle_ok = check_proof(root, fake, idx_x, fake_proof)  # this FAILS

    print(f"\n  {C.D}Fabricated chunk, internally consistent hash:{C.R}")
    print(f"  {C.D}  Hash check alone:   {C.GR+'PASS'+C.R if hash_ok else C.RD+'FAIL'+C.R}  ← any attacker can pass this with any data they invent{C.D}{C.R}")
    print(f"  {C.D}  Merkle proof check: {C.GR+'PASS'+C.R if merkle_ok else C.RD+'FAIL'+C.R}  ← requires real shard data to construct valid path to root{C.D}{C.R}")
    print(f"\n  {C.B}Conclusion:{C.R} hash check proves freshness (binds nonce).")
    print(f"  {C.B}          {C.R}  Merkle proof proves possession (binds to registered shard).")
    print(f"  {C.B}          {C.R}  Both are required. Neither alone is sufficient.")

    # ── Precomputation prevention ──────────────────────────────────────
    section("Precomputation Prevention  —  Fresh Nonce Demo")
    info("Three independent challenges against the same shard:")
    print()
    for i in range(3):
        nonce_i, idx_i = gen_challenge(n)
        print(f"  {C.D}Challenge {i+1}:  "
              f"nonce = {sha8(nonce_i)}  "
              f"→  challenges chunk [{idx_i:3d}]  "
              f"(= SHA256(nonce)[:4] mod {n}){C.R}")
    print(f"\n  {C.D}Each nonce is 32 fresh random bytes. Until the coordinator sends it,{C.R}")
    print(f"  {C.D}the host cannot know which chunk index will be requested.{C.R}")
    print(f"  {C.D}Precomputing responses for all {n} possible chunks every {TIMEOUT_MS}ms{C.R}")
    print(f"  {C.D}costs more compute than just honestly storing the shard.{C.R}")

    # ── Four host types ────────────────────────────────────────────────
    hosts = [
        HonestHost(shard),
        FabricatorHost(n),
        PartialHost(shard),
        LazyHost(shard, latency_ms=400),
    ]

    all_results = {}
    for host in hosts:
        section(f"{host.color}{host.label}{C.R}  ·  {C.D}{host.desc}{C.R}")
        results = run_challenges(host, root, n, N_ROUNDS)
        all_results[host.label] = results

        for i, r in enumerate(results, 1):
            status = f"{C.GR}PASS{C.R}" if r.passed else f"{C.RD}FAIL{C.R}"
            detail = f"  {C.D}{r.reason[:58]}{C.R}" if not r.passed else ""
            print(f"  {C.D}#{i:2d}  chunk[{r.idx:3d}]{C.R}  "
                  f"{status}  {C.D}{r.ms:>6.1f}ms{C.R}{detail}")

        passes = sum(1 for r in results if r.passed)
        score  = passes / N_ROUNDS
        avg_ms = sum(r.ms for r in results) / N_ROUNDS
        print(f"\n  Reliability score:  {host.color}{score*100:.0f}%{C.R}"
              f"  ({passes}/{N_ROUNDS} passed,  avg {avg_ms:.1f}ms)")
        print(f"  Tier assignment:    {tier(score)}")

    # ── Summary table ─────────────────────────────────────────────────
    section("Summary Table")
    W = 24
    print(f"\n  {C.B}{'Host':<{W}}  {'Score':>5}  {'Passed':>6}  {'Avg ms':>7}  Tier / outcome{C.R}")
    print(f"  {'─'*W}  {'─'*5}  {'─'*6}  {'─'*7}  {'─'*30}")
    for host in hosts:
        res    = all_results[host.label]
        passes = sum(1 for r in res if r.passed)
        score  = passes / N_ROUNDS
        avg_ms = sum(r.ms for r in res) / N_ROUNDS
        print(f"  {host.color}{host.label:<{W}}{C.R}  "
              f"{score*100:>4.0f}%  "
              f"{passes:>3}/{N_ROUNDS}  "
              f"{avg_ms:>6.0f}ms  "
              f"{tier(score)}")

    # ── Honest security analysis ───────────────────────────────────────
    section("Is It Foolproof?  —  Honest Analysis")
    print(f"""
  {C.B}What it definitively prevents  (cryptographic guarantees):{C.R}
  {C.GR}✓{C.R}  Pure fabrication — forging SHA-256 requires 2²⁵⁶ operations.
      No known hardware can do this in any reasonable timeframe.
  {C.GR}✓{C.R}  Replay attacks — fresh nonce per challenge means any
      response from a previous round is useless for the next.
  {C.GR}✓{C.R}  Chunk substitution — Merkle proof ties a specific chunk
      to a specific position in a specific shard.
  {C.GR}✓{C.R}  Partial deletion — missing chunks cannot produce valid
      Merkle paths without the full tree data.
  {C.GR}✓{C.R}  Tamper detection — a single flipped bit invalidates the
      entire Merkle proof chain up to the root.

  {C.B}What it makes economically irrational  (incentive guarantees):{C.R}
  {C.YL}~{C.R}  Cloud outsourcing — pays cloud fees + risks timeout failures.
      Losing tier = losing the payment multiplier. Never worth it.
  {C.YL}~{C.R}  Precomputation — computing SHA-256(nonce || chunk) for all
      {n} possible challenges every {TIMEOUT_MS}ms costs more than honest storage.
  {C.YL}~{C.R}  Collusion — sharing a shard between hosts still means each
      host must serve its response within the timeout. The coordination
      overhead exceeds the cost of just storing it locally.

  {C.B}Where genuine gaps exist  (honest limitations):{C.R}
  {C.RD}△{C.R}  Fast cloud pass — a host with sub-100ms NVMe cloud and fibre
      uplink COULD pass the timeout. For small shards with a 30s
      production window, this is feasible.
      Mitigation A: bandwidth challenges — require returning full chunk
      bytes, not just a hash. Cloud download + re-upload must beat window.
      Mitigation B: larger chunk sizes for high-value files.

  {C.RD}△{C.R}  Late deletion — host passes all challenges, then deletes and
      re-downloads only at the next challenge deadline. For 4–6h intervals
      the expected gap between challenge and deletion is long.
      Mitigation: variable intervals with some unannounced challenges.

  {C.RD}△{C.R}  Sybil hosts — one operator registers many fake "devices."
      Cannot read data (still encrypted), but can cause reliability
      failures if all fake nodes disappear together.
      Mitigation: device attestation + geographic diversity enforcement.

  {C.B}The core claim:{C.R}
  Honest hosting cost:       read {proof_bytes} bytes + compute {depth} hashes + HTTP POST
  Fabrication attempt:       impossible (SHA-256 preimage resistance)
  Cloud outsourcing:         cloud subscription + latency + tier penalties
  Erasure coding backup:     {n}-1 other nodes can reconstruct any lost shard


  The coordinator only needs k-of-n reliability per host.
  Reed-Solomon erasure coding handles the rest — if k=4 of n=7
  hosts respond to any given user request, the file is served.
    """
    )
    print(f"  Each host only needs to be reliable enough that k survive.\n")


if __name__ == "__main__":
    main()
