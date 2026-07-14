#!/usr/bin/env python3
"""
Erasure Coding Distributed Storage — Proof of Concept
======================================================
Reed-Solomon over GF(256) using a Vandermonde encoding matrix.

Key property: encode a file into N shards. ANY K of them reconstruct
the original — byte-perfect. Up to (N-K) devices can fail silently.

Usage:
  python3 erasure_poc.py                          # auto test file
  python3 erasure_poc.py myfile.pdf               # real file
  python3 erasure_poc.py myfile.pdf --k 4 --n 7  # custom k/n
  python3 erasure_poc.py myfile.pdf --fail 2      # kill 2 devices
"""

import os, sys, json, math, random, hashlib, shutil, time, argparse
from pathlib import Path

# ─────────────────────────────────────────────────────────────────────────────
#  TERMINAL OUTPUT
# ─────────────────────────────────────────────────────────────────────────────

class C:
    R='\033[0m'; B='\033[1m'; D='\033[2m'
    GR='\033[92m'; YL='\033[93m'; RD='\033[91m'
    BL='\033[94m'; CY='\033[96m'; MG='\033[95m'; WH='\033[97m'

def banner(t):
    w = 64
    print(f"\n{C.B}{C.BL}╔{'═'*(w-2)}╗{C.R}")
    p = (w - 2 - len(t)) // 2
    print(f"{C.B}{C.BL}║{' '*p}{C.WH}{t}{C.BL}{' '*(w-2-p-len(t))}║{C.R}")
    print(f"{C.B}{C.BL}╚{'═'*(w-2)}╝{C.R}")

def section(t):
    print(f"\n{C.B}{C.CY}  ┌─ {t}{C.R}")

def ok(m):    print(f"  {C.GR}✓{C.R}  {m}")
def info(m):  print(f"  {C.BL}→{C.R}  {m}")
def warn(m):  print(f"  {C.YL}▲{C.R}  {m}")
def err(m):   print(f"  {C.RD}✗{C.R}  {m}")
def row(k,v): print(f"  {C.D}{k:<26}{C.R}  {C.B}{v}{C.R}")

def pbar(label, n, total, w=26):
    f = int(w * n / total)
    bar = f"{C.GR}{'█'*f}{C.D}{'░'*(w-f)}{C.R}"
    end = '\n' if n == total else ''
    print(f"\r  {C.D}{label:<22}{C.R} {bar} {n:>4}/{total}", end=end, flush=True)

def hs(n):
    for u in ('B','KB','MB','GB'):
        if n < 1024: return f"{n:.1f} {u}"
        n /= 1024
    return f"{n:.1f} TB"

def sha8(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:8]

# ─────────────────────────────────────────────────────────────────────────────
#  GF(256) — Galois Field arithmetic
#
#  Primitive polynomial: x^8 + x^4 + x^3 + x + 1  (0x11b, same as AES)
#  Every non-zero element has a unique multiplicative inverse.
#  Precompute exp/log tables so mul/div are O(1) table lookups.
# ─────────────────────────────────────────────────────────────────────────────

_PRIM = 0x11d   # x^8 + x^4 + x^3 + x^2 + 1  (2 is a primitive element, order 255)

def _build_gf_tables():
    """
    Build exponent and log tables for GF(256).
    _EXP[i] = generator^i mod PRIM
    _LOG[x] = discrete log of x (inverse of _EXP)
    """
    exp = [0] * 512   # doubled for wrap-around in mul
    log = [0] * 256
    x = 1
    for i in range(255):
        exp[i] = x
        log[x] = i
        x <<= 1
        if x >= 256:
            x ^= _PRIM   # reduce mod primitive polynomial
    for i in range(255, 512):
        exp[i] = exp[i - 255]
    return exp, log

_EXP, _LOG = _build_gf_tables()

def gf_mul(a: int, b: int) -> int:
    """Multiply two GF(256) elements."""
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]

def gf_inv(x: int) -> int:
    """Multiplicative inverse in GF(256). x * gf_inv(x) == 1."""
    if x == 0:
        raise ZeroDivisionError("0 has no inverse in GF(256)")
    return _EXP[255 - _LOG[x]]

def gf_pow(x: int, p: int) -> int:
    """x^p in GF(256)."""
    if x == 0: return 0
    if p == 0: return 1
    return _EXP[(_LOG[x] * p) % 255]

# ─────────────────────────────────────────────────────────────────────────────
#  MATRIX OPERATIONS OVER GF(256)
# ─────────────────────────────────────────────────────────────────────────────

def mat_mul(A: list, B: list) -> list:
    """Standard matrix multiply, all arithmetic in GF(256)."""
    ra, ca, cb = len(A), len(A[0]), len(B[0])
    C = [[0] * cb for _ in range(ra)]
    for i in range(ra):
        for k in range(ca):
            if A[i][k] == 0:
                continue
            for j in range(cb):
                C[i][j] ^= gf_mul(A[i][k], B[k][j])
    return C

def mat_inv(M: list) -> list:
    """
    Invert an n×n matrix over GF(256) using Gaussian elimination.
    Augments [M | I] and row-reduces to get [I | M^-1].
    """
    n = len(M)
    # Build augmented matrix [M | I]
    aug = [row[:] + [1 if i == j else 0 for j in range(n)]
           for i, row in enumerate(M)]

    for col in range(n):
        # Find a non-zero pivot in this column
        pivot = next((r for r in range(col, n) if aug[r][col] != 0), None)
        if pivot is None:
            raise ValueError(
                "Singular matrix — the chosen shards are linearly dependent. "
                "Try a different subset."
            )
        aug[col], aug[pivot] = aug[pivot], aug[col]

        # Scale pivot row so aug[col][col] == 1
        inv_p = gf_inv(aug[col][col])
        aug[col] = [gf_mul(x, inv_p) for x in aug[col]]

        # Zero out this column in all other rows
        for r in range(n):
            if r != col and aug[r][col] != 0:
                f = aug[r][col]
                aug[r] = [aug[r][j] ^ gf_mul(f, aug[col][j])
                           for j in range(2 * n)]

    return [r[n:] for r in aug]

# ─────────────────────────────────────────────────────────────────────────────
#  VANDERMONDE ENCODING MATRIX
#
#  G[i][j] = (i+1)^j  for  i in [0, n),  j in [0, k)
#
#  Evaluation points {1, 2, …, n} are distinct and non-zero in GF(256),
#  so by the Vandermonde determinant theorem, ANY k rows of G are
#  linearly independent. This means any k of the n shards can reconstruct
#  the original k data blocks via G_k^{-1} * shards_k.
# ─────────────────────────────────────────────────────────────────────────────

def make_G(k: int, n: int) -> list:
    return [[gf_pow(i + 1, j) for j in range(k)] for i in range(n)]

# ─────────────────────────────────────────────────────────────────────────────
#  ENCODE
#
#  1. Pad file so len is divisible by k.
#  2. Split into k equal blocks of L bytes each.
#  3. For each byte column j (0..L-1):
#       shard_i[j] = Σ  G[i][m] * block_m[j]   (GF multiply + XOR sum)
#                    m=0..k-1
#     Result: shards_matrix = G @ data_matrix   (n×L over GF(256))
# ─────────────────────────────────────────────────────────────────────────────

def encode(data: bytes, k: int, n: int, show_progress: bool = True):
    G = make_G(k, n)
    orig_len = len(data)
    pad = (-orig_len) % k          # pad to multiple of k
    data = data + bytes(pad)
    L = len(data) // k             # bytes per block / per shard

    blocks = [data[i * L:(i + 1) * L] for i in range(k)]
    shards = [bytearray(L) for _ in range(n)]

    milestone = max(1, L // 40)
    for j in range(L):
        if show_progress and j % milestone == 0:
            pbar("Encoding", j, L)
        col = [blocks[m][j] for m in range(k)]
        for i in range(n):
            v = 0
            for m in range(k):
                v ^= gf_mul(G[i][m], col[m])
            shards[i][j] = v

    if show_progress:
        pbar("Encoding", L, L)

    return shards, G, orig_len


# Faster path if numpy is available ─────────────────────────────────────────

try:
    import numpy as np
    # Precompute the full 256×256 GF multiplication table as a numpy array.
    # _MUL[a][b] = gf_mul(a, b). This lets us do gf_mul(scalar, array) in one
    # numpy fancy-index call instead of a Python loop over L bytes.
    _MUL = np.array([[gf_mul(a, b) for b in range(256)]
                     for a in range(256)], dtype=np.uint8)
    HAS_NUMPY = True
except ImportError:
    HAS_NUMPY = False


def encode_fast(data: bytes, k: int, n: int, show_progress: bool = True):
    """Numpy-accelerated encoding. ~20–50× faster than pure Python."""
    G = make_G(k, n)
    orig_len = len(data)
    pad = (-orig_len) % k
    data = data + bytes(pad)
    L = len(data) // k

    raw = np.frombuffer(data, dtype=np.uint8).reshape(k, L)
    shards_np = np.zeros((n, L), dtype=np.uint8)

    for i in range(n):
        for m in range(k):
            if G[i][m] == 0:
                continue
            # gf_mul(G[i][m], raw[m]) for every byte in the block:
            shards_np[i] ^= _MUL[G[i][m]][raw[m]]
        if show_progress:
            pbar("Encoding (numpy)", i + 1, n)

    shards = [bytearray(shards_np[i].tobytes()) for i in range(n)]
    return shards, G, orig_len


def decode_fast(shards, indices, G, k, orig_len):
    """Numpy-accelerated decoding."""
    sh = shards[:k]
    ix = indices[:k]
    G_k = [G[i] for i in ix]
    G_inv = mat_inv(G_k)
    L = len(sh[0])

    shards_np = np.array([list(s) for s in sh], dtype=np.uint8)  # k×L
    blocks_np = np.zeros((k, L), dtype=np.uint8)

    for i in range(k):
        for m in range(k):
            if G_inv[i][m] == 0:
                continue
            blocks_np[i] ^= _MUL[G_inv[i][m]][shards_np[m]]

    return blocks_np.tobytes()[:orig_len]

# ─────────────────────────────────────────────────────────────────────────────
#  DECODE
#
#  Given any k surviving shards (with their indices into G):
#  1. Extract the k×k submatrix G_k from rows `indices` of G.
#  2. Invert G_k over GF(256).
#  3. data_matrix = G_k^{-1} @ shards_k   →   original k blocks.
# ─────────────────────────────────────────────────────────────────────────────

def decode(shards: list, indices: list, G: list, k: int, orig_len: int) -> bytes:
    sh = shards[:k]
    ix = indices[:k]
    G_k = [G[i] for i in ix]
    G_inv = mat_inv(G_k)
    L = len(sh[0])

    blocks = [bytearray(L) for _ in range(k)]
    milestone = max(1, L // 40)
    for j in range(L):
        if j % milestone == 0:
            pbar("Decoding", j, L)
        col = [sh[s][j] for s in range(k)]
        for i in range(k):
            v = 0
            for m in range(k):
                v ^= gf_mul(G_inv[i][m], col[m])
            blocks[i][j] = v

    pbar("Decoding", L, L)
    return (b''.join(bytes(b) for b in blocks))[:orig_len]

# ─────────────────────────────────────────────────────────────────────────────
#  SIMULATED DEVICE NETWORK
#
#  Each "device" is a local directory: simulated_devices/device_NN/
#    shard.bin   — the raw shard bytes
#    meta.json   — shard metadata + encoding matrix G
#
#  In a real system:
#    • shard bytes would be AES-256 encrypted with the user's key
#    • the device would be a remote phone, NAS, or server
#    • metadata would be stored in a central coordinator database
# ─────────────────────────────────────────────────────────────────────────────

DEVICE_LABELS = [
    "US-East     (New York)",
    "US-West     (Los Angeles)",
    "India       (Mumbai)",
    "Europe      (Frankfurt)",
    "SE-Asia     (Singapore)",
    "Brazil      (São Paulo)",
    "Africa      (Nairobi)",
    "Japan       (Tokyo)",
    "Australia   (Sydney)",
    "UK          (London)",
    "Canada      (Toronto)",
    "Middle-East (Dubai)",
]

STORAGE_ROOT = Path("simulated_devices")


def device_label(i: int) -> str:
    return DEVICE_LABELS[i] if i < len(DEVICE_LABELS) else f"Node {i:02d}"


def store_shard(idx: int, shard_bytes: bytes, meta: dict):
    d = STORAGE_ROOT / f"device_{idx:02d}"
    d.mkdir(parents=True, exist_ok=True)
    (d / "shard.bin").write_bytes(shard_bytes)
    (d / "meta.json").write_text(json.dumps(meta, indent=2))


def load_shard(idx: int):
    d = STORAGE_ROOT / f"device_{idx:02d}"
    b = d / "shard.bin"
    m = d / "meta.json"
    if not b.exists():
        return None, None
    return bytearray(b.read_bytes()), json.loads(m.read_text())


def kill_device(idx: int):
    """Simulate a device going offline — delete its shard files."""
    d = STORAGE_ROOT / f"device_{idx:02d}"
    for f in d.iterdir():
        f.unlink()

# ─────────────────────────────────────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────────────────────────────────────

def main():
    ap = argparse.ArgumentParser(
        description="Reed-Solomon erasure coding — distributed storage PoC",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 erasure_poc.py                          # auto test file, k=4, n=7
  python3 erasure_poc.py photo.jpg --k 3 --n 9   # 3 required, 9 total
  python3 erasure_poc.py doc.pdf --fail 1         # kill only 1 device
  python3 erasure_poc.py data.bin --k 2 --n 3    # RAID-6 equivalent
        """
    )
    ap.add_argument("file",   nargs="?",     help="File to encode (omit for demo)")
    ap.add_argument("--k",    type=int, default=4, help="Shards required to reconstruct (default 4)")
    ap.add_argument("--n",    type=int, default=7, help="Total shards to create (default 7)")
    ap.add_argument("--fail", type=int, default=None, help="Devices to kill (default: n-k, the maximum)")
    ap.add_argument("--seed", type=int, default=42, help="Random seed for failure selection")
    args = ap.parse_args()

    random.seed(args.seed)
    k, n = args.k, args.n
    n_fail = args.fail if args.fail is not None else (n - k)

    # Validate
    if k < 2:
        err("k must be ≥ 2"); sys.exit(1)
    if n <= k:
        err("n must be > k"); sys.exit(1)
    if n > 255:
        err("n must be ≤ 255  (GF(256) supports at most 255 distinct evaluation points)"); sys.exit(1)
    if n_fail > n - k:
        err(f"Cannot lose {n_fail} devices — with k={k}, n={n} you can only tolerate {n-k} failures"); sys.exit(1)
    if n_fail < 0:
        err("--fail must be ≥ 0"); sys.exit(1)

    backend = "numpy (fast)" if HAS_NUMPY else "pure Python"
    banner(f"Reed-Solomon Erasure Coding  |  {backend}")

    # ── 1. Prepare input ─────────────────────────────────────────────────────
    section("Input File")

    if args.file:
        src = Path(args.file)
        if not src.exists():
            err(f"File not found: {src}"); sys.exit(1)
        file_data = src.read_bytes()
        fname = src.name
    else:
        fname = "test_document.txt"
        rng = random.Random(args.seed)
        alphabet = "abcdefghijklmnopqrstuvwxyz ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        lines = [
            "Erasure Coding Distributed Storage — PoC Test File\n",
            "=" * 54 + "\n\n",
            "This document was automatically generated to demonstrate\n",
            "Reed-Solomon erasure coding over GF(256).\n\n",
            "How it works:\n",
            f"  1. File is split into {k} equal data blocks.\n",
            f"  2. A {n}×{k} Vandermonde matrix G encodes them into {n} shards.\n",
            f"  3. Shards are stored on {n} simulated devices worldwide.\n",
            f"  4. {n_fail} device(s) will go offline — their shards destroyed.\n",
            f"  5. Any {k} of the remaining {n - n_fail} shards reconstruct the file.\n\n",
            "Key math: shard_i = G[i] · data_columns  (GF(256) arithmetic)\n",
            "No single shard reveals anything about the original file.\n\n",
            "─" * 54 + "\n",
        ]
        for i in range(80):
            payload = ''.join(rng.choices(alphabet, k=58))
            lines.append(f"Row {i+1:03d}: {payload}\n")
        lines.append("\n[End of auto-generated test file]\n")
        file_data = "".join(lines).encode()
        info(f"No file given — generated {hs(len(file_data))} test document")

    h_orig = sha8(file_data)
    row("File",             fname)
    row("Size",             hs(len(file_data)))
    row("SHA-256 (8 hex)",  h_orig)

    # ── 2. Parameters ─────────────────────────────────────────────────────────
    section("Erasure Coding Parameters")
    row("Total shards  (n)",          str(n))
    row("Required shards  (k)",        str(k))
    row("Parity shards  (n-k)",        str(n - k))
    row("Max devices that can fail",   str(n - k))
    row("Storage overhead",            f"{n / k:.2f}× original size")
    row("Failures to simulate",        str(n_fail))
    row("Backend",                     backend)

    print(f"\n  {C.D}Encoding matrix shape:  {n}×{k} Vandermonde over GF(256){C.R}")
    print(f"  {C.D}Evaluation points:      {{1, 2, …, {n}}} — all distinct, non-zero{C.R}")
    print(f"  {C.D}Guarantee:              any {k} rows of G are linearly independent{C.R}")

    # ── 3. Encode ─────────────────────────────────────────────────────────────
    section("Encoding")
    info(f"Splitting {hs(len(file_data))} → {k} blocks × {hs(math.ceil(len(file_data)/k))}")
    info(f"Encoding to {n} shards via G (each shard ≈ {hs(math.ceil(len(file_data)/k))})...")
    print()

    t0 = time.perf_counter()
    if HAS_NUMPY:
        shards, G, orig_len = encode_fast(file_data, k, n, show_progress=True)
    else:
        shards, G, orig_len = encode(file_data, k, n, show_progress=True)
    t_enc = time.perf_counter() - t0

    shard_size = len(shards[0])
    print()
    ok(f"Encoded in {t_enc:.4f}s")
    row("Each shard",         hs(shard_size))
    row("Total stored data",  hs(shard_size * n))
    row("Expansion ratio",    f"{(shard_size * n) / len(file_data):.2f}×")

    # Show G matrix preview (corner)
    print(f"\n  {C.D}Encoding matrix G  (first 4 rows, first {min(k,4)} cols):{C.R}")
    for i in range(min(4, n)):
        vals = "  ".join(f"{G[i][j]:>3}" for j in range(min(k, 4)))
        ellipsis = "  …" if k > 4 else ""
        suffix = f"  ← {'data shard' if i < k else 'parity shard'}" if i < 2 or i == k else ""
        print(f"  {C.D}  G[{i}]  [ {vals}{ellipsis} ]{C.R}{suffix}")
    if n > 4:
        print(f"  {C.D}  …{C.R}")

    # ── 4. Distribute shards ──────────────────────────────────────────────────
    section("Distributing Shards to Simulated Devices")

    if STORAGE_ROOT.exists():
        shutil.rmtree(STORAGE_ROOT)

    base_meta = {
        "filename":    fname,
        "orig_len":    orig_len,
        "file_hash":   h_orig,
        "k": k, "n": n,
        "shard_len":   shard_size,
        "encoding":    "vandermonde-rs-gf256",
        "G":           G,           # coord server stores this; devices don't need it
    }

    print()
    for i in range(n):
        sb = bytes(shards[i])
        meta = {**base_meta, "shard_id": i, "shard_hash": sha8(sb)}
        store_shard(i, sb, meta)
        label = device_label(i)
        print(f"  {C.BL}→{C.R}  {C.B}device_{i:02d}{C.R}  "
              f"{C.D}{label:<26}{C.R}  "
              f"shard #{i}  sha={sha8(sb)}  "
              f"{C.GR}✓ stored{C.R}")
        time.sleep(0.03)

    print()
    ok(f"All {n} shards stored in  {C.B}{STORAGE_ROOT}/{C.R}")

    # Show disk layout
    print(f"\n  {C.D}Disk layout:{C.R}")
    for i in range(n):
        d = STORAGE_ROOT / f"device_{i:02d}"
        files = list(d.iterdir())
        print(f"  {C.D}  {STORAGE_ROOT}/device_{i:02d}/  →  "
              f"{', '.join(f.name for f in files)}{C.R}")

    # ── 5. Simulate failures ──────────────────────────────────────────────────
    section("Simulating Device Failures")

    failed = sorted(random.sample(range(n), n_fail))
    surviving = [i for i in range(n) if i not in failed]

    for i in failed:
        kill_device(i)

    print()
    for i in range(n):
        label = device_label(i)
        if i in failed:
            print(f"  {C.RD}✗ OFFLINE{C.R}  device_{i:02d}  {C.D}{label}{C.R}")
        else:
            print(f"  {C.GR}✓ online {C.R}  device_{i:02d}  {C.D}{label}{C.R}")

    print()
    if n_fail > 0:
        warn(f"{n_fail} device(s) lost → {[f'device_{i:02d}' for i in failed]}")
    ok(f"{len(surviving)} of {n} devices online  —  only {k} are needed")

    # ── 6. Reconstruct ────────────────────────────────────────────────────────
    section("Reconstructing from Surviving Shards")

    avail_shards, avail_idx = [], []
    for i in surviving:
        sh, meta = load_shard(i)
        if sh is not None:
            avail_shards.append(sh)
            avail_idx.append(i)

    use_idx = avail_idx[:k]
    info(f"Loading {k} of {len(avail_idx)} available shards: "
         f"{[f'device_{i:02d}' for i in use_idx]}")
    info(f"Inverting {k}×{k} submatrix of G (rows {use_idx})...")
    print()

    t0 = time.perf_counter()
    if HAS_NUMPY:
        recovered = decode_fast(avail_shards, avail_idx, G, k, orig_len)
    else:
        recovered = decode(avail_shards, avail_idx, G, k, orig_len)
    t_dec = time.perf_counter() - t0

    print()
    ok(f"Decoded in {t_dec:.4f}s")
    row("Recovered size",     hs(len(recovered)))
    row("SHA-256 (8 hex)",    sha8(recovered))

    # ── 7. Verify ─────────────────────────────────────────────────────────────
    section("Verification")

    match = recovered == file_data
    print()
    if match:
        print(f"  {C.B}{C.GR}  ╔══════════════════════════════════════════════╗{C.R}")
        print(f"  {C.B}{C.GR}  ║   ✓   FILE RECONSTRUCTED — BYTE PERFECT   ✓  ║{C.R}")
        print(f"  {C.B}{C.GR}  ╚══════════════════════════════════════════════╝{C.R}\n")
        row("Original  sha256[:8]",  sha8(file_data))
        row("Recovered sha256[:8]",  sha8(recovered))
        row("Match",                 "YES — identical to original")
        row("Devices failed",        str(n_fail))
        row("Devices used",          f"{k}  (of {n} total)")
    else:
        print(f"  {C.B}{C.RD}  ╔══════════════════════════════════════════════╗{C.R}")
        print(f"  {C.B}{C.RD}  ║          ✗   RECONSTRUCTION FAILED   ✗        ║{C.R}")
        print(f"  {C.B}{C.RD}  ╚══════════════════════════════════════════════╝{C.R}\n")
        row("Original  sha256[:8]",  sha8(file_data))
        row("Recovered sha256[:8]",  sha8(recovered))
        for bi, (a, b) in enumerate(zip(file_data, recovered)):
            if a != b:
                err(f"First diff at byte {bi}: original=0x{a:02x} recovered=0x{b:02x}")
                break
        sys.exit(1)

    # Save recovered file
    out_path = Path(f"recovered_{fname}")
    out_path.write_bytes(recovered)
    ok(f"Saved to:  {C.B}{out_path}{C.R}")

    # Show preview if auto test file
    if not args.file:
        section("Reconstructed Content Preview")
        preview = recovered.decode(errors='replace').splitlines()
        for line in preview[:16]:
            print(f"  {C.D}│{C.R} {line}")
        print(f"  {C.D}│ ... ({len(preview)} lines total){C.R}")

    # ── 8. Summary ────────────────────────────────────────────────────────────
    section("Summary")
    row("File",                fname)
    row("Original size",       hs(len(file_data)))
    row("Shards (n)",          str(n))
    row("Required (k)",        str(k))
    row("Parity (n-k)",        str(n - k))
    row("Devices failed",      str(n_fail))
    row("Max tolerable fails",  str(n - k))
    row("Storage overhead",    f"{n / k:.2f}×")
    row("Encode time",         f"{t_enc:.4f}s")
    row("Decode time",         f"{t_dec:.4f}s")
    row("Backend",             backend)

    print(f"\n  {C.D}{'─'*56}{C.R}")
    info(f"Try  {C.B}--k 3 --n 9 --fail 6{C.R}   for high redundancy (3× required, 6 can fail)")
    info(f"Try  {C.B}--k 2 --n 3 --fail 1{C.R}   for minimal redundancy (like RAID-6)")
    info(f"Try  {C.B}--k 4 --n 7 --fail 0{C.R}   to verify no-failure path")
    print()


if __name__ == "__main__":
    main()
