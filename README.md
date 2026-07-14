# Constellation — Proofs of Concept

Working proofs-of-concept for **Constellation**, a plan for a cloud storage network with
no data center: your files, encrypted on your own device, split into shards and scattered
across the spare space on millions of other people's phones.

The company is paused. The hard technical questions got answered, and these are the
scripts that answered them. Every one runs standalone and prints its own reasoning.

Full story: [Constellation](https://aaditya07creates.github.io/2026-04-15-Decentralized-Storage/)

## The PoCs

| Script | Question it answers |
|---|---|
| `erasure_poc.py` | Can I split a file so any *k* of *n* pieces rebuild it? |
| `erasure_poc_encrypted.py` | Is a single encrypted shard indistinguishable from random noise? |
| `proof_of_storage_poc.py` | Can I prove a host still holds a shard without downloading it? |
| `unit_economics_poc.py` | Does the consumer business actually make money? |
| `b2b_economics_poc.py` | Does the B2B version make more? |

### `erasure_poc.py` — Reed-Solomon erasure coding

Encodes a file into `n` shards where **any `k` of them reconstruct it byte-perfectly**.
Spreads them across simulated devices, kills some, and rebuilds from the survivors,
verifying with SHA-256. Tested against WAV, PNG, multilingual UTF-8 and ZIP — it's
format-agnostic, it only ever sees bytes.

> **The gotcha that cost me hours.** The math runs over GF(256), and the primitive
> polynomial has to be one where 2 is a true generator (full order 255). Every tutorial
> online pastes `0x11b` (the AES polynomial) — under which 2 only generates a 51-element
> subgroup, quietly corrupting the log tables. The correct choice is `0x11d`.

Has a numpy-accelerated path that's used automatically when numpy is available.

### `erasure_poc_encrypted.py` — encrypt-then-split, and the "digital dust" analysis

Same erasure core, but with **AES-256-GCM applied *before* the split**. The ordering is
the whole point: encrypt-then-split means one shard on a stranger's phone is meaningless
noise, and GCM's auth tag means tampering is detectable on reconstruction.

It then tries to *prove* a shard is indistinguishable from randomness:
- **Entropy** measured against the Miller-Madow sample-size-corrected expectation (not the
  naive 8.0 max, which is the wrong baseline for small samples)
- **Incompressibility** — the shard must not shrink under max zlib compression
- **No readable content** — counts *consecutive* printable-ASCII runs, not individual
  printable bytes (~37% of all byte values are printable by chance; that's noise, not signal)
- **No file signature** — the header matches no known magic bytes

Supports a random 256-bit key or PBKDF2 from a passphrase (600,000 iterations, NIST
SP 800-132 minimum).

### `proof_of_storage_poc.py` — Merkle challenge-response

Hosts get paid to store shards. Their rational move, absent verification, is to delete the
shard and lie. This makes lying more expensive than honesty.

The coordinator stores only the Merkle **root**. Periodically it sends a fresh random
nonce; the chunk to prove is derived as `SHA256(nonce) mod n_chunks`, so **the host can't
precompute which chunk will be asked**. The host must return `SHA256(nonce || chunk)` *and*
a Merkle path back to the root, in time.

Both checks are required — a hash alone can be fabricated from invented bytes; only the
Merkle proof requires actually possessing the data. Direction at each tree level is
**derived from the index**, never stored in the proof, so a proof is position-bound.

Simulates four host archetypes (honest, fabricator, partial, cloud-outsourced-with-latency)
over 20 rounds each, scores reliability, assigns a payment tier, and ends with an explicit
**"is this foolproof?"** breakdown: what's cryptographically prevented vs. economically
discouraged vs. genuinely unsolved.

### `unit_economics_poc.py` / `b2b_economics_poc.py`

The models that nearly killed the idea. They benchmark the network against **Backblaze B2**
(~$0.006/GB/month), **S3 cold storage**, and **Storj** (pays hosts ~$0.0015/GB/month), and
sweep the variables that matter: host geography mix, churn, erasure-coding overhead, and
price.

The uncomfortable finding: with realistic churn, **plain cloud storage is cheaper than a
P2P network** until the network is large and stable. That's why the launch plan was a
hybrid cold-start rather than pure P2P from day one.

## Run them

```bash
pip install cryptography          # only erasure_poc_encrypted.py needs this
pip install numpy                 # optional, speeds up the erasure coding

python pocs/erasure_poc.py
python pocs/erasure_poc_encrypted.py
python pocs/proof_of_storage_poc.py
python pocs/unit_economics_poc.py
python pocs/b2b_economics_poc.py
```

## A note on honesty

Nothing here is oversold. The proof-of-storage script argues against itself, and the
economics scripts report the numbers that undermine the pitch as loudly as the ones that
support it. If a claim in these scripts sounds confident, it's because the code checks it.
