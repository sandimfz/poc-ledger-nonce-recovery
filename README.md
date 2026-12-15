# poc-ledger-nonce-recovery

Recovering a Taproot private key from the Ledger Bitcoin app's
truncated-nonce signature bias (`cx_bn_rng()`, Bitcoin app ≤ 2.5.1 /
≤ 2.2.9 on Nano S) — given the `(e, s)` signature pairs of one address.

> **Status: private research preview.** This repository is kept
> private until disclosure completes. It is published for research
> and educational purposes after the vendor announcement.

## The vulnerability

Ledger's OS random-number helper `cx_bn_rng()` was broken: it filled
only the top 40 bytes of a 64-byte word and left the lower 192 bits
zero. The Bitcoin app reduced that value modulo `n-1` and added 1, so
the raw nonce always satisfied

```
k = 64*u + 1        (low 6 bits `000001`),   0 <= u < (n-1)/64
```

The hardware TRNG and the device seed were not affected — only the
way the OS assembled the nonce word was wrong. BIP340 signing then
normalizes `R = k*G` to even `y` by replacing `k` with `n - k` when
needed. Since `n ≡ 1 (mod 64)`, the effective nonce is either
`64*u + 1` or `64*((n-1)/64 - u)` — its low 6 bits are fixed to
`000001` or `000000`. Each signature still leaks 6 bits:

```
s = k' + e*d (mod n),   k' = ±(64*u + 1) (mod n)
```

With ~50 signatures from one address, the Hidden Number Problem
becomes solvable: a Kannan-embedding lattice plus BKZ reduction
recovers the private key `d` in seconds.

Affected: Bitcoin app ≤ 2.5.1 (≤ 2.2.9 on Nano S); the same helper
was used by other Ledger apps (Kaspa, Qtum, Acre, Babylon Vault, Core,
Hashi, Solar). Ethereum's signing path was not affected. The Bitcoin
app 2.6.0 (2026-11-12) switched to synthetic nonces and the OS fix
(2026-12-11, Nano S 2.2.10) filled the full word; users who never
updated the app remained exposed until the OS update. PR #574
(2026-10-19) was hardening, not the security fix.

## The BIP340 parity subtlety

BIP340 signing normalizes the nonce point `R = k*G` to even `y` by
negating `k` whenever needed. The lattice therefore sees
`k' = +/-k` with an unknown sign per signature. A textbook
one-sided lattice (`0 < k < B`) **always fails** on real signatures.
This tool uses a centered bound (`|k'| < B`) and verifies every
candidate against both representatives — this is what made recovery
work on real mainnet signatures.

## Usage

Requires Python 3.10+ and [fpylll](https://github.com/fpllll/fpylll)
(with a working GMP/MPFR stack):

```bash
pip install fpylll cysignals
python main.py pairs.txt [--address bc1p...]
python main.py pairs.txt --bits 5        # other leak sizes
python main.py pairs.txt --msb           # top bits zero instead
```

`pairs.txt` holds one `(e, s)` pair per line as hex (`0x` optional),
comma separated. Obtaining the pairs from a chain explorer is out of
scope here — this repository implements only the recovery technique.
Sliding-window attempts isolate era-pure subsets when a wallet mixes
vulnerable-era and fixed-era signatures. Disjoint stepping blocks
(`[0, m), [m, 2m), ...`) are tried first (see arXiv:2612.18307
§III-E), then evenly spread sliding starts fill remaining attempts.

## Nonce reuse (`reuse.py`)

If a key reused one nonce for two different messages — including the
opposite-sign case after BIP340 parity normalization — the key
follows directly from the two signatures (no lattice). `reuse.py`
reconstructs `R = s*G - e*Q` per signature, groups by R's
x-coordinate, tries both sign cases, and verifies by re-deriving
the address:

```bash
python reuse.py pairs.txt --address bc1p...
```

## Files

| File | Purpose |
|---|---|
| `main.py` | Signed lattice solver, pair loader, CLI, secp256k1/address helpers |
| `reuse.py` | Intra-key nonce-reuse recovery (both BIP340 sign cases) |
| `test_synthetic.py` | In-process synthetic regression suite (no network) |

## Validation

- Synthetic BIP340-normalized signatures (random signs, biased
  nonces): exact key recovered on the first attempt. A control set
  with unbiased full-range nonces correctly yields no key.
- 30 historical drained wallets from the vulnerable era: **30/30
  keys recovered** with the settings above (28 on the first attempt),
  each confirmed usable (derived rawtr address matches the target).
- Chain generality: given `(e, s)` pairs, the solver is
  chain-agnostic — the same code path was verified end-to-end on
  Kaspa-extracted pairs (Kaspa uses its own sighash to produce `e`;
  the recovery equations are identical). A known-unbiased personal
  Kaspa wallet correctly yielded no key.
- Cross-validation against a 10-billion-signature study
  (arXiv:2612.18307, NDSS 2027): the 6-bit biased-nonce /
  signed-centered construction, ~52-signature recoverability, and
  the disjoint stepping-window schedule match their Taproot
  findings (678 BIP340 keys). BKZ-20 was measured insufficient for
  this lattice construction (fails a mixed-era fallback case);
  the default stays BKZ-30.
- `test_synthetic.py`: biased-100 attempt 1, era-mixed recovery via
  disjoint blocks, heterogeneous per-sample bounds (40@6bit +
  40@5bit and 35@6bit + 35@5bit recovered in one lattice with
  per-sample bound normalization; poisoned control rejected),
  reuse same-sign/flipped recovery, and unbiased /
  biased no-reuse controls — all without network or chain access.

## References

- BIP340 (Schnorr signatures), BIP341 (Taproot/TapSighash)
- Large-scale biased-nonce measurement: arXiv:2612.18307
  (Umezulike et al., NDSS 2027)
- Ledger: `cx_bn_rng()` truncated-nonce issue — Bitcoin app 2.6.0
  (2026-11-12, synthetic nonces) and OS fix / Nano S 2.2.10
  (2026-12-11). PR #574 (2026-10-19) was hardening, not the fix.

## Disclaimer

For authorized security research and education only — run it
against systems and addresses you own or are explicitly permitted
to test.
