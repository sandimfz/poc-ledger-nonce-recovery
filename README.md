# poc-ledger-nonce-recovery

Recovering a Taproot private key from the Ledger Bitcoin app's
truncated-nonce signature bias (pre-2.6.0, `CX_RND_TRNG`) — given
the `(e, s)` signature pairs of one address.

> **Status: private research preview.** This repository is kept
> private until disclosure completes. It is published for portfolio
> and educational purposes after the vendor announcement.

## The vulnerability

Ledger's BIP340 Schnorr signing used a truncated entropy source.
The effective nonce always had its **low 6 bits set to zero** — every
nonce was a multiple of 64. Each signature therefore leaks 6 bits of
its nonce:

```
s = k + e*d (mod n),   k = 64*u,   0 < u < 2^250
```

With ~50 signatures from one address, the Hidden Number Problem
becomes solvable: a Kannan-embedding lattice plus BKZ reduction
recovers the private key `d` in seconds.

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
vulnerable-era and fixed-era signatures.

## Files

| File | Purpose |
|---|---|
| `main.py` | Signed lattice solver, pair loader, CLI, secp256k1/address helpers |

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

## References

- BIP340 (Schnorr signatures), BIP341 (Taproot/TapSighash)
- Ledger Bitcoin app fix: PR #574 (merged 2026-10-19), app 2.6.0
  (released 2026-11-12) replacing `CX_RND_TRNG`

## Disclaimer

For authorized security research and education only — run it
against systems and addresses you own or are explicitly permitted
to test.
