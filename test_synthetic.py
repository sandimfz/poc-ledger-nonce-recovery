#!/usr/bin/env python3
"""Synthetic regression tests for the portfolio solver (main.py/reuse.py).

Cases:
- biased100: 100 biased sigs via recover_with_windows (attempt 1).
- era120   : 60 clean + 60 biased; disjoint stepping must hit at
  attempt 3 (window0, shuffle, disjoint block 60).
- reuse    : same-sign and flipped-sign shared nonce recovered by
  find_reuse_key; biased and clean controls correctly yield None.
No network, no chain access — everything is generated in-process.
"""

import random
import sys
from pathlib import Path
from typing import List, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from main import (CURVE_N, G, point_mul, rawtr_address,
                  recover_private_key_mixed, recover_with_windows)
from reuse import find_reuse_key

Pair = Tuple[int, int]


def _sign(d: int, k: int, rng: random.Random) -> Pair:
    """BIP340-style: normalize nonce-point parity, return (e, s)."""
    r_point = point_mul(k, G)
    k_eff = k if r_point[1] % 2 == 0 else CURVE_N - k
    e = rng.randrange(1, CURVE_N)
    return e, (k_eff + e * d) % CURVE_N


def _biased_pairs(d: int, count: int, rng: random.Random) -> List[Pair]:
    """``count`` biased signatures (nonce multiple of 64)."""
    return [_sign(d, 64 * rng.randrange(1, 1 << 250), rng)
            for _ in range(count)]


def _clean_pairs(d: int, count: int, rng: random.Random) -> List[Pair]:
    """``count`` unbiased signatures."""
    return [_sign(d, rng.randrange(1, CURVE_N), rng) for _ in range(count)]


def _effective_key(d: int) -> int:
    """Key whose pubkey is the even-Y lift (BIP340 convention)."""
    point = point_mul(d, G)
    return d if point[1] % 2 == 0 else CURVE_N - d


def _biased_pairs_bits(d: int, count: int, bits: int,
                       rng: random.Random) -> List[Tuple[int, int, int]]:
    """``count`` biased signatures leaking ``bits`` low bits each."""
    out: List[Tuple[int, int, int]] = []
    for _ in range(count):
        k = (1 << bits) * rng.randrange(1, 1 << (256 - bits))
        e_val, s_val = _sign(d, k, rng)
        out.append((e_val, s_val, bits))
    return out


def test_mixed(n6: int, n5: int, seed: int) -> bool:
    """Heterogeneous bounds: n6 samples @6 bits + n5 samples @5 bits."""
    rng = random.Random(seed + 1)
    d_eff = _effective_key(random.Random(seed).randrange(1, CURVE_N))
    items = (_biased_pairs_bits(d_eff, n6, 6, rng)
             + _biased_pairs_bits(d_eff, n5, 5, rng))
    random.Random(99).shuffle(items)
    found = recover_private_key_mixed(items)
    ok = found is not None and found[0] == d_eff
    print(f"mixed {n6}@6+{n5}@5: {'OK' if ok else 'FAIL'} "
          f"(found={found is not None})")
    return ok


def test_mixed_poison() -> bool:
    """Clean samples inside a mixed set must be rejected (None)."""
    rng = random.Random(4402)
    d_eff = _effective_key(random.Random(4401).randrange(1, CURVE_N))
    items = (_biased_pairs_bits(d_eff, 40, 6, rng)
             + _biased_pairs_bits(d_eff, 35, 5, rng))
    for _ in range(5):  # clean samples masquerading as 5-bit
        e_val, s_val = _sign(d_eff, rng.randrange(1, CURVE_N), rng)
        items.append((e_val, s_val, 5))
    random.Random(99).shuffle(items)
    ok = recover_private_key_mixed(items) is None
    print(f"mixed poison control: {'OK' if ok else 'FAIL'}")
    return ok


def test_biased100() -> bool:
    """Pure biased wallet recovers on attempt 1."""
    rng = random.Random(7002)
    d_eff = _effective_key(random.Random(7001).randrange(1, CURVE_N))
    pairs = _biased_pairs(d_eff, 100, rng)
    found = recover_with_windows(pairs)
    ok = found is not None and found[0] == d_eff and found[2] == 1
    print(f"biased100: {'OK' if ok else 'FAIL'} "
          f"(attempt={found[2] if found else '-'})")
    return ok


def test_era120() -> bool:
    """Era-mixed wallet recovers via disjoint block (attempt <= 3)."""
    rng = random.Random(9102)
    d_eff = _effective_key(random.Random(9101).randrange(1, CURVE_N))
    pairs = _clean_pairs(d_eff, 60, rng) + _biased_pairs(d_eff, 60, rng)
    found = recover_with_windows(pairs)
    ok = (found is not None and found[0] == d_eff
          and 1 <= found[2] <= 3)
    print(f"era120: {'OK' if ok else 'FAIL'} "
          f"(attempt={found[2] if found else '-'})")
    return ok


def _reuse_case(d_seed: int, pair_seed: int, flip: bool) -> bool:
    """Shared-nonce pair (same or flipped sign) must recover the key."""
    rng = random.Random(pair_seed)
    d = random.Random(d_seed).randrange(1, CURVE_N)
    d_eff = _effective_key(d)
    address = rawtr_address(d)
    shared_k = rng.randrange(1, CURVE_N)
    pairs: List[Pair] = []
    for i in range(80):
        k = shared_k if i in (10, 70) else rng.randrange(1, CURVE_N)
        e_val, s_val = _sign(d_eff, k, rng)
        if flip and i == 70:
            s_val = (-s_val) % CURVE_N  # opposite-sign nonce point
            # rebuild with exactly negated effective nonce instead:
            r_point = point_mul(k, G)
            k_eff = k if r_point[1] % 2 == 0 else CURVE_N - k
            s_val = (-k_eff + e_val * d_eff) % CURVE_N
        pairs.append((e_val, s_val))
    found = find_reuse_key(pairs, address)
    ok = found == d_eff
    print(f"reuse flip={flip}: {'OK' if ok else 'FAIL'}")
    return ok


def _control_case(biased: bool) -> bool:
    """No reuse present: biased and clean sets must yield None."""
    rng = random.Random(1302 if biased else 1402)
    d = random.Random(1301 if biased else 1401).randrange(1, CURVE_N)
    d_eff = _effective_key(d)
    address = rawtr_address(d)
    pairs = (_biased_pairs(d_eff, 100, rng) if biased
             else _clean_pairs(d_eff, 80, rng))
    ok = find_reuse_key(pairs, address) is None
    print(f"control biased={biased}: {'OK' if ok else 'FAIL'}")
    return ok


def main() -> int:
    """Run all synthetic cases; exit nonzero on any failure."""
    results = [
        test_biased100(),
        test_era120(),
        test_mixed(40, 40, 4101),
        test_mixed(35, 35, 4201),
        test_mixed_poison(),
        _reuse_case(1101, 1102, flip=False),
        _reuse_case(1201, 1202, flip=True),
        _control_case(biased=True),
        _control_case(biased=False),
    ]
    passed = all(results)
    print("PORTFOLIO TEST:", "PASS" if passed else "FAIL",
          f"({sum(results)}/{len(results)})")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
