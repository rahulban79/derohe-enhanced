#!/usr/bin/env python3
"""KAT + planted mutations: the first R36-generation pool (v5, run r36-pool-mainnet-v5) in the records and the page
(R36 GT-B141, 2026-11-29). The regen after the v5 install failed twice: gen_gametheory formatted a None
last_epoch_with_proofs, and supply_lock read the v5 pool's stk / lkb as None because gt_contracts had no card for it,
while gt_external labelled it 'v3.5 (R36)' (the R36 audit generation). What must hold:

  V1  gt_external.generation: the v5 pool run is 'v5 (R36)', the audit v3.5 run stays 'v3.5 (R36)', v4 stays 'v4 (R34e)'
  V2  gt_contracts: the v5 pool run is live, the retired v4 pool run is in RETIRED_RUNS and not live
  V3  gen_gametheory.pool_proofs_text: no epoch with proofs yet (None) is said in words; a real epoch is printed with
      its blocks-since; a missing blocks-since does not raise

No network: only pure functions and module constants are read (each source compiled from text, functions via ast).
"""
import ast, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
EXT = ROOT / 'harness/gametheory/gt_external.py'
CON = ROOT / 'harness/gametheory/gt_contracts.py'
GEN = ROOT / 'artifacts/src/gen_gametheory.py'


def pick(src, names):
    """exec only the named top-level assignments / functions of src (no imports run). Pure apart from exec."""
    t = ast.parse(src)
    keep = [n for n in t.body if (isinstance(n, ast.FunctionDef) and n.name in names)
            or (isinstance(n, ast.Assign) and any(getattr(x, 'id', None) in names for x in n.targets))]
    ns = {}
    exec(compile(ast.Module(body=keep, type_ignores=[]), 'pick', 'exec'), ns)
    return ns


def kats(ext, con, gen):
    out = []
    e = pick(ext, {'GEN', 'generation'})
    g = e['generation']
    v1 = (g('r36-pool-mainnet-v5'), g('r36-mainnet-v35'), g('r34e-pool-mainnet-v4'))
    out.append(('V1 generation labels: v5 pool, audit v3.5, v4 pool', v1 == ('v5 (R36)', 'v3.5 (R36)', 'v4 (R34e)'), v1))
    c = pick(con, {'LIVE_RUNS', 'RETIRED_RUNS'})
    lv, rt = c.get('LIVE_RUNS', ()), c.get('RETIRED_RUNS', ())
    v2 = 'r36-pool-mainnet-v5' in lv and 'r34e-pool-mainnet-v4' in rt and 'r34e-pool-mainnet-v4' not in lv
    out.append(('V2 v5 pool live, v4 pool retired', v2, (lv, rt)))
    p = pick(gen, {'pool_proofs_text'}).get('pool_proofs_text')
    try:
        t = (p({'last_epoch_with_proofs': None, 'version': 5, 'blocks_since_last_epoch_end': None}),
             p({'last_epoch_with_proofs': 19925, 'version': 4, 'blocks_since_last_epoch_end': 37}),
             p({'last_epoch_with_proofs': 19925, 'version': 4, 'blocks_since_last_epoch_end': None}))
        v3 = 'no epoch with proofs yet' in t[0] and '19,925' in t[1] and '37 blocks' in t[1] and '19,925' in t[2]
    except Exception as x:  # noqa: BLE001 — a raise is the defect
        t, v3 = repr(x), False
    out.append(('V3 page text: none yet in words, real epoch printed, no raise', v3, t))
    return out


MUTANTS = [
    (EXT, "GEN = (('r36-pool', 'v5 (R36)'),", "GEN = (('r36-poolX', 'v5 (R36)'),", 'V1: the v5 pool falls to the r36 catch-all (v3.5)'),
    (CON, ", 'r34e-mainnet-v4', 'r36-pool-mainnet-v5')", ", 'r34e-mainnet-v4')", 'V2: the v5 pool has no card'),
    (CON, "RETIRED_RUNS = ('r33-pool-mainnet-1', 'r34e-pool-mainnet-v4')", "RETIRED_RUNS = ('r33-pool-mainnet-1',)", 'V2: the v4 pool card dropped'),
    (GEN, "    if le is None:\n        return f'the live pool", "    if False:\n        return f'the live pool", 'V3: None formatted with :,'),
    (GEN, "if since is not None else 'at an unrecorded height. '", "if True else ''", 'V3: a missing blocks-since raises'),
]


def main():
    srcs = {EXT: EXT.read_text(), CON: CON.read_text(), GEN: GEN.read_text()}
    res = kats(srcs[EXT], srcs[CON], srcs[GEN])
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200]}")
    caught = 0
    for f, a, b, why in MUTANTS:
        if srcs[f].count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({srcs[f].count(a)}x): {why}')
            continue
        m = dict(srcs)
        m[f] = srcs[f].replace(a, b)
        try:
            dead = not all(ok for _, ok, _ in kats(m[EXT], m[CON], m[GEN]))
        except Exception as e:  # noqa: BLE001 — a crash is a caught mutant
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 v5 records KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
