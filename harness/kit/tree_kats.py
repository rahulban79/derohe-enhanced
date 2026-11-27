#!/usr/bin/env python3
"""tree_kats.py — the KATs that pin THIS tree's records, run at every regen (R34 close, 2026-11-22: after full pipeline
run 4 stopped at S3k, the read-only sweep of the later KATs found test_gt_supply_lock_r34 S1/S5 still pinning the
records at 7,934,937 while the tree's records had moved to 7,939,444 (GT-B12 epochs, GT-B69 sponsor run), and
test_gt_integrate_r34c IG7 failing on the census / call plan; each ran only in S3k, hours into a run; game-theory rft
lesson 59). A new mainnet record that changes a pinned figure now fails the regen that ingests it, with the KAT named.

Runs each KAT in TREE_KATS with `python3 -I` from the repo root, in order, all of them (no stop at the first failure).
  python3 -I harness/kit/tree_kats.py      exit 0 every KAT passed · 1 a KAT failed (each failure named)
"""
import argparse, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
TREE_KATS = ('harness/kat/test_gt_supply_lock_r34.py', 'harness/kat/test_gt_integrate_r34c.py',
             'harness/kat/test_gt_census_stable_r34g.py')


KAT_TIMEOUT_S = 900.0         # R35 (B371, HT-03): one tree KAT (the slowest, test_gt_supply_lock_r34, measured 132 s)


def run_all(kats=TREE_KATS, run=None):
    """[(kat, rc, last line)] for every KAT. `run(argv)` -> (rc, text) is injectable. Pure apart from `run`.
    R35: each KAT is bounded by KAT_TIMEOUT_S; a hung one is rc 124 and the rest still run."""
    def _run(argv):
        try:
            r = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True, errors='replace', timeout=KAT_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            return 124, f'HUNG: no result within {KAT_TIMEOUT_S:g} s'
        return r.returncode, r.stdout + r.stderr
    run = run or _run
    out = []
    for k in kats:
        rc, text = run([sys.executable, '-I', k])
        out.append((k, rc, (text.strip().splitlines() or [''])[-1]))
    return out


def main(argv=None):
    argparse.ArgumentParser(description=__doc__.split('\n')[0]).parse_args(argv)
    res = run_all()
    bad = [r for r in res if r[1] != 0]
    for k, rc, last in res:
        print(f"{'ok  ' if rc == 0 else 'FAIL'} {k} rc {rc} · {last[:160]}")
    print(f'tree_kats: {len(res) - len(bad)}/{len(res)} passed' + (f' · FAILED {[b[0] for b in bad]}' if bad else ''))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
