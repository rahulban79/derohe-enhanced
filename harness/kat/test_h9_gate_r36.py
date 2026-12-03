#!/usr/bin/env python3
"""test_h9_gate_r36.py — KAT: the R36 GT-B82 H9 MAT-redemption gate (harness/gametheory/h9_gate.py) is falsifiable.

  H1  the committed watch record (2026-11-20: 1 poll, 2 outside claims of 1 claimant, both off-vocabulary
      'ambiguous') is NO-GO, failing H9-1..H9-5
  H2  a synthetic healthy record (25 decided claims of 6 claimants, 3 polls, a two-node read point, juror q 1) and a
      small rho is GO
  H3  the rate bound: rho just below MARGIN x v* is GO, just above is NO-GO (H9-5)
  H4  Clopper-Pearson: cp_lower(2, 2) = 0.05 ** 0.5, cp_lower(20, 20) = 0.8609, cp_lower(9, 10) = 0.6058 (one-sided 95 %)
  H5  'ambiguous' / 'final-band' / 'unresolved' / None rows are not covered (and an off-vocabulary one fails H9-4)
  H6  no juror-mix record -> NO-GO (H9-q, and caught 0 so H9-5 fails too: absent is never 1); a juror record whose q is 0 at the assumed share -> NO-GO (H9-5)
  H7  v* inverts econsim.m1_critical_bond: at v = v*(caught) the critical bond equals the contract bond
  H8  4 claimants (below the OR-8 floor 5) -> NO-GO (H9-1)
Planted defects: rho >= v* accepted, the point estimate used for the bound, an ambiguous claim counted as covered, the
claimant floor dropped, a missing juror q taken as 1, the all-success bound taken as 1, v* inverted.
  python3 -I harness/kat/test_h9_gate_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import copy, importlib.util, json, math, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/gametheory/h9_gate.py'
sys.path.insert(0, str(ROOT / 'harness/gametheory'))
import econsim  # noqa: E402


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'kh9_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


JUROR = {'mixes': [{'name': 'h6-l4', 'honest_share': 0.6, 'q_correct': 1.0}, {'name': 'h5-l5', 'honest_share': 0.5, 'q_correct': 0.0}]}


def healthy(n=25, claimants=6):
    rows = [{'claim': f'c{i}', 'label': f'external #{i % claimants + 1}', 'decision': 'ok' if i % 4 else 'over-claim'} for i in range(n)]
    return {'height': 8000000, 'polls': 3, 'nodes': {'match': True}, 'rows': rows, 'coverage': 1.0}


def failed(g):
    return sorted(c[0] for c in g['conditions'] if not c[1])


def kats(m):
    res = []
    # R36: the 2026-11-20 record (git 572b31a2) as a fixture: the live record is rewritten by every gt_watch read
    w = json.loads((ROOT / 'harness/kat/fixtures/gt_watch_mainnet_20261120.json').read_text())
    g = m.gate(w, JUROR, 0)
    res.append(('H1 committed record NO-GO', g['verdict'] == 'NO-GO' and failed(g) == ['H9-1', 'H9-2', 'H9-3', 'H9-4', 'H9-5'], failed(g)))
    g = m.gate(healthy(), JUROR, 1000)
    res.append(('H2 healthy GO', g['verdict'] == 'GO', (failed(g), g['v_star'])))
    vs = m.v_star(m.cp_lower(25, 25), 100000, 100)
    lo, hi = m.gate(healthy(), JUROR, 0.5 * vs - 1), m.gate(healthy(), JUROR, 0.5 * vs + 1)
    res.append(('H3 rate bound', lo['verdict'] == 'GO' and hi['verdict'] == 'NO-GO' and failed(hi) == ['H9-5'], (round(vs, 2), failed(hi))))
    cp = (m.cp_lower(2, 2), m.cp_lower(20, 20), m.cp_lower(9, 10), m.cp_lower(0, 5))
    res.append(('H4 Clopper-Pearson', abs(cp[0] - 0.05 ** 0.5) < 1e-9 and abs(cp[1] - 0.8609) < 1e-4 and abs(cp[2] - 0.6058) < 1e-4 and cp[3] == 0.0,
                [round(x, 4) for x in cp]))
    h = healthy()
    for i, d in enumerate(('final-band', 'unresolved', None, 'final-band', 'unresolved')):
        h['rows'][i]['decision'] = d
    g = m.gate(h, JUROR, 1)
    h2 = healthy()
    h2['rows'][0]['decision'] = 'ambiguous'
    g2 = m.gate(h2, JUROR, 1)
    res.append(('H5 undecidable rows not covered', g['decided'] == 20 and g2['decided'] == 24 and 'H9-4' in failed(g2) and 'H9-4' not in failed(g),
                (g['decided'], g2['decided'], failed(g2))))
    g = m.gate(healthy(), None, 1)
    g0 = m.gate(healthy(), {'mixes': [{'honest_share': 0.7, 'q_correct': 0.0}]}, 1)
    res.append(('H6 juror q required', g['verdict'] == 'NO-GO' and 'H9-q' in failed(g) and g['caught'] == 0 and 'H9-5' in failed(g) and g0['verdict'] == 'NO-GO' and 'H9-5' in failed(g0),
                (failed(g), failed(g0))))
    caught = 0.9
    v = m.v_star(caught, 100000, 100)
    cb = econsim.m1_critical_bond({'reward': 100}, 10, 5, v, caught)
    res.append(('H7 v* inverts m1_critical_bond', abs(cb - 100000) < 1e-6, (v, cb)))
    g = m.gate(healthy(claimants=4), JUROR, 1)
    res.append(('H8 claimant floor', g['verdict'] == 'NO-GO' and failed(g) == ['H9-1'], failed(g)))
    return res


MUTANTS = [
    ("    r_ok = rho < MARGIN * vs\n", "    r_ok = rho >= 0\n", 'rho >= v* accepted'),
    ("    c_lo = cp_lower(d, n)\n", "    c_lo = d / n if n else 0.0\n", 'the point estimate used as the bound'),
    ("DECIDED = ('ok', 'over-claim')", "DECIDED = ('ok', 'over-claim', 'ambiguous')", 'an ambiguous claim counted as covered'),
    ("    conds.append(('H9-1', k >= N_MIN_CLAIMERS,", "    conds.append(('H9-1', k >= 1,", 'the claimant floor dropped'),
    ("    caught = c_lo * (q if q is not None else 0.0)\n", "    caught = c_lo * (q if q is not None else 1.0)\n", 'a missing juror q taken as 1'),
    ("        return alpha ** (1.0 / n)\n", "        return 1.0\n", 'the all-success bound taken as 1'),
    ("    return caught * bond / ((1 - caught) * reward)\n", "    return (1 - caught) * reward / (caught * bond) * 1e9\n", 'v* inverted'),
]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200]}")
    src = SRC.read_text()
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(load(src.replace(a, b))))
        except Exception as e:                                       # noqa: BLE001 — a crash is a caught mutant
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 H9 gate KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
