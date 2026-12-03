#!/usr/bin/env python3
"""R36 B213 KAT: the HF3 proof-ring-state overlay (harness/forensics/hf3_overlay_r36.py overlay) on a fixture of v1 rows.
  K1 E1 + E2 == 75 over the real v1 table with any outcome lines; groups and carriers never change
  K2 only an E2 row with ref >= 7,467,515 and a pass/fail run-E verdict moves to E1
  K3 a ref < 7,467,515 row stays E2 even with a decided outcome line (the 15 stay E2)
  K4 not_decidable / error / a missing line keeps E2 and is named
  K5 the two v1 E1 rows keep their v1 verdict
Planted defects: one per condition (each anchor occurs exactly once in the module).
  python3 -I harness/kat/test_hf3_overlay_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/forensics/hf3_overlay_r36.py'


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'khf3_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    sys.path.insert(0, str(ROOT / 'harness/forensics'))
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def kats(m):
    out = []
    rows = m.table_rows(ROOT)
    hi = [r for r in rows if r['evidence_grade'] == 'E2' and r['ref_height'] >= m.ARCHIVE_TOP]
    lo = [r for r in rows if r['evidence_grade'] == 'E2' and r['ref_height'] < m.ARCHIVE_TOP]
    e1 = [r for r in rows if r['evidence_grade'] == 'E1']
    out.append(('K1 fixture: 58 high, 15 low, 2 E1', (len(hi), len(lo), len(e1)) == (58, 15, 2), (len(hi), len(lo), len(e1))))
    checks = ([{'txid': r['txid'], 'result': 'pass' if i % 3 else 'fail', 'reason': 'x', 'state_version': 1} for i, r in enumerate(hi[:50])]
              + [{'txid': r['txid'], 'result': 'not_decidable', 'reason': 'y'} for r in hi[50:55]]
              + [{'txid': r['txid'], 'result': 'error', 'reason': 'z'} for r in hi[55:57]]          # hi[57]: no line
              + [{'txid': r['txid'], 'result': 'pass', 'reason': 'w'} for r in lo]                  # must not move
              + [{'txid': r['txid'], 'result': 'pass' if r['proof_current_verifier'] == 'fail' else 'fail'} for r in e1])
    o = m.overlay(rows, checks)
    c = o['counts']
    out.append(('K1 E1+E2 == 75', o['invariant_E1_plus_E2_eq_75'] and c['E1'] + c['E2'] == 75 and c['rows'] == 75, c))
    by = {r['txid'][:8]: r for r in rows}
    same = all(x['group'] == by[x['txid']]['group'] and x['carriers'] == by[x['txid']]['carriers'] for x in o['rows'])
    out.append(('K1 groups and carriers unchanged', same, 'same' if same else 'changed'))
    out.append(('K2 50 moved', c['moved_E2_to_E1'] == 50 and c['E1'] == 52 and c['target_decided'] == 50, c))
    g = {x['txid']: x for x in o['rows']}
    out.append(('K3 the 15 stay E2', all(g[r['txid'][:8]]['grade'] == 'E2' for r in lo) and c['stay_E2_below_archive'] == 15, c['stay_E2_below_archive']))
    out.append(('K4 undecided keep E2 and are named', all(g[r['txid'][:8]]['grade'] == 'E2' for r in hi[50:]) and
                g[hi[57]['txid'][:8]].get('run_e') == 'missing' and g[hi[55]['txid'][:8]].get('run_e') == 'error', 'ok'))
    out.append(('K5 v1 E1 verdicts kept', all(g[r['txid'][:8]]['verifier'] == r['proof_current_verifier'] and g[r['txid'][:8]]['grade'] == 'E1' for r in e1),
                [g[r['txid'][:8]]['verifier'] for r in e1]))
    out.append(('K2 E1 verifier counts', c['E1_verifier'] == {'fail': 17 + 1, 'pass': 33 + 1}, c['E1_verifier']))
    return out


MUTANTS = [
    ("        if g == 'E2' and r['ref_height'] >= ARCHIVE_TOP and decided:\n", "        if g == 'E2' and decided:\n",
     'K3: a ref < 7,467,515 row marked decided'),
    ("        decided = c.get('result') in ('pass', 'fail')\n", "        decided = bool(c)\n", 'K4: any outcome line counts as decided'),
    ("        new = {'txid': r['txid'][:8], 'group': r['group'], 'carriers': r['carriers'],",
     "        new = {'txid': r['txid'][:8], 'group': 'duplicates', 'carriers': r['carriers'][:1],", 'K1: group/carriers rewritten'),
    ("            new.update(grade=g, verifier=r['proof_current_verifier'], source=", "            new.update(grade=g, verifier=c.get('result', r['proof_current_verifier']), source=",
     'K5: a v1 E1 verdict replaced'),
    ("    e2 = sum(1 for x in out if x['grade'] == 'E2')\n", "    e2 = sum(1 for x in out if x['v1_grade'] == 'E2')\n", 'K1: E2 counted from v1'),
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
        except Exception as e:  # noqa: BLE001 — a crash is a caught mutant
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 B213 hf3 overlay KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
