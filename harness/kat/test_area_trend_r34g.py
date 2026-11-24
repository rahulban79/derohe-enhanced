#!/usr/bin/env python3
"""test_area_trend_r34g.py — KAT: area_intel judges a ratio by its counts, a peer gauge by its spread, and Go coverage
by Go files only (R34 close, 2026-11-22: the close's area feed raised syncp2p to ATTENTION on peers_in 27 -> 24 at 0 %
noise (R34's own 166 /metrics captures range 24..31) and compact_observed 4/4 -> 173/177 at 0 % noise (4/4 is what a
0.977 rate gives 91 % of the time); the docs area had a mutation-gap for 87 runs because ARCHITECTURE.md counted as Go;
game-theory rft D-GT-74, lesson 60).

  T1 fisher_lower: 173/177 after 4/4 is not significant (p >= 0.01); 100/177 after 177/177 is (p < 0.01)
  T2 metric_trend on a prom_ratio: the B294 pair is 'down (not significant)', no regression; a real drop regresses
  T3 the registry: peers_in has noise_rel >= 0.15 and a live alert below 1 incoming peer (B1)
  T4 gap_findings: an area whose only non-harness paths are .md files has no mutation-gap; a .go path still has one
Planted defects: the ratio test is skipped; the counts are never read from a display; .md counts as Go again.
  python3 -I harness/kat/test_area_trend_r34g.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, json, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
AI = ROOT / 'harness/intel/area_intel.py'


def load(src=None):
    sys.path.insert(0, str(AI.parent))
    spec = importlib.util.spec_from_file_location('ai_trend_kat', AI)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(AI)
    exec(compile(src if src is not None else AI.read_text(), str(AI), 'exec'), m.__dict__)
    return m


def kats(m):
    out = []
    p1, p2 = m.fisher_lower(4, 4, 173, 177), m.fisher_lower(177, 177, 100, 177)
    out.append(('T1', p1 >= m.RATIO_ALPHA and p2 < m.RATIO_ALPHA, (round(p1, 4), p2)))
    met = {'id': 'compact_observed', 'better': 'higher', 'noise_rel': 0.0, 'source': {'kind': 'prom_ratio'}}
    a = {'value': 1.0, 'display': '1.0 ratio (4 / 4)', 'anchor': None}
    b = {'value': 0.9774, 'display': '0.9774 ratio (173 / 177)', 'anchor': None}
    c = {'value': 0.565, 'counts': [100, 177], 'anchor': None}
    full = {'value': 1.0, 'counts': [177, 177], 'anchor': None}
    _, d1, r1 = m.metric_trend(met, [a, b], ROOT)
    _, d2, r2 = m.metric_trend(met, [full, c], ROOT)
    out.append(('T2', not r1 and 'not significant' in d1 and r2, (d1, r1, d2, r2)))
    reg = json.loads((ROOT / 'harness/areas.json').read_text())
    mets = [x for ar in reg.get('areas', []) for x in ar.get('metrics', []) if x.get('id') == 'peers_in']
    pin = mets[0] if mets else {}
    out.append(('T3', bool(mets) and float(pin.get('noise_rel', 0)) >= 0.15 and pin.get('alert_if') == {'op': '<', 'value': 1}
                and m.alert(pin.get('alert_if'), 0) and not m.alert(pin.get('alert_if'), 24), pin.get('alert_if')))
    g = lambda paths: sorted(x[0] for x in m.gap_findings({'code_paths': paths}, True, 0, True))
    out.append(('T4', g(['artifacts/', 'ARCHITECTURE.md', 'RUN_REPORT.md']) == [] and g(['p2p/x.go']) == ['mutation-gap']
                and g(['p2p/']) == ['mutation-gap'], (g(['ARCHITECTURE.md']), g(['p2p/x.go']))))
    return out


MUTANTS = [
    ("    if reg_ and (m.get('source') or {}).get('kind') == 'prom_ratio':\n", "    if False:\n", 'the ratio test is skipped'),
    ("        mm = COUNTS_RX.search(str(p.get('display') or ''))\n", "        mm = None\n", 'the counts are never read from a display'),
    ("and not NON_GO_FILE.search(p)]", "]", '.md counts as Go again'),
]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200]}")
    src = AI.read_text()
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(load(src.replace(a, b))))
        except Exception as e:                 # a crash is INVALID, not CAUGHT
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34g area trend KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
