#!/usr/bin/env python3
"""test_coherence_cite_r34g.py — KAT: coherence_audit counts a citation where the round actually writes it (R34 close,
2026-11-22: 36 WARN 'unreferenced' at the close, 26 of them wrong: the audit read only artifacts/dero-rft.md although
the game-theory child rft is the active rft since R32 (D-37), named a run log only by its full file name, and missed a
round-prefixed record its own --record writes; the 10 real ones were cited in their rft rows; lesson 59).

  C1 a record the child rft cites (the W13 earn record, §7 GT-B13) is ok, cited by the child rft
  C2 a pipeline run log under harness/loop/runs/ is ok, named by a LIVE tool by its writer's family (a frozen snapshot
     under artifacts/src/frozen/ is a printed copy and never counts)
  C3 the r34 coherence-audit text record is ok, named by a live tool (coherence_audit.py writes f'{rid}_coherence_audit.txt')
  C4 the tree's audit has WARN 0 and FAIL 0
Planted defects: only the parent rft cites; run logs lose the family match; round-prefixed records lose the suffix match;
a frozen snapshot counts as a tool.
  python3 -I harness/kat/test_coherence_cite_r34g.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
CA = ROOT / 'harness/intel/coherence_audit.py'


def load(src=None):
    sys.path.insert(0, str(CA.parent))
    spec = importlib.util.spec_from_file_location('ca_cite_kat', CA)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(CA)
    exec(compile(src if src is not None else CA.read_text(), str(CA), 'exec'), m.__dict__)
    return m


def kats(m):
    _rid, base = m.round_base(ROOT)
    rows, _ = m.audit(ROOT, base)
    get = lambda f: rows.get(f, (None, None, None))
    # the name is built here, never written whole: a KAT that spelled it would itself 'name' the record (a tool) and
    # hide whether the child rft is read (R34 close: C1 read 'named by test_coherence_cite_r34g.py')
    w13 = get('harness/runtime/' + '_'.join(('gt', 'w13', 'earn', 'mainnet')) + '.json')
    logs = sorted(f for f in rows if f.startswith('harness/loop/runs/pipeline_'))
    lg = get(logs[0]) if logs else (None, None, None)
    ca = get('harness/runtime/' + 'r34' + '_coherence_audit.txt')      # built, not spelled (see C1)
    warn = [f for f, v in rows.items() if v[1] == 'WARN']
    fail = [f for f, v in rows.items() if v[1] == 'FAIL']
    live = lambda d: 'artifacts/src/frozen/' not in str(d)
    return [('C1', w13[1] == 'ok' and 'dero-game-theory-rft.md' in str(w13[2]), w13),
            ('C2', bool(logs) and lg[1] == 'ok' and live(lg[2]) and 'named by' in str(lg[2]), (logs[:1], lg)),
            ('C3', ca[1] == 'ok' and live(ca[2]) and 'named by' in str(ca[2]), ca),
            ('C4', not warn and not fail, (warn[:5], fail[:5]))]


MUTANTS = [
    ("RFT_DOCS = ('artifacts/dero-rft.md', 'artifacts/dero-game-theory-rft.md')", "RFT_DOCS = ('artifacts/dero-rft.md',)",
     'only the parent rft cites'),
    ("        fam = m and (v[0] == 'record' or f.startswith('harness/loop/runs/'))\n",
     "        fam = m and v[0] == 'record'\n", 'run logs lose the family match'),
    ("        rr = RID_RX.match(p.name)\n", "        rr = None\n", 'round-prefixed records lose the suffix match'),
    ("             and not t.startswith('artifacts/src/frozen/')]\n", "             ]\n", 'a frozen snapshot counts as a tool'),
]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200]}")
    src = CA.read_text()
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
    print(f'r34g coherence citation KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
