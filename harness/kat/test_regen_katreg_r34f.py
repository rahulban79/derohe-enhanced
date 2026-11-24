#!/usr/bin/env python3
"""test_regen_katreg_r34f.py — KAT: every regen runs the KAT-registry audit (R34 close, 2026-11-22: 24 R34 KATs had no
STEP_BUDGETS row; regen_round passed all round and only the closing pipeline's pre-run check (coherence_audit, exit 4)
refused the run, as in R33 D-GT-33).

  K1 regen_round.gate_plan lists a gate that runs harness/intel/coherence_audit.py
  K2 that gate comes before the final coherence gate (a registry failure is reported with the page gates)
  K3 regen_round.gate_plan runs the rft backlog-sync KAT (full pipeline run 4, 2026-11-22: §8.2 GT-B13 "DONE" vs §7
     CARRIED was found only at S3k, 1 h 35 m into the run)
  K4 regen_round.gate_plan runs harness/kit/tree_kats.py, and tree_kats runs every KAT in TREE_KATS, all of them, and
     fails when one fails (lesson 59: the record-pinned KATs ran only in S3k)
Planted defects: the kat registry gate is gone; the rft backlog sync gate is gone; the tree-pinned gate is gone;
tree_kats stops at the first failure; tree_kats passes a failed KAT.
  python3 -I harness/kat/test_regen_katreg_r34f.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
RR = ROOT / 'harness/pipeline/regen_round.py'
TK = ROOT / 'harness/kit/tree_kats.py'
TKSRC = [None]


def load_tk(src=None):
    spec = importlib.util.spec_from_file_location('tk_kat', TK)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(TK)
    exec(compile(src if src is not None else TK.read_text(), str(TK), 'exec'), m.__dict__)
    return m


def load(src=None):
    sys.path.insert(0, str(RR.parent))
    spec = importlib.util.spec_from_file_location('rr_katreg_kat', RR)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(RR)
    exec(compile(src if src is not None else RR.read_text(), str(RR), 'exec'), m.__dict__)
    return m


def kats(m):
    g = m.gate_plan(ROOT)
    names = [x[0] for x in g]
    idx = [i for i, x in enumerate(g) if x[1] and 'harness/intel/coherence_audit.py' in x[1]]
    coh = [i for i, x in enumerate(g) if x[1] and 'harness/intel/coherence.py' in x[1]]
    bs = [i for i, x in enumerate(g) if x[1] and 'harness/kat/test_gt_backlog_sync_r34.py' in x[1]]
    tk = [i for i, x in enumerate(g) if x[1] and 'harness/kit/tree_kats.py' in x[1]]
    tkm = load_tk(TKSRC[0])
    seen = []
    res = tkm.run_all(('a', 'b', 'c'), run=lambda argv: (seen.append(argv[-1]) or (1 if argv[-1] == 'a' else 0), 'x'))
    import contextlib, io
    tkm.run_all = lambda kats=None, run=None: [('a', 1, 'x'), ('b', 0, 'y')]
    with contextlib.redirect_stdout(io.StringIO()):
        rc = tkm.main([])
    k4 = bool(tk) and seen == ['a', 'b', 'c'] and [r[1] for r in res] == [1, 0, 0] and rc == 1 and len(tkm.TREE_KATS) >= 3
    return [('K1', bool(idx), names), ('K2', bool(idx and coh) and idx[0] < coh[-1], (idx, coh)), ('K3', bool(bs), bs),
            ('K4', k4, (tk, seen, rc))]


MUTANTS = [("    g.append(('kat registry', [PY, '-I', 'harness/intel/coherence_audit.py'], None, {}))\n", "",
            'the kat registry gate is gone'),
           ("    g.append(('rft backlog sync', [PY, '-I', 'harness/kat/test_gt_backlog_sync_r34.py'], None, {}))\n", "",
            'the rft backlog sync gate is gone'),
           ("    g.append(('tree-pinned KATs', [PY, '-I', 'harness/kit/tree_kats.py'], None, {}))\n", "", 'the tree-pinned gate is gone'),
           ('TK', "        out.append((k, rc, (text.strip().splitlines() or [''])[-1]))\n",
            "        out.append((k, rc, (text.strip().splitlines() or [''])[-1]))\n        if rc:\n            break\n",
            'tree_kats stops at the first failure'),
           ('TK', "    return 1 if bad else 0\n", "    return 0\n", 'tree_kats passes a failed KAT')]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200]}")
    src, tsrc = RR.read_text(), TK.read_text()
    caught = 0
    for mt in MUTANTS:
        tk = mt[0] == 'TK'
        a, b, why = mt[1:] if tk else mt
        if (tsrc if tk else src).count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            TKSRC[0] = tsrc.replace(a, b) if tk else None
            dead = not all(ok for _, ok, _ in kats(load(src if tk else src.replace(a, b))))
            TKSRC[0] = None
        except Exception as e:
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34f regen kat-registry KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
