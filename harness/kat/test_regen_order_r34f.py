#!/usr/bin/env python3
"""test_regen_order_r34f.py — KAT: every regen step that reads the coherence KPIs runs after coherence_feeds --attach
(R34f, 2026-11-22: miner_value was re-run for GT-B69, its fresh gt_omv_mainnet.json had no "kpis" block yet, and
regen_round failed at gt_announce (KeyError 'kpis', rc 1) because the only attach step ran after it).

  R1 in regen_round.TAIL_STEPS a coherence_feeds --attach step comes before gt_announce
  R2 and one comes before gt_coherence --write (after supply_lock --from-records, whose record attach reads)
Planted defect: the attach before gt_announce is gone.
  python3 -I harness/kat/test_regen_order_r34f.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
RR = ROOT / 'harness/pipeline/regen_round.py'
ATTACH = ['harness/gametheory/coherence_feeds.py', '--attach']


def load(src=None):
    sys.path.insert(0, str(RR.parent))
    spec = importlib.util.spec_from_file_location('rr_order_kat', RR)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(RR)
    exec(compile(src if src is not None else RR.read_text(), str(RR), 'exec'), m.__dict__)
    return m


def idx(steps, first, *rest):
    return [i for i, s in enumerate(steps) if s[:1 + len(rest)] == [first, *rest]]


def kats(m):
    st = [list(s) for s in m.TAIL_STEPS]
    att = idx(st, *ATTACH)
    ann = idx(st, 'harness/gametheory/gt_announce.py')
    coh = idx(st, 'harness/gametheory/gt_coherence.py', '--write')
    sl = idx(st, 'harness/gametheory/supply_lock.py', '--from-records')
    r1 = bool(att and ann) and min(att) < min(ann)
    r2 = bool(coh and sl) and any(sl[0] < a < coh[0] for a in att)
    return [('R1', r1, (att, ann)), ('R2', r2, (att, sl, coh))]


MUTANTS = [("            ['harness/gametheory/coherence_feeds.py', '--attach'],   # R34f: before gt_announce",
            "            # removed", 'the attach before gt_announce is gone')]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {d}")
    src = RR.read_text()
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(load(src.replace(a, b))))
        except Exception as e:
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34f regen step-order KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
