#!/usr/bin/env python3
"""test_gt_node_floor_r34h.py — KAT: gtlib.node_floor / floor_check, the node-aware pruned floor (R34 GT-B88, D-GT-75,
2026-11-22: node 2 is pruned to 7,930,057; a static 7,498,540 pointed at node 2 asks it for state it no longer holds).

  F1 node_floor = max(PRUNED_FLOOR, the node's prunedheight): 7,930,057 for a node-2-like fake, 7,498,540 for node 1
  F2 floor_check refuses 7,929,000 and 7,930,056 on the node-2 fake with BelowFloor, nothing else read; 7,930,057 passes
  F3 a node reporting no prunedheight still floors at PRUNED_FLOOR (never 0)
Planted defects: the node's prunedheight is ignored; the check uses <=; the static floor is dropped.
  python3 -I harness/kat/test_gt_node_floor_r34h.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
GT = ROOT / 'playbooks/gtlib.py'


def load(src=None):
    sys.path.insert(0, str(GT.parent))
    spec = importlib.util.spec_from_file_location('gtlib_floor_kat', GT)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(GT)
    exec(compile(src if src is not None else GT.read_text(), str(GT), 'exec'), m.__dict__)
    return m


def fake(pruned):
    calls = []

    def rpc(hp, method, params=None):
        calls.append(method)
        if method != 'DERO.GetInfo':
            raise AssertionError('read past the floor check')
        return {} if pruned is None else {'prunedheight': pruned}
    return rpc, calls


def kats(m):
    out = []
    r2, _ = fake(7930057)
    r1, _ = fake(7498540)
    out.append(('F1', m.node_floor('n2', r2) == 7930057 and m.node_floor('n1', r1) == 7498540, None))
    r2, c2 = fake(7930057)
    try:
        m.floor_check('n2', 7929000, r2)
        f2a = False
    except m.BelowFloor:
        f2a = c2 == ['DERO.GetInfo']
    r2b, _ = fake(7930057)
    try:
        f2b = m.floor_check('n2', 7930057, r2b) == 7930057
    except m.BelowFloor:
        f2b = False
    r2c, _ = fake(7930057)
    try:
        m.floor_check('n2', 7930056, r2c)                 # one block below the floor
        f2c = False
    except m.BelowFloor:
        f2c = True
    out.append(('F2', f2a and f2b and f2c, (f2a, f2b, f2c)))
    r0, _ = fake(None)
    out.append(('F3', m.node_floor('x', r0) == m.PRUNED_FLOOR == 7498540, None))
    return out


MUTANTS = [
    ("    return max(PRUNED_FLOOR, int(info.get('prunedheight') or 0))\n", "    return PRUNED_FLOOR\n", "the node's prunedheight is ignored"),
    ("    if int(height) < f:\n", "    if int(height) < f - 1:\n", 'an off-by-one floor'),
    ("    return max(PRUNED_FLOOR, int(info.get('prunedheight') or 0))\n", "    return int(info.get('prunedheight') or 0)\n", 'the static floor is dropped'),
]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {d if d else ''}")
    src = GT.read_text()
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
    print(f'r34h node floor KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
