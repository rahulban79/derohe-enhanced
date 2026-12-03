#!/usr/bin/env python3
"""KAT + planted mutations: R36 GT-B156 (D-GT-96) S7 wiring in harness/pipeline/fix_build_verify.py.
  W1  disclosure_s7.py and `consensus_cadence.py gate` are S7 steps, each exactly once, as [sys.executable, ...] lists
  W2  both run after twonode_gate.py (the two-node records exist) and before gen_gametheory.py (the page)
  W3  each has a STEP_BUDGETS row under its step text (node 3's too)
  W4  R36 D-GT-98: node 3's `twonode_round.py s7 --role node3` is an S7 step once, after twonode_gate, before the page
Static source read; nothing runs.
"""
import json, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/pipeline/fix_build_verify.py'
BUD = ROOT / 'harness/loop/STEP_BUDGETS.json'
D7 = "[sys.executable, 'harness/intel/disclosure_s7.py'],"
CG = "[sys.executable, 'harness/intel/consensus_cadence.py', 'gate'],"
TW = "[sys.executable, 'harness/kit/twonode_gate.py'],"
GP = "[sys.executable, 'artifacts/src/gen_gametheory.py']]"
N3 = "[sys.executable, 'harness/gametheory/twonode_round.py', 's7', '--role', 'node3'],"


def kats(src, bud):
    out = []
    lines = [l.strip() for l in src.splitlines() if not l.strip().startswith('#')]
    n7, nc = lines.count(D7), lines.count(CG)
    out.append(('W1 both steps present once', n7 == 1 and nc == 1, (n7, nc)))
    try:
        iw, i7, ic, ig = lines.index(TW), lines.index(D7), lines.index(CG), lines.index(GP)
        ok = iw < i7 < ig and iw < ic < ig
    except ValueError as e:
        ok, iw = False, str(e)
    out.append(('W2 after twonode_gate, before gen_gametheory', ok, iw))
    try:
        i3 = lines.index(N3)
        ok3 = lines.count(N3) == 1 and lines.index(TW) < i3 < lines.index(GP)
    except ValueError:
        ok3 = False
    out.append(('W4 node 3 (D-GT-98): its s7 step once, after twonode_gate', ok3, ''))
    st = bud.get('steps', {})
    out.append(('W3 budget rows', 'harness/intel/disclosure_s7.py' in st and 'harness/intel/consensus_cadence.py gate' in st
                and 'harness/gametheory/twonode_round.py s7 --role node3' in st, ''))
    return out


MUTANTS = [
    (('src', "             [sys.executable, 'harness/intel/disclosure_s7.py'],\n", ''), 'W1: disclosure_s7 not wired'),
    (('src', "             [sys.executable, 'harness/intel/consensus_cadence.py', 'gate'],\n", ''), 'W1: G26k not wired'),
    (('src', "             [sys.executable, 'harness/intel/disclosure_s7.py'],\n",
      "             [sys.executable, 'harness/intel/disclosure_s7.py'],\n             [sys.executable, 'harness/intel/disclosure_s7.py'],\n"), 'W1: disclosure_s7 twice'),
    (('bud', 'harness/intel/consensus_cadence.py gate', None), 'W3: the G26k budget row dropped'),
    (('src', "             [sys.executable, 'harness/gametheory/twonode_round.py', 's7', '--role', 'node3'],\n", ''), 'W4: node 3 not wired'),
    (('bud', 'harness/gametheory/twonode_round.py s7 --role node3', None), 'W3: the node-3 budget row dropped'),
]


def main():
    src, bud = SRC.read_text(), json.loads(BUD.read_text())
    res = kats(src, bud)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:160]}")
    caught = 0
    for (where, a, b), why in MUTANTS:
        if where == 'src':
            if src.count(a) != 1:
                print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}'); continue
            r = kats(src.replace(a, b), bud)
        else:
            bb = json.loads(json.dumps(bud)); bb['steps'].pop(a, None); r = kats(src, bb)
        dead = not all(ok for _, ok, _ in r)
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 S7 wiring KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
