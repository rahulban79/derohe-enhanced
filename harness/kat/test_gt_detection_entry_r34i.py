#!/usr/bin/env python3
"""test_gt_detection_entry_r34i.py — KAT: cycle_audit.detection() reads each audit round's own `detection` entry
(R34 GT-B102, D-GT-75, 2026-11-22: gt_cycle writes {nodes_distinct, chain_agree, weak_distinct, detection_capable} per
round, with out['nodes'] holding the REVEALERS only and the sponsor in sponsor_node; cycle_audit still recomputed
from x['nodes'] and ignored chain_agree). An older record (no entry) keeps the old recomputation. Offline: records in
memory; nothing is read or written.

  E1 a new-format round (2 distinct revealer nodes, chain_agree True, capable True): capable, source the entry
  E2 a new-format round whose entry says nodes_distinct 1 while x['nodes'] holds two distinct fingerprints: the
     entry decides (not capable), nothing is recomputed
  E3 a new-format round with nodes_distinct 2 but chain_agree False (even if its entry says capable): not capable
  E4 an entry claiming capable with nodes_distinct 1: not capable (the entry must be consistent)
  E5 an old-format round (no entry): recomputed from x['nodes'] as before (two distinct -> capable; one -> not);
     the audit's nodes_distinct summary is the minimum over the rounds
Planted defects: the entry ignored (always recomputed); chain_agree ignored on the new path; the entry's
nodes_distinct ignored; the old path dropped.
  python3 -I harness/kat/test_gt_detection_entry_r34i.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/gametheory/cycle_audit.py'


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'kde_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def fp(st, pr=100, h='aaa'):
    return {'chain': {'hash_at_upto': h, 'version': 'v'},
            'ident': {'started_at': st, 'prunedheight': pr, 'network': 'Mainnet', 'white': 5, 'grey': 1}}


def rnd(i, nodes=None, det=None):
    x = {'audit_round': i, 'task': 1}
    if nodes is not None:
        x['nodes'] = nodes
    if det is not None:
        x['detection'] = det
    return x


def kats(m):
    out = []
    two = {'m2': fp(1000), 'm3': fp(9000, pr=7930057)}
    one = {'m2': fp(1000), 'm3': fp(1005)}
    rec = {'results': {'audits': [
        rnd(0, two, {'nodes_distinct': 2, 'chain_agree': True, 'weak_distinct': 2, 'detection_capable': True}),
        rnd(1, two, {'nodes_distinct': 1, 'chain_agree': True, 'weak_distinct': 1, 'detection_capable': False}),
        rnd(2, two, {'nodes_distinct': 2, 'chain_agree': False, 'weak_distinct': 2, 'detection_capable': True}),   # inconsistent
        rnd(3, one, {'nodes_distinct': 1, 'chain_agree': True, 'weak_distinct': 1, 'detection_capable': True}),
        rnd(4, two), rnd(5, one)]}}
    d = m.detection(rec)
    cap = [x['detection_capable'] for x in d]
    nd = [x['nodes_distinct'] for x in d]
    src = [x.get('source') for x in d]
    out.append(('E1', cap[0] is True and nd[0] == 2 and src[0] == 'record detection entry', d[0]))
    out.append(('E2', cap[1] is False and nd[1] == 1 and src[1] == 'record detection entry', d[1]))
    out.append(('E3', cap[2] is False and d[2]['chain_agree'] is False, d[2]))
    out.append(('E4', cap[3] is False, d[3]))
    out.append(('E5', cap[4:] == [True, False] and nd[4:] == [2, 1] and src[4:] == [None, None]
                and min(nd) == 1, (cap, nd, src)))
    return out


MUTANTS = [
    ("        if isinstance(d, dict) and 'nodes_distinct' in d:\n", "        if False:\n", 'the entry ignored (recomputed)'),
    ("                        'detection_capable': bool(d.get('detection_capable')) and n >= 2 and d.get('chain_agree') is True,\n",
     "                        'detection_capable': bool(d.get('detection_capable')) and n >= 2,\n", 'chain_agree ignored on the new path'),
    ("            n = int(d.get('nodes_distinct') or 0)\n", "            n = AT.nodes_distinct(list((x.get('nodes') or {}).values()))\n",
     "the entry's nodes_distinct ignored"),
    ("        fps = list((x.get('nodes') or {}).values())     # an older record", "        fps = []     # an older record",
     'the old path dropped'),
]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200] if d is not None else ''}")
    src = SRC.read_text()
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
    print(f'r34i cycle_audit detection-entry KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
