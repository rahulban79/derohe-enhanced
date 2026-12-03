#!/usr/bin/env python3
"""test_twonode_replay_r36.py — KAT: the shadow-node replayed-window check (child rft GT-B131, R36;
harness/gametheory/twonode_round.py replay_verdict / replay_topos / replayed_window). Offline: a fake node reader.

  R1 a 1,000-block window that the shadow executed (store floor below the window), every sampled topo read on both
     nodes with equal tree hashes: measured, agree True; the record keeps 12-hex prefixes only
  R2 one sampled topo with another tree hash: agree False, first_mismatch named
  R3 not measured (agree None) when: the window is < 1,000 blocks; the shadow's floor is at or above the window start
     (it was bootstrapped inside it and executed none of it); a sampled topo is absent on either node
  R4 replay_topos samples both ends and n distinct points; replayed_window asks both nodes at those topos with the
     key of the window's first block and never writes it; bootstrap_entry keeps the old 'not run' text without a replay
Planted defects: one per rule (each anchor occurs exactly once in the module).
  python3 -I harness/kat/test_twonode_replay_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, json, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/gametheory/twonode_round.py'


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'k36tr_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


class FakeN:
    """node reader: header(hp, topo), rpc(hp, method, params) for GetInfo and GetEncryptedBalance"""
    def __init__(self, floor, bad_topo=None, absent_topo=None):
        self.floor, self.bad, self.absent, self.asked = floor, bad_topo, absent_topo, []

    def header(self, hp, topo):
        return {'miners': ['unknown', 'deto1keyexample']}

    def rpc(self, hp, method, params=None):
        if method == 'DERO.GetInfo':
            return {'prunedheight': self.floor if hp == 'shadow' else 0}
        assert method == 'DERO.GetEncryptedBalance' and params['address'] == 'deto1keyexample'
        t = params['topoheight']
        self.asked.append((hp, t))
        if hp == 'shadow' and t == self.absent:
            raise RuntimeError('not served')
        h = ('%064x' % (t * 7919))
        if hp == 'shadow' and t == self.bad:
            h = 'f' + h[1:]
        return {'treehash': h}


def kats(m):
    res = []
    frm, to = 7_950_001, 7_951_000
    N = FakeN(7_930_057)
    r = m.replayed_window('ref', 'shadow', frm, to, N=N)
    txt = json.dumps(r)
    res.append(('R1 measured agree', r['state'] == 'measured' and r['agree'] is True and r['match'] == r['checked'] == 64
                and 'deto1' not in txt and len(txt) < 600, r))
    t_bad = m.replay_topos(frm, to)[10]
    r = m.replayed_window('ref', 'shadow', frm, to, N=FakeN(7_930_057, bad_topo=t_bad))
    res.append(('R2 mismatch named', r['agree'] is False and r['mismatch'] == 1 and r['first_mismatch'] == t_bad, r))
    r = m.replayed_window('ref', 'shadow', frm, frm + 998, N=FakeN(7_930_057))
    res.append(('R3 short window not measured', r['agree'] is None and 'window 999' in r['state'], r))
    r = m.replayed_window('ref', 'shadow', frm, to, N=FakeN(frm))
    res.append(('R3 shadow floor inside the window not measured', r['agree'] is None and 'did not execute' in r['state'], r))
    r = m.replayed_window('ref', 'shadow', frm, to, N=FakeN(7_930_057, absent_topo=to))
    res.append(('R3 absent topo not measured', r['agree'] is None and r['absent'] == 1, r))
    ts = m.replay_topos(frm, to, 5)
    res.append(('R4 sampling', ts[0] == frm and ts[-1] == to and len(ts) == 5 and len(m.replay_topos(frm, to)) == 64, ts))
    N = FakeN(7_930_057)
    m.replayed_window('ref', 'shadow', frm, to, N=N)
    asked_ref = sorted(t for hp, t in N.asked if hp == 'ref')
    asked_sh = sorted(t for hp, t in N.asked if hp == 'shadow')
    res.append(('R4 both nodes at the same topos', asked_ref == asked_sh == m.replay_topos(frm, to), None))
    b = m.bootstrap_entry('node2', {'prunedheight': 7_930_057}, 'aa', 'aa', 7_930_065)
    b2 = m.bootstrap_entry('node2', {'prunedheight': 7_930_057}, 'aa', 'aa', 7_930_065, replayed={'state': 'measured'})
    res.append(('R4 bootstrap_entry', str(b['replayed_window']).startswith('not run') and b2['replayed_window'] == {'state': 'measured'}, None))
    return res


MUTANTS = [
    ("        if not a or not b:\n            out['absent'] += 1\n", "        if False:\n            out['absent'] += 1\n",
     'an absent tree hash counted as read'),
    ("        elif a == b:\n            out['match'] += 1\n", "        elif True:\n            out['match'] += 1\n",
     'a mismatch counted as a match'),
    ("    if out['blocks'] < int(min_blocks):\n", "    if False:\n", 'the 1,000-block minimum dropped'),
    ("    if int(shadow_floor) >= int(frm):\n", "    if False:\n", 'a shadow that did not execute the window accepted'),
    ("    if not pairs or out['absent']:\n", "    if not pairs:\n", 'an absent topo still measured'),
    ("    return sorted({frm + (to - frm) * i // (n - 1) for i in range(n)})\n",
     "    return sorted({frm + (to - frm) * i // n for i in range(n)})\n", 'the window end never sampled'),
    ("    pairs = [(t, treehash(N, ref, t, key), treehash(N, shadow, t, key)) for t in replay_topos(frm, to, samples)]\n",
     "    pairs = [(t, treehash(N, ref, t, key), treehash(N, ref, t, key)) for t in replay_topos(frm, to, samples)]\n",
     'the reference compared with itself'),
]


def main():
    src = SRC.read_text()
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200] if (d is not None and not ok) else ''}")
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(load(src.replace(a, b))))
        except Exception as e:  # noqa: BLE001 — a crash is INVALID, not CAUGHT
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 twonode replayed-window KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
