#!/usr/bin/env python3
"""R36 B340 KAT: the genesis census cursor (harness/forensics/census_cursor_r36.py) on fixtures and on the real map.
  K1 the cursor is the last done tile's hi + 1 and equals the stage's next_topo (real map + a fixture stage)
  K2 a stage whose next_topo disagrees with the map is refused (no guessing)
  K3 a cursor at genesis is never planned; a map with no done tile is refused
  K4 a tip at or below the cursor is refused; the planned block count is tip - cursor + 1
  K5 a pending cell in a tile stops the done prefix (the rolling tile E is never counted done)
Planted defects: one per condition (each anchor occurs exactly once in the module).
  python3 -I harness/kat/test_census_cursor_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, json, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/forensics/census_cursor_r36.py'
COV = json.loads((ROOT / 'forensics/r30/derived/coverage.json').read_text())


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'kcur_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def tile(i, lo, hi, st='done'):
    return {'id': i, 'lo': lo, 'hi': hi, 'cells': {'chain': {'state': st}, 'txid': {'state': st}, 'dc2': {'state': 'undecidable'},
                                                    'sc_payouts': {'state': 'pending'}}}


def kats(m):
    out = []
    p = m.plan(COV, {'next_topo': 7876001}, 7965870)
    out.append(('K1 real map: cursor 7,876,001', p['cursor'] == 7876001 and p['blocks'] == 89870 and p['refused'] == [], p))
    out.append(('K2 disagreeing stage refused', m.plan(COV, {'next_topo': 7000000}, 7965870)['cursor'] == 'refused', 'ok'))
    out.append(('K2 missing stage refused', m.plan(COV, None, 7965870)['cursor'] == 'refused', 'ok'))
    f0 = {'tiles': [tile('A', 0, 99, 'pending')]}
    out.append(('K3 no done tile refused', m.plan(f0, {'next_topo': 0}, 500)['cursor'] == 'refused', 'ok'))
    f1 = {'tiles': [tile('A', 0, 99), tile('B', 100, 199), tile('E', 200, 250, 'pending'), tile('F', 251, 300)]}
    q = m.plan(f1, {'next_topo': 200}, 400)
    out.append(('K5 pending tile stops the prefix', q['cursor'] == 200 and q['last_done_tile_hi'] == 199 and q['blocks'] == 201, q))
    out.append(('K4 tip at the cursor refused', m.plan(f1, {'next_topo': 200}, 199)['cursor'] == 'refused', 'ok'))
    out.append(('K3 the command resumes the stage (--from 0) and names the cursor it resumes at', ' --from 0 ' in (m.command(q) or '') and 'next topo 200 ' in (m.command(q) or ''),
                m.command(q)))
    out.append(('K3 a refused plan has no command', m.command(m.plan(f0, {'next_topo': 0}, 500)) is None, 'ok'))
    return out


MUTANTS = [
    ("    cursor = hi + 1 if hi is not None else None\n", "    cursor = 0\n", 'K3: the cursor reset to genesis'),
    ("    if hi is not None and isinstance(nxt, int) and nxt != hi + 1:\n", "    if False:\n", 'K2: a disagreeing stage accepted'),
    ("    if not isinstance(nxt, int):\n", "    if False:\n", 'K2: a missing stage accepted'),
    ("    if cursor is not None and not (isinstance(tip, int) and tip >= cursor):\n", "    if False:\n", 'K4: a tip below the cursor accepted'),
    ("        if states == {'done'}:\n            hi = t['hi']\n        else:\n            break\n",
     "        if states == {'done'}:\n            hi = t['hi']\n", 'K5: a pending tile skipped, not stopping the prefix'),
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
    print(f'r36 B340 census cursor KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
