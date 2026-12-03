#!/usr/bin/env python3
"""test_lock_sizing_r36.py — KAT: the GT-B86 sizing check (harness/gametheory/lock_sizing.py).

  L1  boost matches gt_pool v4 weight - 100 (pool_v4.weight) over a grid of s, S at the operator tier (factor 25)
  L2  the boost-1 floor at S 500,000 is 20,000: 19,999 has boost 0 (the R36 O9 lock 17,146 too), 20,000 has 1; the
      floor is the smallest such s over a grid of S
  L3  the surplus = declared - spent - every other step - own fees; a lock above it, or below the floor, is refused
  L4  other_costs takes the lane's other rows only (never this row, never another lane), B361 at its fee-only default
Planted defects: one per condition (each anchor occurs exactly once in the module).
  python3 -I harness/kat/test_lock_sizing_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/gametheory/lock_sizing.py'
TMP = Path(tempfile.mkdtemp(prefix='kat_locksz_'))


def load_path(f, name):
    sp = importlib.util.spec_from_file_location(f'{name}_{uuid.uuid4().hex}', f)
    m = importlib.util.module_from_spec(sp)
    sp.loader.exec_module(m)
    return m


def load(text=None):
    if text is None:
        return load_path(SRC, 'locksz')
    f = TMP / f'locksz_{uuid.uuid4().hex}.py'
    f.write_text(text)
    return load_path(f, 'locksz')


PV = load_path(ROOT / 'harness/gametheory/pool_v4.py', 'pool_v4')


def kats(m):
    out = []
    # weight(s, S, since, ul, h): since + 400 <= h and ul - h <= 2000 -> the factor 25 tier
    bad = [(s, S) for S in (25000, 100000, 500000, 10 ** 7) for s in (1, 999, 17146, 19999, 20000, 125000, 499999, 500000, 10 ** 8)
           if m.boost(s, S) != PV.weight(s, S, 0, 1500, 1000) - 100]
    out.append(('L1 boost == pool_v4.weight - 100', not bad, bad[:3]))
    out.append(('L2 floor 20,000 at S 500,000', m.boost_floor(500000) == 20000 and m.boost(19999, 500000) == 0 and
                m.boost(17146, 500000) == 0 and m.boost(20000, 500000) == 1, m.boost_floor(500000)))
    mins = []
    for S in (25000, 77777, 500000, 1234567):
        f = m.boost_floor(S)
        mins.append(m.boost(f, S) >= 1 and m.boost(f - 1, S) == 0)
    out.append(('L2 floor is the smallest', all(mins), mins))
    d = m.check(400000, 117146, {'a': 15000, 'b': 160000}, 500000, None, 1500)
    out.append(('L3 surplus arithmetic', d['surplus_atomic'] == 400000 - 117146 - 175000 - 1500 and d['ok'] and d['amount'] == 20000, d['surplus_atomic']))
    d = m.check(400000, 117146, {'a': 15000, 'b': 260000}, 500000, None, 1500)
    out.append(('L3 above the surplus refused', not d['ok'], d['reasons']))
    d = m.check(400000, 0, {}, 500000, 17146)
    out.append(('L3 below the floor refused', not d['ok'], d['reasons']))
    rows = [{'id': 'GT-B86', 'lane': 'L8-mainnet-gt', 'cost_atomic': 1500}, {'id': 'GT-B83', 'lane': 'L8-mainnet-gt', 'cost_atomic': 15000},
            {'id': 'B361', 'lane': 'L8-mainnet-gt'}, {'id': 'GT-B999', 'lane': 'L6', 'cost_atomic': 5}]
    oc = m.other_costs(rows)
    out.append(('L4 other rows of the lane', oc == {'GT-B83': 15000, 'B361': 1000}, oc))
    return out


MUTANTS = [
    ("    return min(100 * int(s) // int(S), 100) * int(tf) // 100 if int(s) > 0 and int(S) > 0 else 0\n",
     "    return min(100 * int(s) // int(S), 100) * int(tf) // 100 + 1 if int(s) > 0 and int(S) > 0 else 0\n", 'L1: boost off by one'),
    ("    need = -(-100 * int(want) // int(tf))            # min(100 s // S, 100) must reach ceil(100 want / tf)\n",
     "    need = 100 * int(want) // int(tf) - 1\n", 'L2: floor below the boost'),
    ("    return -(-need * int(S) // 100)                  # 100 s // S >= need  <=>  s >= need * S / 100\n",
     "    return -(-need * int(S) // 100) + 1\n", 'L2: floor not the smallest'),
    ("    surplus = int(declared) - int(spent) - sum(int(v) for v in others.values()) - int(own_fees)\n",
     "    surplus = int(declared) - int(spent) - int(own_fees)\n", 'L3: other steps not reserved'),
    ("    if amt > surplus:\n", "    if False:\n", 'L3: surplus cap dropped'),
    ("    if boost(amt, S, tf) < 1:\n", "    if False:\n", 'L3: zero-boost lock accepted'),
    ("        if r.get('lane') != lane or r.get('id') == row:\n", "        if r.get('id') == row:\n", 'L4: other lanes counted'),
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
        except Exception as e:                                       # noqa: BLE001 — a crash is a caught mutant
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 lock sizing KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
