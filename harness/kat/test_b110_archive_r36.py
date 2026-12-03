#!/usr/bin/env python3
"""R36 B110 KAT: the SC payouts below run C (harness/forensics/b110_archive_r36.py) on a fixture.
  K1 the archive part is exact only when every carrier block is exported with an exact verdict (32/32 style)
  K2 an SC installed inside the window: payout = deposits - end balance (start 0), exact
  K3 an SC installed before the window: lower bound max(0, deposits - end balance), value pending, never a number
  K4 an init_fail (destroyed) deposit is not a payout
  K5 a missing balance read is pending, never 0; the figure is a lower bound then
  K6 a wrong archive seed root leaves every value pending
Planted defects: one per condition (each anchor occurs exactly once in the module).
  python3 -I harness/kat/test_b110_archive_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/forensics/b110_archive_r36.py'
SEED = {'top_topo': 7467515, 'top_root': 'd3345594b8bb324b60940c0bea625c57567f09ac889704dba57935de407bd324'}


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'kb110_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


SC = [{'txid': 't1', 'carrier_height': 7460000, 'tx_type': 'SC'}, {'txid': 't2', 'carrier_height': 7460000, 'tx_type': 'SC'},
      {'txid': 't3', 'carrier_height': 7461000, 'tx_type': 'SC'}, {'txid': 't4', 'carrier_height': 7440000, 'tx_type': 'SC'},
      {'txid': 't5', 'carrier_height': 7480000, 'tx_type': 'SC'}]
BLOCKS = {7460000: {'verdict': 'ok_sc', 'sc_payout': 300, 'sc_deposits': 50, 'sc_calls': 2},
          7461000: {'verdict': 'ok_sc', 'sc_payout': 7, 'sc_deposits': 0, 'sc_calls': 1}}


def R(scid, h, action='call', cls='not_install', dep=0):
    return {'scid': scid, 'carrier_height': h, 'action': action, 'class': cls, 'deposit': dep}


ROWS = [R('aa' * 32, 7430000, 'install', 'installed'), R('aa' * 32, 7431000, dep=500), R('aa' * 32, 7432000, dep=100),
        R('bb' * 32, 7433000, dep=10000), R('cc' * 32, 7434000, dep=0),
        R('dd' * 32, 7435000, 'install', 'init_fail', dep=900), R('dd' * 32, 7436000, dep=0),
        R('ee' * 32, 7460000, dep=1)]                      # above 7,453,290: not part B
BAL = {'aa' * 32: {'balance': 150, 'present': True}, 'bb' * 32: {'balance': 0, 'present': True},
       'cc' * 32: {'balance': 21600, 'present': True}, 'dd' * 32: {'balance': 0, 'present': True}}


def kats(m):
    out = []
    rec = m.build(SC, BLOCKS, ROWS, BAL, SEED)
    a, b = rec['archive'], rec['below_archive']
    out.append(('K1 archive exact 3/3 over 2/2', a['value'] == 307 and a['bound_type'] == 'exact'
                and a['coverage']['txs'] == {'num': 3, 'den': 3}, (a['value'], a['bound_type'], a['coverage'])))
    a2 = m.part_a(SC, {7460000: BLOCKS[7460000]})
    out.append(('K1 a missing block -> lower-bound', a2['bound_type'] == 'lower-bound' and a2['value'] == 300, a2['bound_type']))
    per = {p['scid']: p for p in b['per_sc']}
    out.append(('K2 in-window SC exact 600-150', per['aa' * 4]['value'] == 450 and per['aa' * 4]['upper'] == 450, per['aa' * 4]))
    out.append(('K3 pre-window SC lower bound only', per['bb' * 4]['lower'] == 10000 and per['bb' * 4]['value'] == 'pending'
                and per['cc' * 4]['lower'] == 0 and isinstance(per['cc' * 4]['upper'], str), (per['bb' * 4], per['cc' * 4])))
    out.append(('K3 figure lower-bound, value pending', b['bound_type'] == 'lower-bound' and b['value'] == 'pending'
                and b['lower_bound'] == 450 + 10000 + 0 + 0 and b['scope']['txs'] == 7, (b['lower_bound'], b['value'], b['scope'])))
    out.append(('K4 destroyed deposit not a payout', per['dd' * 4]['lower'] == 0, per['dd' * 4]))
    b2 = m.part_b(ROWS, {k: v for k, v in BAL.items() if k != 'aa' * 32})
    p2 = {p['scid']: p for p in b2['per_sc']}
    out.append(('K5 a missing balance read is pending', p2['aa' * 4]['value'] == 'pending' and p2['aa' * 4]['lower'] == 0
                and b2['bound_type'] == 'lower-bound', p2['aa' * 4]))
    ex = m.part_b([r for r in ROWS if r['scid'] in ('aa' * 32,)], BAL)
    out.append(('K2 all in-window -> exact', ex['bound_type'] == 'exact' and ex['value'] == 450, (ex['bound_type'], ex['value'])))
    bad = m.build(SC, BLOCKS, ROWS, BAL, dict(SEED, top_root='00' * 32))
    out.append(('K6 wrong seed -> pending', isinstance(bad['archive']['value'], str) and isinstance(bad['below_archive']['lower_bound'], str)
                and bad['seed_root_equal'] is False, bad['archive']['value']))
    return out


MUTANTS = [
    ("    f = B29.join(sc, blocks, A[0], A[1])\n", "    f = B29.join(sc, blocks, A[0] - 20000, A[1])\n", 'K1: the range starts below the archive'),
    ("            v = dep - end - destroyed\n", "            v = dep - destroyed\n", 'K2: the end balance ignored'),
    ("        if s in installed_here:\n", "        if True:\n", 'K3: a pre-window SC read as start balance 0'),
    ("'lower': max(0, dep - end - destroyed),", "'lower': dep,", 'K3: the end balance not subtracted from the lower bound'),
    ("        destroyed = sum(int(r.get('deposit') or 0) for r in txs if r.get('class') == 'init_fail')\n",
     "        destroyed = 0\n", 'K4: a destroyed deposit counted as paid out'),
    ("        b = bal.get(s) or {}\n", "        b = bal.get(s) or {'balance': 0, 'present': True}\n", 'K5: an absent balance read as 0'),
    ("    exact = all(isinstance(p['value'], int) for p in per) and unaddressed == 0\n", "    exact = True\n",
     'K3: a pending SC makes the figure exact'),
    ("    ok = seed.get('top_root') == SEED_ROOT and seed.get('top_topo') == A[1]\n", "    ok = True\n", 'K6: any seed accepted'),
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
    print(f'r36 B110 archive KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
