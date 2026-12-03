#!/usr/bin/env python3
"""R36 B311 KAT: the failed-install census aggregator (harness/forensics/b311_install_fail_census.py) on a fixture.
  K1 a failed install (init_fail) is counted and its deposit is the destroyed amount; a good install is not counted
  K2 a reverted SC CALL (class not_install, a large deposit) is never an install and never a failure
  K3 parse_fail splits into the ring-2 refund and the zero-signer revert; neither is "destroyed"
  K4 our mainnet installs: installed True only counts; a False record is a failed install
  K5 an end state that is not our treehash leaves the totals pending (never a number)
  K6 an undecided row (no state / decode error) keeps the window inexact
Planted defects: one per condition (each anchor occurs exactly once in the module).
  python3 -I harness/kat/test_b311_census_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/forensics/b311_install_fail_census.py'
OKREPLAY = {'end_state_match': True, 'stopped': 'completed', 'last_topo': 7498540,
            'last_root': 'ca11cc2106c86d9db9a92dcd8627eae52ab09bdc27f10abd5a0eebab4d9019f7'}


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'kb311_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def R(txid, cls, action='install', deposit=0, fee=1, ring=2):
    return {'txid': txid, 'class': cls, 'action': action, 'deposit': deposit, 'fee': fee, 'ring_size': ring}


ROWS = [R('aa', 'installed', deposit=10, fee=5), R('bb', 'init_fail', deposit=500, fee=7),
        R('cc', 'parse_fail', deposit=30, fee=2), R('dd', 'parse_fail', deposit=40, fee=3, ring=4),
        R('ee', 'not_install', action='call', deposit=9000, fee=11), R('ff', 'not_install', action='none', deposit=0)]
GTREC = {'height': 1, 'network': 'mainnet', 'contracts': [{'installed': True}, {'installed': True}]}


def kats(m):
    out = []
    rec = m.build(ROWS, OKREPLAY, GTREC)
    w = rec['window']
    out.append(('K1 init_fail counted, destroyed = its deposit', w['by_class']['init_fail']['txs'] == 1
                and w['destroyed_deposit_init_fail'] == 500 and rec['destroyed_deposit_total'] == 500, w['by_class']['init_fail']))
    out.append(('K1 a good install is not a failure', w['by_class']['installed']['txs'] == 1 and w['failed_installs'] == 3,
                w['failed_installs']))
    out.append(('K2 a reverted call is never an install', w['installs'] == 4 and w['fees_kept_failed'] == 12, (w['installs'], w['fees_kept_failed'])))
    out.append(('K3 parse_fail split', w['parse_fail_refund_ring2'] == 30 and w['parse_fail_zero_signer_ring_gt2'] == 40,
                (w['parse_fail_refund_ring2'], w['parse_fail_zero_signer_ring_gt2'])))
    out.append(('K4 gt all installed -> 0 failed', rec['gt_mainnet']['failed_installs'] == 0 and rec['failed_installs_total'] == 3,
                rec['gt_mainnet']))
    g2 = m.gt({'contracts': [{'installed': True}, {'installed': False}, {}]})
    out.append(('K4 gt installed False / absent -> failed', g2['failed_installs'] == 2 and g2['installed'] == 1, g2))
    bad = m.build(ROWS, dict(OKREPLAY, last_root='00' * 32), GTREC)
    out.append(('K5 wrong end root -> pending', isinstance(bad['failed_installs_total'], str)
                and isinstance(bad['destroyed_deposit_total'], str) and bad['window']['exact'] is False,
                (bad['failed_installs_total'], bad['destroyed_deposit_total'])))
    bad2 = m.build(ROWS, dict(OKREPLAY, end_state_match=False), GTREC)
    out.append(('K5 end_state_match False -> pending', isinstance(bad2['failed_installs_total'], str), bad2['failed_installs_total']))
    out.append(('K6 exact when every row decided', w['exact'] is True, w['undecided']))
    u = m.build(ROWS + [R('gg', 'not_decidable_no_state')], OKREPLAY, GTREC)['window']
    out.append(('K6 an undecided row -> inexact', u['exact'] is False and u['undecided'] == 1, u['undecided']))
    try:
        m.window([R('hh', 'init_fail', action='call')])
        out.append(('K2 a failure class on a call row is refused', False, 'accepted'))
    except ValueError:
        out.append(('K2 a failure class on a call row is refused', True, 'refused'))
    return out


MUTANTS = [
    ("        installs += r.get('action') == 'install'\n", "        installs += 1\n", 'K2: a call counted as an install'),
    ("r['class'] in ('init_fail', 'parse_fail', 'no_code')]", "r['class'] in ('init_fail', 'parse_fail', 'no_code', 'not_install')]",
     'K2: a reverted call counted as a failed install'),
    ("'destroyed_deposit_init_fail': out['init_fail']['deposit'],",
     "'destroyed_deposit_init_fail': out['init_fail']['deposit'] + out['parse_fail']['deposit'],", 'K3: refunds booked as destroyed'),
    ("for r in pf if r.get('ring_size') == 2),", "for r in pf),", 'K3: every parse_fail booked as refunded'),
    ("ins = [c for c in cs if c.get('installed') is True]", "ins = [c for c in cs if c.get('installed') is not False]",
     'K4: an absent installed field read as installed'),
    ("    ok = (replay.get('end_state_match') is True and replay.get('last_root') == EXPECT_ROOT\n",
     "    ok = (replay.get('end_state_match') is True\n", 'K5: any end root accepted'),
    ("    ok = (replay.get('end_state_match') is True and", "    ok = (True and", 'K5: an unchecked end state accepted'),
    ("            'undecided': out['not_decidable_no_state']['txs'] + out['error']['txs'],", "            'undecided': 0,",
     'K6: undecided rows dropped'),
    ("        if c != 'not_install' and r.get('action') != 'install' and c != 'error':\n", "        if False:\n",
     'K2: a failure class on a call row accepted'),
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
    print(f'r36 B311 census KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
