#!/usr/bin/env python3
"""test_gt_pool_close_r34.py — KATs for playbooks/gt_pool_close.py (R34 "close the v2 pool"), offline: synthetic gt_pool v2
storage in the contract's own key layout (gametheory/contracts/r33/gt_pool.bas: tag_<t>, s_<t>, since_<t>, P<e>, P0_<e>,
TW<e>, W<e>_<t>, w<e>_<t>, c<e>_<t>, burned, epochlen, grace, lockh), no node, no wallet, nothing sent.

  PC1 Rollover(e) is planned exactly from (e+5)·L+grace (tip one block short: refused; at the bound: planned)
  PC2 Unlock is planned exactly from since+lockh, only for the owner's wallet (another key, another member: refused)
  PC3 an epoch with P<e> == 0 is never rolled; a future epoch is refused with its opening height
  PC4 the 10^13 cap: a Rollover that would push the current pot over it is refused, counting pots planned before it
  PC5 the decomposition covers every tag of the storage (a non-member-of-ours stake included); one atomic off is refused
  PC6 mainnet guard: only m1..m5; a run without --dry-run needs --mainnet-confirm (main returns 5 before any RPC),
      a --dry-run does not; a non-gt wallet name is refused (7) even for a dry-run
  PC7 the record check refuses a full 64-hex id, an address and a local path
Planted defects (each must be caught by an assertion): an off-by-one rollover window, the unlock height without lockh,
Rollover on an epoch with P<e> == 0.

  python3 -I harness/kat/test_gt_pool_close_r34.py      exit 0 all pass · 1 a KAT failed or a planted defect survived
"""
import contextlib, importlib.util, io, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'playbooks/gt_pool_close.py'


def load(src_text=None):
    spec = importlib.util.spec_from_file_location('gt_pool_close_kat', SRC)
    m = importlib.util.module_from_spec(spec)
    if src_text is None:
        spec.loader.exec_module(m)
    else:
        exec(compile(src_text, str(SRC), 'exec'), m.__dict__)
    return m


T1, T2, T3 = 'a1' * 8, 'b2' * 8, 'c3' * 8          # T3: a member that is not one of our wallets
K1, K2, K3 = '02' + '11' * 32, '03' + '22' * 32, '02' + '33' * 32
L, G, LOCK = 400, 100, 2000


def storage():
    sv = {'epochlen': str(L), 'grace': str(G), 'lockh': str(LOCK), 'cap': '30', 'nm': '3', 'burned': '7000', 'fee': '1000',
          f'tag_{T1}': K1, f'tag_{T2}': K2, f'tag_{T3}': K3,
          f's_{T1}': '0', f'since_{T1}': '0', f's_{T2}': '100000', f'since_{T2}': '1000', f's_{T3}': '5000', f'since_{T3}': '900',
          'P0_10': '30000', 'P10': '9000', 'TW10': '300', f'W10_{T1}': '300', f'w10_{T1}': '3', f'c10_{T1}': '21000',
          'P11': '0', 'P12': '4000', 'P20': '1000'}
    bal = 100000 + 5000 + 9000 + 4000 + 1000 + 7000
    return sv, bal


OWN = {T1: 'm1', T2: 'm2'}
KEYS = {T1: K1, T2: K2}


def entries(p, kind):
    return [c for c in p['calls'] if c['entry'] == kind]


def kats(m):
    out = []
    sv, bal = storage()
    b10 = (10 + 5) * L + G                                  # 6100
    a = m.plan(sv, b10 - 1, OWN, KEYS, roller='m1')
    b = m.plan(sv, b10, OWN, KEYS, roller='m1')
    r_a = [c['epoch'] for c in entries(a, 'Rollover')]
    r_b = [c['epoch'] for c in entries(b, 'Rollover')]
    out.append(('PC1', r_a == [] and r_b == [10] and m.precheck_rollover(sv, b10 - 1, 10) is not None
                and m.precheck_rollover(sv, b10, 10) is None, (r_a, r_b)))
    u = 1000 + LOCK                                         # m2's unlock height 3000
    ua = [c['who'] for c in entries(m.plan(sv, u - 1, OWN, KEYS, roller='m1'), 'Unlock')]
    ub = [c['who'] for c in entries(m.plan(sv, u, OWN, KEYS, roller='m1'), 'Unlock')]
    wrong = m.precheck_unlock(sv, u, T2, K1)                # m1's key cannot unlock m2's stake
    other = [c for c in m.plan(sv, u, OWN, KEYS, roller='m1')['skipped'] if c['entry'] == 'Unlock' and c['tag'] == T3[:8]]
    out.append(('PC2', ua == [] and ub == ['m2'] and m.precheck_unlock(sv, u - 1, T2, K2) is not None and wrong is not None
                and len(other) == 1 and other[0]['reason'] == 'not one of our wallets', (ua, ub, wrong)))
    late = 20 * L                                           # epochs 10..12 open, 20 (the current one) not
    pl = m.plan(sv, late, OWN, KEYS, roller='m1')
    ro = [c['epoch'] for c in entries(pl, 'Rollover')]
    fut = [c for c in pl['skipped'] if c.get('epoch') == 20]
    out.append(('PC3', 11 not in ro and ro == [10, 12] and m.precheck_rollover(sv, late, 11) is not None
                and len(fut) == 1 and fut[0]['opens_at'] == 25 * L + G, (ro, fut)))
    cap = dict(sv, P20=str(m.POT_CAP - 10000))              # P10 (9000) fits under the cap, then P12 (4000) does not
    pc = m.plan(cap, late, OWN, KEYS, roller='m1')
    out.append(('PC4', [c['epoch'] for c in entries(pc, 'Rollover')] == [10]
                and any(c.get('epoch') == 12 and 'P20' in c['reason'] for c in pc['skipped']), pc['skipped']))
    d = m.decomposition(sv, bal, late)
    d1 = m.decomposition(sv, bal + 1, late)
    out.append(('PC5', d['ok'] and not d1['ok'] and d['locked_stakes'] == 105000 and d['unclaimed_pots'] == 14000, d))
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc_live = m.main(['--network', 'mainnet'])                                  # no --mainnet-confirm: 5, no RPC
        rc_bad = m.main(['--network', 'mainnet', '--dry-run', '--wallets', 'm1,u1'])  # a non-gt wallet: 7
        rc_setup = m.main(['--network', 'mainnet', '--sim-setup'])
    out.append(('PC6', rc_live == 5 and rc_bad == 7 and rc_setup == 7 and m.needs_confirm('mainnet', False)
                and not m.needs_confirm('mainnet', True) and not m.needs_confirm('sim', False)
                and m.mainnet_wallets_ok(['m1', 'm5']) and not m.mainnet_wallets_ok(['m1', 'm1'])
                and not m.mainnet_wallets_ok(['sponsor']), (rc_live, rc_bad, rc_setup)))
    bad = [m.record_problems({'x': v}) for v in ('ab' * 32, 'deto1' + 'q' * 60, '/Users/x')]
    out.append(('PC7', all(bad) and not m.record_problems({'txid_prefix': 'ab' * 6, 'tag': T1[:8]}), bad))
    return out


MUTANTS = [
    ("    return (e + 5) * L + grace\n", "    return (e + 5) * L + grace - 1\n", 'an off-by-one rollover window'),
    ("    return since + lockh\n", "    return since\n", 'the unlock height without lockh'),
    ("    if left == 0:\n        return 'P<e> is 0", "    if left < 0:\n        return 'P<e> is 0", 'Rollover on an epoch with P<e> == 0 (pre-check)'),
]


def main():
    m = load()
    res = kats(m)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {d}")
    src = SRC.read_text()
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            r = kats(load(src.replace(a, b)))
            dead = not all(ok for _, ok, _ in r)
        except Exception as e:  # noqa: BLE001 — a crash is not an assertion: it does not count as caught
            print(f'  CRASHED  {why}: {type(e).__name__}: {e}')
            dead = False
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34 gt-pool-close KATs: {sum(ok for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
