#!/usr/bin/env python3
"""test_gt_status_r34.py — KATs for harness/gametheory/gt_status.py (R34 GT-B38), offline: synthetic gt_pool storage in
the contract's own key layout (gametheory/contracts/gt_pool.bas: P0_<e>, P<e>, TW<e>, W<e>_<tag>, w<e>_<tag>, c<e>_<tag>,
km<e>, kn<e>, s_<tag>, since_<tag>, tag_<tag>, burned, epochlen, grace, lockh), no node.

  ST1 the balance decomposes into stakes + unclaimed pots + burned, and a missing atomic is refused
  ST2 the claim / rollover phase follows Claim and Rollover (claims in [(e+1)L+g, (e+5)L+g), rollover from (e+5)L+g)
  ST3 a stake is withdrawable only from since + lockh (Unlock line 90)
  ST4 the record check refuses a full 64-hex id, an address or a local path
  ST5 the committed snapshot record (harness/runtime/gt_status_mainnet.json, if present) passes the check
Planted defects (each must be caught): an off-by-one claim window, the burned part left out of the decomposition, the
unlock height without lockh.

  python3 -I harness/kat/test_gt_status_r34.py      exit 0 all pass · 1 a KAT failed or a planted defect survived
"""
import importlib.util, json, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/gametheory/gt_status.py'


def load(src_text=None):
    spec = importlib.util.spec_from_file_location('gt_status_kat', SRC)
    m = importlib.util.module_from_spec(spec)
    if src_text is None:
        spec.loader.exec_module(m)
    else:
        exec(compile(src_text, str(SRC), 'exec'), m.__dict__)
    return m


T1, T2 = 'aa' * 8, 'bb' * 8
TAGS = {'m1': T1, 'm2': T2}


def storage():
    L, g = 400, 100
    sv = {'epochlen': '400', 'grace': '100', 'lockh': '2000', 'cap': '30', 'nm': '2', 'burned': '5000',
          f'tag_{T1}': 'x', f'tag_{T2}': 'y', f's_{T1}': '0', f'since_{T1}': '0', f's_{T2}': '100000', f'since_{T2}': '1000',
          'P0_10': '30000', 'P10': '9000', 'TW10': '300', f'W10_{T1}': '300', f'w10_{T1}': '3', f'c10_{T1}': '21000',
          'km10': '3', 'kn10': '27'}
    return sv, L, g


def kats(m):
    out = []
    sv, L, g = storage()
    bal = 100000 + 9000 + 5000
    h_claim = 11 * L + g                       # first claim height of epoch 10
    p = m.pool_state(sv, bal, h_claim, TAGS)
    out.append(('ST1', p['decomposition_ok'] and not m.pool_state(sv, bal + 1, h_claim, TAGS)['decomposition_ok'],
                p['decomposition']))
    ph = [m.pool_state(sv, bal, h, TAGS)['epochs'][0]['phase'] for h in (h_claim - 1, h_claim, 15 * L + g - 1, 15 * L + g)]
    sv0 = dict(sv, P10='0')
    ph.append(m.pool_state(sv0, bal - 9000, 15 * L + g, TAGS)['epochs'][0]['phase'])
    out.append(('ST2', ph == ['running', 'claims open', 'claims open', 'rollover open', 'closed (nothing left)'], ph))
    wd = [next(x for x in m.pool_state(sv, bal, h, TAGS)['stakes'] if x['wallet'] == 'm2')['withdrawable'] for h in (2999, 3000)]
    out.append(('ST3', wd == [False, True], wd))
    bad = [m.check({'contracts': {'pool': {'decomposition_ok': True}}, 'wallets': [], 'x': v}) for v in ('ab' * 32, 'dero1' + 'q' * 60, '/Users/x')]
    out.append(('ST4', all(bad) and not m.check({'contracts': {'pool': {'decomposition_ok': True}}, 'wallets': []}), bad))
    rec = ROOT / 'harness/runtime/gt_status_mainnet.json'
    out.append(('ST5', (not rec.exists()) or not m.check(json.loads(rec.read_text())), 'committed record'))
    return out


MUTANTS = [
    ("claim_from, claim_to = (e + 1) * L + grace, (e + 5) * L + grace", "claim_from, claim_to = (e + 1) * L + grace + 1, (e + 5) * L + grace",
     'an off-by-one claim window'),
    # R34d round 2: the decomposition is a dict summed (v4 adds the escrow) and v4 unlocks at ul_ (anchors follow the code)
    ("    dec = {'locked_stakes': locked, 'unclaimed_pots': left, 'burned': burned}", "    dec = {'locked_stakes': locked, 'unclaimed_pots': left}",
     'the burned part left out of the decomposition'),
    ("if ver >= 4 else since + (lockh or 0)", "if ver >= 4 else since", 'the unlock height without lockh'),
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
        r = kats(load(src.replace(a, b)))
        dead = not all(ok for _, ok, _ in r)
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34 gt-status KATs: {sum(ok for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
