#!/usr/bin/env python3
"""test_gt_pool_keeper_r36.py — KAT: GT-B141 keeper Claim / Rollover and the retirement verdict
(playbooks/gt_pool_close.py --mode keeper / retire) and the v5 awareness of pool_v4 (weight base, claim cap).

  K1  claim_amount = min(P W / TW, P cap / 100) from P0_<e> once snapshotted (else P<e>); None without a credit, after
      a claim, or with TW 0; v5 caps at max(cap, 100 // nc<e>)
  K2  claim_plan lists our credited, unclaimed tags only, only inside [(e + 1) L + g, (e + 5) L + g) with MARGIN, never
      a 0 claim and never a foreign tag
  K3  keeper_calls: keeper = Claims + Rollovers without Unlock; retire = Claims + Unlocks + Rollovers; close = the R34 plan
  K4  retirement: install_ok only with no stake of ours, no open claim and no duty; pots left are listed as stranded
  K5  pool_v4 v5 awareness: weight base 10,000 for ver 5 (100 below), claim_cap max(cap, 100 // nc) on v5 only, and
      neutrality on a v5 epoch with no lock sees no operator boost (W = 10,000 w)
Planted defects: one per condition (each anchor occurs exactly once in its module).
  python3 -I harness/kat/test_gt_pool_keeper_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = {'close': ROOT / 'playbooks/gt_pool_close.py', 'pv4': ROOT / 'harness/gametheory/pool_v4.py'}
sys.path.insert(0, str(ROOT / 'playbooks'))


def load(key, text=None):
    f = SRC[key]
    if text is not None:
        f = SRC[key].parent / f'_kat_{key}_{uuid.uuid4().hex}.py'
        f.write_text(text)
    try:
        sp = importlib.util.spec_from_file_location(f'{key}_{uuid.uuid4().hex}', f)
        m = importlib.util.module_from_spec(sp)
        sp.loader.exec_module(m)
        return m
    finally:
        if text is not None:
            f.unlink()


A, B, X = 'aa' * 8, 'bb' * 8, 'cc' * 8


def sv(ver=4, **kw):
    d = {'ver': ver, 'epochlen': 400, 'grace': 100, 'cap': 30, 'P10': 10000, 'TW10': 300, f'W10_{A}': 200, f'W10_{B}': 100,
         f'w10_{A}': 2, f'w10_{B}': 1}
    d.update(kw)
    return d


def kats(C, PV):
    out = []
    s = sv()
    out.append(('K1 cap binds', C.claim_amount(s, 10, A) == 3000, C.claim_amount(s, 10, A)))
    out.append(('K1 below cap', C.claim_amount(sv(cap=90), 10, B) == 10000 * 100 // 300, C.claim_amount(sv(cap=90), 10, B)))
    out.append(('K1 P0 snapshot wins', C.claim_amount(sv(**{'P0_10': 20000}), 10, A) == 6000, ''))
    out.append(('K1 no credit / claimed / TW 0', C.claim_amount(s, 10, X) is None and C.claim_amount(sv(**{f'c10_{A}': 1}), 10, A) is None
                and C.claim_amount(sv(TW10=0), 10, A) is None, ''))
    out.append(('K1 v5 cap max(cap, 100 // nc)', C.claim_amount(sv(5, nc10=2), 10, A) == 5000 and C.claim_amount(sv(4, nc10=2), 10, A) == 3000, ''))
    own = {A: 'm1', B: 'm2'}
    lo = 11 * 400 + 100
    p_in = C.claim_plan(s, lo, own)
    out.append(('K2 in window, both', sorted(x['who'] for x in p_in) == ['m1', 'm2'], p_in))
    out.append(('K2 before window none', C.claim_plan(s, lo - 1, own) == [], ''))
    out.append(('K2 after window none', C.claim_plan(s, 15 * 400 + 100 - 1, own) == [], ''))
    out.append(('K2 only ours', [x['who'] for x in C.claim_plan(s, lo, {A: 'm1'})] == ['m1'], ''))
    out.append(('K2 no zero claim', C.claim_plan(sv(P10=0), lo, own) == [], ''))
    p = {'calls': [{'entry': 'Unlock', 'tag': A}, {'entry': 'Rollover', 'epoch': 3}], 'skipped': []}
    cl = [{'entry': 'Claim', 'epoch': 10, 'tag': A}]
    out.append(('K3 keeper', [c['entry'] for c in C.keeper_calls(p, cl, 'keeper')] == ['Claim', 'Rollover'], ''))
    out.append(('K3 retire', [c['entry'] for c in C.keeper_calls(p, cl, 'retire')] == ['Claim', 'Unlock', 'Rollover'], ''))
    out.append(('K3 close', [c['entry'] for c in C.keeper_calls(p, cl, 'close')] == ['Unlock', 'Rollover'], ''))
    done = sv(**{f'c10_{A}': 3000, f'c10_{B}': 3000, 'P10': 4000})
    r = C.retirement(done, 20 * 400, own, None)
    out.append(('K4 retired ok, pots stranded', r['install_ok'] and r['stranded_atomic'] == 4000, r))
    out.append(('K4 stake left refused', not C.retirement(dict(done, **{f's_{A}': 5}), 20 * 400, own, None)['install_ok'], ''))
    out.append(('K4 open claim refused', not C.retirement(s, lo, own, None)['install_ok'], ''))
    out.append(('K4 duty refused', not C.retirement(done, 20 * 400, own, {'x': 1})['install_ok'], ''))
    out.append(('K4 duty fails close / retire, not keeper', C.keeper_fails_on_duty('close') and C.keeper_fails_on_duty('retire')
                and not C.keeper_fails_on_duty('keeper'), ''))
    out.append(('K5 base', PV.weight_base(5) == 10000 and PV.weight_base(4) == 100 and PV.weight(0, 500000, 0, 0, 1000, 400, 10000) == 10000
                and PV.weight(17146, 500000, 0, 1500, 1000, 400, 10000) == 10085 and PV.weight(17146, 500000, 0, 1500, 1000) == 100, ''))
    out.append(('K5 claim_cap', PV.claim_cap({'ver': 5, 'cap': 30, 'nc3': 1}, 3) == 100 and PV.claim_cap({'ver': 4, 'cap': 30, 'nc3': 1}, 3) == 30
                and PV.claim_cap({'ver': 5, 'cap': 30, 'nc3': 4}, 3) == 30, ''))
    v5 = {'ver': 5, 'cap': 30, 'P0_3': 9000, 'TW3': 30000, f'W3_{A}': 20000, f'W3_{B}': 10000, f'w3_{A}': 2, f'w3_{B}': 1, 'nc3': 2}
    n = PV.epoch_neutrality(v5, 3, [A])
    out.append(('K5 v5 no lock no boost', n['operator_boost_weight'] == 0 and n['cap'] == 50, n['operator_boost_weight']))
    return out


MUTANTS = [
    ('close', "    return min(P * iv(sv[f'W{k}']) // iv(sv[f'TW{e}']), P * cap // 100)\n",
     "    return P * iv(sv[f'W{k}']) // iv(sv[f'TW{e}'])\n", 'K1: cap dropped'),
    ('close', "    P = iv(sv.get(f'P0_{e}')) if f'P0_{e}' in sv else iv(sv.get(f'P{e}'))\n", "    P = iv(sv.get(f'P{e}'))\n", 'K1: snapshot ignored'),
    ('close', "        cap = max(cap, 100 // iv(sv.get(f'nc{e}')))\n", "        pass\n", 'K1: v5 cap ignored'),
    ('close', "        if not (is_open(height, lo) and height + 1 + MARGIN < hi):\n", "        if not is_open(height, lo):\n", 'K2: claims after the window'),
    ('close', "            if amt:\n", "            if amt is not None:\n", 'K2: zero claims sent'),
    ('close', "    calls = [c for c in p['calls'] if not (mode == 'keeper' and c['entry'] == 'Unlock')]\n", "    calls = list(p['calls'])\n", 'K3: keeper unlocks'),
    ('close', "    return (list(claims) if mode in ('keeper', 'retire') else []) + calls\n", "    return calls\n", 'K3: no claims'),
    ('close', "            'install_ok': not left_st and not open_claims and not duties}\n", "            'install_ok': not left_st}\n", 'K4: duty / claim ignored'),
    ('close', "    return mode != 'keeper'\n", "    return False\n", 'K4: a duty never fails a close'),
    ('pv4', "    return 10000 if int(ver or 0) >= 5 else 100\n", "    return 100\n", 'K5: v5 base 100'),
    ('pv4', "    if iv((sv or {}).get('ver'), 0) >= 5 and nc > 0:\n", "    if nc > 0:\n", 'K5: v4 gets the v5 cap'),
    ('pv4', "    boost = {t: max(0, W[t] - base * w.get(t, 0)) for t in W if is_ours(t, ours)}   # R36: v5 base 10,000\n",
     "    boost = {t: max(0, W[t] - 100 * w.get(t, 0)) for t in W if is_ours(t, ours)}\n", 'K5: v5 weight read as a boost'),
]


def main():
    res = kats(load('close'), load('pv4'))
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200]}")
    caught = 0
    for key, a, b, why in MUTANTS:
        src = SRC[key].read_text()
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        try:
            mods = {'close': load('close'), 'pv4': load('pv4')}
            mods[key] = load(key, src.replace(a, b))
            dead = not all(ok for _, ok, _ in kats(mods['close'], mods['pv4']))
        except Exception as e:                                       # noqa: BLE001 — a crash is a caught mutant
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 pool keeper / v5 KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
