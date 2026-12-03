#!/usr/bin/env python3
"""test_gt_viability_r36.py — KAT: R36 GT-B113 (D-GT-79): sizing.viability_n models the service and attest games a
participant also plays, so the mainnet cycle 20261121T010441 replays to the atomic unit (harness/gametheory/sizing.py
game_terms, econsim.m2_participant_net / m1_finalizer_net, payoff_spread.other_games).

Before R36 viability_n held the prize and audit games only; the participants of 20261121T010441 were -1,419..-2,656
off the corrected model (gt_payoff_spread_mainnet.json). Offline: the committed cycle record and its cycle_audit only.

  V1 replay: for every participant, realized (cycle_audit net_game_payoff_atomic) - expected (viability_n with the
     record's own service / attest plan keys) = the prize lottery (rounds won x paid - the prize EV) + the fee noise
     (sum over the participant's modelled calls of fee_call - the call's measured fee), to within 1 atomic (rounding);
     the residual left without the lottery and fee noise is inside the fee noise bound (sum of |fee_call - fee|)
  V2 the old residual is reproduced without the new terms (service and attest keys dropped: -1,419..-2,656) and the
     new one is smaller in absolute value for every participant
  V3 the terms: m2_participant_net(1000, 50, 439, 1) = 500 - 1000 - 3 x 439 = -1,817; m1_finalizer_net(439, 1) = -439;
     other_games(record) = service fee 1000 rho 50, one commit per wallet, sponsored; attest finalizes {m2: 1}; the
     sponsor's amortised setup holds 4 installs + 11 calls (the Finalize moved to the finalizer)
  V4 a plan without service / attest gives the same net, checks and spend as before (an older plan is unchanged)
Planted defects: the attest term dropped; the service rebate dropped (rho ignored); the service calls not charged;
  the Finalize still charged to the sponsor's setup as well as the finalizer; other_games misses the commits.
  python3 -I harness/kat/test_gt_viability_r36.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, json, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
GT = ROOT / 'harness/gametheory'
RT = ROOT / 'harness/runtime'
REC = RT / 'gt_cycle_mainnet_20261121T010441.json'
AUD = RT / 'gt_cycle_audit_mainnet_20261121T010441.json'
SRC = {'sizing': GT / 'sizing.py', 'econsim': GT / 'econsim.py', 'payoff_spread': GT / 'payoff_spread.py'}
for sub in ('playbooks', 'harness/gametheory', 'harness/kit'):
    if str(ROOT / sub) not in sys.path:
        sys.path.insert(0, str(ROOT / sub))


def _mod(name, text, deps=None):
    spec = importlib.util.spec_from_file_location(f'{name}_{uuid.uuid4().hex[:6]}', SRC[name])
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC[name])
    saved = {k: sys.modules.get(k) for k in (deps or {})}
    sys.modules.update(deps or {})
    try:
        exec(compile(text, str(SRC[name]), 'exec'), m.__dict__)
    finally:
        for k, v in saved.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v
    return m


def load(over=None):
    """(econsim, sizing, payoff_spread) with `over` = (name, source) replacing one module's source; the others import
    the planted one (sizing imports econsim lazily, payoff_spread imports sizing)."""
    txt = {k: v.read_text() for k, v in SRC.items()}
    if over:
        txt[over[0]] = over[1]
    e = _mod('econsim', txt['econsim'])
    z = _mod('sizing', txt['sizing'])
    sys.modules['econsim'] = e
    ps = _mod('payoff_spread', txt['payoff_spread'], {'sizing': z, 'econsim': e})
    return e, z, ps


def wins(audit):
    """{wallet: rounds won} from cycle_audit rounds (entries[winner_index]). Pure."""
    out = {}
    for r in audit.get('rounds') or []:
        w = (r.get('entries') or {}).get(str(r.get('winner_index')))
        if w:
            out[w] = out.get(w, 0) + 1
    return out


MODELLED = {('prize', 'Enter'), ('prize', 'Reveal'), ('prize', 'Withdraw'), ('service', 'Commit'), ('service', 'Notarize'),
            ('service', 'ClaimRebate'), ('attest', 'Finalize')}


def kats(mods):
    e, z, ps = mods
    sys.modules['econsim'] = e                              # sizing.game_terms imports econsim lazily
    out = []
    rec, au = json.loads(REC.read_text()), json.loads(AUD.read_text())
    c = ps.cycle(REC.name, rec, au)
    fc = ps.fee_call(rec)
    names = ['m1', 'm2', 'm3', 'm4', 'm5']
    zp = rec['params']['prize']
    plan = dict(rec['plan'], bounty=0, audits=0, abond=0, aver=34, pver=32, pfee=int(zp['fee']), pmaxn=int(zp['maxn']))
    plan.update(ps.other_games(rec))
    v = z.viability_n(plan, 5, fc, fc, {w: 10 ** 12 for w in names}, deployed=True)
    paid = z.prize_paid(plan['sponsor'], plan['rbond'], plan['pfee'], plan['pmaxn'], 32)
    W = plan['principal'] * (100 + plan['boost']) // 100 + 4 * plan['principal']
    prize_ev = plan['rounds'] * paid * plan['principal'] / W
    won = wins(au)
    left, bound, rows = {}, {}, {}
    for w in names[1:]:
        mine = [x for x in rec['calls'] if x.get('who') == w and (x.get('sc'), x.get('entry')) in MODELLED]
        noise = sum(fc - int(x['fee']) for x in mine)
        bound[w] = sum(abs(fc - int(x['fee'])) for x in mine)
        lottery = won.get(w, 0) * paid - prize_ev
        realized = int(au['net_game_payoff_atomic'][w])
        left[w] = realized - v['net_atomic'][w] - lottery - noise
        rows[w] = (realized, v['net_atomic'][w], round(lottery, 1), round(noise, 1))
    ok1 = all(abs(x) <= 1.0 for x in left.values()) and all(abs(left[w]) <= bound[w] for w in left) and c is not None \
        and all(abs(r['diff'] - (rows[r['wallet']][0] - rows[r['wallet']][1])) <= 0.1 for r in c['rows'])
    out.append(('V1', ok1, {'left': {w: round(x, 2) for w, x in left.items()}, 'rows': rows}))
    old_plan = {k: x for k, x in plan.items() if k not in ('service', 'attest')}
    vo = z.viability_n(old_plan, 5, fc, fc, {w: 10 ** 12 for w in names}, deployed=True)
    old = {w: int(au['net_game_payoff_atomic'][w]) - vo['net_atomic'][w] for w in names[1:]}
    new = {w: int(au['net_game_payoff_atomic'][w]) - v['net_atomic'][w] for w in names[1:]}
    ok2 = (sorted(round(x) for x in old.values()) == [-2656, -2418, -2418, -1419]
           and all(abs(new[w]) < abs(old[w]) for w in new))
    out.append(('V2', ok2, {'old': old, 'new': new}))
    og = ps.other_games(rec)
    ok3 = (e.m2_participant_net(1000, 50, 439, 1) == -1817 and e.m1_finalizer_net(439, 1) == -439
           and og.get('service') == {'fee': 1000, 'rho': 50, 'commits': {w: 1 for w in names}, 'sponsored': True}
           and og.get('attest') == {'finalizes': {'m2': 1}}
           and v['game_terms_atomic']['attest'] == {'m1': 0, 'm2': round(-fc, 1), 'm3': 0, 'm4': 0, 'm5': 0}
           and v['game_terms_atomic']['service']['m1'] == round(-(1000 - 500) - 3 * fc - 2 * fc, 1)
           and v['setup_amortised_atomic'] == round((4 * fc + 11 * fc) / 3))    # by hand: 4 installs + 11 calls, no Finalize
    out.append(('V3', ok3, {'og': og, 'terms': v['game_terms_atomic']}))
    # V4: an older plan without the keys equals the R35 formula, recomputed here by hand for one plan
    p4 = {'principal': 30000, 'rbond': 4000, 'sponsor': 4000, 'rounds': 5, 'boost': 100, 'bond': 615, 'k': 10,
          'bounty': 8000, 'abond': 900, 'audits': 2, 'aver': 34, 'pver': 32}
    v4 = z.viability_n(p4, 5, 450, 20000, {w: 10 ** 9 for w in names})
    setup = (4 * 20000 + 12 * 450) / 3
    er = 8000 // 8 + 1
    paid4 = min(4000, min(4000, 32 * 1000) - 1)
    W4 = 60000 + 4 * 30000
    fee_m2 = 5 * 3 * 450 + 2 * 3 * 450 + 5 * 1000
    hand_m2 = 5 * paid4 * 30000 / W4 + 2 * (8000 // 4 - er) - fee_m2
    fee_m1 = 5 * 5 * 450 + 2 * 3 * 450 + setup + 5 * 1000
    hand_m1 = 5 * paid4 * 60000 / W4 - fee_m1 - (5 * 4000 + 2 * 8000)
    ok4 = abs(v4['net_atomic']['m2'] - round(hand_m2, 1)) < 0.06 and abs(v4['net_atomic']['m1'] - round(hand_m1, 1)) < 0.06 \
        and v4['game_terms_atomic'] == {'service': {w: 0.0 for w in names}, 'attest': {w: 0.0 for w in names}}
    out.append(('V4', ok4, {'m1': (v4['net_atomic']['m1'], round(hand_m1, 1)), 'm2': (v4['net_atomic']['m2'], round(hand_m2, 1))}))
    return out


MUTANTS = [
    ('sizing', "            out['attest'][w] = _E.m1_finalizer_net(fee_call, fin[w])\n", "            out['attest'][w] = 0\n",
     'the attest (Finalize) term dropped'),
    ('econsim', "    return c * (int(fee) * int(rho) // 100 + subsidy_share - int(fee) - calls * fee_call)",
     "    return c * (subsidy_share - int(fee) - calls * fee_call)", 'the service rebate dropped (rho ignored)'),
    ('econsim', "    return c * (int(fee) * int(rho) // 100 + subsidy_share - int(fee) - calls * fee_call)",
     "    return c * (int(fee) * int(rho) // 100 + subsidy_share - int(fee))", 'the service calls not charged'),
    ('sizing', "    fin_on_finalizer = bool(plan.get('attest'))", "    fin_on_finalizer = False",
     'the Finalize charged to the sponsor setup as well as to the finalizer'),
    ('payoff_spread', "            com[c['who']] = com.get(c['who'], 0) + 1\n", "            pass\n", 'other_games misses the service commits'),
]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:300]}")
    caught = 0
    for name, a, b, why in MUTANTS:
        src = SRC[name].read_text()
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(load((name, src.replace(a, b)))))
        except Exception as ex:
            dead = True
            print(f'  (raised {type(ex).__name__}: {str(ex)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 viability (GT-B113) KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
