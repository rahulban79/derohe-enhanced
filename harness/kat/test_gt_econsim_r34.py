#!/usr/bin/env python3
"""test_gt_econsim_r34.py — r34 W34-10 (child rft §8.4, D-GT-39): the NO-GO alternatives as checked design.
  E1  econsim of this tree: every check ok; the R34 registry names each of the 19 GO-CANDIDATEs (r34 WS4: + ALT-N10-a,
      the lock-tier envelope, which carries several checks) at least once and
      gametheory/mechanisms.json is linked to it (mechanism_ledger_issues empty); N9 is in the ledger; M1 is
      superseded by M5
  E2  the amount replay (funding_replay): the pyramid is pay-earlier-from-later, gt_pool (same-epoch fees + sponsor)
      passes, another member's 'own' deposit or an unfunded payout is insolvent, back-smoothing targets earlier epochs;
      r34 GT-B56: a back-smoothed deposit reaches a claim still open (late_for_open_claims_spent > 0) and only a payout
      of its own epoch may spend it; forward smoothing with the same claim delay never does
  E3  ALT-N5-c: stop_inflow_check flags an issuance-funded payout without a buyer; M1 (bought) and gt_pool pass
  E4  ALT-N1-a referral: depth 1 only, the same pay for a split referee, at most the sponsor pot; a referral paid from
      a referee's entry fee is flagged by the replay
  E5  ALT-N2-a fee-on-claim: check-before-subtract (an amt < owe claim sends 0), the planted wrap is caught, the
      dominant cap-split gain equals the upfront-fee gain
  E6  ALT-N3-a provenance conserves exactly and a leaked deduction is caught; ALT-N3-b gate: only a split figure
      with a past range passes, gross-as-organic / no split / future range / an APR are refused
  E7  ALT-N4-a/b/c: the reward split mirrors transaction_execute.go (3075 tip -> share 3382, +307, leftover 5; the
      whole tip delivered); spreading over n blocks divides the variance by n; Fund vs tip targeting x65
  E8  ALT-N6: linear match split-neutral; QF 10-way split nets 81,000; DAC: no failing equilibrium with b > 0, one
      with b = 0; an unfunded bonus is insolvent
  E9  ALT-N7: the SM1 model equals the Eyal-Sirer closed form; threshold 1/3 at gamma 0 with no orphan pay; any
      rebate lowers it
  E10 ALT-N7-a/N8-a: hop ratio 1.569 (today) -> 1.027 (N = M = 8) reproduces nogo-3 M4; the window payout is exactly
      linear; Fund smoothing feeds only epochs at or after the deposit
  E11 ALT-N9-a/b: fee = gas + 200; chunk fees 1381 / 1378 vs hex 1740 / 1929; prover margin 71 -> 619; two proofs
      exceed 10M compute
  E12 the CRIT-10 ranking: every GO-CANDIDATE once; tip to members = W13_MEMBER_SHARE of B (R35: measured), Fund = 80 %; r34 WS4: the miners
      column weighted by the measured outside member share (0: a Fund reaches no outside miner today, the unweighted
      80,000 kept), and the shared BLOCKS_PER_DAY 4,653.2: break-even 409,162 atomic/day (324,752 with ALT-N9-a)
  E13 gt_gate G35 in a temporary tree: a ledger entry with an unregistered check fails it ('ledger:'), a failing
      alternative check fails it ('alternatives whose econsim check fails')
  E14 mechanism_ledger_issues and gt_pipeline implementation on forged ledgers: unknown status, missing reason, a
      check registered to another alternative, a missing GO-CANDIDATE are each reported; the stage FAILs on them
  E15 r34 WS4 lock gates (D-GT-48): every candidate tier <= 2x and <= 3 - 2 sqrt 2, the planted k = 3 / 4 tiers
      flagged at 0.268 / 0.333; splits never gain (a planted per-lock bonus does); the lock replay passes and the planted
      yield-from-later-lockers is pay-earlier-from-later; a MAT / receipt-token lock reward is unbought issuance; zero
      work earns 0; the boost decays to 0 at ul and the two free options (after ul, from the initial commitment; v3 as
      built) are flagged; cap 30 % and the census alarm; lock_leverage rows and the supply bound falling as 1 / h
  E16 r34 GT-B56: ALT-N8-d 'no payout reads it' is metamorphic (moving b's credits to a second identity in every
      other epoch changes b's continuity and must not move a's pay; the planted reputation-weighted payout must);
      ALT-N8-b promoted (weight <= 2x, 0 without work, split-neutral, capped in age; a planted uncapped age is caught);
      GT-B81: continuity identities bounded by the miner's credits and rising with its share, the planted
      count-by-registration variant keeps 256 identities at 0 hashrate
  E17 the shared constants: BLOCKS_PER_DAY 4,653.2 from 18.568 s, EMISSION_PER_DAY = 30,750 x it, HR uses 30,750
      (308 per block, 14.3 DERO/day); M4 v3.4 fake-identity sizing at the R34 mainnet audit (bound 11,610 at nr 1, a
      full round nets -1,515, identities pay only while nr <= 4)
All inputs are forged in memory or a temporary directory; nothing is fetched; nothing outside it is written.
  python3 -I harness/kat/test_gt_econsim_r34.py      # KATs, then the mutations; exit 0 · 3 KAT failed · 4 mutation missed
"""
import contextlib, datetime, importlib.util, io, json, shutil, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
PATHS = {'econ': 'harness/gametheory/econsim.py', 'gate': 'harness/gametheory/gt_gate.py',
         'pipe': 'harness/gametheory/gt_pipeline.py', 'mech': 'gametheory/mechanisms.json'}
COPY_DIRS = ['harness/gametheory', 'gametheory']
COPY_FILES = ['harness/runtime/gt_pipeline_last.json', 'blockchain/transaction_execute.go', 'blockchain/blockchain.go']
GO18 = ['ALT-N1-a', 'ALT-N2-a', 'ALT-N2-c', 'ALT-N3-a', 'ALT-N3-b', 'ALT-N4-a', 'ALT-N4-b', 'ALT-N4-c', 'ALT-N5-a', 'ALT-N5-b',
        'ALT-N5-c', 'ALT-N6-a', 'ALT-N6-b', 'ALT-N7-a', 'ALT-N7-b', 'ALT-N8-a', 'ALT-N8-d', 'ALT-N9-a', 'ALT-N10-a']
LOCK_NOGO = {'ALT-N10-b': 'lock_tier_transfer_bound', 'ALT-N10-c': 'lock_funding_replay', 'ALT-N10-d': 'lock_no_issuance_yield',
             'ALT-N10-e': 'lock_decay_free_option'}


def rootof(over):
    return Path(over.get('root') or ROOT)


def load(over, key):
    root = rootof(over)
    for m in ('econsim', 'banguard'):
        sys.modules.pop(m, None)
    sys.path[:] = [p for p in sys.path if not p.endswith('harness/gametheory')]
    sys.path.insert(0, str(root / 'harness/gametheory'))
    spec = importlib.util.spec_from_file_location(f'r34e_{key}_{uuid.uuid4().hex[:6]}', root / PATHS[key])
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def mech(over):
    return json.loads((rootof(over) / PATHS['mech']).read_text())['mechanisms']


def kat_e1(over):
    e = load(over, 'econ')
    res = e.analyse(32)
    ms = mech(over)
    by = {m['id']: m for m in ms}
    reg = dict(e.R34_CHECKS)
    go_reg = sorted({a for a in reg.values() if a in GO18})
    linked = sorted(m['id'] for m in ms if m.get('status') == 'GO-CANDIDATE' and reg.get(m.get('econsim_check')) == m['id'])
    issues = e.mechanism_ledger_issues(ms, reg)
    ok = (res['ok'] and go_reg == sorted(GO18) and linked == sorted(GO18) and not issues
          and by.get('N9', {}).get('status') == 'NO-GO' and by['M1'].get('superseded_by') == 'M5'
          and set(by['N9'].get('alternatives', [])) >= {'ALT-N9-a', 'ALT-N9-b'}
          and by.get('N10', {}).get('status') == 'NO-GO' and set(by['N10'].get('alternatives', [])) >= set(LOCK_NOGO) | {'ALT-N10-a'}
          and all(by.get(a, {}).get('status') == 'NO-GO' and by[a].get('econsim_check') == c and reg.get(c) == a
                  for a, c in LOCK_NOGO.items()))
    return ok, [c['check'][:50] for c in res['checks'] if not c['ok']], len(linked), issues[:3]


def kat_e2(over):
    e = load(over, 'econ')
    pyr = e.funding_replay(e.events_pyramid())
    m5 = e.funding_replay(e.events_m5())
    m5s = e.funding_replay(e.events_m5(smoothing=8, epochs=12))
    other_own = e.funding_replay([{'t': 0, 'kind': 'deposit', 'who': 'a', 'amount': 100, 'use': 'own'},
                                  {'t': 1, 'kind': 'payout', 'who': 'b', 'amount': 100}])
    own_back = e.funding_replay([{'t': 0, 'kind': 'deposit', 'who': 'a', 'amount': 100, 'use': 'own'},
                                 {'t': 1, 'kind': 'payout', 'who': 'a', 'amount': 100}])
    later_entry = e.funding_replay([{'t': 0, 'kind': 'join', 'who': 'early'},
                                    {'t': 5, 'kind': 'deposit', 'who': 'late', 'amount': 100, 'use': 'entry'},
                                    {'t': 6, 'kind': 'payout', 'who': 'early', 'amount': 60}])
    earlier_entry = e.funding_replay([{'t': 0, 'kind': 'deposit', 'who': 'early', 'amount': 100, 'use': 'entry'},
                                      {'t': 5, 'kind': 'join', 'who': 'late'},
                                      {'t': 6, 'kind': 'payout', 'who': 'late', 'amount': 60}])
    bso = e.funding_replay(e.events_m5(smoothing=8, epochs=12, back=True, claim_delay=80))
    fso = e.funding_replay(e.events_m5(smoothing=8, epochs=12, claim_delay=80))
    other_ep = e.funding_replay([{'t': 0, 'kind': 'deposit', 'who': 'sponsor', 'amount': 50, 'use': 'late_for_open_claims', 'epoch': 3},
                                 {'t': 1, 'kind': 'payout', 'who': 'm', 'amount': 50, 'epoch': 4}])
    own_ep = e.funding_replay([{'t': 0, 'kind': 'deposit', 'who': 'sponsor', 'amount': 50, 'use': 'late_for_open_claims', 'epoch': 3},
                               {'t': 1, 'kind': 'payout', 'who': 'm', 'amount': 50, 'epoch': 3}])
    late_ok = (bso['late_for_open_claims_spent'] > 0 and fso['late_for_open_claims_spent'] == 0 and fso['insolvent'] == 0
               and other_ep['insolvent'] == 50 and own_ep['insolvent'] == 0 and own_ep['late_for_open_claims_spent'] == 50)
    back = [k for d in range(5) for k in e.smoothing_targets(d, 3, back=True) if k < d]
    fwd = [k for d in range(5) for k in e.smoothing_targets(d, 3) if k < d]
    ok = (pyr['ponzi_shaped'] and pyr['later_funded'] > 0 and not m5['ponzi_shaped'] and m5['insolvent'] == 0
          and not m5s['ponzi_shaped'] and other_own['insolvent'] == 100 and own_back['insolvent'] == 0
          and later_entry['ponzi_shaped'] and later_entry['later_funded'] == 60 and not earlier_entry['ponzi_shaped']
          and earlier_entry['insolvent'] == 0 and back and not fwd and late_ok)
    return ok, pyr, m5, later_entry, len(back), late_ok


def kat_e3(over):
    e = load(over, 'econ')
    em = e.stop_inflow_check(e.ledger_nogo_emission_yield())
    bought = e.stop_inflow_check([{'t': 0, 'payee': 'x', 'source': 'token_issuance', 'buyer': 'fee payers'}])
    m1 = e.stop_inflow_check(e.ledger_m1(seed=32))
    m5 = e.stop_inflow_check(e.ledger_m5())
    ok = em['ponzi_shaped'] and em['issuance_without_buyer'] == 5 and not bought['ponzi_shaped'] and not m1['ponzi_shaped'] \
        and not m5['ponzi_shaped']
    return ok, em, m1['ponzi_shaped'], m5['ponzi_shaped']


def kat_e4(over):
    e = load(over, 'econ')
    RP = 10 ** 6
    grand = e.n1a_referral({'c': 100}, {'c': 'b', 'b': 'a'}, RP)
    one = e.n1a_referral({'f': 100, 'x': 50}, {'f': 'r', 'x': 'q'}, RP)
    split = e.n1a_referral({'f1': 37, 'f2': 63, 'x': 50}, {'f1': 'r', 'f2': 'r', 'x': 'q'}, RP)
    selfref = e.n1a_referral({'s': 100}, {'s': 's'}, RP)
    many = e.n1a_referral({f't{i}': i + 1 for i in range(20)}, {f't{i}': f't{(i + 1) % 20}' for i in range(20)}, RP)
    bad = e.funding_replay([{'t': 0, 'kind': 'join', 'who': 'r'}, {'t': 1, 'kind': 'deposit', 'who': 'f', 'amount': 1000, 'use': 'entry'},
                            {'t': 2, 'kind': 'payout', 'who': 'r', 'amount': 500}])
    ok = (grand.get('a', 0) == 0 and grand.get('b') == RP and one['r'] == split['r'] and one['r'] == RP * 2 // 3
          and not selfref and sum(many.values()) <= RP and bad['ponzi_shaped'])
    return ok, grand, one, split, sum(many.values())


def kat_e5(over):
    e = load(over, 'econ')
    c1 = e.n2a_claim(500, 1000)
    c2 = e.n2a_claim(3000, 1000)
    c3 = e.n2a_claim(0, 1000)
    w = e.n2a_claim(500, 1000, wrap=True)
    fz, fzw = e.n2a_fuzz(7), e.n2a_fuzz(7, wrap=True)
    gc, gu = e.n2a_split_gain(10 ** 8, 0.6, 2)
    ok = (c1 == (0, 500, 500) and c2 == (2000, 0, 1000) and c3 == (0, 1000, 0) and w[0] > 10 ** 18 and fz['violation'] == 0
          and fzw['violation'] > 0 and abs(gc - gu) < 1e-6 and gc == 29999000)
    return ok, c1, c2, c3, fz, gc, gu


def kat_e6(over):
    e = load(over, 'econ')
    pv = e.n3a_provenance(11)
    lk = e.n3a_provenance(11, leak=10 ** 9)
    good = {'gross': 100, 'sponsor': 60, 'operator': 30, 'organic': 10, 'from': 10, 'upto': 20, 'tip': 30}
    cases = {'good': good, 'gross_as_organic': dict(good, organic=100), 'no_split': {'gross': 100, 'from': 1, 'upto': 2},
             'future': dict(good, upto=31), 'negative': dict(good, sponsor=80, organic=-10), 'apr': dict(good, apr=9),
             'reversed': dict(good, **{'from': 25, 'upto': 20})}
    r = {k: e.n3b_publish_ok(v)[0] for k, v in cases.items()}
    ok = pv['residual'] == 0 and pv['balance_ge_burned'] and lk['residual'] != 0 and r['good'] and not any(v for k, v in r.items() if k != 'good')
    return ok, pv['residual'], lk['residual'], r


def kat_e7(over):
    e = load(over, 'econ')
    src = (rootof(over) / 'blockchain/transaction_execute.go').read_text()
    mirror = 'full_reward := base_reward + fees' in src and 'share := full_reward / uint64(len(bl.MiniBlocks))' in src
    s0 = e.consensus_reward_split(30750, 0)
    s1 = e.consensus_reward_split(30750, 3075)
    s2 = e.consensus_reward_split(30750, 100)
    v = e.n4b_variance(10 ** 6, 8, 0.1, trials=300, seed=3)
    t_, p_, ratio = e.n4c_efficiency(10 ** 5)
    ok = (mirror and s0 == (3075, 0) and s1 == (3382, 5) and s1[0] - s0[0] == 307 and s1[0] * 10 + s1[1] == 33825
          and s2 == (3085, 0) and abs(v['var_lump'] / v['var_spread'] - 8) < 1e-9 and abs(t_ - e.W13_MEMBER_SHARE * 10 ** 5) < 1e-6
          and p_ == 80000 and round(ratio) == round(80000 / (e.W13_MEMBER_SHARE * 10 ** 5)))   # R35 GT-B147: the measured share
    return ok, mirror, s1, s2, round(ratio, 1)


def kat_e8(over):
    e = load(over, 'econ')
    from fractions import Fraction
    lin = e.n6a_match([10, 20, 30]) == e.n6a_match([60]) and e.n6a_match([10 ** 7], cap_project=Fraction(1000)) == 1000
    qf = round(e.qf_subsidy([1000.0] * 10) - 9 * 1000)
    eq_b = e.dac_equilibria(5, 3, 1, 0.2, [2] * 5)
    eq_0 = e.dac_equilibria(5, 3, 1, 0.0, [2] * 5)
    sol, insol = e.dac_solvency(5), e.dac_solvency(5, deposit_factor=0)
    ok = (lin and qf == 81000 and eq_b and all(s for _, s in eq_b) and any(not s for _, s in eq_0) and sol == 0 and insol > 0)
    return ok, lin, qf, len(eq_b), sol, insol


def kat_e9(over):
    e = load(over, 'econ')
    err = max(abs(e.selfish_revenue(a, g) - e.selfish_revenue_es(a, g)) for a in (0.15, 0.25, 0.35, 0.42) for g in (0, 0.3, 0.9))
    t0 = e.selfish_threshold(0.0)
    t5 = e.selfish_threshold(0.5)
    tr = e.selfish_threshold(0.0, 0.3)
    ok = err < 1e-9 and abs(t0 - 1 / 3) < 1e-3 and abs(t5 - 0.25) < 1e-3 and tr < t0 - 0.01
    return ok, err, round(t0, 4), round(t5, 4), round(tr, 4)


def kat_e10(over):
    e = load(over, 'econ')
    h11 = e.m5_hop_ratio(1, 1)[0]
    h88 = e.m5_hop_ratio(8, 8)[0]
    cr = [{'a': 3, 'b': 1}, {'a': 0, 'b': 5}, {'a': 7, 'b': 2}, {'a': 1, 'b': 0}]
    pots = [1000, 0, 777, 50]
    w = e.m5_window_payout(cr, pots, 2)
    s = e.m5_window_payout([{'a1': x['a'] // 2, 'a2': x['a'] - x['a'] // 2, 'b': x['b']} for x in cr], pots, 2)
    exact = w['a'] == s['a1'] + s['a2'] and w['b'] == s['b'] and sum(w.values()) == sum(pots)
    fwd = all(k >= d for d in range(10) for k in e.smoothing_targets(d, 4)) and e.smoothing_targets(3, 4) == [3, 4, 5, 6]
    ok = round(h11, 3) == 1.569 and round(h88, 3) == 1.027 and exact and fwd
    return ok, round(h11, 3), round(h88, 3), exact, fwd


def kat_e11(over):
    e = load(over, 'econ')
    fh = {h: e.n9_fee(g[1]) for h, g in e.N9_GAS['hex'].items()}
    fc = {h: e.n9_fee(g[1]) for h, g in e.N9_GAS['chunk'].items()}
    margin_h, margin_c = 2000 - max(fh.values()), 2000 - max(fc.values())
    two = 2 * min(g[0] for g in e.N9_GAS['hex'].values())
    ok = (fh == {7915141: 1740, 7911096: 1929} and fc == {7915141: 1381, 7911096: 1378} and margin_h == 71 and margin_c == 619
          and two > e.COMPUTE_LIMIT == 10_000_000)
    return ok, fh, fc, two


def kat_e12(over):
    e = load(over, 'econ')
    res = e.analyse(32)
    rk = res['r34']['ranking']
    by = {r['id']: r for r in rk}
    be = res['r34']['pool_breakeven']
    ok = (sorted(by) == sorted(GO18) and len(rk) == 19 and by['ALT-N4-a']['member_atomic_day'] == round(e.W13_MEMBER_SHARE * 10 ** 5)
          and by['ALT-N4-a']['miners_atomic_day'] == 100000 and by['ALT-N4-c']['member_atomic_day'] == 80000
          and by['ALT-N4-c']['miners_atomic_day'] == 0 and by['ALT-N4-c']['miners_atomic_day_unweighted'] == 80000
          and by['ALT-N5-b']['miners_atomic_day'] == 0 and by['ALT-N4-c']['hashrate_gain'] == 0
          and by['ALT-N9-a']['miners_atomic_day'] == 0 and by['ALT-N4-c']['rank'] < by['ALT-N4-a']['rank']
          and by['ALT-N10-a']['member_atomic_day'] == 0 and by['ALT-N10-a']['miners_atomic_day'] == 0
          and be == {'proof_fees_per_day': 327329, 'breakeven_budget_per_day': 409162, 'breakeven_with_n9a': 324752}
          and [r['rank'] for r in rk] == list(range(1, 20)))
    return ok, [(r['id'], r['member_atomic_day']) for r in rk[:4]], be


def kat_e15(over):
    e = load(over, 'econ')
    import random
    tb = {n: e.lock_tier_table_bound(tt) for n, tt in e.LOCK_TIERS.items()}
    k3, k4 = e.lock_tier_table_bound(((2000, 200),)), e.lock_tier_table_bound(((2000, 300),))
    num, closed = e.boost_transfer(2, 20000)
    split = {n: e.lock_split_gain(random.Random(5), tt, trials=1500) for n, tt in e.LOCK_TIERS.items()}
    flat = e.lock_split_gain(random.Random(5), e.LOCK_TIERS['T1'], trials=1500, planted_flat=25)
    fr, frb = e.funding_replay(e.events_lock()), e.funding_replay(e.events_lock(planted=True))
    tk, tkb = e.stop_inflow_check(e.ledger_lock_token()), e.stop_inflow_check(e.ledger_lock_token(buyer='b'))
    zw = max(e.lock_weight(0, s, 100000, r, tt) for tt in list(e.LOCK_TIERS.values()) + list(e.LOCK_TIERS_PLANTED.values())
             for s in (1, 10 ** 9) for r in (0, 5000, 10 ** 6))
    T1 = e.LOCK_TIERS['T1']
    dec = [e.lock_boost(10 ** 5, 10 ** 5, 21000 - h, T1) for h in range(1000, 25000, 1000)]
    free_after = e.lock_boost_free_option(10 ** 5, 10 ** 5, 1000, 21000, 22000, T1, 'after_ul')
    free_init = e.lock_boost_free_option(10 ** 5, 10 ** 5, 1000, 21000, 15000, T1, 'initial')
    half = e.lock_boost(5 * 10 ** 4, 10 ** 5, 20000, T1)
    cap = max(e.m5_payout(10 ** 6, W, 10 ** 6) for W in (0, 10 ** 5, 5 * 10 ** 5, 10 ** 6))
    lv, sb = e.lock_leverage(x=0.0123), e.lock_supply_bound()     # R35 GT-B147: the pin keeps the R34 input share
    r100 = [r for r in lv['rows'] if r['table'] == 'v3' and r['S'] == 100000][0]
    ok = (all(v['ok'] for v in tb.values()) and not k3['ok'] and not k4['ok'] and k3['tiers'][0]['transfer'] == 0.2679
          and k4['tiers'][0]['transfer'] == 0.3333 and abs(closed - (3 - 2 * 2 ** 0.5)) < 1e-12 and abs(num - closed) < 1e-4
          and all(v <= 0 for v in split.values()) and flat > 0
          and not fr['ponzi_shaped'] and fr['insolvent'] == 0 and frb['ponzi_shaped'] and frb['later_funded'] > 0
          and tk['ponzi_shaped'] and tk['issuance_without_buyer'] == 8 and not tkb['ponzi_shaped'] and zw == 0
          and dec[0] == 100 and dec[-1] == 0 and all(a >= b for a, b in zip(dec, dec[1:])) and dec[13] == 50
          and free_after == 100 and free_init == 100 and e.tier_max(6000, T1) == 50 and half == 50
          and cap == 300000 and round(e.capped_member_gain(), 4) == 0.1235
          and e.census_top_share([['a', 'a', 'b'], ['a', 'c', 'd']]) == 0.5
          and r100['transfer_atomic'] == 960 and r100['commit_blocks'] == 2000 and r100['lock_dero_days'] == round(2000 / e.BLOCKS_PER_DAY, 4)
          and sb['rows'][0]['hurdle'] == 0.01 and abs(sb['rows'][0]['max_locked_atomic'] / sb['rows'][2]['max_locked_atomic'] - 5) < 1e-6
          and sb['sponsor_per_day'] == round(100000 * e.BLOCKS_PER_DAY / 400))
    return ok, {n: v['ok'] for n, v in tb.items()}, (k3['tiers'][0]['transfer'], k4['tiers'][0]['transfer']), split, flat, \
        fr, frb, zw, dec[:3], free_after, free_init, cap, r100, sb['rows'][:3]


def kat_e16(over):
    e = load(over, 'econ')
    import random
    ok8, det8 = e.n8b_maturity_check(random.Random(3), trials=1500)
    unc = e.n8b_weight(10, 10 ** 6, 9, A=4) == e.n8b_weight(10, 10 ** 6, 4, A=4) == 2000
    s1 = e.n8d_sybil(random.Random(4), 0.0123, k_ids=256)
    s2 = e.n8d_sybil(random.Random(4), 0.05, k_ids=256)
    s0 = e.n8d_sybil(random.Random(4), 0.0, k_ids=256)
    bad = e.n8d_sybil(random.Random(4), 0.0, k_ids=256, by_registration=True)
    rng = random.Random(9)
    eps = [{'a': rng.randint(0, 3), 'b': rng.randint(0, 2)} for _ in range(24)]
    ind, det_i = e.n8d_payout_independent(eps, [10 ** 5] * 24)
    ind_bad, _ = e.n8d_payout_independent(eps, [10 ** 5] * 24, payout=e.n8d_reputation_payout)
    ok = (ind and not ind_bad and det_i['continuity_moved'] and ok8 and det8['max_weight_over_work'] == 2.0 and det8['split_worst_gain'] <= 0 and unc
          and s1['full_continuity_ids'] <= s1['min_epoch_credits'] and s1['units'] <= s1['credits']
          and s2['full_continuity_ids'] > s1['full_continuity_ids'] > 0 and s0['full_continuity_ids'] == 0 and s0['units'] == 0
          and bad['full_continuity_ids'] == 256)
    return ok, det8, s1, s2, bad['full_continuity_ids']


def kat_e17(over):
    e = load(over, 'econ')
    res = e.analyse(32)
    fz = e.m4_fake_identity_sizing(15000, 8, 1, 1200, 1515)
    hr = res['hr']
    A = e.r34_assumptions()
    ok = (e.BLOCK_S == 18.568 and e.BLOCKS_PER_DAY == 4653.2 and e.EMISSION_PER_DAY == 30750 * 4653.2
          and A['blocks_per_day'] == e.BLOCKS_PER_DAY and A['outside_member_share'] == 0.0 and e.OUTSIDE_MEMBER_SHARE == 0.0
          and hr['block_reward'] == 30750 and hr['gain_1pct_needs_per_block'] == 308 and hr['gain_if_100_atomic_per_block'] == 0.003252
          and round(hr['gain_1pct_needs_per_day'] / 10 ** 5, 1) == 14.3
          and fz['efee_r'] == 1875 and fz['bound'] == 11610 and fz['bound_nr'] == 1 and fz['full_round_fake_net'] == -1515
          and fz['pays_up_to_nr'] == 4 and fz['junk'] == -4590 and fz['collude'] == -3390
          and res['m4_v34']['fees_per_identity'] == 1515 and res['m4_v34']['bound'] == 11610)
    return ok, e.BLOCKS_PER_DAY, hr, {k: fz[k] for k in ('bound', 'full_round_fake_net', 'pays_up_to_nr')}


def tree_copy(src, d):
    for rel in COPY_DIRS:
        shutil.copytree(src / rel, Path(d) / rel, ignore=shutil.ignore_patterns('__pycache__'))
    for rel in COPY_FILES:
        (Path(d) / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(src / rel, Path(d) / rel)


def kat_e13(over):
    src = rootof(over)
    out = {}
    for case in ('clean', 'unregistered', 'failing'):
        with tempfile.TemporaryDirectory(prefix='r34e13-') as d:
            tree_copy(src, d)
            mp = Path(d) / PATHS['mech']
            if case == 'unregistered':
                j = json.loads(mp.read_text())
                next(m for m in j['mechanisms'] if m['id'] == 'ALT-N4-a')['econsim_check'] = 'no_such_check'
                mp.write_text(json.dumps(j))
            if case == 'failing':
                ep = Path(d) / PATHS['econ']
                t = ep.read_text()
                ep.write_text(t.replace("'chunk': {7915141: (5417000, 1181)", "'chunk': {7915141: (5417000, 9181)", 1))   # chunks dearer than hex
            g = load({'root': d}, 'gate')
            ts = json.loads((Path(d) / 'harness/runtime/gt_pipeline_last.json').read_text())['ts']
            now = datetime.datetime.strptime(ts, '%Y%m%dT%H%M%S').astimezone()     # the record's own age never fails E13
            ok, det = g.g35(Path(d), now=now)
            out[case] = (ok, det)
    ok = (out['clean'][0] and not out['unregistered'][0] and 'ledger: ALT-N4-a' in out['unregistered'][1]
          and not out['failing'][0] and 'alternatives whose econsim check fails' in out['failing'][1] and 'ALT-N9-a' in out['failing'][1])
    return ok, {k: (v[0], v[1][-160:]) for k, v in out.items()}


def kat_e14(over):
    e = load(over, 'econ')
    e.analyse(32)
    reg = dict(e.R34_CHECKS)
    base = mech(over)
    def issues(mut):
        ms = json.loads(json.dumps(base))
        mut(ms)
        return e.mechanism_ledger_issues(ms, reg)
    by = lambda ms, i: next(m for m in ms if m['id'] == i)  # noqa: E731
    r = {
        'clean': issues(lambda ms: None),
        'status': issues(lambda ms: by(ms, 'ALT-N2-b').update(status='MAYBE')),
        'reason': issues(lambda ms: by(ms, 'ALT-N6-c').pop('reason')),
        'other_check': issues(lambda ms: by(ms, 'ALT-N3-a').update(econsim_check='n3b_net_of_subsidy')),
        'missing_go': issues(lambda ms: by(ms, 'ALT-N8-d').update(status='NEEDS-RESEARCH')),
        'parent': issues(lambda ms: by(ms, 'ALT-N7-b').update(alternative_to='N99')),
        'superseded': issues(lambda ms: by(ms, 'M1').update(superseded_by='M99')),
    }
    stage_ok = None
    with tempfile.TemporaryDirectory(prefix='r34e14-') as d:
        tree_copy(rootof(over), d)
        mp = Path(d) / PATHS['mech']
        j = json.loads(mp.read_text())
        by(j['mechanisms'], 'ALT-N5-b').pop('econsim_check')
        mp.write_text(json.dumps(j))
        for m in ('econsim', 'banguard'):
            sys.modules.pop(m, None)
        p = load({'root': d}, 'pipe')

        class Pv:
            def event(self, *a, **k):
                pass
        stage_ok, res = p.st_implementation(Pv())
        led = res.get('ledger', {}).get('issues', [])
    ok = (not r['clean'] and all(r[k] for k in r if k != 'clean') and any('unknown status' in x for x in r['status'])
          and any('without a reason' in x for x in r['reason']) and any('not registered' in x for x in r['other_check'])
          and any('GO-CANDIDATEs missing' in x for x in r['missing_go']) and stage_ok is False
          and any('ALT-N5-b' in x for x in led))
    return ok, {k: v[:1] for k, v in r.items()}, stage_ok, led[:2]


KATS = [('E1', kat_e1), ('E2', kat_e2), ('E3', kat_e3), ('E4', kat_e4), ('E5', kat_e5), ('E6', kat_e6), ('E7', kat_e7),
        ('E8', kat_e8), ('E9', kat_e9), ('E10', kat_e10), ('E11', kat_e11), ('E12', kat_e12), ('E13', kat_e13), ('E14', kat_e14),
        ('E15', kat_e15), ('E16', kat_e16), ('E17', kat_e17)]

MUTATIONS = [
    ('econ', "                    or (u == 'entry' and (d[2] == who or joined.get(d[2], math.inf) <= pe)))",
     "                    or u == 'entry')", 'replay: a later entrant\'s money may pay an earlier one'),
    ('econ', "    bad = bad + unbought\n", "    bad = bad\n", 'N5-c: unbought issuance passes the Ponzi check'),
    ('econ', "                    'buyer': 'M2/M3 boost demand (fees, sponsors)' if honest else None})",
     "                    'buyer': None})", 'N5-c: M1 loses its buyer tag'),
    ('econ', "            rw[r] = rw.get(r, 0) + rho * w\n", "            rw[r] = rw.get(r, 0) + rho * w * w\n", 'N1-a: superlinear referral credit'),
    ('econ', "        if r is not None and r != f:", "        if r is not None:", 'N1-a: self-referral is credited'),
    ('econ', "    if amt >= owe:\n        return amt - owe, 0, owe", "    if True:\n        return (amt - owe) % (1 << 64), 0, owe",
     'N2-a: subtract without the check'),
    ('econ', "        inflow(took)\n", "        inflow(0)\n", 'N3-a: a deduction leaves the books'),
    ('econ', "    if fig['organic'] != organic_share(fig) or fig['organic'] < 0:", "    if fig['organic'] < 0:",
     'N3-b: gross published as organic'),
    ('econ', "    if any(k in fig for k in PUBLISH_FORBIDDEN):", "    if False:", 'N5-a: an APR passes the gate'),
    ('econ', "    full = base + fees\n    share = full // n_mb", "    full = base + fees\n    share = base // n_mb",
     'N4-a: the tip is left out of the share'),
    ('econ', "    vs = vl / n_blocks\n", "    vs = vl\n", 'N4-b: spreading does not cut variance'),
    ('econ', "    pool = B * (100 - beta) // 100\n    return tip, pool", "    pool = B\n    return tip, pool", 'N4-c: the burn is ignored'),
    ('econ', "    return [b * c if p else 0 for p in pledge]", "    return [0 for p in pledge]", 'N6-b: no assurance bonus'),
    ('econ', "        bal, short = D, 0\n", "        bal, short = 0, 0\n", 'N6-b (r34 GT-B56 ledger walk): the sponsor deposit is not in the contract balance'),
    ('econ', "        if sum(ps) >= thr:\n            payouts = [sum(ps), D]", "        if sum(ps) >= thr:\n            payouts = [sum(ps)]",
     'N6-b (r34 GT-B56): a successful DAC keeps the sponsor deposit (value stuck)'),
    ('econ', "            return (u == 'sponsor' or (u == 'own' and d[2] == who) or (u in ('epoch_fee', 'late_for_open_claims') and d[3] == ev.get('epoch'))",
     "            return (u == 'sponsor' or (u == 'own' and d[2] == who) or (u in ('epoch_fee',) and d[3] == ev.get('epoch'))",
     'r34 GT-B56: a late_for_open_claims deposit is never spendable again'),
    ('econ', "                late_open += take if d[1] == 'late_for_open_claims' else 0\n", "",
     'r34 GT-B56: money reaching an open claim late is not reported'),
    ('econ', "        x, y = f(credits, pots, N), f(alt, pots, N)\n", "        x, y = f(credits, pots, N), f(credits, pots, N)\n",
     'r34 GT-B56: N8-d compares a payout with itself again'),
    ('econ', "    return [{(alias if (e % 2 and t == tag) else t): w for t, w in ep.items()} for e, ep in enumerate(credits)]",
     "    return [dict(ep) for ep in credits]", 'r34 GT-B56: the relabelled history leaves the continuity unchanged (a vacuous test)'),
    ('econ', "    return sum(math.sqrt(c) for c in contribs) ** 2 - sum(contribs)", "    return 0.0", 'N6-d: QF has no split gain'),
    ('econ', "    return (s_can + x * s_orph) / (s_can + h_can)", "    return (s_can + 0 * s_orph) / (s_can + h_can)",
     'N7-c: the orphan rebate is ignored'),
    ('econ', "            pots[e + k] += d / M", "            pots[e] += d / M", 'N8-a: no Fund smoothing'),
    ('econ', "                out[t] = out.get(t, 0) + Fraction(P) * w / tw", "                out[t] = out.get(t, 0) + Fraction(P) * w * w / tw",
     'N7-a: superlinear window payout'),
    ('econ', "    return list(range(d - M + 1, d + 1)) if back else list(range(d, d + M))",
     "    return list(range(d - M + 1, d + 1)) if back else list(range(d - 1, d + M - 1))", 'N8-a: smoothing feeds an earlier epoch'),
    ('econ', "    return gasstorage + TX_FEE_OVER_GAS", "    return gasstorage", 'N9-a: the fixed 200 per tx is dropped'),
    ('econ', "            if c and check_names.get(c) != mid:", "            if False:", 'ledger: a check of another alternative is accepted'),
    ('econ', "    if missing:\n        out.append(f'GO-CANDIDATEs missing", "    if False:\n        out.append(f'GO-CANDIDATEs missing",
     'ledger: a GO-CANDIDATE may vanish'),
    ('gate', "    for i in e.mechanism_ledger_issues(mech, dict(e.R34_CHECKS)):", "    for i in []:", 'gate: the ledger is not checked'),
    ('gate', "    bad = [m['id'] for m in linked if m.get('econsim_check') and not ok_by.get(m['econsim_check'])]", "    bad = []",
     'gate: a failing alternative check passes'),
    ('pipe', "    ok &= not led\n", "    ok &= True\n", 'pipeline: ledger issues do not fail the stage'),
    ('mech', '"econsim_check": "n4b_tip_spread_variance"', '"econsim_check": "n4a_tip_split_neutral"', 'mechanisms: N4-b names N4-a\'s check'),
    ('mech', '"superseded_by": "M5"', '"superseded_note": "M5"', 'mechanisms: M1 no longer marked superseded'),
    # r34 WS4 lock gates: every planted negative must stay flagged, and the bound itself must stay 3 - 2 sqrt 2
    ('econ', "TRANSFER_BOUND = 3 - 2 * math.sqrt(2)", "TRANSFER_BOUND = 1 / 3", 'WS4: a mutated transfer bound (k = 3 / 4 tiers pass)'),
    ('econ', "        rows.append({'blocks': blocks, 'boost_pct': b, 'k': k, 'transfer': round(closed, 4), 'numeric': round(num, 4),\n                     'ok': k <= 2 and closed",
     "        rows.append({'blocks': blocks, 'boost_pct': b, 'k': k, 'transfer': round(closed, 4), 'numeric': round(num, 4),\n                     'ok': k <= 4 or closed", 'WS4: tiers up to 4x accepted'),
    ('econ', "    t = tier_max(remaining, tiers)\n", "    t = tier_max(max(remaining, 10 ** 6), tiers)\n", 'WS4: the boost survives ul (free option)'),
    ('econ', "    return max([b for blocks, b in tiers if remaining >= blocks] or [0])", "    return max([b for blocks, b in tiers] or [0])",
     'WS4: the tier ignores the remaining commitment'),
    ('econ', "    return int(w) * (100 + lock_boost(s, S, remaining, tiers))", "    return int(w) * 100 + 100 * lock_boost(s, S, remaining, tiers)",
     'WS4: capital without work weighs'),
    ('econ', "        return lock_weight(w, s, S, rem, tiers) + (planted_flat if s > 0 else 0)", "        return lock_weight(w, s, S, rem, tiers)",
     'WS4: the planted per-lock bonus is dropped (split check loses its power control)'),
    ('econ', "'amount': principal, 'use': 'entry' if planted else 'own'})", "'amount': principal, 'use': 'own'})",
     'WS4: the planted yield-from-later-lockers becomes self-funded'),
    ('econ', "    return ([{'t': t, 'payee': f'L{t}', 'source': 'token_issuance', 'buyer': buyer, 'kind': 'MAT per lock-block'}",
     "    return ([{'t': t, 'payee': f'L{t}', 'source': 'token_issuance', 'buyer': buyer or 'assumed', 'kind': 'MAT per lock-block'}",
     'WS4: a lock token assumed to have a buyer'),
    ('econ', "    x = c / (k - (k - 1) * c)\n    return c - x", "    x = c / (k - (k - 1) * c)\n    return c", 'WS4: the capped member bound forgets the unboosted share'),
    ('econ', "        ep = {f'id{i}': 0 for i in range(k_ids)} if by_registration else {}", "        ep = {}",
     'GT-B81: the planted count-by-registration variant is not modelled'),
    ('econ', "    return int(w) * (100 + min(100 * int(s) // S, 100) * min(int(age), A) // A)", "    return int(w) * (100 + min(100 * int(s) // S, 100) * int(age) // A)",
     'N8-b: an uncapped maturity factor (streak superlinearity)'),
    ('econ', "            'bound': max(r['fake_identity'] for r in rows),", "            'bound': rows[-1]['fake_identity'],", 'M4 v3.4: the bound taken at a full round'),
    ('econ', "BLOCK_S = 18.568 ", "BLOCK_S = 17.54 ", 'WS4: the stale 17.54 s block time'),
    ('econ', "    w_out = A['outside_member_share']\n", "    w_out = 1.0\n", 'WS4: member payouts counted as outside-miner value'),
    ('econ', "                 'gain_1pct_needs_per_block': round(0.01 * BLOCK_REWARD_MAINNET),", "                 'gain_1pct_needs_per_block': round(0.01 * 61500),",
     'WS4: the sim reward 61,500 in HR'),
    ('mech', '"econsim_check": "lock_funding_replay"', '"econsim_check": "lock_tier_split_neutral"', 'mechanisms: ALT-N10-c names N10-a\'s check'),
    ('mech', '"id": "ALT-N10-e",\n   "name": "A boost from the commitment made at lock time (paid after ul, or above the commitment that remains)",\n   "status": "NO-GO"',
     '"id": "ALT-N10-e",\n   "name": "A boost from the commitment made at lock time (paid after ul, or above the commitment that remains)",\n   "status": "GO-CANDIDATE"',
     'mechanisms: the free-option boost promoted to GO-CANDIDATE'),
]


def run_kats(over):
    res = []
    for name, fn in KATS:
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                ok, *det = fn(over)
        except (Exception, SystemExit) as x:                     # noqa: BLE001 — a crash is a failure
            ok, det = False, [f'{type(x).__name__}: {x}']
        res.append((name, bool(ok), str(det)))
    return res


def main(argv):
    if {'-h', '--help'} & set(argv):
        print(__doc__)
        return 0
    res = run_kats({})
    for name, ok, det in res:
        print(f"{'ok  ' if ok else 'FAIL'} {name} {det[:300]}")
    if not all(ok for _, ok, _ in res):
        print(f'\nr34 gt-econsim KATs: {sum(o for _, o, _ in res)}/{len(KATS)} ok · mutations not run (a KAT failed)')
        return 3
    missed = 0
    for key, find, repl, why in MUTATIONS:
        text = (ROOT / PATHS[key]).read_text(encoding='utf-8')
        if text.count(find) != 1:
            print(f'  ??        {why}: find text occurs {text.count(find)} times')
            missed += 1
            continue
        with tempfile.TemporaryDirectory(prefix='r34e-mut-') as d:
            tree_copy(ROOT, d)
            (Path(d) / PATHS[key]).write_text(text.replace(find, repl, 1), encoding='utf-8')
            failed = [n for n, ok, _ in run_kats({'root': d}) if not ok]
        verdict = 'proved' if failed else 'MISSED'
        print(f'  {verdict:<9} {why}' + (f'  [{",".join(failed)}]' if failed else ''))
        missed += not failed
    n = len(MUTATIONS)
    print(f'\nr34 gt-econsim KATs: {len(KATS)}/{len(KATS)} ok · mutations proved {n - missed}/{n} · mutations coupled 0')
    return 4 if missed else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
