#!/usr/bin/env python3
"""test_gt_payoff_spread_r34h.py — KAT: payoff_spread.py, realized vs expected prize-game payoffs (R34 GT-B13, D-GT-75).

  P1 eligible: a full cycle passes; rounds 0, a missing principal, or no payoff does not; a plan without the audit
     keys (a prize game with no audit round) passes, its audit keys taken as 0 and named in plan_defaults
  P2 fee_call is the mean measured per-call fee (0 / missing fees ignored); no fee -> the cycle is skipped
  P3 a run viability_n does not model (r32a) is skipped and named; a v3.4 run is computed with aver 34
  P4 summary: diff = realized - expected per participant (the sponsor apart), sd over participant-cycles, the
     realized < 0 <= expected count
  P5 (R34 B13 close check) realized = cycle_audit net_game_payoff_atomic (the mining in the window removed), never the
     raw payoff_atomic; each row carries its mined amount
  P6 a cycle without its cycle_audit record, or with contracts in not_played (an audit-only launch), is skipped and named
  P7 the sponsor: with installs in the record, expected uses the measured mean install fee and the WHOLE setup;
     residual = realized (game-only) - expected - sc_kept_external
Planted defects (R34 add): realized read from payoff_atomic; not_played ignored; the sponsor's install priced at fee_call.
Planted defects: the sponsor is counted as a participant; the version map is ignored (aver 33 for a v3.4 run); a
default fee replaces the measured one; the negative-while-expected-positive count uses expected < 0.
  python3 -I harness/kat/test_gt_payoff_spread_r34h.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, json, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
PS = ROOT / 'harness/gametheory/payoff_spread.py'
PLAN = {'principal': 30000, 'rbond': 11000, 'sponsor': 11000, 'rounds': 5, 'boost': 100, 'bounty': 15000, 'abond': 1200,
        'audits': 2, 'k': 10, 'bond': 615}


def load(src=None):
    sys.path.insert(0, str(PS.parent))
    spec = importlib.util.spec_from_file_location('ps_kat', PS)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(PS)
    exec(compile(src if src is not None else PS.read_text(), str(PS), 'exec'), m.__dict__)
    return m


def rec(run, pay, fees=(500, 500, 0), plan=PLAN, installs=()):
    return {'run': run, 'plan': dict(plan), 'payoff_atomic': pay,
            'calls': [{'fee': f} for f in fees] + [{'fee': f, 'entry': 'install'} for f in installs]}


def audit(name, net, mined=None, not_played=(), ext=0):
    return {'record': f'harness/runtime/{name}', 'net_game_payoff_atomic': net, 'mined_in_window_atomic': mined or {},
            'sum_check': {'not_played': list(not_played), 'sc_kept_external': ext}}


def put(R, name, rc, au=None):
    (R / name).write_text(json.dumps(rc))
    if au is not None:
        (R / name.replace('gt_cycle_mainnet_', 'gt_cycle_audit_mainnet_')).write_text(json.dumps(au))


def kats(m):
    out = []
    full = rec('r34-mainnet-v3', {'m1': -5000, 'm2': 862, 'm3': 10147})
    out.append(('P1', m.eligible(full) and not m.eligible(rec('r34-mainnet-v3', {'m1': 0}, plan=dict(PLAN, rounds=0)))
                and not m.eligible(rec('r34-mainnet-v3', {'m1': 0}, plan=dict(PLAN, principal=None)))
                and m.eligible(rec('r34-mainnet-v3', {'m1': 0}, plan={k: v for k, v in PLAN.items() if k not in ('bounty', 'audits', 'abond')}))
                and not m.eligible(rec('r34-mainnet-v3', {})), None))
    out.append(('P2', m.fee_call(full) == 500 and m.fee_call(rec('x', {}, fees=())) is None
                and m.fee_call(rec('x', {}, installs=(20000,))) == 500, m.fee_call(full)))   # R34: installs are not per-call fees
    with tempfile.TemporaryDirectory() as d:
        R = Path(d)
        put(R, 'gt_cycle_mainnet_20261116T000000.json', rec('r32a-mainnet-ladder', {'m1': 1, 'm2': 2}))
        n20 = 'gt_cycle_mainnet_20261120T000000.json'
        put(R, n20, full, audit(n20, {'m1': -5000, 'm2': 862, 'm3': 10147}))
        n21 = 'gt_cycle_mainnet_20261121T000000.json'
        put(R, n21, rec('r34e-mainnet-v4', {'m1': -1, 'm2': -100, 'm3': 900}), audit(n21, {'m1': -1, 'm2': -100, 'm3': 900}))
        res = m.measure(R)
        # P5..P7: mining in the window, an audit-only launch, a cycle with no cycle_audit, a sponsor with installs
        R2 = R / 'b'
        R2.mkdir()
        n1 = 'gt_cycle_mainnet_20261119T000000.json'
        put(R2, n1, rec('r34-mainnet-v3', {'m1': 100000, 'm2': 900, 'm3': 5000}, installs=(20000, 30000)),
            audit(n1, {'m1': -60000, 'm2': 900, 'm3': -1000}, mined={'m1': 160000, 'm3': 6000}, ext=1234))
        n2 = 'gt_cycle_mainnet_20261120T010000.json'
        put(R2, n2, rec('r34-mainnet-v3', {'m1': 5, 'm2': 5, 'm3': 5}), audit(n2, {'m1': 5, 'm2': 5, 'm3': 5}, not_played=('prize',)))
        n3 = 'gt_cycle_mainnet_20261120T020000.json'
        put(R2, n3, rec('r34-mainnet-v3', {'m1': 5, 'm2': 5, 'm3': 5}))
        n4 = 'gt_cycle_mainnet_20261121T010000.json'
        noaud = {k: v for k, v in PLAN.items() if k not in ('bounty', 'audits', 'abond')}
        put(R2, n4, rec('r34e-mainnet-v4', {'m1': -1, 'm2': -2, 'm3': -3}, plan=noaud), audit(n4, {'m1': -1, 'm2': -2, 'm3': -3}))
        res2 = m.measure(R2)
    names = [c['record'] for c in res['cycles']]
    sk = {s['record']: s['why'] for s in res['skipped']}
    vers = [c['audit_version'] for c in res['cycles']]
    out.append(('P3', names == ['gt_cycle_mainnet_20261120T000000.json', 'gt_cycle_mainnet_20261121T000000.json'] and vers == [33, 34]
                and 'pre-v3' in sk.get('gt_cycle_mainnet_20261116T000000.json', ''), (names, vers, sk)))
    rows = [r for c in res['cycles'] for r in c['rows']]
    s = res['summary']
    want_neg = sum(1 for r in rows if r['realized'] < 0 <= r['expected'])
    sizing = m.sizing
    e33 = sizing.viability_n(dict(PLAN, aver=33, pver=30), 3, 500, 500, {w: 10 ** 12 for w in ('m1', 'm2', 'm3')}, deployed=True)['net_atomic']
    ok4 = (s['participant_cycles'] == 4 and all(r['wallet'] != 'm1' for r in rows)
           and rows[0]['expected'] == e33['m2'] and rows[0]['diff'] == round(862 - e33['m2'], 1)
           and s['realized_below_0_while_expected_ge_0'] == want_neg)
    out.append(('P4', ok4, (s, rows[:2])))
    c2 = [c for c in res2['cycles'] if c['record'] != n4]
    c4 = [c for c in res2['cycles'] if c['record'] == n4]
    r5 = c2[0]['rows'] if c2 else []
    out.append(('P1b', len(c4) == 1 and c4[0]['plan_defaults'] == ['bounty', 'audits', 'abond'], c4[:1]))
    out.append(('P5', len(c2) == 1 and [x['realized'] for x in r5] == [900, -1000] and [x['mined'] for x in r5] == [0, 6000], r5))
    sk2 = {x['record']: x['why'] for x in res2['skipped']}
    out.append(('P6', 'not played' in sk2.get(n2, '') and 'no cycle_audit' in sk2.get(n3, ''), sk2))
    sp = c2[0]['sponsor'] if c2 else {}
    fc = m.fee_call(rec('r34-mainnet-v3', {}, installs=(20000, 30000)))
    plan = dict(PLAN, aver=33, pver=30)
    v = sizing.viability_n(plan, 3, fc, 25000, {w: 10 ** 12 for w in ('m1', 'm2', 'm3')}, deployed=True)['net_atomic']['m1']
    L = sizing.ladder_setup(fc, 25000)
    want = round(v - (L - L / 3), 1)
    out.append(('P7', sp.get('expected') == want and sp.get('realized') == -60000 and sp.get('installs') == 2
                and sp.get('residual') == round(-60000 - want - 1234, 1) and sp.get('mined_in_window') == 160000, (sp, want)))
    return out


MUTANTS = [
    ("             'mined': int(mined.get(w) or 0)} for w in names[1:]]",
     "             'mined': int(mined.get(w) or 0)} for w in names]", 'the sponsor is counted as a participant'),
    ("    pay = {w: int(v) for w, v in audit['net_game_payoff_atomic'].items()}", "    pay = rec['payoff_atomic']",
     'realized read from payoff_atomic (mining included)'),
    ("        if au.get('sum_check', {}).get('not_played'):", "        if False:", 'not_played ignored (audit-only launches counted)'),
    ("        v = sizing.viability_n(plan, n, fc, fi, {w: 10 ** 12 for w in names}, deployed=True)",
     "        v = sizing.viability_n(plan, n, fc, fc, {w: 10 ** 12 for w in names}, deployed=True)", "the sponsor's install priced at fee_call"),
    ("          and c.get('entry') != 'install']", "          ]", 'the per-call fee mean includes the installs'),
    ("    rec = dict(rec, plan=dict(rec['plan'], **{k: 0 for k in defaults}))\n", "", 'a plan without audit keys crashes or is dropped'),
    ("    plan = dict(rec['plan'], aver=MODEL_RUNS[rec.get('run')], pver=PRIZE_RUNS[rec.get('run')],",
     "    plan = dict(rec['plan'], aver=33, pver=30,", 'the version map is ignored'),
    ("pver=PRIZE_RUNS[rec.get('run')],", "pver=32,", 'the prize generation map is ignored (v3 priced with the v3.2 cap)'),
    ("    v = sizing.viability_n(plan, n, fc, fc, {w: 10 ** 12 for w in names}, deployed=True)",
     "    v = sizing.viability_n(plan, n, 300, 300, {w: 10 ** 12 for w in names}, deployed=True)", 'a default fee replaces the measured one'),
    ("    neg = [r for c in cycles for r in c['rows'] if r['realized'] < 0 <= r['expected']]",
     "    neg = [r for c in cycles for r in c['rows'] if r['realized'] < 0 and r['expected'] < 0]", 'the negative count uses expected < 0'),
]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:220] if d else ''}")
    src = PS.read_text()
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(load(src.replace(a, b))))
        except Exception as e:                 # a crash is INVALID, not CAUGHT
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34h payoff spread KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
