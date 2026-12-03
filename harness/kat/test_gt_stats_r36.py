#!/usr/bin/env python3
"""test_gt_stats_r36.py — KAT: R36 GT-B147 (R35-GT22), the eight statistics items left open by R35 (test_gt_stats_r35d.py
holds the four done in R35). Offline: given numbers, synthetic rows and committed records only; no RPC.

  T1 miner_value rho_80 + Holm: rho_80(19, 10000, 10000) = up x2.1 / down x0.29 at 80 % power (power_at(up) >= 0.8 >
     power_at(up - 0.01)); the old min_detectable_ratio x1.82 is the ~50 % point (power 0.45..0.55); holm_rows over p
     (0.01, 0.04, 0.03) gives (0.03, 0.06, 0.06) and only the first row stays significant
  T2 two-sample AR(1) claim threshold: delta_min_2s(0.08, 4, 16, 0) = 2 x 0.08 x sqrt(1/4 + 1/16); r1 0.5 multiplies it
     by sqrt(3); a negative r1 is clamped to 0; ar1 of a known AR(1)-like series; claim_ok: a figure between the old
     one-sample and the new threshold is REFUSED, one above both is allowed, a record without ar1 refuses, a claim over
     ALL the record's windows (no baseline) refuses
  T3 TOST for earn_split: an equal split with 2,880 credits -> 'split-neutral: equivalent within +/-20%'; the R34
     30/10 synthetic (K 40) -> 'not decidable' (no rejection, no equivalence); a 4x skew -> 'NOT neutral'; every wallet
     carries its 90 % interval and tost_equivalent
  T4 payoff_spread headline: t_two_sided closed forms (t 12.706 df 1 -> 0.05, t 2.776 df 4 -> 0.05, t 0 -> 1); a
     synthetic biased cycle (diffs -500 +/- 10) is 'model biased', an unbiased one is not; the share is None (not 0)
     when no participant was expected >= 0; headline is the bias verdict
  T5 audit_cluster empirical null: the ASAP+jitter negative control flags every pair under the uniform null and none
     under the empirical one; twins coinciding at varying offsets are flagged by both; check() refuses an empirical flag
     that disagrees with p_empirical; coincidence_p closed forms
  T6 w13_earn timestamp guard + one window iterator: a tick with a malformed / missing ts no longer raises in
     w13_earn.windows; w13_earn.windows and earn_split.measure accept the same windows; a miner event with a bad ts
     makes the rest unknown in both
  T7 miner_runs sim filter: a sim run (height 540), a run without height and a run with a malformed start are left
     out; the mainnet run stays
  T8 f = min(1, h/H): time_to_coins.estimate fraction = h / (9 D / t_normal) (and 1 for h above it); hs_from_rate
     inverts estimate exactly; w13_earn.rate_per_s by hand with f = h / H
Planted defects: one per item (see MUTANTS).
  python3 -I harness/kat/test_gt_stats_r36.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import datetime, importlib.util, json, math, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
GT = ROOT / 'harness/gametheory'
SRC = {k: GT / f'{k}.py' for k in ('econsim', 'miner_value', 'earn_split', 'payoff_spread', 'audit_cluster', 'w13_earn',
                                   'time_to_coins', 'sizing')}
for sub in ('playbooks', 'harness/gametheory', 'harness/kit'):
    if str(ROOT / sub) not in sys.path:
        sys.path.insert(0, str(ROOT / sub))

# the import graph among the planted modules: a planted module is seen by every module that imports it
DEPS = {'econsim': [], 'earn_split': [], 'sizing': [], 'audit_cluster': [], 'miner_value': [], 'payoff_spread': ['sizing'],
        'w13_earn': ['earn_split', 'econsim'], 'time_to_coins': ['econsim']}
ORDER = ['econsim', 'earn_split', 'sizing', 'audit_cluster', 'miner_value', 'payoff_spread', 'w13_earn', 'time_to_coins']


def load(over=None):
    txt = {k: v.read_text() for k, v in SRC.items()}
    if over:
        txt[over[0]] = over[1]
    mods = {}
    for name in ORDER:
        spec = importlib.util.spec_from_file_location(f'{name}_{uuid.uuid4().hex[:6]}', SRC[name])
        m = importlib.util.module_from_spec(spec)
        m.__file__ = str(SRC[name])
        saved = {d: sys.modules.get(d) for d in DEPS[name]}
        for d in DEPS[name]:
            sys.modules[d] = mods[d]
        try:
            exec(compile(txt[name], str(SRC[name]), 'exec'), m.__dict__)
        finally:
            for d, v in saved.items():
                if v is None:
                    sys.modules.pop(d, None)
                else:
                    sys.modules[d] = v
        mods[name] = m
    return mods


T0 = datetime.datetime(2026, 11, 22, 10, 0, 0, tzinfo=datetime.timezone(datetime.timedelta(hours=-8)))


def _ev(kind, minute, **kw):
    return dict(kind=kind, ts=(T0 + datetime.timedelta(minutes=minute)).isoformat(), **kw)


def earn_rows(scale=(1, 1), ticks=60, per=3075, bad_tick=False, bad_proc=False):
    """two wallets alternating 10-minute miner spans; credits per tick in proportion to `scale`. Pure."""
    rows, c = [], {'m1': 0, 'm2': 0}
    for t in range(0, ticks + 1):
        hh = t
        w = 'm1' if (t // 10) % 2 == 0 else 'm2'
        if t % 10 == 0:
            if t:
                rows.append(_ev('proc_stopped', hh, name=f'mainnet-miner-{"m2" if w == "m1" else "m1"}'))
            rows.append(_ev('proc_started', hh, name=f'mainnet-miner-{w}'))
        if t:
            c[w] += scale[0 if w == 'm1' else 1] * per
        rows.append(_ev('earn_tick', hh, chain_credited=dict(c), height=7_940_000, launch='L1'))
    if bad_tick:
        rows.insert(len(rows) // 2, {'kind': 'earn_tick', 'ts': 'not-a-time', 'chain_credited': dict(c), 'height': 7_940_000})
        rows.insert(len(rows) // 3, {'kind': 'earn_tick', 'chain_credited': dict(c), 'height': 7_940_000})
    if bad_proc:
        rows.insert(len(rows) // 2, {'kind': 'proc_started', 'ts': '2026-13-99', 'name': 'mainnet-miner-m1'})
    return rows


def kats(M):
    sys.modules['econsim'] = M['econsim']
    out = []
    mv, es, ps, ac, we, tt, e = (M[k] for k in ('miner_value', 'earn_split', 'payoff_spread', 'audit_cluster', 'w13_earn',
                                                'time_to_coins', 'econsim'))
    # T1
    r = mv.rho_80(19, 10000, 10000)
    p_up = mv.power_at(19, 10000, 10000, r['up']) if r['up'] else 0
    p_bel = mv.power_at(19, 10000, 10000, r['up'] - 0.01) if r['up'] else 1
    p50 = mv.power_at(19, 10000, 10000, mv.min_detectable_ratio(19, 10000, 10000))
    rows = mv.holm_rows([{'p_value': 0.01}, {'p_value': 0.04}, {'p_value': 0.03}])
    resp = mv.response('x', 1, {'blocks': 1000, 'k': 19, 'all': 10000}, {'blocks': 1000, 'k': 14, 'all': 10000})
    ok = (r == {'up': 2.1, 'down': 0.29} and p_up >= 0.8 > p_bel and 0.45 <= p50 <= 0.55
          and [x['p_holm'] for x in rows] == [0.03, 0.06, 0.06] and [x['significant'] for x in rows] == [True, False, False]
          and resp['rho_80'] == r and 'x0.29..x2.1 is not detectable' in resp['power_note'])
    out.append(('T1', ok, (r, round(p_up, 3), round(p_bel, 3), round(p50, 3), [x['p_holm'] for x in rows])))
    # T2
    d0 = mv.delta_min_2s(0.08, 4, 16, 0.0)
    d5 = mv.delta_min_2s(0.08, 4, 16, 0.5)
    dn = mv.delta_min_2s(0.08, 4, 16, -0.4)
    a1 = mv.ar1([1.0, 1.2, 1.3, 1.1, 0.9, 0.8, 1.0, 1.2])
    hand_a1 = None
    v = [1.0, 1.2, 1.3, 1.1, 0.9, 0.8, 1.0, 1.2]
    mm = sum(v) / len(v)
    hand_a1 = sum((v[i] - mm) * (v[i + 1] - mm) for i in range(7)) / sum((x - mm) ** 2 for x in v)
    gate = {'cv': 0.08, 'omv_bound': 0.5, 'fee_bound_max': 0.01, 'windows': 20, 'ar1': 0.0}
    one = mv.delta_min(0.08, 4)                         # the old one-sample threshold: 0.08
    mid = (one + d0) / 2
    c_mid = mv.claim_ok({'kind': 'measured', 'figures': [mid], 'windows': 4}, {'claim_gate': gate})
    c_hi = mv.claim_ok({'kind': 'measured', 'figures': [d0 * 1.01], 'windows': 4}, {'claim_gate': gate})
    c_noar = mv.claim_ok({'kind': 'measured', 'figures': [0.4], 'windows': 4}, {'claim_gate': {k: x for k, x in gate.items() if k != 'ar1'}})
    c_all = mv.claim_ok({'kind': 'measured', 'figures': [0.4], 'windows': 20}, {'claim_gate': gate})
    ok = (abs(d0 - 2 * 0.08 * math.sqrt(1 / 4 + 1 / 16)) < 1e-12 and abs(d5 - d0 * math.sqrt(3)) < 1e-12 and dn == d0
          and abs(a1 - hand_a1) < 1e-12 and not c_mid[0] and c_hi[0] and not c_noar[0] and not c_all[0]
          and 'two-sample' in c_mid[1])
    out.append(('T2', ok, (round(d0, 5), round(d5, 5), c_mid, c_hi[0], c_noar[0], c_all[0])))
    # T3
    eq = es.tests(es.measure(earn_rows(ticks=60 * 24 * 2, per=3075), unit=3075))
    small = es.tests(es.measure(earn_rows(ticks=60, per=3075), unit=3075))
    skew = es.tests(es.measure(earn_rows(scale=(1, 4), ticks=600, per=3075), unit=3075))
    pw = eq.get('per_wallet') or {}
    ok = (eq['verdict'].startswith('split-neutral: equivalent within +/-20%') and small['verdict'].startswith('not decidable')
          and skew['verdict'].startswith('NOT neutral') and all('ratio_ci90' in x and x['tost_equivalent'] for x in pw.values())
          and eq['tost']['band'] == [round(1 / 1.2, 4), 1.2])
    out.append(('T3', ok, (eq['verdict'][:60], eq.get('K'), small['verdict'][:40], small.get('K'), skew['verdict'][:20])))
    # T4
    t_ok = (abs(ps.t_two_sided(12.706, 1) - 0.05) < 1e-4 and abs(ps.t_two_sided(2.776, 4) - 0.05) < 1e-4
            and ps.t_two_sided(0.0, 3) == 1.0 and abs(ps.t_two_sided(1.0, 1) - 0.5) < 1e-9)

    def cyc(name, diffs, exp=-100.0):
        return {'record': name, 'rows': [{'wallet': f'm{i + 2}', 'expected': exp, 'realized': exp + d, 'diff': d, 'mined': 0}
                                         for i, d in enumerate(diffs)]}
    biased = ps.summary([cyc('b', [-500, -490, -510, -505])])
    fair = ps.summary([cyc('f', [-900, 800, -300, 450])])
    ok = (t_ok and biased['headline'].startswith('model biased') and fair['headline'].startswith('no model bias')
          and biased['share_below_0_while_expected_ge_0'] is None and biased['headline'] == biased['bias']['verdict']
          and ps.summary([cyc('g', [-500, -490, -510, -505], exp=10.0)])['share_below_0_while_expected_ge_0'] == 1.0)
    out.append(('T4', ok, (biased['headline'][:50], fair['headline'][:40])))
    # T5
    ctl = ac.asap_jitter_control()
    twins = []
    for i in range(8):
        st = 1000 * (i + 1)
        off = (i * 7) % 17
        twins.append({'round': i, 'start': st, 'W': 20, 'R': 20,
                      'enter': {'p1': (st + off, None), 'p2': (st + off, None), 'h1': (st + (i * 5 + 3) % 20, None),
                                'h2': (st + (i * 11 + 9) % 20, None)},
                      'reveal': {'p1': (i * 3) % 20, 'p2': (i * 3) % 20, 'h1': (i * 7 + 1) % 20, 'h2': (i * 13 + 5) % 20}, 'salt': {}})
    dt = ac.score(twins)
    tw = next(p for p in dt['pairs'] if {p['a'], p['b']} == {'p1', 'p2'})
    others = [p for p in dt['pairs'] if {p['a'], p['b']} != {'p1', 'p2'}]
    bad_doc = json.loads(json.dumps(dt))
    bad_doc['pairs'][0]['flagged_empirical'] = not bad_doc['pairs'][0]['flagged_empirical']
    cp_ok = (ac.coincidence_p([3, 3, 3, 3], 0.05) == 1.0 and abs(ac.coincidence_p([1, 2, 3, 4], 0.05) - 0.05) < 1e-12
             and abs(ac.coincidence_p([1, 1, 2, 2], 0.0) - 4 / 12) < 1e-12)
    ok = ctl['flagged_uniform'] >= ctl['pairs'] // 2 and ctl['flagged_empirical'] == 0 \
        and tw['flagged'] and tw['flagged_empirical'] and not any(p['flagged_empirical'] for p in others) \
        and dt['clusters_empirical'] == [{'members': ['p1', 'p2'], 'size': 2}] and ac.check(dt) == [] and ac.check(bad_doc) != [] and cp_ok
    out.append(('T5', ok, (ctl, tw['p_empirical'], dt['clusters_empirical'])))
    # T6
    try:
        wb = we.windows(earn_rows(bad_tick=True), unit=3075)
        raised = None
    except Exception as ex:                               # noqa: BLE001
        wb, raised = [], type(ex).__name__
    mb = es.measure(earn_rows(bad_tick=True), unit=3075)
    wp = we.windows(earn_rows(bad_proc=True), unit=3075)
    mp = es.measure(earn_rows(bad_proc=True), unit=3075)
    ok = raised is None and len(wb) == mb['windows'] and mb['windows'] > 0 and len(wp) == mp['windows'] \
        and mp['rejected']['unknown'] > 0 and len(wp) < len(wb)
    out.append(('T6', ok, (raised, len(wb), mb['windows'], len(wp), mp['windows'], mp['rejected'])))
    # T7
    lines = [json.dumps({'kind': 'run', 'start': '2026-11-22T10:00:00-08:00', 'last': '2026-11-22T11:00:00-08:00', 'avg_hs': 22000, 'height': 7940000}),
             json.dumps({'kind': 'run', 'start': '2026-11-22T10:00:00-08:00', 'last': '2026-11-22T11:00:00-08:00', 'avg_hs': 530, 'height': 540}),
             json.dumps({'kind': 'run', 'start': '2026-11-22T12:00:00-08:00', 'last': '2026-11-22T13:00:00-08:00', 'avg_hs': 21000}),
             json.dumps({'kind': 'run', 'start': 'garbage', 'last': '2026-11-22T13:00:00-08:00', 'avg_hs': 21000, 'height': 7940001})]
    runs = we.miner_runs(lines)
    ok = len(runs) == 1 and runs[0][2] == 22000.0 and we.hs_at(runs, runs[0][0], runs[0][1]) == 22000.0
    out.append(('T7', ok, runs))
    # T8
    D, tn, bs, tf = 3_000_000, 10.0, 18.568, 8.0
    H = 9 * D / tn
    est = tt.estimate(D, 7_950_000, 8, 80, 1.0, bs * 1000, tf * 1000, hs=20000.0)
    big = tt.estimate(D, 7_950_000, 8, 80, 1.0, bs * 1000, tf * 1000, hs=H * 4)
    back = tt.hs_from_rate(est['dero_per_day'], D, 7_950_000, bs * 1000, tf * 1000)
    hand = (9 * (20000.0 / H) + 20000.0 * tf / (9 * D)) / bs
    He = 9 * D / (bs - tf)                                 # estimate's own t_normal = block - final
    ok = (est['fraction'] == round(20000.0 / He, 5) and big['fraction'] == 1.0 and abs(back - 20000.0) / 20000.0 < 1e-3
          and abs(we.rate_per_s(20000.0, D, bs, tn, tf) - hand) < 1e-15 and e.our_fraction(H * 2, H) == 1.0
          and e.our_fraction(1.0, 4.0) == 0.25)
    out.append(('T8', ok, (est['fraction'], big['fraction'], round(back, 2))))
    return out


MUTANTS = [
    ('miner_value', "def rho_80(k_b, n_b, n_a, alpha=ALPHA, power=POWER):", "def rho_80(k_b, n_b, n_a, alpha=ALPHA, power=0.5):",
     'T1 rho_80 back at ~50 % power'),
    ('miner_value', "        rows[i]['significant'] = run < alpha", "        rows[i]['significant'] = rows[i]['p_value'] < alpha",
     'T1 H6 significance on the raw p (no Holm)'),
    ('miner_value', "    return 2.0 * cv * math.sqrt(1.0 / n + 1.0 / m) * math.sqrt((1.0 + r) / (1.0 - r))",
     "    return 2.0 * cv / math.sqrt(n)", 'T2 the one-sample, independent-window threshold again'),
    ('miner_value', "    r = min(AR1_MAX, max(0.0, float(r1)))\n    return 2.0", "    r = 0.0\n    return 2.0", 'T2 the AR(1) inflation dropped'),
    ('miner_value', "    r1 = gate.get('ar1')\n    if r1 is None:", "    r1 = gate.get('ar1', 0.0)\n    if r1 is None:",
     'T2 a record without ar1 read as r1 = 0 (fail open)'),
    ('earn_split', "    equivalent = all(per[w]['tost_equivalent'] for w in ws)", "    equivalent = True",
     'T3 neutral from a non-rejection (no TOST)'),
    ('earn_split', "    lo, hi = w13.clopper_pearson(k, K, 2 * alpha)", "    lo, hi = (k / K * 0.999, k / K * 1.001)",
     'T3 TOST without the interval'),
    ('payoff_spread', "            'bias': bt, 'headline': bt['verdict']}", "            'bias': bt, 'headline': str(len(neg))}",
     'T4 the headline is the always-0 count again'),
    ('payoff_spread', "    return min(1.0, _betainc(df / 2.0, 0.5, df / (df + t * t)))", "    return min(1.0, _betainc(df / 2.0, 0.5, df / (df + t * t)) / 2)",
     'T4 a one-sided p reported as two-sided'),
    ('audit_cluster', "        p0 = coincidence_p(others if len(others) >= EMP_MIN else pooled(kind, set()), fl)",
     "        p0 = fl", 'T5 the empirical null is the uniform one'),
    ('audit_cluster', "'p_entry_empirical': pe1, 'p_reveal_empirical': pe2, 'p_empirical': pe, 'flagged_empirical': pe < thr}",
     "'p_entry_empirical': pe1, 'p_reveal_empirical': pe2, 'p_empirical': pe, 'flagged_empirical': p < thr}",
     'T5 the evidence flag taken from the uniform p'),
    ('earn_split', "                    and _tok(r.get('ts')) is not None), key=lambda r: _t(r['ts']))   # r34 GT-B56: a bad-ts tick is dropped\n    for p, q in zip",
     "                    ), key=lambda r: _t(r['ts']))\n    for p, q in zip", 'T6 the shared iterator without the timestamp guard'),
    ('w13_earn', "    for p, q, t0, t1, why, sw in earn_split.tick_windows(rows):\n        if why:\n            continue\n        secs = sum(sw.values())",
     "    for p, q, t0, t1, why, sw in earn_split.tick_windows(rows):\n        if why == 'relaunch':\n            continue\n        secs = sum((sw or {}).values())",
     'T6 w13_earn accepts windows earn_split rejects'),
    ('w13_earn', "        if hs > 0 and h >= floor and t0 is not None and t1 is not None:", "        if hs > 0 and t0 is not None and t1 is not None:",
     'T7 sim runs kept'),
    ('econsim', "    return min(1.0, max(0.0, float(h)) / float(H))", "    return float(h) / (float(H) + float(h))",
     'T8 f = h / (H + h) again (our hashrate counted twice)'),
    ('econsim', "    return min(1.0, max(0.0, float(h)) / float(H))", "    return max(0.0, float(h)) / float(H)", 'T8 the cap at 1 dropped'),
    ('time_to_coins', "    return f * H\n", "    return f * H / (1 - f)\n", 'T8 hs_from_rate still inverts h / (H + h)'),
]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:260]}")
    caught = 0
    for name, a, b, why in MUTANTS:
        src = SRC[name].read_text()
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(load((name, src.replace(a, b)))))
        except Exception as ex:                          # noqa: BLE001
            dead = True
            print(f'  (raised {type(ex).__name__}: {str(ex)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 statistics (GT-B147) KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
