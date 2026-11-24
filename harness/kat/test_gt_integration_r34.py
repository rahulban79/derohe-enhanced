#!/usr/bin/env python3
"""test_gt_integration_r34.py — KATs for the R34 integration layer (child rft D-GT-47, D-GT-56; GT-B66/B85): the
pieces that join the five workstreams. Offline: synthetic records plus the committed tree; never the node.

  I1  coherence_feeds.omv_fields: K1 = 100 x recurring fees / (days x R_day) of the NEWEST round, ours + external =
      value, counts [fees, external_payouts]; detectability / threshold = detect.windows / n_windows_needed; planted:
      a split that does not sum to the recurring fees -> no K1 block
  I2  the committed OMV record's K1 passes gt_coherence.k1_record_problems (WS1 OC1 reads it)
  I3  audit_verify_fields: V1 ok -> ok; V1 failed -> not ok; a failed positive control (drill_failures) -> not ok
  I4  auditor_identity_fields: an outside auditor counts in K4 only with weight > 0; V2 failed -> not ok, no K4
  I5  supply_lock_fields: K2 split, K3 = 100 x burned/daily emission with the external UPPER bound share;
      transfer_bound ok only with >= 1 epoch and every epoch within the bound
  I6  stale(): a committed field that differs from the derivation is reported; the committed tree has none
  I7  pool_audit (merged WS4 + WS5): the landed v4 lkb is cumulative (lkb > sum s x (ul - since) passes, below fails),
      an Unlock before ul fails
  I8  pool_v4.choose_S: the largest candidate with headroom x S <= the smallest supply-bound row; a tighter bound
      picks a smaller S; none fits -> None; the committed gt_pool_v4_S_*.json equals choose_S over this econsim
  I9  pool_v4.sizing_surplus: top-level surplus_atomic first, else r8.surplus_atomic of an OK R8 decision only
  I10 sizing.r8_plan: surplus_atomic = what tiers 1-3 leave (remainder + operator locks); a refused plan -> 0
  I11 econsim: the v4 lock_leverage rows are the Lock(T) commitments 2,000 / 8,000 / 32,000 / 128,000 (not the
      remaining-thresholds), and tier_max over the v4 table equals pool_v4.tier_f at the boundaries
  I12 gt_pool_close.r4_lock_allowed: mainnet -> refused; sim with only our tags -> allowed; an outside tag -> refused
  I13 gt_gate.g38: every part ok -> PASS; one part failing or raising -> FAIL naming it; no part -> FAIL; this tree PASS
  I14 gt_pool_cycle.install_args (v4, mainnet): --S-source must be the pool_v4 --choose-S record naming the same S; a
      record with another S, an unreadable one, or none is refused; sim and v3 need none
Each MUTATION below must make one KAT fail by ASSERTION; a mutant that crashes the KATs is INVALID (not caught).

  python3 -I harness/kat/test_gt_integration_r34.py     exit 0 all pass and every mutation caught · 1 otherwise
"""
import glob, importlib.util, json, os, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = {'cf': 'harness/gametheory/coherence_feeds.py', 'pa': 'harness/gametheory/pool_audit.py',
       'pv': 'harness/gametheory/pool_v4.py', 'sz': 'harness/gametheory/sizing.py', 'ec': 'harness/gametheory/econsim.py',
       'pc': 'playbooks/gt_pool_close.py', 'gc': 'harness/gametheory/gt_coherence.py', 'gg': 'harness/gametheory/gt_gate.py',
       'cy': 'playbooks/gt_pool_cycle.py'}
for d in ('harness/gametheory', 'playbooks', 'harness/kit', 'harness/intel'):
    if str(ROOT / d) not in sys.path:
        sys.path.insert(0, str(ROOT / d))
os.environ.setdefault('DERO_RECORD_OUTBOX', tempfile.mkdtemp(prefix='kat_gtint_box_'))   # never the live outbox


def load(key, text=None):
    p = ROOT / SRC[key]
    spec = importlib.util.spec_from_file_location(f'gtint_{key}', p)
    m = importlib.util.module_from_spec(spec)
    exec(compile(text if text is not None else p.read_text(), str(p), 'exec'), m.__dict__)
    return m


def mods(over=None):
    over = over or {}
    return {k: load(k, over.get(k)) for k in SRC}


def omv_rec():
    sp = {'outside': 900, 'ours': 50, 'external #1': 50}
    return {'rounds': {'R32a': {'fees_recurring': 10, 'split_recurring': {'ours': 10}, 'per_day': {'days': 1, 'R_day': 1000}},
                       'R34': {'fees_recurring': 1000, 'split_recurring': sp, 'blocks': 100, 'per_day': {'days': 0.5, 'R_day': 200000}}},
            'payout': {'omv_payout_total': 0}, 'detect': {'windows': 19, 'n_windows_needed': 1002}}


def i1(M):
    f = M['cf'].omv_fields(omv_rec())
    k = f['kpis']['K1']
    den = 0.5 * 200000
    bad = omv_rec()
    bad['rounds']['R34']['split_recurring']['ours'] = 49
    fb = M['cf'].omv_fields(bad)
    ok = (k['round'] == 'R34' and abs(k['value'] - round(100 * 1000 / den, 4)) < 1e-9 and abs(k['ours'] - round(100 * 50 / den, 4)) < 1e-9
          and abs(k['ours'] + k['external'] - k['value']) < 1e-9 and k['counts'] == ['fees', 'external_payouts']
          and f['detectability'] == 19 and f['threshold'] == 1002 and 'kpis' not in fb)
    return ok, k


def i2(M):
    rec = json.loads((ROOT / 'harness/runtime/gt_omv_mainnet.json').read_text())
    k = M['cf'].omv_fields(rec)['kpis']['K1']
    probs = M['gc'].k1_record_problems(k)
    return (not probs and k['value'] > 0 and k['external'] > k['ours']), (k['value'], probs)


def i3(M):
    cf = M['cf']
    good = cf.audit_verify_fields({'rounds': [1, 2]}, {'ok': True, 'why': 'x'})['ok']
    v1bad = cf.audit_verify_fields({'rounds': [1]}, {'ok': False, 'why': 'alarm'})['ok']
    drill = cf.audit_verify_fields({'rounds': [1], 'drill_failures': [0]}, {'ok': True, 'why': 'x'})['ok']
    return good is True and v1bad is False and drill is False, (good, v1bad, drill)


def i4(M):
    cf = M['cf']
    rec = {'summary': {'tags_ok': True}, 'rounds': [{'auditors': [
        {'role': 'auditor', 'ours': True, 'label': 'm2', 'weight': 0}, {'role': 'auditor', 'ours': True, 'label': 'm3', 'weight': 0},
        {'role': 'sponsor', 'ours': True, 'label': 'm1', 'weight': 0}, {'role': 'auditor', 'ours': False, 'label': 'x1', 'weight': 0},
        {'role': 'auditor', 'ours': False, 'label': 'x2', 'weight': 3.0}]}]}
    f = cf.auditor_identity_fields(rec, {'ok': True, 'why': 'x'})
    k = f['kpis']['K4']
    nb = cf.auditor_identity_fields(rec, {'ok': False, 'why': 'bad'})
    return (f['ok'] and k == dict(k, value=1, ours=2, external=1) and nb['ok'] is False and 'kpis' not in nb), (k, nb.get('ok'))


def i5(M):
    cf = M['cf']
    rec = {'K2': {'locked': 300, 'locked_ours': 200, 'locked_external': 100, 'locked_over_formula_supply': 1e-9},
           'K3': {'burned_held': 1000, 'burned_over_daily_emission': 0.002, 'daily_emission': 5e5},
           'contracts': [{'sides': {'burned_held': {'external_upper_bound': 250}}}, {'sides': {'burned_held': {'external_upper_bound': 0}}}]}
    f = cf.supply_lock_fields(rec, [{'ok': True, 'share_transfer': 0.1}, {'ok': True, 'share_transfer': 0.0}])
    k2, k3 = f['kpis']['K2'], f['kpis']['K3']
    one_bad = cf.supply_lock_fields(rec, [{'ok': True}, {'ok': False}])['transfer_bound']['ok']
    none = cf.supply_lock_fields(rec, [])['transfer_bound']['ok']
    ok = ((k2['value'], k2['ours'], k2['external']) == (300, 200, 100) and abs(k3['value'] - 0.2) < 1e-9
          and abs(k3['external'] - 0.05) < 1e-9 and abs(k3['ours'] + k3['external'] - k3['value']) < 1e-9
          and f['transfer_bound']['ok'] is True and one_bad is False and none is False)
    return ok, (k2, k3, one_bad, none)


def i6(M):
    cf = M['cf']
    with tempfile.TemporaryDirectory(prefix='kat_gtint_') as d:
        p = Path(d) / cf.REC['omv']
        p.parent.mkdir(parents=True)
        fields = cf.omv_fields(omv_rec())
        p.write_text(json.dumps(dict(omv_rec(), **fields)))
        clean = cf.stale(d, {'omv': (fields, [])})
        tam = dict(omv_rec(), **fields)
        tam['kpis'] = {'K1': dict(fields['kpis']['K1'], value=95.0)}
        p.write_text(json.dumps(tam))
        caught = cf.stale(d, {'omv': (fields, [])})
    tree = cf.stale(ROOT)
    return (not clean and bool(caught) and not tree), (clean, caught, tree)


def i7(M):
    pa = M['pa']
    t = '11' * 8
    v = {f's_{t}': 500, f'since_{t}': 100, f'ul_{t}': 5100, 'stk': 500, 'lkb': 500 * 5000}
    eq = pa.v4_lock_identities(v)[0]
    cum = pa.v4_lock_identities(dict(v, lkb=500 * 5000 + 7000))[0]        # an earlier lock's commitment stays in lkb
    low = pa.v4_lock_identities(dict(v, lkb=500 * 5000 - 1))[0]
    early = pa.v4_lock_identities(v, [(t, 5000, 5100)])[0]
    late = pa.v4_lock_identities(v, [(t, 5100, 5100)])[0]
    return (not eq and not cum and any('lkb' in x for x in low) and any('before ul 5100' in x for x in early) and not late), (low, early)


def i8(M):
    pv = M['pv']
    lev = {'rows': [{'table': 'v4', 'S': S, 'commit_blocks': 2000, 'commit_days': 0.4, 'lock_dero_days': 1, 'transfer_atomic': 9,
                     'lock_dero_days_per_dero': 1} for S in (25000, 100000, 500000)] + [{'table': 'T1', 'S': 9 * 10 ** 9}]}
    a = pv.choose_S(lev, {'rows': [{'max_locked_atomic': 10 ** 9}, {'max_locked_atomic': 60_000_000}]})['S']
    b = pv.choose_S(lev, {'rows': [{'max_locked_atomic': 20_000_000}]})['S']
    c = pv.choose_S(lev, {'rows': [{'max_locked_atomic': 10}]})['S']
    E = M['ec']
    want = pv.choose_S(E.lock_leverage(tables={'v4': E.LOCK_TIERS['v4']}), E.lock_supply_bound())
    fs = sorted(glob.glob(str(ROOT / 'harness/runtime/gt_pool_v4_S_*.json')))
    com = json.loads(Path(fs[-1]).read_text()) if fs else {}
    ok = (a, b, c) == (500000, 100000, None) and com.get('S') == want['S'] and com.get('candidates') == want['candidates']
    return ok, (a, b, c, com.get('S'), want['S'])


def i9(M):
    pv = M['pv']
    top = pv.sizing_surplus({'surplus_atomic': 7, 'r8': {'ok': True, 'surplus_atomic': 9}}, 'm1')
    r8 = pv.sizing_surplus({'r8': {'ok': True, 'surplus_atomic': 9}}, 'm1')
    refused = pv.sizing_surplus({'r8': {'ok': False, 'surplus_atomic': 9}}, 'm1')
    return (top, r8, refused) == (7, 9, None), (top, r8, refused)


def i10(M):
    sz = M['sz']
    split = {'tips': 1000, 'pool_fund': 1000, 'prize_fund': 0}
    ok = sz.r8_plan(100000, 40, 100, split, locks=500)
    bad = sz.r8_plan(3000, 40, 100, split)
    return (ok['ok'] and ok['surplus_atomic'] == ok['remainder'] + ok['tiers']['4_operator_locks'] and ok['surplus_atomic'] > 0
            and bad['ok'] is False and bad.get('surplus_atomic') == 0), (ok.get('surplus_atomic'), bad.get('surplus_atomic'))


def i11(M):
    E, pv = M['ec'], M['pv']
    rows = [r for r in E.lock_leverage()['rows'] if r['table'] == 'v4']
    commits = sorted({r['commit_blocks'] for r in rows})
    tf = all(E.tier_max(r, E.LOCK_TIERS['v4']) == pv.tier_f(10 ** 6 + r, 10 ** 6) for r in (0, 1, 2000, 2001, 8000, 8001, 32000, 32001, 128000))
    return commits == [2000, 8000, 32000, 128000] and len(rows) == 20 and tf, (commits, len(rows), tf)


def i12(M):
    f = M['pc'].r4_lock_allowed
    ours = ['aa' * 8, 'bb' * 8]
    sv = {f'tag_{t}': 'k' for t in ours}
    a = f('mainnet', sv, ours)
    b = f('sim', sv, ours)
    c = f('sim', dict(sv, **{'tag_' + 'cc' * 8: 'k'}), ours)
    return (a, b, c) == (False, True, False), (a, b, c)


def i13(M):
    g = M['gg'].g38
    good = {'a': lambda: (True, 'x'), 'b': lambda: (True, 'y')}
    one = dict(good, c=lambda: (False, 'bad'))
    def boom():
        raise ValueError('no record')
    rz = dict(good, d=boom)
    r = [g(parts=good), g(parts=one), g(parts=rz), g(parts={'z': lambda: ('yes', 'truthy')})]
    tree = g(ROOT)
    # R34 GT-B102: the W1 interim rule (accept a FAIL on exactly V5 while the newest cycle_audit had chain_agree False)
    # is reverted: the two-node mainnet rounds 6 and 7 (gt_cycle_audit_mainnet_20261122T213401 / T220227, chain_agree
    # True, nodes_distinct 2) made V5 PASS, so the tree must PASS outright again
    ok = (r[0][0] is True and r[1][0] is False and 'c FAIL' in r[1][1] and r[2][0] is False and 'could not run' in r[2][1]
          and r[3][0] is False and tree[0] is True)
    return ok, ([x[0] for x in r], tree[1][:200])


def i14(M):
    f = M['cy'].install_args
    fs = sorted(glob.glob(str(ROOT / 'harness/runtime/gt_pool_v4_S_*.json')))
    S = json.loads(Path(fs[-1]).read_text())['S'] if fs else None

    def refused(*a):
        try:
            f(*a)
        except ValueError:
            return True
        return False
    ok = (f(3, None, None, 'mainnet') == [] and len(f(4, 100000, None, 'sim')) == 1 and S is not None
          and len(f(4, S, fs[-1], 'mainnet')) == 1 and refused(4, S, None, 'mainnet') and refused(4, S + 1, fs[-1], 'mainnet')
          and refused(4, S, str(ROOT / 'harness/runtime/no_such_S.json'), 'mainnet'))
    return ok, S


KATS = [('I1', i1), ('I2', i2), ('I3', i3), ('I4', i4), ('I5', i5), ('I6', i6), ('I7', i7), ('I8', i8), ('I9', i9),
        ('I10', i10), ('I11', i11), ('I12', i12), ('I13', i13), ('I14', i14)]
MUTANTS = [
    ('cf', "        if den > 0 and sum(sp.values()) == x.get('fees_recurring'):", "        if den > 0:", 'K1 from a split that does not sum'),
    ('cf', "            ours = 100 * sp.get('ours', 0) / den", "            ours = 0.0", 'K1 ours side dropped'),
    ('cf', "and gate_v1.get('ok') is True and not rec.get('drill_failures'))", "and gate_v1.get('ok') is True)", 'a failed drill proves R6'),
    ('cf', "            elif isnum(a.get('weight')) and a['weight'] > 0:", "            else:", 'a weightless outside auditor counts in K4'),
    ('cf', "    ok = bool(gate_v2 and gate_v2.get('ok') is True and", "    ok = bool(True or", 'a failed V2 proves R7'),
    ('cf', "    out['transfer_bound'] = {'ok': bool(rows) and all(r.get('ok') for r in rows),", "    out['transfer_bound'] = {'ok': True,", 'transfer bound not checked'),
    ('cf', "        x = round(v * ext_ub / bh, 4)", "        x = 0.0", 'K3 external upper bound dropped'),
    ('cf', "            if json.dumps(rec.get(k), sort_keys=True) != json.dumps(v, sort_keys=True):", "            if False:", 'stale fields pass'),
    ('pa', "    if lkb < lower:", "    if False:", 'v4 lkb below the committed sum passes'),
    ('pa', "        if int(h) < int(ul):", "        if False:", 'an Unlock before ul passes'),
    ('pv', "    ok = [S for S in cands if floor is not None and headroom * S <= floor]", "    ok = cands", 'S ignores the supply bound'),
    ('pv', "    if v is None and r8.get('ok') is True:", "    if v is None:", 'a refused R8 plan opens the R4 gate'),
    ('sz', "    surplus = (lock + rem) if refused is None else 0", "    surplus = int(budget)", 'the surplus is the whole budget'),
    ('ec', "        for blocks in (LOCK_COMMITS.get(name) or [t for t, _b in tiers]):", "        for blocks in [t for t, _b in tiers]:", 'v4 leverage over thresholds'),
    ('pc', "    if network == 'mainnet':\n        return False\n    import importlib.util as _iu", "    import importlib.util as _iu", 'a mainnet sim-setup Lock'),
    ('pc', "    return not PV.external_registered(sv, our_tags)", "    return True", 'an outside tag does not close the Lock'),
    ('gg', "    ok = bool(res) and all(o for o, _ in res.values())", "    ok = True", 'G38 passes with a failing part'),
    ('gg', "        res[name] = (ok is True, det)", "        res[name] = (bool(ok), det)", 'G38 takes a truthy non-True as a pass'),
    ('cy', "        if rec.get('S') != S or 'lock_leverage' not in str(rec.get('source', '')):", "        if False:", 'a v4 mainnet S not bound to its record'),
]


def run(M):
    out = []
    for k, fn in KATS:
        ok, det = fn(M)
        out.append((k, bool(ok), det))
    return out


def main():
    res = run(mods())
    for k, ok, det in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(det)[:240]}")
    proved = 0
    if all(ok for _, ok, _ in res):
        texts = {k: (ROOT / p).read_text() for k, p in SRC.items()}
        for key, old, new, why in MUTANTS:
            if texts[key].count(old) != 1:
                print(f'  INVALID   {why}: anchor occurs {texts[key].count(old)} times in {SRC[key]}')
                continue
            try:
                r = run(mods({key: texts[key].replace(old, new, 1)}))
            except Exception as e:  # noqa: BLE001 — a crash is not a catch
                print(f'  INVALID   {why} (mutant crashed: {type(e).__name__}: {e})')
                continue
            failed = [k for k, ok, _ in r if not ok]
            proved += bool(failed)
            print(f"  {'proved ' if failed else 'SURVIVED'}  {why}  {failed}")
    else:
        print('mutations not run (a KAT failed)')
    ok = all(o for _, o, _ in res) and proved == len(MUTANTS)
    print(f'r34 integration KATs: {sum(o for _, o, _ in res)}/{len(res)} ok · mutations proved {proved}/{len(MUTANTS)}')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
