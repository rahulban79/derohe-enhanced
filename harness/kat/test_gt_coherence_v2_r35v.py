#!/usr/bin/env python3
"""test_gt_coherence_v2_r35v.py — KAT: R35 coherence v2 (child rft GT-B143 / R35-GT18 and GT-B145 code / R35-GT20).
Offline: synthetic records in a temp tree; the modules under test are the tree's gt_coherence.py, gt_gate.py,
coherence_feeds.py and supply_lock.py (loaded by path; a planted mutation replaces one exact source string).

  K1  a tension that holds with ZERO exercised instances is VACUOUS (R4 with 0 external members; transfer bound with 0
      share transfers), counted apart from PROVEN; the summary verdict is PENDING, never PASS
  K2  with >= 1 instance each the same tensions are PROVEN and the verdict is PASS
  K3  OC9 (R6): verifier_nodes_distinct < 2 FAILS; 2 distinct with 0 VERIFIED rounds is VACUOUS; no record is PENDING
  K4  OC10 (R7): the negative control (independent signers must not cluster) and the positive control (twins must)
      both run on audit_cluster.score; a detector that clusters everything or nothing fails; a record of an older pool
      generation is PENDING; all auditor weights 0 -> O6-O8 VACUOUS
  K5  attainment: MET / PARTIAL / UNMET / BLOCKED-ON-USER per objective; UNMET >= 2 rounds without a D-GT row naming it
      is an attainment problem, with a D-GT row it is not; rounds_open counts from the objective's round
  K6  K3 baseline: ONE day length (econsim.BLOCKS_PER_DAY, measured 4,653.2), never 86400 / BLOCK_TIME; the K2 / K3
      notes name the pool generation gt_status reads (v4), not a fixed 'v3'
  K7  K3.rate: UNMEASURED with its span below one day of blocks, the exact per-day change over >= one day
  K8  a frozen round-start baseline wins over the live one (frozen True, trend = value - baseline); a second freeze of
      the same round is refused
  K9  supply_lock.kpis: a 41-block window gives burn_rate_per_day None and states the window; >= one day gives the rate
  K10 coherence_feeds.supply_lock_fields: transfer_bound.exercised = epochs with share_transfer > 0
  K11 gt_gate.g37_status: a VACUOUS tension keeps G37 at PENDING (the detail names it)
  K12 the tree: R6 / R7 have checks, every tension has a state, the structure is sound
  K13 O4 attainment counts OC9's exercised rounds only while OC9 PASSES (a failed re-check attains 0 -> UNMET)
  python3 -I harness/kat/test_gt_coherence_v2_r35v.py      exit 0 all pass and every planted defect caught · 1 otherwise
"""
import importlib.util, json, shutil, sys, tempfile, types, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
GT = ROOT / 'harness/gametheory'
FILES = {'co': GT / 'gt_coherence.py', 'gg': GT / 'gt_gate.py', 'cf': GT / 'coherence_feeds.py', 'sl': GT / 'supply_lock.py'}
TMP = Path(tempfile.mkdtemp(prefix='kat_coh2_'))
POOL = ROOT / 'gametheory/contracts/r34/gt_pool_v4.bas'
GOOD_PB = "def run(w):\n    if r4_lock_allowed(w):\n        w.call('Lock')\n"


def load(key, srcs):
    for sub in ('harness/gametheory', 'harness/kit', 'playbooks'):
        if str(ROOT / sub) not in sys.path:
            sys.path.insert(0, str(ROOT / sub))
    p = FILES[key]
    m = types.ModuleType(f'kcoh2_{key}_{uuid.uuid4().hex[:6]}')
    m.__file__ = str(p)
    exec(compile(srcs[key], str(p), 'exec'), m.__dict__)
    return m


def tree(rft_rows=''):
    """an empty temp tree (no round registry, no baselines) with an optional child rft decision log."""
    t = TMP / uuid.uuid4().hex[:6]
    (t / 'harness/runtime').mkdir(parents=True)
    (t / 'artifacts').mkdir(parents=True)
    (t / 'artifacts/dero-game-theory-rft.md').write_text('# rft\n' + rft_rows)
    return t


def recs(ext_members=1, transfers=1, verified=1, distinct=2, weight=1.0, pool_v=4, ai_v=4, stake=5):
    k = lambda v, o, x, u: {'value': v, 'ours': o, 'external': x, 'unit': u}
    r = {'omv': {'kpis': {'K1': dict(k(0.27, 0.27, 0.0, '%'), counts=['fees', 'external_payouts'])}, 'detectability': 1.0, 'threshold': 2.0},
         'audit_verify': {'ok': True, 'verifier_nodes_distinct': distinct, 'verifier_chain_agree': True, 'summary': {'VERIFIED': verified}},
         'auditor_identity': {'ok': True, 'pool_version': ai_v, 'kpis': {'K4': k(0, 4, 0, 'identities')},
                              'rounds': [{'auditors': [{'role': 'auditor', 'ours': True, 'weight': weight}]}]},
         'supply_lock': {'height': 10000, 'K3': {'burned_held': 5000}, 'transfer_bound': {'ok': True, 'exercised': transfers},
                         'kpis': {'K2': k(0, 0, 0, 'atomic'), 'K3': k(0.0278, 0.0278, 0, '%')}},
         'status': {'height': 10000, 'contracts': {'pool': {'version': pool_v, 'params': {'cap': 30}, 'stakes': [{'stake': stake}],
                                                            'decomposition': {'locked_stakes': 0, 'burned': 41000}}}},
         'external': None, 'reward': {'reward_at': {'7504640': 30750}, 'constants': {'BLOCK_TIME': 18}},
         'pool': {'tags': {'m1': 'aa' * 8}, 'audit': {'credits': {'aa' * 8: 6}},
                  'r4': {'ok': True, 'operator_stake_atomic': 0, 'external_credited_members': ext_members}},
         'pool_rel': 'harness/runtime/gt_pool_mainnet_x.json'}
    return r


def ev(m, root, R, score=None, rnd='r35'):
    gates = [{'check': '[lock_transfer_bound] a lock reward stays within real inflow', 'ok': True}]
    real = score or _real_score()
    return m.evaluate(root, {'records': R, 'texts': {'t': 'Locks hold circulating supply.'}, 'pool_bas': {'v4': POOL.read_text()},
                             'playbooks': {'p': GOOD_PB}, 'econsim': gates, 'cluster_score': real, 'round': rnd})


_SCORE = []


def _real_score():
    if not _SCORE:
        spec = importlib.util.spec_from_file_location('kcoh2_cluster', GT / 'audit_cluster.py')
        c = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(c)
        _SCORE.append(c.score)
    return _SCORE[0]


def k1(M):
    m = M['co']
    e = ev(m, tree(), recs(ext_members=0, transfers=0))
    st = {p: x.get('state') for p, x in e['pairs'].items() if x['v'] == 'T'}
    ok = (st['O3-O6'] == 'VACUOUS' and st['O6-O9'] == 'VACUOUS' and st['O7-O9'] == 'VACUOUS'
          and e['pairs']['O3-O6']['holds'] is True and e['summary']['tensions_vacuous'] == 3
          and e['summary']['verdict'] == 'PENDING' and 'O7-O9' in e['summary']['vacuous']
          and e['summary']['tensions_proven'] == sum(1 for v in st.values() if v == 'PROVEN'))
    return ok, (st, e['summary']['verdict'], e['summary']['tensions_proven'])


def k2(M):
    e = ev(M['co'], tree(), recs())
    st = {p: x.get('state') for p, x in e['pairs'].items() if x['v'] == 'T'}
    ok = all(v == 'PROVEN' for v in st.values()) and e['summary']['verdict'] == 'PASS' and e['summary']['tensions_vacuous'] == 0
    return ok, (st, e['summary'])


def k3(M):
    m = M['co']
    one = m.oc9({'ok': True, 'verifier_nodes_distinct': 1, 'summary': {'VERIFIED': 3}})
    e0 = ev(m, tree(), recs(verified=0))
    none_ = m.oc9(None)
    ok = (one['ok'] is False and e0['checks']['OC9']['ok'] is True and e0['checks']['OC9']['exercised'] == 0
          and e0['pairs']['O4-O8']['state'] == 'VACUOUS' and none_['ok'] is None)
    return ok, (one, e0['pairs']['O4-O8'].get('state'), none_)


def k4(M):
    m = M['co']
    neg, pos = m.cluster_controls(_real_score())
    every = lambda rounds: {'clusters': [{'members': sorted({w for r in rounds for w in r['enter']})}]}
    nothing = lambda rounds: {'clusters': []}
    a = m.oc10({'ok': True, 'pool_version': 4}, {'contracts': {'pool': {'version': 4}}}, every)
    b = m.oc10({'ok': True, 'pool_version': 4}, {'contracts': {'pool': {'version': 4}}}, nothing)
    c = m.oc10({'ok': True, 'pool_version': 3}, {'contracts': {'pool': {'version': 4}}}, _real_score())
    e = ev(m, tree(), recs(weight=0.0))
    ok = (neg and pos and a['ok'] is False and any('negative control' in x for x in a['problems'])
          and b['ok'] is False and any('positive control' in x for x in b['problems'])
          and c['ok'] is None and 'pool v3' in (c['pending'] or '') and e['pairs']['O6-O8']['state'] == 'VACUOUS')
    return ok, (neg, pos, a['problems'], b['problems'], c['pending'], e['pairs']['O6-O8'].get('state'))


def k5(M):
    m = M['co']
    t = tree('| D-GT-99 | 2026-11-25 | O4 is decided here | x | y | z |\n| D-GT-98 | 2026-11-25 | O2 waits for outsiders | x | y | z |\n')
    e = ev(m, t, recs(ext_members=0, transfers=0, verified=0, stake=0), rnd='r35')
    att = e['attainment']
    probs = m.attainment_problems(att)
    # O4 UNMET (0 VERIFIED rounds) since R32a: 4 rounds open (R32a..R35) but named by D-GT-99 -> no problem; without the
    # row it is one; O9 / O6 / O1 / O8 have nothing exercised and wait for a user decision -> BLOCKED-ON-USER
    att2 = json.loads(json.dumps(att))
    att2['O4']['decided_by'] = []
    probs2 = m.attainment_problems(att2)
    ok = (att['O4']['status'] == 'UNMET' and att['O4']['rounds_open'] == 4 and att['O4']['decided_by'] == ['D-GT-99']
          and all(att[o]['status'] == 'BLOCKED-ON-USER' for o in ('O1', 'O6', 'O8', 'O9'))
          and att['O7']['status'] == 'MET' and att['O7']['rounds_open'] == 0 and att['O5']['status'] == 'MET'
          and att['O3']['status'] == 'UNMEASURED' and not probs and any(x.startswith('O4 UNMET') for x in probs2))
    return ok, ({o: (a['status'], a['rounds_open'], a['decided_by']) for o, a in att.items()}, probs, probs2)


def k6(M):
    m = M['co']
    e = ev(m, tree(), recs())
    b = e['kpis']['K3']['baseline']
    k2n = e['kpis']['K2']['baseline']['note']
    ok = (b['blocks_per_day'] == 4653.2 and b['day_emission_atomic'] == round(30750 * 4653.2, 1)
          and b['value'] == round(100 * 41000 / round(30750 * 4653.2, 1), 4) and 'v4 pool' in b['note'] and 'v4 pool' in k2n
          and 'v3' not in b['note'] and 'v3' not in k2n and 'stock' in e['kpis']['K3']['name'])
    return ok, (b.get('blocks_per_day'), b.get('day_emission_atomic'), b.get('note'), k2n)


def k7(M):
    m = M['co']
    short = m.k3_rate({'height': 1041, 'K3': {'burned_held': 900}}, {'height': 1000, 'burned_held_atomic': 400}, 4653.2)
    day = m.k3_rate({'height': 1000 + 9306, 'K3': {'burned_held': 2400}}, {'height': 1000, 'burned_held_atomic': 400}, 4653.2)
    ok = (short['per_day'] == m.UNM and short['window_blocks'] == 41 and 'one day' in short['why']
          and day['per_day'] == 1000.0 and day['window_blocks'] == 9306 and day['from_height'] == 1000)
    return ok, (short, day)


def k8(M):
    m = M['co']
    t = tree()
    (t / 'harness/kit').mkdir(parents=True)
    shutil.copy(ROOT / 'harness/kit/roundtracks.py', t / 'harness/kit/roundtracks.py')
    (t / 'harness/round.json').write_text(json.dumps({'current': 'r35', 'rounds': [{'id': 'r35'}]}))
    R = recs()
    for k_, v in R.items():
        if k_ in m.REC and v is not None:
            (t / m.REC[k_]).write_text(json.dumps(v))
    e0 = ev(m, t, recs())
    ok1, why1 = m.freeze_baselines(e0, t)
    ok2, why2 = m.freeze_baselines(e0, t)
    R2 = recs()
    R2['supply_lock']['kpis']['K3'] = {'value': 0.05, 'ours': 0.05, 'external': 0, 'unit': '%'}
    R2['status']['contracts']['pool']['decomposition']['burned'] = 99999
    e1 = ev(m, t, R2)
    b = e1['kpis']['K3']['baseline']
    ok = (ok1 and not ok2 and 'already frozen' in why2 and b['frozen'] is True and b['burned_to_date_atomic'] == 41000
          and e1['kpis']['K3']['trend'] == round(0.05 - b['value'], 4) and e0['kpis']['K3']['baseline']['frozen'] is False)
    return ok, (why1, why2, b.get('frozen'), b.get('burned_to_date_atomic'), e1['kpis']['K3'].get('trend'))


def k9(M):
    s = M['sl']
    E = types.SimpleNamespace(BLOCKS_PER_DAY=4653.2)
    calc = lambda h: 1000000 + 30750 * h
    rows = [{'classes': {'locked': 0, 'burned_held': 900, 'temporary': 0}, 'sides': {'locked': {'ours': 0}},
             'lock': {'lock_dero_blocks_elapsed': 0, 'committed_remaining_dero_blocks': 0}}]
    _, _, a, _ = s.kpis(rows, 1041, calc, E, prev={'height': 1000, 'totals': {'burned_held': 400}})
    _, _, b, _ = s.kpis(rows, 1000 + 9306, calc, E, prev={'height': 1000, 'totals': {'burned_held': 400}})
    ok = (a['burn_rate_per_day'] is None and a['burn_rate_window_blocks'] == 41 and a['since_height'] == 1000
          and b['burn_rate_per_day'] == 250.0 and b['burn_rate_window_blocks'] == 9306)
    return ok, (a.get('burn_rate_per_day'), a.get('burn_rate_window_blocks'), b.get('burn_rate_per_day'))


def k10(M):
    f = M['cf'].supply_lock_fields
    out = f({}, [{'ok': True, 'share_transfer': 0}, {'ok': True, 'share_transfer': 0.05}, {'ok': True, 'share_transfer': 0}])
    z = f({}, [{'ok': True, 'share_transfer': 0}])
    return out['transfer_bound']['exercised'] == 1 and z['transfer_bound']['exercised'] == 0, (out['transfer_bound'], z['transfer_bound'])


def k11(M, srcs):
    t = tree()
    (t / 'harness/gametheory').mkdir(parents=True)
    (t / 'harness/gametheory/gt_coherence.py').write_text(srcs['co'])
    (t / 'harness/kit').mkdir(parents=True)
    shutil.copy(ROOT / 'harness/kit/roundtracks.py', t / 'harness/kit/roundtracks.py')
    (t / 'harness/round.json').write_text(json.dumps({'current': 'r35', 'rounds': [{'id': 'r35'}]}))
    m = M['co']
    e = ev(m, t, recs(ext_members=0))
    (t / m.OBJ_REL).write_text(m.dumps(m.record(e, t)))
    st, det = M['gg'].g37_status(t, kat=0, ev=e)
    e2 = ev(m, t, recs())
    (t / m.OBJ_REL).write_text(m.dumps(m.record(e2, t)))
    st2, det2 = M['gg'].g37_status(t, kat=0, ev=e2)
    return st == 'PENDING' and 'VACUOUS' in det and st2 == 'PASS', (st, det[-160:], st2, det2[-120:])


def k13(M):
    """verifier fix: O4 is not MET by VERIFIED rounds of a re-check that FAILS (OC9 ok false)."""
    m = M['co']
    R = recs(verified=3)
    R['audit_verify']['verifier_chain_agree'] = False
    e = ev(m, tree(), R)
    good = ev(m, tree(), recs(verified=3))
    ok = (e['checks']['OC9']['ok'] is False and e['attainment']['O4']['status'] == 'UNMET' and e['attainment']['O4']['value'] == 0
          and good['attainment']['O4']['status'] == 'MET')
    return ok, (e['checks']['OC9'], e['attainment']['O4'], good['attainment']['O4']['status'])


def k12(M):
    m = M['co']
    e = m.evaluate(ROOT)
    states = {x.get('state') for x in e['pairs'].values() if x['v'] == 'T'}
    ok = (e['rules']['R6']['checks'] == ['OC9'] and e['rules']['R7']['checks'] == ['OC10'] and not m.structure_problems(e)
          and states <= {'PROVEN', 'VACUOUS', 'FAILED', 'UNMEASURED'} and None not in states and 'attainment' in e
          and set(e['attainment']) == set(m.OBJECTIVES))
    return ok, (states, e['summary']['verdict'])


def kats(srcs):
    M = {k: load(k, srcs) for k in FILES}
    out = []
    for name, fn in (('K1', k1), ('K2', k2), ('K3', k3), ('K4', k4), ('K5', k5), ('K6', k6), ('K7', k7), ('K8', k8),
                     ('K9', k9), ('K10', k10), ('K12', k12), ('K13', k13)):
        try:
            ok, d = fn(M)
        except Exception as x:  # noqa: BLE001 — a KAT that raises fails
            ok, d = False, f'raised {type(x).__name__}: {x}'
        out.append((name, ok, d))
    try:
        ok, d = k11(M, srcs)
    except Exception as x:  # noqa: BLE001
        ok, d = False, f'raised {type(x).__name__}: {x}'
    out.append(('K11', ok, d))
    return out


MUTANTS = [
    ('co', "    return c.get('exercised', UNM) if c['ok'] is True else 0\n", "    return c.get('exercised', UNM)\n",
     'O4 MET by the VERIFIED rounds of a FAILED re-check'),
    ('co', "x['exercised'] != UNM and x['exercised'] <= 0]", "x['exercised'] != UNM and False]", 'VACUOUS dropped: a 0-instance proof counts as PROVEN'),
    ('co', "        return int(v) if isnum(v) else UNM\n", "        return 1\n", 'R4 instances read as 1 whatever the record says'),
    ('co', "    if isnum(tb.get('exercised')):\n        return int(tb['exercised'])\n", "    if isnum(tb.get('exercised')):\n        return 1\n",
     'transfer-bound instances read as 1'),
    ('co', "('PENDING' if pending or vac_l else 'PASS')", "('PENDING' if pending else 'PASS')", 'a VACUOUS map reported PASS'),
    ('co', "    if not isnum(d) or d < 2:\n", "    if not isnum(d) or d < 1:\n", 'OC9 accepts one verifier node'),
    ('co', "        if not neg:\n", "        if False:\n", 'OC10 negative control dropped'),
    ('co', "        if not pos:\n", "        if False:\n", 'OC10 positive control dropped'),
    ('co', "    if isnum(live) and pv != live:\n", "    if False:\n", 'OC10 reads any pool generation'),
    ('co', "if a['status'] == 'UNMET' and a['rounds_open'] >= 2 and not a['decided_by']]", "if a['status'] == 'UNMET' and a['rounds_open'] >= 9]",
     'attainment gate blind to old UNMET objectives'),
    ('co', "            st = 'BLOCKED-ON-USER' if blocked else 'UNMET'\n", "            st = 'BLOCKED-ON-USER'\n", 'every unmet objective excused as blocked'),
    ('co', "    bpd = blocks_per_day(root)                         # R35 GT-B145", "    bpd = 4800                                         # R35 GT-B145",
     'the mixed denominator back (nominal 86400 / 18 blocks a day)'),
    ('co', "'note': f'burned to date in the {gen} pool", "'note': f'burned to date in the v3 pool", "the 'v3 pool' note back"),
    ('co', "    if w < bpd:\n", "    if w < 1:\n", 'K3.rate over a sub-day window'),
    ('co', "        if isinstance(fz.get(k), dict) and isinstance(fz[k].get('baseline'), dict):\n", "        if False:\n",
     'the frozen baseline ignored (recomputed every regen)'),
    ('co', "    if rnd in (b.get('rounds') or {}):\n", "    if False:\n", 'a frozen round re-frozen'),
    ('gg', "    if vac:\n        soft.append", "    if False:\n        soft.append", 'G37 PASSES a VACUOUS tension'),
    ('sl', "        if w >= econsim.BLOCKS_PER_DAY:\n", "        if w >= 1:\n", 'supply_lock rate over the 41-block window'),
    ('cf', "'exercised': sum(1 for r in rows if (r.get('share_transfer') or 0) > 0),", "'exercised': len(rows),",
     'feeds count every audited epoch as exercised'),
]


def main():
    srcs = {k: p.read_text() for k, p in FILES.items()}
    res = kats(srcs)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:220]}")
    caught = 0
    for key, a, b, why in MUTANTS:
        if srcs[key].count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({key}): {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(dict(srcs, **{key: srcs[key].replace(a, b)})))
        except Exception as e:  # noqa: BLE001
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    shutil.rmtree(TMP, ignore_errors=True)
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r35 coherence v2 (VACUOUS / OC9 / OC10 / attainment / K3) KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · '
          f'planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
