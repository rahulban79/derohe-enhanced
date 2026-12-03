#!/usr/bin/env python3
"""test_gt_feeders_r36.py — KAT: the R36 GT-B144 step-G feeder tooling is falsifiable (offline: fakes, temp GT_HOME).

  F1  gt_watch.check_record refuses an off-vocabulary decision ('ambiguous', the committed 2026-11-20 record) and a
      record without its two-node read point; a sound record passes; check() alone stays the challenge-rule check
      (harness/kit/omvgate.py OMV2 reads it)
  F2  gt_watch.combine over two generations: v3 rows keep 'c<i>' (gt_omv b60 names them so), v4 rows become 'v4:c<i>',
      every row names its attest, coverage per generation; two rows with one claim name are refused by check()
  F3  retired_audit: mark_superseded keeps only the newest run's generation 'live' per key (older ones 'superseded',
      superseded_by named), a superseded contract holding DERO is no gate problem, the counts in live() add up, and
      current_files covers r35/ (the live gt_audit v3.5) but not the frozen r33/ copies
  F4  pool_census: pool_generations lists every mainnet run state's pool oldest first (a SCID once); generations_record
      puts the newest INSTALLED generation at the top level, lists an unreadable one, and holds no 64-hex id
  F5  gt_pipeline FEEDER_TAIL refreshes every STALE-able feed gt_fresh names for the live reads (watch, retired, omv,
      pool_census) plus k5b and h9, ends with gt_gate --gfresh, and no argv carries a sending flag; st_refresh is a plan
      without --refresh-live and runs every read in order with it (a failing read is recorded, the rest still run)
Planted defects: the vocabulary rule dropped, the nodes rule dropped, v4 claims not renamed, superseded never marked,
the oldest generation kept live, a superseded holding counted as retired, the r35/ directory skipped, the census top
level taken from the oldest generation, a sending flag in the tail, the tail stopping at the first failure.
  python3 -I harness/kat/test_gt_feeders_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import copy, importlib.util, json, os, sys, tempfile, types, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
TMP = Path(tempfile.mkdtemp(prefix='kat_feed_'))
os.environ.update(GT_HOME=str(TMP / 'home'), DERO_RECORD_OUTBOX=str(TMP / 'box'))
FILES = {'watch': ROOT / 'playbooks/gt_watch.py', 'retired': ROOT / 'harness/gametheory/retired_audit.py',
         'census': ROOT / 'harness/gametheory/pool_census.py', 'pipe': ROOT / 'harness/gametheory/gt_pipeline.py'}
for sub in ('playbooks', 'harness/gametheory'):
    if str(ROOT / sub) not in sys.path:
        sys.path.insert(0, str(ROOT / sub))


def load(name, src=None):
    f = FILES[name]
    spec = importlib.util.spec_from_file_location(f'kfd_{name}_{uuid.uuid4().hex[:6]}', f)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(f)
    exec(compile(src if src is not None else f.read_text(), str(f), 'exec'), m.__dict__)
    return m


def mods(over=None):
    return {n: load(n, (over or {}).get(n)) for n in FILES}


def f1(m):
    W = m['watch']
    # R36: the committed 2026-11-20 record (git 572b31a2), pinned as a fixture: the live record is rewritten by every read
    old = json.loads((ROOT / 'harness/kat/fixtures/gt_watch_mainnet_20261120.json').read_text())
    good = {'rows': [{'claim': 'c3', 'decision': 'final-band', 'action': 'none'}], 'coverage': 1.0, 'nodes': {'match': True}, 'every': 50}
    nonodes = {k: v for k, v in good.items() if k != 'nodes'}
    bad_old = W.check_record(old)
    ok = (any('ambiguous' in x for x in bad_old) and any('nodes' in x for x in bad_old) and not W.check_record(good)
          and any('nodes' in x for x in W.check_record(nonodes)) and not W.check(old))
    return ok, bad_old


def f2(m):
    W = m['watch']
    g3 = {'scid12': 'a' * 12, 'ver': None, 'run': 'r3', 'rows': [{'claim': 'c3', 'decision': 'final-band'}, {'claim': 'c4', 'decision': 'ok'}],
          'nodes': {'match': True}, 'alerts': []}
    g4 = {'scid12': 'b' * 12, 'ver': 4, 'run': 'r4', 'rows': [{'claim': 'c3', 'decision': 'over-claim'}], 'nodes': {'match': True},
          'alerts': [{'claim': '*', 'kind': 'node-unreadable'}]}
    rows, att, nodes, by, al = W.combine([g3, g4])
    names = [r['claim'] for r in rows]
    rec = {'rows': rows, 'coverage': W.coverage(rows), 'nodes': nodes, 'alerts': al, 'every': 50}
    dup = copy.deepcopy(rec)
    dup['rows'][2]['claim'] = 'c3'
    ok = (names == ['c3', 'c4', 'v4:c3'] and [r['attest'] for r in rows] == ['a' * 12, 'a' * 12, 'b' * 12]
          and [a['outside_claims'] for a in att] == [2, 1] and al[0]['attest'] == 'b' * 12 and len(by) == 2
          and not W.check(rec) and any('same claim' in x for x in W.check(dup)))
    return ok, (names, W.check(dup))


def f3(m):
    R = m['retired']
    es = [{'run': 'old', 'key': 'pool', 'status': 'live', 'balance_atomic': 500, 'scid_sha12': '1' * 12, 'assets_nonzero': 0, 'assets_atomic_total': 0},
          {'run': 'new', 'key': 'pool', 'status': 'live', 'balance_atomic': 7, 'scid_sha12': '2' * 12, 'assets_nonzero': 0, 'assets_atomic_total': 0},
          {'run': 'mid', 'key': 'pool', 'status': 'live', 'balance_atomic': 0, 'scid_sha12': '3' * 12, 'assets_nonzero': 0, 'assets_atomic_total': 0},
          {'run': 'old', 'key': 'attest', 'status': 'live', 'balance_atomic': 0, 'scid_sha12': '4' * 12, 'assets_nonzero': 0, 'assets_atomic_total': 0}]
    created = {'old': '2026-11-19T00:00:00', 'mid': '2026-11-20T00:00:00', 'new': '2026-11-21T00:00:00'}
    R.mark_superseded(es, created)
    st = [(e['run'], e['key'], e['status'], e.get('superseded_by')) for e in es]
    want = [('old', 'pool', 'superseded', 'new'), ('new', 'pool', 'live', None), ('mid', 'pool', 'superseded', 'new'), ('old', 'attest', 'live', None)]
    # live() over a fake node: two generations of 'audit' running current files
    cur = R.current_files(ROOT)
    v34 = (ROOT / 'gametheory/contracts/r34/gt_audit_v34.bas').read_text()
    v35 = (ROOT / 'gametheory/contracts/r35/gt_audit_v35.bas').read_text()
    codes = {'c' * 64: v34, 'd' * 64: v35}
    call = lambda hp, meth, p: ({'topoheight': 9, 'height': 9} if meth == 'DERO.GetInfo' else {'code': codes[p['scid']], 'balance': 60000})  # noqa: E731
    rec = R.live('x', [('r34e', 'audit', 'c' * 64), ('r36', 'audit', 'd' * 64)], ROOT, call=call, files=(cur, {}),
                 created={'r34e': '2026-11-20', 'r36': '2026-11-27'})
    lv = [(e['run'], e['status']) for e in rec['contracts']]
    r33 = any(v.startswith('r33/') for v in cur.values())
    ok = (st == want and not R.problems(es[0]) and lv == [('r34e', 'superseded'), ('r36', 'live')] and rec['retired'] == 0
          and rec['superseded'] == 1 and rec['superseded_hold_atomic'] == 60000 and not R.check(rec)
          and 'r35/gt_audit_v35.bas' in cur.values() and not r33)
    return ok, (st, lv, rec.get('retired'), rec.get('superseded'), r33)


def f4(m):
    C = m['census']
    home = TMP / 'home'
    for run, net, sc, cr in (('r34-pool', 'mainnet', 'e' * 64, '2026-11-19'), ('r34e-pool', 'mainnet', 'f' * 64, '2026-11-21'),
                             ('r36-unlock', 'mainnet', 'f' * 64, '2026-11-27'), ('simrun', 'sim', '9' * 64, '2026-11-22'),
                             ('r37-new', 'mainnet', 'a' * 64, '2026-11-29')):
        d = home / 'runs' / run
        d.mkdir(parents=True, exist_ok=True)
        (d / 'state.json').write_text(json.dumps({'network': net, 'created': cr, 'scids': {'pool': sc}}))
    gens = C.pool_generations('mainnet', str(home))
    order = [g[0] for g in gens]

    def read(sc):
        if sc == 'a' * 64:
            raise RuntimeError('not installed')
        return {'epochs': [1] if sc == 'e' * 64 else [19910], 'miniblocks': 900, 'keyhashes': 20, 'top_share': 0.2,
                'top5': [1], 'threshold': 0.4, 'min_sample': 360, 'state': 'no alarm', 'provenance': {'totals': {}}}
    rec = C.generations_record(gens, read)
    blob = json.dumps(rec)
    import re
    ok = (order == ['r34-pool', 'r34e-pool', 'r37-new'] and rec['epochs'] == [19910] and rec['live_generation'] == 'r34e-pool'
          and len(rec['generations']) == 3 and rec['generations'][2]['state'].startswith('unread')
          and not re.search(r'(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])', blob))
    return ok, (order, rec.get('live_generation'), rec.get('epochs'))


def f5(m):
    P = m['pipe']
    names = [n for n, _, _ in P.FEEDER_TAIL]
    need = {'watch', 'retired', 'omv', 'pool_census', 'k5b', 'h9'}
    ro = not any(x in a for _, a, _ in P.FEEDER_TAIL for x in P.READ_ONLY_FORBIDDEN + ('--mainnet-confirm',))
    ev = []
    p = types.SimpleNamespace(event=lambda *a, **k: ev.append((a, k)))
    ok_plan, r_plan = P.st_refresh(p, live=False, run=lambda *a: (_ for _ in ()).throw(AssertionError('plan mode ran a read')))
    calls = []

    def run(argv, timeout):
        calls.append(argv[0])
        return (2, 'unreachable') if 'retired_audit' in argv[0] else (0, 'ok')
    ok_live, r_live = P.st_refresh(p, live=True, run=run)
    ok = (need <= set(names) and names[-1] == 'gfresh' and ro and ok_plan and r_plan['mode'] == 'plan'
          and len(calls) == len(P.FEEDER_TAIL) and not ok_live
          and [x['feed'] for x in r_live['reads'] if not x['ok']] == ['retired'])
    return ok, (names, ro, len(calls), ok_live)


KATS = [('F1 watch check_record', f1), ('F2 watch combine', f2), ('F3 retired superseded', f3), ('F4 census generations', f4),
        ('F5 regen tail', f5)]


def kats(over=None):
    m = mods(over)
    out = []
    for name, f in KATS:
        try:
            ok, d = f(m)
        except Exception as e:  # noqa: BLE001
            ok, d = False, f'{type(e).__name__}: {e}'
        out.append((name, ok, d))
    return out


MUTANTS = [
    ('watch', "        if r.get('decision') is not None and r.get('decision') not in B60_DECISIONS:\n            bad.append(f\"{r.get('claim')}: decision {r.get('decision')!r} is not a b60_rule decision\")\n",
     "        pass\n", 'the vocabulary rule dropped'),
    ('watch', "    return bad + ([] if 'nodes' in rec else [\"no 'nodes' read point (a pre-GT-B95 single-node poll)\"])\n",
     "    return bad\n", 'the nodes rule dropped'),
    ('watch', "    return f'c{i}' if first else f'{ver}:c{i}'\n", "    return f'c{i}'\n", 'v4 claims not renamed'),
    ('retired', "                e['status'] = 'superseded'\n", "                pass\n", 'superseded never marked'),
    ('retired', "        top = max(xs, key=lambda e: (str(created.get(e['run'], '')), e['run']))\n",
     "        top = min(xs, key=lambda e: (str(created.get(e['run'], '')), e['run']))\n", 'the oldest generation kept live'),
    ('retired', "    if e.get('status') in ('live', 'superseded'):\n        return []\n", "    if e.get('status') == 'live':\n        return []\n",
     'a superseded holding counted as a retired one'),
    ('retired', "and int(x.name[1:]) >= 34)", "and int(x.name[1:]) == 34)", 'the r35/ directory skipped'),
    ('census', "        top = (run, v)\n", "        top = top or (run, v)\n", 'the census top level from the oldest generation'),
    ('pipe', "    ('omv', ['harness/gametheory/miner_value.py'], 'harness/runtime/gt_omv_mainnet.json'),\n",
     "    ('omv', ['harness/gametheory/miner_value.py', '--mainnet-confirm'], 'harness/runtime/gt_omv_mainnet.json'),\n",
     'a sending flag in the tail'),
    ('pipe', "        ok &= good\n", "        ok &= good\n        if not good:\n            break\n", 'the tail stops at the first failure'),
]


def main():
    res = kats()
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:300]}")
    caught = 0
    for name, a, b, why in MUTANTS:
        src = FILES[name].read_text()
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        dead = not all(ok for _, ok, _ in kats({name: src.replace(a, b)}))
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 feeder KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
