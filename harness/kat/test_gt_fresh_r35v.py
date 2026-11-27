#!/usr/bin/env python3
"""test_gt_fresh_r35v.py — KAT: R35 G-FRESH (child rft GT-B144 / R35-GT19; parent R35-P17 freshness),
harness/gametheory/gt_fresh.py and its gate wrapper gt_gate.gfresh. Offline: synthetic records only (no node, no file
of harness/runtime is read except by F15, which only checks the shape of the verdict over the committed tree).

  F1  a consistent set at one height: every feed FRESH, no contradiction, ok
  F2  a height feed 401 blocks behind the status height is STALE, 400 blocks is FRESH (the cadence boundary)
  F3  a feed without a height: measured_at more than 400 x BLOCK_S seconds before the reference is STALE ('-0800' parsed)
  F4  pool_census: a newest epoch below the live pool's last proven epoch is STALE (an older generation's census)
  F5  {"freshness": {"label": "STALE"}} makes a stale feed STALE-LABELLED: reported, not failed
  F6  a missing record is MISSING (fails) and its refresh command is in the plan
  F7  watch / omv: the same claim with a different status or decision is a contradiction; equal ones are not
  F8  watch vocabulary: a decision outside b60_rule's set or a record without 'nodes' is a contradiction
  F9  auditor_identity pool_version != the live pool version is a contradiction
  F10 two generations of one key labelled 'live' in gt_retired is a contradiction
  F11 node 2's SC count != the inventory is a contradiction
  F12 a K3 burn_rate_per_day over less than one day of blocks is a contradiction
  F13 the status record itself is STALE when the newest feed height is > 400 blocks ahead of it
  F14 gt_gate.gfresh returns (ok, detail) of the same verdict
  F15 the committed tree: the gate runs and returns one entry per feed (its verdict is the round's evidence, not asserted)
  python3 -I harness/kat/test_gt_fresh_r35v.py      exit 0 all pass and every planted defect caught · 1 otherwise
"""
import copy, sys, types, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/gametheory/gt_fresh.py'
GG = ROOT / 'harness/gametheory/gt_gate.py'
H = 7950000
T = '2026-11-25T03:00:00-0800'


def load(src, path=SRC):
    if str(ROOT / 'harness/gametheory') not in sys.path:
        sys.path.insert(0, str(ROOT / 'harness/gametheory'))
    m = types.ModuleType(f'kfresh_{uuid.uuid4().hex[:6]}')
    m.__file__ = str(path)
    exec(compile(src, str(path), 'exec'), m.__dict__)
    return m


def good():
    """every feed at the status height, consistent with each other."""
    return {
        'status': {'height': H, 'measured_at': T, 'contracts': {'pool': {'version': 4, 'last_epoch_with_proofs': 19855}}},
        'supply_lock': {'height': H, 'measured_at': T, 'K3': {'burn_rate_per_day': None, 'since_height': H - 41}},
        'external': {'height': H, 'measured_at': T, 'summary': {'contracts': 3}},
        'omv': {'height': H - 10, 'measured_at': T, 'b60': [{'claim': 'c3', 'status': 'finalized, minted', 'decision': 'final-band'}]},
        'watch': {'height': H - 5, 'measured_at': T, 'nodes': {'agree': True},
                  'rows': [{'claim': 'c3', 'status': 'finalized, minted', 'decision': 'final-band'}]},
        'retired': {'height': H, 'measured_at': T, 'contracts': [{'key': 'pool', 'run': 'v4', 'status': 'live'},
                                                                  {'key': 'pool', 'run': 'v3', 'status': 'retired'},
                                                                  {'key': 'audit', 'run': 'v4', 'status': 'live'}]},
        'node2': {'tip': {'main_height': H + 3}, 'measured_at': T, 'sc': {'n': 3}},
        'audit_verify': {'measured_at': '2026-11-25T02:50:00-08:00'},
        'auditor_identity': {'measured_at': T, 'pool_version': 4},
        'pool_census': {'epochs': [19850, 19855]},
    }


def g(m, recs):
    return m.gate(ROOT, recs)


def kats(m, gg):
    out = []

    def t(name, fn):
        try:
            ok, d = fn()
        except Exception as x:  # noqa: BLE001 — a KAT that raises fails
            ok, d = False, f'raised {type(x).__name__}: {x}'
        out.append((name, ok, d))

    def f1():
        r = g(m, good())
        return r['ok'] and not r['contradictions'] and all(e['state'] == 'FRESH' for e in r['feeds'].values()), (r['not_fresh'], r['contradictions'])

    def f2():
        a, b = good(), good()
        a['omv']['height'] = H - 401
        b['omv']['height'] = H - 400
        ra, rb = g(m, a), g(m, b)
        return ra['feeds']['omv']['state'] == 'STALE' and not ra['ok'] and rb['feeds']['omv']['state'] == 'FRESH' and rb['ok'], \
            (ra['feeds']['omv'], rb['feeds']['omv']['state'])

    def f3():
        bs = m.block_s(ROOT)
        a, b = good(), good()
        a['auditor_identity']['measured_at'] = '2026-11-25T00:55:00-0800'   # 2 h 05 min = 7,500 s > 400 x 18.568 s
        b['auditor_identity']['measured_at'] = '2026-11-25T01:05:00-0800'   # 1 h 55 min = 6,900 s
        ra, rb = g(m, a), g(m, b)
        return (bs == 18.568 and ra['feeds']['auditor_identity']['state'] == 'STALE' and rb['feeds']['auditor_identity']['state'] == 'FRESH'), \
            (bs, ra['feeds']['auditor_identity'], rb['feeds']['auditor_identity']['state'])

    def f4():
        a = good()
        a['pool_census']['epochs'] = [19790, 19798]
        r = g(m, a)
        return r['feeds']['pool_census']['state'] == 'STALE' and not r['ok'], r['feeds']['pool_census']

    def f5():
        a = good()
        a['omv']['height'] = H - 5000
        a['omv']['freshness'] = {'label': 'STALE', 'why': 'the OMV window is R34 by design'}
        r = g(m, a)
        return r['feeds']['omv']['state'] == 'STALE-LABELLED' and r['ok'], r['feeds']['omv']

    def f6():
        a = good()
        a['retired'] = None
        r = g(m, a)
        return (r['feeds']['retired']['state'] == 'MISSING' and not r['ok'] and any('retired_audit.py --live' in c for c in r['plan'])), \
            (r['feeds']['retired'], r['plan'])

    def f7():
        a = good()
        a['watch']['rows'][0]['decision'] = 'ok'
        b = good()
        b['watch']['rows'][0]['status'] = 'open'
        ra, rb = g(m, a), g(m, b)
        return (any(c.startswith('watch/omv') and 'decision' in c for c in ra['contradictions'])
                and any(c.startswith('watch/omv') and 'status' in c for c in rb['contradictions'])), (ra['contradictions'], rb['contradictions'])

    def f8():
        a = good()
        a['watch']['rows'][0]['decision'] = 'ambiguous'
        a['omv']['b60'][0]['decision'] = 'ambiguous'
        b = good()
        del b['watch']['nodes']
        ra, rb = g(m, a), g(m, b)
        return (any('watch_vocab' in c and 'ambiguous' in c for c in ra['contradictions']) and not ra['ok']
                and any("'nodes'" in c for c in rb['contradictions'])), (ra['contradictions'], rb['contradictions'])

    def f9():
        a = good()
        a['auditor_identity']['pool_version'] = 3
        r = g(m, a)
        return any(c.startswith('identity_gen') for c in r['contradictions']) and not r['ok'], r['contradictions']

    def f10():
        a = good()
        a['retired']['contracts'][1]['status'] = 'live'
        r = g(m, a)
        return any(c.startswith('retired_live: pool has 2') for c in r['contradictions']), r['contradictions']

    def f11():
        a = good()
        a['node2']['sc']['n'] = 2
        r = g(m, a)
        return sum(1 for c in r['contradictions'] if c.startswith('node2_sc')) == 2, r['contradictions']

    def f12():
        a = good()
        a['supply_lock']['K3']['burn_rate_per_day'] = 0.0
        b = good()
        b['supply_lock']['K3'].update(burn_rate_per_day=12.5, since_height=H - 4654)
        ra, rb = g(m, a), g(m, b)
        return (any(c.startswith('k3_window') for c in ra['contradictions']) and not any(c.startswith('k3_window') for c in rb['contradictions'])), \
            (ra['contradictions'], rb['contradictions'])

    def f13():
        a = good()
        a['node2']['tip']['main_height'] = H + 401
        r = g(m, a)
        return r['feeds']['status']['state'] == 'STALE' and r['reference']['feed'] == 'status', r['feeds']['status']

    def f14():
        ok_g, det_g = gg.gfresh(ROOT, good())
        a = good()
        a['omv']['height'] = H - 9999
        ok_b, det_b = gg.gfresh(ROOT, a)
        return ok_g is True and ok_b is False and 'omv' in det_b, (det_g, det_b)

    def f15():
        r = m.gate(ROOT)
        return set(r['feeds']) == set(m.FEEDS) and isinstance(r['contradictions'], list), (r['ok'], len(r['contradictions']))

    for n, fn in (('F1', f1), ('F2', f2), ('F3', f3), ('F4', f4), ('F5', f5), ('F6', f6), ('F7', f7), ('F8', f8), ('F9', f9),
                  ('F10', f10), ('F11', f11), ('F12', f12), ('F13', f13), ('F14', f14), ('F15', f15)):
        t(n, fn)
    return out


MUTANTS = [
    ("                stale = e['lag'] > cadence\n                e.update(state='STALE' if stale else 'FRESH',\n                         why=f\"height",
     "                stale = e['lag'] > cadence + 1\n                e.update(state='STALE' if stale else 'FRESH',\n                         why=f\"height", 'cadence off by one'),
    ("                stale = lag > cadence * bs\n", "                stale = lag > 2 * cadence * bs\n", 'time-only cadence doubled'),
    ("                stale = max(ep) < live\n", "                stale = False\n", 'census generation check dropped'),
    ("        if e['state'] == 'STALE' and str(lab.get('label', '')).upper() == 'STALE':\n",
     "        if str(lab.get('label', '')).upper() == 'STALE' or e['state'] == 'STALE':\n", 'every stale record treated as labelled'),
    ("            if r.get(f) != x.get(f):\n", "            if False:\n", 'watch/omv agreement dropped'),
    ("for r in watch.get('rows') or [] if r.get('decision') is not None and r.get('decision') not in B60_DECISIONS]",
     "for r in watch.get('rows') or [] if False]", 'watch vocabulary dropped'),
    ("    if 'nodes' not in watch:\n", "    if False:\n", "watch 'nodes' requirement dropped"),
    ("    return [] if pv == lv else [", "    return [] if True else [", 'identity generation check dropped'),
    ("for k, v in sorted(live.items(), key=lambda kv: str(kv[0])) if len(v) > 1]", "for k, v in sorted(live.items(), key=lambda kv: str(kv[0])) if len(v) > 2]",
     'two live generations accepted'),
    ("    if isnum(m) and m != n:\n", "    if False:\n", 'node2 vs gt_external count dropped'),
    ("    return [] if h - a >= bpd else [", "    return [] if h - a >= 1 else [", 'sub-day K3 rate accepted'),
    ("        ref_n = 'status' if 'status' in hs else max(hs, key=lambda n: hs[n])\n", "        ref_n = max(hs, key=lambda n: hs[n])\n",
     'reference is the newest feed, not the status height'),
    ("    return {'ok': not bad and not con,", "    return {'ok': not bad,", 'contradictions do not fail the gate'),
]


def main():
    src = SRC.read_text()
    gg = load(GG.read_text(), GG)
    res = kats(load(src), gg)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200]}")
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(load(src.replace(a, b)), gg))
        except Exception as e:  # noqa: BLE001
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good_ = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r35 G-FRESH KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good_ else 1


if __name__ == '__main__':
    sys.exit(main())
