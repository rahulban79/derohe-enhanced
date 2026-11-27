#!/usr/bin/env python3
"""gt_fresh.py — R35 G-FRESH (child rft GT-B144 / R35-GT19, GT-R35-O9; parent R35-P17 standing-instrument freshness):
every mainnet gt_* record that step G (coherence_feeds -> gt_coherence), the announce draft and the page consume is
FRESH and CONSISTENT, or explicitly STALE-labelled. Read-only: it reads the committed records and nothing else.

  freshness   each feed declares where its read height (or, without one, its measured_at) lives. The reference is the
              round's status height (gt_status; without one, the newest feed height) and its measured_at; the status
              record itself is judged against the newest feed height. A feed is STALE when its height lags
              the reference by more than its cadence (CADENCE_BLOCKS = 400, one pool epoch), or, for a feed without a
              height, when its measured_at lags the reference time by more than cadence x econsim.BLOCK_S seconds.
              pool_census has neither: it is STALE when its newest epoch is older than the live pool's last epoch with
              proofs (gt_status contracts.pool.last_epoch_with_proofs; the census must cover the live generation).
              A record carrying {"freshness": {"label": "STALE", "why": ...}} is STALE-LABELLED: reported, not failed.
  consistency cross-record contradictions, each one a failure:
                watch/omv      gt_watch rows and gt_omv b60 name the same claim with a different status or decision
                watch_vocab    a gt_watch decision outside gt_external.b60_rule's set (ok, unresolved, final-band,
                               over-claim; None = unchecked) or a watch record without its 'nodes' read point
                identity_gen   auditor_identity pool_version != the live pool version (gt_status contracts.pool.version)
                retired_live   more than one installed generation of one contract key labelled 'live' in gt_retired
                               (a superseded generation is not live)
                node2_sc       node 2's SC count (gt_node2 sc.n) != the inventory (gt_retired contracts, gt_external
                               summary.contracts)
                k3_window      gt_supply_lock K3 burn_rate_per_day computed over a window shorter than one day
  plan        for every STALE feed, the read-only command that refreshes it (run by the operator or the regen tail after
              the live probe is announced; nothing here connects to a node)

  python3 -I harness/gametheory/gt_fresh.py            print the table (exit 0 PASS · 3 FAIL)
  python3 -I harness/gametheory/gt_fresh.py --plan     + the refresh command of every STALE feed
  python3 -I harness/gametheory/gt_fresh.py --json     the verdict as JSON
KAT: harness/kat/test_gt_fresh_r35v.py (planted stale / contradicting records, mutations caught).
"""
import datetime, json, re, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
RT = 'harness/runtime'
CADENCE_BLOCKS = 400
B60_DECISIONS = ('ok', 'unresolved', 'final-band', 'over-claim')
FEEDS = {   # name: (record, dotted height path | None, refresh command (read-only))
    'status': (f'{RT}/gt_status_mainnet.json', 'height', 'python3 -I harness/gametheory/gt_status.py'),
    'supply_lock': (f'{RT}/gt_supply_lock_mainnet.json', 'height', 'python3 -I harness/gametheory/supply_lock.py --live'),
    'external': (f'{RT}/gt_external_mainnet.json', 'height', 'python3 -I harness/gametheory/gt_external.py'),
    'omv': (f'{RT}/gt_omv_mainnet.json', 'height', 'python3 -I harness/gametheory/miner_value.py'),
    'watch': (f'{RT}/gt_watch_mainnet.json', 'height', 'python3 -I playbooks/gt_watch.py --once'),
    'retired': (f'{RT}/gt_retired_mainnet.json', 'height', 'python3 -I harness/gametheory/retired_audit.py --live'),
    'node2': (f'{RT}/gt_node2_mainnet.json', 'tip.main_height', 'python3 -I harness/gametheory/node2_check.py --scids FILE --write'),
    'audit_verify': (f'{RT}/gt_audit_verify_mainnet.json', None, 'python3 -I harness/gametheory/audit_verify.py --network mainnet'),
    'auditor_identity': (f'{RT}/gt_auditor_identity_mainnet.json', None,
                         'python3 -I harness/gametheory/auditor_identity.py --network mainnet (on the live pool generation)'),
    'pool_census': (f'{RT}/gt_pool_census_mainnet.json', None,
                    'python3 -I harness/gametheory/pool_census.py --scid <live pool scid> --second-rpc 127.0.0.1:20102'),
}


def isnum(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def dig(rec, path):
    cur = rec
    for k in path.split('.'):
        if not isinstance(cur, dict) or k not in cur:
            return None
        cur = cur[k]
    return cur


def when(s):
    """an ISO measured_at (with or without the colon in the offset) as an aware datetime, else None. Pure."""
    if not isinstance(s, str):
        return None
    t = re.sub(r'([+-]\d\d)(\d\d)$', r'\1:\2', s.strip())
    try:
        d = datetime.datetime.fromisoformat(t)
    except ValueError:
        return None
    return d if d.tzinfo else None


def block_s(root=ROOT):
    """econsim.BLOCK_S (the measured block time) of `root`, else of this module's tree; 18.568 only as the last
    resort when neither file exists (it is that constant's committed value)."""
    for f in (Path(root) / 'harness/gametheory/econsim.py', HERE / 'econsim.py'):
        if f.is_file():
            m = re.search(r'^BLOCK_S\s*=\s*([0-9.]+)', f.read_text(), re.M)
            if m:
                return float(m.group(1))
    return 18.568


def load_all(root=ROOT):
    out = {}
    for n, (rel, _h, _c) in FEEDS.items():
        try:
            out[n] = json.loads((Path(root) / rel).read_text())
        except (OSError, ValueError):
            out[n] = None
    return out


# ───────────────────────────── freshness ─────────────────────────────
def freshness(recs, bs=18.568, cadence=CADENCE_BLOCKS):
    """{feed: {state FRESH | STALE | STALE-LABELLED | MISSING | UNDATED, height, measured_at, lag, why}} and the
    reference {height, measured_at, feed}. Pure."""
    hs = {n: dig(r, FEEDS[n][1]) for n, r in recs.items() if r is not None and FEEDS[n][1]}
    hs = {n: h for n, h in hs.items() if isnum(h)}
    if hs:   # the round's status height is the reference (GT-R35-O9); without a status record, the newest feed
        ref_n = 'status' if 'status' in hs else max(hs, key=lambda n: hs[n])
        ref = {'feed': ref_n, 'height': hs[ref_n], 'measured_at': (recs[ref_n] or {}).get('measured_at'),
               'newest': max(hs.values())}
    else:
        ref = {'feed': None, 'height': None, 'measured_at': None}
    rt = when(ref['measured_at'])
    st_rec = recs.get('status') or {}
    out = {}
    for n, r in recs.items():
        e = {'record': FEEDS[n][0], 'height': None, 'measured_at': None, 'lag': None}
        if r is None:
            e.update(state='MISSING', why='no record')
            out[n] = e
            continue
        e['measured_at'] = r.get('measured_at')
        lab = r.get('freshness') if isinstance(r.get('freshness'), dict) else {}
        if n == 'pool_census':
            ep = [x for x in (r.get('epochs') or []) if isnum(x)]
            live = dig(st_rec, 'contracts.pool.last_epoch_with_proofs')
            if not ep or not isnum(live):
                e.update(state='UNDATED', why='no census epochs or no live pool epoch in gt_status')
            else:
                e['lag'] = f'{live - max(ep)} epochs'
                stale = max(ep) < live
                e.update(state='STALE' if stale else 'FRESH',
                         why=(f'newest census epoch {max(ep)} < the live pool\'s last proven epoch {live} (census of an older generation)'
                              if stale else f'covers epoch {max(ep)} (live {live})'))
        elif FEEDS[n][1]:
            h = dig(r, FEEDS[n][1])
            e['height'] = h
            if not isnum(h) or not isnum(ref['height']):
                e.update(state='UNDATED', why=f'no {FEEDS[n][1]}')
            elif n == ref['feed']:
                # the reference itself is judged against the newest feed height (a status older than node 2's read)
                e['lag'] = ref['newest'] - h
                stale = e['lag'] > cadence
                e.update(state='STALE' if stale else 'FRESH',
                         why=f"reference height {h} lags the newest feed height {ref['newest']} by {e['lag']} blocks (cadence {cadence})")
            else:
                e['lag'] = ref['height'] - h
                stale = e['lag'] > cadence
                e.update(state='STALE' if stale else 'FRESH',
                         why=f"height {h} lags the reference {ref['height']} ({ref['feed']}) by {e['lag']} blocks (cadence {cadence})")
        else:
            t = when(r.get('measured_at'))
            if t is None or rt is None:
                e.update(state='UNDATED', why='no measured_at (or no reference time)')
            else:
                lag = (rt - t).total_seconds()
                e['lag'] = f'{round(lag / bs)} blocks (time)'
                stale = lag > cadence * bs
                e.update(state='STALE' if stale else 'FRESH',
                         why=f"measured {round(lag / 3600, 1)} h before the reference {ref['measured_at']} (cadence {cadence} x {bs} s)")
        if e['state'] == 'STALE' and str(lab.get('label', '')).upper() == 'STALE':
            e.update(state='STALE-LABELLED', why=e['why'] + f"; labelled STALE: {lab.get('why')}")
        out[n] = e
    return out, ref


# ───────────────────────────── consistency ─────────────────────────────
def watch_vs_omv(watch, omv):
    if not watch or not omv:
        return []
    o = {r.get('claim'): r for r in omv.get('b60') or [] if isinstance(r, dict)}
    bad = []
    for r in watch.get('rows') or []:
        x = o.get(r.get('claim'))
        if x is None:
            continue
        for f in ('status', 'decision'):
            if r.get(f) != x.get(f):
                bad.append(f"watch/omv: claim {r.get('claim')} {f} {r.get(f)!r} (gt_watch) vs {x.get(f)!r} (gt_omv b60)")
    return bad


def watch_vocab(watch):
    if not watch:
        return []
    bad = [f"watch_vocab: claim {r.get('claim')} decision {r.get('decision')!r} is not a b60_rule decision {B60_DECISIONS}"
           for r in watch.get('rows') or [] if r.get('decision') is not None and r.get('decision') not in B60_DECISIONS]
    if 'nodes' not in watch:
        bad.append("watch_vocab: the watch record has no 'nodes' read point (a pre-GT-B95 single-node poll)")
    return bad


def identity_gen(ai, status):
    lv = dig(status or {}, 'contracts.pool.version')
    if not ai or not isnum(lv):
        return []
    pv = ai.get('pool_version')
    return [] if pv == lv else [f'identity_gen: auditor_identity pool_version {pv} != the live pool version {lv} (gt_status)']


def retired_live(ret):
    if not ret:
        return []
    live = {}
    for c in ret.get('contracts') or []:
        if c.get('status') == 'live':
            live.setdefault(c.get('key'), []).append(c.get('run'))
    return [f'retired_live: {k} has {len(v)} generations labelled live ({", ".join(map(str, v))}); only one is installed live'
            for k, v in sorted(live.items(), key=lambda kv: str(kv[0])) if len(v) > 1]


def node2_sc(n2, ret, ext):
    n = dig(n2 or {}, 'sc.n')
    if not isnum(n):
        return []
    bad = []
    if ret and isinstance(ret.get('contracts'), list) and len(ret['contracts']) != n:
        bad.append(f"node2_sc: node 2 read {n} SCs, the retired inventory lists {len(ret['contracts'])}")
    m = dig(ext or {}, 'summary.contracts')
    if isnum(m) and m != n:
        bad.append(f'node2_sc: node 2 read {n} SCs, gt_external summary.contracts is {m}')
    return bad


def k3_window(sl, bpd):
    k3 = (sl or {}).get('K3') or {}
    r, a, h = k3.get('burn_rate_per_day'), k3.get('since_height'), (sl or {}).get('height')
    if r is None or not isnum(a) or not isnum(h):
        return []
    return [] if h - a >= bpd else [f'k3_window: burn_rate_per_day {r} over {h - a} blocks (< one day, {bpd} blocks)']


def contradictions(recs, bs=18.568):
    bpd = round(86400 / bs, 1)
    return (watch_vs_omv(recs.get('watch'), recs.get('omv')) + watch_vocab(recs.get('watch'))
            + identity_gen(recs.get('auditor_identity'), recs.get('status')) + retired_live(recs.get('retired'))
            + node2_sc(recs.get('node2'), recs.get('retired'), recs.get('external')) + k3_window(recs.get('supply_lock'), bpd))


def gate(root=ROOT, recs=None):
    """{ok, feeds, reference, contradictions, plan}. ok iff no feed STALE / MISSING / UNDATED and no contradiction."""
    recs = load_all(root) if recs is None else recs
    bs = block_s(root)
    feeds, ref = freshness(recs, bs)
    con = contradictions(recs, bs)
    bad = {n: e['state'] for n, e in feeds.items() if e['state'] in ('STALE', 'MISSING', 'UNDATED')}
    plan = [FEEDS[n][2] for n in feeds if feeds[n]['state'] in ('STALE', 'MISSING')]
    return {'ok': not bad and not con, 'feeds': feeds, 'reference': ref, 'contradictions': con, 'not_fresh': bad, 'plan': plan}


def summary(g):
    return (f"{sum(1 for e in g['feeds'].values() if e['state'] == 'FRESH')}/{len(g['feeds'])} fresh"
            + (f" · not fresh {g['not_fresh']}" if g['not_fresh'] else '')
            + (f" · {len(g['contradictions'])} contradiction(s): {g['contradictions'][:3]}" if g['contradictions'] else '')
            + f" · reference {g['reference']['feed']} height {g['reference']['height']}")


def main(argv):
    if '-h' in argv or '--help' in argv:        # R35 TK1: --help answers without reading the tree
        print(__doc__)
        return 0
    g = gate(ROOT)
    if '--json' in argv:
        print(json.dumps(g, indent=1, default=str))
        return 0 if g['ok'] else 3
    for n, e in g['feeds'].items():
        print(f"{e['state']:<14} {n:<17} {e['why']}")
    for c in g['contradictions']:
        print(f"CONTRADICTS    {c}")
    if '--plan' in argv:
        for c in g['plan']:
            print(f'refresh: {c}')
    print(('PASS' if g['ok'] else 'FAIL') + '  G-FRESH ' + summary(g))
    return 0 if g['ok'] else 3


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
