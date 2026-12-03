#!/usr/bin/env python3
"""earn_split.py — r34 GT-B8 (artifacts/dero-game-theory-rft.md §7 GT-B8): the mainnet split-neutrality measurement the
earn job already makes. One pipeline-owned miner rotates among the gt wallets m1..m5 (gt_earn rotation), which is one
machine's hashrate split across identities; if splitting is neutral, each wallet's chain-credited miniblocks follow its
share of the MINING time (not of the wall time, not equal shares). Read-only: the earn job's events.jsonl, nothing else.

  mining time   per wallet, the overlap of its miner's intervals (proc_started / proc_kept .. proc_stopped of
                mainnet-miner-<w>) with the accepted tick windows
  credits       per wallet, the increase of its chain_credited counter between consecutive earn_tick rows of ONE launch
                (cycle_audit.launch_reset: a new launch id, or for pre-r34 ticks a counter that went down, starts over),
                converted to miniblocks by the block's base share (reward_intel: base reward // 10 at that height; the
                fee part of a share is far below one base share, so floor(delta / unit) is the count)
  accepted      a tick window counts only when the miner state is known throughout: no relaunch inside it, at most one
                miner running, and no start whose stop is missing (an unmatched start makes everything after it until
                that miner's stop unknown: two miners may have run)
  tests         chi-square of the per-wallet miniblocks against K * (mining-time share), df = wallets - 1; per wallet the
                exact two-sided binomial test (Holm-corrected) and the exact 95 % interval of credits share / time share
Assumes the machine's hashrate did not depend on which wallet it mined to (the same binary, threads and cap); the
settle lag (credits arrive ~2 blocks after they are mined) moves a little credit across a switch in both directions.
Wallet names only; never an address.

  python3 -I harness/gametheory/earn_split.py [--events FILE] [--unit ATOMIC] [--out FILE]
Exit 0 · 2 no accepted window · 6 an address would be printed.
"""
import argparse, datetime, json, re, sys
from pathlib import Path
_KIT = str(Path(__file__).resolve().parents[1] / 'kit')
if _KIT not in sys.path:
    sys.path.append(_KIT)
import privkit  # noqa: E402  (R35 B375 FX-GT-11: the shared privacy recogniser)

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import w13  # noqa: E402  (the exact binomial / chi-square helpers)

ROOT = HERE.parent.parent
ADDR_RX = privkit.ADDR_RX
MINER = 'mainnet-miner-'


def _t(ts):
    return datetime.datetime.fromisoformat(ts).timestamp()


def _tok(ts):
    """r34 GT-B56: the timestamp of a row, or None when it is missing or malformed (intervals() raised on one). Pure."""
    try:
        return _t(ts)
    except (TypeError, ValueError):
        return None


def launch_reset(p, q):
    """the chain audit's relaunch rule (cycle_audit.launch_reset), restated so this tool runs without the playbooks:
    a different launch id when both ticks name one, else a counter that went down. Pure."""
    if p.get('launch') and q.get('launch'):
        return p['launch'] != q['launch']
    return any(int(q['chain_credited'].get(w, 0)) < int(p['chain_credited'].get(w, 0)) for w in p['chain_credited'])


def intervals(rows):
    """({wallet: [(t0, t1)]}, [(t0, t1)] unknown spans, unmatched) from the proc events of the earn run. An interval
    opens at proc_started (or proc_kept when not open) and closes at proc_stopped of the same name. When a miner starts
    while another is open, the open one's stop is missing: from there until that miner's own stop (or the end) the state
    is unknown. A span still open when the log ends (the running miner) closes at the LAST ROW of the log (normally the
    last earn_tick), never at the last proc event: that event is the running miner's own start, which would give it 0 s
    while its credits in the same windows still count (GT-B8 verifier finding). Pure.
    r34 GT-B56: a row whose ts is missing or malformed no longer raises. Any other row is skipped; a miner proc event
    with a bad ts cannot be placed in time, so the state is unknown from the last good ts before it (file order) to
    the end of the log: that span joins the unknown spans (every window touching it is rejected, never guessed)."""
    end = max((t for t in (_tok(r.get('ts')) for r in rows) if t is not None), default=0.0)
    last_good, bad_from = None, None
    for r in rows:
        t = _tok(r.get('ts'))
        if t is not None:
            last_good = t
        elif bad_from is None and r.get('kind') in ('proc_started', 'proc_kept', 'proc_stopped') \
                and str(r.get('name', '')).startswith(MINER):
            bad_from = last_good if last_good is not None else float('-inf')
    rows = sorted((r for r in rows if r.get('kind') in ('proc_started', 'proc_kept', 'proc_stopped')
                   and str(r.get('name', '')).startswith(MINER) and _tok(r.get('ts')) is not None), key=lambda r: _t(r['ts']))
    open_, iv, unknown, unmatched = {}, {}, [], 0
    if bad_from is not None:
        unknown.append([bad_from, float('inf'), None])
    for r in rows:
        w, t = r['name'][len(MINER):], _t(r['ts'])
        if r['kind'] in ('proc_started', 'proc_kept'):
            if w in open_:
                continue                                   # kept / restarted under the same name: still the same span
            for o in list(open_):
                if o != w:                                 # another miner is still open: its stop is missing
                    unmatched += 1
                    unknown.append([t, None, o])
            open_[w] = t
        else:
            if w in open_:
                iv.setdefault(w, []).append((open_.pop(w), t))
            for u in unknown:
                if u[1] is None and u[2] == w:
                    u[1] = t
    for w, t0 in open_.items():
        iv.setdefault(w, []).append((t0, end))
    return iv, [(a, b if b is not None else float('inf')) for a, b, _ in unknown], unmatched


def _overlap(a0, a1, b0, b1):
    return max(0.0, min(a1, b1) - max(a0, b0))


def unit_at(height, unit=None):
    """the base share of one miniblock at `height` (base reward // 10), or `unit` when given."""
    if unit:
        return int(unit)
    import reward_intel as RI
    c = RI.constants(RI.ROOT)[0]
    return RI.calc_block_reward(int(height), c) // c['MINIBLOCKS_PER_BLOCK']


def tick_windows(rows, iv=None, unknown=None):
    """R36 GT-B147 (R35-GT22 item 6): the ONE earn-log window iterator (earn_split.measure and w13_earn.windows both walk
    it, so the two cannot drift apart). Yields (p, q, t0, t1, why, secs) for every pair of consecutive earn_tick rows:
    why None (accepted), 'relaunch', 'unknown' or 'concurrent'; secs {wallet: mining seconds} (accepted windows only,
    else None). The GT-B56 timestamp guard is here: a tick whose ts is missing or malformed is dropped (it never raises,
    and is never placed by guess); intervals() turns a bad-ts miner proc event into an unknown span. Pure."""
    if iv is None or unknown is None:
        iv, unknown, _ = intervals(rows)
    ticks = sorted((r for r in rows if r.get('kind') == 'earn_tick' and isinstance(r.get('chain_credited'), dict)
                    and _tok(r.get('ts')) is not None), key=lambda r: _t(r['ts']))   # r34 GT-B56: a bad-ts tick is dropped
    for p, q in zip(ticks, ticks[1:]):
        t0, t1 = _t(p['ts']), _t(q['ts'])
        if launch_reset(p, q):
            yield p, q, t0, t1, 'relaunch', None
            continue
        if any(_overlap(t0, t1, a, b) > 0 for a, b in unknown):
            yield p, q, t0, t1, 'unknown', None
            continue
        secs = {w: sum(_overlap(t0, t1, a, b) for a, b in spans) for w, spans in iv.items()}
        if sum(secs.values()) > (t1 - t0) + 1e-6:          # two miners overlapped inside this window
            yield p, q, t0, t1, 'concurrent', None
            continue
        yield p, q, t0, t1, None, secs


def measure(rows, unit=None):
    """{'wallets': {w: {seconds, miniblocks, atomic}}, 'windows': accepted, 'rejected': {...}, 'unmatched'}. Pure apart
    from unit_at (reward_intel constants) when unit is None."""
    iv, unknown, unmatched = intervals(rows)
    malformed = sum(1 for r in rows if _tok(r.get('ts')) is None)
    out, acc, rej = {}, 0, {'relaunch': 0, 'concurrent': 0, 'unknown': 0}
    for p, q, t0, t1, why, secs in tick_windows(rows, iv, unknown):
        if why:
            rej[why] += 1
            continue
        acc += 1
        u = unit_at(q.get('height') or 0, unit)
        for w in set(q['chain_credited']) | set(secs):
            d = max(0, int(q['chain_credited'].get(w, 0)) - int(p['chain_credited'].get(w, 0)))
            o = out.setdefault(w, {'seconds': 0.0, 'miniblocks': 0, 'atomic': 0})
            o['seconds'] += secs.get(w, 0.0)
            o['atomic'] += d
            o['miniblocks'] += d // u
    return {'wallets': out, 'windows': acc, 'rejected': rej, 'unmatched_starts': unmatched, 'malformed_ts_rows': malformed}


def holm(ps):
    """Holm step-down adjusted p-values (same order as given). Pure."""
    order = sorted(range(len(ps)), key=lambda i: ps[i])
    adj, run = [0.0] * len(ps), 0.0
    for rank, i in enumerate(order):
        run = max(run, min(1.0, (len(ps) - rank) * ps[i]))
        adj[i] = run
    return adj


# R36 GT-B147 (R35-GT22 item 3): 'split-neutral' came from a NON-REJECTION (chi-square and Holm p >= 0.05), which a
# small sample always gives. Neutrality is now an equivalence claim: two one-sided tests (TOST) at alpha per wallet,
# i.e. every wallet's exact 1 - 2 alpha (90 %) interval of credit share / time share inside the pre-registered band
# [1 / (1 + TOST_MARGIN), 1 + TOST_MARGIN]. The margin is fixed BEFORE the data: a wallet credited 20 % below its time
# share still reaches a funding target sized with sizing.MARGIN 2.0 (sizing.decide R2), so an effect inside the band
# cannot flip a funding decision. No rejection without equivalence is 'not decidable', never 'neutral'.
TOST_MARGIN = 0.20


def tost_band(margin=TOST_MARGIN):
    """the equivalence band of the credit / time ratio: [1 / (1 + m), 1 + m]. Pure."""
    return (1.0 / (1.0 + margin), 1.0 + margin)


def tost(k, K, s, alpha=0.05, margin=TOST_MARGIN):
    """(equivalent, [lo, hi]) for one wallet: the exact 1 - 2 alpha interval of k / K divided by its time share s, and
    whether it lies inside tost_band(margin) (both one-sided tests reject at alpha). Pure."""
    lo, hi = w13.clopper_pearson(k, K, 2 * alpha)
    blo, bhi = tost_band(margin)
    r = (lo / s, hi / s)
    return (blo <= r[0] and r[1] <= bhi), [round(r[0], 4), round(r[1], 4)]


def tests(m, alpha=0.05):
    """the chi-square and the per-wallet exact tests over measure()'s wallets with mining time > 0, and the TOST
    equivalence test that alone may call the split neutral (R36 GT-B147). Pure."""
    ws = sorted(w for w, o in m['wallets'].items() if o['seconds'] > 0)
    T = sum(m['wallets'][w]['seconds'] for w in ws)
    K = sum(m['wallets'][w]['miniblocks'] for w in ws)
    res = {'wallets': ws, 'K': K, 'mining_hours': round(T / 3600, 3)}
    if not ws or K == 0 or T <= 0:
        res['verdict'] = 'no credits in the accepted windows'
        return res
    chi, per, raw = 0.0, {}, []
    for w in ws:
        s = m['wallets'][w]['seconds'] / T
        k = m['wallets'][w]['miniblocks']
        e = K * s
        chi += (k - e) ** 2 / e
        p = w13.binom_two_sided(k, K, s)
        raw.append(p)
        lo, hi = w13.clopper_pearson(k, K, alpha)
        per[w] = {'time_share': round(s, 5), 'miniblocks': k, 'expected': round(e, 2), 'credit_share': round(k / K, 5),
                  'ratio': round((k / K) / s, 4), 'ratio_ci95': [round(lo / s, 4), round(hi / s, 4)], 'p_binom': p,
                  'mb_per_mining_hour': round(k / (m['wallets'][w]['seconds'] / 3600), 3)}
        eq, band90 = tost(k, K, s, alpha)
        per[w].update(ratio_ci90=band90, tost_equivalent=eq)
    for w, pa in zip(ws, holm(raw)):
        per[w]['p_holm'] = pa
    df = len(ws) - 1
    pchi = w13.chi2_sf(chi, df) if df > 0 else 1.0
    rejected = not (pchi >= alpha and min(per[w]['p_holm'] for w in ws) >= alpha)
    equivalent = all(per[w]['tost_equivalent'] for w in ws)
    blo, bhi = tost_band()
    band = f'[{blo:.3f}, {bhi:.3f}]'
    if rejected:
        verdict = 'NOT neutral at 5 %: credits deviate from mining time'
    elif equivalent:
        verdict = (f'split-neutral: equivalent within +/-{TOST_MARGIN:.0%} (TOST: every wallet\'s 90 % credit/time ratio '
                   f'interval inside {band}; chi-square and every Holm-corrected binomial p >= 0.05)')
    else:
        verdict = (f'not decidable: no deviation detected (chi-square and Holm p >= 0.05), but equivalence within '
                   f'+/-{TOST_MARGIN:.0%} is not shown (TOST: a 90 % ratio interval leaves {band})')
    res.update(chi2=round(chi, 4), df=df, p_chi2=pchi, per_wallet=per, tost={'margin': TOST_MARGIN, 'band': [round(blo, 4), round(bhi, 4)],
               'alpha': alpha, 'equivalent': equivalent}, verdict=verdict)
    return res


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--events', default=None, help='default <GT_HOME>/runs/r32-mainnet-earn/events.jsonl')
    ap.add_argument('--unit', type=int, default=None, help='atomic per miniblock (default: base reward // 10 at the tick height)')
    ap.add_argument('--out', default=None)
    a = ap.parse_args(argv)
    if a.events:
        ev = Path(a.events)
    else:
        import os
        ev = Path(os.environ.get('GT_HOME') or Path.home() / 'derohe-persist' / 'gt-sim') / 'runs/r32-mainnet-earn/events.jsonl'
    rows = [json.loads(x) for x in ev.read_text().splitlines() if x.strip()]
    m = measure(rows, a.unit)
    res = {'events': ev.name, 'rows': len(rows), 'windows_accepted': m['windows'], 'windows_rejected': m['rejected'],
           'unmatched_starts': m['unmatched_starts'],
           'atomic': {w: o['atomic'] for w, o in sorted(m['wallets'].items())},
           **tests(m)}
    text = json.dumps(res, indent=1, sort_keys=True)
    if ADDR_RX.search(text):
        print('earn_split: refused: an address would be printed')
        return 6
    print(text)
    if a.out:
        Path(a.out).write_text(text + '\n')
    return 0 if m['windows'] else 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
