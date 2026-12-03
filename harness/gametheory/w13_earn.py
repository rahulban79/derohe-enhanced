#!/usr/bin/env python3
"""w13_earn.py — r34 close GT-B13 (artifacts/dero-game-theory-rft.md §7 GT-B13): realized vs expected miniblocks over the
LONG window the live earn job already measures, with an exact interval and the test's power. Read-only: the earn job's
events.jsonl, the miner's run reports (gt-dero-miner.runs.jsonl: hashes counted by the miner, never credits) and, for
the network side, the block difficulty at sampled heights (DERO.GetBlockHeaderByTopoHeight on 127.0.0.1:10102, or a
--difficulty-file for an offline run). Nothing is sent.

Why not the pool epochs alone (w13.py): their fixed-depth samples hold k = 4 member miniblocks, far too few to test
anything; the earn log holds every accepted 60 s window of one machine mining since 2026-11-15.

  realized K      the chain-credited miniblocks of every wallet in the earn log's ACCEPTED windows (earn_split.measure
                  rules: one launch, at most one miner, no unknown span; credits floor(delta / base share))
  our h           per window, the avg_hs of the miner run (runs.jsonl) whose [start, last] covers the window: the miner's
                  own hash count, so the test is not circular (a rate inferred from credits would be)
  expected        per window, mining seconds x 9 f / block_s with f = min(1, h / (9 D / t_normal)) (R36 GT-B147: D
                  already holds our hashrate; econsim.our_fraction): the normal slots of the
                  time_to_coins model (the final at 9 D pays the integrator, not the wallet, transaction_execute.go:148,
                  so it is reported as expected_final_to_integrator and never tested); D at the window's height (nearest sample at
                  or below it); block_s, t_normal, t_final from harness/runtime/gt_reward_live.json
  test            K against Poisson(expected): exact (Garwood) 95 % interval of K, ratio = K / expected with its interval,
                  the exact two-sided p, and the power to detect 0.8 x / 1.25 x
A window without a covering miner run is left out and counted (no_hashrate); a height below the node floor is refused
(R34 GT-B88: gtlib.node_floor = max(PRUNED_FLOOR 7,498,540, the node's prunedheight); node 2 is pruned to 7,930,057).

  python3 -I harness/gametheory/w13_earn.py --events FILE --runs FILE [--difficulty-file F | --rpc 127.0.0.1:10102]
                                            [--step 500] [--out FILE]
  (w13.py --earn-events FILE --miner-runs FILE runs the same)
Exit 0 · 2 no accepted window with a hashrate · 6 an address would be printed.
"""
import argparse, bisect, datetime, json, math, re, sys, urllib.request
from pathlib import Path
_KIT = str(Path(__file__).resolve().parents[1] / 'kit')
if _KIT not in sys.path:
    sys.path.append(_KIT)
import privkit  # noqa: E402  (R35 B375 FX-GT-11: the shared privacy recogniser)

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE))
import earn_split  # noqa: E402
import econsim  # noqa: E402  (R35 GT-B147: the ONE block time, D-GT-48)
import w13  # noqa: E402

ADDR_RX = privkit.ADDR_RX


def _t(ts):
    return datetime.datetime.fromisoformat(ts).timestamp()


# ---------------------------------------------------------------- exact Poisson (pure, via w13.chi2_sf)
def pois_cdf(k, mu):
    """P(X <= k), X ~ Poisson(mu) = Q(k + 1, mu). Pure."""
    if k < 0:
        return 0.0
    if mu <= 0:
        return 1.0
    return w13.chi2_sf(2.0 * mu, 2 * (k + 1))


def pois_sf(k, mu):
    """P(X >= k). Pure."""
    return 1.0 if k <= 0 else max(0.0, 1.0 - pois_cdf(k - 1, mu))


def garwood(k, alpha=0.05):
    """the exact 1 - alpha interval of a Poisson mean from one count k. Pure."""
    top = max(10.0, k * 3 + 50)
    lo = 0.0 if k == 0 else w13._bisect(lambda m: pois_sf(k, m) >= alpha / 2, 0.0, top)
    hi = w13._bisect(lambda m: pois_cdf(k, m) <= alpha / 2, 0.0, top)
    return lo, hi


def pois_two_sided(k, mu):
    return min(1.0, 2.0 * min(pois_cdf(k, mu), pois_sf(k, mu)))


def pois_power(mu, ratio, alpha=0.05):
    """P(the exact two-sided test of mean mu rejects) when the true mean is ratio x mu. Pure."""
    span = int(max(mu, ratio * mu) * 3 + 60)
    lo_k = max((k for k in range(span) if pois_cdf(k, mu) * 2 < alpha), default=None)
    hi_k = min((k for k in range(span) if pois_sf(k, mu) * 2 < alpha), default=None)
    m = ratio * mu
    p = 0.0
    if lo_k is not None:
        p += pois_cdf(lo_k, m)
    if hi_k is not None:
        p += pois_sf(hi_k, m)
    return min(1.0, p)


# ---------------------------------------------------------------- inputs
def miner_runs(lines, floor=None):
    """[(t0, t1, avg_hs)] of the MAINNET miner run reports with a positive avg_hs, sorted. Pure.
    R36 GT-B147 (R35-GT22 item 7): the runs file is shared with the private sim chain's miners (heights < 10^6, ~500
    H/s); a sim run overlapping a mainnet earn window gave hs_at() a sim hashrate. A run counts only at a height >=
    floor (MAINNET_RUN_MIN_HEIGHT, the rule run_splits already used); a run with no height cannot be classified and is
    left out. A run whose start / last is malformed is skipped (the GT-B56 timestamp guard)."""
    floor = MAINNET_RUN_MIN_HEIGHT if floor is None else int(floor)
    out = []
    for ln in lines:
        try:
            d = json.loads(ln)
        except ValueError:
            continue
        if not (isinstance(d, dict) and d.get('kind') == 'run' and d.get('start') and d.get('last')):
            continue
        try:
            hs, h = float(d.get('avg_hs') or 0), int(d.get('height') or 0)
        except (TypeError, ValueError):
            continue
        t0, t1 = earn_split._tok(d['start']), earn_split._tok(d['last'])
        if hs > 0 and h >= floor and t0 is not None and t1 is not None:
            out.append((t0, t1, hs))
    return sorted(out)


SPLIT_HS_TOL = 0.2     # R34 GT-B97: a REWARD STATS line belongs to a run when its run_H/s is within 20 % of the run's avg_hs


# R34 GT-B97: a run report at a lower height is not a mainnet run (the private sim chain runs at heights < 10^6); a
# classification of run reports, not a read floor (reads use gtlib.node_floor)
MAINNET_RUN_MIN_HEIGHT = 7498540  # literal-ok: node 1's prunedheight, far above any sim height


def run_splits(run_lines, log_lines, floor=MAINNET_RUN_MIN_HEIGHT):
    """R34 GT-B97 (D-GT-75): [(t0, t1, normal_share)] per MAINNET miner run (height >= floor), normal_share = 1 -
    final_hash_fraction of the run's last REWARD STATS line inside [start, last] whose run_H/s is within SPLIT_HS_TOL of
    the run's avg_hs (the sim miners write the same log at ~500 H/s: the rate match keeps their lines out). A run with no
    such line has no split. Pure."""
    stats = []
    for ln in log_lines:
        if 'REWARD STATS' not in ln or 'final_hash_fraction' not in ln:
            continue
        try:
            d = json.loads(ln)
            stats.append((_tlog(d['T']), float(d['run_H/s']), float(d['final_hash_fraction'])))
        except (ValueError, KeyError, TypeError):
            continue
    stats.sort()
    out = []
    for ln in run_lines:
        try:
            r = json.loads(ln)
        except ValueError:
            continue
        if not (isinstance(r, dict) and r.get('kind') == 'run' and r.get('start') and r.get('last')):
            continue
        hs, h = float(r.get('avg_hs') or 0), int(r.get('height') or 0)
        if hs <= 0 or h < floor:
            continue
        t0, t1 = _t(r['start']), _t(r['last'])
        mine = [x for x in stats if t0 <= x[0] <= t1 and abs(x[1] - hs) <= SPLIT_HS_TOL * hs]
        if mine:
            out.append((t0, t1, round(1.0 - mine[-1][2], 4)))
    return sorted(out)


def _tlog(ts):
    """the miner log's timestamp '2026-11-17T06:53:22.377-0800' as epoch seconds. Pure."""
    return datetime.datetime.strptime(ts, '%Y-%m-%dT%H:%M:%S.%f%z').timestamp()


def split_at(splits, t0, t1):
    """the normal_share of the run covering most of [t0, t1] (at least half), or None. Pure."""
    best, cov = None, 0.0
    for a, b, s in splits or []:
        o = max(0.0, min(b, t1) - max(a, t0))
        if o > cov:
            best, cov = s, o
    return best if cov >= 0.5 * (t1 - t0) else None


def rate_normal_split(h, D, block_s, t_normal, share):
    """expected NORMAL miniblocks per second when the miner's measured normal-hash share is `share` (1 -
    final_hash_fraction) instead of the model's t_normal / block_s: our normal-phase rate h x share x block_s / t_normal
    against the network's 9 D / t_normal. Pure."""
    H = 9.0 * D / t_normal
    hn = h * share * block_s / t_normal
    return 9.0 * econsim.our_fraction(hn, H) / block_s        # R36 GT-B147: min(1, hn / H)


def hs_at(runs, t0, t1):
    """the avg_hs of the run covering [t0, t1] (most of it), or None. Pure."""
    best, cov = None, 0.0
    for a, b, h in runs:
        o = max(0.0, min(b, t1) - max(a, t0))
        if o > cov:
            best, cov = h, o
    return best if cov >= 0.5 * (t1 - t0) else None


# R35 GT-B147 (R35-GT22): the fixed-model test read block_s from gt_reward_live.json (59 intervals, 7 days before the
# 164.7 h window) and treated it as exact, so the record's headline said 'inconsistent, p 8.9e-10' from an input error
# (GT-B97 had already found the residual was the model's phase share). Now block_s is econsim.BLOCK_S (one block time),
# t_final keeps its gt_reward_live sample, whose size travels with the result; a phase sample below PHASE_MIN_N blocks
# cannot give the fixed-model test a verdict, and the measured-split test is the headline whenever it exists.
PHASE_MIN_N = 1000


def phases(live, block_s=None):
    """(block_s, t_normal_s, t_final_s) with block_s = econsim.BLOCK_S (or `block_s`) and t_final from a
    gt_reward_live.json aggregate (final_phase_ms_mean). Pure."""
    agg = (live or {}).get('aggregate', {})
    bs = float(block_s or econsim.BLOCK_S)
    final_ms = agg.get('final_phase_ms_mean') or 7863.6
    return bs, max(bs - final_ms / 1000.0, 1.0), final_ms / 1000.0


def phase_sample(live):
    """{'n', 'source', 'heights', 'measured_at_utc'} of the phase split's sample (its block count). Pure."""
    agg = (live or {}).get('aggregate', {})
    n = agg.get('blocks') or (agg.get('block_interval_ms') or {}).get('n')
    return {'n': int(n) if n else 0, 'source': 'harness/runtime/gt_reward_live.json aggregate final_phase_ms_mean',
            'heights': [agg.get('height_first'), agg.get('height_last')], 'measured_at_utc': (live or {}).get('measured_at_utc'),
            'block_s_source': 'econsim.BLOCK_S (consensus_intel 3,000-block window, D-GT-48)'}


def headline(res, n_phase, alpha=0.05):
    """R35 GT-B147: the record's headline verdict. The measured-split test when it ran (its inputs are the run's own
    measured phase split); else the fixed-model verdict, refused as 'not decidable' when the phase sample is below
    PHASE_MIN_N blocks. The fixed-model verdict stays under 'model_verdict'. Pure (edits res in place)."""
    res['model_verdict'] = res.get('verdict')
    res['phase_n'] = int(n_phase)
    ms = res.get('measured_split') or {}
    if ms.get('p_two_sided') is not None:
        res['verdict'] = ('measured split: ' + ('inconsistent with the hashrate prediction (p < 0.05)'
                                                if ms['p_two_sided'] < alpha else 'consistent with the hashrate prediction'))
        res['headline'] = 'measured_split'
    elif int(n_phase) < PHASE_MIN_N and res.get('model_verdict'):
        res['verdict'] = (f'not decidable: the fixed model plugs in a phase split of {int(n_phase)} blocks '
                          f'(< {PHASE_MIN_N}) as exact; run with --miner-log for the measured split')
        res['headline'] = 'none'
    else:
        res['headline'] = 'model'
    return res


def rate_per_s(h, D, block_s, t_normal, t_final):
    """expected miniblocks per second of mining at h H/s against difficulty D (time_to_coins.estimate's model plus
    the final miniblock at 9 D). Pure."""
    H = 9.0 * D / t_normal
    f = econsim.our_fraction(h, H)                         # R36 GT-B147: min(1, h / H)
    return (9.0 * f + h * t_final / (9.0 * D)) / block_s


def difficulty_lookup(samples):
    """a function height -> D from {height: D} samples (nearest sample at or below; the lowest above when none). Pure."""
    hs = sorted(samples)

    def f(h):
        i = bisect.bisect_right(hs, int(h)) - 1
        return samples[hs[max(i, 0)]]
    return f


def _rpc(hostport, method, params=None):
    body = {'jsonrpc': '2.0', 'id': 1, 'method': method}
    if params is not None:
        body['params'] = params
    r = urllib.request.Request(f'http://{hostport}/json_rpc', json.dumps(body).encode(), {'Content-Type': 'application/json'})
    return json.loads(urllib.request.urlopen(r, timeout=30).read())['result']


def rpc_difficulty(rpc, heights, call=None):
    """{height: difficulty} read-only, one GetBlockHeaderByTopoHeight per height (topoheight = height on this chain past HF3; the header's own height is checked).
    R34 GT-B88: refuses (gtlib.BelowFloor, before any header is read) when the lowest height is under the node floor
    gtlib.node_floor(rpc) (was a static 7,498,540). call(hostport, method, params) is injectable (KAT)."""
    sys.path.insert(0, str(ROOT / 'playbooks'))
    import gtlib
    call = call or _rpc
    out = {}
    hs = [int(h) for h in heights]
    if hs:
        fl = gtlib.node_floor(rpc, call)
        gtlib.floor_check(rpc, min(hs), floor=fl)
    for h in hs:
        res = call(rpc, 'DERO.GetBlockHeaderByTopoHeight', {'topoheight': int(h)})
        bh = res['block_header']
        out[int(bh['height'])] = int(bh['difficulty'])
    return out


def windows(rows, unit=None):
    """[(t0, t1, height, mining_s, miniblocks)] of the accepted earn windows (earn_split.measure's rules). Pure apart
    from earn_split.unit_at when unit is None. R36 GT-B147 (R35-GT22 item 6): the windows come from
    earn_split.tick_windows, the shared iterator, so the GT-B56 timestamp guard holds here too (a tick with a missing or
    malformed ts used to raise in the sort key; it is now dropped, and a bad-ts miner event makes its span unknown)."""
    out = []
    for p, q, t0, t1, why, sw in earn_split.tick_windows(rows):
        if why:
            continue
        secs = sum(sw.values())
        u = earn_split.unit_at(q.get('height') or 0, unit)
        mb = sum(max(0, int(q['chain_credited'].get(w, 0)) - int(p['chain_credited'].get(w, 0))) // u
                 for w in q['chain_credited'])
        out.append((t0, t1, int(q.get('height') or 0), secs, mb))
    return out


def analyse(wins, runs, diff_of, block_s, t_normal, t_final, alpha=0.05, splits=None):
    """the realized-vs-expected result over the accepted windows (pure). R34 GT-B97: with `splits` (run_splits), also
    the test against the miner's MEASURED normal-hash share, over the windows that have one (K over the same windows)."""
    K, lam, lam_n, secs, no_hs, hsum = 0, 0.0, 0.0, 0.0, 0, 0.0
    Ks, lam_s, n_s, share_sum, secs_s = 0, 0.0, 0, 0.0, 0.0
    for t0, t1, h, s, mb in wins:
        if s <= 0:
            continue
        hh = hs_at(runs, t0, t1)
        if hh is None:
            no_hs += 1
            continue
        K += mb
        lam += s * rate_per_s(hh, diff_of(h), block_s, t_normal, t_final)
        lam_n += s * rate_per_s(hh, diff_of(h), block_s, t_normal, 0.0)      # the normal slots only (no final term)
        secs += s
        hsum += hh * s
        sh = split_at(splits, t0, t1) if splits else None
        if sh is not None:
            Ks += mb
            lam_s += s * rate_normal_split(hh, diff_of(h), block_s, t_normal, sh)
            n_s += 1
            share_sum += sh * s
            secs_s += s
    # R34f: chain_credited counts the NORMAL miniblocks only: a final miniblock pays its finder nothing (its share goes to
    # the block's integrator, blockchain/transaction_execute.go:147-149 `if mbl.Final { continue }`), so the test is K
    # against the normal-slot expectation; the final term is reported, never tested against the wallet's credits.
    out = {'windows': len(wins), 'no_hashrate': no_hs, 'mining_hours': round(secs / 3600, 3), 'K': K,
           'expected': round(lam_n, 2), 'expected_with_final': round(lam, 2),
           'expected_final_to_integrator': round(lam - lam_n, 2), 'mean_hs': round(hsum / secs) if secs else None}
    if splits is not None:
        ms = {'windows': n_s, 'K': Ks, 'expected': round(lam_s, 2), 'model_normal_share': round(t_normal / block_s, 4),
              'mean_normal_share': round(share_sum / secs_s, 4) if secs_s else None}
        if lam_s > 0:
            slo, shi = garwood(Ks, alpha)
            ms.update(ratio=round(Ks / lam_s, 4), ratio_ci95=[round(slo / lam_s, 4), round(shi / lam_s, 4)],
                      p_two_sided=pois_two_sided(Ks, lam_s))
        out['measured_split'] = ms
    lam = lam_n
    if lam <= 0:
        out['verdict'] = 'no window with a hashrate measurement'
        return out
    lo, hi = garwood(K, alpha)
    p = pois_two_sided(K, lam)
    pw = {'x0.8': round(pois_power(lam, 0.8, alpha), 4), 'x1.25': round(pois_power(lam, 1.25, alpha), 4)}
    out.update(ratio=round(K / lam, 4), K_ci95=[round(lo, 2), round(hi, 2)], ratio_ci95=[round(lo / lam, 4), round(hi / lam, 4)],
               p_two_sided=p, power=pw)
    if p < alpha:
        out['verdict'] = 'inconsistent with the hashrate prediction (p < 0.05)'
    elif min(pw.values()) >= 0.8:
        out['verdict'] = 'consistent (powered: 0.8 x and 1.25 x would be detected with >= 80 %)'
    else:
        out['verdict'] = 'consistent (underpowered at 0.8 x / 1.25 x)'
    return out


def run(events, runs_file, difficulty=None, rpc=None, step=500, unit=None, miner_logs=None):
    rows = [json.loads(x) for x in Path(events).read_text(errors='replace').splitlines() if x.strip()]
    wins = windows(rows, unit)
    runs = miner_runs(Path(runs_file).read_text(errors='replace').splitlines())
    hs = sorted({h for _, _, h, _, _ in wins if h})
    if difficulty is None:
        if not hs:
            return {'verdict': 'no accepted window'}
        want = sorted({max(x, hs[0]) for x in range(hs[0] - hs[0] % step, hs[-1] + 1, step)})
        difficulty = rpc_difficulty(rpc or '127.0.0.1:10102', want)
    live = {}
    try:
        live = json.loads((ROOT / 'harness/runtime/gt_reward_live.json').read_text())
    except (OSError, ValueError):
        pass
    bs, tn, tf = phases(live)
    sample = phase_sample(live)
    splits = None
    if miner_logs:                                     # R34 GT-B97: the miner's measured phase split per run
        lines = [ln for f in miner_logs for ln in Path(f).read_text(errors='replace').splitlines()]
        splits = run_splits(Path(runs_file).read_text(errors='replace').splitlines(), lines)
    res = analyse(wins, runs, difficulty_lookup({int(k): int(v) for k, v in difficulty.items()}), bs, tn, tf, splits=splits)
    if splits is not None:
        res['measured_split']['runs_with_split'] = len(splits)
    res.update(events=Path(events).name, runs=Path(runs_file).name, difficulty_samples=len(difficulty),
               heights=[hs[0], hs[-1]] if hs else None, block_s=round(bs, 3), t_normal_s=round(tn, 3), t_final_s=round(tf, 3),
               phase_sample=sample)
    return headline(res, sample['n'])


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--events', required=True)
    ap.add_argument('--runs', required=True, help='gt-dero-miner.runs.jsonl (the miner run reports)')
    ap.add_argument('--difficulty-file', default=None, help='JSON {height: difficulty} (offline; else read-only RPC)')
    ap.add_argument('--rpc', default='127.0.0.1:10102')
    ap.add_argument('--step', type=int, default=500, help='heights between difficulty samples')
    ap.add_argument('--unit', type=int, default=None)
    ap.add_argument('--out', default=None)
    ap.add_argument('--miner-log', action='append', default=None, help='R34 GT-B97: gt-dero-miner.log (repeatable): the '
                    'REWARD STATS final_hash_fraction per run, for the measured-split test')
    a = ap.parse_args(argv)
    diff = json.loads(Path(a.difficulty_file).read_text()) if a.difficulty_file else None
    res = run(a.events, a.runs, diff, a.rpc, a.step, a.unit, a.miner_log)
    text = json.dumps(res, indent=1, sort_keys=True)
    if ADDR_RX.search(text):
        print('w13_earn: refused: an address would be printed')
        return 6
    print(text)
    if a.out:
        Path(a.out).write_text(text + '\n')
    return 0 if res.get('expected') else 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
