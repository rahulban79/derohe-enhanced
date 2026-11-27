#!/usr/bin/env python3
"""w13.py — r34 GT-B13 (artifacts/dero-game-theory-rft.md §7 GT-B13, §8.2 W13): the members' VERIFIED share of the
normal miniblocks in proven gt_pool blocks against the share their hashrate predicts, with an exact confidence interval
and the test's power stated, over every usable mainnet epoch record. Nothing is fetched, nothing is sent.

Why: §8.2 W13 closed on z = +0.01 from 4 / 324 miniblocks in cycle 1. With k = 4 the exact 95 % interval of the share is
about 0.3 %-3.2 %, so that sample cannot tell the prediction from half or three times it (backlog-sim GT-B13). This tool
says what a sample can and cannot show:
  k, n            member miniblocks credited (the re-audit's credits, else the record's audit) over the proven blocks'
                  normal miniblocks (proven blocks x 9; the final miniblock is the integrator's)
  share_ci95      exact (Clopper-Pearson) 95 % interval of k / n
  ratio_ci95      that interval over the expected share p0 (1 = the prediction)
  p_two_sided     the exact binomial test of p = p0
  power           P(the test rejects at 5 %) if the true share were 0.5 x / 2 x the prediction, and the smallest ratios
                  (below and above 1) the sample detects with 80 % power
  verdict         'inconsistent' (p < 0.05), 'consistent (powered)' only when both 0.5 x and 2 x are detected with >= 80 %
                  power, else 'consistent (underpowered)': never "verified" from a sample without the power to see it
Which epochs count: only fixed-depth ("anchors") epochs. A follow-mode epoch (GT-B34) proves only blocks around member
work, so its member share is biased upward by construction; it is listed under `excluded`, never pooled.
The expected share p0 comes from the caller: --our-hs H --net-hs N (p0 = H / N) or --expected-share p0. A rate inferred
from credits (time_to_coins --from-earn-log) would make the test circular and is not accepted as an input.

  python3 -I harness/gametheory/w13.py --our-hs 23200 --net-hs 1890000 [--runtime DIR] [--out FILE]
Exit 0 · 2 no usable epoch / no expected share · 6 an address would be printed.
"""
import argparse, glob, json, math, re, sys
from pathlib import Path
_KIT = str(Path(__file__).resolve().parents[1] / 'kit')
if _KIT not in sys.path:
    sys.path.append(_KIT)
import privkit  # noqa: E402  (R35 B375 FX-GT-11: the shared privacy recogniser)

ROOT = Path(__file__).resolve().parent.parent.parent
RUNTIME = ROOT / 'harness/runtime'
NORMAL_MB = 9                       # normal miniblocks per block (config MINIBLOCK_HIGHDIFF; the 10th is the integrator's)
ALPHA = 0.05
POWER = 0.80
ADDR_RX = privkit.ADDR_RX
BIASED = 'follow mode proves only blocks around member work: the share is biased upward (GT-B34)'


# ---------------------------------------------------------------- exact binomial statistics (pure, stdlib)
def _logpmf(x, n, p):
    if p <= 0.0:
        return 0.0 if x == 0 else -math.inf
    if p >= 1.0:
        return 0.0 if x == n else -math.inf
    return math.lgamma(n + 1) - math.lgamma(x + 1) - math.lgamma(n - x + 1) + x * math.log(p) + (n - x) * math.log1p(-p)


def binom_pmf(x, n, p):
    return math.exp(_logpmf(x, n, p))


def binom_cdf(k, n, p):
    """P(X <= k). Pure."""
    if k < 0:
        return 0.0
    if k >= n:
        return 1.0
    return min(1.0, sum(binom_pmf(x, n, p) for x in range(0, k + 1)))


def binom_sf(k, n, p):
    """P(X >= k), summed over the shorter tail. Pure."""
    if k <= 0:
        return 1.0
    if k > n:
        return 0.0
    if k <= n * p:
        return max(0.0, 1.0 - binom_cdf(k - 1, n, p))
    return min(1.0, sum(binom_pmf(x, n, p) for x in range(k, n + 1)))


def _pvalues(n, p):
    """the exact two-sided p-value of every outcome 0..n: the probability of all outcomes no more likely than it
    (relative tolerance 1e-7, as R's binom.test), O(n log n). Pure."""
    pm = [binom_pmf(x, n, p) for x in range(n + 1)]
    order = sorted(range(n + 1), key=lambda x: pm[x])
    out, acc, i = [0.0] * (n + 1), 0.0, 0
    while i <= n:
        j, lim = i, pm[order[i]] * (1 + 1e-7)
        while j <= n and pm[order[j]] <= lim:
            acc += pm[order[j]]
            j += 1
        for t in range(i, j):
            out[order[t]] = min(1.0, acc)
        i = j
    return out


def binom_two_sided(k, n, p):
    """the exact two-sided p-value of k successes in n at p. Pure."""
    if n == 0:
        return 1.0
    d = binom_pmf(k, n, p)
    return min(1.0, sum(q for q in (binom_pmf(x, n, p) for x in range(n + 1)) if q <= d * (1 + 1e-7)))


def _bisect(f, lo, hi, it=200):
    for _ in range(it):
        mid = (lo + hi) / 2
        if f(mid):
            hi = mid
        else:
            lo = mid
    return (lo + hi) / 2


def clopper_pearson(k, n, alpha=ALPHA):
    """the exact (Clopper-Pearson) 1 - alpha interval of a binomial proportion. Pure."""
    if n <= 0:
        return (0.0, 1.0)
    lo = 0.0 if k == 0 else _bisect(lambda p: binom_sf(k, n, p) >= alpha / 2, 0.0, 1.0)
    hi = 1.0 if k == n else _bisect(lambda p: binom_cdf(k, n, p) <= alpha / 2, 0.0, 1.0)
    return (lo, hi)


def rejection_region(n, p0, alpha=ALPHA):
    """the outcomes x the exact two-sided test at level alpha rejects. Pure."""
    pv = _pvalues(n, p0)
    return [x for x in range(n + 1) if pv[x] < alpha]


def power_at(n, p0, ratio, alpha=ALPHA, region=None):
    """P(reject p = p0 at level alpha) when the true share is ratio * p0 (capped at 1). Pure."""
    p = min(1.0, max(0.0, ratio * p0))
    reg = rejection_region(n, p0, alpha) if region is None else region
    return sum(binom_pmf(x, n, p) for x in reg)


def detectable_ratios(n, p0, power=POWER, alpha=ALPHA):
    """(r_low, r_high): the ratio below 1 / above 1 nearest to 1 at which the test has `power`; None when not reached
    (r_low down to 0, r_high up to 1 / p0). Pure."""
    reg = rejection_region(n, p0, alpha)
    lo = None
    if power_at(n, p0, 0.0, alpha, reg) >= power:
        lo = _bisect(lambda r: power_at(n, p0, r, alpha, reg) < power, 0.0, 1.0, it=60)
    top = 1.0 / p0 if p0 > 0 else 1.0
    hi = None
    if power_at(n, p0, top, alpha, reg) >= power:
        hi = _bisect(lambda r: power_at(n, p0, r, alpha, reg) >= power, 1.0, top, it=60)
    return lo, hi


def chi2_sf(x, df):
    """P(chi-square_df >= x), the regularized upper incomplete gamma Q(df/2, x/2). Pure."""
    if df <= 0:
        return float('nan')
    if x <= 0:
        return 1.0
    a, z = df / 2.0, x / 2.0
    if z < a + 1:                                          # series for P, then 1 - P
        term = s = 1.0 / a
        ap = a
        for _ in range(10000):
            ap += 1
            term *= z / ap
            s += term
            if abs(term) < abs(s) * 1e-15:
                break
        return max(0.0, 1.0 - s * math.exp(-z + a * math.log(z) - math.lgamma(a)))
    b, c, d = z + 1 - a, 1e300, 1.0 / (z + 1 - a)          # continued fraction for Q (Lentz)
    h = d
    for i in range(1, 10000):
        an = -i * (i - a)
        b += 2
        d = an * d + b
        d = 1e-300 if abs(d) < 1e-300 else d
        c = b + an / c
        c = 1e-300 if abs(c) < 1e-300 else c
        d = 1.0 / d
        dl = d * c
        h *= dl
        if abs(dl - 1) < 1e-15:
            break
    return min(1.0, math.exp(-z + a * math.log(z) - math.lgamma(a)) * h)


# ---------------------------------------------------------------- the records
def epoch_rows(runtime=RUNTIME):
    """[{epoch, record, mode, proven, credits, audit_ok, reaudit_ok}] of the mainnet gt_pool epoch records; credits from
    the independent re-audit (gt_pool_reaudit_mainnet_e<epoch>.json) when it exists, else the record's own audit.
    Pure apart from the reads."""
    re_by = {}
    for f in glob.glob(str(Path(runtime) / 'gt_pool_reaudit_mainnet_e*.json')):
        try:
            d = json.loads(Path(f).read_text())
            re_by[int(d['epoch'])] = d
        except (OSError, ValueError, KeyError, TypeError):
            continue
    out = []
    for f in sorted(glob.glob(str(Path(runtime) / 'gt_pool_mainnet_*.json'))):
        try:
            d = json.loads(Path(f).read_text())
        except (OSError, ValueError):
            continue
        if not isinstance(d, dict) or str(d.get('network')) != 'mainnet' or 'epoch' not in d:
            continue
        au = d.get('audit') or {}
        ra = re_by.get(int(d['epoch']))
        src = ra if ra is not None else au
        out.append({'epoch': int(d['epoch']), 'record': Path(f).name, 'mode': d.get('mode') or 'anchors',
                    'proven': int(src.get('proven') or 0), 'credits': int(sum((src.get('credits') or {}).values())),
                    'audit_ok': bool(au.get('ok')), 'reaudit_ok': None if ra is None else bool(ra.get('ok')),
                    'credits_from': 'reaudit' if ra is not None else 'record audit'})
    return out


def usable(row):
    """(True, None) or (False, reason) for one epoch row. Pure."""
    # r34 close (pipeline run 5j S3k PB13): every follow variant is biased, not only 'follow': the event follow records
    # 'follow+chunks' (epochs 19,851 / 19,853 / 19,855) and counted 17 credits of 65 proofs as an unbiased sample
    if str(row['mode']).split('+')[0] == 'follow':
        return False, BIASED
    ok = row['reaudit_ok'] if row['reaudit_ok'] is not None else row['audit_ok']
    if not ok:
        return False, 'no passing audit (re-audit, else the record audit)'
    if row['proven'] <= 0:
        return False, 'no proven block'
    return True, None


def analyse(rows, p0, alpha=ALPHA):
    """the W13 result over the usable rows (pure)."""
    use, excl = [], []
    for r in rows:
        ok, why = usable(r)
        (use if ok else excl).append(r if ok else dict(r, reason=why))
    k = sum(r['credits'] for r in use)
    n = sum(r['proven'] for r in use) * NORMAL_MB
    out = {'epochs_used': [r['epoch'] for r in use], 'excluded': [{'epoch': r['epoch'], 'reason': r['reason']} for r in excl],
           'k': k, 'n': n, 'expected_share': p0}
    if n == 0:
        out['verdict'] = 'no usable epoch'
        return out
    lo, hi = clopper_pearson(k, n, alpha)
    out.update(share=k / n, share_ci95=[lo, hi])
    if not p0:
        out['verdict'] = 'no expected share given'
        return out
    pv = binom_two_sided(k, n, p0)
    reg = rejection_region(n, p0, alpha)
    pw = {'x0.5': power_at(n, p0, 0.5, alpha, reg), 'x2': power_at(n, p0, 2.0, alpha, reg)}
    rl, rh = detectable_ratios(n, p0, POWER, alpha)
    out.update(expected_k=n * p0, ratio=(k / n) / p0, ratio_ci95=[lo / p0, hi / p0], p_two_sided=pv, power=pw,
               detectable_ratio_80=[rl, rh])
    if pv < alpha:
        out['verdict'] = 'inconsistent with the prediction (p < 0.05)'
    elif pw['x0.5'] >= POWER and pw['x2'] >= POWER:
        out['verdict'] = 'consistent (powered: 0.5 x and 2 x would be detected with >= 80 %)'
    else:
        out['verdict'] = ('consistent (underpowered: this sample cannot tell the prediction from '
                          f"{'%.2f' % rl if rl else '0'} x .. {'%.2f' % rh if rh else '>%.0f' % (1 / p0)} x)")
    return out


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--runtime', default=str(RUNTIME))
    ap.add_argument('--our-hs', type=float, default=None, help="the members' measured hashrate H/s (not inferred from credits)")
    ap.add_argument('--net-hs', type=float, default=None, help='the network hashrate H/s over the same window')
    ap.add_argument('--expected-share', type=float, default=None)
    ap.add_argument('--out', default=None, help='write the result here (default: print only)')
    ap.add_argument('--earn-events', default=None, help='r34 close: the live earn events.jsonl: realized vs expected '
                    'miniblocks over the long window (w13_earn.py; needs --miner-runs)')
    ap.add_argument('--miner-runs', default=None, help='gt-dero-miner.runs.jsonl (the miner\'s own hash counts)')
    ap.add_argument('--difficulty-file', default=None)
    a = ap.parse_args(argv)
    if a.earn_events:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import w13_earn
        return w13_earn.main(['--events', a.earn_events, '--runs', a.miner_runs or '']
                             + (['--difficulty-file', a.difficulty_file] if a.difficulty_file else [])
                             + (['--out', a.out] if a.out else []))
    p0 = a.expected_share
    if p0 is None and a.our_hs and a.net_hs:
        p0 = a.our_hs / a.net_hs
    rows = epoch_rows(a.runtime)
    res = analyse(rows, p0)
    res['inputs'] = {'our_hs': a.our_hs, 'net_hs': a.net_hs, 'records': [r['record'] for r in rows]}
    text = json.dumps(res, indent=1, sort_keys=True)
    if ADDR_RX.search(text):
        print('w13: refused: an address would be printed')
        return 6
    print(text)
    if a.out:
        Path(a.out).write_text(text + '\n')
    return 0 if res.get('n') and p0 else 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
