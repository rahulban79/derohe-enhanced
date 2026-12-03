#!/usr/bin/env python3
"""payoff_spread.py — R34 GT-B13 (D-GT-75, artifacts/dero-game-theory-rft.md §7 GT-B13): the spread of REALIZED prize-game
payoffs over the mainnet cycles against what sizing.viability_n expected for the same plan. Read-only: the committed
harness/runtime/gt_cycle_mainnet_*.json records (their `plan`, `payoff_atomic` and per-call `fee`). Nothing is sent.

Why: R32a step 5's m2 and m3 ended at -846 and -608 while sizing passed on expectation; viability_n checks the EXPECTED
net of every participant, and no record held the realized spread against it.

R34 (D-GT-75, 2026-11-22 22:40, the B13 close check): the first version took payoff_atomic as the realized game payoff and
a plan with rounds > 0 as a full game. Both were wrong: (1) the earn job mines to m1..m5, so payoff_atomic holds the
mining credited in the cycle's window (20261119T191800: m1 +165,835, m4 +5,927); the realized GAME payoff is
cycle_audit's net_game_payoff_atomic (payoff minus the chain-measured mined_in_window); (2) five of the six "eligible"
records were audit-only launches that reuse a plan (cycle_audit not_played [attest, prize, service]). A cycle now counts
only with its cycle_audit record and nothing in not_played. The sponsor's expectation uses the record's measured install
fee and the WHOLE setup when the cycle installed (viability_n amortises setup over 3 steps and prices an install at
fee_call); its net is decomposed: expected, realized game-only, the outside keys' funds the contracts kept
(sc_kept_external, credited to the sponsor's side) and the residual.

  eligible   a record whose plan holds principal, sponsor, rounds > 0, bounty and audits (a full game cycle: an
             audit-only round, a drill or an install run has no prize expectation), run on a generation viability_n
             models (MODEL_RUNS: the v3 / v3.4 audit with its entry fee; R32a / R33 cycles are skipped and named)
  expected   viability_n(plan, n, fee_call, fee_call, budgets)['net_atomic'][w] for every participant (the sponsor,
             names[0], is reported apart: its net is the cost of running the game); fee_call = the record's mean `fee`
             per call (the measured fee, never a default); fee_install only moves the sponsor's setup, so the
             participants' expectation does not depend on it; budgets do not enter net (only check e)
  spread     per participant-cycle: realized - expected; over all: n, mean, sd, min, max, the share of
             participant-cycles with realized < 0 while expected >= 0, and the same per cycle

  python3 -I harness/gametheory/payoff_spread.py [--runtime DIR] [--out FILE]
Exit 0 · 2 no eligible record · 6 an address would be printed.
"""
import argparse, glob, json, math, re, sys
from pathlib import Path
_KIT = str(Path(__file__).resolve().parents[1] / 'kit')
if _KIT not in sys.path:
    sys.path.append(_KIT)
import privkit  # noqa: E402  (R35 B375 FX-GT-11: the shared privacy recogniser)

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE))
import sizing  # noqa: E402

ADDR_RX = privkit.ADDR_RX
NEED = ('principal', 'sponsor', 'rounds', 'rbond', 'boost', 'k', 'bond')
# R34 (B13 close check): a prize game with no audit round has a plan without the audit keys (20261121T010441, the v4
# generation's full game: 25 Enter, 6 Draw, 25 Withdraw, cycle_audit not_played []); it was skipped as "not a full game".
# The audit keys default to 0 (no audit expectation, no audit stake) and the row names the defaults
AUDIT_KEYS = ('bounty', 'audits', 'abond')
# viability_n models the v3 contracts (the audit entry fee, gtlib.audit_efee_r): only runs on those generations are
# compared, each with its audit version (r34-mainnet-v3: gt_audit v3.3; r34e-mainnet-v4: gt_audit v3.4, the record's
# contract_versions). The R32a / R33 cycles ran the v2 audit (no entry fee): not modelled, listed as skipped.
MODEL_RUNS = {'r34-mainnet-v3': 33, 'r34e-mainnet-v4': 34}
# R34 GT-B13: the gt_prize generation of each run (sizing.prize_paid: v3.2 caps the paid prize, v3 does not)
PRIZE_RUNS = {'r34-mainnet-v3': 30, 'r34e-mainnet-v4': 32}


def eligible(rec):
    """a full game cycle: the plan names every viability_n input and plays rounds. Pure."""
    p = rec.get('plan') or {}
    return all(p.get(k) is not None for k in NEED) and int(p.get('rounds') or 0) > 0 and bool(rec.get('payoff_atomic'))


def fee_call(rec):
    """the record's mean measured fee per call, or None. Pure."""
    # R34 (B13 close check): an install is not a per-call fee (20191800: 4 installs 94,577 of 161,343 made the mean 1,075.6
    # instead of 457); viability_n prices installs apart (fee_install)
    fs = [int(c['fee']) for c in rec.get('calls') or [] if isinstance(c, dict) and isinstance(c.get('fee'), int) and c['fee'] > 0
          and c.get('entry') != 'install']
    return sum(fs) / len(fs) if fs else None


def audit_of(runtime, name, network='mainnet'):
    """the cycle_audit record of a cycle record (same timestamp, its `record` naming it), or None."""
    f = Path(runtime) / name.replace(f'gt_cycle_{network}_', f'gt_cycle_audit_{network}_')
    try:
        a = json.loads(f.read_text())
    except (OSError, ValueError):
        return None
    return a if Path(str(a.get('record', ''))).name == name else None


def other_games(rec):
    """R36 GT-B113: the plan keys of the service and attest games a cycle record played, from its own calls and params
    (sizing.game_terms): service {fee, rho, commits per wallet, sponsored}; attest {finalizes per wallet}. {} when the
    record played neither. Pure."""
    calls = [c for c in rec.get('calls') or [] if isinstance(c, dict)]
    out = {}
    com = {}
    for c in calls:
        if c.get('sc') == 'service' and c.get('entry') == 'Commit':
            com[c['who']] = com.get(c['who'], 0) + 1
    sp = (rec.get('params') or {}).get('service') or {}
    if com and sp.get('fee') is not None and sp.get('rho') is not None:
        out['service'] = {'fee': int(sp['fee']), 'rho': int(sp['rho']), 'commits': com,
                          'sponsored': any(c.get('sc') == 'service' and c.get('entry') == 'Sponsor' for c in calls)}
    fin = {}
    for c in calls:
        if c.get('sc') == 'attest' and c.get('entry') == 'Finalize':
            fin[c['who']] = fin.get(c['who'], 0) + 1
    if fin:
        out['attest'] = {'finalizes': fin}
    return out


def sponsor_side(rec, fc, plan, n, names, exp_amortised, audit):
    """R34: the sponsor's expected net with the MEASURED install fee and the whole setup when the cycle installed, and the
    decomposition of realized (game-only) - expected. Pure."""
    inst = [int(c['fee']) for c in rec.get('calls') or [] if isinstance(c, dict) and c.get('entry') == 'install' and isinstance(c.get('fee'), int)]
    exp = exp_amortised
    if inst:
        fi = sum(inst) / len(inst)
        v = sizing.viability_n(plan, n, fc, fi, {w: 10 ** 12 for w in names}, deployed=True)
        full = sizing.ladder_setup(fc, fi, finalize=not plan.get('attest'))
        exp = v['net_atomic'][names[0]] - (full - full / 3)          # viability_n's EV amortises setup over 3 steps
    real = int(audit['net_game_payoff_atomic'][names[0]])
    ext = int((audit.get('sum_check') or {}).get('sc_kept_external') or 0)
    return {'wallet': names[0], 'expected': round(exp, 1), 'realized': real, 'installs': len(inst),
            'install_fee_mean': round(sum(inst) / len(inst), 1) if inst else None,
            'mined_in_window': int((audit.get('mined_in_window_atomic') or {}).get(names[0]) or 0),
            'sc_kept_external': ext, 'residual': round(real - exp - ext, 1)}


def cycle(name, rec, audit):
    """{record, n, fee_call, sponsor, rows: [{wallet, expected, realized, diff, mined}]} or None. realized = the GAME
    payoff (cycle_audit net_game_payoff_atomic: the chain-measured mining in the window removed). Pure."""
    fc = fee_call(rec)
    if fc is None:
        return None
    defaults = [k for k in AUDIT_KEYS if (rec.get('plan') or {}).get(k) is None]
    rec = dict(rec, plan=dict(rec['plan'], **{k: 0 for k in defaults}))
    pay = {w: int(v) for w, v in audit['net_game_payoff_atomic'].items()}
    mined = audit.get('mined_in_window_atomic') or {}
    ws = rec.get('wallets') if isinstance(rec.get('wallets'), list) else []
    # R36 GT-B112: the cycle's own wallet order (names[0] = the sponsor); the old m<i> sort raised on other names
    names = [w for w in ws if w in pay] + sorted((w for w in pay if w not in ws), key=lambda w: (0, int(w[1:]), '') if w[1:].isdigit() else (1, 0, w))
    n = len(names)
    zp = (rec.get('params') or {}).get('prize') or {}       # the record's own gt_prize fee / maxn (SetFees / SetParams)
    plan = dict(rec['plan'], aver=MODEL_RUNS[rec.get('run')], pver=PRIZE_RUNS[rec.get('run')],
                pfee=int(zp.get('fee', sizing.PRIZE_FEE)), pmaxn=int(zp.get('maxn', sizing.PRIZE_MAXN)))
    plan.update(other_games(rec))                           # R36 GT-B113: the service / attest games the cycle played
    v = sizing.viability_n(plan, n, fc, fc, {w: 10 ** 12 for w in names}, deployed=True)
    exp = v['net_atomic']
    rows = [{'wallet': w, 'expected': exp[w], 'realized': int(pay[w]), 'diff': round(int(pay[w]) - exp[w], 1),
             'mined': int(mined.get(w) or 0)} for w in names[1:]]
    return {'record': name, 'run': rec.get('run'), 'audit_version': plan['aver'], 'n': n, 'fee_call': round(fc, 1), 'viable': v['ok'],
            'plan_defaults': defaults,
            'sponsor': sponsor_side(rec, fc, plan, n, names, exp[names[0]], audit), 'rows': rows}


def _betainc(a, b, x):
    """the regularized incomplete beta I_x(a, b) (continued fraction, Numerical Recipes betacf). Pure."""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    lbt = math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b) + a * math.log(x) + b * math.log(1.0 - x)
    if x > (a + 1.0) / (a + b + 2.0):
        return 1.0 - _betainc(b, a, 1.0 - x)
    tiny, c, d = 1e-300, 1.0, 1.0 - (a + b) * x / (a + 1.0)
    d = 1.0 / (d if abs(d) > tiny else tiny)
    h = d
    for m in range(1, 400):
        for aa in (m * (b - m) * x / ((a + 2 * m - 1) * (a + 2 * m)), -(a + m) * (a + b + m) * x / ((a + 2 * m) * (a + 2 * m + 1))):
            d = 1.0 + aa * d
            d = 1.0 / (d if abs(d) > tiny else tiny)
            c = 1.0 + aa / c
            c = c if abs(c) > tiny else tiny
            h *= d * c
        if abs(d * c - 1.0) < 3e-16:
            break
    return math.exp(lbt) * h / a


def t_two_sided(t, df):
    """the two-sided p of Student's t with df degrees of freedom: I_{df / (df + t^2)}(df / 2, 1 / 2). Pure."""
    if df <= 0:
        return 1.0
    return min(1.0, _betainc(df / 2.0, 0.5, df / (df + t * t)))


# R36 GT-B147 (R35-GT22 item 4): the old headline, 'realized < 0 while expected >= 0', is 0 by construction whenever no
# participant was expected >= 0 (both mainnet cycles: viable false, every participant expected < 0), so it could never
# say anything. The headline is now a per-cycle BIAS test of the model: in each cycle the one-sample t test of the
# participants' realized - expected (H0: mean 0, df = participants - 1), Holm-corrected over the cycles. The prize
# lottery moves money between the participants of one cycle, so the per-cycle mean is the model's bias plus a small
# remainder; the old count is kept, with its share None (not 0) when no participant was expected >= 0.
def bias_test(cycles, alpha=0.05):
    """{'per_cycle': [{record, n, mean_diff, se, t, p, p_holm}], 'verdict', 'alpha'}. Pure."""
    rows = []
    for c in cycles:
        d = [float(r['diff']) for r in c['rows']]
        n = len(d)
        if n < 2:
            rows.append({'record': c['record'], 'n': n, 'mean_diff': round(d[0], 1) if d else None, 'p': None})
            continue
        m = sum(d) / n
        sd = math.sqrt(sum((x - m) ** 2 for x in d) / (n - 1))
        se = sd / math.sqrt(n)
        t = (m / se) if se > 0 else (0.0 if m == 0 else math.copysign(float('inf'), m))
        p = 0.0 if math.isinf(t) else t_two_sided(t, n - 1)
        rows.append({'record': c['record'], 'n': n, 'mean_diff': round(m, 1), 'se': round(se, 1),
                     't': None if math.isinf(t) else round(t, 3), 'p': p})
    tested = [r for r in rows if r.get('p') is not None]
    order = sorted(range(len(tested)), key=lambda i: tested[i]['p'])
    run = 0.0
    for rank, i in enumerate(order):
        run = max(run, min(1.0, (len(tested) - rank) * tested[i]['p']))
        tested[i]['p_holm'] = run
    biased = [r for r in tested if r['p_holm'] < alpha]
    if not tested:
        verdict = 'not decidable: no cycle with >= 2 participants'
    elif biased:
        verdict = ('model biased: realized - expected differs from 0 in ' + ', '.join(f"{r['record']} (mean {r['mean_diff']}, "
                   f"Holm p {r['p_holm']:.3g})" for r in biased))
    else:
        verdict = f'no model bias detected in {len(tested)} cycle(s) (every Holm-corrected per-cycle t p >= {alpha})'
    return {'test': 'per-cycle one-sample t of realized - expected (participants), Holm over cycles', 'alpha': alpha,
            'per_cycle': rows, 'verdict': verdict}


def summary(cycles):
    """the spread over every participant-cycle, and the per-cycle bias test as the headline (R36 GT-B147). Pure."""
    d = [r['diff'] for c in cycles for r in c['rows']]
    if not d:
        return {'participant_cycles': 0}
    mean = sum(d) / len(d)
    sd = math.sqrt(sum((x - mean) ** 2 for x in d) / (len(d) - 1)) if len(d) > 1 else 0.0
    neg = [r for c in cycles for r in c['rows'] if r['realized'] < 0 <= r['expected']]
    eligible_ge0 = sum(1 for c in cycles for r in c['rows'] if r['expected'] >= 0)
    bt = bias_test(cycles)
    return {'participant_cycles': len(d), 'mean_diff': round(mean, 1), 'sd_diff': round(sd, 1), 'min_diff': min(d),
            'max_diff': max(d), 'realized_below_0_while_expected_ge_0': len(neg),
            'expected_ge_0_rows': eligible_ge0,
            'share_below_0_while_expected_ge_0': round(len(neg) / len(d), 4) if eligible_ge0 else None,
            'cycles_with_such_a_participant': sum(1 for c in cycles if any(r['realized'] < 0 <= r['expected'] for r in c['rows'])),
            'bias': bt, 'headline': bt['verdict']}


def verdict(summ, cycles, required=4, sigma=2.0):
    """R36 GT-B112: can the corrected expectation be told from the realized game payoffs at `sigma`? The test is on the
    mean participant diff (realized - expected) over n participant-cycles: |mean| > sigma sd / sqrt(n) says the model
    is off (DIFFERENT), else CONSISTENT; with fewer than `required` full cycles it is NOT-DECIDABLE (the plan's power
    bound, GT-B112: >= 4). n_needed = the participant-cycles at which the measured sd would resolve the measured mean,
    ceil((sigma sd / |mean|)^2), and cycles_needed its cycles at the measured participants per cycle. Pure."""
    n = int(summ.get('participant_cycles') or 0)
    out = {'sigma': sigma, 'cycles': int(cycles), 'cycles_required': int(required), 'participant_cycles': n}
    if n < 2:
        return dict(out, verdict='NOT-DECIDABLE', why='fewer than 2 participant-cycles')
    mean, sd = float(summ['mean_diff']), float(summ['sd_diff'])
    se = sd / math.sqrt(n)
    out.update({'mean_diff': mean, 'sd_diff': sd, 'se_mean': round(se, 1), 'z': round(mean / se, 3) if se else None,
                'band': [round(mean - sigma * se, 1), round(mean + sigma * se, 1)]})
    per = n / max(1, int(cycles))
    out['n_needed'] = math.ceil((sigma * sd / abs(mean)) ** 2) if mean else None
    out['cycles_needed'] = math.ceil(out['n_needed'] / per) if out['n_needed'] else None
    if int(cycles) < int(required):
        return dict(out, verdict='NOT-DECIDABLE', why=f'{cycles} full cycles < the {required} required (GT-B112)')
    if se == 0:
        return dict(out, verdict='DIFFERENT' if mean else 'CONSISTENT', why='sd 0')
    if abs(mean) > sigma * se:
        return dict(out, verdict='DIFFERENT', why=f'|mean| {abs(mean):.1f} > {sigma} x se {se:.1f}: the model is off at {sigma} sigma')
    return dict(out, verdict='CONSISTENT', why=f'|mean| {abs(mean):.1f} <= {sigma} x se {se:.1f}: 0 inside the {sigma}-sigma band')


def measure(runtime, network='mainnet', required=4):
    cyc, skipped = [], []
    for f in sorted(glob.glob(str(Path(runtime) / f'gt_cycle_{network}_*.json'))):
        try:
            rec = json.loads(Path(f).read_text())
        except (OSError, ValueError):
            skipped.append((Path(f).name, 'unreadable'))
            continue
        if not eligible(rec):
            skipped.append((Path(f).name, 'not a full game cycle'))
            continue
        if rec.get('run') not in MODEL_RUNS:
            skipped.append((Path(f).name, f"run {rec.get('run')}: a contract generation viability_n does not model (pre-v3 audit)"))
            continue
        au = audit_of(runtime, Path(f).name, network)
        if au is None or au.get('net_game_payoff_atomic') is None:
            skipped.append((Path(f).name, 'no cycle_audit record: the mining in its window is not separable from the payoff'))
            continue
        if au.get('sum_check', {}).get('not_played'):
            skipped.append((Path(f).name, f"not a full game cycle: contracts not played {au['sum_check']['not_played']} (cycle_audit)"))
            continue
        try:
            c = cycle(Path(f).name, rec, au)
        except (KeyError, ValueError, TypeError, ZeroDivisionError) as ex:     # one bad record never stops the measure
            skipped.append((Path(f).name, f'model error {type(ex).__name__}: {ex}'[:160]))
            continue
        (cyc.append(c) if c else skipped.append((Path(f).name, 'no measured fee')))
    sm = summary(cyc)
    return {'network': network, 'cycles': cyc, 'skipped': [{'record': a, 'why': b} for a, b in skipped], 'summary': sm,
            'verdict': verdict(sm, len(cyc), required)}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--runtime', default=str(ROOT / 'harness/runtime'))
    ap.add_argument('--out', default=None)
    ap.add_argument('--network', choices=['sim', 'testnet', 'mainnet'], default='mainnet', help='R36 GT-B112: the records '
                    'gt_cycle_<network>_*.json and their gt_cycle_audit_<network>_*.json')
    ap.add_argument('--model-run', action='append', default=[], help='R36 GT-B112: RUN=AVER:PVER, a run viability_n models '
                    '(e.g. a sim pre-flight run on the v3.4 audit / v3.2 prize: RUN=34:32)')
    ap.add_argument('--cycles-required', type=int, default=4, help='R36 GT-B112: full cycles before a 2-sigma verdict (default 4)')
    a = ap.parse_args(argv)
    for x in a.model_run:
        try:
            run, vv = x.split('=', 1)
            av, pv = (int(y) for y in vv.split(':'))
        except ValueError:
            print(f'--model-run {x!r}: want RUN=AVER:PVER'); return 2
        MODEL_RUNS[run], PRIZE_RUNS[run] = av, pv
    res = measure(a.runtime, a.network, a.cycles_required)
    text = json.dumps(res, indent=1, sort_keys=True)
    if ADDR_RX.search(text):
        print('payoff_spread: refused: an address would be printed')
        return 6
    print(json.dumps(res['summary'], sort_keys=True))
    print(json.dumps(res['verdict'], sort_keys=True))
    if a.out:
        Path(a.out).write_text(text + '\n')
    return 0 if res['cycles'] else 2


if __name__ == '__main__':
    sys.exit(main())
