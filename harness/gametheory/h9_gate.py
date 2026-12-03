#!/usr/bin/env python3
"""h9_gate.py — R36 GT-B82 (child rft; D-GT-50, D-GT-55): the H9 MAT-redemption gate, evaluated from records.

H9 is a grant contract that would redeem gt_attest MAT for DERO at a rate rho (atomic DERO per MAT unit). A DERO value
on MAT makes over-claiming pay, so H9 may exist only while the watcher's measured coverage deters over-claims. The spec
is gametheory/research/r36/h9-mat-redemption.md; this module is its gate, read-only over committed records:

  c_hat     the watcher's DECIDED coverage: outside claims whose decision is decidable under the stated M1 rule
            (gt_external.b60_rule 'ok' or 'over-claim') / outside claims. 'unresolved', 'final-band' (grandfathered,
            never challenged), an off-vocabulary decision (e.g. a pre-R34c 'ambiguous') and None are NOT covered: a
            claim of that shape can never be challenged, so it is never deterred
  c_lo      the one-sided Clopper-Pearson lower bound of c_hat at confidence 1 - alpha (alpha 0.05): a point estimate of
            1.0 over 2 claims is a lower bound of 0.22, never "near 1"
  q         the probability a jury upholds a correct challenge, from the DVM juror-mix record
            (harness/runtime/gt_juror_mix_dvm.json, harness/gametheory/juror_mix.py) at the assumed honest stake share
  caught    c_lo * q
  v*(c)     caught * bond / ((1 - caught) * reward): the MAT value (atomic DERO per MAT unit) below which an over-claim
            has negative expected value. It inverts econsim.m1_critical_bond: inflating by delta pays
            (1 - caught) (k + d) r v - caught (k + d) B, negative iff v < caught B / ((1 - caught) r)
  gate      GO iff every one holds: H9-1 >= N_MIN_CLAIMERS distinct outside claimants (OR-8: k >= 5); H9-2 >= N_MIN_CLAIMS
            outside claims; H9-3 >= MIN_POLLS polls; H9-4 the watch record passes the vocabulary rule and carries its
            two-node read point ('nodes'); H9-5 rho < MARGIN * v*(caught) (a 2x margin, as the enhancement stage sizes
            the bond). Otherwise NO-GO with every failed condition named. A missing input is NO-GO, never GO.

  python3 -I harness/gametheory/h9_gate.py [--watch FILE] [--juror FILE] [--rho R] [--write]   exit 0 GO · 3 NO-GO · 2 no input
KAT: harness/kat/test_h9_gate_r36.py (planted defects caught N/N). Pure apart from reading the records and --write.
"""
import argparse, json, math, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
RT = ROOT / 'harness/runtime'
WATCH = RT / 'gt_watch_mainnet.json'
JUROR = RT / 'gt_juror_mix_dvm.json'
OUT = RT / 'gt_h9_gate_mainnet.json'
DECIDED = ('ok', 'over-claim')                   # decidable under the stated rule (gt_external.b60_rule)
VOCAB = ('ok', 'unresolved', 'final-band', 'over-claim')
ALPHA = 0.05
N_MIN_CLAIMERS = 5                               # OR-8 k-anonymity floor, reused as the population floor
N_MIN_CLAIMS = 20                                # 20/20 decided gives c_lo 0.861 at alpha 0.05
MIN_POLLS = 2
MARGIN = 0.5                                     # rho must stay below half of v*
ATTEST_V4 = {'bond': 100000, 'reward': 100}      # gametheory/contracts/r34/gt_attest_v4.bas Initialize lines 20, 30
RHO_PROPOSED = 0                                 # no rate is proposed while the gate refuses (D-GT-55)


def binom_sf(x, n, p):
    """P(X >= x) for X ~ Binomial(n, p). Pure."""
    if x <= 0:
        return 1.0
    return sum(math.comb(n, i) * p ** i * (1 - p) ** (n - i) for i in range(x, n + 1))


def cp_lower(x, n, alpha=ALPHA):
    """the one-sided Clopper-Pearson lower bound of a proportion x / n (0 when x == 0 or n == 0). Pure."""
    if n <= 0 or x <= 0:
        return 0.0
    if x >= n:
        return alpha ** (1.0 / n)
    lo, hi = 0.0, x / n
    for _ in range(200):
        mid = (lo + hi) / 2
        if binom_sf(x, n, mid) < alpha:
            lo = mid
        else:
            hi = mid
    return lo


def coverage(rows):
    """(decided, outside claims, distinct claimants) of a watch record's rows. Pure."""
    n = len(rows)
    d = sum(1 for r in rows if r.get('decision') in DECIDED)
    who = {str(r.get('label')) for r in rows if r.get('label') is not None}
    return d, n, len(who)


def v_star(caught, bond, reward):
    """the MAT value (atomic DERO per MAT unit) below which an over-claim has negative EV; 0 at caught 0, inf at 1. Pure."""
    if caught <= 0:
        return 0.0
    if caught >= 1:
        return math.inf
    return caught * bond / ((1 - caught) * reward)


def juror_q(jrec, honest_share=0.6):
    """q at the assumed honest stake share: the measured correct-outcome rate of the DVM juror-mix row with the smallest
    honest share >= honest_share; None without a record or a row. Pure."""
    rows = [r for r in (jrec or {}).get('mixes') or [] if isinstance(r.get('honest_share'), (int, float))]
    rows = sorted((r for r in rows if r['honest_share'] >= honest_share), key=lambda r: r['honest_share'])
    return None if not rows else float(rows[0]['q_correct'])


def gate(watch, jrec=None, rho=RHO_PROPOSED, params=None, honest_share=0.6):
    """{verdict GO | NO-GO, conditions [(id, ok, why)], c_hat, c_lo, q, caught, v_star, rho}. Pure."""
    p = dict(ATTEST_V4, **(params or {}))
    conds = []
    if not watch:
        return {'verdict': 'NO-GO', 'conditions': [('H9-0', False, 'no watch record')], 'c_hat': None, 'c_lo': None,
                'q': None, 'caught': None, 'v_star': None, 'rho': rho}
    rows = watch.get('rows') or []
    d, n, k = coverage(rows)
    c_hat = round(d / n, 4) if n else None
    c_lo = cp_lower(d, n)
    q = juror_q(jrec, honest_share)
    caught = c_lo * (q if q is not None else 0.0)
    vs = v_star(caught, p['bond'], p['reward'])
    conds.append(('H9-1', k >= N_MIN_CLAIMERS, f'{k} distinct outside claimant(s) (need >= {N_MIN_CLAIMERS})'))
    conds.append(('H9-2', n >= N_MIN_CLAIMS, f'{n} outside claim(s) (need >= {N_MIN_CLAIMS})'))
    conds.append(('H9-3', int(watch.get('polls') or 0) >= MIN_POLLS, f"{watch.get('polls')} poll(s) (need >= {MIN_POLLS})"))
    off = sorted({str(r.get('decision')) for r in rows if r.get('decision') is not None and r.get('decision') not in VOCAB})
    v_ok = not off and 'nodes' in watch
    conds.append(('H9-4', v_ok, 'vocabulary and two-node read point ok' if v_ok else
                  f"off-vocabulary decision(s) {off} or no 'nodes' read point"))
    conds.append(('H9-q', q is not None, f'juror q {q} at honest share >= {honest_share}' if q is not None else 'no juror-mix record'))
    r_ok = rho < MARGIN * vs
    conds.append(('H9-5', r_ok, f'rho {rho} < {MARGIN} x v* {round(vs, 2) if vs != math.inf else "inf"}' if r_ok else
                  f'rho {rho} >= {MARGIN} x v* {round(vs, 2) if vs != math.inf else "inf"} (c_lo {round(c_lo, 4)}, q {q})'))
    ok = all(c[1] for c in conds)
    return {'verdict': 'GO' if ok else 'NO-GO', 'conditions': conds, 'decided': d, 'outside_claims': n, 'claimants': k,
            'c_hat': c_hat, 'c_lo': round(c_lo, 4), 'q': q, 'caught': round(caught, 4),
            'v_star': None if vs == math.inf else round(vs, 4), 'rho': rho, 'margin': MARGIN, 'alpha': ALPHA}


def record(g, watch):
    return {'record': 'R36 GT-B82 H9 MAT-redemption gate (harness/gametheory/h9_gate.py)',
            'spec': 'gametheory/research/r36/h9-mat-redemption.md', 'watch_height': (watch or {}).get('height'),
            'watch_measured_at': (watch or {}).get('measured_at'), 'attest_scid': (watch or {}).get('attest_scid'),
            **{k: v for k, v in g.items() if k != 'conditions'},
            'conditions': [{'id': i, 'ok': o, 'why': w} for i, o, w in g['conditions']],
            'contract': 'not written, not installed (the gate refuses; D-GT-55)' if g['verdict'] != 'GO' else 'gate passes: a spec review may start'}


def _load(p):
    p = Path(p)
    return json.loads(p.read_text()) if p.exists() else None


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--watch', default=str(WATCH))
    ap.add_argument('--juror', default=str(JUROR))
    ap.add_argument('--rho', type=float, default=RHO_PROPOSED)
    ap.add_argument('--honest-share', type=float, default=0.6)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--out', default=str(OUT))
    a = ap.parse_args(argv)
    w = _load(a.watch)
    if w is None:
        print('h9_gate: no watch record')
        return 2
    g = gate(w, _load(a.juror), a.rho, honest_share=a.honest_share)
    for i, o, why in g['conditions']:
        print(f"{'ok  ' if o else 'FAIL'} {i} {why}")
    print(f"{g['verdict']}  H9: c_hat {g['c_hat']} c_lo {g['c_lo']} q {g['q']} caught {g['caught']} v* {g['v_star']} rho {g['rho']}")
    if a.write:
        Path(a.out).write_text(json.dumps(record(g, w), indent=1) + '\n')
    return 0 if g['verdict'] == 'GO' else 3


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
