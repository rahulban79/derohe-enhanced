#!/usr/bin/env python3
"""juror_mix.py — R36 GT-B158 (child rft; the GT-B1 / GT-B126 juror-mix measurement on gt_attest v4): the M1 juror
game measured in the DVM, compared with the econsim model.

The measurement is dvm/r36_juror_mix_test.go TestR36JurorMixAttestV4 (in-process: no chain, no wallet, no network): for
each juror mix (10 equal-stake jurors: honest, colluding, lazy) one honest claim and one over-claim are disputed on a
fresh gt_attest v4 and every juror's net is read from contract storage. This module compares that measurement with the
econsim M1 model (harness/gametheory/econsim.py):

  J1 payoffs   every coherent juror's net == econsim.m1_juror(...)['coherent'] with pool = the claim's pot and
               others = cwin - w; every incoherent and lazy juror's net == m1_juror(...)['incoherent']; a tie pays 0
  J2 majority  the outcome is correct exactly when the honest REVEALED stake exceeds the colluding stake (a tie is
               undecided, never correct): lazy jurors drop out of the decision but are slashed
  J3 replicator the juror Schelling dynamics: per mix the honest juror's mean net minus the colluder's has the sign
               the model predicts (+ when honest revealed stake is the majority, - when the colluders are, 0 on a tie)
  J4 miners    econsim.m1_replicator with q_jury_correct = the measured q of a mix: honesty is the miners' attractor
               at q = 1 with full coverage, and not at q = 0
Record: harness/runtime/gt_juror_mix_dvm.json (q per mix is the h9_gate 'q' input).

  python3 -I harness/gametheory/juror_mix.py [--measure FILE | --run] [--write]   exit 0 all agree · 3 a check failed · 2 no input
KAT: harness/kat/test_gt_juror_mix_r36.py.
"""
import argparse, json, os, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
OUT = ROOT / 'harness/runtime/gt_juror_mix_dvm.json'
sys.path.insert(0, str(HERE))
import econsim  # noqa: E402

P_V4 = dict(econsim.M1_DEFAULTS, maxmb=9)        # gt_attest v4 Initialize: maxmb 9 (the other defaults are v3's)


def run_go(out_json, env_extra=None, timeout=600):
    """run the DVM measurement; (rc, tail of output). Writes out_json."""
    env = dict(os.environ, GT_JUROR_MIX_OUT=str(out_json), **(env_extra or {}))
    r = subprocess.run(['nice', '-n', '15', 'go', 'test', './dvm', '-run', '^TestR36JurorMixAttestV4$', '-count=1'],
                       cwd=ROOT, env=env, capture_output=True, text=True, timeout=timeout)
    return r.returncode, (r.stdout + r.stderr)[-2000:]


def j1_payoffs(m, p=P_V4):
    bad = []
    stake = int(m['stake'])
    for row in m['mixes']:
        for d in row['disputes']:
            if d['win'] == 2:
                bad += [f"{row['name']}/{d['truth']}: a tie paid {x}" for x in d.get('coherent_net') or [] if x != 0]
                exp = econsim.m1_juror(p, stake, 0, 0)['incoherent']
                bad += [f"{row['name']}/{d['truth']}: lazy on a tie nets {x}, model {exp}" for x in d.get('lazy_net') or [] if x != exp]
                continue
            mod = econsim.m1_juror(p, stake, int(d['cwin']) - stake, int(d['pot']))
            bad += [f"{row['name']}/{d['truth']}: coherent nets {x}, model {mod['coherent']}" for x in d.get('coherent_net') or [] if x != mod['coherent']]
            bad += [f"{row['name']}/{d['truth']}: slashed nets {x}, model {mod['incoherent']}"
                    for x in (d.get('incoherent_net') or []) + (d.get('lazy_net') or []) if x != mod['incoherent']]
    return bad


def predicted_correct(row):
    """the model: the stake-weighted majority of revealed votes decides; a tie is undecided. Pure."""
    return row['honest'] > row['liars']


def j2_majority(m):
    bad = []
    for row in m['mixes']:
        for d in row['disputes']:
            if bool(d['correct']) != predicted_correct(row):
                bad.append(f"{row['name']}/{d['truth']}: correct {d['correct']}, the revealed-majority model says {predicted_correct(row)}")
    return bad


def _mean(xs):
    return sum(xs) / len(xs) if xs else 0.0


def juror_ev(row):
    """(honest juror mean net, colluder mean net) over the mix's disputes. Pure."""
    hon, col = [], []
    for d in row['disputes']:
        coh, inc = d.get('coherent_net') or [], d.get('incoherent_net') or []
        if d['win'] == 2:
            hon += coh[:row['honest']]
            col += coh[row['honest']:]
        elif d['correct']:
            hon += coh
            col += inc
        else:
            hon += inc
            col += coh
    return _mean(hon), _mean(col)


def j3_replicator(m):
    bad, out = [], []
    for row in m['mixes']:
        eh, ec = juror_ev(row)
        sign = (eh > ec) - (eh < ec)
        want = (row['honest'] > row['liars']) - (row['honest'] < row['liars'])
        if row['liars'] == 0:
            want = 1 if row['lazy'] else 0          # nobody to beat: honest gains only from slashed lazy stake
        out.append({'mix': row['name'], 'ev_honest': round(eh, 2), 'ev_colluder': round(ec, 2), 'direction': sign, 'model': want})
        if sign != want:
            bad.append(f"{row['name']}: honest - colluder EV sign {sign}, model {want}")
    return bad, out


def j4_miners(m, mat_value=1000):
    q1 = econsim.m1_replicator(P_V4, mat_value, 1.0, 1.0)
    q0 = econsim.m1_replicator(P_V4, mat_value, 1.0, 0.0)
    per = []
    for row in m['mixes']:
        r = econsim.m1_replicator(P_V4, mat_value, 1.0, float(row['q_correct']))
        per.append({'mix': row['name'], 'q': row['q_correct'], 'honest_attractor': r['honest_attractor']})
    bad = []
    if not q1['honest_attractor']:
        bad.append('miners: honesty is not the attractor at q 1')
    if q0['honest_attractor']:
        bad.append('miners: honesty is the attractor at q 0')
    for x in per:
        if x['honest_attractor'] != (x['q'] >= 1.0):
            bad.append(f"miners: mix {x['mix']} q {x['q']} attractor {x['honest_attractor']}")
    return bad, per


def analyse(m):
    b1, b2 = j1_payoffs(m), j2_majority(m)
    b3, rep = j3_replicator(m)
    b4, mins = j4_miners(m)
    checks = [('J1 payoffs', not b1, b1[:5]), ('J2 majority', not b2, b2[:5]), ('J3 juror replicator', not b3, b3[:5]),
              ('J4 miner replicator', not b4, b4[:5])]
    return {'ok': all(c[1] for c in checks), 'checks': [{'id': i, 'ok': o, 'bad': x} for i, o, x in checks],
            'mixes': [{'name': r['name'], 'honest': r['honest'], 'liars': r['liars'], 'lazy': r['lazy'],
                       'honest_share': r['honest_share'], 'q_correct': r['q_correct'],
                       'wins': [d['win'] for d in r['disputes']]} for r in m['mixes']],
            'juror_replicator': rep, 'miner_replicator': mins}


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--measure', default=None, help='a GT_JUROR_MIX_OUT file (default: --run the DVM test)')
    ap.add_argument('--run', action='store_true')
    ap.add_argument('--write', action='store_true')
    a = ap.parse_args(argv)
    if a.measure:
        p = Path(a.measure)
        if not p.exists():
            print('juror_mix: no measurement'); return 2
    else:
        p = Path(tempfile.mkdtemp(prefix='jm_')) / 'jm.json'
        rc, tail = run_go(p)
        if rc != 0:
            print('juror_mix: the DVM test failed\n' + tail); return 3
    m = json.loads(p.read_text())
    res = analyse(m)
    for c in res['checks']:
        print(f"{'ok  ' if c['ok'] else 'FAIL'} {c['id']} {c['bad'] or ''}")
    for r in res['mixes']:
        print(f"  {r['name']:<9} honest share {r['honest_share']:.1f}: q {r['q_correct']:.2f} wins {r['wins']}")
    if a.write:
        rec = {'record': 'R36 GT-B158 juror mix on gt_attest v4 (DVM, harness/gametheory/juror_mix.py)',
               'source': 'dvm/r36_juror_mix_test.go TestR36JurorMixAttestV4 (in-process; no chain)',
               'contract': m.get('contract'), 'stake': m.get('stake'), 'jurors': m.get('jurors'), 'slash': m.get('slash'), **res}
        OUT.write_text(json.dumps(rec, indent=1) + '\n')
    print(('PASS' if res['ok'] else 'FAIL') + '  juror mix: DVM vs econsim M1')
    return 0 if res['ok'] else 3


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
