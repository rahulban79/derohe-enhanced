#!/usr/bin/env python3
"""test_gt_w13_split_r34h.py — KAT: w13_earn's measured-split test (R34 GT-B97, D-GT-75, 2026-11-22: the earn rate read
0.882 of the model because the model's normal-phase share t_normal / block_s = 0.560 is not the miner's normal-hash
share; with the measured share (1 - final_hash_fraction, mean 0.4849 over 420 mainnet runs) the ratio is 1.017,
CI 0.976-1.060, p 0.42).

  S1 run_splits: a mainnet run gets 1 - the final_hash_fraction of its LAST matching REWARD STATS line; a sim line in
     the same window (run_H/s 530 vs avg_hs 22,330) and a line outside the window are ignored; a sim run (height below
     the floor) gets no split
  S2 rate_normal_split equals the model's normal rate when share = t_normal / block_s, and scales with the share
  S3 analyse: K equal to the split expectation gives measured_split ratio ~1 while the model ratio is share / model
     share; windows without a split are left out of measured_split (K counted over the same windows)
Planted defects: the rate match is dropped (a sim line is taken); the first line is taken, not the last; the split
expectation uses the model share; measured_split counts K over every window.
  python3 -I harness/kat/test_gt_w13_split_r34h.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, json, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
W = ROOT / 'harness/gametheory/w13_earn.py'


def load(src=None):
    sys.path.insert(0, str(W.parent))
    spec = importlib.util.spec_from_file_location('w13e_split_kat', W)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(W)
    exec(compile(src if src is not None else W.read_text(), str(W), 'exec'), m.__dict__)
    return m


def L(ts, hs, ff):
    return json.dumps({'L': 'INFO', 'T': ts, 'M': 'REWARD STATS', 'run_H/s': str(hs), 'final_hash_fraction': str(ff)})


RUN = json.dumps({'kind': 'run', 'start': '2026-11-22T14:00:00-08:00', 'last': '2026-11-22T14:20:00-08:00', 'avg_hs': 22330, 'height': 7940000})
SIMRUN = json.dumps({'kind': 'run', 'start': '2026-11-22T14:00:00-08:00', 'last': '2026-11-22T14:20:00-08:00', 'avg_hs': 530, 'height': 540})
LOG = [L('2026-11-22T13:59:00.000-0800', 22300, '0.900'),          # before the window
       L('2026-11-22T14:05:00.000-0800', 22310, '0.600'),          # first matching
       L('2026-11-22T14:15:00.000-0800', 22340, '0.520'),          # last matching -> share 0.48
       L('2026-11-22T14:19:00.000-0800', 530, '0.100'),            # a sim miner in the same log, later still
       L('2026-11-22T14:21:00.000-0800', 22300, '0.300')]          # after the window


def kats(m):
    out = []
    sp = m.run_splits([RUN, SIMRUN], LOG)
    out.append(('S1', len(sp) == 1 and sp[0][2] == 0.48, sp))
    bs, tn, D, h = 17.874, 10.011, 3.3e6, 22330.0
    a = m.rate_normal_split(h, D, bs, tn, tn / bs)
    b = m.rate_per_s(h, D, bs, tn, 0.0)
    c = m.rate_normal_split(h, D, bs, tn, 0.48)
    out.append(('S2', abs(a - b) / b < 1e-9 and abs(c / a - 0.48 / (tn / bs)) < 1e-3, (a, b, c)))
    t0 = m._t('2026-11-22T14:00:00-08:00')
    n_split, n_free = 1000, 200                       # 1,000 windows inside the run's split, 200 outside it
    lam_split = n_split * 60.0 * c
    k = int(round(lam_split))
    wins = [(t0 + 60 * i, t0 + 60 * (i + 1), 7940000, 60.0, 1 if i < k else 0) for i in range(n_split)]
    wins += [(t0 + 60 * (n_split + i), t0 + 60 * (n_split + i + 1), 7940000, 60.0, 7) for i in range(n_free)]
    runs = [(t0 - 10, t0 + 60 * (n_split + n_free) + 10, h)]
    res = m.analyse(wins, runs, lambda _h: D, bs, tn, 7.863, splits=[(t0 - 10, t0 + 60 * n_split, 0.48)])
    ms = res.get('measured_split') or {}
    model_ratio_split_windows = k / (n_split * 60.0 * b)
    out.append(('S3', ms.get('windows') == n_split and ms.get('K') == k and abs(ms.get('expected', 0) - lam_split) < 0.01
                and ms.get('mean_normal_share') == 0.48 and abs(ms.get('ratio', 0) - 1.0) < 0.01
                and abs(model_ratio_split_windows - 0.48 / (tn / bs)) < 0.01 and res.get('K') == k + 7 * n_free,
                (ms, k, round(lam_split, 2), round(model_ratio_split_windows, 4))))
    return out


MUTANTS = [
    ("        mine = [x for x in stats if t0 <= x[0] <= t1 and abs(x[1] - hs) <= SPLIT_HS_TOL * hs]\n",
     "        mine = [x for x in stats if t0 <= x[0] <= t1]\n", 'the rate match is dropped (a sim line is taken)'),
    ("            out.append((t0, t1, round(1.0 - mine[-1][2], 4)))\n", "            out.append((t0, t1, round(1.0 - mine[0][2], 4)))\n",
     'the first line is taken, not the last'),
    ("            lam_s += s * rate_normal_split(hh, diff_of(h), block_s, t_normal, sh)\n",
     "            lam_s += s * rate_normal_split(hh, diff_of(h), block_s, t_normal, t_normal / block_s)\n",
     'the split expectation uses the model share'),
    ("            Ks += mb\n", "            pass\n        if True:\n            Ks += mb\n        if sh is not None:\n", 'measured_split counts K over every window'),
]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:220]}")
    src = W.read_text()
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(load(src.replace(a, b))))
        except Exception as e:                 # a crash is INVALID, not CAUGHT
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34h w13 measured-split KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
