#!/usr/bin/env python3
"""test_consensus_trend_r36.py — KAT: consensus_intel trend books a trend only if two non-overlapping windows agree
(R36 rft §7 B201). harness/intel/consensus_intel.py disjoint_windows / trend.

  T1  overlapping windows never count as two: five captures whose 3,000-block windows overlap give one disjoint window
  T2  a level shift seen in the two newest disjoint windows (both above the reference range) is TREND up; one window
      above (or below) and one inside is NO-TREND; both below is TREND down
  T3  fewer than 4 disjoint windows is NO-DATA, never NO-TREND
  T4  only windows of the same size are compared (a 27,225-block range capture is not one of them)
  T5  the newest capture is always one of the disjoint windows (selection runs from the newest down)
Planted defects: overlap let through, one agreeing window enough, the size filter dropped, the NO-DATA floor dropped,
the selection running from the oldest window up.
  python3 -I harness/kat/test_consensus_trend_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/intel/consensus_intel.py'


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'kct_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def row(last, v, wb=3000, first=True):
    r = {'window_blocks': wb, 'window_height_last': last, 'top1_final_share': v}
    if first:
        r['window_height_first'] = last - wb + 1
    return r


def kats(m):
    out = []
    ov = [row(10_000 + 300 * i, 0.3 + 0.1 * i) for i in range(5)]           # 5 captures, windows overlap
    dw = m.disjoint_windows(ov)
    out.append(('T1', len(dw) == 1 and m.trend(ov)['metrics']['top1_final_share']['grade'] == 'NO-DATA', len(dw)))

    base = [row(3000 * (i + 1), 0.30 + 0.01 * (i % 3)) for i in range(6)]   # reference range 0.30..0.32
    up = base + [row(21_000, 0.40), row(24_000, 0.41)]
    one = base + [row(21_000, 0.40), row(24_000, 0.31)]
    down = base + [row(21_000, 0.20), row(24_000, 0.21)]
    over = base + [row(21_000, 0.40), row(21_500, 0.41)]                   # the "second" window overlaps the first
    one_dn = base + [row(21_000, 0.20), row(24_000, 0.31)]
    g = lambda rs: m.trend(rs)['metrics']['top1_final_share']['grade']   # noqa: E731
    got = (g(up), g(one), g(down), g(over), g(one_dn))
    out.append(('T2', got == ('TREND up', 'NO-TREND', 'TREND down', 'NO-TREND', 'NO-TREND'), got))
    out.append(('T3', g(base[:3]) == 'NO-DATA' and g(base[:4]) == 'NO-TREND', (g(base[:3]), g(base[:4]))))
    mixed = base + [row(21_000, 0.40), row(60_000, 0.50, wb=27_225)]
    out.append(('T4', g(mixed) == 'NO-TREND' and m.trend(mixed)['disjoint'] == 7, (g(mixed), m.trend(mixed)['disjoint'])))
    tail = base + [row(21_000, 0.40), row(21_800, 0.41), row(24_500, 0.42)]  # newest overlaps 21_800 window
    w = m.disjoint_windows(tail)
    out.append(('T5', w[-1][0][1] == 24_500 and g(tail) == 'TREND up', [x[0] for x in w[-3:]]))
    return out


MUTANTS = [
    ("        if first is not None and iv[1] >= first:\n", "        if False:\n", 'overlapping windows counted as disjoint'),
    ("        up = all(v > hi for _, v in new)\n", "        up = any(v > hi for _, v in new)\n", 'one agreeing window books a trend'),
    ("        down = all(v < lo for _, v in new)\n", "        down = any(v < lo for _, v in new)\n", 'one agreeing window books a down trend'),
    ("if r.get('window_blocks') == window and row_interval(r)", "if row_interval(r)", 'windows of other sizes compared'),
    ("        if len(vals) < 4:\n", "        if len(vals) < 3:\n", 'NO-DATA floor lowered (one reference window)'),
    ("key=lambda x: (x[0][1], x[0][0]), reverse=True)", "key=lambda x: (x[0][1], x[0][0]), reverse=False)",
     'selection from the oldest window up (newest capture dropped)'),
]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:300]}")
    src = SRC.read_text()
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(load(src.replace(a, b))))
        except Exception as e:                                       # noqa: BLE001 — a crash is a caught mutant
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 consensus-trend KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
