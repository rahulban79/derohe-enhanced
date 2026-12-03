#!/usr/bin/env python3
"""test_consensus_cadence_r36.py — KAT: R36 GT-B156. harness/intel/consensus_cadence.py (G26k, the <= 12 h cadence
with a 0-gap gate, and its scheduler) and harness/intel/disclosure_s7.py (disclosure_track --live as a fail-closed S7
step per GT epoch). Offline: synthetic series rows, fake capture/gate runners, a fake clock, a fake live read.

  C1  two in-round tip captures 11 h apart with overlapping 3,000-block windows, newest 1 h old -> PASS
  C2  planted gap: the second window starts 50 heights after the first ends -> FAIL (gap named)
  C3  13 h between the captures -> FAIL (1 consecutive point)
  C4  one in-round point only -> FAIL; none -> FAIL
  C5  the newest capture 13 h old at judgement time -> FAIL (the cadence stopped)
  C6  a range (backfill) row fills a gap between two tip points (counts toward coverage) but is never a cadence point:
      tip + range alone -> FAIL; tip, range, tip with the range closing the gap -> PASS
  C7  pre-round captures are not cadence points (two pre-round + one in-round -> FAIL)
  C8  the scheduler: count 2, a fake clock: 2 slots, captures_ok 2, the second slot starts every_h after the first,
      DONE written, progress counters persisted; a failing capture is retried --retries times after --retry-min and
      counted captures_failed; rc 5 (an OBSERVED detector, capture written) counts as a capture
  C10 as-of: a capture dated after the judgement time is not a point (a replay at a past time)
  C11 _sub (R36 G33 L3): a step that outlives its timeout is killed and returns rc 124 (a failed capture the loop
      retries) within seconds, its log names the kill; a step that exits returns its own rc
  C9  plan writes loop.cmd without nohup/& and the stallwatch line is alert-only (--max-restarts 0) with a stall bound
      above the cadence
  S1  disclosure_s7: live ok True, segment covers both round GT records -> PASS (exit 0)
  S2  live ok None (node unreadable) -> FAIL F1; live raises -> FAIL F1
  S3  live ok False -> FAIL F2
  S4  a round GT record ends above segment_to -> FAIL F4; a record starting below segment_from -> FAIL F4
  S5  a pre-round GT record outside the segment is ignored; a round record without integer heights -> FAIL F4
  S6  segment lines absent from the live record -> FAIL F3
  S7  an epoch outside the live segment but inside an earlier CLEAN disclosure_live segment (a derod restart) -> PASS;
      the same earlier segment with alerts 1 (not clean) -> FAIL F4
  S8  (R36 B404) an epoch outside every live segment but inside a CLEAN archive segment of the newest
      emission_coverage_*.json -> PASS; the same segment with alerts 1 but recorded 'clean': True -> FAIL F4 (re-judged
      from its fields, the recorded flag never trusted); an older coverage file that covers it is not read
Planted defects: one per condition (each anchor occurs exactly once in its module).
  python3 -I harness/kat/test_consensus_cadence_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import datetime, importlib.util, json, sys, tempfile, time, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
CAD = ROOT / 'harness/intel/consensus_cadence.py'
DS7 = ROOT / 'harness/intel/disclosure_s7.py'
CI = ROOT / 'harness/intel/consensus_intel.py'
UTC = datetime.timezone.utc


def load(path, src=None):
    spec = importlib.util.spec_from_file_location(f'kcc_{uuid.uuid4().hex[:6]}', path)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(path)
    exec(compile(src if src is not None else path.read_text(), str(path), 'exec'), m.__dict__)
    return m


CIM = load(CI)
T0 = datetime.datetime(2026, 11, 28, 0, 0, tzinfo=UTC)          # synthetic round start


def row(h_first, h_last, hours, mode='tip'):
    t = T0 + datetime.timedelta(hours=hours)
    return {'ts': t.strftime('%Y%m%dT%H%M%SZ'), 'captured': t.isoformat(), 'mode': mode,
            'window_height_first': h_first, 'window_height_last': h_last, 'window_blocks': h_last - h_first + 1}


def gate(m, rows, now_h, **kw):
    return m.cadence_gate(rows, T0, T0 + datetime.timedelta(hours=now_h), CIM, **kw)


def kats_cad(m):
    out = []
    A, B = row(100_000, 102_999, 1), row(102_100, 105_099, 12)        # 11 h apart, overlap (~2,100 blocks/11 h)
    ok, d, i = gate(m, [A, B], 13)
    out.append(('C1 11 h, overlapping -> PASS', ok and i['run'] == 2 and not i['gaps'], d))
    Bg = row(103_050, 106_049, 12)
    ok, d, i = gate(m, [A, Bg], 13)
    out.append(('C2 planted gap -> FAIL', not ok and i['gaps'] == [[103_000, 103_049]], d))
    B13 = row(102_100, 105_099, 14)
    ok, d, i = gate(m, [A, B13], 15)
    out.append(('C3 13 h interval -> FAIL', not ok and i['run'] == 1, d))
    ok1, d1, _ = gate(m, [A], 2)
    ok0, d0, _ = gate(m, [], 2)
    out.append(('C4 one point / none -> FAIL', not ok1 and not ok0, d1 + ' | ' + d0))
    ok, d, i = gate(m, [A, B], 25)
    out.append(('C5 newest 13 h old -> FAIL', not ok and 'stopped' in d, d))
    R = row(103_000, 103_049, 6, mode='range')
    okr, dr, _ = gate(m, [A, R], 7)
    ok, d, i = gate(m, [A, R, Bg], 13)
    out.append(('C6 range fills coverage, never a point', (not okr) and ok and i['run'] == 2 and not i['gaps'], dr + ' | ' + d))
    P1, P2 = row(90_000, 92_999, -20), row(92_000, 94_999, -9)
    ok, d, i = gate(m, [P1, P2, A], 2)
    out.append(('C7 pre-round rows are not points', not ok and i['points'] == 1, d))
    ok, d, i = gate(m, [A, B, row(105_000, 107_999, 30)], 13)
    out.append(('C10 a row captured after now is not judged', ok and i['points'] == 2, d))
    # C8 the scheduler
    tmp = Path(tempfile.mkdtemp(prefix='kat_cad_'))
    clk = {'t': 1_000_000.0}
    starts, sleeps = [], []

    def run_ok():
        starts.append(clk['t'])
        clk['t'] += 120
        return 0

    def sleep(s):
        sleeps.append(s)
        clk['t'] += s

    n = m.loop(tmp / 's1', every_h=12, count=2, run=run_ok, gate=lambda: 0, sleep=sleep, clock=lambda: clk['t'])
    pr = json.loads((tmp / 's1/progress.json').read_text())
    c8a = (n == 2 and pr['slots'] == 2 and pr['captures_ok'] == 2 and (tmp / 's1/DONE').exists()
           and len(starts) == 2 and abs(starts[1] - starts[0] - 12 * 3600) < 1)
    seq = iter([2, 2, 0, 5])
    n2 = m.loop(tmp / 's2', every_h=12, count=2, run=lambda: next(seq), gate=None, sleep=sleep, clock=lambda: clk['t'],
                retry_min=10, retries=3)
    pr2 = json.loads((tmp / 's2/progress.json').read_text())
    c8b = n2 == 2 and pr2['captures_failed'] == 2 and pr2['runs'] == 4 and 600 in sleeps
    seqf = iter([2] * 10)
    n3 = m.loop(tmp / 's3', every_h=12, count=1, run=lambda: next(seqf), gate=None, sleep=sleep, clock=lambda: clk['t'],
                retry_min=10, retries=3)
    pr3 = json.loads((tmp / 's3/progress.json').read_text())
    c8c = n3 == 0 and pr3['runs'] == 4 and pr3['captures_failed'] == 4
    out.append(('C8 scheduler slots / retries / rc 5', c8a and c8b and c8c, {'a': c8a, 'b': c8b, 'c': c8c, 'pr': pr, 'pr2': pr2, 'pr3': pr3}))
    cmd, sw = m.plan(ROOT, tmp / 'p', 2, 12)
    c9 = ('--max-restarts 0' in sw and f'--stall-s {12 * 3600 + 3600}' in sw and 'consensus_cadence.py loop' in cmd
          and '--counter captures_ok' in sw)
    rc = m.main(['plan', '--state', str(tmp / 'p2'), '--root', str(ROOT)], out=lambda *_: None)
    lc = (tmp / 'p2/loop.cmd').read_text() if (tmp / 'p2/loop.cmd').exists() else ''
    out.append(('C9 plan / loop.cmd', c9 and rc == 0 and 'nohup' not in lc and not lc.strip().endswith('&') and 'loop --state' in lc,
                {'sw': sw[-160:], 'lc': lc[:160]}))
    lg = tmp / 'sub.log'
    t0 = time.monotonic()
    rh = m._sub([sys.executable, '-c', 'import time; time.sleep(5)'], tmp, lg, timeout=0.3)
    dt = time.monotonic() - t0
    r3 = m._sub([sys.executable, '-c', 'raise SystemExit(3)'], tmp, lg, timeout=30)
    out.append(('C11 _sub bounded: hung step -> rc 124', rh == 124 and dt < 4 and r3 == 3 and 'rc 124' in lg.read_text(),
                {'rc': rh, 's': round(dt, 2), 'rc3': r3}))
    return out


class FakeDT:
    def __init__(self, root, ok=True, seg=(7_960_000, 7_970_000), raise_=False):
        self.root, self.ok, self.seg, self.raise_ = root, ok, seg, raise_

    def run_live(self, root, **kw):
        if self.raise_:
            raise ConnectionRefusedError('node down')
        f = Path(root) / 'harness/runtime' / f'disclosure_live_{uuid.uuid4().hex[:6]}.txt'
        lines = ['disclosure_track live read (fake)']
        if self.seg is not None:
            lines += [f'audit.segment_from {self.seg[0]}', f'audit.segment_to {self.seg[1]}']
        f.write_text('\n'.join(lines) + '\n')
        return {'file': str(f.relative_to(root)), 'ok': self.ok, 'checks': [('S5 alerts 0', self.ok is not False, '')]}


def ds7_root(recs):
    r = Path(tempfile.mkdtemp(prefix='kat_ds7_'))
    (r / 'harness/runtime').mkdir(parents=True)
    for name, a, b in recs:
        (r / 'harness/runtime' / name).write_text(json.dumps({'start_height': a, 'end_height': b}))
    return r


def run_ds7(m, root, dt):
    lines = []
    rc = m.main(['--root', str(root), '--since', T0.isoformat()], out=lines.append, dt=dt)
    return rc, ' '.join(lines)


def kats_ds7(m):
    out = []
    good = [('gt_pool_mainnet_20261128T024814.json', 7_963_342, 7_963_741), ('gt_cycle_mainnet_20261128T050000.json', 7_964_754, 7_964_857)]
    r = ds7_root(good)
    rc, d = run_ds7(m, r, FakeDT(r))
    out.append(('S1 covered -> PASS', rc == 0 and '2 GT epoch' in d, d))
    rc1, d1 = run_ds7(m, r, FakeDT(r, ok=None))
    rc2, d2 = run_ds7(m, r, FakeDT(r, raise_=True))
    out.append(('S2 no reading -> FAIL F1', rc1 == 3 and 'F1' in d1 and rc2 == 3 and 'F1' in d2, d1 + ' | ' + d2))
    rc, d = run_ds7(m, r, FakeDT(r, ok=False))
    out.append(('S3 ok False -> FAIL F2', rc == 3 and 'F2' in d, d))
    rc1, d1 = run_ds7(m, r, FakeDT(r, seg=(7_960_000, 7_964_800)))
    rc2, d2 = run_ds7(m, r, FakeDT(r, seg=(7_963_400, 7_970_000)))
    out.append(('S4 epoch outside the segment -> FAIL F4', rc1 == 3 and 'F4' in d1 and rc2 == 3 and 'F4' in d2, d1 + ' | ' + d2))
    r2 = ds7_root(good + [('gt_pool_mainnet_20261120T010000.json', 7_900_000, 7_900_400)])
    rcp, dp = run_ds7(m, r2, FakeDT(r2))
    r3 = ds7_root(good + [('gt_pool_close_mainnet_20261128T072358.json', None, 7_965_413)])
    rcn, dn = run_ds7(m, r3, FakeDT(r3))
    out.append(('S5 pre-round ignored / no heights -> FAIL', rcp == 0 and rcn == 3 and 'F4' in dn, dp + ' | ' + dn))
    rc, d = run_ds7(m, r, FakeDT(r, seg=None))
    out.append(('S6 segment absent -> FAIL F3', rc == 3 and 'F3' in d, d))
    res = []
    for alerts in (0, 1):
        r4 = ds7_root(good)
        (r4 / 'harness/runtime/disclosure_live_20261128T010000Z.txt').write_text(''.join(
            f'integrity.emission.{k} {v}\n' for k, v in (('segment_from', 7_963_000), ('segment_to', 7_964_900), ('audited', 1901),
                                                         ('alerts', alerts), ('emission_consistent', True), ('gaps', 0),
                                                         ('payees', 10), ('payees_explained', 10), ('issued_matches_formula', True))))
        res.append(run_ds7(m, r4, FakeDT(r4, seg=(7_965_000, 7_966_000))))
    out.append(('S7 earlier clean segment covers / unclean does not', res[0][0] == 0 and res[1][0] == 3 and 'F4' in res[1][1],
                res[0][1] + ' | ' + res[1][1]))
    res = []
    for alerts, older_only in ((0, False), (1, False), (0, True)):
        r5 = ds7_root(good)
        seg = {'source': 'emission_archive_kat.json', 'kind': 'archive', 'from': 7_963_000, 'to': 7_964_900, 'audited': 1901,
               'verified': 1901, 'unverified': 0, 'alerts': alerts, 'consistent': True, 'gaps': 0, 'payees_known': True,
               'payees': 10, 'payees_verified': 10, 'payees_explained': 10, 'issued_matches_formula': True, 'burns': 0,
               'heights': 1901, 'why_not_clean': [], 'clean': True}
        names = ['emission_coverage_20261128T000000Z.json', 'emission_coverage_20261129T000000Z.json']
        (r5 / 'harness/runtime' / names[0]).write_text(json.dumps({'segments': [seg]}))
        if older_only:
            (r5 / 'harness/runtime' / names[1]).write_text(json.dumps({'segments': []}))
        res.append(run_ds7(m, r5, FakeDT(r5, seg=(7_965_000, 7_966_000))))
    out.append(('S8 recorded coverage: clean covers / flagged-clean-but-alerts does not / only the newest file',
                res[0][0] == 0 and res[1][0] == 3 and 'F4' in res[1][1] and res[2][0] == 3 and 'F4' in res[2][1],
                ' | '.join(x[1][:160] for x in res)))
    return out


MUTANTS = [
    (CAD, "        if _t(run[0]) - _t(p) <= lim:\n", "        if True:\n", 'C3: any interval counts as consecutive'),
    (CAD, "    pts = [r for r in pts if now is None or _t(r) <= now]\n", "", 'C10: future rows judged'),
    (CAD, "    if cov['gaps']:\n        why.append(", "    if False:\n        why.append(", 'C2: a height gap passes'),
    (CAD, "    if age_h > max_interval_h:\n", "    if False:\n", 'C5: a stopped cadence passes'),
    (CAD, "    if len(run) < need:\n", "    if len(run) < 1:\n", 'C4: one point is enough'),
    (CAD, "    pts = [r for r in rows if (r.get('mode') or 'tip') == 'tip' and _t(r) and _t(r) > start and ci.row_interval(r)]\n",
     "    pts = [r for r in rows if _t(r) and _t(r) > start and ci.row_interval(r)]\n", 'C6: a backfill range row is a cadence point'),
    (CAD, "    pts = [r for r in rows if (r.get('mode') or 'tip') == 'tip' and _t(r) and _t(r) > start and ci.row_interval(r)]\n",
     "    pts = [r for r in rows if (r.get('mode') or 'tip') == 'tip' and _t(r) and ci.row_interval(r)]\n", 'C7: pre-round captures count'),
    (CAD, "    cov = ci.coverage([r for r in rows if ci.row_interval(r)], lo, hi)\n", "    cov = ci.coverage(run, lo, hi)\n",
     'C6: backfill rows ignored for coverage'),
    (CAD, "stderr=subprocess.STDOUT, timeout=timeout).returncode", "stderr=subprocess.STDOUT).returncode",
     'C11: a capture step runs unbounded (G33 L3)'),
    (CAD, "            return 124\n", "            return 0\n", 'C11: a killed capture counts as a good one'),
    (CAD, "            if tries > retries:\n", "            if True:\n", 'C8: a failed capture is not retried'),
    (CAD, "            if rc in (0, 5):", "            if rc == 0:", 'C8: an OBSERVED capture (rc 5) counted as failed'),
    (CAD, "        wait = every_h * 3600 - (clock() - slot_t)\n", "        wait = 0\n", 'C8: the slots run back to back'),
    (CAD, "f'--done {state}/DONE --stall-s {int(every_h * 3600 + 3600)} --max-restarts 0 ",
     "f'--done {state}/DONE --stall-s 900 --max-restarts 0 ", 'C9: the watchdog stall bound is below the cadence'),
    (DS7, "    if isinstance(live, BaseException) or not isinstance(live, dict) or live.get('ok') is None:\n",
     "    if isinstance(live, BaseException):\n", 'S2: ok None (no reading) passes (fail-open)'),
    (DS7, "    if live.get('ok') is not True:\n", "    if False:\n", 'S3: a failed live cross-check passes'),
    (DS7, "        elif not any(x <= a and b <= y for x, y in cov):\n", "        elif not any(x <= a for x, y in cov):\n", 'S4: an epoch ending above the segment passes'),
    (DS7, "    segs = [s for s in (ec.from_disclosure(t, n) for n, t in earlier) if s] + [",
     "    segs = [dict(s, clean=True) for s in (ec.from_disclosure(t, n) for n, t in earlier) if s] + [", 'S7: an unclean earlier segment covers'),
    (DS7, "[s for s in recorded if s.get('clean')]", "[]", 'S8: the recorded coverage is ignored'),
    (DS7, "        s = {k: v for k, v in s.items() if k not in ('clean', 'why_not_clean')}\n        out.append(ec._finish(s))\n",
     "        out.append(s)\n", 'S8: a recorded clean flag is trusted'),
    (DS7, "    d = json.loads(recs[-1].read_text())", "    d = {'segments': [x for r in recs for x in json.loads(r.read_text()).get('segments') or []]}",
     'S8: older coverage files are read'),
    (DS7, "            if t is None or t <= start:\n", "            if t is None:\n", 'S5: pre-round records judged'),
    (DS7, "        if a is None or b is None:\n            why.append(", "        if False:\n            why.append(",
     'S5: a record without heights passes'),
    (DS7, "    if not isinstance(sf, int) or not isinstance(st, int):\n", "    if False:\n", 'S6: an unreadable segment passes'),
]


def all_kats(cad_src=None, ds7_src=None):
    res = []
    try:
        res += kats_cad(load(CAD, cad_src))
    except Exception as e:                                           # noqa: BLE001
        res.append(('cadence raised', False, f'{type(e).__name__}: {e}'))
    try:
        res += kats_ds7(load(DS7, ds7_src))
    except Exception as e:                                           # noqa: BLE001
        res.append(('disclosure_s7 raised', False, f'{type(e).__name__}: {e}'))
    return res


def main():
    res = all_kats()
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:260]}")
    caught = 0
    for path, a, b, why in MUTANTS:
        src = path.read_text()
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        m = src.replace(a, b)
        try:
            dead = not all(ok for _, ok, _ in (all_kats(cad_src=m) if path == CAD else all_kats(ds7_src=m)))
        except Exception as e:                                       # noqa: BLE001
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 consensus-cadence KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
