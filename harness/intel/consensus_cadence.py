#!/usr/bin/env python3
"""consensus_cadence.py — R36 GT-B156: consensus_intel on a <= 12 h cadence with a 0-gap gate, and its scheduler.

consensus_intel.py (G26) captures a 3,000-block window (~15.5 h at the measured ~18.6 s/block) per run. R35 B342 gave
it a 0-gap COVERAGE gate (G26c: every height since the last pre-round window is in some window). Coverage alone does
not say the observatory is still running: a backfill range capture made today covers last week, and two captures 3
days apart can still overlap after a backfill. The CADENCE gate (G26k) asks for the observatory's heartbeat measured in
work: at least NEED (2) consecutive in-round TIP captures, each captured at most MAX_INTERVAL_H (12 h) after the one
before, the newest at most MAX_INTERVAL_H old at judgement time, and the union of their windows (plus any range
backfill rows) covering every height from the first point's first height to the last point's last height (0 gap).
Range (backfill) rows count toward coverage, never as a cadence point.

  python3 -I harness/intel/consensus_cadence.py gate [--since ISO] [--max-interval-h 12] [--need 2]   exit 0 / 3
  python3 -I harness/intel/consensus_cadence.py loop --state DIR [--every-h 12] [--count N]
      the scheduler: runs `consensus_intel.py --json-only` (read-only RPC on the LIVE node; started by the coordinator,
      never by a KAT), then the gate, every --every-h hours, --count times; DIR/progress.json carries the counters
      `runs` / `captures_ok` (stallwatch --counter: liveness = a capture, not a heartbeat), DIR/cadence.log one line
      per run, DIR/DONE when --count runs finished. A failed capture (rc 2: node down) is retried after
      --retry-min minutes, at most --retries times, before the next slot.
  python3 -I harness/intel/consensus_cadence.py plan --state DIR [--count N]
      writes DIR/loop.cmd and prints the nohup + stallwatch start commands (nothing is started)
Pure functions (cadence_points, cadence_gate) take the series rows; the loop takes injectable run/sleep/clock.
"""
import argparse, datetime, importlib.util, json, os, subprocess, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
MAX_INTERVAL_H = 12.0
NEED = 2
EVERY_H = 12.0
RETRY_MIN = 10
RETRIES = 3
SUB_TIMEOUT_S = 1800                 # one capture/gate step: consensus_intel --json-only budget is 70 s (STEP_BUDGETS);
                                     # 1,800 s leaves a slow live node 25x that before the step counts as a failed capture


def _ci(root=ROOT):
    sp = importlib.util.spec_from_file_location(f'cc_ci_{id(root)}', Path(root) / 'harness/intel/consensus_intel.py')
    m = importlib.util.module_from_spec(sp)
    sp.loader.exec_module(m)
    return m


def _t(r):
    try:
        t = datetime.datetime.fromisoformat(str(r.get('captured')))
    except ValueError:
        return None
    return t if t.tzinfo else None


def cadence_points(rows, start, ci, now=None):
    """the in-round TIP captures (mode 'tip' or absent: pre-R35 rows were all tip) with a window, oldest first; as of
    `now` (a row captured after it is not judged: a replay of the gate at a past time sees only that time's rows)."""
    pts = [r for r in rows if (r.get('mode') or 'tip') == 'tip' and _t(r) and _t(r) > start and ci.row_interval(r)]
    pts = [r for r in pts if now is None or _t(r) <= now]
    return sorted(pts, key=_t)


def cadence_gate(rows, start, now, ci, max_interval_h=MAX_INTERVAL_H, need=NEED):
    """(ok, detail, info) of G26k. info: points, longest consecutive run, the run's span, gaps, newest age (h)."""
    pts = cadence_points(rows, start, ci, now)
    lim = datetime.timedelta(hours=max_interval_h)
    if not pts:
        return False, f'no in-round tip capture since {start.isoformat()}', {'points': 0}
    # the newest run of consecutive points whose spacing is <= the limit
    run = [pts[-1]]
    for p in reversed(pts[:-1]):
        if _t(run[0]) - _t(p) <= lim:
            run.insert(0, p)
        else:
            break
    age_h = (now - _t(pts[-1])).total_seconds() / 3600.0
    lo, hi = ci.row_interval(run[0])[0], max(ci.row_interval(r)[1] for r in run)
    cov = ci.coverage([r for r in rows if ci.row_interval(r)], lo, hi)
    steps = [round((_t(b) - _t(a)).total_seconds() / 3600.0, 2) for a, b in zip(run, run[1:])]
    info = {'points': len(pts), 'run': len(run), 'run_from': run[0].get('ts'), 'run_to': run[-1].get('ts'),
            'intervals_h': steps, 'span': [lo, hi], 'gaps': cov['gaps'], 'newest_age_h': round(age_h, 2)}
    why = []
    if len(run) < need:
        why.append(f'{len(run)} consecutive point(s) <= {max_interval_h:g} h apart, need {need}'
                   + (f' (last interval {round((_t(pts[-1]) - _t(pts[-2])).total_seconds() / 3600.0, 2)} h)' if len(pts) > 1 else ''))
    if age_h > max_interval_h:
        why.append(f'newest capture {pts[-1].get("ts")} is {age_h:.2f} h old (> {max_interval_h:g} h): the cadence stopped')
    if cov['gaps']:
        why.append(f"{len(cov['gaps'])} gap(s) in heights {lo}..{hi}: {cov['gaps'][:4]}")
    det = (f"{len(run)} consecutive tip capture(s) {run[0].get('ts')}..{run[-1].get('ts')} intervals {steps} h, heights "
           f"{lo}..{hi} covered {cov['covered']}/{hi - lo + 1}, newest {age_h:.2f} h old")
    return (not why), det + ('' if not why else ' · FAIL: ' + '; '.join(why)), info


def _start(root, since):
    if since:
        st = datetime.datetime.fromisoformat(since)
        return st if st.tzinfo else st.replace(tzinfo=datetime.timezone.utc)
    sp = importlib.util.spec_from_file_location('cc_gt_gate', Path(root) / 'harness/gametheory/gt_gate.py')
    gg = importlib.util.module_from_spec(sp)
    sys.path.insert(0, str(Path(root) / 'harness/gametheory'))
    sp.loader.exec_module(gg)
    return gg.round_start(root)


def gate_main(root, since=None, now=None, max_interval_h=MAX_INTERVAL_H, need=NEED, rows=None, out=print):
    ci = _ci(root)
    st = _start(root, since)
    if st is None:
        out('FAIL  G26k the round start is unknown (harness/round.json started_at / new_tests_base)')
        return 3
    rows = ci.read_series(Path(root) / 'harness/runtime') if rows is None else rows
    ok, det, _ = cadence_gate(rows, st, now or datetime.datetime.now(datetime.timezone.utc), ci, max_interval_h, need)
    out(('PASS' if ok else 'FAIL') + '  G26k ' + det)
    return 0 if ok else 3


def _write_json(p, d):
    tmp = p.with_suffix('.tmp')
    tmp.write_text(json.dumps(d, indent=1, sort_keys=True) + '\n')
    tmp.replace(p)


def loop(state, every_h=EVERY_H, count=2, run=None, gate=None, sleep=time.sleep, clock=time.time,
         retry_min=RETRY_MIN, retries=RETRIES):
    """the scheduler. run() -> rc of one consensus_intel capture; gate() -> rc of G26k. Returns the number of slots
    whose capture succeeded."""
    state = Path(state)
    state.mkdir(parents=True, exist_ok=True)
    prog_p, log_p = state / 'progress.json', state / 'cadence.log'
    prog = {'runs': 0, 'captures_ok': 0, 'captures_failed': 0, 'slots': 0, 'last_rc': None, 'last_gate_rc': None}
    if prog_p.exists():
        try:
            prog.update(json.loads(prog_p.read_text()))
        except ValueError:
            pass

    def log(msg):
        with log_p.open('a') as f:
            f.write(datetime.datetime.fromtimestamp(clock(), datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ') + ' ' + msg + '\n')

    while prog['slots'] < count:
        slot_t = clock()
        rc, tries = None, 0
        while True:
            rc = run()
            prog['runs'] += 1
            tries += 1
            if rc in (0, 5):                     # 5: an OBSERVED detector fired: the capture itself is written
                prog['captures_ok'] += 1
                break
            prog['captures_failed'] += 1
            log(f'capture rc {rc} (try {tries})')
            _write_json(prog_p, prog)
            if tries > retries:
                break
            sleep(retry_min * 60)
        prog['last_rc'] = rc
        prog['slots'] += 1
        g = gate() if gate else None
        prog['last_gate_rc'] = g
        _write_json(prog_p, prog)
        log(f'slot {prog["slots"]}/{count} capture rc {rc} gate rc {g}')
        if prog['slots'] >= count:
            break
        wait = every_h * 3600 - (clock() - slot_t)
        if wait > 0:
            sleep(wait)
    (state / 'DONE').write_text(f'{prog["slots"]} slots, captures_ok {prog["captures_ok"]}, last gate rc {prog["last_gate_rc"]}\n')
    return prog['captures_ok']


def _sub(cmd, root, log_p, timeout=SUB_TIMEOUT_S):
    """rc of one bounded step (R36 G33 L3): a capture or gate that outlives `timeout` is killed and returns rc 124, so
    the loop counts a failed capture and retries it instead of waiting for ever on one hung RPC read."""
    with open(log_p, 'a') as f:
        try:
            return subprocess.run(cmd, cwd=str(root), stdout=f, stderr=subprocess.STDOUT, timeout=timeout).returncode
        except subprocess.TimeoutExpired:
            f.write(f'consensus_cadence: {cmd[2:3]} killed after {timeout:g} s (rc 124)\n')
            return 124


def plan(root, state, count, every_h):
    state = Path(state).resolve()
    py = 'python3 -I'
    cmd = (f'cd {root} && nohup nice -n 15 {py} harness/intel/consensus_cadence.py loop --state {state} '
           f'--every-h {every_h:g} --count {count} >> {state}/loop.out 2>&1 &')
    sw = (f'cd {root} && nohup nice -n 15 {py} harness/kit/stallwatch.py --match "consensus_cadence.py loop --state {state}" '
          f'--cmd-file {state}/loop.cmd --progress {state}/progress.json --counter captures_ok --counter runs '
          f'--done {state}/DONE --stall-s {int(every_h * 3600 + 3600)} --max-restarts 0 --log {state}/stallwatch.log '
          f'>> {state}/stallwatch.out 2>&1 &')
    return cmd, sw


def main(argv=None, out=print):
    ap = argparse.ArgumentParser()
    ap.add_argument('cmd', choices=('gate', 'loop', 'plan'))
    ap.add_argument('--root', default=str(ROOT))
    ap.add_argument('--since', default=None)
    ap.add_argument('--max-interval-h', type=float, default=MAX_INTERVAL_H)
    ap.add_argument('--need', type=int, default=NEED)
    ap.add_argument('--state', default=None)
    ap.add_argument('--every-h', type=float, default=EVERY_H)
    ap.add_argument('--count', type=int, default=2)
    ap.add_argument('--retry-min', type=float, default=RETRY_MIN)
    ap.add_argument('--retries', type=int, default=RETRIES)
    a = ap.parse_args(argv)
    root = Path(a.root)
    if a.cmd == 'gate':
        return gate_main(root, a.since, None, a.max_interval_h, a.need)
    if not a.state:
        print('consensus_cadence: --state DIR is required', file=sys.stderr)
        return 2
    if a.cmd == 'plan':
        cmd, sw = plan(root, a.state, a.count, a.every_h)
        Path(a.state).mkdir(parents=True, exist_ok=True)
        (Path(a.state) / 'loop.cmd').write_text(cmd.replace('nohup ', '').rstrip(' &') + '\n')   # stallwatch --cmd-file
        out('# 1) the scheduler (read-only RPC to the live node, nice 15)\n' + cmd)
        out(f'# 2) its watchdog (alert-only, --max-restarts 0; {Path(a.state).resolve()}/loop.cmd written)\n' + sw)
        return 0
    st = Path(a.state)
    st.mkdir(parents=True, exist_ok=True)
    ci_log = st / 'consensus_intel.log'
    got = loop(st, a.every_h, a.count,
               run=lambda: _sub([sys.executable, '-I', 'harness/intel/consensus_intel.py', '--json-only'], root, ci_log),
               gate=lambda: _sub([sys.executable, '-I', 'harness/intel/consensus_cadence.py', 'gate',
                                  '--max-interval-h', str(a.max_interval_h), '--need', str(a.need)], root, st / 'gate.log'),
               retry_min=a.retry_min, retries=a.retries)
    return 0 if got >= a.count else 3


if __name__ == '__main__':
    sys.exit(main())
