#!/usr/bin/env python3
"""test_consensus_cadence_r36a.py — KAT: the consensus-observatory capture cadence (R36 rft §7 B342).
harness/intel/consensus_intel.py cadence / every_loop / every_start (decision: a capture at least every 12 h).

  C1  captures every 6 h since the round start PASS
  C2  one 13 h hole between two captures FAILS and is named; a 13 h hole from the round start to the first capture and
      from the last capture to now FAIL too (an idle observatory is a hole)
  C3  every_loop on a fake clock: a run every every_s until the end (4 runs over 24 h at 6 h), progress.json counts the
      captures for stallwatch, a STOP file ends it early, DONE is written
  C4  every_start refuses a job dir inside the repository; the stallwatch argv carries the 'captures' counter, the
      runs.log work file and a stall limit of every_h + DEFER_MAX_S + RUN_TIMEOUT_S + 1 h (18 h at 6 h: R36 timeout
      ledger 3ddd301c00, the 7 h limit relaunched a job waiting in its pipeline deferral); main refuses --every-h > 12
Offline: no RPC (the runner and popen are fakes). Planted defects: the limit raised to 24 h, the start->first span
skipped, the last->now span skipped, STOP ignored, the progress counter not written, --every-h > 12 accepted.
  python3 -I harness/kat/test_consensus_cadence_r36a.py      exit 0 all pass and all caught · 1 otherwise
"""
import contextlib, datetime, importlib.util, io, json, shutil, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/intel/consensus_intel.py'
UTC = datetime.timezone.utc


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'kcc_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def rows_at(start, hours):
    return [{'captured': (start + datetime.timedelta(hours=h)).isoformat()} for h in hours]


def kats(m):
    out = []
    s = datetime.datetime(2026, 11, 27, 13, 0, tzinfo=UTC)
    ok1, d1, _ = m.cadence(rows_at(s, [1, 7, 13, 19, 25]), s, s + datetime.timedelta(hours=30))
    out.append(('C1', ok1, d1))
    ok2, d2, h2 = m.cadence(rows_at(s, [1, 7, 20, 25]), s, s + datetime.timedelta(hours=30))
    ok2a, _, _ = m.cadence(rows_at(s, [13.5, 19, 25]), s, s + datetime.timedelta(hours=30))
    ok2b, _, _ = m.cadence(rows_at(s, [1, 7]), s, s + datetime.timedelta(hours=20))
    out.append(('C2', not ok2 and len(h2) == 1 and h2[0][2] == 13 * 3600 and not ok2a and not ok2b, (d2, ok2a, ok2b)))

    d = Path(tempfile.mkdtemp(prefix='kat_cad_'))
    clock = [0.0]
    calls = []

    def runner():
        calls.append(clock[0])
        return 0
    n = m.every_loop(d / 'a', 6 * 3600, 24 * 3600, runner, now=lambda: clock[0],
                     sleep=lambda x: clock.__setitem__(0, clock[0] + max(x, 1.0)))
    prog = json.loads((d / 'a/progress.json').read_text())
    clock[0], calls2 = 0.0, len(calls)

    def runner_stop():
        calls.append(clock[0])
        (d / 'b/STOP').write_text('x\n')
        clock[0] += 3 * 3600              # a run takes time (so a loop ignoring STOP still ends on the fake clock)
        return 5
    n2 = m.every_loop(d / 'b', 6 * 3600, 24 * 3600, runner_stop, now=lambda: clock[0],
                      sleep=lambda x: clock.__setitem__(0, clock[0] + max(x, 1.0)))
    out.append(('C3', n == 4 and calls[:4] == [0.0, 21600.0, 43200.0, 64800.0] and prog.get('captures') == 4
                and (d / 'a/DONE').exists() and n2 == 1 and len(calls) - calls2 == 1 and (d / 'b/DONE').exists(),
                (n, calls[:5], prog, n2)))

    got = []

    class _P:
        pid = 4242
    with contextlib.redirect_stderr(io.StringIO()):
        ref = m.every_start(ROOT / 'harness/runtime/x_job', 24, 6, root=ROOT, popen=lambda a: got.append(a) or _P())
    with contextlib.redirect_stdout(io.StringIO()):
        okst = m.every_start(d / 'job', 24, 6, root=ROOT, popen=lambda a: got.append(a) or _P())
    argv = got[0] if got else []
    sw = dict(zip(argv[::1], argv[1::1])) if argv else {}
    launched = []
    m.every_start = lambda *a, **k: launched.append(a) or 0     # main never spawns a real job from a KAT (a mutant either)
    with contextlib.redirect_stderr(io.StringIO()):
        rc13 = m.main(['every-start', '--dir', str(d / 'job2'), '--every-h', '13'])
    out.append(('C4', ref == 2 and okst == 0 and len(got) == 1 and sw.get('--counter') == 'captures'
                and sw.get('--work', '').endswith('runs.log') and sw.get('--stall-s') == str(18 * 3600) and rc13 == 2
                and not launched, (ref, okst, sw.get('--stall-s'), rc13)))
    shutil.rmtree(d, ignore_errors=True)
    return out


MUTANTS = [
    ("CADENCE_MAX_S = 12 * 3600 ", "CADENCE_MAX_S = 24 * 3600 ", 'the cadence limit raised to 24 h'),
    ("    pts = [start] + ts + [now]\n", "    pts = ts + [now]\n", 'the round start -> first capture span skipped'),
    ("    pts = [start] + ts + [now]\n", "    pts = [start] + ts\n", 'the last capture -> now span skipped'),
    ("    while now() < end and not (d / 'STOP').exists():\n", "    while now() < end:\n", 'STOP ignored'),
    ("        os.replace(tmp, d / 'progress.json')\n        with open(d / 'runs.log', 'a') as f:",
     "        with open(d / 'runs.log', 'a') as f:", 'the progress counter not written'),
    ("        if not a.dir or a.every_h * 3600 > CADENCE_MAX_S:\n", "        if not a.dir:\n", '--every-h above 12 accepted'),
    ("    return every_h * 3600 + DEFER_MAX_S + RUN_TIMEOUT_S + 3600\n", "    return every_h * 3600 + RUN_TIMEOUT_S + 3600\n",
     'R36: the stall limit ignores the pipeline deferral (a deferring job relaunched)'),
    ("    return every_h * 3600 + DEFER_MAX_S + RUN_TIMEOUT_S + 3600\n", "    return (every_h + 1) * 3600\n",
     'R36: the pre-fix 7 h stall limit'),
]


def main():
    src = SRC.read_text()
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:300]}")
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
    print(f'r36a consensus-cadence KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
