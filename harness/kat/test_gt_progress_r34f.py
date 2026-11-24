#!/usr/bin/env python3
"""test_gt_progress_r34f.py — KAT: gt_progress reads a run's progress from the right log, for the right launch
(R34f, 2026-11-21, GT-B12 check-in: two progress lookups exited 1 because the stdout file is empty by design and the
GT_HOME path was guessed; the run id's log also holds an earlier launch's epochs; game-theory rft lesson 46).

  P1 events_path is <gtlib.GT_HOME>/runs/<run>/events.jsonl (the one definition, never a guessed path)
  P2 a log with two launches: by default only the latest launch's epochs count (1 epoch, audit PASS); --all counts 3
  P3 a failure event (kind with "error", or ok false) is reported; a plain wait is not; an event_walk refused by the
     proof budget (ok false) is a refusal, listed apart (R34 chunked epoch: it read as FAILURE)
  P4 the current wait (height / target / left) is the last wait event
  P5 a run with no log exits 3 with the path printed (never a crash, never rc 0)
Planted defects: the launch scope is ignored; the log path is guessed; failures are dropped; a missing log is rc 0.
  python3 -I harness/kat/test_gt_progress_r34f.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import contextlib, importlib.util, io, json, os, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'playbooks/gt_progress.py'


def load(src=None):
    sys.path.insert(0, str(SRC.parent))
    spec = importlib.util.spec_from_file_location('gp_kat', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def E(ts, kind, **k):
    return json.dumps(dict(ts=f'2026-11-21T{ts}-08:00', kind=kind, run='k', **k))


LOG = [E('06:00:00', 'pool_cycle_start'), E('06:01:00', 'pool_audit', epoch=1, ok=True, verdict='PASS'),
       E('06:01:01', 'loop_epoch_done', epoch=1), E('10:08:00', 'loop_epoch_done', epoch=2),
       E('20:56:00', 'pool_cycle_start'), E('21:00:00', 'wait', height=10, target=20, left=10),
       E('22:29:00', 'pool_audit', epoch=3, ok=True, verdict='PASS'), E('22:33:00', 'loop_epoch_done', epoch=3),
       E('22:40:00', 'sc_call', ok=False, error='revert'), E('23:10:00', 'event_walk', ok=False, reason='fees per credit 11151 > cap 8915'),
       E('23:30:00', 'wait', height=15, target=30, left=15)]


def kats(m):
    out = []
    p = m.events_path('r')
    out.append(('P1', p == Path(m.gtlib.GT_HOME) / 'runs' / 'r' / 'events.jsonl', str(p)))
    s, a = m.summarize(LOG), m.summarize(LOG, whole=True)
    p2 = (s['epochs_done'] == [{'epoch': 3, 'audit': 'PASS'}] and s['launches'] == 2
          and [d['epoch'] for d in a['epochs_done']] == [1, 2, 3])
    out.append(('P2', p2, (s['epochs_done'], [d['epoch'] for d in a['epochs_done']])))
    # R34: a gt_cycle run's launches start with cycle_start; an earlier launch's failure is not current
    cl = [E('01:00:00', 'cycle_start'), E('01:10:00', 'sc_call', ok=False, error='old'), E('21:10:00', 'cycle_start'),
          E('21:19:00', 'wait', height=1, target=2, left=1)]
    sc = m.summarize(cl)
    out.append(('P2b', sc['launches'] == 2 and not sc['failures'], (sc['launches'], sc['failures'])))
    p3 = ([f['kind'] for f in s['failures']] == ['sc_call'] and s['failures'][0]['error'] == 'revert'
          and [r['kind'] for r in s['refusals']] == ['event_walk'])        # R34: a budget refusal is not a failure
    out.append(('P3', p3, s['failures']))
    out.append(('P4', s['wait'] and s['wait']['height'] == 15 and s['wait']['left'] == 15, s['wait']))
    with tempfile.TemporaryDirectory() as d:
        m.gtlib.GT_HOME = Path(d)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = m.main(['--run', 'nosuch'])
        p5 = rc == 3 and str(Path(d) / 'runs' / 'nosuch' / 'events.jsonl') in buf.getvalue()
        out.append(('P5', p5, (rc, buf.getvalue()[:120])))
        run = Path(d) / 'runs' / 'k'
        run.mkdir(parents=True)
        (run / 'events.jsonl').write_text('\n'.join(LOG) + '\n')
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = m.main(['--run', 'k'])
        out.append(('P5b', rc == 0 and 'epoch 3 done' in buf.getvalue() and 'epoch 1 done' not in buf.getvalue(),
                    buf.getvalue()[:160]))
    return out


MUTANTS = [
    ("    if starts and not whole:\n", "    if False:\n", 'the launch scope is ignored'),
    ("    return Path(gt_home or gtlib.GT_HOME) / 'runs' / run / 'events.jsonl'",
     "    return Path(gt_home or Path.home() / 'gt') / 'runs' / run / 'events.jsonl'", 'the log path is guessed'),
    ("            fails.append(", "            (lambda x: None)(", 'failures are dropped'),
    ("        return 3\n", "        return 0\n", 'a missing log is rc 0'),
    ("        if k in BUDGET_REFUSALS and e.get('ok') is False:\n", "        if False:\n", 'a budget refusal reads as a failure'),
    ("START_KINDS = ('pool_cycle_start', 'cycle_start')", "START_KINDS = ('pool_cycle_start',)", 'a gt_cycle launch is not a launch'),
]


def main():
    home = os.environ.get('GT_HOME')
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200]}")
    src = SRC.read_text()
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
    if home is not None:
        os.environ['GT_HOME'] = home
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34f gt_progress KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
