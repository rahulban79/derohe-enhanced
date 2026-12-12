#!/usr/bin/env python3
"""test_gt_resume_r36f.py — KAT: the node-stop / resume findings of 2026-12-05..12 (R36f), fixed in-round.

  F1  GT-B182: a follower watch that is 'held' (a STOP marker) with no follower left exits 0 on that loop (before: it
      looped until killed; the 2026-12-05 stop found it 'held' for hours)
  F2  GT-B182: one watch per network: while another watch holds <state>/watch.lock a new watch exits 2 and reads nothing
      (before: two copies ran on one run id for days)
  F3  B438: a user derod's log is <--log-dir>/derod.log (node 2/3), the node-1 default only without --log-dir (before:
      every derod was labelled ~/dero-data/logs/derod.log in the pause record)
  F4  GT-B183: the game-theory page states the earn job's state as of its last tick with the tick's age (before: a bare
      'is running' read from a record written after the stop)
Offline: temp state dir, no process is started or signalled (own_pids / stop_pids are stubbed).
  python3 -I harness/kat/test_gt_resume_r36f.py      exit 0 all pass and every planted defect caught · 1 otherwise
"""
import ast, os, re, sys, tempfile, types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
FOL = ROOT / 'harness/gametheory/follower.py'
CKP = ROOT / 'harness/intel/round_checkpoint.py'
GEN = ROOT / 'artifacts/src/gen_gametheory.py'


def func_src(src, name):
    t = ast.parse(src)
    for n in t.body:
        if isinstance(n, (ast.FunctionDef, ast.Assign)) and (getattr(n, 'name', None) == name or
                                                              any(getattr(x, 'id', None) == name for x in getattr(n, 'targets', []))):
            return ast.get_source_segment(src, n)
    return None


def load_follower(src, state):
    os.environ['GT_ROUND_STATE'] = str(state)
    m = types.ModuleType('follower_kat')
    m.__file__ = str(FOL)
    exec(compile(src, str(FOL), 'exec'), m.__dict__)
    return m


class Clock:
    def __init__(self, real):
        self.real = real

    def __getattr__(self, k):
        return getattr(self.real, k)

    def sleep(self, s):
        return None


def run_watch(src, hold_lock=False):
    with tempfile.TemporaryDirectory() as td:
        state = Path(td) / 'state'
        m = load_follower(src, state)
        ev = Path(td) / 'earn_events.jsonl'
        ev.write_text('')                                # no earn tick: the earn job is gone
        calls = []
        seq = [[4242]]

        def own(token):
            calls.append(token)
            return seq.pop(0) if seq else []
        m.own_pids, m.stop_pids = own, (lambda pids, cmdline=None: None)
        m.time = Clock(m.time)
        held = m.watch_lock(state / 'r36_follower_sim' / 'watch.lock') if hold_lock and hasattr(m, 'watch_lock') else None
        import io, contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = m.main(['watch', '--network', 'sim', '--earn-events', str(ev), '--max-loops', '6', '--every', '0'])
        if held:
            held.close()
        return rc, len(calls), buf.getvalue()


def daemon_log_fn(src):
    g = {'re': re, 'Path': Path, 'HOME': Path('/home/u'), 'REPO': Path('/nonexistent-repo')}
    exec(func_src(src, 'USER_DAEMONS'), g)
    s = func_src(src, 'daemon_log')
    if not s:
        return None
    exec(s, g)
    return g['daemon_log']


def earn_txt_fn(src):
    s = func_src(src, 'earn_state_txt')
    if not s:
        return None
    g = {}
    exec(s, g)
    return g['earn_state_txt']


def kats(fsrc, csrc, gsrc):
    out = []
    try:
        rc, n, _ = run_watch(fsrc)
        out.append(('F1 held with no follower left -> the watch exits 0 on that loop', rc == 0 and n == 2, (rc, n)))
    except Exception as e:                                   # a crash is not a pass
        out.append(('F1 held with no follower left -> the watch exits 0 on that loop', False, repr(e)))
    try:
        rc, n, txt = run_watch(fsrc, hold_lock=True)
        out.append(('F2 a second watch exits 2 while one holds the lock', rc == 2 and n == 0 and 'another follower watch' in txt, (rc, n)))
    except Exception as e:
        out.append(('F2 a second watch exits 2 while one holds the lock', False, repr(e)))
    dl = daemon_log_fn(csrc)
    ok3 = bool(dl) and (
        str(dl('derod', '/x/bin/derod --data-dir=/n2/data --log-dir=/n2/logs --rpc-bind=127.0.0.1:20102')) == '/n2/logs/derod.log'
        and str(dl('derod', './bin/derod --data-dir=/d --log-dir /n3/logs')) == '/n3/logs/derod.log'
        and str(dl('derod', './bin/derod --data-dir=/d')) == '/home/u/dero-data/logs/derod.log'
        and dl('dero-miner', './bin/dero-miner') is None
        and 'log = daemon_log(exe, cmd)' in csrc)
    out.append(('F3 a derod log follows its --log-dir', ok3, None))
    et = earn_txt_fn(gsrc)
    ok4 = bool(et) and (
        et({'earn_job_running': True, 'last_tick_age_s': 180}) == 'the earn job was running as of its last tick, 180 s before this record'
        and et({'earn_job_running': False, 'last_tick_age_s': 900}).startswith('the earn job was stopped as of its last tick, 900 s')
        and et({'earn_job_running': False, 'last_tick_age_s': None}) == 'the earn job has no tick on record'
        and "{earn_state_txt(mn)}" in gsrc and '"is running" if mn["earn_job_running"]' not in gsrc)
    out.append(('F4 the page says "as of its last tick" with the age', ok4, None))
    return out


MUTANTS = [
    ('f', "        elif act == 'held' and not pids:", "        elif False:", 'F1: a held watch loops on (the pre-fix behaviour)'),
    ('f', "        elif act == 'held' and not pids:", "        elif act == 'held':", 'F1: exit while a follower still runs (orphans it)'),
    ('f', "    if lock is None:\n        print(f\"another", "    if False:\n        print(f\"another", 'F2: no single-instance guard'),
    ('c', "        return Path(m.group(1)) / 'derod.log' if m else home / USER_DAEMONS['derod']",
     "        return home / USER_DAEMONS['derod']", 'F3: every derod labelled with the node-1 log'),
    ('g', "{earn_state_txt(mn)}", '''the earn job {"is running" if mn["earn_job_running"] else "is stopped"}''', 'F4: the bare "is running" back'),
]


def main():
    base = {'f': FOL.read_text(), 'c': CKP.read_text(), 'g': GEN.read_text()}
    res = kats(base['f'], base['c'], base['g'])
    for name, ok, info in res:
        print(f"{'PASS' if ok else 'FAIL'}  {name}" + ('' if ok else f'  {info}'))
    caught = 0
    for k, a, b, why in MUTANTS:
        if base[k].count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({base[k].count(a)}x): {why}')
            continue
        mut = dict(base)
        mut[k] = base[k].replace(a, b)
        try:
            # F1's "exit while a follower runs" mutant: run with a follower still listed on every loop
            if why.startswith('F1: exit while'):
                hit = watch_with_live_follower(mut['f']) == 0 and watch_with_live_follower(base['f']) != 0
            else:
                hit = not all(ok for _, ok, _ in kats(mut['f'], mut['c'], mut['g']))
        except Exception:
            hit = False                                     # a crash is not a catch
        caught += hit
        print(f"  {'caught  ' if hit else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36f resume KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


def watch_with_live_follower(src):
    """a STOP marker while a follower is still listed and earn is alive: the watch must keep looping (rc 0 only at
    --max-loops); returns the number of loops it ran as 0 when it exited early on 'held'."""
    with tempfile.TemporaryDirectory() as td:
        state = Path(td) / 'state'
        m = load_follower(src, state)
        ev = Path(td) / 'earn_events.jsonl'
        ev.write_text('')
        n = []
        f = m.files('r36_follower_sim')

        def own(token):
            n.append(token)
            f['stop'].write_text('human stop\n')          # the STOP appears after the watch's start-time unlink
            return [4242]
        m.own_pids, m.stop_pids = own, (lambda pids, cmdline=None: None)
        m.earn_alive = lambda lines, now, max_age=600: True
        m.time = Clock(m.time)
        import io, contextlib
        with contextlib.redirect_stdout(io.StringIO()):
            m.main(['watch', '--network', 'sim', '--earn-events', str(ev), '--max-loops', '4', '--every', '0'])
        return 0 if len(n) < 4 else len(n)


if __name__ == '__main__':
    sys.exit(main())
