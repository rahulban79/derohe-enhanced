#!/usr/bin/env python3
"""test_hangguards_r35a.py — R35 B371 (R35-B36; findings HT-03, HK-07, HK-08, HK-09, HK-12, HK-15): hang guards complete
by construction. Every KAT runs the real module offline (fake ps / clock / frames / RPC-free children); the live
children are short-lived sleeps in their own sessions and are reaped by the KAT.

  K1  liveness_lint L3: subprocess.run / call / check_output without a timeout, `import subprocess as sp`, `from subprocess
      import run`, <Popen>.wait() and .communicate() are hits; a planted subprocess.run(['sleep', '999']) is a hit; with a
      timeout keyword, a positional timeout, **kwargs, or on a non-Popen object (Event.wait) they are not
  K2  G33 scans playbooks/: a planted hang in playbooks/p.py FAILs G33, its allow entry (with a reason) clears it
  K3  the tree as it stands passes G33 (0 unallowed L1/L2/L3 hits, no stale allow entry)
  K4  hangkit.group_extra / group_diagnosis (fake ps, fake frames): the two busiest members of the group other than the
      leader, busiest first; other groups ignored
  K5  hangkit.run_bounded on a real `sh` whose grandchild sleeps: Hung after the limit, the diagnosis names the grandchild
      (pid N: frames), the grandchild is gone
  K6  hangkit.call_bounded: a real hang is Hung with the whole group stopped (grandchild gone); a normal exit is its rc
  K7  stallwatch: a diagnose() that raises is logged DIAGNOSIS FAILED and the stop and relaunch still happen; the real
      Actions.diagnose with no frames (sample missing) logs '(sample unavailable)' and does not raise
  K8  stallwatch --group: a job that leads its own group (not the watcher's) gets its group, any other job its process
      tree (by ppid), never a shared group; without --group the matched pids only
  K9  stallwatch: a torn progress JSON keeps the previous counters (no movement), so a stalled job is still STALLED
  K10 stallwatch main: a step that raises is logged CHECK FAILED and the loop goes on (the watchdog does not die)
  K11 coproc: a co-process that replies and then stops reading stdin -> CoProcTimeout('feeder still writing') within
      the bound (no join() without end); timeout=None is DEFAULT_TIMEOUT, not "for ever"
  K12 benchlock: SIGTERM to benchlock reaches the command's whole group (child and grandchild gone), exit 143, and the
      lock is free only afterwards
  K13 quiet_window Runner.sh: a step past its timeout is rc 124 with its whole group stopped (grandchild gone)
  K14 regen_round: step_limit = hangkit.budget_timeout(STEP_BUDGETS row | default_s), interpreter prefix stripped; the
      default step runner goes through call_bounded (a Hung is rc 124 and stops the regen); the default gate runner
      through run_bounded (a Hung is a FAIL rc 124)
  K15 kitgate: `node --check` gets a timeout and its temp .js file is removed
  K16 tree_kats: a KAT past KAT_TIMEOUT_S is rc 124 and the run returns (bounded)

Planted defects (exact source replacements, each anchor once; a mutant is caught when one of its owner KATs fails).
  python3 -I harness/kat/test_hangguards_r35a.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, json, os, shutil, signal, subprocess, sys, tempfile, threading, time, fcntl
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent.parent
FILES = {'lint': 'harness/pipeline/liveness_lint.py', 'hk': 'harness/kit/hangkit.py', 'sw': 'harness/kit/stallwatch.py',
         'cp': 'harness/kit/coproc.py', 'bl': 'harness/pipeline/benchlock.py', 'qw': 'harness/pipeline/quiet_window.py',
         'rg': 'harness/pipeline/regen_round.py', 'kg': 'harness/kit/kitgate.py', 'tk': 'harness/kit/tree_kats.py'}
_N = [0]


def load(R, key):
    _N[0] += 1
    spec = importlib.util.spec_from_file_location(f'hg35_{key}_{_N[0]}', Path(R) / FILES[key])
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def within(fn, limit):
    box = {}

    def run():
        try:
            box['r'] = fn()
        except BaseException as e:                         # noqa: BLE001 — reported
            box['e'] = e
    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(limit)
    return (not t.is_alive()), box.get('r'), box.get('e')


def alive(pid):
    try:
        os.kill(pid, 0)
    except (ProcessLookupError, PermissionError):
        return False
    try:
        st = subprocess.run(['ps', '-o', 'stat=', '-p', str(pid)], capture_output=True, text=True, timeout=10).stdout.strip()
    except subprocess.TimeoutExpired:
        return True
    return bool(st) and not st.startswith('Z')


def gone_within(pid, s):
    t0 = time.monotonic()
    while time.monotonic() - t0 < s:
        if not alive(pid):
            return True
        time.sleep(0.1)
    return not alive(pid)


def read_pid(p, s=10):
    t0 = time.monotonic()
    while time.monotonic() - t0 < s:
        try:
            v = Path(p).read_text().split()
            if v:
                return [int(x) for x in v]
        except (OSError, ValueError):
            pass
        time.sleep(0.05)
    return []


def reap(pids):
    for q in pids:
        try:
            os.kill(q, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass


SH_GRANDCHILD = 'sleep 60 & echo $! > "$1"; wait'

# ------------------------------------------------------------------------------------------------------------ lint
L3_BAD = '''import subprocess, threading
import subprocess as sp
from subprocess import run as r2, Popen
def a():
    subprocess.run(['sleep', '999'])
def b():
    return sp.check_output(['ls'])
def c():
    return r2(['ls'])
def d():
    p = subprocess.Popen(['cat'])
    p.wait()
def e():
    with Popen(['cat']) as q:
        q.communicate()
def f():
    return subprocess.call(['true'])
'''
L3_OK = '''import subprocess, threading
def a():
    subprocess.run(['sleep', '999'], timeout=5)
def b(**kw):
    return subprocess.check_output(['ls'], **kw)
def c():
    p = subprocess.Popen(['cat'])
    p.wait(5)
    p.communicate(None, 5)
def d():
    threading.Event().wait()
'''


def k1(R):
    m = load(R, 'lint')
    bad = sorted(f for f, r, _ in m.scan_source(L3_BAD) if r == 'L3')
    ok = m.scan_source(L3_OK)
    return bad == ['a', 'b', 'c', 'd', 'e', 'f'] and ok == [], (bad, ok)


def k2(R):
    m = load(R, 'lint')
    with tempfile.TemporaryDirectory(prefix='hg35-ll-') as d:
        d = Path(d)
        (d / 'harness/pipeline').mkdir(parents=True)
        (d / 'playbooks').mkdir()
        (d / 'harness/x.py').write_text('x = 1\n')
        (d / 'playbooks/p.py').write_text("import subprocess\ndef go():\n    subprocess.run(['sleep', '999'])\n")
        al = d / 'harness/pipeline/liveness_allow.json'
        al.write_text(json.dumps({'allow': []}))
        ok1, det1 = m.g33(d)
        al.write_text(json.dumps({'allow': [{'path': 'playbooks/p.py', 'func': 'go', 'rule': 'L3', 'reason': 'KAT'}]}))
        ok2, det2 = m.g33(d)
    return (not ok1) and 'playbooks/p.py' in det1 and ok2, (det1, det2)


def k3(R):
    m = load(R, 'lint')
    return m.g33(ROOT)


# --------------------------------------------------------------------------------------------------------- hangkit
def k4(R):
    m = load(R, 'hk')
    ps = '100 100 0.0\n101 100 5.0\n102 100 50.0\n103 100 1.0\n200 200 99.0\n'
    fr = lambda p: f'F{p}'
    e = m.group_extra(100, ps=ps, frames=fr)
    g = m.group_diagnosis(100, ps=ps, frames=fr)
    return e == 'pid 102: F102 | pid 101: F101' and g == 'F100 | pid 102: F102 | pid 101: F101', (e, g)


def k5(R):
    m = load(R, 'hk')
    m.leaf_frames = lambda pid, secs=1: f'F{pid}'
    with tempfile.TemporaryDirectory(prefix='hg35-hk-') as d:
        gp = Path(d) / 'gp'
        try:
            m.run_bounded(['/bin/sh', '-c', SH_GRANDCHILD, 'sh', str(gp)], 1.5, rss_mb=0)
            return False, 'no Hung'
        except m.Hung as e:
            g = read_pid(gp)
            ok = bool(g) and f'pid {g[0]}: F{g[0]}' in e.diagnosis and gone_within(g[0], 5)
            reap(g)
            return ok, (e.diagnosis, g)


def k6(R):
    m = load(R, 'hk')
    with tempfile.TemporaryDirectory(prefix='hg35-cb-') as d:
        gp = Path(d) / 'gp'
        rc0 = m.call_bounded(['/bin/sh', '-c', 'exit 3'], 10)
        try:
            m.call_bounded(['/bin/sh', '-c', SH_GRANDCHILD, 'sh', str(gp)], 1, diagnose=lambda pid: 'D')
            return False, 'no Hung'
        except m.Hung as e:
            g = read_pid(gp)
            ok = rc0 == 3 and e.diagnosis == 'D' and bool(g) and gone_within(g[0], 5)
            diag = e.diagnosis
            reap(g)
        gp2 = Path(d) / 'gp2'                              # a diagnosis that raises still stops the whole group

        def boom(pid):
            raise KeyboardInterrupt
        try:
            m.call_bounded(['/bin/sh', '-c', SH_GRANDCHILD, 'sh', str(gp2)], 1, diagnose=boom)
            return False, 'no KeyboardInterrupt'
        except KeyboardInterrupt:
            g2 = read_pid(gp2)
            ok2 = bool(g2) and gone_within(g2[0], 5)
            reap(g2)
        return ok and ok2, (rc0, diag, g, ok2)


# ------------------------------------------------------------------------------------------------------ stallwatch
def sw_args(d, **kw):
    a = dict(done=None, stop=[], progress=None, counter=[], work=[], stall_s=10, max_restarts=4, rss_mb=0,
             start_grace_s=300, match='hg35-job-match', group=False, log=str(Path(d) / 'sw.log'), cmd_file=str(Path(d) / 'cmd'))
    a.update(kw)
    return SimpleNamespace(**a)


class FakeAct:
    def __init__(self, pids=(4242,), boom=False):
        self.calls, self._pids, self.boom, self.logs = [], list(pids), boom, []

    def log(self, msg):
        self.logs.append(msg)

    def pids(self):
        return list(self._pids)

    def diagnose(self, pids):
        self.calls.append('diagnose')
        if self.boom:
            raise RuntimeError('sample hung')

    def stop(self, pids):
        self.calls.append('stop')

    def launch(self):
        self.calls.append('launch')


def k7(R):
    m = load(R, 'sw')
    with tempfile.TemporaryDirectory(prefix='hg35-sw-') as d:
        t = [0.0]
        act = FakeAct(boom=True)
        w = m.Watch(sw_args(d), clock=lambda: t[0], act=act)
        s1 = w.step()
        t[0] = 40.0
        try:
            s2 = w.step()
        except Exception as e:                             # noqa: BLE001
            s2 = f'raised {type(e).__name__}'
        A = m.Actions(sw_args(d))
        try:
            A.diagnose([4242], frames=lambda p: '')
            real = Path(d, 'sw.log').read_text()
        except Exception as e:                             # noqa: BLE001
            real = f'raised {type(e).__name__}'
    ok = (s1, s2) == ('RUNNING', 'STALLED') and act.calls == ['diagnose', 'stop', 'launch'] \
        and any(x.startswith('DIAGNOSIS FAILED RuntimeError') for x in act.logs) and '(sample unavailable)' in real
    return ok, (s1, s2, act.calls, act.logs[:2], real[-120:])


def k8(R):
    m = load(R, 'sw')
    with tempfile.TemporaryDirectory(prefix='hg35-sw-') as d:
        ps = '10 1\n11 10\n12 11\n20 1\n30 1\n31 30\n'
        pg = {10: 10, 20: 5, 30: 30}
        g = m.Actions(sw_args(d, group=True)).targets([10, 20, 30], ps=ps, getpgid=lambda p: pg[p], mypgid=30)
        n = m.Actions(sw_args(d, group=False)).targets([10, 20, 30], ps=ps, getpgid=lambda p: pg[p], mypgid=30)
    want = [('pg', 10), ('pid', 20), ('pid', 30), ('pid', 31)]
    return g == want and n == [('pid', 10), ('pid', 20), ('pid', 30)], (g, n)


def k9(R):
    m = load(R, 'sw')
    with tempfile.TemporaryDirectory(prefix='hg35-sw-') as d:
        prog = Path(d) / 'p.json'
        prog.write_text('{"txs": 5}')
        t = [0.0]
        w = m.Watch(sw_args(d, progress=str(prog), counter=['txs']), clock=lambda: t[0], act=FakeAct())
        st = [w.step()]
        prog.write_text('{"txs": 6')                       # torn: the writer is mid-rewrite
        t[0] = 5.0
        st.append(w.step())
        t[0] = 12.0
        st.append(w.step())
        prog.write_text('{"txs": 7')
        torn = m.work_sig(str(prog), ['txs'], [], prev=[5])
        nop = m.work_sig(str(prog), ['txs'], [])
        prog.write_text('{"txs": 7}')
        good = m.work_sig(str(prog), ['txs'], [], prev=[5])
    return st == ['RUNNING', 'RUNNING', 'STALLED'] and torn == [5] and nop == [None] and good == [7], (st, torn, nop, good)


def k10(R):
    m = load(R, 'sw')
    with tempfile.TemporaryDirectory(prefix='hg35-sw-') as d:
        Path(d, 'cmd').write_text('true\n')
        logs, n = [], [0]

        class W:
            def __init__(self, a):
                self.act = SimpleNamespace(log=logs.append)

            def step(self):
                n[0] += 1
                if n[0] == 1:
                    raise subprocess.TimeoutExpired(['ps'], 60)
                return 'DONE'
        m.Watch = W
        done, rc, e = within(lambda: m.main(['--match', 'hg35-job-match', '--cmd-file', str(Path(d, 'cmd')),
                                             '--log', str(Path(d, 'sw.log')), '--every', '0']), 10)
    ok = done and e is None and rc == 0 and any(x.startswith('CHECK FAILED TimeoutExpired') for x in logs) and n[0] == 2
    return ok, (done, rc, repr(e)[:80], logs[:3], n[0])


# ---------------------------------------------------------------------------------------------------------- coproc
def k11(R):
    m = load(R, 'cp')
    with tempfile.TemporaryDirectory(prefix='hg35-cp-') as d:
        early = Path(d) / 'early.py'
        early.write_text("import sys, time\nsys.stdin.readline()\nprint('r', flush=True)\ntime.sleep(60)\n")
        silent = Path(d) / 'silent.py'
        silent.write_text('import time\ntime.sleep(60)\n')
        c1 = m.CoProc([sys.executable, '-I', str(early)])
        try:
            d1, r1, e1 = within(lambda: c1.roundtrip(['x' * 65536] * 200, 1, timeout=3), 20)
        finally:
            c1.kill()
        m.DEFAULT_TIMEOUT = 1.0
        c2 = m.CoProc([sys.executable, '-I', str(silent)])
        try:
            d2, r2, e2 = within(lambda: c2.roundtrip(['a'], 1), 10)
        finally:
            c2.kill()
    ok = (d1 and isinstance(e1, m.CoProcTimeout) and 'feeder still writing' in str(e1)
          and d2 and isinstance(e2, m.CoProcTimeout))
    return ok, (d1, repr(e1)[:90], d2, repr(e2)[:90])


# ------------------------------------------------------------------------------------------------------- benchlock
def k12(R):
    with tempfile.TemporaryDirectory(prefix='hg35-bl-') as d:
        d = Path(d)
        child = d / 'child.py'
        child.write_text('import subprocess, sys, time, os\n'
                         "g = subprocess.Popen(['sleep', '60'])\n"
                         "open(sys.argv[1], 'w').write(f'{os.getpid()} {g.pid}')\n"
                         'time.sleep(60)\n')
        env = {k: v for k, v in os.environ.items() if k != 'DERO_BENCH_QOS'}
        env['DERO_BENCHLOCK'] = str(d / 'lock')
        bl = subprocess.Popen([sys.executable, '-I', str(Path(R) / FILES['bl']), '--', sys.executable, '-I', str(child),
                               str(d / 'pids')], env=env, start_new_session=True, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL)
        pids = read_pid(d / 'pids')
        try:
            if len(pids) != 2:
                return False, f'child did not start: {pids}'
            os.kill(bl.pid, signal.SIGTERM)
            try:
                rc = bl.wait(timeout=20)
            except subprocess.TimeoutExpired:
                rc = 'no exit'
            dead = [gone_within(q, 3) for q in pids]
            with open(d / 'lock', 'a') as f:
                try:
                    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    free = True
                except OSError:
                    free = False
            return rc == 143 and all(dead) and free, (rc, dict(zip(pids, dead)), free)
        finally:
            reap(pids)
            try:
                os.killpg(bl.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            try:
                bl.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass


# ---------------------------------------------------------------------------------------------------- quiet_window
def k13(R):
    m = load(R, 'qw')
    with tempfile.TemporaryDirectory(prefix='hg35-qw-') as d:
        d = Path(d)
        r = m.Runner(SimpleNamespace(only=None, from_=None, wait_quiet_min=0), root=d)
        r.idx = 0
        r.qw.mkdir(parents=True, exist_ok=True)
        gp = d / 'gp'
        try:
            done, res, e = within(lambda: r.sh('hg', ['/bin/sh', '-c', SH_GRANDCHILD, 'sh', str(gp)], cwd=str(d),
                                               lock=False, timeout=1), 30)
            g = read_pid(gp)
            ok = done and e is None and res and res[0] == 124 and bool(g) and gone_within(g[0], 5)
            return ok, (done, res and res[0], repr(e)[:80], g)
        finally:
            reap(read_pid(gp, 0.1))


# ---------------------------------------------------------------------------------------------------- regen_round
def k14(R):
    m = load(R, 'rg')

    class FakeHung(Exception):
        pass
    calls = []

    def cb(cmd, timeout, cwd=None, env=None):
        calls.append(('cb', cmd, timeout))
        raise FakeHung('hung')

    def rb(cmd, timeout, cwd=None, env=None):
        calls.append(('rb', cmd, timeout))
        raise FakeHung('hung')
    fake = SimpleNamespace(Hung=FakeHung, budget_timeout=lambda b: max(3 * float(b), float(b) + 300),
                           call_bounded=cb, run_bounded=rb)
    m._HK[:] = [fake]
    B = {'steps': {'harness/x.py --a': 100}, 'default_s': 60}
    lim = (m.step_limit(['harness/x.py', '--a'], B), m.step_limit([m.PY, '-I', 'harness/y.py'], B),
           m.step_limit(['nice', '-n', '15', m.PY, '-I', 'harness/x.py', '--a'], B))
    with tempfile.TemporaryDirectory(prefix='hg35-rg-') as d:
        rc, done = m.apply(root=Path(d), log=lambda *a: None)
        gates = m.page_gates(root=Path(d), log=lambda *a: None, pubscrub=str(Path(d) / 'none.py'), scratch=d)
    cbs = [c for c in calls if c[0] == 'cb']
    rbs = [c for c in calls if c[0] == 'rb']
    ran = [g for g in gates if g[1] != 'SKIP']
    ok = (lim == (400.0, 360.0, 400.0) and rc == 3 and len(done) == 1 and done[0][1] == 124 and len(cbs) == 1
          and cbs[0][2] > 0 and rbs and all(g[1] == 'FAIL' and g[2].startswith('rc 124') for g in ran) and len(rbs) == len(ran))
    return ok, (lim, rc, done, len(cbs), len(rbs), ran[:2])


# -------------------------------------------------------------------------------------------- kitgate / tree_kats
def k15(R):
    m = load(R, 'kg')
    seen = []

    def fake_run(argv, **kw):
        seen.append((list(argv), kw))
        return SimpleNamespace(returncode=0, stderr='', stdout='')
    m.subprocess = SimpleNamespace(run=fake_run, TimeoutExpired=subprocess.TimeoutExpired, PIPE=subprocess.PIPE)
    old = tempfile.tempdir
    with tempfile.TemporaryDirectory(prefix='hg35-kg-') as d:
        page = Path(d) / 'p.html'
        page.write_text('<!DOCTYPE html><html><head><title>t</title></head><body><p>x</p><script>var a = 1;</script></body></html>')
        scratch = Path(d) / 'tmp'
        scratch.mkdir()
        tempfile.tempdir = str(scratch)
        try:
            try:
                m.run(str(page), use_browser=False)
            except Exception:                              # noqa: BLE001 — later gates may not like the tiny page
                pass
        finally:
            tempfile.tempdir = old
        left = sorted(p.name for p in scratch.glob('*.js'))
    node = [kw for a, kw in seen if a[:2] == ['node', '--check']]
    return bool(node) and all('timeout' in kw for kw in node) and not left, (node[:1], left)


def k16(R):
    m = load(R, 'tk')
    m.KAT_TIMEOUT_S = 1.0
    with tempfile.TemporaryDirectory(prefix='hg35-tk-') as d:
        s = Path(d) / 'slow_kat.py'
        s.write_text('import time\ntime.sleep(30)\n')
        done, res, e = within(lambda: m.run_all((str(s),)), 15)
        subprocess.run(['pkill', '-f', str(s)], capture_output=True, timeout=10)   # a mutant leaves the sleeper running
    return done and e is None and res and res[0][1] == 124, (done, res, repr(e)[:80])


KATS = [('K1', k1), ('K2', k2), ('K3', k3), ('K4', k4), ('K5', k5), ('K6', k6), ('K7', k7), ('K8', k8), ('K9', k9),
        ('K10', k10), ('K11', k11), ('K12', k12), ('K13', k13), ('K14', k14), ('K15', k15), ('K16', k16)]

MUTANTS = [
    ('lint', "+ [('L3', c) for c in _sp_no_timeout(fn, mods, funcs)]", "", ('K1', 'K2'), 'L3 rule dropped (G33 blind to subprocess hangs)'),
    ('lint', "SCAN = ('harness', 'tools', 'playbooks')", "SCAN = ('harness', 'tools')", ('K2',), 'playbooks/ not scanned'),
    ('lint', "                    mods.add(a.asname or a.name)", "                    pass", ('K1',), '`import subprocess as sp` not resolved'),
    ('lint', "(head in popen or is_popen(c.func.value))", "(False)", ('K1',), 'Popen.wait() without a timeout not flagged'),
    ('lint', "            if not _bounded(c, 2):                         # communicate(input, timeout)",
     "            if False:", ('K1',), 'communicate() without a timeout not flagged'),
    ('hk', "        diag = ' | '.join(x for x in (diag, more) if x)", "        diag = diag", ('K5',), 'HK-15: the hung grandchild is not sampled'),
    ('hk', "if m[0] != int(pid)), key=lambda m: -m[1])", "if True), key=lambda m: m[1])", ('K4',), 'HK-15: the leader resampled, idlest first'),
    ('hk', "    p = subprocess.Popen(cmd, cwd=cwd, env=env, shell=shell, stdin=subprocess.DEVNULL, start_new_session=True)",
     "    p = subprocess.Popen(cmd, cwd=cwd, env=env, shell=shell, stdin=subprocess.DEVNULL)", ('K6',), 'call_bounded shares our group (grandchild survives)'),
    ('hk', "        finally:                                        # a diagnosis that raises (Ctrl-C in `sample`) still stops the group\n            _stop_group(p)",
     "        except ZeroDivisionError:\n            _stop_group(p)", ('K6',), 'call_bounded: a diagnosis that raises leaves the group running'),
    ('sw', "            except Exception as e:                        # noqa: BLE001 — R35 (HK-07a): a failed diagnosis never blocks the relaunch",
     "            except ZeroDivisionError as e:", ('K7',), 'HK-07a: a failed diagnosis kills the watchdog before the relaunch'),
    ('sw', "        frames = frames or _hangkit().leaf_frames\n        lines = []\n        for p in pids[:2]:\n            lines.append(f'pid {p} leaf frames: ' + (frames(p) or '(sample unavailable)'))",
     "        frames = frames or _hangkit().leaf_frames\n        lines = []\n        for p in pids[:2]:\n            lines.append(f'pid {p} leaf frames: ' + frames(p).split()[0])",
     ('K7',), 'HK-07a: diagnose crashes when sample gives nothing'),
    ('sw', "            if g == p and g != mypgid:", "            if True:", ('K8',), 'HK-07b: --group kills a shared process group'),
    ('sw', "        if prev is not None and len(prev) >= len(counters):\n            d = None", "        if False:\n            d = None",
     ('K9',), 'HK-07c: a torn progress read counts as work'),
    ('sw', "        except Exception as e:                            # noqa: BLE001 — R35 (HK-07a): the watchdog outlives a failed check",
     "        except ZeroDivisionError as e:", ('K10',), 'HK-07a: a failed check kills the watchdog'),
    ('cp', "        w.join(max(FEEDER_GRACE_S, end - time.monotonic()))", "        w.join()", ('K11',), 'HK-08: the feeder join waits for ever'),
    ('cp', "        timeout = DEFAULT_TIMEOUT if timeout is None else float(timeout)",
     "        timeout = 1e9 if timeout is None else float(timeout)", ('K11',), 'HK-08: timeout=None means no bound'),
    ('bl', "    p = subprocess.Popen(child, start_new_session=True)", "    p = subprocess.Popen(child)", ('K12',), 'HK-12: the bench shares benchlock\'s group (no group to stop)'),
    ('bl', "            old[s_] = signal.signal(s_, fwd)", "            pass", ('K12',), 'HK-12: a TERM to benchlock is not forwarded (orphan outside the lock)'),
    ('qw', "stderr=subprocess.STDOUT, start_new_session=True)", "stderr=subprocess.STDOUT)", ('K13',), 'HK-12: a quiet-window step shares our group'),
    ('qw', "                stop_group(p)\n                rc = 124", "                p.kill()\n                rc = 124", ('K13',), 'HK-12: a timeout kills only the direct child'),
    ('rg', "            return hk.call_bounded(['nice', '-n', '15', PY, '-I'] + argv, step_limit(argv), cwd=cwd)",
     "            return subprocess.call(['nice', '-n', '15', PY, '-I'] + argv, cwd=cwd)", ('K14',), 'HT-03: regen steps run unbounded'),
    ('rg', "            rc, out, err = hk.run_bounded(['nice', '-n', '15'] + argv, step_limit(argv), cwd=cwd, env=dict(os.environ, **env))",
     "            r = subprocess.run(['nice', '-n', '15'] + argv, cwd=cwd, env=dict(os.environ, **env), capture_output=True, text=True)\n"
     "            rc, out, err = r.returncode, r.stdout, r.stderr", ('K14',), 'HK-09: page gates run unbounded'),
    ('rg', "    while rest and (rest[0] in ('nice', '-n', '15', '-I') or rest[0] == PY):", "    while False:", ('K14',), 'step_limit misses the STEP_BUDGETS row'),
    ('kg', "        Path(f.name).unlink(missing_ok=True)", "        pass", ('K15',), 'HK-09: kitgate leaves its temp .js file'),
    ('kg', "capture_output=True, text=True, timeout=NODE_CHECK_TIMEOUT_S)", "capture_output=True, text=True)", ('K15',), 'HT-03: node --check unbounded'),
    ('tk', "errors='replace', timeout=KAT_TIMEOUT_S)", "errors='replace')", ('K16',), 'HT-03: a tree KAT runs unbounded'),
]


def run_kats(R, only=None):
    out = []
    for name, fn in KATS:
        if only and name not in only:
            continue
        try:
            ok, det = fn(R)
        except Exception as e:                             # noqa: BLE001 — a crash is a failure
            ok, det = False, f'{type(e).__name__}: {e}'
        out.append((name, bool(ok), str(det)))
    return out


def mutant_root(key, find, repl):
    d = Path(tempfile.mkdtemp(prefix='hg35-mut-'))
    for sub in ('harness/kit', 'harness/pipeline'):
        shutil.copytree(ROOT / sub, d / sub, ignore=shutil.ignore_patterns('__pycache__'))
    (d / 'harness/loop').mkdir(parents=True)
    shutil.copy2(ROOT / 'harness/loop/STEP_BUDGETS.json', d / 'harness/loop/STEP_BUDGETS.json')
    f = d / FILES[key]
    f.write_text(f.read_text().replace(find, repl, 1))
    return d


def main(argv):
    if {'-h', '--help'} & set(argv):
        print(__doc__)
        return 0
    res = run_kats(ROOT)
    for name, ok, det in res:
        print(f"{'ok  ' if ok else 'FAIL'} {name} {det[:300]}")
    caught = 0
    for key, find, repl, owners, why in MUTANTS:
        src = (ROOT / FILES[key]).read_text()
        if src.count(find) != 1:
            print(f'  ANCHOR  {why}: occurs {src.count(find)} times')
            continue
        d = mutant_root(key, find, repl)
        try:
            failed = [n for n, ok, _ in run_kats(d, owners) if not ok]
        finally:
            shutil.rmtree(d, ignore_errors=True)
        caught += bool(failed)
        print(f"  {'caught  ' if failed else 'SURVIVED'} {why}" + (f'  [{",".join(failed)}]' if failed else ''))
    nok = sum(ok for _, ok, _ in res)
    print(f'r35a hang guards KATs: {nok}/{len(KATS)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if nok == len(KATS) and caught == len(MUTANTS) else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
