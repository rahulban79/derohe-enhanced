#!/usr/bin/env python3
"""hangkit.py — r29 (rft §5 long-job liveness; user 2026-11-08 "make sure to fix anything you find tasks are stuck at
... make sure to further enhance the harness, tools, skills, pipeline"): bounded execution, so a hang is a reported
failure with a diagnosis instead of a wait without end.

  within(fn, limit)        run fn in a daemon thread; (finished, result, exc) after at most `limit` s — the KATs' hang
                           probe (a test of a hang fix must make the OLD code fail, not hang the test run)
  run_bounded(cmd, timeout, cwd=None, env=None, shell=False)
                           run a command in its own process group; (rc, out, err) — or raise Hung after `timeout` s with
                           the leaf frames of the child (`sample`, macOS) and its last output lines, having stopped the
                           WHOLE group (TERM, then KILL). subprocess.run(capture_output=True, timeout=...) kills only the
                           direct child: its grandchildren (go test's test binaries, a shell's background job) keep
                           running after the step "timed out" (measured on Python 3.14, KAT HK3), and Pythons that
                           re-read the pipes after the kill wait on them for as long as a grandchild holds them.
  leaf_frames(pid)         'Nx frame; ...' of a live process (one `sample` second), '' when sample is unavailable
  budget_timeout(budget_s) max(3 x budget, budget + 300) — the hard limit derived from a step's STEP_BUDGETS row
  group_rss_mb(pgid)       r34 (INF-H13): the resident memory (MB) of every process in one process group (`ps -A -o
                           pgid=,rss=`; ~24 ms per sample measured on the 20-core box)
  group_diagnosis(pid)     R35 (B371, HK-15): the leaf frames of the direct child AND of up to two other members of its
                           process group (the busiest by %cpu first): for go test (the test binary is a grandchild) and
                           shell=True steps the child only waits in wait4/read, so its frames alone do not name the hang
  call_bounded(cmd, timeout, cwd=None, env=None)
                           R35 (B371, HT-03): run_bounded for a command whose output goes to the caller's stdout/stderr
                           (a regen step that streams): own process group, rc — or Hung after `timeout` s with the group
                           diagnosis, the WHOLE group stopped; an interrupt of the caller stops the group too

r34 (INF-H13, memory control had no RSS bound: no RLIMIT/setrlimit/ru_maxrss anywhere in the harness Python): run_bounded
samples its process group's RSS every POLL_S seconds and stops the WHOLE group (TERM, then KILL) past `rss_mb`
(default RSS_BOUND_MB, env DERO_RSS_MB; 0 = no bound), raising OverMemory (a Hung, so every caller that handles a hang
handles it; .why = 'RSS'). Sampling, not setrlimit: whether macOS enforces RLIMIT_AS / RLIMIT_DATA is UNVERIFIED, and a
limit set in the child would not cover its grandchildren (go test's test binaries) the way the group sum does. The
peak of the last call is in LAST['peak_rss_mb'] (the pipeline books it into each step event).

Library only (no command).
"""
import os, signal, subprocess, threading, time


class Hung(subprocess.TimeoutExpired):
    """a bounded command ran past its limit; .diagnosis (leaf frames) and .tail (last output) say where it was."""
    why = 'HUNG'

    def __init__(self, cmd, timeout, diagnosis='', tail=''):
        super().__init__(cmd, timeout, output=tail)
        self.diagnosis, self.tail = diagnosis, tail

    def __str__(self):
        return f'HUNG after {self.timeout:g} s: {self.diagnosis or "no frames"}'


class OverMemory(Hung):
    """r34 (INF-H13): the bounded command's process group went past its RSS bound and was stopped."""
    why = 'RSS'

    def __str__(self):
        return f'RSS bound: {self.diagnosis}'


# r34 (INF-H13): the default bound of one bounded command's process group. 16,384 MB = 1/8 of the 128 GiB box: the
# measured peaks of the heaviest harness steps are far below it (see test_infra_harness_r34 / the rft row), and
# the node, the miner and the desktop keep 7/8. A runaway (a KAT that loads every record, a go test that leaks) is
# stopped before the box swaps (resource_intel reads swap as the fseventsd/mds pressure signal).
RSS_BOUND_MB = 16384
POLL_S = 2.0
LAST = {}


def rss_bound_mb():
    """the bound in MB from env DERO_RSS_MB (0 = none), else RSS_BOUND_MB."""
    try:
        return float(os.environ.get('DERO_RSS_MB', RSS_BOUND_MB))
    except ValueError:
        return float(RSS_BOUND_MB)


def group_rss_mb(pgid, ps=None):
    """MB resident in process group `pgid`; `ps` = the text of `ps -A -o pgid=,rss=` (injectable). 0.0 when ps fails."""
    if ps is None:
        try:
            ps = subprocess.run(['ps', '-A', '-o', 'pgid=,rss='], capture_output=True, text=True, timeout=10).stdout
        except (OSError, subprocess.TimeoutExpired):
            return 0.0
    kb = 0
    for ln in ps.splitlines():
        f = ln.split()
        if len(f) == 2 and f[0].isdigit() and f[1].isdigit() and int(f[0]) == int(pgid):
            kb += int(f[1])
    return round(kb / 1024.0, 1)


def within(fn, limit):
    box = {}

    def run():
        try:
            box['r'] = fn()
        except BaseException as e:                 # noqa: BLE001 — reported to the caller, never swallowed
            box['e'] = e
    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(limit)
    if t.is_alive():
        return False, None, None
    return True, box.get('r'), box.get('e')


def budget_timeout(budget_s):
    b = float(budget_s)
    return max(3 * b, b + 300)


def leaf_frames(pid, secs=1):
    try:
        r = subprocess.run(['sample', str(pid), str(secs)], capture_output=True, text=True, timeout=secs + 30)
    except (OSError, subprocess.TimeoutExpired):
        return ''
    leaf, cur = [], None
    for ln in r.stdout.splitlines():
        if 'Thread_' in ln:
            if cur:
                leaf.append(cur)
            cur = None
        elif '(in ' in ln:
            cur = ln.strip().lstrip('+!:| 0123456789').split('[')[0].strip()
    if cur:
        leaf.append(cur)
    counts = {}
    for x in leaf:
        counts[x] = counts.get(x, 0) + 1
    return '; '.join(f'{n}x {k}' for k, n in sorted(counts.items(), key=lambda kv: -kv[1])[:6])


def group_members(pgid, ps=None):
    """R35 (HK-15): [(pid, %cpu)] of process group `pgid`; `ps` = the text of `ps -A -o pid=,pgid=,%cpu=` (injectable).
    [] when ps fails."""
    if ps is None:
        try:
            ps = subprocess.run(['ps', '-A', '-o', 'pid=,pgid=,%cpu='], capture_output=True, text=True, timeout=10).stdout
        except (OSError, subprocess.TimeoutExpired):
            return []
    out = []
    for ln in ps.splitlines():
        f = ln.split()
        if len(f) == 3 and f[0].isdigit() and f[1].isdigit() and int(f[1]) == int(pgid):
            try:
                out.append((int(f[0]), float(f[2].replace(',', '.'))))
            except ValueError:
                continue
    return out


def group_extra(pid, ps=None, frames=None, extra=2):
    """R35 (HK-15): 'pid N: frames | ...' of up to `extra` members of the process group led by `pid` other than `pid`
    itself, busiest by %cpu first; '' when it has none. `ps` and `frames(pid)` are injectable (KAT)."""
    frames = frames or leaf_frames
    others = sorted((m for m in group_members(pid, ps) if m[0] != int(pid)), key=lambda m: -m[1])[:extra]
    parts = []
    for q, _ in others:
        f = frames(q)
        if f:
            parts.append(f'pid {q}: {f}')
    return ' | '.join(parts)


def group_diagnosis(pid, ps=None, frames=None, extra=2):
    """R35 (HK-15): the frames of `pid` followed by group_extra(pid). Injectable like group_extra."""
    return ' | '.join(x for x in ((frames or leaf_frames)(pid), group_extra(pid, ps, frames, extra)) if x)


def _stop_group(p):
    for sig, wait in ((signal.SIGTERM, 5), (signal.SIGKILL, 5)):
        try:
            os.killpg(p.pid, sig)
        except (ProcessLookupError, PermissionError):
            return
        t0 = time.monotonic()
        while time.monotonic() - t0 < wait:
            try:
                os.killpg(p.pid, 0)
            except (ProcessLookupError, PermissionError):
                return
            time.sleep(0.1)


def run_bounded(cmd, timeout, cwd=None, env=None, shell=False, rss_mb=None, poll=None, rss=None):
    """r34: `rss_mb` None = rss_bound_mb(); 0 = no bound; `rss(pgid)` -> MB is injectable (KAT IH5)."""
    bound = rss_bound_mb() if rss_mb is None else float(rss_mb)
    poll, rss = float(poll or POLL_S), rss or group_rss_mb
    # r34 close: errors='replace' -- a child's non-utf-8 byte must not crash the bounded run (go_mutate, run 5k)
    p = subprocess.Popen(cmd, cwd=cwd, env=env, shell=shell, text=True, errors='replace', stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    LAST.clear()
    LAST['peak_rss_mb'] = 0.0
    t_end = time.monotonic() + timeout
    try:
        while True:
            left = t_end - time.monotonic()
            if left <= 0:
                raise subprocess.TimeoutExpired(cmd, timeout)
            try:
                out, err = p.communicate(timeout=min(left, poll))   # a retried communicate loses no output (docs)
                return p.returncode, out, err
            except subprocess.TimeoutExpired:
                if time.monotonic() >= t_end:
                    raise
            mb = rss(p.pid)
            LAST['peak_rss_mb'] = max(LAST['peak_rss_mb'], mb)
            if bound and mb > bound:
                _stop_group(p)
                try:
                    out, err = p.communicate(timeout=10)
                except subprocess.TimeoutExpired:
                    out, err = '', ''
                tail = '\n'.join(((out or '') + (err or '')).strip().splitlines()[-5:])
                raise OverMemory(cmd, timeout, f'{mb:g} MB > {bound:g} MB (process group {p.pid}, stopped)', tail) from None
    except OverMemory:
        raise
    except subprocess.TimeoutExpired:
        more = group_extra(p.pid)                       # R35 (HK-15): the grandchild that hung, not only its waiting parent
        diag = leaf_frames(p.pid)
        _stop_group(p)
        diag = ' | '.join(x for x in (diag, more) if x)
        try:
            out, err = p.communicate(timeout=10)        # the group is gone, so the pipes reach EOF
        except subprocess.TimeoutExpired:
            out, err = '', ''
        tail = '\n'.join(((out or '') + (err or '')).strip().splitlines()[-5:])
        raise Hung(cmd, timeout, diag, tail) from None


def call_bounded(cmd, timeout, cwd=None, env=None, shell=False, diagnose=None):
    """R35 (B371, HT-03): rc of `cmd` run in its own process group with the caller's stdout/stderr; Hung after `timeout` s
    (group diagnosis, whole group stopped). An exception in the caller while it waits (KeyboardInterrupt) stops the
    group before it propagates, so no step outlives its regen. `diagnose(pid)` is injectable (KAT)."""
    p = subprocess.Popen(cmd, cwd=cwd, env=env, shell=shell, stdin=subprocess.DEVNULL, start_new_session=True)
    try:
        return p.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            diag = (diagnose or group_diagnosis)(p.pid)
        finally:                                        # a diagnosis that raises (Ctrl-C in `sample`) still stops the group
            _stop_group(p)
        try:
            p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass
        raise Hung(cmd, timeout, diag, '') from None
    except BaseException:
        _stop_group(p)
        raise
