#!/usr/bin/env python3
"""stallwatch.py — r29 (user 2026-11-08: "make sure to fix anything you find tasks are stuck at"): a watchdog for one
long, resumable job of our own (first user: the B182 deep fetch, which hung twice on 2026-11-08 while its progress
file kept refreshing — a fresh progress file is NOT liveness).

Liveness = WORK, not heartbeats: the job is alive while any of its --work files grows (size or mtime) or any numeric
--counter in its progress JSON changes. Counters may reset when the job restarts; any change counts. A job is
  RUNNING   its process (matched by --match, owned by this user) exists and work moved within --stall-s
  STALLED   it exists but no work moved for --stall-s: a diagnosis is saved (leaf frames via `sample`, last errors),
            the process group is stopped (TERM, then KILL after 10 s) and the job is relaunched with --cmd
  DEAD      no process and no --done marker: relaunched with --cmd
  WAITING   (R34) --max-restarts 0 (alert only) and the job not seen yet: it has --start-grace-s to appear, then STUCK
  DONE      the --done file exists (the job's own completion marker): the watchdog exits 0. R36 (timeoutledger M6):
            or --done-pattern REGEX matches the tail of --done-log (default: the first --work file), so a job that writes
            its own end line ('done     END', ALL_STEPS_DONE) is DONE instead of 'STUCK DEAD' (28 false alarms R34-R36)
  STOPPED   (r30 B257) a --stop file exists: the job ended on purpose and must NOT be relaunched (quiet_window's
            exit 5 REFUSED is resumable by a human decision, not by a restart loop); the watchdog logs the marker's
            first line and exits 6. Checked before DEAD, so a deliberate exit is never relaunched
  OVERMEM   (r34 INF-H13) it exists but its processes and their descendants hold more than --rss-mb MB resident (ps
            sample per check): diagnosed, stopped and relaunched like STALLED (a leak is a hang of memory). r34
            GT-B56: the sum is over the job's own process TREE (its pids and every descendant by ppid), no longer over
            its whole process group: a job started from a shared group (a terminal, a launchd session, the pipeline)
            shared it with processes that are not the job, which gave a false OVERMEM
  MISWIRED  (R36b, timeoutledger class WATCH_MISWIRED, mitigation M13) the matched job is alive but the watch is wired to
            a --work file it does not write: every --work file is still ABSENT min(--stall-s/4, 300 s) after the job was
            first seen (early report), or the --work files and --counters have NEVER moved since the job was first seen
            for a whole --stall-s. Without this state the watcher declared a false STALLED and killed a healthy job. It is
            logged once ('MISWIRED: ...', the line timeoutledger ingests), the job is NOT stopped or relaunched while the
            state holds, and the watcher keeps checking: the first real movement clears it back to RUNNING. R36b fix:
            OVERMEM is checked first and wins (a mis-wired watch still bounds memory); the judgement is per instance
            (reset at a relaunch or when no pid of the first-seen set remains)
At most --max-restarts relaunches per hour; past that it stops with exit 5 and writes STUCK to --log, so a human
(the coordinator) looks instead of a restart loop. It never signals a process whose command line lacks --match or
that belongs to another user — derod, the miner and system processes are out of reach by construction.

R35 (B371, HK-07): (a) the diagnosis cannot stop the watchdog: frames come from kit/hangkit.leaf_frames (which returns ''
when `sample` hangs or is missing) and a diagnosis that raises anyway is logged as DIAGNOSIS FAILED while the stop and
the relaunch still happen; a check that raises (a hung `ps`) is logged as CHECK FAILED and retried at the next --every,
never read as "no process". (b) --group signals a process group only when the job LEADS it (pgid == pid) and it is not
the watcher's own group; otherwise (a job started from a terminal, a launchd session or the pipeline shares its group)
it signals the job's process tree (its pids and every descendant by ppid), never the shared group. (c) a progress JSON
that does not parse (a torn read of a file rewritten in place) keeps the previous counters: it is not movement.

  python3 -I harness/kit/stallwatch.py --match 'b182_deep_r29.py run' --cmd-file CMD --progress P.json \
      --counter txs --counter verified_blocks --work checkpoint.log --done DONEFILE --stall-s 900 --log LOG
"""
import argparse, importlib.util, json, os, re, signal, subprocess, sys, time
from pathlib import Path

_HK = None


def _hangkit():
    """kit/hangkit.py by path (stallwatch runs as `python3 -I harness/kit/stallwatch.py`, and KATs load it by path)."""
    global _HK
    if _HK is None:
        spec = importlib.util.spec_from_file_location('stallwatch_hangkit', Path(__file__).resolve().parent / 'hangkit.py')
        _HK = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(_HK)
    return _HK


def own_pids(match, ps=None):
    """pids of THIS user's processes whose command line contains `match` (never our own pid). Pure apart from ps."""
    # R35 (HT-03): bounded; a hung ps raises (the main loop logs CHECK FAILED), it never reads as "no process"
    out = ps if ps is not None else subprocess.run(['ps', '-axo', 'pid=,uid=,command='], capture_output=True,
                                                    text=True, timeout=60).stdout
    me, pids = os.getuid(), []
    for line in out.splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) < 3 or not parts[0].isdigit() or not parts[1].isdigit():
            continue
        pid, uid, cmd = int(parts[0]), int(parts[1]), parts[2]
        if uid == me and match in cmd and pid != os.getpid() and 'stallwatch.py' not in cmd:
            pids.append(pid)
    return pids


def tree_rss_mb(pids, ps=None):
    """r34 (INF-H13; GT-B56): MB resident in `pids` and every descendant of them (by ppid). `ps` = the text of
    `ps -A -o pid=,ppid=,rss=` (injectable). Pure given `ps`; 0.0 when ps fails."""
    if ps is None:
        try:
            ps = subprocess.run(['ps', '-A', '-o', 'pid=,ppid=,rss='], capture_output=True, text=True, timeout=10).stdout
        except (OSError, subprocess.TimeoutExpired):
            return 0.0
    rows = [tuple(int(x) for x in ln.split()) for ln in ps.splitlines() if len(ln.split()) == 3 and all(x.isdigit() for x in ln.split())]
    kids = {}
    for pid, ppid, _ in rows:
        kids.setdefault(ppid, []).append(pid)
    todo, seen = [p for p in pids if any(r[0] == p for r in rows)], set()
    while todo:
        p = todo.pop()
        if p not in seen:
            seen.add(p)
            todo += kids.get(p, [])
    return round(sum(r for pid, _, r in rows if pid in seen) / 1024.0, 1)


def tree_pids(pids, ps=None):
    """R35 (HK-07b): `pids` (those alive) and every descendant of them by ppid, roots first. `ps` = the text of
    `ps -A -o pid=,ppid=` (injectable); when ps fails, `pids` themselves."""
    if ps is None:
        try:
            ps = subprocess.run(['ps', '-A', '-o', 'pid=,ppid='], capture_output=True, text=True, timeout=10).stdout
        except (OSError, subprocess.TimeoutExpired):
            return list(pids)
    rows = [tuple(int(x) for x in ln.split()) for ln in ps.splitlines() if len(ln.split()) == 2 and all(x.isdigit() for x in ln.split())]
    kids, alive = {}, {r[0] for r in rows}
    for pid, ppid in rows:
        kids.setdefault(ppid, []).append(pid)
    todo, seen = [p for p in pids if p in alive], []
    while todo:
        q = todo.pop(0)
        if q not in seen:
            seen.append(q)
            todo.extend(kids.get(q, []))
    return seen


def work_sig(progress, counters, work, prev=None):
    """the work signature: numeric counters of the progress JSON + size/mtime of each work file. Pure apart from fs.
    R35 (HK-07c): a progress file that does not parse (a torn read) keeps the counters of `prev` (the last signature):
    a torn read is not movement."""
    sig = []
    try:
        d = json.loads(Path(progress).read_text()) if progress else {}
    except OSError:
        d = {}
    except ValueError:
        if prev is not None and len(prev) >= len(counters):
            d = None
        else:
            d = {}
    if d is None:
        sig += list(prev[:len(counters)])
        counters = []
    for c in counters:
        v = d
        for k in c.split('.'):
            v = v.get(k) if isinstance(v, dict) else None
        sig.append(v)
    for w in work:
        try:
            st = os.stat(w)
            sig.append((st.st_size, int(st.st_mtime)))
        except OSError:
            sig.append(None)
    return sig


def done_by_pattern(a, tail=65536):
    """R36 M6: True when --done-pattern matches the last `tail` bytes of --done-log (else the first --work file)."""
    pat = getattr(a, 'done_pattern', None)
    if not pat:
        return False
    f = getattr(a, 'done_log', None) or (a.work[0] if a.work else None)
    try:
        with open(f, 'rb') as fh:
            fh.seek(0, 2)
            fh.seek(max(0, fh.tell() - tail))
            return re.search(pat, fh.read().decode(errors='replace'), re.M) is not None
    except (OSError, TypeError):
        return False


class Watch:
    """the state machine, clock and actions injectable (the KAT drives it with a fake clock and fake actions)."""

    def __init__(self, a, clock=time.monotonic, act=None):
        self.a, self.clock, self.act = a, clock, act or Actions(a)
        self.sig, self.moved, self.restarts = None, clock(), []
        self.t0, self.seen = clock(), False
        self.base, self.ever_moved, self.first_pid_t, self.mis_logged, self.mis_pids = None, False, None, False, set()

    def step(self):
        a, now = self.a, self.clock()
        if a.done and Path(a.done).exists():
            return 'DONE'
        if done_by_pattern(a):
            return 'DONE'
        for f in getattr(a, 'stop', None) or []:              # r30 B257: a declared final exit is never relaunched
            if Path(f).exists():
                self.stopped_by = f
                return 'STOPPED'
        sig = work_sig(a.progress, a.counter, a.work, self.sig)
        if sig != self.sig:
            self.sig, self.moved = sig, now
        pids = self.act.pids()
        self.seen = self.seen or bool(pids)
        # R36b fix: the memory bound is read BEFORE the wiring check and wins over it: a mis-wired watch must not leave a
        # memory runaway unbounded (OVERMEM, OVERMEM, then MISWIRED forever with no stop was the R36b defect)
        over = None
        if pids and getattr(a, 'rss_mb', 0) and hasattr(self.act, 'rss'):     # r34 (INF-H13)
            mb = self.act.rss(pids)
            if mb > a.rss_mb:
                over = f'{mb:g} MB > --rss-mb {a.rss_mb:g}'
        mis = self.miswired(now, pids, sig)
        if mis and not over:
            if not self.mis_logged:
                self.act.log(f'MISWIRED: {mis} (the watch is wired to a file the job does not write; no stop, no relaunch '
                             'while this holds; fix --work, timeoutledger M13)')
                self.mis_logged = True
            return 'MISWIRED'
        # R34 (2026-11-22, the mainnet eager-anchor epoch; the B12 watcher before it): an alert-only watcher
        # (--max-restarts 0) started a moment before its job read "no process" as STUCK DEAD at its first step and exited,
        # so the job ran unwatched. A job this watcher has never seen gets --start-grace-s to appear
        if not pids and not self.seen and a.max_restarts == 0:
            if now - self.t0 < getattr(a, 'start_grace_s', 300):
                return 'WAITING'
            self.act.log(f'STUCK NOT STARTED: no process matching {getattr(a, "match", "")!r} within --start-grace-s of the watcher start '
                         '(an alert-only watcher never launches; start the job)')
            return 'STUCK'
        if pids and now - self.moved < a.stall_s and not over:
            return 'RUNNING'
        state = 'OVERMEM' if over else 'STALLED' if pids else 'DEAD'
        if over:
            self.act.log(f'OVERMEM {over}')
        self.restarts = [t for t in self.restarts if now - t < 3600]
        if len(self.restarts) >= a.max_restarts:
            self.act.log(f'STUCK {state}: {len(self.restarts)} restarts within 1 h; not restarting (a human looks)')
            return 'STUCK'
        if pids:
            try:
                self.act.diagnose(pids)
            except Exception as e:                        # noqa: BLE001 — R35 (HK-07a): a failed diagnosis never blocks the relaunch
                self.act.log(f'DIAGNOSIS FAILED {type(e).__name__}: {str(e)[:200]}')
            self.act.stop(pids)
        self.act.launch()
        self.restarts.append(now)
        self.moved, self.sig = now, None
        self.first_pid_t, self.base, self.ever_moved, self.mis_logged = None, None, False, False   # R36b: a new instance
        self.act.log(f'{state}: relaunched ({len(self.restarts)} in the last hour)')
        return state


    def miswired(self, now, pids, sig):
        """R36b (WATCH_MISWIRED): a reason string when the job is alive but its --work wiring never showed work, else ''.
        Absent files are reported after early_s(stall_s); existing files (and counters) that never moved since the job
        was first seen, after the full stall_s. R36b fix: the judgement is per job INSTANCE: a relaunch, or a pid set
        that shares no pid with the one first seen, restarts the baseline (before, one movement of the first instance
        disabled MISWIRED for every later one). Called after the --rss-mb check: OVERMEM wins over MISWIRED."""
        a = self.a
        if not pids:                                # R36b H1: the job is gone: whatever appears next is a NEW instance
            self.first_pid_t, self.base, self.ever_moved, self.mis_logged = None, None, False, False
            return ''
        if self.first_pid_t is not None and not set(pids) & self.mis_pids:
            self.first_pid_t, self.ever_moved, self.mis_logged = None, False, False   # another instance: judge it afresh
        if self.first_pid_t is None:
            self.first_pid_t, self.base, self.mis_pids = now, list(sig), set(pids)
        elif sig != self.base:
            self.ever_moved = True
        if self.ever_moved or not a.work:
            self.mis_logged = False
            return ''
        alive_s = now - self.first_pid_t
        files = sig[len(sig) - len(a.work):]
        if all(f is None for f in files) and alive_s >= early_s(a.stall_s):
            return f'--work {len(a.work)} file(s) absent {alive_s:g} s after the job was first seen (pid alive)'
        if alive_s >= a.stall_s:
            return f'--work and --counter never moved in {alive_s:g} s since the job was first seen (pid alive)'
        return ''


def early_s(stall_s):
    """R36b: how long an alive job may run before absent --work files are reported MISWIRED."""
    return min(stall_s / 4.0, 300.0)


class Actions:
    def __init__(self, a):
        self.a = a

    def log(self, msg):
        with open(self.a.log, 'a') as f:
            f.write(f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {msg}\n")

    def pids(self):
        return own_pids(self.a.match)

    def rss(self, pids, ps=None):
        """r34 (INF-H13; GT-B56): MB resident in the process trees of `pids` (`ps -A -o pid=,ppid=,rss=`, injectable)."""
        return tree_rss_mb(pids, ps)

    def diagnose(self, pids, frames=None):
        """R35 (HK-07a): frames via kit/hangkit.leaf_frames ('' when sample hangs, fails or is missing; injectable)."""
        frames = frames or _hangkit().leaf_frames
        lines = []
        for p in pids[:2]:
            lines.append(f'pid {p} leaf frames: ' + (frames(p) or '(sample unavailable)'))
        try:
            d = json.loads(Path(self.a.progress).read_text())
            lines.append('last errors: ' + json.dumps(d.get('last_errors', [])[-3:])[:600])
        except (OSError, ValueError, TypeError):
            pass
        self.log('DIAGNOSIS ' + ' | '.join(lines))

    def targets(self, pids, ps=None, getpgid=None, mypgid=None):
        """R35 (HK-07b): [('pg', pgid) | ('pid', pid)] to signal. --group: a job's group only when the job leads it
        (pgid == pid) and it is not the watcher's own; otherwise its process tree (`ps -A -o pid=,ppid=`, injectable).
        Without --group: the matched pids only."""
        if not self.a.group:
            return [('pid', p) for p in pids]
        getpgid = getpgid or os.getpgid
        mypgid = os.getpgid(0) if mypgid is None else mypgid
        out, tree = [], []
        for p in pids:
            try:
                g = getpgid(p)
            except (ProcessLookupError, PermissionError):
                continue
            if g == p and g != mypgid:
                out.append(('pg', g))
            else:
                tree.append(p)
        if tree:
            out += [('pid', q) for q in tree_pids(tree, ps)]
        return out

    def stop(self, pids):
        tg = self.targets(pids)
        if self.a.group and any(k == 'pid' for k, _ in tg):
            self.log(f'GROUP REFUSED: a job does not lead its own process group; signalling its process tree {[q for k, q in tg if k == "pid"][:12]}')
        for sig in (signal.SIGTERM, signal.SIGKILL):
            for kind, p in tg:
                try:
                    os.killpg(p, sig) if kind == 'pg' else os.kill(p, sig)
                except (ProcessLookupError, PermissionError):
                    pass
            for _ in range(10):
                if not own_pids(self.a.match):
                    return
                time.sleep(1)

    def launch(self):
        cmd = Path(self.a.cmd_file).read_text().strip()
        subprocess.Popen(['/bin/bash', '-c', cmd], start_new_session=True, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def parse(argv):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--match', required=True)
    p.add_argument('--cmd-file', required=True)
    p.add_argument('--progress')
    p.add_argument('--counter', action='append', default=[])
    p.add_argument('--work', action='append', default=[])
    p.add_argument('--done')
    p.add_argument('--done-pattern', help='R36 (timeoutledger M6): a regex; the job is DONE once it matches the tail of '
                   '--done-log (default the first --work file), e.g. "done +END" for the pipeline')
    p.add_argument('--done-log')
    p.add_argument('--stop', action='append', default=[], help='r30 B257: a marker file whose presence means the job '
                   'ended on purpose (final, never relaunched); repeatable')
    p.add_argument('--stall-s', type=float, default=900)
    p.add_argument('--every', type=float, default=60)
    p.add_argument('--max-restarts', type=int, default=4)
    p.add_argument('--start-grace-s', type=float, default=300, help='R34: with --max-restarts 0 (alert only), how long a '
                   'job this watcher has never seen may take to appear before it is reported STUCK NOT STARTED')
    p.add_argument('--group', action='store_true', help='stop the whole process group (the job runs in its own session); '
                   'R35: refused for a job that does not lead its group (its process tree is stopped instead)')
    p.add_argument('--log', help='default: stallwatch.log next to --cmd-file (R34f: a launch without --log died on the usage '
                   'error and the GT-B69 sponsor run went unwatched)')
    p.add_argument('--rss-mb', type=float, default=0, help='r34 (INF-H13): relaunch the job when its process groups hold '
                   'more than this many MB resident (0 = no bound; the pipeline steps use kit/hangkit RSS_BOUND_MB)')
    a = p.parse_args(argv)
    if not a.log:
        a.log = str(Path(a.cmd_file).resolve().parent / 'stallwatch.log')
        # R34 close (2026-11-22, test_quiet_window_r30 QW11 detail): a cmd file inside the repo put the default log in the
        # tracked tree; the default is for a run dir outside it, a watcher of a repo-relative cmd file names its --log
        repo = Path(__file__).resolve().parent.parent.parent
        if Path(a.log).resolve().is_relative_to(repo):
            p.error(f'--log is required when --cmd-file is inside the repo ({a.cmd_file}): the default would write {a.log}')
    if len(a.match) < 8:
        p.error('--match must be specific (>= 8 characters)')
    # r34 (INF-H8, game-theory rft lesson 38): a directory's mtime moves only when entries are added or removed, not when
    # a file inside it grows, so a directory as --work reads a live job as STALLED and relaunches it mid-work
    # R34 close (2026-11-22 09:14): --done is a marker FILE; an existing directory passed as --done (the round-state dir)
    # made the watcher report DONE at its first step, so the job ran unwatched
    if a.done and Path(a.done).is_dir():
        p.error(f'--done must name a marker file, not a directory: {a.done} (e.g. <dir>/job.DONE)')
    dirs = [w for w in a.work if Path(w).is_dir()]
    if dirs:
        p.error(f'--work must name files, not directories: {dirs} (watch the file the job appends to, e.g. events.jsonl)')
    return a


def main(argv):
    a = parse(argv)
    w = Watch(a)
    w.act.log(f'start: match={a.match!r} stall_s={a.stall_s:g} max_restarts={a.max_restarts} rss_mb={a.rss_mb:g}')
    while True:
        try:
            st = w.step()
        except Exception as e:                            # noqa: BLE001 — R35 (HK-07a): the watchdog outlives a failed check
            try:
                w.act.log(f'CHECK FAILED {type(e).__name__}: {str(e)[:200]} (retry in {a.every:g} s)')
            except OSError:
                pass
            time.sleep(a.every)
            continue
        if st in ('DONE', 'STUCK', 'STOPPED'):
            if st == 'STOPPED':
                try:
                    first = Path(w.stopped_by).read_text(errors='replace').strip().splitlines()[:1]
                except OSError:
                    first = []
                w.act.log(f"STOPPED by {w.stopped_by}: {first[0][:300] if first else '(empty marker)'}")
                return 6
            w.act.log(st)
            return 0 if st == 'DONE' else 5
        time.sleep(a.every)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
