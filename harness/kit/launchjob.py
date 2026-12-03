#!/usr/bin/env python3
"""launchjob.py: launch and wait for a long job so that it cannot end, or be waited on, prematurely (rft §0.13 point 6,
child §0.5; R36c, user 2026-12-01: no agentic / non-agentic task may terminate prematurely, in every round).

Every R36 launch fault was a hand-typed launch line: a script not executable (regen 23: 'Permission denied', its marker
waiter then polled forever), a log wired to /dev/null while the script greps its own log (regen 27), a waiter on a
pgrep -f pattern another process carried, and waiters that printed nothing for 30+ minutes (silent check-ins). This
tool makes each of them impossible by construction:

  start SCRIPT [--log FILE] [--first-s 30]
      chmod +x SCRIPT (M17); the log is FILE or <script dir>/<stem>.log, never /dev/null (a script that reads its own
      <stem>.log must write it: M18); launch detached in its own session with stdout+stderr appended to the log; write
      <stem>.pid; wait up to --first-s for the first log line or the process's end; a launch failure ('Permission
      denied', 'command not found', 'No such file', exit 126/127) or an empty log is reported at once (exit 3 / 4).
      Prints one JSON line {pid, log, pidfile, first_line}.
  wait (--pid N | --pidfile F) --log FILE [--every 600] [--max 21600] [--done REGEX]
      the waiter (M17 + M20): waits on the PID (kill -0), never on a pattern; prints a heartbeat line every --every
      seconds (elapsed, log size, the last log line), so a session check-in never meets a silent waiter; bounded by
      --max (exit 4, the job is still running: never an orphan wait); when the PID is gone, prints the log tail and
      exits 0 when --done is found in the log (or no --done given), 5 when it is missing (the job ended without its
      end marker: UNMARKED_END).
Exit: 0 ok · 2 usage · 3 launch failed · 4 no first line / --max reached · 5 ended without its marker
"""
import argparse, json, os, re, signal, stat, subprocess, sys, time
from pathlib import Path

LAUNCH_FAIL = re.compile(r'Permission denied|command not found|No such file or directory|not executable|'
                         r'cannot execute|exec format error', re.I)


def log_for(script, log=None):
    """the job's log path: explicit, else <script dir>/<stem>.log; /dev/null is refused (M18)."""
    p = Path(log) if log else Path(script).with_suffix('.log')
    if str(p) in ('/dev/null', 'nul') or p.name == 'null' and str(p.parent) == '/dev':
        raise SystemExit('launchjob: refused: the log of a long job is never /dev/null (M18)')
    return p


def self_log_conflict(script_text, script, log):
    """a script that reads <stem>.log (tail / grep of its own log) launched with another log: the read sees nothing."""
    own = Path(script).with_suffix('.log').name
    return own in script_text and Path(log).name != own


def _new_lines(log, offset):
    """the non-empty lines appended to the log after byte `offset` (an appended log keeps earlier launches)."""
    try:
        with open(log, 'rb') as f:
            f.seek(offset)
            return [x for x in f.read().decode(errors='replace').splitlines() if x.strip() and not x.startswith('nohup:')]
    except OSError:
        return []


def first_line(log, proc, wait_s, poll=0.2, offset=0):
    """(line, rc): the first non-empty line THIS launch appended (after `offset`), or ('', rc) when the process ended
    first / the wait ran out (R36 regen 30: the previous attempt's failure line was read as this launch's)."""
    t0 = time.time()
    while time.time() - t0 < wait_s:
        lines = _new_lines(log, offset)
        if lines:
            return lines[0].strip(), proc.poll()
        if proc.poll() is not None:
            time.sleep(poll)                  # let the last write land
            lines = _new_lines(log, offset)
            return (lines[0].strip() if lines else ''), proc.poll()
        time.sleep(poll)
    return '', proc.poll()


def start(a):
    script = Path(a.script).resolve()
    if not script.is_file():
        print(json.dumps({'error': f'no such script {script.name}'}))
        return 3
    log = log_for(script, a.log)
    text = script.read_text(errors='replace')
    if self_log_conflict(text, script, log):
        print(json.dumps({'error': f'{script.name} reads {script.with_suffix(".log").name}; launch it with that log (M18)'}))
        return 3
    script.chmod(script.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    log.parent.mkdir(parents=True, exist_ok=True)
    fh = open(log, 'a')
    offset = fh.tell()                        # this launch's lines start here (the log is appended across launches)
    try:
        argv = [str(script)] if text.startswith('#!') else ['/bin/bash', str(script)]   # no shebang: bash (R36 regen 30)
        proc = subprocess.Popen(argv, stdout=fh, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                cwd=str(script.parent), start_new_session=True)
    except OSError as e:                      # not executable / bad interpreter: the regen 23 class, reported at once
        fh.write(f'launchjob: launch failed: {e}\n'); fh.close()
        print(json.dumps({'error': f'launch failed: {type(e).__name__}', 'log': str(log)}))
        return 3
    pidf = script.with_suffix('.pid')
    pidf.write_text(f'{proc.pid}\n')
    line, rc = first_line(log, proc, a.first_s, offset=offset)
    out = {'pid': proc.pid, 'log': str(log), 'pidfile': str(pidf), 'first_line': line[:200], 'exited': rc}
    print(json.dumps(out))
    if LAUNCH_FAIL.search(line) or rc in (126, 127):
        return 3
    if rc not in (None, 0):                   # ended non-zero inside the first-line window (stallwatch usage error,
        return 3                              # exit 2, read as a launch on R36's full run 11: rc 0)
    if not line and rc is None:
        return 4
    if not line and rc not in (None, 0):
        return 3
    return 0


def alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def last_line(log):
    try:
        with open(log, 'rb') as f:
            f.seek(0, 2)
            n = f.tell()
            f.seek(max(0, n - 4096))
            lines = [x for x in f.read().decode(errors='replace').splitlines() if x.strip()]
        return (lines[-1] if lines else '')[:160], n
    except OSError:
        return '', 0


def wait(a, clock=time.time, sleep=time.sleep, is_alive=alive, out=sys.stdout):
    pid = a.pid if a.pid else int(Path(a.pidfile).read_text().split()[0])
    t0 = clock()
    nxt = t0 + a.every
    while is_alive(pid):
        now = clock()
        if now - t0 >= a.max:
            print(f'launchjob wait: --max {a.max} s reached, pid {pid} still running (exit 4; not an orphan wait)', file=out)
            return 4
        if now >= nxt:
            ln, size = last_line(a.log)
            print(f'heartbeat t={int(now - t0)}s pid {pid} alive log={size}B last: {ln}', file=out, flush=True)
            nxt = now + a.every
        sleep(min(a.poll, max(0.01, nxt - clock())))
    try:
        text = Path(a.log).read_text(errors='replace')
    except OSError:
        text = ''
    tail = [x for x in text.splitlines() if x.strip()][-a.tail:]
    print(f'launchjob wait: pid {pid} ended after {int(clock() - t0)}s; log tail:', file=out)
    for x in tail:
        print('  ' + x[:200], file=out)
    if a.done and not re.search(a.done, text):
        print(f'launchjob wait: end marker /{a.done}/ missing (UNMARKED_END, exit 5)', file=out)
        return 5
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest='cmd', required=True)
    s = sp.add_parser('start')
    s.add_argument('script')
    s.add_argument('--log')
    s.add_argument('--first-s', type=float, default=30)
    w = sp.add_parser('wait')
    g = w.add_mutually_exclusive_group(required=True)
    g.add_argument('--pid', type=int)
    g.add_argument('--pidfile')
    w.add_argument('--log', required=True)
    w.add_argument('--every', type=float, default=600)
    w.add_argument('--max', type=float, default=21600)
    w.add_argument('--done')
    w.add_argument('--poll', type=float, default=15)
    w.add_argument('--tail', type=int, default=12)
    a = ap.parse_args(argv)
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    return start(a) if a.cmd == 'start' else wait(a)


if __name__ == '__main__':
    sys.exit(main())
