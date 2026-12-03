#!/usr/bin/env python3
"""test_timeouts_r36c.py: KAT for the R36c premature-termination extension (rft §0.13 point 6, B427; child §0.5,
GT-B177; user 2026-12-01, the objective for every round).

R36 classes met after cycle 4, each with a detector (harness/kit/timeoutledger.py), a mitigation and a case here:
  C1  GATE_FAIL (M21): a '[gate] FAIL g' in a regen log is an event; a LATER log passing g closes it as fixed (ref =
      that log); a later FAIL keeps it OPEN; 'page gates FAILED' with no named gate is gate 'page gates' (regen 27: a decision
      row lacked a resolvable evidence anchor)
  C2  FG_MOVED (M19): a foreground tool call moved to the background at its time limit is an event; a tool CALL quoting
      the phrase is not (the disclosure KAT, 2026-12-01)
  C3  LOG_MISWIRED (M18): a script launched with its output to /dev/null while it reads its own <stem>.log is an event;
      a script that does not read its log, or a launch into its log, is not (regen 27's first launch)
  C4  PUBLISH_STALE (M22): a published copy whose source moved and that missed a sync is a RISK row (the game-theory rft
      refused by the privacy check at every sync since R34)
  C5  merge: an auto-closed gate failure arrives 'fixed' with its ref; an OPEN one is closed by a later passing run; a
      hand triage is never overwritten; problems() accepts the auto-closed row
  C6  launchjob start (M17/M18): makes the script executable, logs to <stem>.log, writes <stem>.pid, reads the first
      line; a launch failure exits 3; /dev/null as a log is refused; a script that reads its own log refuses another log
  C7  launchjob wait (M17/M20): waits on the PID, prints a heartbeat every --every seconds, is bounded by --max (exit 4),
      exits 5 when the end marker is missing and 0 when it is present
  C8  wiring: scan() runs the four detectors; the catalogue holds M18..M22 (source checks)
  C9  no deadlock (R36 regen 30): an OPEN GATE_FAIL is listed as awaiting and does not fail --check (regen runs it
      before its gates); --check --strict (the round close) refuses it
  C6 also: a script without a shebang launches through bash; a relaunch reads only the lines it appended; a job
      that prints a line and exits non-zero inside the window is a failed launch (exit 3)
Offline (temp dirs, a fake clock). Planted defects in copies of timeoutledger.py and launchjob.py are each caught by a
failed named check (a crash is not a catch).
  python3 -I harness/kat/test_timeouts_r36c.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, io, json, os, stat, sys, tempfile, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
TL = ROOT / 'harness/kit/timeoutledger.py'
LJ = ROOT / 'harness/kit/launchjob.py'


def load(path, text=None, tag='real'):
    if text is not None:
        d = Path(tempfile.mkdtemp(prefix='kat-r36c-'))
        q = d / path.name
        q.write_text(text)
        path = q
    spec = importlib.util.spec_from_file_location(f'{path.stem}_{tag}', path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    if hasattr(m, 'ROOT'):
        m.ROOT = ROOT
    return m


R27 = '[gate] FAIL kat registry: rc 4 ...\n[gate] PASS coherence: rc 0\nregen_round: page gates FAILED (fix before)\n'
R28 = '[gate] PASS kat registry: rc 0\n[gate] PASS coherence: rc 0\nregen_round: page gates PASS\n'


def c1(t, j):
    a = t.parse_gate_fail([('r36_regen27.log', R27), ('r36_regen28.log', R28)])
    b = t.parse_gate_fail([('r36_regen27.log', R27)])
    c = t.parse_gate_fail([('r1.log', R27), ('r2.log', R28.replace('PASS kat', 'FAIL kat'))])
    d = t.parse_gate_fail([('r1.log', 'regen_round: page gates FAILED\n')])
    ok = (len(a) == 1 and a[0]['class'] == 'GATE_FAIL' and 'kat registry' in a[0]['task']
          and a[0].get('auto', {}).get('status') == 'fixed' and 'r36_regen28.log' in a[0]['auto']['ref']
          and len(b) == 1 and 'auto' not in b[0] and len(c) == 2 and not any('auto' in x for x in c)
          and len(d) == 1 and 'page gates' in d[0]['task'])
    return ok, (a, len(b), len(c), d)


def c2(t, j):
    res = ('{"type":"user","timestamp":"2026-12-01T13:20:00Z","message":{"content":[{"type":"tool_result","content":'
           '"Command did not complete within its 120s timeout and was moved to the background (ID: bry49pzj3). Output"}]}}')
    call = '{"type":"assistant","message":{"content":[{"type":"tool_use","input":{"command":"echo did not complete within its 120s timeout and was moved to the background"}}]}}'
    a = t.parse_fg_moved(res, 'd685f4a3-xx')
    b = t.parse_fg_moved(call, 'd685f4a3-xx')
    return (len(a) == 1 and a[0]['class'] == 'FG_MOVED' and '120 s' in a[0]['task'] and 'bry49pzj3' in a[0]['task']
            and b == []), (a, b)


def c3(t, j):
    line = ('{"type":"assistant","timestamp":"2026-12-01T13:40:00Z","message":{"content":[{"type":"tool_use","input":'
            '{"command":"cd ~/x && nohup ./r36_regen27.sh > /dev/null 2>&1 & echo PID $!"}}]}}')
    good = line.replace('> /dev/null', '> r36_regen27.log')
    scripts = {'r36_regen27.sh': 'if tail -40 ~/x/r36_regen27.log | grep -q STALE; then :; fi'}
    a = t.parse_log_miswired(line, scripts, 'd685f4a3')
    b = t.parse_log_miswired(line, {'r36_regen27.sh': 'echo hi'}, 'd685f4a3')
    c = t.parse_log_miswired(good, scripts, 'd685f4a3')
    return len(a) == 1 and a[0]['class'] == 'LOG_MISWIRED' and b == [] and c == [], (a, b, c)


def c4(t, j):
    r = t.publish_stale([{'name': 'harness/dero-game-theory-rft.md', 'source_changed': True, 'syncs_since': 3},
                         {'name': 'harness/a.html', 'source_changed': False, 'syncs_since': 3},
                         {'name': 'harness/b.html', 'source_changed': True, 'syncs_since': 0}])
    return (len(r) == 1 and r[0]['kind'] == 'PUBLISH_STALE' and r[0]['level'] == 'RISK'
            and 'dero-game-theory-rft.md' in r[0]['step']), r


def c5(t, j):
    e = t.parse_gate_fail([('r1.log', R27), ('r2.log', R28)])[0]
    led = t.merge({}, [e], [], '2026-12-01T14:00:00')
    row = led['events'][e['key']]
    open_ = t.parse_gate_fail([('r1.log', R27)])[0]
    led2 = t.merge({}, [open_], [], 'n')
    st_open = led2['events'][open_['key']]['status']
    t.merge(led2, [e], [], 'n2')
    st_closed = led2['events'][e['key']]['status']
    led3 = t.merge({}, [open_], [], 'n')
    t.triage(led3, open_['key'], 'mitigated', mitigation=('M21',), note='hand')
    t.merge(led3, [e], [], 'n2')
    return (row['status'] == 'fixed' and 'r2.log' in row['triage']['ref'] and st_open == 'OPEN' and st_closed == 'fixed'
            and led3['events'][e['key']]['triage']['note'] == 'hand' and t.problems(led) == []), (row, st_open, st_closed)


def _script(d, name, body, shebang=True):
    p = d / name
    p.write_text(('#!/bin/bash\n' if shebang else '') + body + '\n')
    p.chmod(0o644)
    return p


def c6(t, j):
    d = Path(tempfile.mkdtemp(prefix='kat-r36c-lj-'))
    ok_s = _script(d, 'job_ok.sh', 'echo hello-first\nsleep 0.2\necho END')
    buf = io.StringIO()
    old = sys.stdout
    sys.stdout = buf
    try:
        rc_ok = j.main(['start', str(ok_s), '--first-s', '10'])
        bad = _script(d, 'job_bad.sh', 'exec /nonexistent/binary-r36c')
        rc_bad = j.main(['start', str(bad), '--first-s', '10'])
        selfr = _script(d, 'job_self.sh', 'touch job_self.log; tail -n 0 job_self.log; echo self-ok')
        rc_self = j.main(['start', str(selfr), '--log', str(d / 'other.log')])
        nosh = _script(d, 'job_nosh.sh', 'echo no-shebang-first', shebang=False)   # regen scripts carry no #! line
        rc_nosh = j.main(['start', str(nosh), '--first-s', '10'])
        rel = _script(d, 'job_rel.sh', 'echo relaunch-first')                       # an appended log keeps a failure
        (d / 'job_rel.log').write_text('launchjob: launch failed: [Errno 8] Exec format error\n')
        rc_rel = j.main(['start', str(rel), '--first-s', '10'])
        usage = _script(d, 'job_usage.sh', 'echo "usage: tool [-h] --cmd-file F"; exit 2')   # prints, then exits 2
        rc_usage = j.main(['start', str(usage), '--first-s', '10'])
        pdn = _script(d, 'job_pdn.sh', 'echo "bash: ./child.sh: Permission denied"; sleep 3')   # alive, but failed
        rc_pdn = j.main(['start', str(pdn), '--first-s', '10'])
    finally:
        sys.stdout = old
    outs = [json.loads(x) for x in buf.getvalue().splitlines() if x.startswith('{')]
    try:
        j.main(['start', str(ok_s), '--log', '/dev/null'])
        devnull = False
    except SystemExit:
        devnull = True
    ok = (rc_ok == 0 and outs[0]['first_line'] == 'hello-first' and os.access(ok_s, os.X_OK)
          and (d / 'job_ok.pid').read_text().strip() == str(outs[0]['pid']) and outs[0]['log'].endswith('job_ok.log')
          and rc_bad == 3 and rc_self == 3 and devnull and rc_nosh == 0
          and any(o.get('first_line') == 'no-shebang-first' for o in outs)
          and rc_rel == 0 and any(o.get('first_line') == 'relaunch-first' for o in outs) and rc_usage == 3 and rc_pdn == 3)
    return ok, (rc_ok, rc_bad, rc_self, devnull, outs[:1])


class _A:
    def __init__(self, **k):
        self.__dict__.update(dict(pid=4242, pidfile=None, log='/nonexistent', every=600, max=21600, done=None, poll=15,
                                  tail=3), **k)


def c7(t, j):
    d = Path(tempfile.mkdtemp(prefix='kat-r36c-w-'))
    log = d / 'x.log'
    log.write_text('step 1\nstep 2\nRECHECK_DONE\n')
    def run(alive_for, **k):
        clock = [0.0]
        n = [0]
        def is_alive(pid):
            n[0] += 1
            return clock[0] < alive_for
        def sleep(s):
            clock[0] += s
        out = io.StringIO()
        rc = j.wait(_A(log=str(log), **k), clock=lambda: clock[0], sleep=sleep, is_alive=is_alive, out=out)
        return rc, out.getvalue()
    rc0, o0 = run(1900, every=600, poll=15, done='RECHECK_DONE')
    rc4, o4 = run(10 ** 9, every=600, poll=15, max=3000)
    rc5, o5 = run(10, done='NEVER_THERE')
    beats = [x for x in o0.splitlines() if x.startswith('heartbeat ')]
    return (rc0 == 0 and len(beats) == 3 and 'RECHECK_DONE' in beats[-1] and rc4 == 4 and '--max 3000' in o4
            and rc5 == 5 and 'UNMARKED_END' in o5), (rc0, len(beats), rc4, rc5)


def c8(t, j):
    src = Path(t.__file__).read_text()
    i = src.find('def scan(')
    k = src.find('\ndef ', i + 1)                  # R36 B436: the whole scan() body, not a fixed 4000-char window
    body = src[i:k if k > 0 else len(src)]
    return (all(x in body for x in ('parse_gate_fail(', 'parse_fg_moved(t,', 'parse_log_miswired(t,', 'publish_stale('))
            and all(f'M{n}' in t.MITIGATIONS for n in range(18, 23))
            and {'GATE_FAIL', 'FG_MOVED', 'LOG_MISWIRED'} <= set(t.CLASSES) and 'PUBLISH_STALE' in t.RISK_KINDS), None


def c9(t, j):
    open_ = t.parse_gate_fail([('r1.log', R27)])[0]
    led = t.merge({}, [open_], [], 'n')
    return (t.problems(led) == [] and len(t.problems(led, strict=True)) == 1 and len(t.awaiting(led)) == 1
            and 'awaiting a passing run' in t.awaiting(led)[0]), (t.problems(led), t.problems(led, strict=True))


CHECKS = [('C1', 'gate failures tracked and closed by evidence', c1), ('C2', 'foreground moved to background', c2),
          ('C3', 'log wired to /dev/null', c3), ('C4', 'stale published copy', c4), ('C5', 'merge of auto-closed rows', c5),
          ('C6', 'launchjob start', c6), ('C7', 'launchjob wait', c7), ('C8', 'wiring', c8),
          ('C9', 'no deadlock: an open gate failure does not stop the run that can close it', c9)]


def kats(t, j):
    out = []
    for cid, name, fn in CHECKS:
        try:
            ok, d = fn(t, j)
            out.append((cid, name, 'ok' if ok else 'FAIL', d))
        except Exception as e:                  # recorded; a crash is never a catch
            out.append((cid, name, 'CRASH', f'{type(e).__name__}: {e}'))
    return out


MUTANTS = [
    (TL, "            if later and later[-1][1] == 'PASS':", "            if later:", 'C1/C5: a later FAIL closes the failure'),
    (TL, "        if 'page gates FAILED' in text and not any(v == 'FAIL' for v in st.values()):", "        if False:",
     'C1: an unnamed page-gate failure is lost'),
    (TL, "        if 'did not complete within' not in line or ('\"tool_result\"' not in line and 'toolUseResult' not in line):",
     "        if 'did not complete within' not in line:", 'C2: a tool call quoting the phrase counts'),
    (TL, "            if body and nm[:-3] + '.log' in body:", "            if body:", 'C3: any /dev/null launch flagged'),
    (TL, "        if r.get('source_changed') and r.get('syncs_since', 0) >= 1:", "        if r.get('syncs_since', 0) >= 1:",
     'C4: an unchanged source flagged stale'),
    (TL, "            if e.get('auto') and r['status'] == 'OPEN':", "            if e.get('auto'):", 'C5: a hand triage overwritten'),
    (TL, "                E[e['key']]['status'] = a['status']\n", "", 'C5: the auto-close dropped on arrival'),
    (TL, "        events += parse_fg_moved(t, Path(f).stem)                            # R36c FG_MOVED (M19)\n", "",
     'C8: FG_MOVED not scanned'),
    (TL, "        events += parse_log_miswired(t, scripts, Path(f).stem)               # R36c LOG_MISWIRED (M18)\n", "",
     'C8: LOG_MISWIRED not scanned (past the old 4000-char window)'),
    (LJ, "    script.chmod(script.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)\n", "",
     'C6: the script is not made executable'),
    (LJ, "    if LAUNCH_FAIL.search(line) or rc in (126, 127):\n        return 3", "    if False:\n        return 3",
     'C6: a launch failure reads ok'),
    (LJ, "    if self_log_conflict(text, script, log):", "    if False:", 'C6: a self-reading script launched into another log'),
    (LJ, "    if str(p) in ('/dev/null', 'nul') or p.name == 'null' and str(p.parent) == '/dev':", "    if False:",
     'C6: /dev/null accepted as the log'),
    (LJ, "        if now >= nxt:", "        if False:", 'C7: no heartbeat'),
    (LJ, "    if rc not in (None, 0):                   # ended non-zero", "    if False:                   # ended non-zero",
     'C6: a job that prints a line and exits non-zero reads as launched'),
    (TL, "        if r['status'] == 'OPEN' and r['class'] == 'GATE_FAIL' and not strict:\n            continue\n", "",
     'C9: an open gate failure blocks the regen that can close it'),
    (TL, "        if r['status'] == 'OPEN' and r['class'] == 'GATE_FAIL' and not strict:", "        if r['status'] == 'OPEN' and r['class'] == 'GATE_FAIL':",
     'C9: the round close lets an open gate failure through'),
    (LJ, "    line, rc = first_line(log, proc, a.first_s, offset=offset)", "    line, rc = first_line(log, proc, a.first_s)",
     'C6: a relaunch reads the previous attempt\'s failure line'),
    (LJ, "        argv = [str(script)] if text.startswith('#!') else ['/bin/bash', str(script)]",
     "        argv = [str(script)]", 'C6: a script without a shebang fails to launch'),
    (LJ, "        if now - t0 >= a.max:", "        if False and now - t0 >= a.max:", 'C7: the waiter is unbounded'),
    (LJ, "    if a.done and not re.search(a.done, text):", "    if False:", 'C7: a missing end marker reads ok'),
]


def main():
    res = kats(load(TL), load(LJ))
    for cid, name, st, d in res:
        print(f"{st:5} {cid} {name} {'' if st == 'ok' else str(d)[:300]}")
    caught = 0
    for n, (path, a, b, why) in enumerate(MUTANTS):
        src = path.read_text()
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        named = set(why.split(':')[0].split('/'))
        mt = load(path, src.replace(a, b), f'm{n}')
        r = kats(mt, load(LJ)) if path == TL else kats(load(TL), mt)
        failed = {cid for cid, _, st, _ in r if st == 'FAIL'}
        hit = bool(named & failed)
        caught += hit
        print(f"  {'caught  ' if hit else 'SURVIVED'} {why}")
    good = all(st == 'ok' for _, _, st, _ in res) and caught == len(MUTANTS)
    print(f'r36c timeouts KATs: {sum(st == "ok" for _, _, st, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
