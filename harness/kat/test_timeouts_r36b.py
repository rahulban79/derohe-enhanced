#!/usr/bin/env python3
"""test_timeouts_r36b.py — KAT: the premature-termination classes found in R36 (user, standing every round: "no
agentic/non-agentic tasks/job should terminate prematurely"; parent rft §0.13, child rft §0.5), each with its detector
(harness/kit/stallwatch.py, harness/kit/timeoutledger.py), its mitigation (M12..M16) and planted defects.
R36b fix cycle (adversarial verifier): the SELF_MATCH premise was refuted on this host (macOS pgrep/pkill exclude the
caller and all its ancestors, /usr/share/man/man1/pgrep.1 -a), so the lint is CROSS_MATCH (+ SELF_MATCH only with -a);
SILENT_LONG parses hour forms and ages out; stallwatch checks OVERMEM before MISWIRED and judges MISWIRED per instance.

  B1  WATCH_MISWIRED early: pid alive, every --work file absent -> RUNNING before min(stall_s/4, 300 s), MISWIRED at it,
      logged once, never stopped or relaunched; the file appearing and growing clears it to RUNNING
  B2  WATCH_MISWIRED never-grew: an existing --work file that never moves while the pid lives -> MISWIRED at stall_s (no
      relaunch); a job whose file moved once and then froze is still STALLED (relaunched); no --work = old behaviour
  B3  early_s(stall_s) = min(stall_s / 4, 300)
  B4  the MISWIRED line stallwatch really writes (Actions.log) is booked by parse_stallwatch as a WATCH_MISWIRED event
  B5  waiter lint, Bash-tool commands (argv visible), macOS semantics: a plain waiter / pkill matching only its own
      shell is CLEAN (an ancestor); CROSS_MATCH for `pgrep -f X | while read` (forked sibling), a backgrounded subshell
      beside the waiter, a backgrounded stallwatch --match X, a `bash -c` wrapper; the backgrounded job itself
      (`nohup python3 job.py &`) and a waiter inside the only background job are clean; SELF_MATCH only with -a;
      -v, no -f, [x]yz, one-shot pgrep, a `| wc -l` pipe, 'for' inside an echo are clean; an option value (-u NAME) and a
      pkill signal (-HUP) are not read as the pattern; a line continuation is joined
  B6  waiter lint, scripts (argv = `bash NAME`): the verifier's B6 cases are clean (the job launch on the same line, a
      `bash -c` waiter, the script's own name: all the waiter itself or its ancestors); a backgrounded subshell beside a
      waiter whose pattern matches the script NAME, a backgrounded stallwatch --match, and -a with the own name are
      flagged; script_risks rows are RISK with kind CROSS_MATCH naming only the file
  B7  transcript waiters: cross-COMMAND CROSS_MATCH against a background waiter still alive (its end read through the
      tool_result backgroundTaskId and the verdict notification), a Monitor, and a parallel call in the same message; no
      event once the other ended, for a non-watcher (the job), or past CROSS_ALIVE_S without an end; intra-command
      CROSS_MATCH and -a SELF_MATCH; one key per pattern (repeats are sightings); a command quoting this tool is ignored
  B8  AGENT_ERROR: a workflow notification with agents_error > 0, agents_empty_result > 0 or null results -> AGENT_ABORT
      naming the run id; all-zero -> nothing; a copy quoted (escaped twice) inside tool output -> nothing; a workflow line
      that mentions timeoutledger is still read
  B9  SILENT_LONG: check-ins in 'Nm', 'Nh Nm' and 'Nh' forms (dur_s); one RISK row per task without a verdict, longest
      silence kept; a verdict (completed / failed / killed, TaskStop, or one in ANOTHER transcript via ended=) removes it;
      no check-in for max(2 x running, 24 h) -> AGED (not a --check failure; `now` can age it); merge clears a row once
      its verdict arrives; problems() and markdown() handle rows without a limit
  B10 catalogue: M12..M16 exist and M16 / M12 describe the cross-match; CLASSES / RISK_KINDS hold CROSS_MATCH; a triage
      naming M16 is accepted
  B11 scrub: a wallet address -> <wallet>, a 64-hex id -> its 12-hex prefix, a home path -> ~
  B12 scan wiring over a fixture tree (round_state script, stallwatch log, two session transcripts): all classes arrive;
      a verdict in the second transcript ends the first transcript's SILENT_LONG; an hour-form check-in is read
  B13 CLI: timeoutledger --lint-waiters exits 1 on a cross-matching script and 0 on a clean one; both tools answer
      --help; the docstrings name the classes and the man-page basis
  B14 stallwatch OVERMEM before MISWIRED: rss over --rss-mb with --work absent -> OVERMEM (stop + relaunch) up to the
      restart cap, then STUCK; never MISWIRED
  B15 stallwatch MISWIRED per instance: after a STALLED relaunch (same pid reused) the new instance that writes nothing is
      MISWIRED, not relaunched again; a job whose pid set changes without a relaunch is judged afresh
R36b cycle 2 (verifier F1-timeouts-verify open list + the ORPHAN_WAIT class, real case 2026-11-30 ~22:20):
  B5/B6 (extended) a backgrounded `( one simple external command ) &` is exec'd (bounded probe, both bash versions:
      ps shows 'sleep 3', pgrep -f rc=1): its argv is its own, so it is judged like a plain job / watcher; `( a; b ) &`
      and a builtin-only `( read x ) &` keep the shell argv (CROSS_MATCH); -L is a flag (pgrep.1 SYNOPSIS), so in
      `-fL PAT` / `-afL PAT` the pattern is PAT
  B7 (extended) a parallel call in the same message cross-matches only when it lives on (backgrounded or a loop /
      watcher at a command position): a finite foreground git commit naming the pattern (even with 'while' inside its
      quoted message) or a '<nohup job> & sleep 20; ls' launcher gives no event
  B12 (extended) scan wires ORPHAN_WAIT (script + agentic rows) and GONE at start (a launch-failure job log)
  B16 B12 in a FRESH interpreter (a subprocess that has imported nothing): the tool copy under test must complete B12
      and pass it; the tool loads hangkit by path from its (pinned) ROOT. The property is 'B12 does not depend on what
      the parent process imported', so a raise inside that fresh process is this property failing (as in B9)
  B17 ORPHAN_WAIT: the real waiter shape (until grep -q MARKER LOG; do sleep 30; done) is flagged; the real fix (while
      kill -0 PID; ...; done; grep -q MARKER) and a `|| ! kill -0`, $SECONDS, `timeout N bash -c` bound are clean; a
      `bash -c` body and [ -f X ] markers are flagged; a loop without sleep, a pgrep waiter, a quoted echo are not;
      script_risks rows name only the file; transcript rows: background Bash / persistent Monitor RISK while alive, PAST
      once stopped or past CROSS_ALIVE_S; foreground Bash and a Monitor with timeout_ms bounded (no row); CLI exit 1
  B18 GONE at start: a job log whose whole content is 'nice: ./SCRIPT: Permission denied' / 'command not found' (a
      'nohup:' note aside) -> GONE naming only the log file; a failure line followed by real output, a recent empty
      log and stallwatch's own empty stdout -> nothing; an empty log past LAUNCH_EMPTY_S -> GONE; a background task
      failing with exit code 126 / 127 -> GONE; exit 1 -> nothing; M17 is the mitigation
R36b H1 (verifier G1-timeouts-verify open list; work/H1-timeouts/):
  B5 (extended) `( ( cmd ) ) &` is exec'd (probe_nested.out, both bash versions), `( ( a; b ) ) &` and `(( n )) &` are
      not; `( X=1 read x ) &` keeps the shell argv (assignment prefix stripped before the builtin test)
  B17 (extended) markers: grep -E -q / -s -q / --quiet / --silent / >/dev/null, test -f, a body 'grep -q M && break';
      a double-quoted bash -c body; non-liveness: sleep $((..)), 'echo wait', an in-body 'timeout N cmd'; each liveness
      form alone (ps -p, wait, $SECONDS, deadline, (( > )), -gt, pidwait, kill -0); a Monitor without timeout_ms is
      bounded (schema default 300 s, cap 30 min); a later `now` ages every waiter (ref = max)
  B18 (extended) nohup's own 'nohup: ./x.sh: Permission denied' / 'No such file or directory' -> GONE; a note-only log
      -> nothing; 'cannot execute'; 2- and 3-line failure logs GONE, 4 lines not; an empty log at exactly 300 s not
  B19 _long_lived: a foreground tail -f / stallwatch lives on; the same words in a quoted message do not; a loop in a
      bash -c body does
  B20 stallwatch: a job gone and restarted by hand (alert-only, pid reused) is a NEW instance (MISWIRED, not STUCK);
      --counter values are not --work files; MISWIRED at exactly stall_s; a forked child keeps the instance (STALLED)
  The 'mis_logged not cleared on movement' stallwatch mutant is EQUIVALENT (mis_logged is read only while ever_moved is
  False, and every True->False transition of ever_moved resets mis_logged); differential evidence: work/H1-timeouts/
  equiv_mislogged.out (4000 random traces x 40 steps, 0 distinguishing). It is not planted.
  I1 (R36 cycle 4, H1-timeouts-verify open list): B20 a MISWIRED instance that goes away and comes back by hand still
      mis-wired is logged AGAIN (2 MISWIRED lines; OWN35 / OWN30); B18 'nohup: appending output' and 'nohup: redirecting
      stderr' before a failure -> GONE, one failure line + real output -> nothing (OWN2 / OWN36); B5 `( exec read x ) &`
      is exec'd (probe_exec.out: argv '/bin/sh /usr/bin/read x', so the cycle-3 'strip exec, then the builtin test' was
      a false CROSS_MATCH, fixed), a bare `( exec ) &` and `( <f read x ) &` keep the shell argv (OWN19 / OWN20);
      B21 the attribution: a mutant counts only when a check its label NAMES ('B10/B18: ...') fails by assertion.
Planted defects are applied to a COPY of the tool (a temp file); each anchor occurs exactly once in its module. A planted
defect counts as caught only when a check its label NAMES FAILS ITS ASSERTION (returns not-ok); a check that merely
raises is reported as 'raised' and does not count (an incidental crash is not evidence the property is held).
  python3 -I harness/kat/test_timeouts_r36b.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, json, re, subprocess, sys, tempfile, types, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = {'tl': ROOT / 'harness/kit/timeoutledger.py', 'sw': ROOT / 'harness/kit/stallwatch.py',
       'kat': Path(__file__).resolve()}   # I1: planted runner defects (B21) go into a copy of THIS file


def load(path):
    spec = importlib.util.spec_from_file_location(f'r36b_{uuid.uuid4().hex[:6]}', path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    if hasattr(m, 'ROOT'):
        m.ROOT = ROOT                     # R36b cycle 2: a temp copy resolves the repo (hangkit, budgets) from the real ROOT
    return m


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class Act:
    def __init__(self, pids=(7,), rss_mb=None):
        self.p, self.calls, self.logs = list(pids), [], []
        if rss_mb is not None:
            self.rss = lambda pids: rss_mb          # noqa: E731

    def pids(self):
        return self.p

    def log(self, msg):
        self.logs.append(msg)

    def diagnose(self, pids):
        self.calls.append('diagnose')

    def stop(self, pids):
        self.calls.append('stop')

    def launch(self):
        self.calls.append('launch')


def ns(d, **kw):
    a = types.SimpleNamespace(progress=None, counter=[], work=[str(Path(d) / 'events.jsonl')], done=None, stop=[],
                              stall_s=1200, max_restarts=4, rss_mb=0, match='zz-job-xyz', group=False, done_pattern=None)
    a.__dict__.update(kw)
    return a


# ---------------------------------------------------------------- fixtures (JSON-escaped like a session transcript)
def wf_note(err=0, empty=0, result='[{\\"ok\\":1}]', run='wf_ab12cd34-5e6', extra=''):
    return ('{"type":"user","timestamp":"2026-11-30T10:00:00.000Z","message":{"role":"user","content":"<task-notification>'
            '\\n<task-id>w1x2y3z4a</task-id>\\n<status>completed</status>\\n<summary>Dynamic workflow \\"R36 test flow\\" '
            f'completed</summary>\\n<result>{result}</result>\\n<diagnostics>resumeFromRunId: \'{run}\'{extra}</diagnostics>'
            '\\n<failures>pipeline[2] failed: Auto mode is unavailable. Nobody interrupted it</failures>\\n<usage>'
            f'<agent_count>3</agent_count><agents_done>2</agents_done><agents_error>{err}</agents_error>'
            f'<agents_empty_result>{empty}</agents_empty_result></usage>\\n</task-notification>"}}}}')


def checkin(tid, label, run, quiet, ts='2026-11-30T11:00:00'):
    """a real-format check-in (task-id, tool-use-id, output-file, summary); run / quiet as printed: '45m', '1h 5m', '2h'."""
    return ('{"type":"queue-operation","operation":"enqueue","timestamp":"' + ts + '.000Z","content":"<task-notification>'
            f'\\n<task-id>{tid}</task-id>\\n<tool-use-id>toolu_01X{tid}</tool-use-id>\\n<output-file>/private/tmp/x/'
            f'{tid}.output</output-file>\\n<summary>Background command \\"{label}\\" is still running after {run}, with no '
            f'new output for {quiet}</summary>\\n</task-notification>\\nThis is a check-in"}}')


def ended(tid, status='completed', ts='2026-11-30T11:30:00'):
    return ('{"type":"queue-operation","timestamp":"' + ts + '.000Z","content":"<task-notification>\\n<task-id>' + tid
            + '</task-id>\\n<status>' + status + '</status>\\n<summary>Background command \\"x\\" completed (exit code 0)'
            '</summary>\\n</task-notification>"}')


def tool_use(cmd, tid='toolu_01AAAABBBB', name='Bash', ts='2026-11-30T12:00:00', bg=False, msg=None, extra=None):
    inp = dict({'command': cmd}, **(extra or {}))
    if bg:
        inp['run_in_background'] = True
    return json.dumps({'type': 'assistant', 'timestamp': ts + '.000Z', 'message': {
        'id': msg or f'msg_{tid}', 'role': 'assistant', 'content': [{'type': 'tool_use', 'id': tid, 'name': name, 'input': inp}]}},
        separators=(',', ':'))                       # compact, as a session transcript is written


def bg_result(tid, task, monitor=False):
    r = {'taskId': task, 'persistent': True} if monitor else {'stdout': '', 'backgroundTaskId': task}
    return json.dumps({'type': 'user', 'message': {'role': 'user', 'content': [{'type': 'tool_result', 'tool_use_id': tid,
                       'content': 'Command running in background'}]}, 'toolUseResult': r}, separators=(',', ':'))


# ---------------------------------------------------------------- checks: each returns (name, ok, detail)
def b1(T, S):
    with tempfile.TemporaryDirectory() as d:
        a, c, act = ns(d, stall_s=1200), Clock(), Act()
        w = S.Watch(a, c, act)
        s1 = w.step()
        c.t += 299
        s2 = w.step()
        c.t += 1
        s3 = w.step()
        c.t += 60
        s4 = w.step()
        nlog = sum(1 for x in act.logs if x.startswith('MISWIRED'))
        Path(a.work[0]).write_text('{"n":1}\n')
        c.t += 60
        s5 = w.step()
    ok = (s1, s2, s3, s4, s5) == ('RUNNING', 'RUNNING', 'MISWIRED', 'MISWIRED', 'RUNNING') and nlog == 1 and not act.calls
    return 'B1 MISWIRED early on absent --work, logged once, no relaunch', ok, (s1, s2, s3, s4, s5, nlog, act.calls)


def b2(T, S):
    with tempfile.TemporaryDirectory() as d:
        a, c, act = ns(d, stall_s=600), Clock(), Act()
        Path(a.work[0]).write_text('x\n')
        w = S.Watch(a, c, act)
        r = [w.step()]
        c.t += 300
        r.append(w.step())
        c.t += 301
        r.append(w.step())
        a2, c2, act2 = ns(d, stall_s=600, work=[str(Path(d) / 'b.log')]), Clock(), Act()
        Path(a2.work[0]).write_text('x\n')
        w2 = S.Watch(a2, c2, act2)
        q = [w2.step()]
        c2.t += 5
        Path(a2.work[0]).write_text('x\ny\n')
        q.append(w2.step())
        c2.t += 601
        q.append(w2.step())
        a3, c3, act3 = ns(d, stall_s=600, work=[]), Clock(), Act()
        w3 = S.Watch(a3, c3, act3)
        e = [w3.step()]
        c3.t += 601
        e.append(w3.step())
    ok = (r == ['RUNNING', 'RUNNING', 'MISWIRED'] and not act.calls and q == ['RUNNING', 'RUNNING', 'STALLED']
          and act2.calls == ['diagnose', 'stop', 'launch'] and e == ['RUNNING', 'STALLED'])
    return 'B2 never-grew -> MISWIRED; moved-then-froze -> STALLED; no --work unchanged', ok, (r, q, e, act.calls, act2.calls)


def b3(T, S):
    got = (S.early_s(3600), S.early_s(400), S.early_s(1200))
    return 'B3 early_s = min(stall_s/4, 300)', got == (300.0, 100.0, 300.0), got


def b4(T, S):
    with tempfile.TemporaryDirectory() as d:
        a = ns(d, stall_s=400, log=str(Path(d) / 'stallwatch.log'))
        real = S.Actions(a)
        Path(a.log).write_text("2026-11-30T00:00:00Z start: match='j1_fetch.py --ext' stall_s=400\n")

        class A2(Act):
            def log(self, msg):
                real.log(msg)
        c = Clock()
        w = S.Watch(a, c, A2())
        w.step()
        c.t += 100
        st = w.step()
        evs = T.parse_stallwatch(Path(a.log).read_text(), 'stallwatch:x', '')
    ok = st == 'MISWIRED' and [e['class'] for e in evs] == ['WATCH_MISWIRED'] and 'j1_fetch.py' in evs[0]['task']
    return 'B4 stallwatch MISWIRED line -> WATCH_MISWIRED event', ok, (st, evs)


B5_CASES = {
    'while pgrep -f fetch_r36 >/dev/null; do sleep 5; done': [],                       # own shell = an ancestor
    "until ! pgrep -f 'j1 fetch'; do sleep 5; done; echo ok": [],
    "pkill -f 'stallwatch.py --match zz'": [],
    'pgrep -f gt_cycle.py | while read p; do echo $p; done': [('CROSS_MATCH', 'pgrep', 'gt_cycle.py')],
    '( sleep 600; echo x ) & while pgrep -f job_q.py; do sleep 5; done': [('CROSS_MATCH', 'pgrep', 'job_q.py')],
    'nohup python3 job_q.py > o.log 2>&1 & while pgrep -f job_q.py; do sleep 5; done': [],
    'nohup python3 harness/kit/stallwatch.py --match job_q.py --cmd-file c & while pgrep -f job_q.py; do sleep 5; done':
        [('CROSS_MATCH', 'pgrep', 'job_q.py')],
    "nohup bash -c 'python3 job_q.py; sleep 60' & pkill -f job_q.py": [('CROSS_MATCH', 'pkill', 'job_q.py')],
    '(while pgrep -f q_one; do sleep 1; done) & wait': [],                             # the waiter IS the background job
    '(while pgrep -f q_two; do sleep 1; done) & (sleep 99) & wait': [],                # (sleep 99) exec'd: argv 'sleep 99'
    '(while pgrep -f q_tri; do sleep 1; done) & (sleep 99; true) & wait': [('CROSS_MATCH', 'pgrep', 'q_tri')],
    '( sleep 600 ) > o.log 2>&1 & while pgrep -f job_q2.py; do sleep 5; done': [],
    '( read x ) & while pgrep -f job_rd; do sleep 5; done': [('CROSS_MATCH', 'pgrep', 'job_rd')],   # builtin: no exec
    '( nohup python3 stallwatch.py --match job_q3 ) & while pgrep -f job_q3; do sleep 5; done':
        [('CROSS_MATCH', 'pgrep', 'job_q3')],                                          # exec'd, but a watcher: its own argv
    '( ( sleep 99 ) ) & while pgrep -f job_n1; do sleep 5; done': [],                 # H1 probe_nested.out: exec'd, own argv
    '( ( sleep 99; true ) ) & while pgrep -f job_n2; do sleep 5; done': [('CROSS_MATCH', 'pgrep', 'job_n2')],  # a list: kept
    '(( n )) & while pgrep -f job_ar; do sleep 5; done': [('CROSS_MATCH', 'pgrep', 'job_ar')],  # '((': arithmetic, forked
    '( X=1 read x ) & while pgrep -f job_xr; do sleep 5; done': [('CROSS_MATCH', 'pgrep', 'job_xr')],  # verifier probe_v
    # I1 (R36 cycle 4): bounded probe work/I1-render-timeouts/probe_exec.out (bash 3.2.57 and 5.2.15)
    '( exec sleep 99 ) & while pgrep -f job_ex; do sleep 5; done': [],                    # argv 'sleep 99'
    '( exec read -t 3 x ) & while pgrep -f job_exr; do sleep 5; done': [],                # argv '/bin/sh /usr/bin/read ..'
    '( exec ) & while pgrep -f job_ex0; do sleep 5; done': [('CROSS_MATCH', 'pgrep', 'job_ex0')],   # no command: the shell
    '( <in_q read -t 3 x ) & while pgrep -f job_rr; do sleep 5; done': [('CROSS_MATCH', 'pgrep', 'job_rr')],  # builtin kept
    'while pgrep -afL zz_lq; do sleep 1; done': [('SELF_MATCH', 'pgrep', 'zz_lq')],    # -L is a flag, not a value option
    'pgrep -fL zz_lp | while read p; do echo $p; done': [('CROSS_MATCH', 'pgrep', 'zz_lp')],
    'while pgrep -f job_q.py; do sleep 5; done; nohup python3 stallwatch.py --match job_q.py &': [],   # launched after
    "pkill -f 'stallwatch.py --match zz'; nohup python3 stallwatch.py --match zz --cmd-file c &": [],
    "nohup bash -c 'while true; do sleep 9; done' & pkill -f 'while true'": [],        # the kill targets a loop by intent
    'while pgrep -af r36w; do sleep 1; done': [('SELF_MATCH', 'pgrep', 'r36w')],
    'pkill -HUP -af zzq_sig': [('SELF_MATCH', 'pkill', 'zzq_sig')],
    'while pgrep -avf zz_inv; do sleep 1; done': [],
    'for i in 1 2; do pgrep -f zz_two | wc -l; sleep 1; done': [],
    "while pgrep -af '[f]etch_r36'; do sleep 5; done": [],
    'pgrep -afl oneshot_q; echo listed': [],
    'while pgrep -ax derod; do sleep 5; done': [],
    'while pgrep -a derod_q; do sleep 5; done': [],                                    # no -f: process names only
    'echo "waiting for x"; pgrep -af x_job_q': [],
    'while pgrep -u rbx -af zzq; do sleep 1; done': [('SELF_MATCH', 'pgrep', 'zzq')],
    'while pgrep -af \\\n  r36_cont; do sleep 1; done': [('SELF_MATCH', 'pgrep', 'r36_cont')],
}


def b5(T, S):
    got = {k: [(f['kind'], f['tool'], f['pattern']) for f in T.waiter_lint(k, argv_visible=True)] for k in B5_CASES}
    bad = {k: v for k, v in got.items() if v != B5_CASES[k]}
    return 'B5 lint (Bash-tool): cross-match, -a self-match, ancestors clean', not bad, bad


def b6(T, S):
    L = lambda s, n='wait.sh': [(f['kind'], f['pattern']) for f in T.waiter_lint(s, argv_visible=False, name=n)]  # noqa: E731
    g6 = (L('#!/bin/bash\nwhile pgrep -f job_q.py; do sleep 5; done\n'),
          L('nohup python3 job_q.py & while pgrep -f job_q.py; do sleep 5; done\n'),
          L('nohup python3 job_q.py \\\n  --x & while pgrep -f job_q.py; do sleep 5; done\n'),
          L("bash -c 'while pgrep -f zz_loop; do sleep 1; done'\n"),
          L('while pgrep -f r36_waitq; do sleep 5; done\n', 'r36_waitq.sh'),
          L('( sleep 999 ) &\nwhile pgrep -f r36_waitq; do sleep 5; done\n', 'r36_waitq.sh'),
          L('( sleep 999; true ) &\nwhile pgrep -f r36_waitq; do sleep 5; done\n', 'r36_waitq.sh'),
          L('( sleep 999 ) &\nwhile pgrep -f job_q.py; do sleep 5; done\n'),
          L('nohup python3 stallwatch.py --match job_q.py --cmd-file c.sh &\nwhile pgrep -f job_q.py; do sleep 5; done\n'),
          L('while pgrep -af r36_waitq; do sleep 5; done\n', 'r36_waitq.sh'))
    want = ([], [], [], [], [], [], [('CROSS_MATCH', 'r36_waitq')], [], [('CROSS_MATCH', 'job_q.py')],
            [('SELF_MATCH', 'r36_waitq')])
    with tempfile.TemporaryDirectory() as d:
        f1, f2, f3 = Path(d) / 'r36_watchq.sh', Path(d) / 'clean.sh', Path(d) / 'sib.sh'
        f1.write_text('nohup python3 stallwatch.py --match job_q.py &\nwhile pgrep -f job_q.py; do sleep 5; done\n')
        f2.write_text('python3 -I harness/kit/pidwait.py "$PID"\n')
        f3.write_text('( sleep 999; true ) &\nwhile pgrep -f job_q.py; do sleep 5; done\n')
        rows = T.script_risks([f1, f2, f3])
    ok = (g6 == want and len(rows) == 1 and rows[0]['level'] == 'RISK' and rows[0]['kind'] == 'CROSS_MATCH'
          and 'r36_watchq.sh' in rows[0]['step'] and '/' not in rows[0]['step'])
    return 'B6 lint (scripts): verifier B6 cases clean; sibling / watcher / -a flagged; RISK rows', ok, (g6, rows)


def b7_text():
    return '\n'.join([
        tool_use('while pgrep -f fix_build_verify.py; do sleep 30; done', 'toolu_1', ts='2026-11-30T10:00:00', bg=True),
        bg_result('toolu_1', 'bt1'),
        tool_use('until ! pgrep -f fix_build_verify.py >/dev/null; do sleep 9; done', 'toolu_2', ts='2026-11-30T10:01:00', bg=True),
        bg_result('toolu_2', 'bt2'),
        ended('bt1', ts='2026-11-30T10:02:00'), ended('bt2', 'killed', ts='2026-11-30T10:02:00'),
        tool_use('while pgrep -f fix_build_verify.py; do sleep 30; done', 'toolu_4', ts='2026-11-30T10:10:00', bg=True),
        tool_use('while pgrep -f other_q.py; do sleep 3; done', 'toolu_5', name='Monitor', ts='2026-11-30T10:20:00'),
        bg_result('toolu_5', 'bm5', monitor=True),
        tool_use('pkill -f other_q.py', 'toolu_6', ts='2026-11-30T10:21:00'),
        tool_use('while pgrep -f par_q; do sleep 1; done', 'toolu_7', ts='2026-11-30T10:30:00', msg='msg_par'),
        tool_use('while pgrep -f par_q; do sleep 2; done', 'toolu_8', ts='2026-11-30T10:30:00', msg='msg_par'),
        tool_use('grep timeoutledger x; pgrep -f quoted_q | while read p; do :; done', 'toolu_9'),
        tool_use('nice -n 15 python3 job_r.py --x', 'toolu_10', ts='2026-11-30T10:40:00', bg=True),
        tool_use('while pgrep -f job_r.py; do sleep 5; done', 'toolu_11', ts='2026-11-30T10:41:00'),
        tool_use('pgrep -f gt_cyc | while read p; do echo $p; done', 'toolu_12', ts='2026-11-30T10:50:00'),
        tool_use('while pgrep -af selfq; do sleep 1; done', 'toolu_13', ts='2026-11-30T10:51:00'),
        tool_use('while pgrep -f old_q; do sleep 9; done', 'toolu_14', ts='2026-11-28T00:00:00', bg=True),
        tool_use('pkill -f old_q', 'toolu_15', ts='2026-11-30T12:00:00'),
        tool_use('until tail -n 1 w.log | grep -q fin; do sleep 5; done', 'toolu_16', ts='2026-11-30T12:00:00', bg=True),
        tool_use("pkill -f 'until tail -n'", 'toolu_17', ts='2026-11-30T12:01:00'),
        # verifier: finite FOREGROUND calls in the same message are not concurrent waiters
        tool_use('git commit -qm "while fixing fix_neg_q waits"; sleep 1', 'toolu_18', ts='2026-11-30T12:10:00', msg='msg_neg'),
        tool_use('while pgrep -f fix_neg_q; do sleep 5; done', 'toolu_19', ts='2026-11-30T12:10:00', msg='msg_neg'),
        tool_use('nohup python3 launch_q.py > o.log 2>&1 & sleep 20; ls', 'toolu_20', ts='2026-11-30T12:11:00', msg='msg_neg2'),
        tool_use('while pgrep -f launch_q.py; do sleep 5; done', 'toolu_21', ts='2026-11-30T12:11:00', msg='msg_neg2'),
    ])


def b7(T, S):
    ev7 = T.parse_bash_waiters(b7_text(), 'abcdef0123456')
    by = {}
    for e in ev7:
        by.setdefault((e['class'], e['key']), []).append(e)
    pats = {}
    for (cl, _), es in by.items():
        for p in ('fix_build_verify.py', 'other_q.py', 'par_q', 'quoted_q', 'job_r.py', 'gt_cyc', 'selfq', 'old_q', 'until tail -n',
                  'fix_neg_q', 'launch_q.py'):
            if f"'{p}'" in es[0]['task']:
                pats.setdefault(p, []).append((cl, len(es)))
    want = {'fix_build_verify.py': [('CROSS_MATCH', 1)], 'other_q.py': [('CROSS_MATCH', 1)], 'par_q': [('CROSS_MATCH', 2)],
            'gt_cyc': [('CROSS_MATCH', 1)], 'selfq': [('SELF_MATCH', 1)]}
    ok = pats == want and all(e['source'] == 'agentic:abcdef01' for e in ev7)
    return 'B7 transcript: cross-command (alive bg / Monitor / same message), intra, -a; ended / job / aged clean', ok, pats


def b8(T, S):
    e1 = T.parse_workflow_usage(wf_note(err=1), 's')
    e2 = T.parse_workflow_usage(wf_note(empty=2), 's')
    e3 = T.parse_workflow_usage(wf_note(result='[{\\"a\\":1}, null, null]'), 's')
    e4 = T.parse_workflow_usage(wf_note(), 's')
    quoted = wf_note(err=1).replace('\\n', '\\\\n')
    e5 = T.parse_workflow_usage(quoted, 's')
    e6 = T.parse_transcript(wf_note(err=1, extra=' see timeoutledger M14'), 'abcdef0123')
    ok = (len(e1) == 1 and e1[0]['class'] == 'AGENT_ABORT' and 'wf_ab12cd34-5e6' in e1[0]['task']
          and 'agents_error 1' in e1[0]['task'] and 'Auto mode' in e1[0]['task'] and len(e2) == 1 and 'empty 2' in e2[0]['task']
          and len(e3) == 1 and 'null 2' in e3[0]['task'] and e4 == [] and e5 == [] and [e['class'] for e in e6] == ['AGENT_ABORT'])
    return 'B8 workflow agents_error / empty / null -> AGENT_ABORT with run id', ok, (e1, e2, e3, e4, e5, e6)


def b9(T, S):
    t9 = '\n'.join([checkin('bq1', 'Wait for KAT sweep', '30m', '30m', '2026-11-30T10:00:00'),
                    checkin('bq1', 'Wait for KAT sweep', '1h 5m', '1h', '2026-11-30T10:35:00'),
                    checkin('bq5', 'Block until KAT', '19h 13m', '3h 41m', '2026-11-30T11:00:00'),
                    checkin('bq2', 'Fetch EXT blocks', '30m', '30m'), ended('bq2'), checkin('bq3', 'Killed one', '30m', '30m'),
                    ended('bq3', 'killed'), checkin('bq4', 'Stopped one', '30m', '30m'),
                    '{"type":"user","toolUseResult":{"message":"Successfully stopped task: bq4 (sleep 9)"}}',
                    checkin('bq6', 'Ended elsewhere', '2h', '1h'),
                    checkin('bq7', 'Gone long ago', '2h', '1h', '2026-11-28T00:00:00'),
                    checkin('bq9', 'Recent 1h', '1h', '1h', '2026-11-30T01:00:00')])
    rows = T.parse_silent(t9, 'abcdef0123456', ended={'bq6'})
    by = {r['step'].split('/')[-1].rstrip(')'): r for r in rows}
    later = T.parse_silent(t9, 'abcdef0123456', now='2026-12-01T12:00:00', ended={'bq6'})
    lv = {r['step'].split('/')[-1].rstrip(')'): r['level'] for r in later}
    led = {'events': {}, 'at_risk': {}}
    T.merge(led, [], rows, 't1')
    try:                        # the property: --check / --md READ a row without a limit (a TypeError is that property failing)
        prob, md = T.problems(led), T.markdown(led)
    except TypeError as e:
        prob, md = [f'problems/markdown refused a limitless row: {e}'], ''
    T.merge(led, [], T.parse_silent(t9 + '\n' + ended('bq1', 'failed'), 'abcdef0123456', ended={'bq6'}), 't2')
    k1 = by['bq1']['key'] if 'bq1' in by else None
    durs = (T.dur_s('19h 13m'), T.dur_s('1h'), T.dur_s('45m'), T.dur_s('2h 0m 30s'))
    ok = (sorted(by) == ['bq1', 'bq5', 'bq7', 'bq9'] and by['bq1']['secs'] == 3600 and by['bq1']['running_s'] == 3900
          and by['bq5']['secs'] == 13260 and by['bq5']['running_s'] == 69180
          and [by[k]['level'] for k in ('bq1', 'bq5', 'bq7', 'bq9')] == ['RISK', 'RISK', 'AGED', 'RISK']
          and all(r['kind'] == 'SILENT_LONG' for r in rows) and 'Wait for KAT sweep' in by['bq1']['step']
          and lv == {'bq1': 'AGED', 'bq5': 'RISK', 'bq7': 'AGED', 'bq9': 'AGED'}
          and len(prob) == 3 and all('SILENT_LONG' in p for p in prob) and not any('bq7' in p for p in prob)
          and '| SILENT_LONG |' in md and led['at_risk'][k1]['status'] == 'cleared' and durs == (69180, 3600, 2700, 7230))
    return 'B9 SILENT_LONG: hour forms, verdicts (here / elsewhere / TaskStop), AGED, cleared', ok, (
        {k: (r['level'], r['secs'], r['running_s']) for k, r in by.items()}, lv, prob, durs)


def b10(T, S):
    ok = ({'M12', 'M13', 'M14', 'M15', 'M16', 'M17'} <= set(T.MITIGATIONS)
          and {'WATCH_MISWIRED', 'CROSS_MATCH', 'SELF_MATCH', 'AGENT_ABORT', 'ORPHAN_WAIT'} <= set(T.CLASSES)
          and {'SILENT_LONG', 'CROSS_MATCH', 'ORPHAN_WAIT'} <= set(T.RISK_KINDS)
          and all(w in T.MITIGATIONS.get('M17', ('',))[0] for w in ('kill -0', 'chmod +x', 'first log line'))
          and 'stallwatch --match' in T.MITIGATIONS.get('M12', ('',))[0] and '-a' in T.MITIGATIONS.get('M16', ('',))[0])
    L10 = {'events': {'k': {'class': 'CROSS_MATCH', 'task': 't', 'status': 'OPEN'}}, 'at_risk': {}}
    try:
        T.triage(L10, 'k', 'mitigated', None, ['M16'], 'waiter rewritten on pidwait')
        accepted = True
    except SystemExit:
        accepted = False                                  # the property under test: M16 is a catalogued mitigation
    ok = ok and accepted and T.problems(L10) == []
    return 'B10 catalogue M12..M16, classes, triage with M16', ok, (sorted(T.MITIGATIONS), accepted)


def b11(T, S):
    s11 = T.scrub('pkill -f dero1qyabcdefghijklmnopqrstuvwxyz0123456789 ' + 'ab' * 32 + ' /Users/someone/x')
    ok = '<wallet>' in s11 and 'abababababab…' in s11 and 'ab' * 20 not in s11 and '/Users/' not in s11
    return 'B11 scrub: wallet, 64-hex, home path', ok, s11


def b12(T, S):
    with tempfile.TemporaryDirectory() as d:
        st, se = Path(d) / 'round_state', Path(d) / 'projects'
        (st / 'run1').mkdir(parents=True)
        (st / 'r36_watchq.sh').write_text('nohup python3 stallwatch.py --match zz_fetch.py &\n'
                                          'while pgrep -f zz_fetch.py; do sleep 5; done\n')
        (st / 'r36_orphanq.sh').write_text('until grep -q "^DONE_Q" o.log; do sleep 30; done\n')
        (st / 'regen_q.log').write_text('nice: ./regen_q.sh: Permission denied\n')
        (st / 'run1' / 'stallwatch.log').write_text("2026-11-30T00:00:00Z start: match='zz_fetch.py run'\n"
                                                    "2026-11-30T00:05:00Z MISWIRED: --work 1 file(s) absent\n")
        (se / 'proj').mkdir(parents=True)
        (se / 'proj' / 'abcdef0123456.jsonl').write_text('\n'.join([
            wf_note(err=1), checkin('bq9', 'Silent job', '1h 45m', '1h 30m'), checkin('bq8', 'Resumed job', '45m', '45m'),
            tool_use('pgrep -f zz_fetch.py | while read p; do echo $p; done'),
            tool_use('until grep -q "^RECHECK_Q" r.log; do sleep 30; done', 'toolu_ow', bg=True)]) + '\n')
        (se / 'proj' / 'fedcba9876543.jsonl').write_text(ended('bq8', ts='2026-11-30T11:40:00') + '\n')
        evs, rk = T.scan(state=st, sessions=se, project='proj', budgets={'steps': {}, 'default_s': 60},
                         now='2026-11-30T12:00:00', runs=st)
    cl = sorted({e['class'] for e in evs})
    kinds = sorted({r.get('kind') for r in rk})
    sil = [r for r in rk if r.get('kind') == 'SILENT_LONG']
    orph = sorted(r['step'][:24] for r in rk if r.get('kind') == 'ORPHAN_WAIT')
    gone = [e['task'] for e in evs if e['class'] == 'GONE']
    ok = (cl == ['AGENT_ABORT', 'CROSS_MATCH', 'GONE', 'WATCH_MISWIRED'] and kinds == ['CROSS_MATCH', 'ORPHAN_WAIT', 'SILENT_LONG']
          and len(sil) == 1 and 'bq9' in sil[0]['step'] and sil[0]['secs'] == 5400 and sil[0]['level'] == 'RISK'
          and orph == ['Bash bg waiter on marker', 'script r36_orphanq.sh: m'] and len(gone) == 1 and 'regen_q.log' in gone[0])
    return 'B12 scan wires all classes; a verdict in another transcript ends a risk', ok, (cl, kinds, sil, orph, gone)


def b13(T, S):
    tool = getattr(T, '__file__', str(SRC['tl']))
    with tempfile.TemporaryDirectory() as d:
        bad, good = Path(d) / 'r36_waitq.sh', Path(d) / 'ok.sh'
        bad.write_text('nohup python3 stallwatch.py --match r36_job &\nwhile pgrep -f r36_job; do sleep 5; done\n')
        good.write_text('while pgrep -f r36_job; do sleep 5; done\npython3 -I harness/kit/pidwait.py "$PID"\n')
        run = lambda *x: subprocess.run([sys.executable, '-I', *x], capture_output=True, text=True, timeout=60)  # noqa: E731
        r1 = run(tool, '--lint-waiters', str(bad)).returncode
        r2 = run(tool, '--lint-waiters', str(good)).returncode
        r3 = run(tool, '--help').returncode
        r4 = run(getattr(S, '__file__', str(SRC['sw'])), '--help').returncode
    docs = (all(c in (T.__doc__ or '') for c in ('WATCH_MISWIRED', 'CROSS_MATCH', 'SELF_MATCH', 'SILENT_LONG', 'AGED',
                                                  'agents_error', 'ancestors are excluded'))
            and 'MISWIRED' in (S.__doc__ or '') and 'OVERMEM is checked first' in (S.__doc__ or ''))
    ok = (r1, r2, r3, r4) == (1, 0, 0, 0) and docs
    return 'B13 CLI lint exit codes, --help, docstrings name the classes', ok, (r1, r2, r3, r4, docs)


def b14(T, S):
    with tempfile.TemporaryDirectory() as d:
        a, c, act = ns(d, stall_s=1200, rss_mb=100, max_restarts=3), Clock(), Act(rss_mb=5000)
        w = S.Watch(a, c, act)
        st = []
        for _ in range(5):
            st.append(w.step())
            c.t += 400
        a2, c2, act2 = ns(d, stall_s=1200, rss_mb=100), Clock(), Act(rss_mb=50)       # under the bound: MISWIRED stands
        w2 = S.Watch(a2, c2, act2)
        w2.step()
        c2.t += 300
        s2 = w2.step()
    ok = (st == ['OVERMEM', 'OVERMEM', 'OVERMEM', 'STUCK', 'STUCK'] and act.calls.count('launch') == 3
          and act.calls.count('stop') == 3 and not any(x.startswith('MISWIRED') for x in act.logs) and s2 == 'MISWIRED')
    return 'B14 OVERMEM wins over MISWIRED (memory bounded under a mis-wired watch)', ok, (st, act.calls, s2)


def b15(T, S):
    with tempfile.TemporaryDirectory() as d:
        a, c, act = ns(d, stall_s=600), Clock(), Act()
        Path(a.work[0]).write_text('x\n')
        w = S.Watch(a, c, act)
        r = [w.step()]
        c.t += 5
        Path(a.work[0]).write_text('x\ny\n')                 # the first instance works once ...
        r.append(w.step())
        c.t += 601
        r.append(w.step())                                   # ... then freezes: STALLED, relaunched (same pid reused)
        c.t += 5
        r.append(w.step())
        c.t += 601
        r.append(w.step())                                   # the new instance never writes: MISWIRED, no relaunch
        a2, c2, act2 = ns(d, stall_s=600, work=[str(Path(d) / 'p.log')]), Clock(), Act(pids=(7,))
        Path(a2.work[0]).write_text('x\n')
        w2 = S.Watch(a2, c2, act2)
        q = [w2.step()]
        c2.t += 5
        Path(a2.work[0]).write_text('x\ny\n')
        q.append(w2.step())
        act2.p = [9]                                         # the job restarted itself (another pid), then writes nothing
        c2.t += 5
        q.append(w2.step())
        c2.t += 601
        q.append(w2.step())
    ok = (r == ['RUNNING', 'RUNNING', 'STALLED', 'RUNNING', 'MISWIRED'] and act.calls.count('launch') == 1
          and q == ['RUNNING', 'RUNNING', 'RUNNING', 'MISWIRED'] and not act2.calls)
    return 'B15 MISWIRED judged per instance (after a relaunch, after a pid change)', ok, (r, act.calls, q, act2.calls)


def b16(T, S):
    tool = getattr(T, '__file__', None) or str(SRC['tl'])
    r = subprocess.run([sys.executable, '-I', str(Path(__file__).resolve()), '--fresh-b12', tool], capture_output=True,
                       text=True, timeout=120)
    try:
        res = json.loads((r.stdout.strip().splitlines() or ['{}'])[-1])
    except ValueError:
        res = {}
    ok = r.returncode == 0 and res.get('ok') is True and not res.get('raised')
    return 'B16 B12 passes in a fresh interpreter (no import-order dependence)', ok, (r.returncode, res, r.stderr[-160:])


ORPHAN_REAL = 'L=regen_q.log; until grep -q "^RECHECK_DONE" $L; do sleep 30; done; grep -E "regen_round:|FAILED" $L | cut -c1-260'
B17_CASES = {
    ORPHAN_REAL: ['^RECHECK_DONE'],                                                    # the real 2026-11-30 waiter (label only)
    'while kill -0 36870 2>/dev/null; do sleep 30; done; grep -q "^RECHECK_DONE" regen_q.log': [],   # the real fix
    'until grep -q DONE_Q o.log || ! kill -0 $P; do sleep 5; done': [],
    'while ! grep -qs DONE_Q o.log; do sleep 5; done': ['DONE_Q'],
    'until [ -f job_q.DONE ]; do sleep 60; done': ['job_q.DONE'],
    'until [ -f job_q.DONE ] || [ $SECONDS -gt 3600 ]; do sleep 60; done': [],
    "timeout 600 bash -c 'until grep -q DONE_Q o.log; do sleep 5; done'": [],
    "nohup bash -c 'until grep -q DONE_B o.log; do sleep 5; done' &": ['DONE_B'],
    'until grep -q DONE_Q o.log; do pgrep -f job_q.py >/dev/null || break; sleep 5; done': [],
    "while grep -q TODO_Q f.txt; do sed -i '' '1d' f.txt; done": [],                  # an edit loop, not a waiter
    'while pgrep -f job_q.py; do sleep 5; done': [],                                   # a process waiter (M16's domain)
    'echo "until grep -q X f; do sleep 1; done"': [],
    'for f in a b; do grep -q X $f && sleep 1; done': [],
    # R36b H1 (verifier G1-timeouts-verify open list): marker forms the cycle-2 lint missed
    'until grep -E -q DONE_E o.log; do sleep 5; done': ['DONE_E'],                     # -q not the first option
    'until grep -s -q DONE_S o.log; do sleep 5; done': ['DONE_S'],
    'until grep --quiet DONE_QQ o.log; do sleep 5; done': ['DONE_QQ'],
    'until grep -E --silent DONE_SI o.log; do sleep 5; done': ['DONE_SI'],
    'until grep DONE_N o.log >/dev/null; do sleep 5; done': ['DONE_N'],                # output to /dev/null
    'until test -f q.DONE; do sleep 5; done': ['q.DONE'],                              # label without the ';'
    'while true; do grep -q DONE_I o.log && break; sleep 5; done': ['DONE_I'],         # the marker in the BODY
    'while :; do if grep -q DONE_J o.log; then break; fi; sleep 5; done': ['DONE_J'],
    'bash -c "until grep -q DONE_DQ o.log; do sleep 5; done" &': ['DONE_DQ'],          # a double-quoted bash -c body
    # not liveness: an arithmetic sleep, the word 'wait' in an echo, a timeout around ONE command in the body
    'until [ -f q2.DONE ]; do sleep $((RANDOM % 5 + 1)); done': ['q2.DONE'],
    'until grep -q DONE_W o.log; do sleep 30; echo wait; done': ['DONE_W'],
    'until grep -q DONE_T o.log; do timeout 10 python3 poll.py; sleep 5; done': ['DONE_T'],
    # each liveness form ALONE (no other _LIVE alternative in the text)
    'until grep -q DONE_P o.log || ! ps -p $P >/dev/null; do sleep 5; done': [],
    'until grep -q DONE_WT o.log; do wait "$P" || break; sleep 5; done': [],
    "until grep -q DONE_SE o.log; do sleep 5; let 'SECONDS > 3600' && break; done": [],
    'until grep -q DONE_DL o.log; do sleep 5; let "$(date +%s) > deadline" && break; done': [],
    'until grep -q DONE_AR o.log || (( n++ > 60 )); do sleep 5; done': [],
    'until grep -q DONE_GT o.log || [ "$n" -gt 60 ]; do n=$((n+1)); sleep 5; done': [],
    'until grep -q DONE_PW o.log; do python3 -I pidwait.py "$P" && break; sleep 5; done': [],
    'until grep -q DONE_K o.log || ! kill -0 "$P"; do sleep 5; done': [],
}


def b17_text():
    W = ORPHAN_REAL + '; grep -E "consensus guard:|timeoutledger:" $L | tail -2'    # the real tail: a log grep, not this tool
    return '\n'.join([
        tool_use('nohup nice -n 15 ./regen_q.sh > regen_q.log 2>&1 < /dev/null & echo started', 'toolu_o1', ts='2026-11-30T22:18:00'),
        tool_use(W, 'toolu_o2', ts='2026-11-30T22:18:02', bg=True), bg_result('toolu_o2', 'bo2'),
        tool_use(W, 'toolu_o3', ts='2026-11-30T22:19:00', bg=True), bg_result('toolu_o3', 'bo3'),
        '{"type":"user","timestamp":"2026-11-30T22:20:00.000Z","toolUseResult":{"message":"Successfully stopped task: bo3 (x)"}}',
        tool_use(W, 'toolu_o4', ts='2026-11-30T22:21:00'),
        tool_use('until [ -f mon_q.DONE ]; do sleep 60; done', 'toolu_o5', name='Monitor', ts='2026-11-30T22:22:00',
                 extra={'timeout_ms': 600000}), bg_result('toolu_o5', 'bm5', monitor=True),
        tool_use('until [ -f mon_p.DONE ]; do sleep 60; done', 'toolu_o6', name='Monitor', ts='2026-11-30T22:23:00',
                 extra={'persistent': True, 'timeout_ms': 3600000}), bg_result('toolu_o6', 'bm6', monitor=True),
        tool_use('while kill -0 36870 2>/dev/null; do sleep 30; done; grep -q "^RECHECK_DONE" regen_q.log', 'toolu_o7',
                 ts='2026-11-30T22:24:00', bg=True), bg_result('toolu_o7', 'bo7'),
        tool_use(W, 'toolu_o8', ts='2026-11-28T00:00:00', bg=True),
        tool_use('until grep -q DONE_T x.log; do sleep 5; done; python3 -I harness/kit/timeoutledger.py --check', 'toolu_o9',
                 ts='2026-11-30T22:25:00', bg=True),                                   # this tool quoted: never evidence
        tool_use('until [ -f mon_n.DONE ]; do sleep 60; done', 'toolu_o10', name='Monitor', ts='2026-11-30T22:26:00'),
        bg_result('toolu_o10', 'bm10', monitor=True),     # H1: no timeout_ms = the schema default 300 s (cap 30 min): bounded
    ])


def b17(T, S):
    got = {k: [f['marker'] for f in T.orphan_lint(k)] for k in B17_CASES}
    bad = {k[:50]: v for k, v in got.items() if v != B17_CASES[k]}
    rows = T.parse_orphan_waits(b17_text(), 'abcdef0123456')
    lv = {r['step'].split('/')[-1].rstrip(')'): r['level'] for r in rows}
    late = T.parse_orphan_waits(b17_text(), 'abcdef0123456', now='2026-12-05T00:00:00')   # H1: ref = the LATER of the
    lv_late = {r['step'].split('/')[-1].rstrip(')'): r['level'] for r in late}             # transcript end and `now`
    with tempfile.TemporaryDirectory() as d:
        f1, f2 = Path(d) / 'r36_orphanq.sh', Path(d) / 'r36_pidq.sh'
        f1.write_text(ORPHAN_REAL + '\n')
        f2.write_text('while kill -0 "$PID" 2>/dev/null; do sleep 30; done\ngrep -q "^RECHECK_DONE" regen_q.log\n')
        sr = T.script_risks([f1, f2])
        tool = getattr(T, '__file__', str(SRC['tl']))
        rc = [subprocess.run([sys.executable, '-I', tool, '--lint-waiters', str(f)], capture_output=True, text=True,
                             timeout=60).returncode for f in (f1, f2)]
    ok = (not bad and lv == {'bo2': 'RISK', 'bo3': 'PAST', 'bm6': 'RISK', 'toolu_o8': 'PAST'}
          and lv_late == {'bo2': 'PAST', 'bo3': 'PAST', 'bm6': 'PAST', 'toolu_o8': 'PAST'}
          and all(r['kind'] == 'ORPHAN_WAIT' and r['frac_of_limit'] is None for r in rows)
          and len(sr) == 1 and sr[0]['kind'] == 'ORPHAN_WAIT' and sr[0]['level'] == 'RISK' and 'r36_orphanq.sh' in sr[0]['step']
          and '/' not in sr[0]['step'] and rc == [1, 0])
    return 'B17 ORPHAN_WAIT: marker waiter without producer liveness (lint, scripts, transcript, CLI)', ok, (bad, lv, lv_late, sr, rc)


def b18(T, S):
    P = T.parse_launch_fail
    g = [P('nice: ./regen_q.sh: Permission denied\n', 'regen_q.log', 'joblog:x'),
         P('bash: gt_cycle_q: command not found\n', 'gt_q.out', 'joblog:x'),
         P('nohup: ignoring input\nnice: ./run_q.sh: No such file or directory\n', 'run_q.log', 'joblog:x'),
         P('nice: ./regen_q.sh: Permission denied\n+ step 1\n+ step 2\nKAT a rc=0\nKAT b rc=0\n', 'mix_q.log', 'joblog:x'),
         P('', 'empty_q.log', 'joblog:x', age_s=400), P('', 'fresh_q.log', 'joblog:x', age_s=100),
         P('', 'stallwatch.out', 'joblog:x', age_s=10 ** 6), P('ok line\n', 'fine_q.log', 'joblog:x', age_s=10 ** 6)]
    # R36b H1: nohup's OWN launch failure (verifier probe_nohup.out: rc 126 / 127) is GONE; only its benign notes are
    # skipped; a note-only log means nohup exec'd the job (a failed exec writes the failure line): no GONE
    h = [P('nohup: ./noexec_q.sh: Permission denied\n', 'nh1_q.log', 'joblog:x'),
         P('nohup: ./missing_q.sh: No such file or directory\n', 'nh2_q.log', 'joblog:x'),
         P('nohup: ignoring input\n', 'nh3_q.log', 'joblog:x', age_s=10 ** 6),
         P('nohup: ignoring input and appending output to nohup.out\nnohup: ./x_q.sh: Permission denied\n', 'nh4_q.log', 'joblog:x'),
         P('bash: ./bin_q: cannot execute binary file\n', 'ce_q.log', 'joblog:x'),
         P('nice: ./a_q.sh: Permission denied\nnice: ./b_q.sh: Permission denied\n', 'two_q.log', 'joblog:x'),
         P('x: Permission denied\n' * 3, 'three_q.log', 'joblog:x'), P('x: Permission denied\n' * 4, 'four_q.log', 'joblog:x'),
         P('', 'edge_q.log', 'joblog:x', age_s=300),
         # I1 (R36 cycle 4): the macOS note forms alone before a failure (GONE); one failure line + real output (nothing)
         P('nohup: appending output to nohup.out\nnohup: ./ap_q.sh: Permission denied\n', 'nh5_q.log', 'joblog:x'),
         P('nohup: redirecting stderr to stdout\nnohup: ./rs_q.sh: Permission denied\n', 'nh6_q.log', 'joblog:x'),
         P('nice: ./a_q.sh: Permission denied\nhello world\n', 'mix2_q.log', 'joblog:x')]
    nh = [len(x) for x in h]
    n = [len(x) for x in g]
    labels = [x[0]['task'] for x in g if x]
    note = lambda code, tid: ('{"type":"queue-operation","timestamp":"2026-11-30T22:30:00.000Z","content":"<task-notification>'  # noqa: E731
                              f'\\n<task-id>{tid}</task-id>\\n<status>failed</status>\\n<summary>Background command \\"./regen_q.sh\\" '
                              f'failed with exit code {code}</summary>\\n</task-notification>"}}')
    tr = [[(e['class'], e['task']) for e in T.parse_transcript(note(c, f'bx{c}'), 'abcdef0123')] for c in (126, 127, 1)]
    ok = (n == [1, 1, 1, 0, 1, 0, 0, 0] and all(x[0]['class'] == 'GONE' for x in g if x)
          and 'Permission denied' in labels[0] and 'regen_q.log' in labels[0] and not any('/' in s for s in labels)
          and [len(x) for x in tr] == [1, 1, 0] and tr[0][0][0] == 'GONE' and 'exit 126' in tr[0][0][1]
          and tr[1][0][0] == 'GONE' and 'exit 127' in tr[1][0][1] and 'M17' in T.MITIGATIONS
          and nh == [1, 1, 0, 1, 1, 1, 1, 0, 0, 1, 1, 0] and all(x[0]['class'] == 'GONE' for x in h if x))
    return 'B18 GONE at start: launch-failure / empty job log, exit 126 / 127', ok, (n, labels, tr, nh)


B19_CASES = {
    'tail -f o.log': True,                                                  # a foreground watcher lives on
    'python3 harness/kit/stallwatch.py --match zz_q --cmd-file c': True,
    "git commit -qm 'tail -f o.log was noisy; stallwatch fixed'": False,    # the words inside a quoted message
    "bash -c 'while true; do sleep 1; done'": True,                         # a loop inside a bash -c body
    'ls -l; sleep 1': False,
}


def b19(T, S):
    got = {k: T._long_lived(k) for k in B19_CASES}
    bad = {k: v for k, v in got.items() if v != B19_CASES[k]}
    return 'B19 _long_lived: watcher / tail -f, quotes excluded, bash -c bodies read', not bad, bad


def b20(T, S):
    """stallwatch survivors (verifier G1-timeouts-verify): the job gone (alert-only, the human restarts it, pid reused)
    is a NEW instance; counters are not --work files; MISWIRED at exactly stall_s; a forked child keeps the instance."""
    with tempfile.TemporaryDirectory() as d:
        a, c, act = ns(d, stall_s=600, max_restarts=0, start_grace_s=300), Clock(), Act()
        Path(a.work[0]).write_text('x\n')
        w = S.Watch(a, c, act)
        g = [w.step()]
        c.t += 5
        Path(a.work[0]).write_text('x\ny\n')
        g.append(w.step())                                    # the first instance moved
        act.p = []
        c.t += 5
        g.append(w.step())                                    # gone: alert-only -> STUCK
        act.p = [7]
        c.t += 5
        g.append(w.step())                                    # restarted by hand (same pid): judged afresh
        c.t += 601
        g.append(w.step())                                    # the new instance never wrote: MISWIRED
        pr = Path(d) / 'prog.json'
        pr.write_text('{"n": 5}')
        a2, c2, act2 = ns(d, stall_s=1200, progress=str(pr), counter=['n'], work=[str(Path(d) / 'absent_q.log')]), Clock(), Act()
        w2 = S.Watch(a2, c2, act2)
        k = [w2.step()]
        c2.t += 300
        k.append(w2.step())                                   # --work absent (a counter present): MISWIRED at early_s
        a3, c3, act3 = ns(d, stall_s=600, work=[str(Path(d) / 'b3.log')]), Clock(), Act()
        Path(a3.work[0]).write_text('x\n')
        w3 = S.Watch(a3, c3, act3)
        e = [w3.step()]
        c3.t += 600
        e.append(w3.step())                                   # exactly stall_s: MISWIRED (not a relaunch)
        a4, c4, act4 = ns(d, stall_s=600, work=[str(Path(d) / 'b4.log')]), Clock(), Act()
        Path(a4.work[0]).write_text('x\n')
        w4 = S.Watch(a4, c4, act4)
        f = [w4.step()]
        c4.t += 5
        Path(a4.work[0]).write_text('x\ny\n')
        f.append(w4.step())
        act4.p = [7, 8]                                       # a forked child: the same instance
        c4.t += 5
        f.append(w4.step())
        c4.t += 601
        f.append(w4.step())                                   # moved once, then froze: STALLED (relaunched)
        # I1 (R36 cycle 4, verifier OWN35 / OWN30): a MISWIRED (logged) instance goes away and comes back by hand still
        # mis-wired: the new instance's MISWIRED is logged AGAIN (else timeoutledger never books it)
        a5, c5, act5 = ns(d, stall_s=600, max_restarts=0, start_grace_s=300, work=[str(Path(d) / 'b5.log')]), Clock(), Act()
        Path(a5.work[0]).write_text('x\n')
        w5 = S.Watch(a5, c5, act5)
        h = [w5.step()]
        c5.t += 600
        h.append(w5.step())                                   # never wrote: MISWIRED, logged once
        c5.t += 5
        h.append(w5.step())                                   # still the same instance: not logged again
        act5.p = []
        c5.t += 5
        h.append(w5.step())                                   # gone (alert-only): STUCK
        act5.p = [7]
        c5.t += 5
        h.append(w5.step())                                   # restarted by hand, same pid: a new instance (alert-only: the
        #                                                       old work clock is stale -> STUCK STALLED, not yet MISWIRED)
        c5.t += 600
        h.append(w5.step())                                   # still mis-wired: MISWIRED, logged again
        nmis = sum(1 for m in act5.logs if m.startswith('MISWIRED'))
    ok = (g == ['RUNNING', 'RUNNING', 'STUCK', 'RUNNING', 'MISWIRED'] and k == ['RUNNING', 'MISWIRED']
          and e == ['RUNNING', 'MISWIRED'] and not act3.calls and f == ['RUNNING', 'RUNNING', 'RUNNING', 'STALLED']
          and act4.calls == ['diagnose', 'stop', 'launch']
          and h == ['RUNNING', 'MISWIRED', 'MISWIRED', 'STUCK', 'STUCK', 'MISWIRED'] and nmis == 2 and not act5.calls)
    return 'B20 stallwatch: gone job = new instance, counters not --work, stall_s boundary, forked child', ok, (g, k, e, f, h, nmis)


def mutant_tags(why):
    """the check names a planted defect must be caught by: the B-tags that open its label ('B10/B18: ...' -> {B10, B18})"""
    m = re.match(r'\s*(B\d+(?:/B\d+)*):', why)
    return set(m.group(1).split('/')) if m else set()


def attribute(r, why):
    """(hit, by_assert, by_raise, named): hit only when a check the label NAMES failed BY ASSERTION (I1, R36 cycle 4: the
    H1 verifier's meta-gap; before, any failing check counted). A raise is never a catch."""
    by_assert = [k.split()[0] for k, ok, _, raised in r if not ok and not raised]
    by_raise = [k.split()[0] for k, ok, _, raised in r if not ok and raised]
    named = mutant_tags(why)
    return any(k in named for k in by_assert), by_assert, by_raise, named


def b21(T, S):
    """the mutant attribution itself: a raise, another check, or a tag prefix ('B1' vs 'B10') is never a catch"""
    row = lambda k, ok=False, raised=False: (f'{k} x', ok, None, raised)          # noqa: E731
    got = (attribute([row('B2', True), row('B5', raised=True)], 'B5: m')[0], attribute([row('B3')], 'B5: m')[0],
           attribute([row('B5')], 'B5: m')[0], attribute([row('B18')], 'B10/B18: m')[0], attribute([row('B1')], 'B10: m')[0],
           attribute([row('B10')], 'B1: m')[0], attribute([row('B5')], 'no tag: m')[0])
    return 'B21 mutant attribution: only a NAMED check failing by assertion counts', got == (False, False, True, True, False,
                                                                                             False, False), got


CHECKS = [b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15, b16, b17, b18, b19, b20, b21]


def kats(T, S):
    """[(name, ok, detail, raised)]: a check that raises is not-ok with raised=True (never counted as an assertion)."""
    out = []
    for fn in CHECKS:
        try:
            name, ok, det = fn(T, S)
            out.append((name, bool(ok), det, False))
        except (Exception, SystemExit) as e:     # noqa: BLE001 — reported, never counted as catching a planted defect
            out.append((fn.__name__.upper(), False, f'raised {type(e).__name__}: {str(e)[:120]}', True))
    return out


MUTANTS = [
    ('sw', "        if mis and not over:", "        if False:", 'B1: MISWIRED never reported (a healthy job is killed as STALLED)'),
    ('sw', "        if mis and not over:", "        if mis:", 'B14: MISWIRED masks OVERMEM (a memory runaway is never stopped)'),
    ('sw', "                self.mis_logged = True", "                pass", 'B1: MISWIRED logged every check'),
    ('sw', "    return min(stall_s / 4.0, 300.0)", "    return stall_s / 4.0", 'B3: no 300 s cap on the early report'),
    ('sw', "        if all(f is None for f in files) and alive_s >= early_s(a.stall_s):",
     "        if all(f is None for f in files):", 'B1: absent --work reported before the job had time to write'),
    ('sw', "        elif sig != self.base:\n            self.ever_moved = True", "        elif sig != self.base:\n            pass",
     'B2: a job that worked once and froze reads MISWIRED (the real stall is never relaunched)'),
    ('sw', "        if alive_s >= a.stall_s:\n            return f'--work and --counter never moved",
     "        if False:\n            return f'--work and --counter never moved", 'B2: a never-grown --work file still restarts the job'),
    ('sw', "        self.first_pid_t, self.base, self.ever_moved, self.mis_logged = None, None, False, False   # R36b: a new instance",
     "        pass", 'B15: a relaunched instance inherits the old one\'s movement (MISWIRED never fires again)'),
    ('sw', "        if self.first_pid_t is not None and not set(pids) & self.mis_pids:", "        if False:",
     'B15: a job with a new pid set inherits the old instance\'s movement'),
    ('tl', "        elif ' MISWIRED' in ln:", "        elif False:", 'B4: the MISWIRED line is not ingested'),
    ('tl', "        if 'a' in flags and own_hit:", "        if own_hit:", 'B5: the refuted premise: every waiter matches its own shell'),
    ('tl', "        if piped and own_hit:", "        if False and own_hit:", 'B5: `pgrep -f X | while read` sibling missed'),
    ('tl', "            if s0 <= st < s1:\n                continue", "            if False:\n                continue",
     'B5: the background job a waiter runs in read as its sibling'),
    ('tl', "            if compound and own_hit:", "            if False:", 'B5: a backgrounded sibling subshell missed'),
    ('tl', "            elif not compound and _WATCHER.search(seg) and hit(seg):", "            elif not compound and hit(seg):",
     'B5/B6: the backgrounded job itself read as a cross-match (verifier B6)'),
    ('tl', "            elif not compound and _WATCHER.search(seg) and hit(seg):", "            elif False:",
     'B5/B6: a backgrounded stallwatch --match / bash -c wrapper missed'),
    ('tl', "            if s0 > st and not in_bg:\n                continue", "            if False:\n                continue",
     'B5: a watcher launched after a foreground waiter read as concurrent'),
    ('tl', "        if tool == 'pkill' and _WATCHER.search(pat):\n            continue                                # the kill TARGETS a waiter / loop / watcher by intent\n        in_bg",
     "        in_bg", 'B5: a pkill aimed at a loop flagged as a cross-match'),
    ('tl', "            if tool == 'pkill' and _WATCHER.search(pat):\n                continue",
     "            if False:\n                continue", 'B7: a pkill aimed at a watcher command flagged as a cross-match'),
    ('tl', "    own = body if argv_visible else name", "    own = body", 'B6: a script waiter judged as if its text were the argv'),
    ('tl', "            if n == 0 and m.group(1) == 'pkill' and _SIGNAL.match(t):\n                continue",
     "            if False:\n                continue", 'B5: pkill -HUP swallows the next option'),
    ('tl', "        if 'f' not in flags or 'v' in flags or not pat:", "        if 'f' not in flags or not pat:", 'B5: pgrep -v linted'),
    ('tl', "        if 'f' not in flags or 'v' in flags or not pat:", "        if 'v' in flags or not pat:", 'B5: pgrep without -f linted'),
    ('tl', "        if tool == 'pgrep' and not (piped or _in_loop(body[:st])):", "        if False:", 'B5: a one-shot pgrep linted as a waiter'),
    ('tl', "                skip = fl[-1:] in _ARG_OPTS", "                skip = False", 'B5: an option value read as the pattern'),
    ('tl', "_KW = r'(?:^|[;&|({`\\'\"]|\\bdo\\b|\\bthen\\b|\\belse\\b)\\s*'", "_KW = r''", "B5: 'for' inside an echo opens a loop"),
    ('tl', "    body = text.replace('\\\\\\n', ' ')\n    bg = ", "    body = text\n    bg = ", 'B5: line continuations not joined'),
    ('tl', "        for f in waiter_lint(t, argv_visible=False, name=p.name):", "        for f in waiter_lint(t, argv_visible=True, name=p.name):",
     'B6: script rows linted with the Bash-tool argv model'),
    ('tl', "                if same_msg or alive:", "                if same_msg:", 'B7: a live background waiter not cross-matched'),
    ('tl', "(end > t_a if end is not None else t_a - t_b <= CROSS_ALIVE_S)", "(t_a - t_b <= CROSS_ALIVE_S)",
     'B7: an ended background command still counted alive'),
    ('tl', "CROSS_ALIVE_S = 86400 ", "CROSS_ALIVE_S = 10 ** 9 ", 'B7: a command with no recorded end alive forever'),
    ('tl', "                same_msg = bool(a['msg']) and b['msg'] == a['msg']", "                same_msg = False",
     'B7: parallel calls in one message not cross-matched'),
    ('tl', "                if b is a or not _WATCHER.search(b['cmd']) or not hit(b['cmd']):",
     "                if b is a or not hit(b['cmd']):", 'B7: the job itself read as a cross-matching waiter'),
    ('tl', "c.get('name') in ('Bash', 'Monitor')", "c.get('name') == 'Bash'", 'B7: Monitor commands not read'),
    ('tl', "                bgid[u.group(1)] = t.group(1)", "                pass", 'B7: background task ends never linked to their command'),
    ('tl', "        for f in waiter_lint(a['cmd'], argv_visible=True):", "        for f in []:", 'B7: intra-command findings dropped'),
    ('tl', "            if not cmd or 'TIMEOUTS.' in cmd or 'timeoutledger' in cmd:", "            if not cmd:",
     'B7: a command quoting this tool counted'),
    ('tl', "        if not (n_err or n_empty or n_null):", "        if not n_err:", 'B8: empty / null agent results ignored'),
    ('tl', "_WF = re.compile(r'<task-notification>\\\\n<task-id>", "_WF = re.compile(r'<task-notification>\\\\+n<task-id>",
     'B8: a quoted (twice-escaped) notification counted'),
    ('tl', "        if '<usage>' in line:                  # R36b", "        if False:                  # R36b",
     'B8: workflow usage not read from transcripts'),
    ('tl', "        run = re.search(r'\\b(wf_[0-9a-f]{6,}(?:-[0-9a-f]+)?)', blk)", "        run = None",
     'B8: the run id is not named'),
    ('tl', "_DUR = r'(\\d+h(?:\\s*\\d+m)?(?:\\s*\\d+s)?|\\d+m(?:\\s*\\d+s)?|\\d+s)'", "_DUR = r'(\\d+m)'",
     'B9: hour-form check-ins dropped (the verifier\'s 114 of 279)'),
    ('tl', "{'h': 3600, 'm': 60, 's': 1}", "{'h': 60, 'm': 60, 's': 1}", 'B9: hours read as minutes'),
    ('tl', "    out.update(tid for tid, body in _TASK.findall(text) if _ENDED.search(body))", "    pass",
     'B9: an ended task stays at risk'),
    ('tl', "    out = set(re.findall(r'Successfully stopped task: ([\\w-]+)', text))", "    out = set()",
     'B9: a task ended by TaskStop stays at risk'),
    ('tl', "    done = ended_tasks(text) | set(ended)", "    done = ended_tasks(text)", 'B9: a verdict in another transcript ignored'),
    ('tl', "            if old is None or quiet_s > old['secs']:", "            if old is None:", 'B9: the longest silence not kept'),
    ('tl', "            r['level'] = 'AGED'", "            pass", 'B9: a task gone without a verdict stays a RISK forever'),
    ('tl', "max(2 * run_s, SILENT_AGE_S)", "2 * run_s", 'B9: a task aged out before the 24 h floor'),
    ('tl', "            if r.get('frac_of_limit') is None:", "            if False:", 'B9: --check crashes on a row without a limit'),
    ('tl', "    s = _DADDR.sub('<wallet>', s)\n", "", 'B11: a wallet address leaks into a label'),
    ('tl', "    s = _HEX64.sub(r'\\1…', s)\n", "", 'B11: a full 64-hex id leaks into a label'),
    ('tl', "    extra = script_risks(sorted(glob.glob(str(state / '*.sh'))))", "    extra = []", 'B12: round_state scripts not linted'),
    ('tl', "        extra += parse_silent(t, Path(f).stem, now=now, ended=ended)", "        pass", 'B12: SILENT_LONG not scanned'),
    ('tl', "        events += parse_bash_waiters(t, Path(f).stem)", "        pass", 'B12: transcript waiters not scanned'),
    ('tl', "    ended = set().union(*(ended_tasks(t) for t in texts.values())) if texts else set()", "    ended = set()",
     'B12: verdicts from other transcripts not collected'),
    ('tl', "        return 1 if n else 0", "        return 0", 'B13: --lint-waiters passes a cross-matching script'),
    ('tl', "    'M16': (", "    'M99': (", 'B10: the waiter-lint mitigation missing from the catalogue'),
    # ---- R36b cycle 2 (verifier F1-timeouts-verify open list; ORPHAN_WAIT)
    ('tl', "    return bool(words) and words[0] not in _BUILTINS and words[0] not in _OPEN_KW", "    return False",
     "B5/B6: `( sleep N ) &` read as a forked sibling (it is exec'd: its own argv; verifier probe)"),
    ('tl', "    return bool(words) and words[0] not in _BUILTINS and words[0] not in _OPEN_KW",
     "    return bool(words) and words[0] not in _OPEN_KW", 'B5: a builtin-only ( read x ) & read as exec\'d (it keeps the argv)'),
    ('tl', "    if any(kind == 'op' for kind, _ in inner):\n        return False", "    if False:\n        return False",
     'B5/B6: `( a; b ) &` read as exec\'d (the subshell stays, keeps the argv)'),
    ('tl', "        i += 2 if re.fullmatch(r'\\d*[<>]+', val) else 1", "        i += 1",
     "B5: `( sleep N ) > f &` (a redirection target after the ')') read as a forked sibling"),
    ('tl', "_ARG_OPTS = set('FGgPUutd')", "_ARG_OPTS = set('FGgPUutdLs')", 'B5: -L read as a value option (the old set)'),
    ('tl', " and (b['bg'] or _long_lived(b['cmd']))", "",
     'B7: a finite foreground call in the same message read as a concurrent waiter (verifier: 17 of 41 sightings)'),
    ('tl', " and (b['bg'] or _long_lived(b['cmd']))", " and b['bg']", 'B7: two foreground looping waiters in one message missed'),
    ('tl', "    if any(w in ('while', 'until', 'for') for w in words):", "    if re.search(r'\\b(?:while|until|for)\\b', body):",
     "B7: the word 'while' inside a quoted commit message read as a loop"),
    ('tl', "Path(ROOT) / 'harness/kit/hangkit.py'", "Path(__file__).resolve().parent / 'hangkit.py'",
     'B16: hangkit found only beside the tool file (a copy needs the parent\'s import state)'),
    ('tl', "        if bounded or _LIVE.search(cond) or _LIVE.search(loop_body):", "        if bounded:",
     'B17: a waiter that checks the producer (kill -0 / pgrep / $SECONDS) flagged'),
    ('tl', "        if where is None:\n            continue\n", "        continue\n", 'B17: ORPHAN_WAIT never reported'),
    ('tl', "        if kw == 'for' or not re.search(r'\\bsleep\\b', loop_body):",
     "        if kw == 'for':", 'B17: an edit loop (no sleep) read as a marker waiter'),
    ('tl', "|\\[\\[?\\s+!?\\s*-[efsd]\\s", "", 'B17: a [ -f X ] marker waiter missed'),
    ('tl', "        found += orphan_lint(m.group(2)[1:-1], bounded or bool(m.group(1)))", "        pass",
     'B17: a bash -c waiter body not linted'),
    ('tl', "        found += orphan_lint(m.group(2)[1:-1], bounded or bool(m.group(1)))",
     "        found += orphan_lint(m.group(2)[1:-1], bounded)", 'B17: a timeout N bash -c bound ignored'),
    ('tl', "'PAST' if gone else 'RISK'", "'RISK'", 'B17: a stopped / aged orphan waiter stays a RISK forever'),
    ('tl', "            unbounded = (bool(inp.get('run_in_background')) if c.get('name') == 'Bash'",
     "            unbounded = (True if c.get('name') == 'Bash'", 'B17: a foreground Bash call (tool-bounded) counted'),
    ('tl', "                         else bool(inp.get('persistent')))", "                         else True)",
     'B17: a Monitor with timeout_ms (tool-bounded) counted'),
    ('tl', "        for f in orphan_lint(t):", "        for f in []:", 'B17: round_state scripts not linted for ORPHAN_WAIT'),
    ('tl', "waiter_lint(text, argv_visible=(f == '-'), name='' if f == '-' else Path(f).name) + orphan_lint(text):",
     "waiter_lint(text, argv_visible=(f == '-'), name='' if f == '-' else Path(f).name):", 'B17: --lint-waiters passes an orphan waiter'),
    ('tl', "        extra += parse_orphan_waits(t, Path(f).stem, now=now)", "        pass", 'B12: transcript ORPHAN_WAIT not scanned'),
    ('tl', "            events += parse_launch_fail(Path(f).read_text(errors='replace'), Path(f).name, f'joblog:{Path(f).parent.name}',\n"
           "                                        age_s=t_now - st_.st_mtime)", "            pass", 'B12: job logs not scanned for GONE at start'),
    ('tl', "    if len(lines) <= LAUNCH_LINES and all(_LAUNCH_FAIL.search(ln) for ln in lines):",
     "    if any(_LAUNCH_FAIL.search(ln) for ln in lines[:1]):", 'B18: a failure line followed by real output read as GONE'),
    ('tl', "        if not text.strip() and age_s is not None and age_s > LAUNCH_EMPTY_S:", "        if not text.strip():",
     'B18: a just-launched empty log read as GONE'),
    ('tl', "    if 'stallwatch' in name:\n        return []", "    if False:\n        return []",
     "B18: stallwatch's own (always empty) stdout read as a dead job"),
    ('tl', " and not _NOHUP_NOTE.match(ln)]", "]", "B18: a 'nohup: ignoring input' note hides the launch failure"),
    ('tl', "(143|137|124|126|127)\\b", "(143|137|124)\\b", 'B18: exit 126 / 127 (never started) not booked'),
    ('tl', "    'M17': (", "    'M98': (", 'B10/B18: the ORPHAN_WAIT mitigation missing from the catalogue'),
    ('tl', "RISK_KINDS = ('KAT_WALL', 'SILENT_LONG', 'CROSS_MATCH', 'SELF_MATCH', 'ORPHAN_WAIT', 'PUBLISH_STALE')",
     "RISK_KINDS = ('KAT_WALL', 'SILENT_LONG', 'CROSS_MATCH', 'SELF_MATCH', 'PUBLISH_STALE')", 'B10: ORPHAN_WAIT not a risk kind'),
    ('tl', "                tasks[uid.group(1)] = tsk.group(1)", "                pass", 'B17: a stopped orphan waiter never linked to its task'),
    ('tl', "                ends.setdefault(tid, True)", "                pass", 'B17: TaskStop / verdict of an orphan waiter ignored'),
    ('tl', "c.get('name') in {'Bash', 'Monitor'}", "c.get('name') == 'Bash'", 'B17: a persistent Monitor orphan waiter missed'),
    ('tl', "            if not cmd or _SELF_TEXT.search(cmd):", "            if not cmd:", 'B17: a command running this tool counted as an orphan waiter'),
    ('tl', "            if not cmd or _SELF_TEXT.search(cmd):", "            if not cmd or 'timeoutledger' in cmd:",
     "B17: the real waiter (its tail greps the regen log for 'timeoutledger:') skipped as this tool's own text"),
    ('tl', " or (ref is not None and t0 is not None and ref - t0 > CROSS_ALIVE_S)", "",
     'B17: an orphan waiter with no recorded end alive forever'),
    # ---- R36b H1 (verifier G1-timeouts-verify open list: surviving mutants and gaps, each caught by a named check)
    ('tl', " and not _NOHUP_NOTE.match(ln)]", " and not ln.startswith('nohup: ')]",
     "B18: nohup's own launch failure ('nohup: ./x.sh: Permission denied') skipped as a note (the cycle-2 filter)"),
    ('tl', "_NOHUP_NOTE = re.compile(r'nohup: (?:ignoring input|appending output|redirecting stderr)')",
     "_NOHUP_NOTE = re.compile(r'nohup: (?:appending output|redirecting stderr)')", "B18: 'nohup: ignoring input' not skipped"),
    ('tl', "LAUNCH_LINES = 3 ", "LAUNCH_LINES = 1 ", 'B18: a 2-line all-failure log not GONE'),
    ('tl', "LAUNCH_LINES = 3 ", "LAUNCH_LINES = 2 ", 'B18: a 3-line all-failure log not GONE'),
    ('tl', "LAUNCH_LINES = 3 ", "LAUNCH_LINES = 4 ", 'B18: a 4-line log read as a launch failure'),
    ('tl', "No such file or directory|cannot execute')", "No such file or directory')", "B18: 'cannot execute' dropped"),
    ('tl', "        if not text.strip() and age_s is not None and age_s > LAUNCH_EMPTY_S:",
     "        if age_s is not None and age_s > LAUNCH_EMPTY_S:", 'B18: a nohup-note-only log (the job was exec\'d) read as empty'),
    ('tl', "age_s > LAUNCH_EMPTY_S", "age_s >= LAUNCH_EMPTY_S", 'B18: an empty log at exactly LAUNCH_EMPTY_S read as GONE'),
    ('tl', "            if pos == toks[i - 1][0] + 1 and toks[i - 1][1:] == ('op', '('):\n                return False",
     "            return False", "B5: `( ( cmd ) ) &` (exec'd, probe_nested.out) read as a forked sibling"),
    ('tl', "            if pos == toks[i - 1][0] + 1 and toks[i - 1][1:] == ('op', '('):\n                return False",
     "            if False:\n                return False", "B5: '(( n )) &' arithmetic read as a nested subshell"),
    ('tl', "        return _exec_subshell(nested)", "        return True", 'B5: `( ( a; b ) ) &` read as exec\'d (the inner list keeps the argv)'),
    ('tl', "v for _, v in inner if not re.match(r'[A-Za-z_]\\w*=', v) and ", "v for _, v in inner if ",
     "B5: `( X=1 read x ) &` read as exec'd (an assignment prefix taken for the command)"),
    ('tl', "    return re.search(r'\\b(?:stallwatch|pidwait|watch)\\b|\\btail\\s+-[A-Za-z]*[fF]', unq) is not None",
     "    return False", 'B19: a foreground watcher / tail -f never long-lived'),
    ('tl', "        if (depth < 3 and val[:1]", "        if (depth < 0 and val[:1]", 'B19: no bash -c recursion in _cmd_words'),
    ('tl', "    unq = ' '.join(v for _, k, v in _tokens(body) if k == 'w' and v[:1] not in '\\'\"')", "    unq = body",
     "B19: a quoted 'tail -f' / 'stallwatch' counted as a watcher"),
    ('tl', "_MARKER = re.compile(_GREP_OPTS + r'(?:-[A-Za-z]*q", "_MARKER = re.compile(r'\\bgrep\\s+(?:-[A-Za-z]*q",
     'B17: grep -E -q / grep -s -q (-q not first) missed (the cycle-2 regex)'),
    ('tl', "(?:-[A-Za-z]*q[A-Za-z]*|--quiet)\\b'", "(?:-[A-Za-z]*q[A-Za-z]*)\\b'", 'B17: grep --quiet missed'),
    ('tl', "                     r'|' + _GREP_OPTS + r'--silent\\b'\n", "", 'B17: grep --silent missed'),
    ('tl', "                     r'|\\bgrep\\b[^;|&\\n]*>\\s*/dev/null'\n", "", 'B17: a grep ... >/dev/null marker missed'),
    ('tl', "|\\btest\\s+!?\\s*-[efsd]\\s')", "')", 'B17: a test -f marker missed'),
    ('tl', "            bm = _BODY_MARKER.search(loop_body)", "            bm = None",
     "B17: 'while true; do grep -q M f && break; sleep N; done' (marker in the body) missed"),
    ('tl', "or re.search(r'-[efsd]\\s+([^\\s;\\]]+)', where))", "or re.search(r'-[efsd]\\s+(\\S+)', where))",
     "B17: the test -f marker label keeps the ';' ('q.DONE;')"),
    ('tl', "(\\'[^\\']*\\'|\"(?:[^\"\\\\]|\\\\.)*\")', body):", "(\\'[^\\']*\\')', body):", 'B17: a double-quoted bash -c "..." body not linted'),
    ('tl', "_LIVE = re.compile(r'\\bkill\\s+-0\\b|", "_LIVE = re.compile(r'", 'B17: kill -0 not read as liveness'),
    ('tl', "|\\bpgrep\\b|\\bps\\s+-p\\b|", "|\\bps\\s+-p\\b|", 'B17: pgrep not read as liveness'),
    ('tl', "|\\bps\\s+-p\\b|\\bpidwait", "|\\bpidwait", 'B17: ps -p not read as liveness'),
    ('tl', "|\\bpidwait\\b|\\bSECONDS", "|\\bSECONDS", 'B17: pidwait not read as liveness'),
    ('tl', "|\\bSECONDS\\b|\\bdeadline", "|\\bdeadline", 'B17: $SECONDS not read as a bound'),
    ('tl', "\\bSECONDS\\b|\\bdeadline\\b'", "\\bSECONDS\\b'", 'B17: a deadline not read as a bound'),
    ('tl', "                   r'|\\s-(?:gt|ge|lt|le)\\s|", "                   r'|", 'B17: a numeric -gt bound not read'),
    ('tl', "|\\(\\([^)]*[<>]|", "|\\(\\(|", "B17: 'sleep $((RANDOM % 5))' read as a bound (the cycle-2 '((')"),
    ('tl', "|\\(\\([^)]*[<>]|", "|", "B17: an (( n++ > 60 )) bound not read"),
    ('tl', "|(?:^|[;&|(\\n]|\\bdo\\b|\\bthen\\b)\\s*wait\\b')", "|\\bwait\\b')", "B17: 'echo wait' read as liveness (the cycle-2 bare word)"),
    ('tl', "|(?:^|[;&|(\\n]|\\bdo\\b|\\bthen\\b)\\s*wait\\b')", "')", "B17: 'wait \"$P\" || break' not read as liveness"),
    ('tl', "_LIVE = re.compile(r'\\bkill", "_LIVE = re.compile(r'\\btimeout\\s|\\bkill",
     "B17: an in-body 'timeout N cmd' (bounds cmd, not the loop) read as liveness (the cycle-2 set)"),
    ('tl', "                         else bool(inp.get('persistent')))",
     "                         else bool(inp.get('persistent')) or not inp.get('timeout_ms'))",
     'B17: a Monitor without timeout_ms (schema default 300 s, cap 30 min) counted as unbounded'),
    ('tl', "    ref = max(refs) if refs else None\n    for tid, name, cmd, ts in cmds:",
     "    ref = min(refs) if refs else None\n    for tid, name, cmd, ts in cmds:",
     'B17: the reference time is the earlier of transcript end and now (a later now never ages a waiter)'),
    ('sw', "            self.first_pid_t, self.base, self.ever_moved, self.mis_logged = None, None, False, False\n            return ''",
     "            return ''", 'B20: no reset when the job is gone (a restarted job inherits the old instance)'),
    ('sw', "            self.first_pid_t, self.base, self.ever_moved, self.mis_logged = None, None, False, False\n            return ''",
     "            self.first_pid_t, self.base = None, None\n            return ''",
     'B20: the gone reset keeps ever_moved (the cycle-2 form: a hand-restarted job is never MISWIRED)'),
    ('sw', "        files = sig[len(sig) - len(a.work):]", "        files = sig", 'B20: --counter values read as --work files'),
    ('sw', "        if alive_s >= a.stall_s:\n            return f'--work and", "        if alive_s > a.stall_s:\n            return f'--work and",
     'B20: MISWIRED at exactly stall_s missed (relaunched instead)'),
    ('sw', "        if self.first_pid_t is not None and not set(pids) & self.mis_pids:",
     "        if self.first_pid_t is not None and set(pids) != self.mis_pids:", 'B20: a forked child restarts the baseline'),
    # ---- I1 (R36 cycle 4): the H1-timeouts-verify open list, each caught by the named check
    ('sw', "            self.first_pid_t, self.base, self.ever_moved, self.mis_logged = None, None, False, False\n            return ''",
     "            self.first_pid_t, self.base, self.ever_moved = None, None, False\n            return ''",
     'B20: OWN35 the gone reset keeps mis_logged (a hand-restarted, still mis-wired instance never logged)'),
    ('sw', "            self.first_pid_t, self.base, self.ever_moved, self.mis_logged = None, None, False, False\n            return ''",
     "            self.first_pid_t, self.base, self.ever_moved, self.mis_logged = None, None, False, True\n            return ''",
     'B20: OWN30 the gone reset sets mis_logged (the next MISWIRED never logged)'),
    ('tl', "    if len(lines) <= LAUNCH_LINES and all(", "    if len(lines) <= LAUNCH_LINES and any(",
     'B18: OWN36 one failure line plus real output read as GONE (any, not all)'),
    ('tl', "_NOHUP_NOTE = re.compile(r'nohup: (?:ignoring input|appending output|redirecting stderr)')",
     "_NOHUP_NOTE = re.compile(r'nohup: (?:ignoring input|redirecting stderr)')",
     "B18: OWN2 the macOS 'nohup: appending output' note hides the launch failure"),
    ('tl', "_NOHUP_NOTE = re.compile(r'nohup: (?:ignoring input|appending output|redirecting stderr)')",
     "_NOHUP_NOTE = re.compile(r'nohup: (?:ignoring input|appending output)')",
     "B18: the 'nohup: redirecting stderr' note hides the launch failure"),
    ('tl', "    if words[:1] == ['exec']:", "    if False:", "B5: OWN19 no exec handling (a bare `( exec ) &` read as exec'd)"),
    ('tl', "        return len(words) > 1", "        words = words[1:]",
     "B5: the cycle-3 exec strip (`( exec read x ) &` read as a sibling; probe_exec.out shows /usr/bin/read exec'd)"),
    ('tl', "        return len(words) > 1", "        return len(words) > 0", "B5: a bare `( exec ) &` read as exec'd"),
    ('tl', "and not re.match(r'\\d*[<>&]', v)]", "]", 'B5: OWN20 a leading redirection word taken for the command (`( <f read x ) &`)'),
    ('kat', "    return any(k in named for k in by_" "assert), by_assert, by_raise, named",
     "    return bool(by_assert), by_assert, by_raise, named", 'B21: any failing check counted, not the named one'),
    ('kat', "    return any(k in named for k in by_" "assert), by_assert, by_raise, named",
     "    return bool(by_assert or by_raise), by_assert, by_raise, named", 'B21: a raise counted as a catch'),
    ('kat', "    return any(k in named for k in by_" "assert), by_assert, by_raise, named",
     "    return any(k in why for k in by_assert), by_assert, by_raise, named", "B21: a tag prefix ('B1' in 'B10') counted"),
]


def main(argv):
    if {'-h', '--help'} & set(argv):
        print(__doc__)
        return 0
    if argv[:1] == ['--fresh-b12']:              # B16: run B12 on a tool copy in THIS (fresh) interpreter, report as JSON
        try:
            _, ok, det = b12(load(Path(argv[1])), load(SRC['sw']))
            print(json.dumps({'ok': bool(ok), 'raised': None}))
        except (Exception, SystemExit) as e:     # noqa: BLE001 — the B16 property failing; reported, never re-raised
            print(json.dumps({'ok': False, 'raised': f'{type(e).__name__}: {str(e)[:100]}'}))
        return 0
    res = kats(load(SRC['tl']), load(SRC['sw']))
    for k, ok, d, _ in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:240]}")
    caught = 0
    for mod, a, b, why in MUTANTS:
        src = SRC[mod].read_text()
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        with tempfile.TemporaryDirectory(prefix='r36b-mut-') as d:
            cp = Path(d) / SRC[mod].name
            cp.write_text(src.replace(a, b))
            try:
                T = load(cp) if mod == 'tl' else load(SRC['tl'])
                S = load(cp) if mod == 'sw' else load(SRC['sw'])
                if mod == 'kat':                  # I1: a planted runner defect is judged by the COPY's own B21
                    K = load(cp)
                    r = kats(T, S)[:-1] + [(*K.b21(T, S), False)]
                else:
                    r = kats(T, S)
                dead, by_assert, by_raise, named = attribute(r, why)
            except (Exception, SystemExit) as e:  # noqa: BLE001 — a module that does not even load: not an assertion
                dead, by_assert, by_raise, named = False, [], [f'load {type(e).__name__}'], mutant_tags(why)
        caught += dead
        tag = 'caught  ' if dead else ('RAISED  ' if by_raise else 'SURVIVED')
        print(f"  {tag} {why}  [assert: {','.join(by_assert) or '-'}; named {'/'.join(sorted(named)) or '-'}"
              f"{' | raised ' + ','.join(by_raise) if by_raise else ''}]")
    good = all(ok for _, ok, _, _ in res) and caught == len(MUTANTS)
    print(f'r36b timeouts KATs: {sum(bool(ok) for _, ok, _, _ in res)}/{len(res)} ok · planted defects caught by assertion '
          f'{caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
