#!/usr/bin/env python3
"""timeoutledger.py — R36 (user 2026-11-30: "create mechanism to keep track on tasks which gets timed-out - and fix those
timed-out tasks and also track tasks which risks of getting timed-out and mitigate strategies for such tasks - objective
is to make sure that ... no agentic/non-agentic tasks/job should terminate prematurely. This objective should be followed
for all rounds"): the premature-termination ledger, parent rft §0.13, child rft §0.5. Standing, every round.

hangkit / stallwatch / liveness_lint (r29) PREVENT hangs; nothing recorded the terminations that still happened, so the
same class came back round after round (go test -timeout kills R34-R35, exit 143 on detached fetches R26-R29, agents
ended by an API error R25-R30, 28 stallwatch 'STUCK DEAD' alarms R34-R36 for jobs that had simply finished). This
tool keeps one ledger, harness/loop/TIMEOUTS.json:

  events    every premature termination found, one row per (class, task): OPEN until triaged as fixed (a commit and
            the KAT that holds it), mitigated (a catalogued strategy now in force), false_alarm (why), external (outside
            our control, with the resume path) or carried (to a named round). Never deleted; a repeat SIGHTING bumps count (a transcript that quotes a
            pipeline line again is a sighting, not a new event; first_seen keeps the earliest).
  at_risk   every pipeline KAT step whose measured wall is near its kill limit (hangkit.budget_timeout of its
            STEP_BUDGETS row): RISK at >= RISK_FRAC of the limit (it gets killed on a slow day), DRIFT over its own row
            (the budget no longer describes it). A RISK row is OPEN until a mitigation is recorded.
  mitigations  the catalogue M1..M16 (what to do, the instrument that does it).

R36b classes (found in this session; each has a detector here, a mitigation and a KAT case, test_timeouts_r36b.py):
  WATCH_MISWIRED  stallwatch was started with a --work file the job never writes: it read a healthy job as STALLED and
                  restarted it. stallwatch now reports MISWIRED early (absent --work after min(stall_s/4, 300 s) with the
                  pid alive) and holds the relaunch; parse_stallwatch books the 'MISWIRED' line as this event (M13)
  CROSS_MATCH     (R36b fix; replaces the R36b SELF_MATCH premise, refuted on this host) a `pgrep -f` waiter / `pkill -f`
                  whose pattern ALSO matches another long-lived process's argv: a second waiter, a monitor loop, a
                  stallwatch --match, a bash -c / nohup wrapper, or a forked sibling subshell of the same command (a
                  `( .. ) &` or `| while read`, which keeps the shell's argv). 'Wait until gone' then never ends, and pkill
                  hits the wrong process. macOS/BSD pgrep and pkill never match the caller or its ancestors (pgrep(1):
                  'By default, the current pgrep or pkill process and all of its ancestors are excluded'), so a waiter
                  cannot match its own shell. waiter_lint() over ~/derohe-persist/round_state/*.sh (latent: RISK rows)
                  and parse_bash_waiters() over the agentic Bash / Monitor commands, including cross-command matches
                  against background commands still alive (it ran: an event) (M12, M16)
  SELF_MATCH      only with -a (pgrep(1): 'Include process ancestors in the match list'): the pattern matches the waiter's
                  own shell. GNU procps (Linux) semantics, where ancestors are not excluded, are NOT modelled: no procps
                  manual is on this host to cite (M16)
  AGENT_ABORT     (extended) a workflow task-notification whose <usage> shows agents_error > 0 or agents_empty_result > 0,
                  or whose <result> holds null agent results, is an AGENT_ABORT event naming the workflow run id (M14)
  ORPHAN_WAIT     (R36b cycle 2; real case 2026-11-30: a background `until grep -q MARKER LOG; do sleep 30; done` waited
                  on a regen whose script never started, 'nice: ./SCRIPT: Permission denied' being the whole log) a marker
                  waiter (a while/until loop whose condition is a grep [opts] -q / --quiet / >/dev/null, [ -f ] or
                  test -e on a marker, or whose body breaks on one, and whose body sleeps) with no producer-liveness
                  check in its condition or body (kill -0 PID, pgrep / ps -p of the producer, pidwait, a deadline:
                  $SECONDS, a numeric -lt/-gt or (( < )) bound, wait at a command position; only a `timeout N bash -c`
                  WRAPPER bounds the loop): it waits forever once the producer is gone. orphan_lint() over
                  round_state/*.sh (RISK rows) and the agentic background Bash / persistent Monitor commands (RISK while
                  alive, PAST once ended; a foreground call or any non-persistent Monitor is bounded by the tool: this
                  harness's Monitor timeout_ms defaults to 300 s and is capped at 30 min). Its twin event: GONE at start,
                  a job log whose only content is a launch failure ('Permission denied', 'command not found', 'No such
                  file or directory', 'cannot execute' on its first line(s), nohup's own 'nohup: ./x.sh: ...' included;
                  only nohup's benign notes are skipped) or that is still empty LAUNCH_EMPTY_S after it was written, and
                  a background task that ends with exit code 126 / 127 (not executable / not found) (M17)
  SILENT_LONG     a check-in 'still running after D, with no new output for D' (D = 'Nm', 'Nh Nm' or 'Nh'; R36b fix: 114
                  of 279 real check-ins carry hours) is a RISK row (kind SILENT_LONG, not an event) until a notification
                  for the same task id, in any scanned transcript, ends it with a verdict (completed/failed/killed) or a
                  TaskStop result; then merge marks it 'cleared'. A task with no check-in and no verdict for
                  max(2 x its last running time, 24 h) is gone without a notification (session restart or end): level
                  AGED, kept in the ledger, not a --check failure (M15)

Sources (`--scan`; each parser is a pure function of the text, the KAT feeds them fixtures):
  pipeline   ~/derohe-persist/round_state/*/pipeline*.out: go 'panic: test timed out after', hangkit 'Hung', a step
             rc -9/137 (SIGKILL), -15/143 (SIGTERM), 124 (timeout); 'kats INFO kat=... secs=' feeds at_risk
  stallwatch ~/derohe-persist/round_state/*/stallwatch*.log: STALLED, OVERMEM, 'STUCK DEAD' (UNMARKED_END when the
             job's own output ended normally: a false alarm whose fix is --done-pattern, M6)
  agentic    the coordinator's session transcripts (~/.claude/projects/<project>/*.jsonl): a task-notification with
             status killed, failed with exit code 143 / 137 / 124, 'Agent terminated early', a Monitor script killed,
             a foreground tool call 'timed out after'; R36b: workflow <usage> agents_error / agents_empty_result /
             null results (AGENT_ABORT), check-ins 'still running after D' (SILENT_LONG risk), Bash / Monitor tool
             commands with a cross-matching (or -a self-matching) pgrep/pkill -f waiter (CROSS_MATCH / SELF_MATCH)
  scripts    ~/derohe-persist/round_state/*.sh: cross-matching pgrep/pkill -f waiters (CROSS_MATCH / SELF_MATCH risk rows)
             and marker waiters without a producer-liveness check (ORPHAN_WAIT risk rows)
  job logs   ~/derohe-persist/round_state/*.{log,out} and */*.{log,out} (not stallwatch's own), at most 4 KiB: a launch
             failure as the whole log, or empty past LAUNCH_EMPTY_S (GONE at start)
  runs       R36d: harness/loop/runs/pipeline_*.jsonl (every fix_build_verify run of every round, in the tree): each stage
             FAIL is a GATE_FAIL 'stage s' closed by a later run passing s; a run with no done event is UNMARKED_END
             unless it is the newest run and still being written (PIPE_LIVE_S)
  run lines  R36e: every job log above, in time order: 'harness/kat/X.py rc=N' and 'regen pass K rc=N' lines; a nonzero
             rc is a GATE_FAIL 'kat X' / 'regen' closed by the LAST later line of the same KAT / regen passing (rc 0)
  syncs      R36e: ~/derohe-persist/sync_*/sync.log (beside round_state): each 'FAILED' line is a GATE_FAIL 'sync';
             closed when that folder's report.json is newer and records no check hit and readme_round ok
Privacy: the ledger stores task labels and source KINDS with a session id prefix, never a path, address or host
(privkit.IPV4 / home-path scrub applied to every label).

  python3 -I harness/kit/timeoutledger.py --scan [--write]   find events + risks, merge into the ledger
  python3 -I harness/kit/timeoutledger.py --triage KEY --as fixed --ref COMMIT --mitigation M6 --note TEXT
  python3 -I harness/kit/timeoutledger.py --check            exit 1 on any OPEN event or OPEN risk (hermetic: reads
                                                             the committed ledger only; regen_round runs it)
  python3 -I harness/kit/timeoutledger.py --md               harness/loop/TIMEOUTS.md, the readable view
  python3 -I harness/kit/timeoutledger.py --lint-waiters F..  CROSS_MATCH / SELF_MATCH / ORPHAN_WAIT lint of shell scripts ('-' = a command on stdin,
                                                             linted as a Bash-tool command); exit 1 on a finding
"""
import argparse, calendar, glob, hashlib, json, os, re, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
LEDGER = 'harness/loop/TIMEOUTS.json'
MD = 'harness/loop/TIMEOUTS.md'
BUDGETS = 'harness/loop/STEP_BUDGETS.json'
STATE = Path(os.path.expanduser('~/derohe-persist/round_state'))
SESSIONS = Path(os.path.expanduser('~/.claude/projects'))
END_RX = r'done\s+END|ALL_STEPS_DONE|RECHECK_DONE|\.DONE\b'
RISK_FRAC = 0.8                       # >= 80 % of the kill limit: one slow (contended) run away from a kill
CLASSES = ('TIMEOUT', 'SIGKILL', 'SIGTERM', 'STALL', 'OVERMEM', 'UNMARKED_END', 'GONE', 'AGENT_ABORT', 'WATCH_MISWIRED',
           'CROSS_MATCH', 'SELF_MATCH', 'ORPHAN_WAIT', 'GATE_FAIL', 'FG_MOVED', 'LOG_MISWIRED')
RISK_KINDS = ('KAT_WALL', 'SILENT_LONG', 'CROSS_MATCH', 'SELF_MATCH', 'ORPHAN_WAIT', 'PUBLISH_STALE')
TRIAGE = ('fixed', 'mitigated', 'false_alarm', 'external', 'carried')

MITIGATIONS = {
    'M1': ('run in the background, never a foreground call past 600 s; wait with a run_in_background until-loop '
           '(foreground sleep is blocked)', 'the coordinator (rft §0.13 rule 3)'),
    'M2': ('detach a long job from the session: start_new_session, stdin DEVNULL, SIGHUP default, its own log '
           '(a session restart sends SIGTERM 143 to its background shells)', 'round_state/*/launch.py pattern'),
    'M3': ('make it resumable: done_<step> / journal markers, idempotent steps, a resume script that skips done work',
           'drive.sh done_ markers, gt journal, rft §0.10'),
    'M4': ('watch WORK, not heartbeats: stallwatch --work/--counter with --stall-s, alert or relaunch',
           'harness/kit/stallwatch.py'),
    'M5': ('bound every child: hangkit.run_bounded kills the whole process group with a diagnosis (no macOS timeout '
           'binary; subprocess timeout kills only the child)', 'harness/kit/hangkit.py'),
    'M6': ('give the watcher the job\'s own end marker (--done FILE or --done-pattern REGEX over the job log) so a '
           'normal end is DONE, not STUCK DEAD', 'stallwatch --done-pattern (R36)'),
    'M7': ('chunk a long call (go test alternatives per call FLAKY_CHUNK, katmut.Reach scoping, fewer mutants per run)',
           'fix_build_verify FLAKY_CHUNK, harness/kit/katmut.py'),
    'M8': ('re-derive the budget from three measured project-only runs (never raise it by hand)',
           'harness/kit/stepbudget.py derive / --landed'),
    'M9': ('agents: checkpoint results to disk as they land, resume the same agent (SendMessage) or the workflow '
           '(resumeFromRunId) instead of restarting; never trust a dead agent\'s partial claims', 'rft §0.13 rule 5'),
    'M10': ('external stop (login expired, spend limit, a user restart): push-notify the user at once, resume from the '
            'markers after; record what was lost', 'PushNotification, rft §0.13 rule 6'),
    'M11': ('signals: background jobs of a non-interactive shell ignore SIGINT; stop our own jobs with SIGTERM and '
            'handle it (term_as_exit) so finally blocks run', 'playbooks/gtlib.py term_as_exit'),
    'M12': ('never wait on a pattern: a pgrep -f / pkill -f pattern matches every live process whose argv carries it '
            '(another waiter, a monitor loop, stallwatch --match, a bash -c / nohup wrapper, a forked sibling subshell); '
            'wait on the PID', 'harness/kit/pidwait.py'),
    'M13': ('wire the watch to the file the job really appends (or its progress counter) and read the first check: '
            'stallwatch reports MISWIRED within min(stall_s/4, 300 s) and holds the relaunch until the wiring is fixed',
            'stallwatch MISWIRED state (R36b)'),
    'M14': ('a workflow with agents_error / agents_empty_result / null results: read its journal, re-run only the failed '
            'agents (Workflow resumeFromRunId replays the rest from cache), never accept a null result as done',
            'workflow journal + resumeFromRunId, rft §0.13 rule 5'),
    'M15': ('a silent check-in is a question, not a wait: read the output file and the process within that check-in; '
            'long jobs print a progress line at least every 10 min (or run under stallwatch --work) so silence means hung',
            'timeoutledger SILENT_LONG risk rows (R36b)'),
    'M16': ('lint every waiter before launch (CROSS_MATCH: its pattern also in another live process\'s argv; SELF_MATCH: '
            'pgrep/pkill -a, which on macOS is the only way to match the caller\'s own shell); wait on the PID (pidwait); '
            'never pkill -f a pattern a watcher, wrapper or second waiter also carries; [x]yz only hides the pattern from '
            'waiters written the same way, not from stallwatch --match or the job\'s wrapper',
            'timeoutledger --lint-waiters (R36b)'),
    'M17': ('wait on the producer PID (kill -0) and check the marker after it exits; chmod +x generated scripts; verify '
            'the first log line after launch (a launch failure is the whole log: Permission denied / command not found)',
            'timeoutledger ORPHAN_WAIT lint + GONE-at-start (R36b cycle 2)'),
    # R36c (user 2026-12-01, the objective repeated; rft §0.13 point 6, child §0.5): classes met in R36 after cycle 4
    'M18': ('launch every long job through harness/kit/launchjob.py start: chmod +x, the log is the script\'s own '
            '<stem>.log (never /dev/null; a script that reads its own log refuses any other), a .pid file, the first log '
            'line checked (launch failure / empty -> exit 3 / 4)', 'launchjob.py start + timeoutledger LOG_MISWIRED (R36c)'),
    'M19': ('a command whose measured wall can pass the session\'s foreground tool limit (120 s) runs in the background '
            'from the start and is waited on by PID; a foreground call moved to the background is triaged, never ignored',
            'timeoutledger FG_MOVED (R36c) + STEP_BUDGETS'),
    'M20': ('every waiter prints a heartbeat (elapsed, log size, last line) at least every 10 min and is bounded '
            '(launchjob.py wait --every 600 --max): a check-in never meets a silent waiter, a waiter never outlives its job',
            'launchjob.py wait + timeoutledger SILENT_LONG'),
    'M21': ('a failed gate / step is a ledger event (GATE_FAIL) the moment it is logged; it closes as fixed only when a '
            'LATER run of the same kind passes that gate (the ref names that run)', 'timeoutledger GATE_FAIL (R36c)'),
    'M22': ('a published copy that stopped updating while its source moved (a check silently refusing it every sync) '
            'is a RISK row until the cause is fixed in-round', 'timeoutledger PUBLISH_STALE (R36c)'),
}

_HOME = re.compile(r'(/Users|/home)/[^/\s"\']+')
_IP = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b')


_TMP = re.compile(r'/private/tmp/[^\s"\'&;]+|/tmp/[^\s"\'&;]+')
_PROJ = re.compile(r'-Users-[^-/\s]+-')
_DADDR = re.compile(r'\b(?:dero|deto)i?1[0-9a-z]{20,}')          # R36b: a wallet / integrated address in a pattern
_HEX64 = re.compile(r'\b([0-9a-f]{12})[0-9a-f]{52}\b')            # R36b: a full SCID / key / txid -> 12-hex prefix


def scrub(s, n=140):
    s = _TMP.sub('<tmp>', str(s))
    s = _PROJ.sub('-<user>-', s)
    s = _DADDR.sub('<wallet>', s)
    s = _HEX64.sub(r'\1…', s)
    s = _HOME.sub('~', s)
    s = s.replace('&amp;', '&')
    s = _IP.sub(lambda m: m.group(0) if m.group(0).startswith('127.0.0.1') else '<addr>', s)
    return re.sub(r'\s+', ' ', s).strip()[:n]


def key(cls, task):
    return hashlib.sha1(f'{cls}|{task}'.encode()).hexdigest()[:10]


def ev(cls, task, source, at=None):
    task = scrub(task)
    return {'key': key(cls, task), 'class': cls, 'task': task, 'source': source, 'at': at}


# ---------------------------------------------------------------- parsers (pure)
_TS = re.compile(r'^\[(\d{4}-\d\d-\d\dT[\d:]+)')
_GO_TO = re.compile(r'panic: test timed out after (\S+)')
_STEP_RC = re.compile(r'(?:kat|step|cmd)=(\S+).*?\brc=(-9|137|-15|143|124)\b')


def parse_pipeline(text, source):
    out = []
    for ln in text.splitlines():
        m = _TS.match(ln)
        at = m.group(1) if m else None
        g = _GO_TO.search(ln)
        if g:
            pkg = re.search(r'(\./[\w/.-]+/)', ln)
            out.append(ev('TIMEOUT', f"go test {pkg.group(1) if pkg else '?'} timed out after {g.group(1)}", source, at))
        if re.search(r'\bHung\b', ln) and 'hangkit' not in ln:
            st = re.search(r'\]\s+(\S+)', ln)
            out.append(ev('TIMEOUT', f"pipeline step {st.group(1) if st else '?'} Hung (hangkit limit)", source, at))
        r = _STEP_RC.search(ln)
        if r:
            cls = {'-9': 'SIGKILL', '137': 'SIGKILL', '-15': 'SIGTERM', '143': 'SIGTERM', '124': 'TIMEOUT'}[r.group(2)]
            out.append(ev(cls, f'pipeline {r.group(1)} rc {r.group(2)}', source, at))
    return out


def kat_walls(text):
    """{kat path: secs} from 'kats INFO kat=X rc=.. secs=Y' lines (the last reading wins)."""
    return {k: s for k, (s, _) in kat_readings(text).items()}


def kat_readings(text):
    """{kat path: (secs, contention factor)}: R36 (run 9) the pipeline's kill limit of a KAT is hangkit.budget_timeout
    (row) x max(1, contention_factor) of its stage (fix_build_verify.step_timeout); the factor is the last
    'contention_factor=F' line before the KAT's own line (1.0 when none). The last reading of a KAT wins."""
    w, cf = {}, 1.0
    for m in re.finditer(r'contention_factor=([\d.]+)|kat=(\S+\.py) rc=-?\d+ secs=([\d.]+)', text):
        if m.group(1):
            cf = float(m.group(1))
        else:
            w[f'harness/kat/{m.group(2)}'] = (float(m.group(3)), cf)
    return w


def parse_stallwatch(text, source, job_log_text=None):
    """STALLED / OVERMEM are real; 'STUCK DEAD' after the job's own log shows its normal end is UNMARKED_END."""
    out = []
    match = re.search(r"match='([^']+)'", text)
    job = match.group(1) if match else '?'
    ended_ok = bool(job_log_text and re.search(END_RX, job_log_text))
    for ln in text.splitlines():
        at = ln.split(' ', 1)[0] if ln[:4].isdigit() else None
        if ' STALLED' in ln:
            out.append(ev('STALL', f'stallwatch {job}: no work moved', source, at))
        elif ' OVERMEM' in ln:
            out.append(ev('OVERMEM', f'stallwatch {job}: over its rss limit', source, at))
        elif 'STUCK DEAD' in ln:
            cls = 'UNMARKED_END' if ended_ok else 'GONE'     # GONE: ended, the cause not proven by its log
            out.append(ev(cls, f'stallwatch {job}: job gone without a done marker', source, at))
        elif ' MISWIRED' in ln:                              # R36b: the watch, not the job, is wrong (M13)
            out.append(ev('WATCH_MISWIRED', f'stallwatch {job}: --work wired to a file the job does not write', source, at))
    return out


_NOTE = re.compile(r'<status>(killed|failed)</status>\\n<summary>(.*?)</summary>')


def parse_transcript(text, session):
    """one event per (class, label): killed tasks, exit 143/137/124, agents terminated early, tool calls timed out."""
    out, src = [], f'agentic:{session[:8]}'
    for line in text.splitlines():
        if 'task-notification' not in line and 'timed out after' not in line:
            continue
        ts = re.search(r'"timestamp":"([^"]+)"', line)
        at = ts.group(1)[:19] if ts else None
        if '<usage>' in line:                  # R36b, before the guard: a workflow ABOUT this tool still reports its errors
            out += parse_workflow_usage(line, src, at)
        if 'timeoutledger' in line or 'TIMEOUTS.' in line:     # this tool's own output, re-read: never evidence
            continue
        result = '"tool_result"' in line or 'toolUseResult' in line
        for st, summ in _NOTE.findall(line):
            lab = re.search(r'(?:command|Agent|Monitor|Workflow)\s+\\"(.*?)\\"', summ)
            label = lab.group(1) if lab else summ[:80]
            if 'terminated early' in summ:
                why = re.search(r'API error: ([^·\\]+)', summ)
                out.append(ev('AGENT_ABORT', f"agent '{label}': {why.group(1).strip() if why else 'terminated early'}", src, at))
            elif st == 'killed' or 'was stopped' in summ:
                out.append(ev('SIGTERM', f"task '{label}' stopped", src, at))
            else:
                c = re.search(r'exit(?: code)? (143|137|124|126|127)\b', summ)
                if c and c.group(1) in ('126', '127'):             # R36b cycle 2: never started (GONE at start, M17)
                    out.append(ev('GONE', f"task '{label}' failed at launch (exit {c.group(1)}: "
                                  f"{'not executable' if c.group(1) == '126' else 'command not found'})", src, at))
                elif c:
                    out.append(ev({'143': 'SIGTERM', '137': 'SIGKILL', '124': 'TIMEOUT'}[c.group(1)],
                                  f"task '{label}' exit {c.group(1)}", src, at))
        if not result:                     # a tool CALL (its command text) or prose quoting a timeout is not one
            continue
        for m in re.finditer(r'Command timed out after ([\w. ]+?)(?:\\n|")', line):
            out.append(ev('TIMEOUT', f'foreground tool call timed out after {m.group(1)}', src, at))
        for d in sorted(set(re.findall(r'(?:panic: test timed out after|timed out after) (\d+m\d+s)', line))):
            out.append(ev('TIMEOUT', f'go test timed out after {d} (pipeline output read in-session)', src, at))
    return out


# a notification as delivered (one JSON escape level: '\\n'); a copy quoted inside a tool's output is escaped twice
# ('\\\\n') and never matches, so a transcript grep read back in-session is not a second sighting
_WF = re.compile(r'<task-notification>\\n<task-id>(?:(?!</task-notification>).)*?<usage>(?:(?!</task-notification>).)*?</usage>')


def parse_workflow_usage(text, src, at=None):
    """R36b (AGENT_ERROR): one AGENT_ABORT per workflow notification whose <usage> shows agents_error > 0 or
    agents_empty_result > 0, or whose <result> holds null agent results; the label names the workflow and its run id."""
    out = []
    for m in _WF.finditer(text):
        blk = m.group(0)
        n_err = int((re.search(r'<agents_error>(\d+)<', blk) or [0, 0])[1])
        n_empty = int((re.search(r'<agents_empty_result>(\d+)<', blk) or [0, 0])[1])
        res = re.search(r'<result>(.*?)</result>', blk, re.S)
        n_null = len(re.findall(r'(?<=[\[,])\s*null\s*(?=[,\]])', res.group(1))) if res else 0
        if not (n_err or n_empty or n_null):
            continue
        name = re.search(r'(?:workflow|Workflow)\s+\\?"(.*?)\\?"', blk)
        run = re.search(r'\b(wf_[0-9a-f]{6,}(?:-[0-9a-f]+)?)', blk)
        why = re.search(r'<failures>[^:<]*?failed: ([^.<\\]{1,28})', blk)
        label = (f"workflow '{(name.group(1) if name else '?')[:40]}' run {run.group(1) if run else '?'}: "
                 f"agents_error {n_err} · empty {n_empty} · null {n_null}"
                 + (f" ({why.group(1).strip()})" if why else ''))
        out.append(ev('AGENT_ABORT', label, src, at))
    return out


_TASK = re.compile(r'<task-notification>\\n<task-id>([\w-]+)</task-id>(.*?)</summary>')
# R36b fix: a check-in states its durations as 'Nm', 'Nh Nm' or 'Nh' (279 real check-ins: 165 'Nm', 114 with hours); the
# minutes-only parser dropped every job silent for an hour or more, i.e. exactly the riskiest ones
_DUR = r'(\d+h(?:\s*\d+m)?(?:\s*\d+s)?|\d+m(?:\s*\d+s)?|\d+s)'
_CHECKIN = re.compile(r'still running after ' + _DUR + r', with no new output for ' + _DUR)
_LINE_TS = re.compile(r'"timestamp":"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)')
_ENDED = re.compile(r'<status>(completed|failed|killed)</status>')
SILENT_AGE_S = 86400          # floor of the age-out window (check-ins back off: 1 h, 2 h, 4 h ... apart while a task runs)
CROSS_ALIVE_S = 86400         # a background command with no recorded end counts as alive this long after its launch


def dur_s(s):
    """'19h 13m' / '1h' / '45m' / '30s' -> seconds."""
    return sum(int(n) * {'h': 3600, 'm': 60, 's': 1}[u] for n, u in re.findall(r'(\d+)([hms])', s or ''))


def _epoch(ts):
    try:
        return calendar.timegm(time.strptime(str(ts)[:19], '%Y-%m-%dT%H:%M:%S'))
    except (TypeError, ValueError):
        return None


def ended_tasks(text):
    """task ids a transcript ends with a verdict: a notification with status completed / failed / killed, or a TaskStop
    result ('Successfully stopped task: ID', which sends no notification). Pure."""
    out = set(re.findall(r'Successfully stopped task: ([\w-]+)', text))
    out.update(tid for tid, body in _TASK.findall(text) if _ENDED.search(body))
    return out


def parse_silent(text, session, now=None, ended=()):
    """R36b (SILENT_LONG): RISK rows for background tasks with a check-in 'still running after D, with no new output for
    D' (D = 'Nm', 'Nh Nm' or 'Nh') and no verdict: no notification ending them (completed / failed / killed) and no
    TaskStop result, in this transcript or in `ended` (task ids ended in any other transcript: a resumed session).
    The longest silence seen is kept. Age-out: check-ins keep coming while a task runs (each about as far after the last
    as the task's running time then), so a task with no check-in and no verdict for max(2 x its last running time,
    SILENT_AGE_S) before the reference time (the transcript's last timestamp, or `now` when later) is gone without a
    notification (a session restart or end); its row turns level AGED (kept in the ledger and the md, not a --check
    failure; M15: read its output file once). Pure."""
    done = ended_tasks(text) | set(ended)
    open_, last, last_ts = {}, {}, None
    for line in text.splitlines():
        m = _LINE_TS.search(line)
        if m and (last_ts is None or m.group(1) > last_ts):
            last_ts = m.group(1)
        if 'task-id' not in line:
            continue
        for tid, body in _TASK.findall(line):
            c = _CHECKIN.search(body)
            if not c or tid in done:
                continue
            run_s, quiet_s = dur_s(c.group(1)), dur_s(c.group(2))
            if m:
                last[tid] = (m.group(1), run_s)
            old = open_.get(tid)
            if old is None or quiet_s > old['secs']:
                lab = re.search(r'(?:command|Agent|Monitor|Workflow)\s+\\?"(.*?)\\?"', body)
                step = scrub(f"bg task '{(lab.group(1) if lab else '?')[:70]}' ({session[:8]}/{tid})")
                open_[tid] = {'key': key('SILENT_LONG', f'{session[:8]}/{tid}'), 'level': 'RISK', 'kind': 'SILENT_LONG',
                              'step': step, 'secs': quiet_s, 'running_s': run_s, 'budget_s': None,
                              'limit_s': None, 'frac_of_limit': None}
    refs = [x for x in (_epoch(last_ts) if last_ts else None, _epoch(now) if now else None) if x is not None]
    ref = max(refs) if refs else None
    for tid, r in open_.items():
        at, run_s = last.get(tid, (None, r['running_s']))
        t = _epoch(at) if at else None
        if ref is not None and t is not None and ref - t > max(2 * run_s, SILENT_AGE_S):
            r['level'] = 'AGED'
            r['aged_s'] = int(ref - t)
    return [r for _, r in sorted(open_.items())]


# ---------------------------------------------------------------- waiter lint: CROSS_MATCH / SELF_MATCH
# macOS / BSD semantics, from this host's /usr/share/man/man1/pgrep.1: '-a  Include process ancestors in the match list.
# By default, the current pgrep or pkill process and all of its ancestors are excluded' and 'a running pgrep or pkill
# process will never consider itself as a potential match'. So a waiter never matches its own shell (nor a `bash -c` or
# a script that runs it): the hazards are OTHER processes whose argv carries the pattern (CROSS_MATCH), and -a
# (SELF_MATCH). GNU procps semantics (Linux) are not modelled: no procps manual is present on this host to cite.
_SEP = set(';|&()\n')
_ARG_OPTS = set('FGgPUutd')            # options that take a value (pgrep.1 SYNOPSIS: -F -G -P -U -d -g -t -u)
_SIGNAL = re.compile(r'-(?:\d+|[A-Z][A-Z0-9]+)$')       # pkill's first argument -9 / -HUP: a signal, not options
_OPEN_KW = ('while', 'until', 'for', 'if', 'case', 'select', '{')
_CLOSE_KW = ('done', 'fi', 'esac', '}')
_CMD_AFTER = ('do', 'then', 'else', 'elif', '!', 'time', 'while', 'until', 'if', '{')
# a long-lived process that is not the job: a loop, a waiter, a watcher, a sleeper, a `bash -c` / nohup wrapper
_WATCHER = re.compile(r'\b(?:stallwatch|pgrep|pkill|pidwait|sleep|watch)\b|\btail\s+-[A-Za-z]*[fF]'
                      r'|\b(?:bash|sh|zsh)\s+(?:-\w+\s+)*-c\b|(?:^|[;&|(\s])(?:while|until|for)\s')


def _pg_calls(text):
    """[(start, end, tool, flags, pattern)] for each pgrep/pkill invocation in a shell text (flags: the option letters)."""
    out = []
    for m in re.finditer(r'(?<![\w./-])(pgrep|pkill)(?=\s)', text):
        i, toks, cur, q = m.end(), [], '', None
        while i < len(text):
            ch = text[i]
            if q:
                if ch == q:
                    q = None
                elif ch == '\\' and q == '"' and i + 1 < len(text):
                    i += 1
                    cur += text[i]
                else:
                    cur += ch
            elif ch in '"\'':
                q = ch
            elif ch.isspace() and ch != '\n':
                if cur:
                    toks.append(cur)
                    cur = ''
            elif ch in _SEP or (ch == '>' and not cur) or ch == '`':
                break
            else:
                cur += ch
            i += 1
        if cur:
            toks.append(cur)
        flags, pat, skip = '', None, False
        for n, t in enumerate(toks):
            if skip:
                skip = False
                continue
            if n == 0 and m.group(1) == 'pkill' and _SIGNAL.match(t):
                continue
            if t.startswith('-') and len(t) > 1 and pat is None:
                fl = t[1:]
                flags += fl
                skip = fl[-1:] in _ARG_OPTS
                continue
            pat = t
            break
        out.append((m.start(), i, m.group(1), flags, pat))
    return out


_KW = r'(?:^|[;&|({`\'"]|\bdo\b|\bthen\b|\belse\b)\s*'   # a keyword position (incl. a `bash -c '...'` start; not an echo word)


def _in_loop(prefix):
    """True when `prefix` ends inside an open while/until/for loop (keywords at command positions only)."""
    opens = len(re.findall(_KW + r'(?:while|until|for)\b', prefix, re.M))
    return opens > len(re.findall(_KW + r'done\b', prefix, re.M))


def _tokens(text):
    """[(pos, kind, value)] shell tokens outside quotes: 'w' words (quotes, $(..) and redirections kept inside) and
    'op' operators (&& || ;; ; & | |& ( ) newline). Comments are skipped."""
    out, i, n = [], 0, len(text)
    while i < n:
        ch = text[i]
        if ch in ' \t':
            i += 1
            continue
        if ch == '#' and (i == 0 or text[i - 1] in ' \t\n;&|('):
            while i < n and text[i] != '\n':
                i += 1
            continue
        two = text[i:i + 2]
        if two in ('&&', '||', ';;', '|&') or (ch in ';&|()\n' and not (ch == '&' and text[i + 1:i + 2] == '>')):
            op = two if two in ('&&', '||', ';;', '|&') else ch
            out.append((i, 'op', op))
            i += len(op)
            continue
        st, q, depth = i, None, 0
        while i < n:
            ch = text[i]
            if q:
                if ch == '\\' and q == '"':
                    i += 1
                elif ch == q:
                    q = None
            elif ch in '"\'`':
                q = ch
            elif ch == '\\':
                i += 1
            elif text[i:i + 2] == '$(':
                depth += 1
                i += 1
            elif ch == ')' and depth:
                depth -= 1
            elif depth:
                pass
            elif ch in '<>':
                if text[i + 1:i + 2] == '&':
                    i += 1
            elif ch == '&' and text[i + 1:i + 2] == '>':
                i += 1
            elif ch in ' \t;|()\n' or ch == '&':
                break
            i += 1
        out.append((st, 'w', text[st:i]))
    return out


# bash builtins / keywords: a ( .. ) holding only one of these stays a forked shell with the parent's argv (probe G1)
_BUILTINS = set(': . [ [[ true false echo printf read wait cd eval source test let set export trap exit return shift '
                'local declare typeset unset kill pwd type command builtin times ulimit umask jobs fg bg disown getopts '
                'hash alias unalias readonly shopt enable help history mapfile readarray suspend logout caller compgen '
                'complete dirs popd pushd break continue time !'.split())


def _exec_subshell(seg):
    """True when a backgrounded `( .. )` holds ONE simple external command (assignment prefixes and redirections
    allowed): bash execs that command in the forked child, so the child carries the command's OWN argv, not the
    shell's. Bounded probe, /bin/bash 3.2.57 and Homebrew bash 5.2.15 (work/G1-timeouts/probe_subshell.out):
    `( sleep 3 ) &`, `( FOO=1 sleep 3 ) &`, `( sleep 3 ) > f &` and `( exec sleep 3 ) &` show 'sleep 3' (pgrep -f of the
    shell's token rc=1); `( sleep 3; true ) &`, `{ sleep 3; } &` and a builtin `( read -t 3 x ) < fifo &` keep the
    `bash -c` argv (rc=0). Pure."""
    toks = _tokens(seg)
    if not toks or toks[0][1:] != ('op', '('):
        return False
    inner, close, depth = [], None, 0
    for i, (pos, kind, val) in enumerate(toks):
        if kind == 'op' and val == '(':
            depth += 1
            if depth == 1:
                continue
            if pos == toks[i - 1][0] + 1 and toks[i - 1][1:] == ('op', '('):
                return False                        # '((': arithmetic, not a subshell
        elif kind == 'op' and val == ')':
            depth -= 1
            if depth == 0:
                close = i
                break
        inner.append((pos, kind, val))
    if close is None:
        return False
    if inner and inner[0][1:] == ('op', '('):       # R36b H1: `( ( cmd ) ) &` is exec'd too (verifier probe_v.out:
        nested = seg[inner[0][0]:toks[close][0]]     # argv 'sleep 2', pgrep rc=1) when the inner ( .. ) is itself one
        return _exec_subshell(nested)               # simple external command (redirections after it allowed)
    inner = [(kind, val) for _, kind, val in inner]
    while inner and inner[0] == ('op', '\n'):
        inner.pop(0)
    while inner and inner[-1] == ('op', '\n'):
        inner.pop()
    if any(kind == 'op' for kind, _ in inner):
        return False                                # a list or pipeline inside: the subshell stays (keeps the argv)
    rest, i = toks[close + 1:], 0
    while i < len(rest):                            # only redirections may follow the ')': '> f', '2>&1', '>f'
        _, kind, val = rest[i]
        if kind == 'op' or not re.match(r'\d*[<>]', val):
            return False
        i += 2 if re.fullmatch(r'\d*[<>]+', val) else 1
    words = [v for _, v in inner if not re.match(r'[A-Za-z_]\w*=', v) and not re.match(r'\d*[<>&]', v)]
    if words[:1] == ['exec']:                       # I1 (R36 cycle 4): exec runs an external FILE even under a builtin's
        return len(words) > 1                       # name (probe_exec.out: `( exec read x ) &` -> '/bin/sh /usr/bin/read
    return bool(words) and words[0] not in _BUILTINS and words[0] not in _OPEN_KW   # x'); a bare `( exec )` keeps the shell


def _bg_segments(text):
    """[(start, end, compound, segment text)] for each pipeline element started in the background (`... &`) at the top
    level of a shell text. compound = the element is a ( .. ) / { ..; } / loop / if / case: bash runs it in a FORKED
    shell that keeps the parent's argv; a simple command is exec'd and carries its own argv, and so is a ( .. ) that
    holds one simple external command (_exec_subshell). Pure."""
    out, stack, cmd_pos = [], [], True
    elems, el_start, el_first = [], None, None
    for pos, kind, val in _tokens(text):
        if kind == 'w':
            if el_start is None:
                el_start, el_first = pos, val
            if cmd_pos and val in _OPEN_KW:
                stack.append(val)
            elif cmd_pos and val in _CLOSE_KW and stack:
                stack.pop()
            cmd_pos = val in _CMD_AFTER or (cmd_pos and '=' in val and not val.startswith('='))
            continue
        if val == '(':
            if el_start is None:
                el_start, el_first = pos, '('
            stack.append('(')
            cmd_pos = True
            continue
        if val == ')':
            if stack:
                stack.pop()
            cmd_pos = False
            continue
        cmd_pos = True
        if stack:
            continue
        if el_start is not None:
            seg = text[el_start:pos]
            elems.append((el_start, pos, el_first in _OPEN_KW or (el_first == '(' and not _exec_subshell(seg)), seg))
        el_start = el_first = None
        if val in ('|', '|&'):
            continue
        if val == '&':
            out += elems
        elems = []
    return out


def _matcher(pat, flags):
    """pgrep's extended-regex match of `pat` over an argument list (-i: ignore case, -x: the whole list)."""
    try:
        rx = re.compile(pat, re.I if 'i' in flags else 0)
    except re.error:
        return lambda s: pat in s
    if 'x' in flags:
        return lambda s: rx.fullmatch(s.strip()) is not None
    return lambda s: rx.search(s) is not None


def _waiters(body):
    """[(start, end, tool, flags, pattern, piped)]: every `pkill -f` and every `pgrep -f` that waits (inside a
    while/until/for loop) or feeds a forked compound (`| while read ...`); -v (inverted) is skipped."""
    out = []
    for st, en, tool, flags, pat in _pg_calls(body):
        if 'f' not in flags or 'v' in flags or not pat:
            continue
        piped = re.match(r'[ \t]*\|&?(?!\|)[ \t]*(?:while|until|for|if|\{|\(|read)\b', body[en:]) is not None
        if tool == 'pgrep' and not (piped or _in_loop(body[:st])):
            continue                                # a one-shot pgrep only misreports; a waiter hangs
        out.append((st, en, tool, flags, pat, piped))
    return out


def waiter_lint(text, argv_visible=True, name=''):
    """R36b (CROSS_MATCH / SELF_MATCH), macOS pgrep(1) semantics (the caller and its ancestors are never matched):
    findings [{kind, tool, pattern, why}] for a waiter (see _waiters) whose pattern ALSO matches another process that
    lives beside it, so 'wait until gone' does not end when the job ends, or pkill hits the wrong process:
      CROSS_MATCH  (a) the waiter pipes into a forked compound (`pgrep -f X | while read`): that subshell is a sibling
                   and carries the shell's argv; (b) the same command backgrounds a compound (`( .. ) &`, a loop `&`)
                   that does not contain the waiter: a forked sibling with the same argv; (c) the same command
                   backgrounds a watcher / wrapper (stallwatch --match X, a `bash -c` / nohup wrapper, a tail -f, a loop
                   or sleeper) whose own argv matches. A backgrounded plain job (`nohup python3 job.py &`) is the
                   target, not a cross-match; a segment started after a foreground waiter does not exist while it
                   runs; a pkill whose pattern itself names a loop / waiter / watcher targets it by intent (skipped).
      SELF_MATCH   -a (include ancestors) with a pattern that matches the waiter's own shell argv.
    The shell argv: argv_visible=True (a Bash-tool command, eval'd from its shell's argv) is the whole text; False (a
    script run as `bash NAME`) is the script NAME only. Cross-COMMAND matches (another waiter or monitor launched
    earlier and still alive) need the transcript: parse_bash_waiters. Pure."""
    found = []
    body = text.replace('\\\n', ' ')
    bg = _bg_segments(body)
    own = body if argv_visible else name
    for st, en, tool, flags, pat, piped in _waiters(body):
        hit = _matcher(pat, flags)
        own_hit = bool(own) and hit(own)
        sp = scrub(pat, 40)
        if 'a' in flags and own_hit:
            found.append({'kind': 'SELF_MATCH', 'tool': tool, 'pattern': scrub(pat, 60),
                          'why': f"{tool} -{flags} {sp!r}: -a includes the caller's ancestors and the pattern matches its "
                                 'own shell; drop -a, wait on the PID (M16)'})
            continue
        why = None
        if tool == 'pkill' and _WATCHER.search(pat):
            continue                                # the kill TARGETS a waiter / loop / watcher by intent
        in_bg = any(s0 <= st < s1 for s0, s1, _, _ in bg)
        if piped and own_hit:
            why = 'the forked subshell it pipes into (a sibling with the same argv)'
        for s0, s1, compound, seg in bg:
            if why:
                break
            if s0 <= st < s1:
                continue                            # the waiter runs inside this background job: it is an ancestor
            if s0 > st and not in_bg:
                continue                            # started only after a foreground waiter has finished
            if compound and own_hit:
                why = 'a backgrounded subshell of the same command (a forked sibling with the same argv)'
            elif not compound and _WATCHER.search(seg) and hit(seg):
                why = f'a backgrounded watcher/wrapper in the same command ({scrub(seg, 40)!r})'
        if why:
            found.append({'kind': 'CROSS_MATCH', 'tool': tool, 'pattern': scrub(pat, 60),
                          'why': f'{tool} -f {sp!r} also matches {why}; wait on the PID (pidwait) (M16)'})
    return found


selfmatch_lint = waiter_lint          # the R36b name, kept for callers


def parse_bash_waiters(text, session):
    """R36b: CROSS_MATCH / SELF_MATCH events from the Bash and Monitor tool commands of a transcript. (1) waiter_lint of
    each command (argv visible). (2) cross-command: a waiter whose pattern matches the command of ANOTHER long-lived
    command (a loop, waiter, watcher, sleeper or wrapper, by _WATCHER) alive when the waiter starts: a background task
    launched before it and not ended by then (its end = the verdict notification or TaskStop; none recorded = alive
    CROSS_ALIVE_S after launch), or a call in the same assistant message (parallel calls). One key per (kind, tool,
    pattern, reason): further commands with it are sightings. Pure."""
    out, src = [], f'agentic:{session[:8]}'
    cmds, bgid, ends = [], {}, {}
    for line in text.splitlines():
        if 'Successfully stopped task' in line or ('task-notification' in line and '<status>' in line):
            m = _LINE_TS.search(line)
            at = _epoch(m.group(1)) if m else None
            for tid in ended_tasks(line):
                if at is not None and (tid not in ends or at < ends[tid]):
                    ends[tid] = at
        if 'tool_use_id' in line and ('backgroundTaskId' in line or '"taskId"' in line):
            u = re.search(r'"tool_use_id":"([\w-]+)"', line)
            t = re.search(r'"(?:backgroundTaskId|taskId)":"([\w-]+)"', line)
            if u and t:
                bgid[u.group(1)] = t.group(1)
        if ('"Bash"' not in line and '"Monitor"' not in line) or ('pgrep' not in line and 'pkill' not in line
                                                                  and 'run_in_background' not in line and '"Monitor"' not in line
                                                                  and 'stallwatch' not in line and 'sleep' not in line):
            continue
        try:
            d = json.loads(line)
        except ValueError:
            continue
        msg = d.get('message') if isinstance(d, dict) else None
        content = msg.get('content') if isinstance(msg, dict) else None
        for c in content if isinstance(content, list) else []:
            if not (isinstance(c, dict) and c.get('type') == 'tool_use' and c.get('name') in ('Bash', 'Monitor')):
                continue
            inp = c.get('input') or {}
            cmd = inp.get('command') or ''
            if not cmd or 'TIMEOUTS.' in cmd or 'timeoutledger' in cmd:   # this tool's own lint quoted back: never evidence
                continue
            cmds.append({'id': c.get('id'), 'msg': msg.get('id'), 'cmd': cmd, 'name': c.get('name'),
                         'bg': bool(inp.get('run_in_background')) or c.get('name') == 'Monitor',
                         'ts': (d.get('timestamp') or '')[:19] or None})
    for a in cmds:
        at, t_a = a['ts'], _epoch(a['ts'])
        for f in waiter_lint(a['cmd'], argv_visible=True):
            reason = 'matches its own shell (-a)' if f['kind'] == 'SELF_MATCH' else 'also matches a sibling or watcher in the same command'
            out.append(ev(f['kind'], f"{a['name']} waiter {f['tool']} -f '{f['pattern']}' {reason}", src, at))
        body = a['cmd'].replace('\\\n', ' ')
        for st, en, tool, flags, pat, piped in _waiters(body):
            if tool == 'pkill' and _WATCHER.search(pat):
                continue                            # the kill TARGETS a waiter / loop / watcher by intent
            hit = _matcher(pat, flags)
            for b in cmds:
                if b is a or not _WATCHER.search(b['cmd']) or not hit(b['cmd']):
                    continue
                # a parallel call counts only when it LIVES ON (backgrounded, or a loop / watcher): a finite foreground
                # call (a git commit naming the pattern, '<nohup job> & sleep 20; ls') exits; its nohup'd job is the target
                same_msg = bool(a['msg']) and b['msg'] == a['msg'] and (b['bg'] or _long_lived(b['cmd']))
                t_b = _epoch(b['ts'])
                end = ends.get(bgid.get(b['id']))
                alive = (b['bg'] and t_a is not None and t_b is not None and t_b <= t_a
                         and (end > t_a if end is not None else t_a - t_b <= CROSS_ALIVE_S))
                if same_msg or alive:
                    out.append(ev('CROSS_MATCH', f"{a['name']} waiter {tool} -f '{scrub(pat, 60)}' also matches a concurrent "
                                  'waiter/watcher command', src, at))
                    break
    return out


parse_bash_selfmatch = parse_bash_waiters       # the R36b name, kept for callers


def _cmd_words(text, depth=0):
    """words at a command position of a shell text, quotes respected, recursing into `bash|sh|zsh -c '...'` bodies."""
    out, cmd_pos, prev = [], True, []
    for _, kind, val in _tokens(text):
        if kind == 'op':
            cmd_pos, prev = True, []
            continue
        if cmd_pos:
            out.append(val)
        if (depth < 3 and val[:1] in '\'"' and len(prev) >= 1 and prev[-1] == '-c'
                and any(re.fullmatch(r'(?:\S*/)?(?:bash|sh|zsh)', w) for w in prev)):
            out += _cmd_words(val[1:-1], depth + 1)
        prev.append(val)
        cmd_pos = val in _CMD_AFTER or (cmd_pos and '=' in val and not val.startswith('='))
    return out


def _long_lived(cmd):
    """R36b cycle 2: a FOREGROUND command that lives on beside a waiter: a while/until/for loop at a command position
    (not the word inside a quoted message), or a watcher (stallwatch, pidwait, watch, tail -f) outside quotes. Pure."""
    body = cmd.replace('\\\n', ' ')
    words = _cmd_words(body)
    if any(w in ('while', 'until', 'for') for w in words):
        return True
    unq = ' '.join(v for _, k, v in _tokens(body) if k == 'w' and v[:1] not in '\'"')
    return re.search(r'\b(?:stallwatch|pidwait|watch)\b|\btail\s+-[A-Za-z]*[fF]', unq) is not None


# ---------------------------------------------------------------- ORPHAN_WAIT (marker waiter, no producer liveness)
# R36b H1: -q anywhere among grep's options (grep -E -q, grep -s -q, -sq), --quiet / --silent, or grep's output sent to
# /dev/null; [ -f X ] / [[ -e X ]] / test -s X
_GREP_OPTS = r'\bgrep\s+(?:(?:-[A-Za-z]+|--[a-z-]+(?:=\S+)?)\s+)*'
_MARKER = re.compile(_GREP_OPTS + r'(?:-[A-Za-z]*q[A-Za-z]*|--quiet)\b'
                     r'|' + _GREP_OPTS + r'--silent\b'
                     r'|\bgrep\b[^;|&\n]*>\s*/dev/null'
                     r'|\[\[?\s+!?\s*-[efsd]\s|\btest\s+!?\s*-[efsd]\s')
# a marker test in a loop BODY that ends the loop: 'while true; do grep -q M f && break; sleep N; done'
_BODY_MARKER = re.compile(r'(?:^|[;\n]|\bdo\b)\s*(?:if\s+)?(?P<m>(?:' + _MARKER.pattern + r')[^;\n]*?)'
                          r'(?:&&\s*break\b|;\s*then\s+break\b)')
# producer liveness / a loop bound. R36b H1: '((' counts only as an arithmetic COMPARISON (not 'sleep $((RANDOM%5))'),
# 'wait' only at a command position (not 'echo wait'), and an in-body 'timeout N cmd' bounds cmd, not the loop (only a
# `timeout N bash -c '...'` WRAPPER bounds a loop: orphan_lint's `bounded`)
_LIVE = re.compile(r'\bkill\s+-0\b|\bpgrep\b|\bps\s+-p\b|\bpidwait\b|\bSECONDS\b|\bdeadline\b'
                   r'|\s-(?:gt|ge|lt|le)\s|\(\([^)]*[<>]|(?:^|[;&|(\n]|\bdo\b|\bthen\b)\s*wait\b')


def _loops(text):
    """[(keyword, condition text, body text)] for each while/until/for loop at a command position (nested too). Pure."""
    out, stack, cmd_pos = [], [], True
    for pos, kind, val in _tokens(text):
        if kind == 'w':
            if cmd_pos and val in ('while', 'until', 'for'):
                stack.append([val, pos + len(val), None])
            elif cmd_pos and val == 'do' and stack and stack[-1][2] is None:
                stack[-1][2] = pos
            elif cmd_pos and val == 'done' and stack:
                kw, c0, c1 = stack.pop()
                if c1 is not None:
                    out.append((kw, text[c0:c1], text[c1 + 2:pos]))
            cmd_pos = val in _CMD_AFTER or (cmd_pos and '=' in val and not val.startswith('='))
            continue
        cmd_pos = True
    return out


def orphan_lint(text, bounded=False):
    """R36b cycle 2 (ORPHAN_WAIT): findings [{kind, marker, why}] for each while/until loop whose condition waits on a
    MARKER (grep [opts] -q / --quiet / >/dev/null, [ -f|-e|-s|-d ], test -e ...), or whose body ends the loop on one
    ('while true; do grep -q M f && break; sleep N; done'), and whose body sleeps, with no producer-liveness check in
    its condition or body (_LIVE: kill -0, pgrep, ps -p, pidwait, $SECONDS / deadline, a numeric -lt/-gt or (( < ))
    bound, wait at a command position). `bounded` (a `timeout N bash -c '...'` wrapper) clears it. `bash|sh|zsh -c '...'` bodies are linted too. Pure."""
    body = text.replace('\\\n', ' ')
    found = []
    for kw, cond, loop_body in _loops(body):
        if kw == 'for' or not re.search(r'\bsleep\b', loop_body):
            continue
        where = cond if _MARKER.search(cond) else None
        if where is None:
            bm = _BODY_MARKER.search(loop_body)
            where = bm.group('m') if bm else None
        if where is None:
            continue
        if bounded or _LIVE.search(cond) or _LIVE.search(loop_body):
            continue
        mk = (re.search(r'grep\s+(?:-\S+\s+)*(\'[^\']*\'|"[^"]*"|[^\s;|&]+)', where)
              or re.search(r'-[efsd]\s+([^\s;\]]+)', where))
        marker = scrub((mk.group(1) if mk else where).strip('\'"'), 40)
        found.append({'kind': 'ORPHAN_WAIT', 'marker': marker,
                      'why': f'{kw} loop waits on the marker {marker!r} with no producer-liveness check (no kill -0 PID, '
                             'no pgrep of the producer, no timeout): it waits forever once the producer is gone; wait on '
                             'the producer PID and check the marker after it exits (M17)'})
    for m in re.finditer(r'(\btimeout\s+\S+\s+)?(?:\S*/)?\b(?:bash|sh|zsh)\s+(?:-\w+\s+)*-c\s+(\'[^\']*\'|"(?:[^"\\]|\\.)*")', body):
        found += orphan_lint(m.group(2)[1:-1], bounded or bool(m.group(1)))
    return found


MONITOR_DEFAULT_MS = 300000    # Monitor tool schema (this harness): timeout_ms default 300000 ...
MONITOR_CAP_MS = 1800000       # ... and deadlines above 1800000 are capped: only a 'persistent' Monitor (other builds) is open
_SELF_TEXT = re.compile(r'timeoutledger\.py|test_timeout|TIMEOUTS\.|orphan_lint|waiter_lint')


def parse_orphan_waits(text, session, now=None):
    """R36b cycle 2: ORPHAN_WAIT rows for the agentic commands that can wait unbounded: a background Bash call
    (run_in_background) or a persistent Monitor (any other Monitor, timeout_ms given or not: schema default
    MONITOR_DEFAULT_MS, capped at MONITOR_CAP_MS, and a foreground Bash call are bounded by the tool). Level RISK while the task is alive (no verdict / TaskStop recorded and launched within CROSS_ALIVE_S of the
    reference time: the transcript's last timestamp, or `now` when later), PAST once it ended (kept as history, not a
    --check failure). One row per command. Pure."""
    rows, tasks, ends, last_ts = [], {}, {}, None
    cmds = []
    for line in text.splitlines():
        m = _LINE_TS.search(line)
        if m and (last_ts is None or m.group(1) > last_ts):
            last_ts = m.group(1)
        if 'Successfully stopped task' in line or ('task-notification' in line and '<status>' in line):
            for tid in ended_tasks(line):
                ends.setdefault(tid, True)
        if 'tool_use_id' in line and ('backgroundTaskId' in line or '"taskId"' in line):
            uid = re.search(r'"tool_use_id":"([\w-]+)"', line)
            tsk = re.search(r'"(?:backgroundTaskId|taskId)":"([\w-]+)"', line)
            if uid and tsk:
                tasks[uid.group(1)] = tsk.group(1)
        if ('"Bash"' not in line and '"Monitor"' not in line) or 'sleep' not in line:
            continue
        try:
            d = json.loads(line)
        except ValueError:
            continue
        msg = d.get('message') if isinstance(d, dict) else None
        content = msg.get('content') if isinstance(msg, dict) else None
        for c in content if isinstance(content, list) else []:
            if not (isinstance(c, dict) and c.get('type') == 'tool_use' and c.get('name') in {'Bash', 'Monitor'}):
                continue
            inp = c.get('input') or {}
            cmd = inp.get('command') or ''
            if not cmd or _SELF_TEXT.search(cmd):      # this tool run or its fixtures quoted: never evidence (a grep for
                continue                               # 'timeoutledger:' in a regen log is NOT this tool: the real case)
            unbounded = (bool(inp.get('run_in_background')) if c.get('name') == 'Bash'
                         else bool(inp.get('persistent')))   # R36b H1: a Monitor without timeout_ms is bounded too:
            # this harness's schema gives timeout_ms a MONITOR_DEFAULT_MS default and caps it at MONITOR_CAP_MS
            if unbounded:
                cmds.append((c.get('id'), c.get('name'), cmd, (d.get('timestamp') or '')[:19] or None))
    refs = [x for x in (_epoch(last_ts) if last_ts else None, _epoch(now) if now else None) if x is not None]
    ref = max(refs) if refs else None
    for tid, name, cmd, ts in cmds:
        task = tasks.get(tid)
        t0 = _epoch(ts) if ts else None
        gone = (task in ends) or (ref is not None and t0 is not None and ref - t0 > CROSS_ALIVE_S)
        for f in orphan_lint(cmd):
            step = scrub(f"{name} bg waiter on marker '{f['marker']}' ({session[:8]}/{task or tid})")
            rows.append({'key': key('ORPHAN_WAIT', step), 'level': 'PAST' if gone else 'RISK', 'kind': 'ORPHAN_WAIT',
                         'step': step, 'secs': None, 'budget_s': None, 'limit_s': None, 'frac_of_limit': None})
    return rows


_LAUNCH_FAIL = re.compile(r'Permission denied|command not found|No such file or directory|cannot execute')
_NOHUP_NOTE = re.compile(r'nohup: (?:ignoring input|appending output|redirecting stderr)')   # benign notes only:
# R36b H1: nohup writes its OWN launch failure as 'nohup: ./x.sh: Permission denied' (exit 126) / 'nohup: ./x.sh: No such
# file or directory' (127) (verifier probe_nohup.out), so a blanket 'nohup: ' filter hid the canonical failure
LAUNCH_LINES = 3              # a launch failure is a line or two ('nice: ./x.sh: Permission denied'), never a job's output
LAUNCH_EMPTY_S = 300          # a job log still empty this long after it was written: the job never started (or is mute)


def parse_launch_fail(text, name, source, age_s=None, at=None):
    """R36b cycle 2 (GONE at start): a job log whose only content (at most LAUNCH_LINES non-empty lines, 'nohup:' notes
    aside) is a launch failure, or that is empty more than LAUNCH_EMPTY_S after it was last written (age_s; stallwatch's
    own stdout is always empty and skipped). Labels: the log's file NAME only. Pure."""
    if 'stallwatch' in name:
        return []
    lines = [ln for ln in text.splitlines() if ln.strip() and not _NOHUP_NOTE.match(ln)]
    if not lines:
        if not text.strip() and age_s is not None and age_s > LAUNCH_EMPTY_S:
            return [ev('GONE', f'job log {name}: still empty after launch (the job never started)', source, at)]
        return []
    if len(lines) <= LAUNCH_LINES and all(_LAUNCH_FAIL.search(ln) for ln in lines):
        why = _LAUNCH_FAIL.search(lines[0]).group(0)
        return [ev('GONE', f'job log {name}: launch failed at start ({why})', source, at)]
    return []


# ---------------------------------------------------------------- R36c parsers (pure)
_GATE_LINE = re.compile(r'^\[gate\] (PASS|FAIL) ([^:]+):')
_FG_MOVED = re.compile(r'did not complete within its (\d+)s timeout and was moved to the background')
_NOHUP_DEVNULL = re.compile(r'nohup\s+(?:\S*/)?([\w.-]+\.sh)\b[^\n"&|;]*?>\s*/dev/null')


def parse_gate_fail(logs):
    """R36c GATE_FAIL (M21): logs = [(name, text)] of runs of ONE kind in time order (regen logs). Each '[gate] FAIL g'
    is an event; it is auto-closed as fixed (ref = the later log) when a LATER log has '[gate] PASS g' and no later
    FAIL of g. 'page gates FAILED' with no named gate is an event of gate 'page gates'. Pure."""
    seen = []
    for i, (name, text) in enumerate(logs):
        st = {}
        for ln in text.splitlines():
            m = _GATE_LINE.match(ln.strip())
            if m:
                g = m.group(2).strip()
                st[g] = 'FAIL' if m.group(1) == 'FAIL' or st.get(g) == 'FAIL' else 'PASS'
        if 'page gates FAILED' in text and not any(v == 'FAIL' for v in st.values()):
            st['page gates'] = 'FAIL'
        seen.append((name, st))
    out = []
    for i, (name, st) in enumerate(seen):
        for g, v in sorted(st.items()):
            if v != 'FAIL':
                continue
            e = ev('GATE_FAIL', f'{name}: gate {g} failed', f'runlog:{name}')
            later = [(n2, s2.get(g)) for n2, s2 in seen[i + 1:] if s2.get(g)]
            if later and later[-1][1] == 'PASS':
                e['auto'] = {'status': 'fixed', 'ref': f'{later[-1][0]} gate {g} PASS',
                             'mitigation': ['M21'], 'note': 'closed by a later run of the same kind passing the gate'}
            out.append(e)
    return out


_KAT_RC = re.compile(r'^\s*harness/kat/([\w.-]+\.py)\s+rc=(-?\d+)\b')
_REGEN_RC = re.compile(r'^\s*regen pass \d+ rc=(-?\d+)\b')


def parse_run_lines(logs):
    """R36e (M21): logs = [(name, text)] of job logs in time order. Every 'harness/kat/X.py rc=N' line is an occurrence
    of 'kat X', every 'regen pass K rc=N' line one of 'regen'; a nonzero rc is a GATE_FAIL, auto-closed as fixed when
    the LAST later occurrence of the same name (in this log or a later one) has rc 0. Pure."""
    occ = []
    for name, text in logs:
        for ln in text.splitlines():
            m = _KAT_RC.match(ln)
            if m:
                occ.append((name, f'kat {m.group(1)}', m.group(2) == '0'))
                continue
            m = _REGEN_RC.match(ln)
            if m:
                occ.append((name, 'regen', m.group(1) == '0'))
    out, n_of = [], {}
    for i, (name, g, ok) in enumerate(occ):
        if ok:
            continue
        n_of[(name, g)] = n_of.get((name, g), 0) + 1           # the k-th failure of g in one log is its own event
        k = n_of[(name, g)]
        e = ev('GATE_FAIL', f'{name}: {g} failed' + (f' (#{k})' if k > 1 else ''), f'runlog:{name}')
        later = [(n2, ok2) for n2, g2, ok2 in occ[i + 1:] if g2 == g]
        if later and later[-1][1]:
            e['auto'] = {'status': 'fixed', 'ref': f'{later[-1][0]} {g} rc 0', 'mitigation': ['M21'],
                         'note': 'closed by a later run of the same KAT / regen passing'}
        out.append(e)
    return out


def parse_sync_logs(items):
    """R36e (M21): items = [(folder, log text, report)] per public-sync folder; report = the folder's report.json as a
    dict when it is NEWER than the log, else None. Each line with 'FAILED' is a GATE_FAIL 'sync'; auto-closed as fixed
    when the newer report has check_hits == [] and readme_round 'ok'. Pure."""
    out = []
    for folder, text, rep_ in items:
        bad = [ln.strip() for ln in text.splitlines() if 'FAILED' in ln]
        for j, ln in enumerate(bad):
            e = ev('GATE_FAIL', f'{folder}: sync failed: {ln[:80]}' + (f' (#{j + 1})' if j else ''), f'sync:{folder}')
            if isinstance(rep_, dict) and rep_.get('check_hits') == [] and rep_.get('readme_round') == 'ok':
                e['auto'] = {'status': 'fixed', 'ref': f'{folder} report.json: 0 check hits, readme ok', 'mitigation': ['M21'],
                             'note': 'closed by a later sync of the same folder passing its checks'}
            out.append(e)
    return out


def sync_items(root):
    """the (folder, log text, newer report) triples of root/sync_*/ (R36e)."""
    out = []
    for d in sorted(Path(root).glob('sync_*')):
        lg, rp = d / 'sync.log', d / 'report.json'
        if not lg.is_file():
            continue
        r = None
        if rp.is_file() and rp.stat().st_mtime > lg.stat().st_mtime:
            try:
                r = json.loads(rp.read_text())
            except ValueError:
                r = None
        out.append((d.name, lg.read_text(errors='replace'), r))
    return out


PIPE_LIVE_S = 28800                  # the newest run without a done event, written within 8 h: still running
STAGE_OK = {'round': 'INFO'}         # fix_build_verify logs a clean round check as INFO, never PASS (event('round', 'INFO'))


def _utc(t):
    """an ISO time with an offset ('2026-12-01T19:32:53-08:00') as UTC 'YYYY-MM-DDTHH:MM:SS'; None when unreadable."""
    import datetime
    try:
        d = datetime.datetime.fromisoformat(t)
    except (TypeError, ValueError):
        return None
    if d.tzinfo is not None:
        d = d.astimezone(datetime.timezone.utc)
    return d.strftime('%Y-%m-%dT%H:%M:%S')


def parse_pipeline_runs(runs, newest_age_s=None, live_s=PIPE_LIVE_S):
    """R36d (M21, M6): runs = [(name, [event dicts])] of fix_build_verify runs in time order. A stage whose last word in
    a run is FAIL (a FAIL is never undone by a PASS of the same run) is a GATE_FAIL 'stage s'; it is auto-closed as fixed
    when the LAST later run that reports s passes it. A done event with ok false and no failed stage is stage
    'pipeline' (ok true is its PASS). A run with no done event is UNMARKED_END, except the newest run while its file
    is younger than live_s (it is running). Pure."""
    seen = []
    for name, evs in runs:
        st, at = {}, {}
        done = [e for e in evs if e.get('stage') == 'done']
        for e in evs:
            g, v = e.get('stage'), e.get('status')
            if g in STAGE_OK and v == STAGE_OK[g]:
                v = 'PASS'
            if not g or g in ('run', 'done') or v not in ('PASS', 'FAIL'):
                continue
            if v == 'FAIL':
                st[g] = 'FAIL'
                at.setdefault(g, _utc(e.get('t')))
            elif st.get(g) != 'FAIL':
                st[g] = 'PASS'
        if done:
            if done[-1].get('ok') is True:
                st['pipeline'] = 'PASS'
            elif done[-1].get('ok') is False and 'FAIL' not in st.values():
                st['pipeline'] = 'FAIL'
                at['pipeline'] = _utc(done[-1].get('t'))
        seen.append((name, st, at, bool(done), evs))
    out = []
    for i, (name, st, at, ended, evs) in enumerate(seen):
        for g in sorted(k for k, v in st.items() if v == 'FAIL'):
            e = ev('GATE_FAIL', f'{name}: stage {g} failed', f'pipeline:{name}', at.get(g))
            later = [(n2, s2[g]) for n2, s2, *_ in seen[i + 1:] if g in s2]
            last = later[-1] if later else None          # the LAST later run that reports the stage decides
            if last is not None and last[1] == 'PASS':
                e['auto'] = {'status': 'fixed', 'ref': f'{last[0]} stage {g} PASS', 'mitigation': ['M21'],
                             'note': 'closed by a later pipeline run passing the stage'}
            out.append(e)
        if not ended:
            live = i == len(seen) - 1 and newest_age_s is not None and newest_age_s < live_s
            if not live:
                out.append(ev('UNMARKED_END', f'{name}: pipeline run ended without its done event', f'pipeline:{name}',
                              _utc(evs[0].get('t')) if evs else None))
    return out


def _jsonl(path):
    out = []
    for ln in Path(path).read_text(errors='replace').splitlines():
        try:
            out.append(json.loads(ln))
        except ValueError:
            continue
    return [x for x in out if isinstance(x, dict)]


def parse_fg_moved(text, session):
    """R36c FG_MOVED (M19): a foreground tool call the session moved to the background at its time limit (the job went
    on; a near-kill). Only tool RESULTS count (a command that quotes the phrase is not one). Pure."""
    out, src = [], f'agentic:{session[:8]}'
    for line in text.splitlines():
        if 'did not complete within' not in line or ('"tool_result"' not in line and 'toolUseResult' not in line):
            continue
        if 'timeoutledger' in line:
            continue
        ts = re.search(r'"timestamp":"([^"]+)"', line)
        bid = re.search(r'background \(ID: (\w+)\)', line)
        for m in _FG_MOVED.finditer(line):
            out.append(ev('FG_MOVED', f'foreground call moved to background at its {m.group(1)} s limit'
                          f' ({session[:8]}/{bid.group(1) if bid else "?"})', src, ts.group(1)[:19] if ts else None))
    return out


def parse_log_miswired(text, scripts, session):
    """R36c LOG_MISWIRED (M18): a tool CALL launching a round_state script with its output sent to /dev/null while the
    script reads its own <stem>.log (tail / grep of it): every read of that log sees nothing. scripts: {name: text}.
    Pure."""
    out, src = [], f'agentic:{session[:8]}'
    for line in text.splitlines():
        if 'nohup' not in line or '/dev/null' not in line or '"tool_use"' not in line:
            continue
        ts = re.search(r'"timestamp":"([^"]+)"', line)
        for m in _NOHUP_DEVNULL.finditer(line.replace('\\n', '\n')):
            nm = m.group(1)
            body = scripts.get(nm)
            if body and nm[:-3] + '.log' in body:
                out.append(ev('LOG_MISWIRED', f'{nm} launched with output to /dev/null; it reads {nm[:-3]}.log',
                              src, ts.group(1)[:19] if ts else None))
    return out


def publish_stale(rows):
    """R36c PUBLISH_STALE (M22): rows = [{name, source_changed: bool (the private source changed after the copy's last
    public commit), syncs_since: int (public commits since that one)}]; a copy whose source moved and that missed at
    least one sync is a RISK row. Pure."""
    out = []
    for r in rows:
        if r.get('source_changed') and r.get('syncs_since', 0) >= 1:
            step = scrub(f"published copy {r['name']}: not updated for {r['syncs_since']} sync(s) while its source changed")
            out.append({'key': key('PUBLISH_STALE', r['name']), 'level': 'RISK', 'kind': 'PUBLISH_STALE', 'step': step,
                        'secs': None, 'budget_s': None, 'limit_s': None, 'frac_of_limit': None})
    return out


PUBLIC = Path(os.environ.get('DERO_PUBLIC_COPY') or Path.home() / 'public-copy')   # as round_checkpoint.PUB
PUBLISHED = (('artifacts/dero-game-theory-rft.md', 'harness/dero-game-theory-rft.md'),
             ('artifacts/dero-enhanced-game-theory.html', 'harness/dero-enhanced-game-theory.html'))


def publish_rows(public=PUBLIC, root=None, pairs=PUBLISHED):
    """read-only git reads of the public copy: for each published copy, commits since its last change and whether the
    private source changed after that commit's time."""
    root = Path(root or ROOT)
    rows = []
    if not (Path(public) / '.git').exists():
        return rows
    def g(*a, cwd=public):
        r = subprocess.run(['git', '-C', str(cwd), *a], capture_output=True, text=True, timeout=60)
        return r.stdout.strip()
    for src, pub in pairs:
        last = g('log', '-1', '--format=%H %ct', '--', pub)
        if not last:
            continue
        h, ct = last.split()
        since = int(g('rev-list', '--count', f'{h}..HEAD') or 0)
        changed = bool(g('log', '-1', f'--since={ct}', '--format=%H', '--', src, cwd=root))
        rows.append({'name': pub, 'source_changed': changed, 'syncs_since': since})
    return rows


def script_risks(paths):
    """R36b: CROSS_MATCH / SELF_MATCH / ORPHAN_WAIT RISK rows for round_state shell scripts (latent: not hung yet).
    Labels: file NAMES."""
    out = []
    for p in paths:
        p = Path(p)
        try:
            t = p.read_text(errors='replace')
        except OSError:
            continue
        for f in waiter_lint(t, argv_visible=False, name=p.name):
            step = scrub(f"script {p.name}: {f['tool']} -f '{f['pattern']}'")
            out.append({'key': key(f['kind'], step), 'level': 'RISK', 'kind': f['kind'], 'step': step, 'secs': None,
                        'budget_s': None, 'limit_s': None, 'frac_of_limit': None})
        for f in orphan_lint(t):                                   # R36b cycle 2 ORPHAN_WAIT (M17)
            step = scrub(f"script {p.name}: marker waiter on '{f['marker']}' without a producer-liveness check")
            out.append({'key': key(f['kind'], step), 'level': 'RISK', 'kind': f['kind'], 'step': step, 'secs': None,
                        'budget_s': None, 'limit_s': None, 'frac_of_limit': None})
    return out


# ---------------------------------------------------------------- risk
def _hangkit():
    """hangkit loaded BY PATH from ROOT/harness/kit (R36b cycle 2): no sys.path / sys.modules dependence, so a copy of
    this tool loaded from elsewhere (a KAT planted-defect copy, ROOT pinned) works the same in a fresh interpreter."""
    import importlib.util
    spec = importlib.util.spec_from_file_location('hangkit_for_timeoutledger', Path(ROOT) / 'harness/kit/hangkit.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def risks(walls, budgets, factors=None):
    """at_risk rows for KAT steps: limit = hangkit.budget_timeout(row) x max(1, factor of that reading) (the limit the
    pipeline enforced, fix_build_verify.step_timeout); RISK at >= RISK_FRAC x limit, DRIFT over row."""
    hangkit = _hangkit()
    steps, default = budgets.get('steps', {}), budgets.get('default_s', 60)
    out = []
    for k, secs in sorted(walls.items()):
        row = steps.get(k, default)
        cf = max(1.0, float((factors or {}).get(k, 1.0)))
        limit = hangkit.budget_timeout(row) * cf
        frac = secs / limit
        level = 'RISK' if frac >= RISK_FRAC else 'DRIFT' if secs > row else None
        if level:
            out.append({'key': key(level, k), 'level': level, 'kind': 'KAT_WALL', 'step': k, 'secs': round(secs, 1), 'budget_s': row,
                        'limit_s': round(limit, 1), 'contention_factor': cf, 'frac_of_limit': round(frac, 3)})
    return out


# ---------------------------------------------------------------- ledger
def load(root=ROOT):
    p = Path(root) / LEDGER
    if p.exists():
        return json.loads(p.read_text())
    return {'_doc': 'harness/kit/timeoutledger.py; parent rft §0.13, child rft §0.5', 'events': {}, 'at_risk': {}}


def merge(led, events, risk_rows, now):
    """new keys arrive OPEN; a known key keeps its triage and bumps count / last_seen. Nothing is ever dropped."""
    E = led.setdefault('events', {})
    for e in events:
        r = E.get(e['key'])
        if r is None:
            E[e['key']] = {'class': e['class'], 'task': e['task'], 'sources': [e['source']], 'first_seen': e['at'] or now,
                           'last_seen': e['at'] or now, 'count': 1, 'status': 'OPEN'}
            if e.get('auto'):                     # R36c GATE_FAIL: closed by evidence (a later passing run), not by hand
                a = e['auto']
                E[e['key']]['status'] = a['status']
                E[e['key']]['triage'] = {'ref': a['ref'], 'mitigation': a['mitigation'], 'note': a['note']}
        else:
            r['count'] += 1
            if e.get('auto') and r['status'] == 'OPEN':   # R36c: a later passing run closes an OPEN gate failure
                a = e['auto']
                r['status'] = a['status']
                r['triage'] = {'ref': a['ref'], 'mitigation': a['mitigation'], 'note': a['note']}
            if e['source'] not in r['sources']:
                r['sources'].append(e['source'])
            if e['at'] and (r['last_seen'] or '') < e['at']:
                r['last_seen'] = e['at']
    R = led.setdefault('at_risk', {})
    seen = set()
    for x in risk_rows:
        seen.add(x['key'])
        old = R.get(x['key'], {})
        R[x['key']] = dict(x, status=old.get('status', 'OPEN'), triage=old.get('triage'), measured=now)
    for k, r in R.items():                    # a risk no longer measured stays, marked cleared (history kept)
        if k not in seen and r.get('status') == 'OPEN':
            r['status'] = 'cleared'
            r['cleared_at'] = now
    led['mitigations'] = {k: {'what': a, 'instrument': b} for k, (a, b) in MITIGATIONS.items()}
    led['generated_at'] = now
    return led


def triage(led, k, kind, ref=None, mitigation=(), note=None):
    if kind not in TRIAGE:
        raise SystemExit(f'--as must be one of {TRIAGE}')
    bad = [m for m in mitigation if m not in MITIGATIONS]
    if bad:
        raise SystemExit(f'unknown mitigation {bad}; catalogue {sorted(MITIGATIONS)}')
    if kind == 'fixed' and not ref:
        raise SystemExit('fixed needs --ref (the commit, and the KAT that holds it, in --note)')
    if kind in ('mitigated', 'external', 'carried') and not (mitigation or note):
        raise SystemExit(f'{kind} needs --mitigation or --note')
    row = led['events'].get(k) or led['at_risk'].get(k)
    if row is None:
        raise SystemExit(f'no event or risk {k}')
    row['status'] = kind
    row['triage'] = {'ref': ref, 'mitigation': list(mitigation), 'note': note}
    return row


def awaiting(led):
    """R36c: OPEN GATE_FAIL rows; each closes by evidence when a later run passes its gate."""
    return [f"awaiting a passing run: {k} {r['task']}" for k, r in sorted(led.get('events', {}).items())
            if r['status'] == 'OPEN' and r['class'] == 'GATE_FAIL']


def problems(led, strict=False):
    """what --check refuses: OPEN events, OPEN risks, a triage that names no reason, an unknown mitigation. An OPEN
    GATE_FAIL is refused only with strict (the round close): regen runs --check BEFORE its page gates, so refusing it
    there would stop the very run that can close it (R36 regen 30 deadlock); the gate itself fails that run."""
    out = []
    for k, r in sorted(led.get('events', {}).items()):
        if r['status'] == 'OPEN' and r['class'] == 'GATE_FAIL' and not strict:
            continue
        if r['status'] == 'OPEN':
            out.append(f"OPEN event {k} {r['class']}: {r['task']}")
        elif r['status'] not in TRIAGE:
            out.append(f"event {k} status {r['status']!r} unknown")
        else:
            t = r.get('triage') or {}
            if r['status'] == 'fixed' and not t.get('ref'):
                out.append(f'event {k} fixed without a ref')
            if not (t.get('mitigation') or t.get('note') or t.get('ref')):
                out.append(f'event {k} {r["status"]} without a reason')
            out += [f'event {k} unknown mitigation {m}' for m in t.get('mitigation') or [] if m not in MITIGATIONS]
    for k, r in sorted(led.get('at_risk', {}).items()):
        if r['status'] == 'OPEN' and r['level'] == 'RISK':
            if r.get('frac_of_limit') is None:          # R36b SILENT_LONG / CROSS_MATCH / SELF_MATCH rows carry no limit
                out.append(f"OPEN risk {k} {r.get('kind', '?')} {r['step']}" + (f": silent {r['secs']} s" if r.get('secs') else ''))
            else:
                out.append(f"OPEN risk {k} {r['step']}: {r['secs']} s = {r['frac_of_limit']:.0%} of its {r['limit_s']} s limit")
    return out


def markdown(led):
    E, R = led.get('events', {}), led.get('at_risk', {})
    by = {}
    for r in E.values():
        by.setdefault(r['status'], 0)
        by[r['status']] += 1
    L = ['# Premature-termination ledger (generated by `harness/kit/timeoutledger.py --md`; parent rft §0.13)', '',
         f"generated {led.get('generated_at')} · events {len(E)} ({', '.join(f'{k} {v}' for k, v in sorted(by.items()))})"
         f" · risks {sum(1 for r in R.values() if r['status'] == 'OPEN')} open of {len(R)}", '',
         '## Events', '', '| key | class | task | count | first / last seen | status | triage |', '|---|---|---|---|---|---|---|']
    for k, r in sorted(E.items(), key=lambda kv: (kv[1]['status'] != 'OPEN', kv[1]['first_seen'] or '')):
        t = r.get('triage') or {}
        tx = '; '.join(x for x in [t.get('ref') and f"ref {t['ref']}", ', '.join(t.get('mitigation') or []), t.get('note')] if x)
        L.append(f"| {k} | {r['class']} | {r['task']} | {r['count']} | {r['first_seen']} / {r['last_seen']} | {r['status']} | {tx} |")
    L += ['', '## Steps at risk of a kill (RISK >= 80 % of the hangkit limit; DRIFT = over its own budget row; R36b: '
          'SILENT_LONG = a background task silent past a check-in (AGED: gone without a verdict), CROSS_MATCH = a waiter '
          'whose pattern also matches another live process, SELF_MATCH = a -a waiter that matches its own shell)', '',
          '| key | level | kind | step | secs | budget | limit | of limit | status | triage |', '|---|---|---|---|---|---|---|---|---|---|']
    for k, r in sorted(R.items(), key=lambda kv: -(kv[1].get('frac_of_limit') if kv[1].get('frac_of_limit') is not None else 2.0)):
        t = r.get('triage') or {}
        fr = r.get('frac_of_limit')
        L.append(f"| {k} | {r['level']} | {r.get('kind', 'KAT_WALL')} | {r['step']} | {r['secs']} | {r.get('budget_s')} | "
                 f"{r.get('limit_s')} | {'-' if fr is None else format(fr, '.0%')} | {r['status']} | "
                 f"{', '.join(t.get('mitigation') or [])} {t.get('note') or ''} |")
    L += ['', '## Mitigation catalogue', '', '| id | what | instrument |', '|---|---|---|']
    L += [f'| {k} | {a} | {b} |' for k, (a, b) in MITIGATIONS.items()]
    return '\n'.join(L) + '\n'


def scan(state=STATE, sessions=SESSIONS, project='-Users-*-derohe-Release142', budgets=None, now=None, public=None,
         runs=None, syncs=None):
    events, walls, factors = [], {}, {}
    for f in sorted(glob.glob(str(state / '*' / 'pipeline*.out'))):
        t = Path(f).read_text(errors='replace')
        src = f'pipeline:{Path(f).parent.name}/{Path(f).name}'
        events += parse_pipeline(t, src)
    newest = sorted(glob.glob(str(state / '*' / 'pipeline*.out')), key=os.path.getmtime)
    for f in newest[-3:]:                           # at_risk from the three newest runs (the reading nearest its limit wins)
        for k, (s, cf) in kat_readings(Path(f).read_text(errors='replace')).items():
            if k not in walls or s / max(1.0, cf) > walls[k] / max(1.0, factors[k]):
                walls[k], factors[k] = s, cf
    for f in sorted(glob.glob(str(state / '*' / 'stallwatch*.log'))):
        d = Path(f).parent
        logs = [p for p in d.glob('*.out') if 'stallwatch' not in p.name] + [p for p in d.glob('*.log') if 'stallwatch' not in p.name]
        jt = '\n'.join(p.read_text(errors='replace')[-4000:] for p in logs) if logs else ''
        jt += '\n' + '\n'.join(p.name for p in d.glob('*.DONE'))       # a job's own marker file (o9.DONE) is its end
        events += parse_stallwatch(Path(f).read_text(errors='replace'), f'stallwatch:{d.name}', jt)
    extra = script_risks(sorted(glob.glob(str(state / '*.sh'))))            # R36b CROSS_MATCH / SELF_MATCH / ORPHAN_WAIT
    t_now = _epoch(now) if now else time.time()
    for f in sorted(set(glob.glob(str(state / '*.log')) + glob.glob(str(state / '*.out'))
                        + glob.glob(str(state / '*' / '*.log')) + glob.glob(str(state / '*' / '*.out')))):
        try:                                                                 # R36b cycle 2 GONE at start (M17)
            st_ = os.stat(f)
            if st_.st_size > 4096:
                continue
            events += parse_launch_fail(Path(f).read_text(errors='replace'), Path(f).name, f'joblog:{Path(f).parent.name}',
                                        age_s=t_now - st_.st_mtime)
        except OSError:
            continue
    regen = sorted(glob.glob(str(state / '*regen*.log')), key=os.path.getmtime)        # R36c GATE_FAIL (M21)
    events += parse_gate_fail([(Path(f).name, Path(f).read_text(errors='replace')) for f in regen])
    jl = sorted({f for f in glob.glob(str(state / '*.log')) + glob.glob(str(state / '*.out'))
                 + glob.glob(str(state / '*' / '*.log')) + glob.glob(str(state / '*' / '*.out')) if 'stallwatch' not in f},
                key=os.path.getmtime)                                                    # R36e KAT / regen run lines (M21)
    events += parse_run_lines([(Path(f).name, Path(f).read_text(errors='replace')) for f in jl])
    events += parse_sync_logs(sync_items(syncs or Path(state).parent))                   # R36e public syncs (M21)
    pr = sorted(Path(runs or ROOT / 'harness/loop/runs').glob('pipeline_*.jsonl'))        # R36d pipeline runs (M21)
    events += parse_pipeline_runs([(f.name, _jsonl(f)) for f in pr],
                                  newest_age_s=(t_now - pr[-1].stat().st_mtime) if pr else None)
    scripts = {Path(f).name: Path(f).read_text(errors='replace') for f in glob.glob(str(state / '*.sh'))}
    if public is not None:
        extra += publish_stale(publish_rows(public))                                     # R36c PUBLISH_STALE (M22)
    files = sorted(glob.glob(str(sessions / project / '*.jsonl')))
    texts = {f: Path(f).read_text(errors='replace') for f in files}
    ended = set().union(*(ended_tasks(t) for t in texts.values())) if texts else set()   # a verdict in a resumed session
    now = now or time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime())
    for f, t in texts.items():
        events += parse_transcript(t, Path(f).stem)
        events += parse_bash_waiters(t, Path(f).stem)                        # R36b CROSS_MATCH / SELF_MATCH (it ran)
        events += parse_fg_moved(t, Path(f).stem)                            # R36c FG_MOVED (M19)
        events += parse_log_miswired(t, scripts, Path(f).stem)               # R36c LOG_MISWIRED (M18)
        extra += parse_silent(t, Path(f).stem, now=now, ended=ended)         # R36b SILENT_LONG (+ AGED)
        extra += parse_orphan_waits(t, Path(f).stem, now=now)                # R36b cycle 2 ORPHAN_WAIT (RISK / PAST)
    b = budgets if budgets is not None else json.loads((ROOT / BUDGETS).read_text())
    return events, risks(walls, b, factors) + extra


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    p.add_argument('--scan', action='store_true')
    p.add_argument('--write', action='store_true')
    p.add_argument('--check', action='store_true')
    p.add_argument('--strict', action='store_true', help='with --check: an OPEN GATE_FAIL also fails (round close)')
    p.add_argument('--md', action='store_true')
    p.add_argument('--triage')
    p.add_argument('--as', dest='kind')
    p.add_argument('--ref')
    p.add_argument('--mitigation', action='append', default=[])
    p.add_argument('--note')
    p.add_argument('--lint-waiters', nargs='+', metavar='FILE', help="R36b CROSS_MATCH / SELF_MATCH lint; '-' reads a Bash "
                   "command from stdin")
    a = p.parse_args(argv)
    if a.lint_waiters:
        n = 0
        for f in a.lint_waiters:
            text = sys.stdin.read() if f == '-' else Path(f).read_text(errors='replace')
            for x in waiter_lint(text, argv_visible=(f == '-'), name='' if f == '-' else Path(f).name) + orphan_lint(text):
                n += 1
                print(f"{x['kind']} {'<stdin>' if f == '-' else Path(f).name}: {x['why']}")
        print(f'timeoutledger lint-waiters: {n} cross/self-matching or orphan waiter(s) · {"FAIL" if n else "PASS"}')
        return 1 if n else 0
    now = time.strftime('%Y-%m-%dT%H:%M:%S')
    led = load()
    if a.scan:
        events, rk = scan(public=PUBLIC)              # R36c: the real run also reads the public copy (PUBLISH_STALE)
        led = merge(led, events, rk, now)
        E = led['events']
        print(f"timeoutledger scan: {len(events)} findings -> {len(E)} events "
              f"({sum(1 for r in E.values() if r['status'] == 'OPEN')} OPEN) · risks {len(rk)} "
              f"({sum(1 for r in rk if r['level'] == 'RISK')} RISK)")
    if a.triage:
        triage(led, a.triage, a.kind, a.ref, a.mitigation, a.note)
    if a.write or a.triage:
        (ROOT / LEDGER).write_text(json.dumps(led, indent=1, sort_keys=True) + '\n')
        (ROOT / MD).write_text(markdown(led))
    elif a.md:
        (ROOT / MD).write_text(markdown(led))
    if a.check:
        pr = problems(led, strict=a.strict)
        for x in pr:
            print('  ' + x)
        if not a.strict:
            for x in awaiting(led):
                print('  ' + x)
        E, R = led.get('events', {}), led.get('at_risk', {})
        print(f"timeoutledger: {len(E)} events, {len(R)} risk rows · {'FAIL' if pr else 'PASS'} ({len(pr)} open)")
        return 1 if pr else 0
    return 0


if __name__ == '__main__':
    sys.exit(main())
