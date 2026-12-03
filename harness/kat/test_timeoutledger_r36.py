#!/usr/bin/env python3
"""test_timeoutledger_r36.py — KAT: the premature-termination ledger (harness/kit/timeoutledger.py; parent rft §0.13,
child rft §0.5; standing, every round) and stallwatch --done-pattern (mitigation M6).

  T1  pipeline: 'panic: test timed out after 14m0s' -> TIMEOUT naming the package; a step rc 137 -> SIGKILL, 143 -> SIGTERM
  T2  stallwatch: 'STUCK DEAD' with the job's own end line -> UNMARKED_END; with none -> GONE; STALLED -> STALL
  T3  agentic: a killed task -> SIGTERM, exit 143 -> SIGTERM, 'Agent terminated early ... API error: X' -> AGENT_ABORT
      naming X, 'Command timed out after 10m 0s' -> TIMEOUT; every label scrubbed (no home path, no user in a project
      dir name, no tmp path, no IPv4 other than loopback)
  T4  risk: >= 80 % of hangkit.budget_timeout(row) -> RISK; over its own row only -> DRIFT; within -> no row
  T5  merge: a new key arrives OPEN; a repeat bumps count and keeps its triage; a risk no longer measured is 'cleared'
  T6  triage: fixed without a ref, an unknown mitigation, mitigated without a reason are refused
  T7  check: an OPEN event and an OPEN RISK are problems, a DRIFT is not; a fully triaged ledger has none
  T8  the committed ledger: well-formed (every row's class and status known, every mitigation catalogued) and private
  T9  stallwatch: --done-pattern over the job log makes Watch.step DONE; without the pattern match it is not DONE
Planted defects: one per condition (each anchor occurs exactly once in its module). R36b: a planted defect counts as
caught only when a check FAILS ITS ASSERTION; one that only makes the suite raise is reported RAISED and not counted.
  python3 -I harness/kat/test_timeoutledger_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, json, re, sys, tempfile, types, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = {'tl': ROOT / 'harness/kit/timeoutledger.py', 'sw': ROOT / 'harness/kit/stallwatch.py'}


def load(name, text=None):
    sys.path.insert(0, str(ROOT / 'harness/kit'))
    spec = importlib.util.spec_from_file_location(f'{name}_{uuid.uuid4().hex[:6]}', SRC[name])
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC[name])
    exec(compile(text if text is not None else SRC[name].read_text(), str(SRC[name]), 'exec'), m.__dict__)
    return m


PIPE = ("[2026-11-20T01:00:00-08:00] test     FAIL  ./dvm/ panic: test timed out after 14m0s\n"
        "[2026-11-20T01:05:00-08:00] kats     INFO  kat=test_a.py rc=137 secs=900.0\n"
        "[2026-11-20T01:06:00-08:00] kats     INFO  kat=test_b.py rc=143 secs=10.0\n"
        "[2026-11-20T01:07:00-08:00] kats     INFO  kat=test_c.py rc=0 secs=12.5\n")
SW = ("2026-11-20T00:00:00Z start: match='fix_build_verify.py --benchlock' stall_s=3600\n"
      "2026-11-20T05:00:00Z STUCK DEAD: 0 restarts within 1 h; not restarting (a human looks)\n")
SW2 = "2026-11-20T00:00:00Z start: match='gt_pool_cycle.py --x'\n2026-11-20T01:00:00Z STALLED no work 3600 s\n"
NOTE = ('{"timestamp":"2026-11-20T10:00:00.000Z","x":"<task-notification>\\n<status>killed</status>\\n<summary>Background '
        'command \\"Poll /Users/someone/derohe 10.1.2.3:11011 projects/-Users-someone-proj\\" was stopped</summary>"}\n'
        '{"timestamp":"2026-11-20T11:00:00.000Z","x":"<task-notification>\\n<status>failed</status>\\n<summary>Background '
        'command \\"Launch fetch <scratch>" failed with exit code 143</summary>"}\n'
        '{"timestamp":"2026-11-20T12:00:00.000Z","x":"<task-notification>\\n<status>failed</status>\\n<summary>Agent '
        '\\"Build tool\\" failed: Agent terminated early due to an API error: Login expired · Please run</summary>"}\n'
        '{"timestamp":"2026-11-20T13:00:00.000Z","type":"user","x":"tool_result","toolUseResult":"Command timed out after 10m 0s\\n"}\n'
        '{"timestamp":"2026-11-20T14:00:00.000Z","x":"grep -E timed out after 14m0s (a command, not a result)"}\n'
        '{"timestamp":"2026-11-20T15:00:00.000Z","x":"tool_result","toolUseResult":"timeoutledger: go test timed out after 9m0s"}\n')


def kats(T, S, out=None):
    """[(name, ok, detail)], appended as each check finishes: a caller that catches an exception still holds the
    checks that ran before it (R36b: a planted defect is caught only by a FAILED ASSERTION, never by a crash alone)."""
    out = [] if out is None else out
    p = T.parse_pipeline(PIPE, 'pipeline:x')
    got = sorted((e['class'], e['task']) for e in p)
    want = sorted([('TIMEOUT', 'go test ./dvm/ timed out after 14m0s'), ('SIGKILL', 'pipeline test_a.py rc 137'),
                   ('SIGTERM', 'pipeline test_b.py rc 143')])
    out.append(('T1 pipeline timeouts and kills', got == want, got))
    a = [e['class'] for e in T.parse_stallwatch(SW, 's', '... [x] done     END   ok=False')]
    b = [e['class'] for e in T.parse_stallwatch(SW, 's', 'still working')]
    c = [e['class'] for e in T.parse_stallwatch(SW2, 's', '')]
    out.append(('T2 stallwatch: UNMARKED_END / GONE / STALL', (a, b, c) == (['UNMARKED_END'], ['GONE'], ['STALL']), (a, b, c)))
    tr = T.parse_transcript(NOTE, 'abcdef0123')
    cls = [e['class'] for e in tr]
    labels = ' '.join(e['task'] for e in tr)
    leak = re.findall(r'/Users/|-Users-someone|/private/tmp|10\.1\.2\.3', labels)
    ok3 = (cls == ['SIGTERM', 'SIGTERM', 'AGENT_ABORT', 'TIMEOUT'] and 'Login expired' in labels and not leak
           and all(e['source'] == 'agentic:abcdef01' for e in tr))
    out.append(('T3 agentic terminations, scrubbed labels', ok3, (cls, leak, labels[:200])))
    import hangkit
    lim = hangkit.budget_timeout(100)
    r = T.risks({'k/risk.py': 0.81 * lim, 'k/drift.py': 150.0, 'k/fine.py': 50.0}, {'steps': {'k/risk.py': 100, 'k/drift.py': 100, 'k/fine.py': 100}})
    lv = {x['step']: x['level'] for x in r}
    out.append(('T4 RISK at >= 80 % of the limit, DRIFT over the row', lv == {'k/risk.py': 'RISK', 'k/drift.py': 'DRIFT'}, lv))
    # T4b (R36 run 9): the limit is the one the pipeline enforced, x the stage's contention factor; the factor is the
    # last one printed before the KAT's line; the reading nearest its limit is the one the risk is judged on
    txt = ('[t] kats INFO kat=test_a.py rc=0 secs=10.0 last=[]\n[t] kats INFO  contention_factor=1.68 census={}\n'
           '[t] kats INFO  kat=test_b.py rc=0 secs=352.6 last=[]\n')
    rd = T.kat_readings(txt)
    r2 = T.risks({'k/x.py': 0.81 * lim}, {'steps': {'k/x.py': 100}}, {'k/x.py': 1.68})
    r3 = T.risks({'k/x.py': 0.5 * lim}, {'steps': {'k/x.py': 100}}, {'k/x.py': 0.5})   # floor 1: 50 %, not 100 %
    ok4b = (rd == {'harness/kat/test_a.py': (10.0, 1.0), 'harness/kat/test_b.py': (352.6, 1.68)}
            and [x['level'] for x in r2] == ['DRIFT'] and r2[0]['limit_s'] == round(lim * 1.68, 1)
            and [x['level'] for x in r3] == ['DRIFT'])
    out.append(('T4b limit x contention factor (floor 1), factor read per KAT line', ok4b, (rd, r2, r3)))
    led = {'events': {}, 'at_risk': {}}
    e1 = T.ev('SIGTERM', 'task x', 's1', '2026-11-20T00:00:00')
    T.merge(led, [e1], [x for x in r if x['level'] == 'RISK'], 'now')
    T.triage(led, e1['key'], 'mitigated', mitigation=['M2'], note='detached')
    rk0 = next(iter(led['at_risk']))
    T.triage(led, rk0, 'mitigated', mitigation=['M8'], note='re-derived')
    T.merge(led, [], [x for x in r if x['level'] == 'RISK'], 'again')
    kept = led['at_risk'][rk0]['status'] == 'mitigated'
    T.merge(led, [dict(e1, source='s2', at='2026-11-21T00:00:00')], [], 'later')
    row = led['events'][e1['key']]
    rk = dict(led['at_risk'][rk0])
    led['at_risk'][rk0]['status'] = 'OPEN'
    T.merge(led, [], [], 'last')
    rk = dict(rk, status=led['at_risk'][rk0]['status'] if kept else 'lost-triage')
    ok5 = (row['count'] == 2 and row['status'] == 'mitigated' and row['sources'] == ['s1', 's2']
           and row['last_seen'] == '2026-11-21T00:00:00' and rk['status'] == 'cleared')
    out.append(('T5 merge keeps triage, counts repeats, clears an unmeasured risk', ok5, (row, rk['status'])))
    refused = []
    for kw in ({'kind': 'fixed'}, {'kind': 'mitigated', 'mitigation': ['M99']}, {'kind': 'mitigated'}):
        L = {'events': {'k': {'class': 'SIGTERM', 'task': 't', 'status': 'OPEN'}}, 'at_risk': {}}
        try:
            T.triage(L, 'k', kw['kind'], None, kw.get('mitigation', ()), None)
            refused.append(False)
        except SystemExit:
            refused.append(True)
    out.append(('T6 triage refuses no ref / unknown mitigation / no reason', refused == [True, True, True], refused))
    L = {'events': {'a': {'class': 'GONE', 'task': 't', 'status': 'OPEN'}},
         'at_risk': {'r': dict(r[0], status='OPEN') if r[0]['level'] == 'RISK' else dict(r[1], status='OPEN'),
                     'd': {'level': 'DRIFT', 'step': 's', 'secs': 1, 'frac_of_limit': 0.1, 'limit_s': 9, 'status': 'OPEN'}}}
    p1 = T.problems(L)
    L['events']['a'].update(status='fixed', triage={'ref': 'abc123', 'mitigation': ['M6'], 'note': 'x'})
    L['at_risk']['r'].update(status='mitigated', triage={'mitigation': ['M8'], 'note': 'x'})
    p2 = T.problems(L)
    ok7 = len(p1) == 2 and any(x.startswith('OPEN event a ') for x in p1) and any(x.startswith('OPEN risk r ') for x in p1) and p2 == []
    out.append(('T7 check: OPEN event + OPEN RISK are problems, DRIFT is not', ok7, (p1, p2)))
    led = json.loads((ROOT / T.LEDGER).read_text())
    bad = [k for k, x in led.get('events', {}).items() if x['class'] not in T.CLASSES or x['status'] not in T.TRIAGE + ('OPEN',)]
    bad += [m for x in list(led.get('events', {}).values()) + list(led.get('at_risk', {}).values())
            for m in ((x.get('triage') or {}).get('mitigation') or []) if m not in T.MITIGATIONS]
    txt = (ROOT / T.LEDGER).read_text() + (ROOT / T.MD).read_text()
    leaks = re.findall(r'/Users/|/home/|-Users-[a-z]|/private/tmp/|\b(?!127\.0\.0\.1)(?:\d{1,3}\.){3}\d{1,3}\b', txt)
    out.append(('T8 committed ledger well-formed and private', not bad and not leaks and led.get('events'), (bad, leaks[:5])))
    with tempfile.TemporaryDirectory() as d:
        log = Path(d) / 'job.out'
        log.write_text('[x] kats PASS\n')
        a = types.SimpleNamespace(done=None, stop=[], done_pattern=r'done\s+END', done_log=None, work=[str(log)],
                                  progress=None, counter=[], stall_s=60, max_restarts=0, start_grace_s=10, rss_mb=0,
                                  match='zzzz-no-such-proc', group=False)
        class Act:
            def __getattr__(self, n):
                return lambda *x, **k: None
        w = S.Watch(a, clock=lambda: 0.0, act=Act())
        before = S.done_by_pattern(a)
        log.write_text('[x] kats PASS\n[y] done     END   ok=True\n')
        after = S.done_by_pattern(a) and w.step() == 'DONE'
    out.append(('T9 stallwatch --done-pattern makes a normal end DONE', (before, after) == (False, True), (before, after)))
    return out


MUTANTS = [
    ('tl', "            out.append(ev('TIMEOUT', f\"go test {pkg.group(1) if pkg else '?'} timed out after {g.group(1)}\", source, at))",
     "            pass", 'T1: a go test timeout is not recorded'),
    ('tl', "{'-9': 'SIGKILL', '137': 'SIGKILL', '-15': 'SIGTERM', '143': 'SIGTERM', '124': 'TIMEOUT'}[r.group(2)]",
     "{'-9': 'SIGTERM', '137': 'SIGTERM', '-15': 'SIGTERM', '143': 'SIGTERM', '124': 'TIMEOUT'}[r.group(2)]", 'T1: a SIGKILL booked as SIGTERM'),
    ('tl', "            cls = 'UNMARKED_END' if ended_ok else 'GONE'", "            cls = 'UNMARKED_END'", 'T2: an unproven end booked as a false alarm'),
    ('tl', "        if ' STALLED' in ln:", "        if False:", 'T2: STALLED ignored'),
    ('tl', "            if 'terminated early' in summ:", "            if False:", 'T3: agent aborts not told apart'),
    ('tl', "    s = _TMP.sub('<tmp>', str(s))", "    s = str(s)", 'T3: tmp paths leak into labels'),
    ('tl', "    s = _PROJ.sub('-<user>-', s)", "    s = s", 'T3: the user name in a project dir leaks'),
    ('tl', "        for m in re.finditer(r'Command timed out after", "        for m in re.finditer(r'NEVER timed out after", 'T3: tool timeouts ignored'),
    ('tl', "        if not result:", "        if False:", 'T3: a quoted command line counted as a timeout'),
    ('tl', "        if 'timeoutledger' in line or 'TIMEOUTS.' in line:", "        if False:", 'T3: the tool re-reads its own output as evidence'),
    ('tl', "RISK_FRAC = 0.8 ", "RISK_FRAC = 0.95 ", 'T4: risk only at 95 % of the limit'),
    ('tl', "        limit = hangkit.budget_timeout(row) * cf", "        limit = hangkit.budget_timeout(row)", 'T4b: the contention factor ignored (R36 run-9 false RISK)'),
    ('tl', "        cf = max(1.0, float((factors or {}).get(k, 1.0)))", "        cf = float((factors or {}).get(k, 1.0))", 'T4b: a factor below 1 shrinks the limit'),
    ('tl', "            cf = float(m.group(1))", "            pass", 'T4b: the printed factor not read'),
    ('tl', "        level = 'RISK' if frac >= RISK_FRAC else 'DRIFT' if secs > row else None",
     "        level = 'RISK' if frac >= RISK_FRAC else None", 'T4: drift not recorded'),
    ('tl', "            r['count'] += 1", "            r['count'] = 1", 'T5: repeats not counted'),
    ('tl', "        R[x['key']] = dict(x, status=old.get('status', 'OPEN'), triage=old.get('triage'), measured=now)",
     "        R[x['key']] = dict(x, status='OPEN', triage=None, measured=now)", 'T5: a re-measured risk loses its triage'),
    ('tl', "            r['status'] = 'cleared'", "            pass", 'T5: an unmeasured risk stays OPEN'),
    ('tl', "    if kind == 'fixed' and not ref:", "    if False:", 'T6: fixed without a ref'),
    ('tl', "    bad = [m for m in mitigation if m not in MITIGATIONS]", "    bad = []", 'T6: unknown mitigation accepted'),
    ('tl', "        if r['status'] == 'OPEN' and r['level'] == 'RISK':", "        if False:", 'T7: an OPEN risk passes the check'),
    ('tl', "        if r['status'] == 'OPEN':\n            out.append(f\"OPEN event", "        if False:\n            out.append(f\"OPEN event", 'T7: an OPEN event passes the check'),
    ('sw', "        if done_by_pattern(a):\n            return 'DONE'", "        if False:\n            return 'DONE'", 'T9: --done-pattern ignored'),
    ('sw', "            return re.search(pat, fh.read().decode(errors='replace'), re.M) is not None", "            return True", 'T9: any log counts as done'),
]


def main():
    res = kats(load('tl'), load('sw'))
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:220]}")
    caught = 0
    for mod, a, b, why in MUTANTS:
        src = SRC[mod].read_text()
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        r, raised = [], None
        try:
            T = load('tl', src.replace(a, b)) if mod == 'tl' else load('tl')
            S = load('sw', src.replace(a, b)) if mod == 'sw' else load('sw')
            kats(T, S, r)
        except Exception as e:  # noqa: BLE001 — R36b: a crash is reported, never counted as catching the defect
            raised = f'{type(e).__name__}: {str(e)[:80]}'
        failed = [k.split()[0] for k, ok, _ in r if not ok]
        dead = bool(failed)
        caught += dead
        print(f"  {'caught  ' if dead else 'RAISED  ' if raised else 'SURVIVED'} {why}  [{','.join(failed)}]"
              + (f'  (then raised {raised})' if raised else ''))
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 timeout ledger KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
