#!/usr/bin/env python3
"""test_timeouts_r36d.py: KAT for the R36d pipeline-run detector in harness/kit/timeoutledger.py (rft §0.13 point 6;
user 2026-12-02: the R36 full runs 1-14 and project-only runs 1-4 had failed and none was a ledger event, because
GATE_FAIL read regen logs only; every fix_build_verify run of every round is in harness/loop/runs/pipeline_*.jsonl).

  D1  a stage FAIL is a GATE_FAIL 'stage s'; a LATER run passing s closes it as fixed (ref names that run); a later
      FAIL keeps it OPEN; a FAIL then a PASS of s in the SAME run stays a failure; INFO / START / SKIP lines and the
      run / done stages are never stages
      a clean round check is logged INFO (fix_build_verify event('round', 'INFO')): it is round's PASS; INFO of any
      other stage is progress, never a pass
  D2  a run with no done event is UNMARKED_END; the newest run younger than PIPE_LIVE_S is running (no event); the
      newest run older than that, or any earlier run, is an event
  D3  a done event with ok false and no failed stage is stage 'pipeline'; a later ok true closes it; a done ok false
      WITH a failed stage adds no 'pipeline' event
  D4  times: the event time is the FAIL line's time in UTC ('-08:00' offset applied); an unreadable time is None
  D5  wiring: scan() reads <runs>/pipeline_*.jsonl in name (time) order, and a full ledger merge closes the R36 run 13
      shape (mutate FAIL, then a run passing mutate) as fixed; a run passed to scan as the newest and young is skipped
  D6  merge: --check (non-strict) does not refuse an OPEN stage GATE_FAIL, --check --strict does
Offline (temp dirs). Planted defects in copies of timeoutledger.py are each caught by a failed named check (a crash is
not a catch).
  python3 -I harness/kat/test_timeouts_r36d.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, json, os, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
TL = ROOT / 'harness/kit/timeoutledger.py'


def load(text=None, tag='real'):
    path = TL
    if text is not None:
        d = Path(tempfile.mkdtemp(prefix='kat-r36d-'))
        path = d / TL.name
        path.write_text(text)
    spec = importlib.util.spec_from_file_location(f'timeoutledger_{tag}', path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    m.ROOT = ROOT
    return m


def E(stage, status, t='2026-12-01T19:32:53-08:00', **kw):
    return dict(t=t, stage=stage, status=status, **kw)


BEGIN = E('run', 'BEGIN')
R12 = [BEGIN, E('kats', 'START'), E('kats', 'INFO'), E('kats', 'PASS'), E('mutate', 'START'), E('mutate', 'FAIL'),
       E('done', 'END', ok=False)]
R13 = [BEGIN, E('kats', 'PASS'), E('mutate', 'FAIL', t='2026-12-01T22:25:19-08:00'), E('done', 'END', ok=False)]
R15 = [BEGIN, E('kats', 'PASS'), E('mutate', 'PASS'), E('flaky', 'SKIP'), E('done', 'END', ok=True)]


def d1(t):
    a = t.parse_pipeline_runs([('p12', R12), ('p13', R13), ('p15', R15)])
    b = t.parse_pipeline_runs([('p12', R12), ('p13', R13)])
    c = t.parse_pipeline_runs([('p1', [BEGIN, E('kats', 'FAIL'), E('kats', 'PASS'), E('done', 'END', ok=False)])])
    f = t.parse_pipeline_runs([('p1', R13), ('p2', [BEGIN, E('mutate', 'SKIP'), E('done', 'END', ok=True)])])
    g = t.parse_pipeline_runs([('p1', R13), ('p2', R15), ('p3', R13)])
    rnd = [BEGIN, E('round', 'FAIL'), E('done', 'END', ok=False)]
    h = t.parse_pipeline_runs([('p1', rnd), ('p2', [BEGIN, E('round', 'INFO'), E('done', 'END', ok=True)])])
    k = t.parse_pipeline_runs([('p1', R13), ('p2', [BEGIN, E('mutate', 'INFO'), E('done', 'END', ok=True)])])
    d = t.parse_pipeline_runs([('p1', [BEGIN, E('flaky', 'SKIP'), E('fence', 'INFO'), E('kats', 'START'),
                                       E('done', 'END', ok=True)])])
    ok = (len(a) == 2 and {e['task'] for e in a} == {'p12: stage mutate failed', 'p13: stage mutate failed'}
          and all(e['class'] == 'GATE_FAIL' and e.get('auto', {}).get('status') == 'fixed'
                  and e['auto']['ref'] == 'p15 stage mutate PASS' for e in a)
          and len(b) == 2 and not any(e.get('auto') for e in b)
          and len(c) == 1 and c[0]['task'] == 'p1: stage kats failed' and d == []
          and [x['task'] for x in f] == ['p1: stage mutate failed'] and not f[0].get('auto')
          and len(g) == 2 and not any(x.get('auto') for x in g)
          and len(h) == 1 and h[0].get('auto', {}).get('ref') == 'p2 stage round PASS'
          and len(k) == 1 and not k[0].get('auto'))
    return 'D1 stage FAIL events, closure by a later PASS', ok, (a, b, c, d, f, g, h, k)


def d2(t):
    nodone = [BEGIN, E('kats', 'PASS')]
    a = t.parse_pipeline_runs([('p1', nodone), ('p2', R15)], newest_age_s=10)
    b = t.parse_pipeline_runs([('p1', R15), ('p2', nodone)], newest_age_s=600)
    c = t.parse_pipeline_runs([('p1', R15), ('p2', nodone)], newest_age_s=t.PIPE_LIVE_S + 1)
    e = t.parse_pipeline_runs([('p1', R15), ('p2', nodone)], newest_age_s=None)
    ok = ([x['class'] for x in a] == ['UNMARKED_END'] and 'p1' in a[0]['task'] and b == []
          and [x['class'] for x in c] == ['UNMARKED_END'] and 'p2' in c[0]['task'] and len(e) == 1)
    return 'D2 a run without its done event', ok, (a, b, c, e)


def d3(t):
    bare = [BEGIN, E('kats', 'PASS'), E('done', 'END', ok=False)]
    a = t.parse_pipeline_runs([('p1', bare), ('p2', R15)])
    b = t.parse_pipeline_runs([('p1', bare)])
    c = t.parse_pipeline_runs([('p1', R13)])
    ok = (len(a) == 1 and a[0]['task'] == 'p1: stage pipeline failed' and a[0].get('auto', {}).get('ref') == 'p2 stage pipeline PASS'
          and len(b) == 1 and not b[0].get('auto') and [x['task'] for x in c] == ['p1: stage mutate failed'])
    return 'D3 done ok=false without a failed stage', ok, (a, b, c)


def d4(t):
    a = t.parse_pipeline_runs([('p13', R13)])
    ok = (a[0]['at'] == '2026-12-02T06:25:19' and t._utc('2026-12-01T19:32:53-08:00') == '2026-12-02T03:32:53'
          and t._utc('garbage') is None and t._utc(None) is None)
    return 'D4 UTC event times', ok, (a, t._utc('2026-12-01T19:32:53-08:00'))


def _fixture(runs_dir, young=False):
    runs_dir.mkdir(parents=True, exist_ok=True)
    for name, evs in (('pipeline_20261201T200650.jsonl', R13), ('pipeline_20261202T050122.jsonl', R15)):
        (runs_dir / name).write_text('\n'.join(json.dumps(e) for e in evs) + '\nnot json\n')
    (runs_dir / 'pipeline_20261130T000000.jsonl').write_text(json.dumps(BEGIN) + '\n')        # older, never ended
    (runs_dir / 'flaky_20261130T000000.json').write_text('{}')                                 # not a run file
    if young:
        (runs_dir / 'pipeline_20261203T000000.jsonl').write_text(json.dumps(BEGIN) + '\n')    # newest, running
    for p in runs_dir.iterdir():
        os.utime(p, (1_790_000_000, 1_790_000_000))   # ~116 days before the scan's now


def d5(t):
    with tempfile.TemporaryDirectory() as d:
        st, se, rd = Path(d) / 'state', Path(d) / 'sess', Path(d) / 'runs'
        st.mkdir(); se.mkdir()
        _fixture(rd)
        evs, _ = t.scan(state=st, sessions=se, project='proj', budgets={'steps': {}, 'default_s': 60},
                        now='2027-01-15T08:00:00', runs=rd)
        led = {'events': {}, 'at_risk': {}}
        t.merge(led, evs, [], now='2027-01-15T08:00:00')
        rd2 = Path(d) / 'runs2'
        _fixture(rd2, young=True)
        evs2, _ = t.scan(state=st, sessions=se, project='proj', budgets={'steps': {}, 'default_s': 60},
                         now='2027-01-15T08:00:00', runs=rd2)
        os.utime(rd2 / 'pipeline_20261203T000000.jsonl', None)          # written now: running
        evs3, _ = t.scan(state=st, sessions=se, project='proj', budgets={'steps': {}, 'default_s': 60},
                         runs=rd2)
    tasks = sorted(e['task'] for e in evs)
    rows = {r['task']: r for r in led['events'].values()}
    m13 = rows.get('pipeline_20261201T200650.jsonl: stage mutate failed', {})
    t3 = sorted(e['task'] for e in evs3 if e['class'] == 'UNMARKED_END')
    ok = (tasks == ['pipeline_20261130T000000.jsonl: pipeline run ended without its done event',
                    'pipeline_20261201T200650.jsonl: stage mutate failed']
          and m13.get('status') == 'fixed' and 'pipeline_20261202T050122.jsonl stage mutate PASS' in m13.get('triage', {}).get('ref', '')
          and rows['pipeline_20261130T000000.jsonl: pipeline run ended without its done event']['status'] == 'OPEN'
          and sum(e['class'] == 'UNMARKED_END' for e in evs2) == 2
          and t3 == ['pipeline_20261130T000000.jsonl: pipeline run ended without its done event'])
    return 'D5 scan reads the run files and merge closes the run 13 shape', ok, (tasks, m13, t3)


def d6(t):
    a = t.parse_pipeline_runs([('p13', R13)])
    led = {'events': {}, 'at_risk': {}}
    t.merge(led, a, [], now='2026-12-02T00:00:00')
    ok = t.problems(led) == [] and len(t.problems(led, strict=True)) == 1
    return 'D6 an OPEN stage failure: strict-only refusal', ok, (t.problems(led), t.problems(led, strict=True))


def kats(t):
    out = []
    for f in (d1, d2, d3, d4, d5, d6):
        try:
            out.append(f(t))
        except Exception as e:                     # a crash is a failed check, never a pass
            out.append((f'{f.__name__.upper()} raised', False, f'{type(e).__name__}: {e}'))
    return out


MUTANTS = [
    ("            elif st.get(g) != 'FAIL':\n                st[g] = 'PASS'", "            else:\n                st[g] = 'PASS'",
     'D1: a later PASS in the same run undoes a FAIL'),
    ("            if not g or g in ('run', 'done') or v not in ('PASS', 'FAIL'):",
     "            if not g or g in ('run', 'done') or v not in ('PASS', 'FAIL', 'SKIP'):", 'D1: a SKIP counted as a stage'),
    ("            if last is not None and last[1] == 'PASS':", "            if last is not None:", 'D1/D5: a later FAIL closes it'),
    ("            last = later[-1] if later else None", "            last = later[0] if later else None",
     'D1: the first later run, not the last, decides'),
    ("STAGE_OK = {'round': 'INFO'}", "STAGE_OK = {}", 'D1: a clean round check never closes a round failure'),
    ("            if g in STAGE_OK and v == STAGE_OK[g]:", "            if v == 'INFO':", 'D1: any INFO progress line read as a pass'),
    ("            live = i == len(seen) - 1 and newest_age_s is not None and newest_age_s < live_s",
     "            live = newest_age_s is not None and newest_age_s < live_s", 'D2: every unended run treated as running'),
    ("            if not live:\n                out.append(ev('UNMARKED_END'", "            if False:\n                out.append(ev('UNMARKED_END'",
     'D2/D5: an unended run is never an event'),
    ("            elif done[-1].get('ok') is False and 'FAIL' not in st.values():",
     "            elif done[-1].get('ok') is False:", 'D3: a pipeline event added beside a failed stage'),
    ("            if done[-1].get('ok') is True:\n                st['pipeline'] = 'PASS'", "            if False:\n                pass",
     'D3: ok true never closes a pipeline failure'),
    ("        d = d.astimezone(datetime.timezone.utc)", "        d = d.replace(tzinfo=None)", 'D4: the offset ignored'),
    ("    pr = sorted(Path(runs or ROOT / 'harness/loop/runs').glob('pipeline_*.jsonl'))",
     "    pr = sorted(Path(runs or ROOT / 'harness/loop/runs').glob('pipeline_*.jsonl'), reverse=True)",
     'D5: the run files out of time order'),
    ("    events += parse_pipeline_runs([(f.name, _jsonl(f)) for f in pr],", "    _ = parse_pipeline_runs([(f.name, _jsonl(f)) for f in pr],",
     'D5: scan does not read the runs'),
]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {'' if ok else str(d)[:400]}")
    src = TL.read_text()
    caught = 0
    for j, (a, b, why) in enumerate(MUTANTS):
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        named = set(why.split(':')[0].split('/'))
        try:
            r = kats(load(src.replace(a, b), f'm{j}'))
            failed = {k.split()[0] for k, ok, _ in r if not ok and 'raised' not in k}
            hit = bool(named & failed)
        except Exception as e:                    # a crash is not a catch
            hit = False
            print(f'  (raised {type(e).__name__}: not counted)')
        caught += hit
        print(f"  {'caught  ' if hit else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36d pipeline-run KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
