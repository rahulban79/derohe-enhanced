#!/usr/bin/env python3
"""stepbudget.py — r28 (rft §7 B133, §0.9 rule 2): a wall-time budget per S7 step of the pipeline.

B133: tooling.project_wall_s went 512 s (r25) -> 1,901 s (r26) -> 1,469 s (r27) and the cause was found by hand, step
by step, a round late. The budget file harness/loop/STEP_BUDGETS.json holds, per S7 step (the step text as the
pipeline record writes it, run ids normalised to 'pipeline-<TS>'), the seconds it may take, derived from measured
records (its `_doc` names them and the rule), a default for a step it does not list, and a budget for the whole
project stage. The pipeline writes each step's `secs` into its record and the step list that went over budget into
the project PASS/FAIL event (`over_budget`, report-only: wall time under load is not a correctness failure);
tooling_intel reads the same function for the KPI steps_over_budget (target 0).

  python3 -I harness/kit/stepbudget.py [--record harness/loop/runs/pipeline_<ts>.jsonl]
      # the steps of a record (default: the newest) against the budgets; exit 0 within budget · 5 over (or a step with
      # no row of its own) · 2 unreadable
  python3 -I harness/kit/stepbudget.py --derive <rec1.jsonl> <rec2.jsonl> <rec3.jsonl> [--landed key=secs ...] [--write]
      # r29 (B192): the budget document the `_doc` rule gives for those records (print, or --write it); a step newer
      # than every record (a KAT that lands this round) takes its measured seconds from --landed
  python3 -I harness/kit/stepbudget.py --rederive-rows over|KEY[,KEY...] <rec1.jsonl> <rec2.jsonl> <rec3.jsonl> [--write]
      # r34 (GT-B57): re-derive only the named rows (or 'over': every row a step of those records overran) by the same
      # rule over three NEWER project-only records; the rest of the document keeps its derivation. The _doc then names
      # the rows and the records (ROWS_RX), and rows_from_doc() lets the KAT (SB3, SB7) recompute the whole file

r29 (B192): the r28d project stage ran 2,384-2,390 s against 1,840 s. stepbudget found the two R28 KATs over budget
(test_miners_r28.py 441 s, test_tools_kats_r28.py 377 s); both had no row of their own and ran on the 60 s default,
because the rule's "a new KAT gets a row the round it lands" was never done for them. Without them the stage is 1,566 s,
inside 1,840 s. unbudgeted() now names such steps (the root cause) and derive() is the rule as code, so a re-derivation
is one command instead of hand work.
"""
import datetime, json, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
BUDGETS = 'harness/loop/STEP_BUDGETS.json'
TS_RX = re.compile(r'pipeline-\d{8}T\d{6}')


def norm(step):
    """the budget key of a step text: run ids become 'pipeline-<TS>'. Pure."""
    return TS_RX.sub('pipeline-<TS>', str(step or '').strip())


def load(root=ROOT):
    """the budget document ({'default_s', 'project_wall_s', 'steps': {key: s}}); raises OSError/ValueError."""
    return json.loads((Path(root) / BUDGETS).read_text())


def _ts(o):
    try:
        return datetime.datetime.fromisoformat(o['t'])
    except (KeyError, TypeError, ValueError):
        return None


def step_secs(events):
    """[(step, seconds)] of the project stage of one record: the event's own `secs` when the pipeline wrote it (r28),
    else the time since the previous event (records before r28; the pipeline runs S7 steps one after another). Pure."""
    out, prev = [], None
    for o in events:
        t = _ts(o)
        if o.get('stage') == 'project' and o.get('step') and o.get('status') == 'INFO' and not o.get('skipped'):
            if isinstance(o.get('secs'), (int, float)):
                out.append((o['step'], float(o['secs'])))
            elif t and prev:
                out.append((o['step'], (t - prev).total_seconds()))
        if t:
            prev = t
    return out


# R35 B395 (CR-10): the cap had a second literal here (CF_MAX = 3.0, "the pipeline's CONTENTION_FACTOR_MAX"), so a change
# of the pipeline's cap left the report stretching budgets by another factor than the hard limit. The one source is
# fix_build_verify.CONTENTION_FACTOR_MAX, read from its source text (importing the pipeline would run its module code).
PIPELINE = 'harness/pipeline/fix_build_verify.py'
CF_MAX_RX = re.compile(r'^CONTENTION_FACTOR_MAX = ([0-9]+(?:\.[0-9]+)?)\b', re.M)


def cf_max(root=ROOT):
    """the pipeline's CONTENTION_FACTOR_MAX (its one definition line), or 1.0 when the pipeline file or the line is
    missing: a budget is never stretched on a guess (fix_build_verify.contention_factor's own rule)."""
    try:
        m = CF_MAX_RX.findall((Path(root) / PIPELINE).read_text(encoding='utf-8'))
    except OSError:
        return 1.0
    return float(m[0]) if len(m) == 1 else 1.0


def stage_cf(events, cap=None):
    """R34 GT-B122: the contention factor the project stage measured at its start (its INFO contention_factor event),
    clamped to [1, cap]; 1.0 when the record has none (records before r30). cap (R35 B395): the pipeline's
    CONTENTION_FACTOR_MAX (cf_max()); the pipeline writes the factor already clamped, so the cap only bounds a forged
    or hand-edited record, by the same value the hard limit uses. Pure when cap is given."""
    cap = cf_max() if cap is None else float(cap)
    for o in events:
        if o.get('stage') == 'project' and isinstance(o.get('contention_factor'), (int, float)):
            return min(cap, max(1.0, float(o['contention_factor'])))
    return 1.0


def over(steps, doc, cf=1.0):
    """[(key, seconds, budget)] of the steps over their budget (x cf, R34 GT-B122), slowest overrun first. Pure."""
    default = float(doc.get('default_s', 60))
    b = doc.get('steps') or {}
    res = []
    for s, n in steps:
        k = norm(s)
        lim = round(float(b.get(k, default)) * cf, 1)
        if n > lim:
            res.append((k, round(n, 1), lim))
    return sorted(res, key=lambda x: -(x[1] - x[2]))


def wall_over(steps, doc, cf=1.0):
    """(total seconds, budget x cf, over?) of the project stage. Pure. R35 B372 (HK-14): the stage wall is judged
    against the same stretch as its steps (report() passes the stage's contention factor); cf 1.0 is the raw verdict."""
    tot = round(sum(n for _, n in steps), 1)
    lim = round(float(doc.get('project_wall_s', 0) or 0) * cf, 1)
    return tot, lim, bool(lim and tot > lim)


def unbudgeted(steps, doc):
    """[key] of the steps that have no row of their own and run on default_s: a KAT that landed without its budget row
    (r29 B192). Pure."""
    b = doc.get('steps') or {}
    return sorted({norm(s) for s, _ in steps} - set(b))


def _up10(x):
    return int(-(-float(x) // 10) * 10)


def derive(records, landed=None, default_s=60):
    """the budget document the `_doc` rule gives (r29 B192): `records` = event lists of project-only PASS runs; each
    step's budget = max(30, 1.5 x its slowest time over the records, rounded up to 10 s); `landed` = {key: measured s}
    for steps newer than every record (their measured time joins the slowest wall too); project_wall_s = 1.25 x the
    slowest project wall, rounded up to 10 s. Pure."""
    slow, walls = {}, []
    for ev in records:
        st = step_secs(ev)
        walls.append(sum(n for _, n in st))
        for s, n in st:
            k = norm(s)
            slow[k] = max(slow.get(k, 0.0), n)
    extra = 0.0
    for k, n in (landed or {}).items():
        k = norm(k)
        if k not in slow:
            extra += float(n)
        slow[k] = max(slow.get(k, 0.0), float(n))
    return {'default_s': default_s, 'project_wall_s': _up10(1.25 * (max(walls or [0.0]) + extra)),
            'steps': {k: max(30, _up10(1.5 * n)) for k, n in sorted(slow.items())}}


def project_only_pass(event_lists):
    """r30 B262: the index of the newest PROJECT-ONLY PASS record among `event_lists` (oldest first): a record with a
    project PASS event and NO build stage (a full run's S7 is not a project-only record: its wall includes the full
    run's S1-S5 load; the rule budgets project-only records); None when there is none. Pure."""
    for i in range(len(event_lists) - 1, -1, -1):
        ev = event_lists[i]
        if any(o.get('stage') == 'build' for o in ev):
            continue
        if any(o.get('stage') == 'project' and o.get('status') == 'PASS' for o in ev):
            return i
    return None


ROWS_RX = re.compile(r'r34 \(GT-B57\) rows re-derived by the same rule over (pipeline_\d{8}T\d{6}\.jsonl), '
                     r'(pipeline_\d{8}T\d{6}\.jsonl), (pipeline_\d{8}T\d{6}\.jsonl): (.*?)\.(?: |$)')
ROW_RX = re.compile(r'(\S+\.py(?: --?[\w-]+| [a-z]+)*) -> (\d+) s')


def rows_rederive(records, keys):
    """r34 (GT-B57): {key: budget} for `keys` by the `_doc` rule over `records` (event lists of three project-only PASS
    runs): max(30, 1.5 x the slowest time of the key, rounded up to 10 s). A key no record measured is refused
    (KeyError): a row is never re-derived from nothing. Pure."""
    slow = {}
    for ev in records:
        for s, n in step_secs(ev):
            k = norm(s)
            slow[k] = max(slow.get(k, 0.0), n)
    missing = [k for k in keys if norm(k) not in slow]
    if missing:
        raise KeyError(f'no record measured {missing}')
    return {norm(k): max(30, _up10(1.5 * slow.get(norm(k), 0.0))) for k in keys}


def over_keys(records, doc):
    """r34 (GT-B57): the sorted row keys some step of `records` overran under `doc`. Pure."""
    return sorted({k for ev in records for k, _, _ in over(step_secs(ev), doc)})


def rows_groups(doc):
    """R35 B372 (HK-06): [([record names], {key: budget})] of every row re-derivation note the `_doc` states, oldest
    first. Each note names ITS records and only the rows those records gave. Pure."""
    return [([m.group(1), m.group(2), m.group(3)], {k: int(v) for k, v in ROW_RX.findall(m.group(4))})
            for m in ROWS_RX.finditer(doc.get('_doc', ''))]


def rows_from_doc(doc):
    """r34 (GT-B57): ([record names], {key: budget}) of the NEWEST row re-derivation the `_doc` states, or ([], {}).
    Pure. R35 (HK-06): a doc may hold several notes (rows_groups); this reads the last."""
    g = rows_groups(doc)
    return g[-1] if g else ([], {})


def note_rows(doc, recs, new):
    """R35 B372 (HK-06): the `_doc` after a re-derivation of `new` ({key: budget}) over `recs` (record names): the older
    notes keep their own records and lose only the rows `new` re-derives (a note left with no row is dropped), and one
    new note names `recs` with exactly `new`. A row is never credited to records that did not measure it. Pure."""
    text = doc.get('_doc', '')

    def keep(m):
        rows = {k: v for k, v in ROW_RX.findall(m.group(4)) if k not in new}
        if not rows:
            return ''
        return (f'r34 (GT-B57) rows re-derived by the same rule over {m.group(1)}, {m.group(2)}, {m.group(3)}: '
                + ', '.join(f'{k} -> {v} s' for k, v in sorted(rows.items())) + '. ')
    base = re.sub(r'  +', ' ', ROWS_RX.sub(keep, text)).rstrip()
    note = ('r34 (GT-B57) rows re-derived by the same rule over ' + ', '.join(recs) + ': '
            + ', '.join(f'{k} -> {b} s' for k, b in sorted(new.items())) + '.')
    return f'{base} {note}'


def report(events, doc):
    """the `over_budget` field the pipeline writes into its project PASS/FAIL event. Pure."""
    st = step_secs(events)
    # R34 GT-B122 (pipeline run 5l, contention 2.07): the hard step limit already stretches by the stage's contention
    # factor (fix_build_verify step_timeout), the report did not, so load read as a regression. 'over' is judged
    # against budget x cf; 'over_raw' keeps the unstretched overruns visible, never hidden
    # R35 B372 (HK-14): the stage wall is judged by the same rule (budget x cf); 'wall_over_raw' keeps the raw verdict
    cf = stage_cf(events)
    tot, lim, wo = wall_over(st, doc, cf)
    _, lim_raw, wo_raw = wall_over(st, doc)
    return {'steps': len(st), 'wall_s': tot, 'wall_budget_s': lim, 'wall_over': wo, 'contention_factor': cf,
            'wall_budget_raw_s': lim_raw, 'wall_over_raw': wo_raw,
            'over': [f'{k} {n:g}s > {b:g}s' for k, n, b in over(st, doc, cf)], 'unbudgeted': unbudgeted(st, doc),
            'over_raw': [f'{k} {n:g}s > {b:g}s' for k, n, b in over(st, doc)]}


def read_record(path):
    """R35 B372 (HK-14): the events of one run record; an unparsable line (the torn last line of a run still appending)
    is skipped, as kit/restart_cert.read_events does. Raises OSError only."""
    out = []
    for line in Path(path).read_text(errors='replace').splitlines():
        try:
            o = json.loads(line)
        except ValueError:
            continue
        if isinstance(o, dict):
            out.append(o)
    return out


def finished(events):
    """R35 B372 (HK-14): the record ran to its end (the pipeline's finish() event: stage 'done', status 'END'). Pure."""
    return any(o.get('stage') == 'done' and o.get('status') == 'END' for o in events)


def newest_finished(paths):
    """the newest of `paths` (oldest first) whose record has its END event, else None: without --record a live run's
    half-written record is never the one judged. Reads files."""
    for p in reversed(list(paths)):
        try:
            if finished(read_record(p)):
                return p
        except OSError:
            continue
    return None


def main(argv):
    if {'-h', '--help'} & set(argv):
        print(__doc__)
        return 0
    if '--derive' in argv:
        return derive_main(argv)
    if '--rederive-rows' in argv:
        return rows_main(argv)
    try:
        doc = load(ROOT)
        rec = Path(argv[argv.index('--record') + 1]) if '--record' in argv else \
            newest_finished(sorted((ROOT / 'harness/loop/runs').glob('pipeline_*.jsonl')))
        if rec is None:
            raise IndexError('no finished pipeline record (a run END event)')
        ev = read_record(rec)
    except (OSError, ValueError, IndexError) as e:
        print(f'stepbudget: unreadable ({type(e).__name__}: {e})')
        return 2
    r = report(ev, doc)
    for x in r['over']:
        print('OVER', x)
    for x in r['unbudgeted']:
        print('NO ROW', x)
    print(f"stepbudget {rec.name}: {r['steps']} steps · wall {r['wall_s']:g} s (budget {r['wall_budget_s']:g}"
          f"{', OVER' if r['wall_over'] else ''}) · over budget {len(r['over'])} · no row {len(r['unbudgeted'])}")
    return 5 if r['over'] or r['wall_over'] or r['unbudgeted'] else 0


def derive_main(argv):
    """--derive rec... [--landed key=secs ...] [--write]: print (or write) the rule's budget document; the _doc names
    the records. exit 0 · 2 unreadable"""
    i = argv.index('--derive')
    recs, landed, k = [], {}, i + 1
    while k < len(argv) and not argv[k].startswith('--'):
        recs.append(Path(argv[k]))
        k += 1
    for j, a in enumerate(argv):
        if a == '--landed':
            for kv in argv[j + 1:]:
                if kv.startswith('--'):
                    break
                key, _, secs = kv.rpartition('=')
                landed[key] = float(secs)
    try:
        evs = [[json.loads(l) for l in (p if p.is_absolute() else ROOT / p).read_text().splitlines() if l.strip()] for p in recs]
        old = load(ROOT)
    except (OSError, ValueError) as e:
        print(f'stepbudget: unreadable ({type(e).__name__}: {e})')
        return 2
    if len(evs) != 3:
        print('stepbudget: --derive takes exactly three records (the rule)')
        return 2
    doc = derive(evs, landed, old.get('default_s', 60))
    walls = [round(sum(n for _, n in step_secs(ev))) for ev in evs]
    doc = {'_doc': RULE_DOC.format(recs=', '.join(p.name for p in recs), walls=' / '.join(map(str, walls)),
                                   landed=', '.join(f'{norm(a)} {b:g} s' for a, b in landed.items()) or 'none'), **doc}
    text = json.dumps(doc, indent=1, sort_keys=False, ensure_ascii=False) + '\n'
    if '--write' in argv:
        (ROOT / BUDGETS).write_text(text)
        print(f'stepbudget: wrote {BUDGETS}: {len(doc["steps"])} rows, project_wall_s {doc["project_wall_s"]}')
    else:
        print(text, end='')
    return 0


def rows_main(argv):
    """--rederive-rows over|KEY,... rec1 rec2 rec3 [--write]: re-derive those rows only (r34 GT-B57). exit 0 · 2
    unreadable / not three records / a key no record measured"""
    i = argv.index('--rederive-rows')
    sel = argv[i + 1] if i + 1 < len(argv) else ''
    recs = [Path(x) for x in argv[i + 2:] if not x.startswith('--')]
    try:
        evs = [[json.loads(l) for l in (p if p.is_absolute() else ROOT / p).read_text().splitlines() if l.strip()] for p in recs]
        doc = load(ROOT)
    except (OSError, ValueError) as e:
        print(f'stepbudget: unreadable ({type(e).__name__}: {e})')
        return 2
    if len(evs) != 3:
        print('stepbudget: --rederive-rows takes exactly three records (the rule)')
        return 2
    keys = over_keys(evs, doc) if sel == 'over' else [k for k in sel.split(',') if k]
    try:
        new = rows_rederive(evs, keys)
    except KeyError as e:
        print(f'stepbudget: {e}')
        return 2
    steps = dict(doc.get('steps') or {})
    for k, b in new.items():
        print(f"ROW {k}: {steps.get(k, 'none')} -> {b} s")
        steps[k] = b
    # R35 B372 (HK-06): one note per re-derivation (note_rows); the old rows stay with the records that measured them
    out = dict(doc, _doc=note_rows(doc, [p.name for p in recs], new), steps=dict(sorted(steps.items())))
    out = {'_doc': out.pop('_doc'), **out}
    if '--write' in argv:
        (ROOT / BUDGETS).write_text(json.dumps(out, indent=1, sort_keys=False, ensure_ascii=False) + '\n')
        print(f'stepbudget: wrote {BUDGETS}: {len(new)} row(s) re-derived')
    return 0


RULE_DOC = ('r29 (rft §7 B133, B192; harness/kit/stepbudget.py derive()): seconds each S7 step of the pipeline may take. '
            'Rule: budget = max(30, 1.5 x the slowest of three project-only records, rounded up to 10 s); default_s for a step '
            'not listed (a new KAT gets a row the round it lands: --landed, its measured seconds); project_wall_s = 1.25 x the '
            'slowest project wall (plus the landed steps), rounded up to 10 s. Measured records: {recs} (project walls {walls} s); '
            'landed: {landed}. Report-only: the pipeline writes over_budget into its project event; tooling_intel KPI '
            'steps_over_budget (target 0). Re-derive with the same rule when a step is cut or a step is added, never to hide '
            'an overrun; unbudgeted() names a step without its row.')


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
