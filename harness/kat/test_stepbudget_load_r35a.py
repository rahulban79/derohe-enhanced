#!/usr/bin/env python3
"""test_stepbudget_load_r35a.py — R35 (rft §7 B372 HK-14 / HK-06, B389 CR-4, B395 CR-10): the step-budget verdicts are
consistent under load, safe beside a live run, keep their provenance under repeated re-derivation, and read the
contention cap from its one source.

  SL1  HK-14: report() judges the stage wall against project_wall_s x the stage's contention factor (as the steps), and
       keeps the raw verdict visible (wall_over_raw, wall_budget_raw_s)
  SL2  HK-14: read_record() skips a torn line (a run still appending); newest_finished() never picks a record without
       its 'done END' event
  SL3  HK-06: two --rederive-rows over disjoint record sets leave two notes, each naming its own records and only the
       rows those records gave; a re-derived row moves to the newer note; an emptied note is dropped; the doc's every
       note re-derives exactly from its own (forged) records
  SL4  CR-10: the cap is the pipeline's CONTENTION_FACTOR_MAX read from the tree (a tree with 4.0 caps at 4.0, a tree
       with no pipeline file or no definition line stretches nothing: 1.0); stepbudget defines no cap literal
  SL5  CR-4: tooling_intel's steps_over_budget KPI family carries the unstretched overruns (steps_over_budget_raw,
       project_wall_over_budget_raw) next to the stretched ones, over a forged record in a temporary tree

Offline: forged records in temporary directories, no RPC, no live file written. Then each planted mutation (an exact
source replacement that undoes one fix; each anchor occurs exactly once) must fail a KAT.

  python3 -I harness/kat/test_stepbudget_load_r35a.py     # exit 0 all ok and every mutant caught · 1 otherwise
"""
import contextlib, io, json, re, shutil, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = {'sb': ROOT / 'harness/kit/stepbudget.py', 'ti': ROOT / 'harness/intel/tooling_intel.py'}
PIPE = ROOT / 'harness/pipeline/fix_build_verify.py'


def load(key, text=None, file=None):
    """the module `key` from `text` (default: its source), exec'd as if it lived at `file` (default: its real path)"""
    f = Path(file or SRC[key])
    g = {'__name__': f'r35a_{key}_{abs(hash((text or "")[:64] + str(f)))}', '__file__': str(f)}
    exec(compile(text if text is not None else SRC[key].read_text(), str(f), 'exec'), g)
    return _ns(g)


def _ns(g):
    class N:
        pass
    n = N()
    n.__dict__.update(g)
    return n


def ev_of(steps, cf=None, done=True, t0='2026-11-25T00:00:00-08:00'):
    ev = [{'t': t0, 'stage': 'run', 'status': 'BEGIN'}, {'t': t0, 'stage': 'project', 'status': 'START'}]
    if cf is not None:
        ev.append({'t': t0, 'stage': 'project', 'status': 'INFO', 'contention_factor': cf})
    ev += [{'t': t0, 'stage': 'project', 'status': 'INFO', 'step': s, 'rc': 0, 'secs': n} for s, n in steps]
    ev.append({'t': t0, 'stage': 'project', 'status': 'PASS'})
    if done:
        ev.append({'t': t0, 'stage': 'done', 'status': 'END', 'ok': True})
    return ev


def kat_sl1(src):
    SB = load('sb', src['sb'])
    doc = {'default_s': 60, 'project_wall_s': 100, 'steps': {'a.py': 60, 'b.py': 60}}
    r = SB.report(ev_of([('a.py', 70.0), ('b.py', 80.0)], cf=2.0), doc)
    ok = (r['wall_s'] == 150.0 and r['wall_budget_s'] == 200.0 and r['wall_over'] is False
          and r.get('wall_over_raw') is True and r.get('wall_budget_raw_s') == 100.0)
    q = SB.report(ev_of([('a.py', 70.0), ('b.py', 80.0)]), doc)          # no factor: x1, both verdicts raw
    ok = ok and q['wall_over'] is True and q['wall_over_raw'] is True and q['wall_budget_s'] == 100.0
    return ok, {k: r.get(k) for k in ('wall_s', 'wall_budget_s', 'wall_over', 'wall_budget_raw_s', 'wall_over_raw')}


def kat_sl2(src):
    SB = load('sb', src['sb'])
    with tempfile.TemporaryDirectory(prefix='r35a-sl2-') as d:
        d = Path(d)
        done = d / 'pipeline_20261125T000000.jsonl'
        live = d / 'pipeline_20261125T010000.jsonl'
        done.write_text(''.join(json.dumps(o) + '\n' for o in ev_of([('a.py', 1.0)])))
        live.write_text(''.join(json.dumps(o) + '\n' for o in ev_of([('a.py', 1.0)], done=False)) + '{"t": "2026-11-25T0')
        try:
            rows = SB.read_record(live)
        except ValueError as e:
            return False, f'torn line raised {e}'
        pick = SB.newest_finished([done, live])
        none = SB.newest_finished([live])
    ok = len(rows) == 4 and pick == done and none is None
    return ok, f'live rows {len(rows)} (torn line skipped), newest finished {getattr(pick, "name", pick)}, only-live -> {none}'


R1 = ['pipeline_20261118T103001.jsonl', 'pipeline_20261119T093319.jsonl', 'pipeline_20261119T115219.jsonl']
R2 = ['pipeline_20261124T000001.jsonl', 'pipeline_20261124T000002.jsonl', 'pipeline_20261124T000003.jsonl']


def kat_sl3(src):
    SB = load('sb', src['sb'])
    recs1 = [ev_of([('a.py', 40.0), ('b.py', 20.0)]), ev_of([('a.py', 45.8)]), ev_of([('b.py', 29.0)])]
    recs2 = [ev_of([('b.py', 60.0), ('c.py', 100.0)]), ev_of([('c.py', 90.0)]), ev_of([('b.py', 10.0)])]
    new1 = SB.rows_rederive(recs1, ['a.py', 'b.py'])                 # a 70, b 50
    doc = {'_doc': 'rule text.', 'steps': {}}
    doc['_doc'] = SB.note_rows(doc, R1, new1)
    new2 = SB.rows_rederive(recs2, ['b.py', 'c.py'])                 # b 90, c 150 (a is not in these records)
    doc['_doc'] = SB.note_rows(doc, R2, new2)
    groups = SB.rows_groups(doc)
    want = [(R1, {'a.py': 70}), (R2, {'b.py': 90, 'c.py': 150})]
    by = {tuple(R1): recs1, tuple(R2): recs2}
    exact = all(SB.rows_rederive(by[tuple(rr)], list(rows)) == rows for rr, rows in groups)
    # a third re-derivation over R1-like records of 'a.py' alone empties the first note: it is dropped
    doc['_doc'] = SB.note_rows(doc, R1, {'a.py': 80})
    g3 = SB.rows_groups(doc)
    ok = (groups == want and exact and new1 == {'a.py': 70, 'b.py': 50} and doc['_doc'].startswith('rule text.')
          and g3 == [(R2, {'b.py': 90, 'c.py': 150}), (R1, {'a.py': 80})] and SB.rows_from_doc(doc) == (R1, {'a.py': 80}))
    return ok, f'groups {groups} exact {exact} after a third {g3}'


def tree(d, pipeline_text):
    """a temporary tree: stepbudget's source at harness/kit/ and (when given) a pipeline file"""
    (d / 'harness/kit').mkdir(parents=True)
    if pipeline_text is not None:
        (d / 'harness/pipeline').mkdir(parents=True)
        (d / 'harness/pipeline/fix_build_verify.py').write_text(pipeline_text)
    return d / 'harness/kit/stepbudget.py'


def kat_sl4(src):
    real = re.findall(r'^CONTENTION_FACTOR_MAX = ([0-9.]+)', PIPE.read_text(), re.M)
    SB = load('sb', src['sb'])
    ev9 = ev_of([('a.py', 1.0)], cf=9.0)
    out = {'real': SB.cf_max(), 'real_stage': SB.stage_cf(ev9)}
    with tempfile.TemporaryDirectory(prefix='r35a-sl4-') as d:
        d = Path(d)
        f4 = tree(d / 't4', 'X = 1\nCONTENTION_FACTOR_MAX = 4.0            # a later cap\n')
        out['t4'] = load('sb', src['sb'], f4).stage_cf(ev9)
        f0 = tree(d / 't0', None)
        out['none'] = load('sb', src['sb'], f0).stage_cf(ev9)
        fl = tree(d / 'tl', 'CONTENTION = 3.0\n')
        out['noline'] = load('sb', src['sb'], fl).stage_cf(ev9)
    lit = re.findall(r'^\s*CF_MAX\s*=\s*[0-9]', src['sb'], re.M)
    ok = (len(real) == 1 and out['real'] == float(real[0]) and out['real_stage'] == float(real[0]) and out['t4'] == 4.0
          and out['none'] == 1.0 and out['noline'] == 1.0 and not lit)
    return ok, f'{out}; pipeline cap {real}; stepbudget cap literals {lit}'


def kat_sl5(src):
    with tempfile.TemporaryDirectory(prefix='r35a-sl5-') as d:
        d = Path(d)
        (d / 'harness/kit').mkdir(parents=True)
        (d / 'harness/kit/stepbudget.py').write_text(src['sb'])
        (d / 'harness/pipeline').mkdir(parents=True)
        shutil.copy(PIPE, d / 'harness/pipeline/fix_build_verify.py')
        (d / 'harness/loop/runs').mkdir(parents=True)
        (d / 'harness/loop/STEP_BUDGETS.json').write_text(json.dumps(
            {'default_s': 60, 'project_wall_s': 100, 'steps': {'a.py': 60, 'b.py': 30}}))
        (d / 'harness/loop/runs/pipeline_20261125T000000.jsonl').write_text(
            ''.join(json.dumps(o) + '\n' for o in ev_of([('a.py', 70.0), ('b.py', 50.0)], cf=2.0)))
        TI = load('ti', src['ti'])
        with contextlib.redirect_stdout(io.StringIO()):
            k = TI.r28_kpis(d)
    got = {x: k.get(x) for x in ('steps_over_budget', 'steps_over_budget_raw', 'steps_over_budget_raw_count',
                                 'project_wall_over_budget', 'project_wall_over_budget_raw', 'steps_budget_contention_factor')}
    want = {'steps_over_budget': [], 'steps_over_budget_raw': ['b.py 50s > 30s', 'a.py 70s > 60s'],
            'steps_over_budget_raw_count': 2, 'project_wall_over_budget': False, 'project_wall_over_budget_raw': True,
            'steps_budget_contention_factor': 2.0}
    return got == want, got


KATS = [('SL1', kat_sl1), ('SL2', kat_sl2), ('SL3', kat_sl3), ('SL4', kat_sl4), ('SL5', kat_sl5)]

MUTANTS = [
    ('sb', "    tot, lim, wo = wall_over(st, doc, cf)\n", "    tot, lim, wo = wall_over(st, doc)\n",
     'HK-14: the wall is judged raw while the steps stretch'),
    ('sb', "            'wall_budget_raw_s': lim_raw, 'wall_over_raw': wo_raw,\n",
     "            'wall_budget_raw_s': lim, 'wall_over_raw': wo,\n", 'HK-14: the raw wall verdict is hidden'),
    ('sb', "        except ValueError:\n            continue\n        if isinstance(o, dict):\n            out.append(o)\n    return out\n",
     "        except ValueError:\n            raise\n        if isinstance(o, dict):\n            out.append(o)\n    return out\n",
     'HK-14: a torn line of a live record raises'),
    ('sb', "            if finished(read_record(p)):\n", "            if read_record(p):\n",
     'HK-14: a live record without END is judged'),
    ('sb', "        rows = {k: v for k, v in ROW_RX.findall(m.group(4)) if k not in new}\n",
     "        rows = dict(ROW_RX.findall(m.group(4)))\n", 'HK-06: a re-derived row stays credited to the old records'),
    ('sb', "    base = re.sub(r'  +', ' ', ROWS_RX.sub(keep, text)).rstrip()\n",
     "    base = ROWS_RX.sub('', text).rstrip()\n", "HK-06: a second re-derivation drops the first note's rows"),
    ('sb', "            for m in ROWS_RX.finditer(doc.get('_doc', ''))]\n",
     "            for m in list(ROWS_RX.finditer(doc.get('_doc', '')))[:1]]\n", 'HK-06: only the first note is read'),
    ('sb', "    cap = cf_max() if cap is None else float(cap)\n", "    cap = 3.0 if cap is None else float(cap)\n",
     'CR-10: the cap is a second literal again'),
    ('sb', "    except OSError:\n        return 1.0\n    return float(m[0]) if len(m) == 1 else 1.0\n",
     "    except OSError:\n        return 3.0\n    return float(m[0]) if len(m) == 1 else 3.0\n", 'CR-10: an unknown cap is guessed'),
    ('ti', "                k['steps_over_budget_raw'] = r.get('over_raw', PENDING)\n",
     "                k['steps_over_budget_raw'] = r['over']\n", 'CR-4: the KPI reads only the stretched overruns'),
    ('ti', "                k['project_wall_over_budget_raw'] = r.get('wall_over_raw', PENDING)\n",
     "                k['project_wall_over_budget_raw'] = r['wall_over']\n", 'CR-4: the raw wall verdict is not a KPI'),
]


def kats(src):
    out = []
    for name, fn in KATS:
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                ok, det = fn(src)
        except Exception as e:                       # noqa: BLE001 — a crash is a failure
            ok, det = False, f'{type(e).__name__}: {e}'
        out.append((name, bool(ok), det))
    return out


def main():
    base = {k: p.read_text() for k, p in SRC.items()}
    res = kats(base)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:300]}")
    caught = 0
    for key, a, b, why in MUTANTS:
        if base[key].count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why} (occurs {base[key].count(a)} times)')
            continue
        dead = [n for n, ok, _ in kats(dict(base, **{key: base[key].replace(a, b)})) if not ok]
        caught += bool(dead)
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}" + (f'  [{",".join(dead)}]' if dead else ''))
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r35a stepbudget load KATs: {sum(ok for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
