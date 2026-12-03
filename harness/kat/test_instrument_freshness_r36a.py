#!/usr/bin/env python3
"""test_instrument_freshness_r36a.py — KAT: gate G40, the every-round instruments by age in rounds (R36 rft §7 B373).

harness/kit/freshness.py grades each instrument's newest record by how many registry rounds were MEASURED after it
(PASS <= max, WATCH = max + 1, FAIL older or none); event_scenarios also by its p2p source stamp; the meta review by the
newest measured round's record passing meta_review check. Offline, on a fixture root.

  F1  ages: a record after the newest close PASSES, one between the two newest closes is WATCH, an older one and no
      record FAIL; a live window named by its day counts as the end of that day
  F2  event_scenarios: stamp = tree PASSES, a different stamp FAILS, no stamp is WATCH
  F3  meta review: the newest measured round's record missing FAILS, one that fails check FAILS, a valid one PASSES
  F4  determinism: a tooling record with an empty determinism map is not a measurement; a non-empty one is
  F5  wiring: run_gates books G40 (WATCH -> INFO, FAIL -> False), kit INFO_GATES holds G40, event_scenarios writes
      source_sha256 from freshness.p2p_source_hash
Planted defects: one per check (each anchor occurs exactly once in its file).
  python3 -I harness/kat/test_instrument_freshness_r36a.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, json, shutil, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/kit/freshness.py'
FILES = {'kit': SRC, 'gates': ROOT / 'harness/run_gates.py', 'rt': ROOT / 'harness/kit/roundtracks.py',
         'es': ROOT / 'harness/intel/event_scenarios.py'}
TMP = Path(tempfile.mkdtemp(prefix='kat_fresh_'))


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'kfr_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


REG = {'current': 'r3', 'rounds': [
    {'id': 'r1', 'status': 'measured', 'pipeline_project': 'pipeline_20261101T120000'},
    {'id': 'r2', 'status': 'measured', 'pipeline_project': 'pending', 'pipeline_full': 'pipeline_20261110T120000'},
    {'id': 'r3', 'status': 'in-progress', 'pipeline_project': 'pending'}]}


def fixture(name, files):
    """a fixture root: registry, meta_review.py, an rft with one row, and `files` {rel: text}."""
    d = TMP / name
    if d.exists():
        shutil.rmtree(d)
    (d / 'harness/loop/runs').mkdir(parents=True)
    (d / 'harness/runtime').mkdir(parents=True)
    (d / 'artifacts').mkdir()
    (d / 'p2p').mkdir()
    (d / 'p2p/a.go').write_text('package p2p\n')
    (d / 'harness/round.json').write_text(json.dumps(REG))
    shutil.copy(ROOT / 'harness/loop/meta_review.py', d / 'harness/loop/meta_review.py')
    (d / 'artifacts/dero-rft.md').write_text('| B1 | row |\n')
    for r in ('pipeline_20261101T120000', 'pipeline_20261110T120000'):
        (d / f'harness/loop/runs/{r}.jsonl').write_text('{"stage": "project", "status": "PASS"}\n')
    for k, v in files.items():
        (d / k).parent.mkdir(parents=True, exist_ok=True)
        (d / k).write_text(v)
    return d


def good_meta():
    it = {'what': 'a thing', 'anchor': {'file': 'artifacts/dero-rft.md', 'quote': '| B1 | row |'}, 'closed': 'fixed it here'}
    return json.dumps({'round': 'r2', 'written': '2026-11-11', 'pipeline_records': ['pipeline_20261110T120000'],
                       'slowed': [it], 'broke': [it], 'missed': [it], 'self_inflicted': [it]})


def rows_of(m, d, **kw):
    st, det, rows = m.g40(d, **kw)
    return st, {i: s for i, s, _ in rows}


def f1(m):
    base = {'harness/loop/runs/r2_meta_review.json': good_meta()}
    d = fixture('f1', {**base, 'harness/runtime/disclosure_live_20261112T000000Z.txt': 'x',          # after r2: PASS
                       'harness/runtime/disclosure_census_20261105T000000Z.json': '{}',              # r1..r2: WATCH
                       'harness/runtime/r1_live_window_20261110.txt': 'x',     # the END of 11-10 is after r2's close: PASS
                       'harness/runtime/event_scenarios_20261020T000000.json': '{"source_sha256": "zz"}'})  # older
    st, r = rows_of(m, d, src_hash='zz')
    want = {'disclosure_live': 'PASS', 'disclosure_census': 'WATCH', 'live_window': 'PASS', 'event_scenarios': 'FAIL',
            'determinism': 'FAIL', 'meta_review': 'PASS'}
    return r == want and st == 'FAIL', f'{st} {r}'


def f2(m):
    base = {'harness/loop/runs/r2_meta_review.json': good_meta()}
    out = {}
    for tag, rec in (('eq', '{"source_sha256": "H"}'), ('ne', '{"source_sha256": "X"}'), ('none', '{}')):
        d = fixture(f'f2{tag}', {**base, 'harness/runtime/event_scenarios_20261112T000000.json': rec})
        out[tag] = rows_of(m, d, src_hash='H')[1]['event_scenarios']
    return out == {'eq': 'PASS', 'ne': 'FAIL', 'none': 'WATCH'}, out


def f3(m):
    miss = rows_of(m, fixture('f3a', {}))[1]['meta_review']
    bad = rows_of(m, fixture('f3b', {'harness/loop/runs/r2_meta_review.json': '{"round": "r2"}'}))[1]['meta_review']
    ok = rows_of(m, fixture('f3c', {'harness/loop/runs/r2_meta_review.json': good_meta()}))[1]['meta_review']
    return (miss, bad, ok) == ('FAIL', 'FAIL', 'PASS'), (miss, bad, ok)


def f4(m):
    empty = json.dumps({'captured': '2026-11-12T00:00:00-08:00', 'kpis': {'determinism': {}}})
    full = json.dumps({'captured': '2026-11-12T00:00:00-08:00', 'kpis': {'determinism': {'a.html': 'byte-exact'}}})
    a = rows_of(m, fixture('f4a', {'harness/runtime/tooling_20261112T000000.json': empty}))[1]['determinism']
    b = rows_of(m, fixture('f4b', {'harness/runtime/tooling_20261112T000000.json': full}))[1]['determinism']
    return (a, b) == ('FAIL', 'PASS'), (a, b)


def f5(_m, srcs=None):
    s = srcs or {k: p.read_text() for k, p in FILES.items()}
    g = s['gates']
    gate = ("st40, det40, _ = FR.g40(HERE.parent)" in g and
            "True if st40 == 'PASS' else (G34_INFO if st40 == 'WATCH' else False), det40))" in g)
    info = "INFO_GATES += ('G40',)" in s['rt']
    es = "'source_sha256': _freshness().p2p_source_hash(ROOT)}" in s['es']
    return gate and info and es, f'gate {gate} info {info} es {es}'


KATS = [('F1', f1), ('F2', f2), ('F3', f3), ('F4', f4), ('F5', f5)]


def kats(m, only=None, srcs=None):
    out = []
    for k, fn in KATS:
        if only and k not in only:
            continue
        try:
            ok, d = fn(m, srcs) if k == 'F5' else fn(m)
        except Exception as e:                                       # noqa: BLE001 — a crash is a failure
            ok, d = False, f'{type(e).__name__}: {e}'
        out.append((k, ok, d))
    return out


MUTANTS = [
    ('kit', "    if age <= max_age:\n        return 'PASS'\n", "    if True:\n        return 'PASS'\n", 'F1: age ignored', 'F1'),
    ('kit', "    return 'WATCH' if age == max_age + 1 else 'FAIL'\n", "    return 'WATCH'\n", 'F1: any age is only WATCH', 'F1'),
    ('kit', "    return sum(1 for _, c in closes if c > t)\n", "    return 0\n", 'F1: rounds never age a record', 'F1'),
    ('kit', "                hour=23, minute=59, second=59, tzinfo=LOCAL)", "                tzinfo=LOCAL)",
     'F1: a day-named live window read as its first second', 'F1'),
    ('kit', "            elif stamp != cur:\n", "            elif False:\n", 'F2: a changed p2p source passes', 'F2'),
    ('kit', "                st = 'WATCH' if st == 'PASS' else st\n", "                pass\n", 'F2: no stamp passes', 'F2'),
    ('kit', "    if not p.exists():\n        return 'FAIL',", "    if not p.exists():\n        return 'PASS',",
     'F3: a missing meta review passes', 'F3'),
    ('kit', "    return ('PASS', f'{p.name} check PASS') if not probs else", "    return ('PASS', f'{p.name} check PASS') if True else",
     'F3: a failing meta review passes', 'F3'),
    ('kit', "                t = datetime.datetime.fromisoformat(rec.get('captured')) if isinstance(det, dict) and det else None\n",
     "                t = datetime.datetime.fromisoformat(rec.get('captured'))\n", 'F4: an unmeasured determinism map counts', 'F4'),
    ('gates', "True if st40 == 'PASS' else (G34_INFO if st40 == 'WATCH' else False), det40))",
     "True if st40 == 'PASS' else G34_INFO, det40))", 'F5: a FAIL reads as INFO', 'F5'),
    ('rt', "INFO_GATES += ('G40',)", "INFO_GATES += ()", 'F5: G40 WATCH counted as a failure (not in INFO_GATES)', 'F5'),
    ('es', "           'source_sha256': _freshness().p2p_source_hash(ROOT)}", "           }", 'F5: event_scenarios unstamped', 'F5'),
]


def main():
    m = load()
    res = kats(m)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:300]}")
    if not all(ok for _, ok, _ in res):
        print('\nr36a freshness KATs: a KAT failed · mutants not run')
        return 1
    srcs = {k: p.read_text() for k, p in FILES.items()}
    caught = 0
    for f, a, b, why, owner in MUTANTS:
        if srcs[f].count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({srcs[f].count(a)}x): {why}')
            continue
        try:
            if f == 'kit':
                dead = not all(ok for _, ok, _ in kats(load(srcs['kit'].replace(a, b)), only={owner}))
            else:
                dead = not all(ok for _, ok, _ in kats(m, only={owner}, srcs={**srcs, f: srcs[f].replace(a, b)}))
        except Exception as e:                                       # noqa: BLE001 — a crash is a caught mutant
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    print(f'\nr36a freshness KATs: {len(res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if caught == len(MUTANTS) else 1


if __name__ == '__main__':
    sys.exit(main())
