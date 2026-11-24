#!/usr/bin/env python3
"""test_b56_caveats_r34.py — r34 (child rft §7 GT-B56, Python part): the test-quality caveats of the readiness verifiers
that live in harness Python, each fixed and pinned here (the econsim ones in test_gt_econsim_r34.py E2/E8/E16, the
stallwatch one in test_infra_harness_r34.py IH5).

  BC1 earn_split: a malformed or missing ts no longer raises (intervals() parsed the ts of every row); the count is
      reported (malformed_ts_rows); a bad-ts earn_tick is dropped and the two windows around it merge (counters are
      cumulative, so the credit is the same); a bad-ts MINER proc event makes the state unknown from the last good ts
      before it to the end (every later window rejected 'unknown', never guessed)
  BC2 earn_split: a clean log gives the same measurement as before the fix (the 3 windows, seconds and miniblocks of a
      forged log computed by hand)
  BC3 iotrace: every field of the record trace() returns is named in the module docstring, and the docstring no
      longer says subprocesses are "not traced" (their writes are, by the tree diff)
Planted defects (each must be caught by an assertion; a mutant that crashes the KAT itself is INVALID, not caught).

  python3 -I harness/kat/test_b56_caveats_r34.py      exit 0 all pass · 1 a KAT failed or a planted defect survived
"""
import ast, contextlib, importlib.util, io, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = {'es': ROOT / 'harness/gametheory/earn_split.py', 'io': ROOT / 'harness/kit/iotrace.py'}


def load(key, text=None):
    path = SRC[key]
    spec = importlib.util.spec_from_file_location(f'b56_{key}_{uuid.uuid4().hex[:6]}', path)
    m = importlib.util.module_from_spec(spec)
    if key == 'es':
        sys.path.insert(0, str(path.parent))               # w13 (the binomial helpers) beside it
    exec(compile(text if text is not None else path.read_text(), str(path), 'exec'), m.__dict__)
    return m


def T(m):
    return f'2026-11-20T10:{m:02d}:00-08:00'


def log(bad_tick=False, bad_proc=False):
    rows = [{'kind': 'proc_started', 'name': 'mainnet-miner-m1', 'ts': T(0)},
            {'kind': 'earn_tick', 'ts': T(1), 'chain_credited': {'m1': 0}, 'launch': 'L'},
            {'kind': 'earn_tick', 'ts': T(3), 'chain_credited': {'m1': 3075}, 'launch': 'L'},
            {'kind': 'earn_tick', 'ts': 'garbage' if bad_tick else T(5), 'chain_credited': {'m1': 6150}, 'launch': 'L'},
            {'kind': 'note', 'ts': None},
            {'kind': 'proc_stopped', 'name': 'mainnet-miner-m1', 'ts': T(6)},
            {'kind': 'proc_started', 'name': 'mainnet-miner-m2', 'ts': '2026-13-99' if bad_proc else T(6)},
            {'kind': 'earn_tick', 'ts': T(9), 'chain_credited': {'m1': 6150, 'm2': 3075}, 'launch': 'L'}]
    return rows


def bc1(M):
    es = M['es']
    try:
        a = es.measure(log(bad_tick=True), unit=3075)
        b = es.measure(log(bad_proc=True), unit=3075)
        raised = None
    except Exception as e:                                      # noqa: BLE001 — the tool raising IS the defect
        a = b = None
        raised = f'{type(e).__name__}: {e}'
    if raised:
        return False, f'measure raised on a malformed ts: {raised}'
    ok_a = (a['windows'] == 2 and a['wallets']['m1']['miniblocks'] == 2 and a['wallets']['m1']['seconds'] == 300.0
            and a['malformed_ts_rows'] == 2)
    ok_b = (b['windows'] == 2 and b['rejected']['unknown'] == 1 and 'm2' not in b['wallets'] and b['malformed_ts_rows'] == 2)
    return ok_a and ok_b, f'bad tick {a}; bad proc {b}'


def bc2(M):
    es = M['es']
    try:
        r = es.measure(log(), unit=3075)                       # one row (a note) has ts None: it must not raise
    except Exception as e:                                      # noqa: BLE001 — the tool raising IS the defect
        return False, f'measure raised: {type(e).__name__}: {e}'
    ok = (r['windows'] == 3 and r['wallets']['m1'] == {'seconds': 300.0, 'miniblocks': 2, 'atomic': 6150}
          and r['wallets']['m2'] == {'seconds': 180.0, 'miniblocks': 1, 'atomic': 3075} and r['malformed_ts_rows'] == 1)
    return ok, str(r)


def bc3(M):
    io_ = M['io']
    tree = ast.parse(M['io_text'])
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'trace')
    ret = [n for n in ast.walk(fn) if isinstance(n, ast.Return) and isinstance(n.value, ast.Dict)]
    keys = [k.value for k in ret[-1].value.keys] if ret else []
    doc = io_.__doc__ or ''
    missing = [k for k in keys if k not in doc]
    ok = bool(keys) and not missing and 'events) but not traced' not in doc and 'tree_stat' in doc
    return ok, f'record fields {keys}, not in the docstring {missing}'


KATS = [('BC1', bc1), ('BC2', bc2), ('BC3', bc3)]


def run(over=None):
    over = over or {}
    M = {'es': load('es', over.get('es')), 'io': load('io', over.get('io')), 'io_text': over.get('io', SRC['io'].read_text())}
    res = []
    for n, f in KATS:
        with contextlib.redirect_stdout(io.StringIO()):
            ok, d = f(M)
        res.append((n, bool(ok), d))
    return res


MUTANTS = [
    ('es', "    try:\n        return _t(ts)\n    except (TypeError, ValueError):\n        return None", "    return _t(ts)", 'GT-B56: a malformed ts raises again'),
    ('es', "    if bad_from is not None:\n        unknown.append([bad_from, float('inf'), None])", "    pass",
     'GT-B56: a bad-ts proc event is dropped and the windows after it are guessed'),
    ('es', "                    and _tok(r.get('ts')) is not None), key=lambda r: _t(r['ts']))   # r34 GT-B56: a bad-ts tick is dropped",
     "                    ), key=lambda r: _tok(r['ts']) or 0.0)", 'GT-B56: a bad-ts tick is kept (at time 0)'),
    ('es', "'malformed_ts_rows': malformed}", "'malformed_ts_rows': 0}", 'GT-B56: the malformed rows are not reported'),
    ('io', "            'writes_by_subprocess': sorted(sub_writes),", "            'writes_by_subprocess': sorted(sub_writes), 'peak_fds': 0,",
     'GT-B56: a record field the docstring does not name'),
    ('io', "  writes_by_subprocess  the files a subprocess changed", "  (subprocesses are listed (`subprocess.Popen` events) but not traced)",
     'GT-B56: the stale docstring is back'),
]


def main():
    res = run()
    for n, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {n} {d[:400]}")
    caught = 0
    for key, a, b, why in MUTANTS:
        text = SRC[key].read_text()
        if text.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({text.count(a)}): {why}')
            continue
        try:
            r = run({key: text.replace(a, b)})
            dead = not all(ok for _, ok, _ in r)
            tag = 'caught  ' if dead else 'SURVIVED'
        except Exception as e:                                   # noqa: BLE001 — a crash proves nothing
            dead, tag = False, f'INVALID ({type(e).__name__})'
        caught += dead
        print(f'  {tag} {why}')
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34 GT-B56 caveat KATs: {sum(ok for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
