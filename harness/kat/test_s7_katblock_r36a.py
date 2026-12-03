#!/usr/bin/env python3
"""test_s7_katblock_r36a.py — KAT: the S7 KAT block's pool and skip (R36 rft §7 B370; child GT-B109, GT-B111).

harness/kit/katrace.py (pool_plan, skip_digest, the PASS cache), harness/kit/iotrace.py (dirs_listed, outside_reads)
and fix_build_verify.s7_kat_block / s7_kat_plan.

  K1  pool_plan: a tree-pure traced KAT pools; a writer, a reader of a file another KAT writes, a lister of a directory
      another KAT writes into, a failed trace and an untraced KAT run serially, in the given order
  K2  skip_digest: changes when a read file changes, when a listed directory gains a file, when the KAT file changes;
      None for a KAT with a subprocess, a non-repo read or a tree write (never skipped)
  K3  cache: a hit needs the same digest, rc 0 and an age <= 24 h; a FAIL drops the entry
  K4  s7_kat_plan: no readsets -> all serial, 1 job; DERO_S7_JOBS=1 -> serial; a pool runs at most S7_POOL_MAX jobs
  K5  s7_kat_block on a fixture root with a fake runner: every KAT is booked once with its rc; with --s7-skip a
      cached unchanged pure KAT is booked rc 0 'cached PASS' (not run) and a changed one re-runs; a failing KAT is
      booked as failed; the KAT block replaces the per-KAT steps of s7_project
  K6  iotrace.outside: a non-repo, non-system file is recorded (home folded to ~); repo, temp and stdlib paths are not
  K7  B370: the S7 target rule (3,500 s while 1.25 x the predicted floor fits, else 1.25 x predicted up to 100 s), the
      LPT pool wall, and harness/loop/S7_WALL_TARGET.json re-derived from its named record and readsets
Planted defects: one per check (each anchor occurs exactly once in its file).
  python3 -I harness/kat/test_s7_katblock_r36a.py      exit 0 all pass and all caught · 1 otherwise
"""
import datetime, importlib.util, json, os, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
FILES = {'kt': ROOT / 'harness/kit/katrace.py', 'io': ROOT / 'harness/kit/iotrace.py',
         'fbv': ROOT / 'harness/pipeline/fix_build_verify.py'}
TMP = Path(tempfile.mkdtemp(prefix='kat_s7kb_'))


def load(key, src=None):
    p = FILES[key]
    spec = importlib.util.spec_from_file_location(f'ks7_{key}_{uuid.uuid4().hex[:6]}', p)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(p)
    sys.modules[spec.name] = m
    exec(compile(src if src is not None else p.read_text(), str(p), 'exec'), m.__dict__)
    return m


def T(reads=(), writes=(), dirs=(), procs=(), out=(), rc=0):
    return {'rc': rc, 'trace_rc': 0, 'reads': list(reads), 'writes': list(writes), 'writes_by_subprocess': [],
            'read_and_written': [], 'dirs_listed': list(dirs), 'subprocesses': list(procs), 'outside_reads': list(out)}


def k1(M):
    KT = M['kt']
    tr = {'a': T(reads=['x.json']), 'w': T(writes=['harness/runtime/r.json']), 'r': T(reads=['harness/runtime/r.json']),
          'l': T(dirs=['harness/runtime']), 'f': T(rc=1), 'p': T(reads=['y.json'], procs=['go test'])}
    pool, serial = KT.pool_plan(['a', 'f', 'l', 'n', 'p', 'r', 'w'], tr, exists=lambda f: True)
    # a TRANSIENT write (gone from the tree after the writer ran) is no order dependency: r and l then pool
    pool2, serial2 = KT.pool_plan(['a', 'f', 'l', 'n', 'p', 'r', 'w'], tr, exists=lambda f: False)
    ok = pool == ['a', 'p'] and serial == ['f', 'l', 'n', 'r', 'w'] and pool2 == ['a', 'l', 'p', 'r'] and serial2 == ['f', 'n', 'w']
    return ok, (pool, serial, pool2, serial2)


def k2(M):
    KT = M['kt']
    d = TMP / f'k2_{uuid.uuid4().hex[:6]}'
    (d / 'harness/kat').mkdir(parents=True)
    (d / 'data').mkdir()
    (d / 'harness/kat/test_x.py').write_text('print(1)\n')
    (d / 'data/in.json').write_text('{}')
    t = T(reads=['data/in.json'], dirs=['data'])
    a = KT.skip_digest('harness/kat/test_x.py', t, d)
    (d / 'data/in.json').write_text('{"a": 1}')
    b = KT.skip_digest('harness/kat/test_x.py', t, d)
    (d / 'data/new.json').write_text('{}')
    c = KT.skip_digest('harness/kat/test_x.py', t, d)
    (d / 'harness/kat/test_x.py').write_text('print(2)\n')
    e = KT.skip_digest('harness/kat/test_x.py', t, d)
    nones = [KT.skip_digest('harness/kat/test_x.py', x, d) for x in
             (T(procs=['go']), T(out=['~/x']), T(writes=['data/in.json']), None)]
    ok = len({a, b, c, e}) == 4 and None not in (a, b, c, e) and nones == [None] * 4
    return ok, f'distinct {len({a, b, c, e})} nones {nones}'


def k3(M):
    KT = M['kt']
    now = datetime.datetime(2026, 11, 28, 12, tzinfo=datetime.timezone.utc)
    c = KT.cache_put({}, 'k', 'D', 0, 'run1', ['ok'], now=now - datetime.timedelta(hours=1))
    hit = KT.cache_hit(c, 'k', 'D', now=now)
    other = KT.cache_hit(c, 'k', 'E', now=now)
    old = KT.cache_hit(c, 'k', 'D', now=now + datetime.timedelta(hours=30))
    c2 = KT.cache_put(dict(c), 'k', 'D', 3, 'run2', ['FAIL'], now=now)
    ok = bool(hit) and other is None and old is None and 'k' not in c2 and KT.cache_hit(c, 'k', None, now=now) is None
    return ok, f'hit {bool(hit)} other {other} old {old} fail-drops {"k" not in c2}'


def fbv(M):
    if 'fbv_mod' not in M:
        M['fbv_mod'] = load('fbv', M.get('fbv_src'))
    return M['fbv_mod']


def k4(M):
    F = fbv(M)
    F._katrace = lambda: M['kt']
    cen = {'ncpu': 20, 'miner_cores': 0, 'foreign_cores': 2, 'node_cores': 0}
    a = F.s7_kat_plan(['x', 'y'], {}, cen, env={})
    tr = {'x': T(), 'y': T(writes=['w'])}
    b = F.s7_kat_plan(['x', 'y'], tr, cen, env={'DERO_S7_JOBS': '1'})
    c = F.s7_kat_plan(['x', 'y'], tr, cen, env={'DERO_S7_JOBS': '9'})
    ok = a == ([], ['x', 'y'], 1) and b == ([], ['x', 'y'], 1) and c[0] == ['x'] and c[1] == ['y'] and 1 < c[2] <= F.S7_POOL_MAX
    return ok, (a, b, c)


def k5(M):
    F = fbv(M)
    KT = M['kt']
    d = TMP / f'k5_{uuid.uuid4().hex[:6]}'
    (d / 'harness/kat').mkdir(parents=True)
    (d / 'harness/runtime').mkdir(parents=True)
    (d / 'in').mkdir()
    for n in ('a', 'b', 'c', 'z'):
        (d / f'harness/kat/test_{n}.py').write_text(f'# {n}\n')
        (d / f'in/{n}.json').write_text('{}')
    tr = {f'test_{n}.py': T(reads=[f'in/{n}.json']) for n in ('a', 'b', 'c')}
    tr['test_z.py'] = T(writes=['harness/runtime/z.json'])
    (d / 'harness/runtime/kat_readsets_20261128T000000.json').write_text(json.dumps({'kats': tr}))
    ev, fails, ran = [], [], []
    F.ROOT, F.event = d, lambda stage, status, **kv: ev.append(dict(stage=stage, status=status, **kv))
    F._katrace = lambda: KT
    F.fence_check = lambda *a: []
    F.s7_failed = lambda step, **kv: fails.append(step)
    F.step_timeout = lambda *a, **k: 60
    F.kat_jobs = lambda census, env=None: 3
    F.run_step = lambda st, lim, sh, hk: (ran.append(Path(st[1]).name) or (1 if 'test_c' in st[1] else 0), 'x ok\n', '', None)
    steps = [[sys.executable, f'harness/kat/test_{n}.py'] for n in ('a', 'b', 'c', 'z')]
    os.environ.pop('DERO_S7_ALL', None)
    cache = {}                                       # a matching cache is present: without --s7-skip it is never read
    for n in ('a', 'b'):
        KT.cache_put(cache, f'test_{n}.py', KT.skip_digest(f'harness/kat/test_{n}.py', tr[f'test_{n}.py'], d), 0, 'run0', ['ok'])
    KT.cache_write(cache, d)
    F.S7_SKIP[0] = False
    F.s7_kat_block(steps, None, None, 1.0, {})
    booked = sorted(Path(e['step'].split()[0]).name for e in ev if e.get('step'))
    ok1 = booked == ['test_a.py', 'test_b.py', 'test_c.py', 'test_z.py'] and fails == ['harness/kat/test_c.py'] and sorted(ran) == booked
    # --s7-skip: seed the cache with a and b PASS digests, then change b's input: a is cached, b re-runs
    ok1 = ok1 and not any(e.get('skipped') for e in ev)
    F.S7_SKIP[0] = True
    (d / 'in/b.json').write_text('{"changed": 1}')
    ev.clear(); fails.clear(); ran.clear()
    F.s7_kat_block(steps, None, None, 1.0, {})
    F.S7_SKIP[0] = False
    cached = [e for e in ev if e.get('step') and e.get('skipped')]
    ok2 = [Path(e['step']).name for e in cached] == ['test_a.py'] and cached[0]['rc'] == 0 and 'test_a.py' not in ran \
        and 'test_b.py' in ran
    src = M.get('fbv_src') or FILES['fbv'].read_text()
    ok3 = "steps += [[sys.executable, S7_KATS_MARK]]" in src and "s7_kat_block(kat_steps, _budgets, _HK, _cf, _census)" in src
    return ok1 and ok2 and ok3, f'booked {booked} fails {fails} | cached {[e["step"] for e in cached]} ran {ran} | wired {ok3}'


def k6(M):
    IO = M['io']
    h = os.path.expanduser('~/.katrace-kat-nonexistent')
    got = (IO.outside(h), IO.outside(str(ROOT / 'harness/kit/iotrace.py')), IO.outside(str(TMP / 'x')),
           IO.outside(os.__file__))
    return got == ('~/.katrace-kat-nonexistent', None, None, None), got


def k7(M):
    """B370: the target rule and the committed harness/loop/S7_WALL_TARGET.json re-derived from its own record and
    readsets"""
    KT = M['kt']
    rule = (KT.wall_target(2000.0), KT.wall_target(4303.4), KT.lpt_makespan([5, 4, 3, 3], 2), KT.lpt_makespan([], 4))
    ok_rule = rule == ((3500, True), (5400, False), 8.0, 0.0)
    doc = json.loads((ROOT / KT.TARGET).read_text())
    ev = [json.loads(l) for l in (ROOT / 'harness/loop/runs' / doc['record']).read_text().splitlines() if l.strip().startswith('{')]
    tr = KT.load_readsets(ROOT / 'harness/runtime' / doc['readsets'])
    pred, parts = KT.predict_s7(KT.step_walls(ev), tr, doc['parts']['jobs'])
    tgt, feas = KT.wall_target(pred)
    ok_doc = pred == doc['predicted_s'] and tgt == doc['target_s'] and feas == doc['objective_feasible'] and parts == doc['parts']
    return ok_rule and ok_doc, f'rule {rule} doc predicted {pred} vs {doc["predicted_s"]}, target {tgt} vs {doc["target_s"]}'


KATS = [('K1', k1), ('K2', k2), ('K3', k3), ('K4', k4), ('K5', k5), ('K6', k6), ('K7', k7)]


def kats(M, only=None):
    out = []
    for k, fn in KATS:
        if only and k not in only:
            continue
        try:
            ok, det = fn(M)
        except Exception as e:                                       # noqa: BLE001 — a crash is a failure
            ok, det = False, f'{type(e).__name__}: {e}'
        out.append((k, ok, det))
    return out


MUTANTS = [
    ('kt', "    return isinstance(t, dict) and t.get('rc') == 0 and t.get('trace_rc', 0) == 0 and not tree_writes(t)\n",
     "    return isinstance(t, dict) and t.get('rc') == 0 and t.get('trace_rc', 0) == 0\n", 'K1: a tree writer pools', 'K1'),
    ('kt', "        (pool if t is not None and pure(t) and not dep and not dirdep else serial).append(n)\n",
     "        (pool if t is not None and pure(t) else serial).append(n)\n", 'K1: an order dependency pools', 'K1'),
    ('kt', "            if exists(f):\n                written.setdefault(f, set()).add(k)\n",
     "            if True:\n                written.setdefault(f, set()).add(k)\n", 'K1: a transient write still serialises its readers', 'K1'),
    ('kt', "            if exists(f):\n                written.setdefault(f, set()).add(k)\n",
     "            if not exists(f):\n                written.setdefault(f, set()).add(k)\n", 'K1: a persistent write is no dependency', 'K1'),
    ('kt', "    return pure(t) and not (t.get('subprocesses') or []) and not (t.get('outside_reads') or [])\n",
     "    return pure(t)\n", 'K2: a KAT with a subprocess or a non-repo read is skippable', 'K2'),
    ('kt', "    for d in sorted(set(t.get('dirs_listed') or [])):\n", "    for d in []:\n", 'K2: a listed directory is not hashed', 'K2'),
    ('kt', "    for f in sorted(set(t.get('reads') or []) | {kat_rel}):\n", "    for f in sorted(set(t.get('reads') or [])):\n",
     'K2: the KAT file itself is not hashed', 'K2'),
    ('kt', "    if not isinstance(e, dict) or e.get('digest') != digest or e.get('rc') != 0:\n",
     "    if not isinstance(e, dict) or e.get('rc') != 0:\n", 'K3: any digest hits', 'K3'),
    ('kt', "    return e if 0 <= age <= max_age_h else None\n", "    return e\n", 'K3: a cached PASS never ages', 'K3'),
    ('kt', "    if digest is None or rc != 0:\n        cache.pop(name, None)\n", "    if digest is None:\n        cache.pop(name, None)\n",
     'K3: a FAIL is cached as a PASS', 'K3'),
    ('fbv', "    jobs = 1 if not pool else min(S7_POOL_MAX, max(1, int(v)) if v.isdigit() else kat_jobs(census, env))\n",
     "    jobs = 1 if not pool else (max(1, int(v)) if v.isdigit() else kat_jobs(census, env))\n", 'K4: the pool is not bounded', 'K4'),
    ('fbv', "        dig = KT.skip_digest(st[1], traces.get(p.name), ROOT) if skip_on else None\n",
     "        dig = 'x' if skip_on else None\n", 'K5: the skip ignores the input digest', 'K5'),
    ('fbv', "        if rc != 0:\n            s7_failed(step, why=f'exit {rc}', tail=(out + err)[-800:])\n",
     "        if False:\n            s7_failed(step, why=f'exit {rc}', tail=(out + err)[-800:])\n", 'K5: a failing KAT in the block passes', 'K5'),
    ('fbv', "    skip_on = bool(S7_SKIP[0]) and KT is not None and str(os.environ.get('DERO_S7_ALL') or '') != '1'\n",
     "    skip_on = True\n", 'K5: the skip is on without --s7-skip', 'K5'),
    ('kt', "    need = -(-1.25 * float(predicted) // 100) * 100\n", "    need = -(-1.0 * float(predicted) // 100) * 100\n",
     'K7: the target drops the 1.25 margin', 'K7'),
    ('kt', "    w = [0.0] * max(1, int(jobs))\n", "    w = [0.0]\n", 'K7: the pool wall ignores the workers', 'K7'),
    ('io', "    if a == str(ROOT) or a.startswith(str(ROOT) + os.sep) or any(", "    if True or any(",
     'K6: non-repo reads are never recorded', 'K6'),
]


def main():
    srcs = {k: p.read_text() for k, p in FILES.items()}
    M = {'kt': load('kt'), 'io': load('io')}
    res = kats(M)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:300]}")
    if not all(ok for _, ok, _ in res):
        print('\nr36a S7 KAT-block KATs: a KAT failed · mutants not run')
        return 1
    caught = 0
    for f, a, b, why, owner in MUTANTS:
        if srcs[f].count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({srcs[f].count(a)}x): {why}')
            continue
        try:
            MM = {'kt': M['kt'], 'io': M['io']}
            if f == 'fbv':
                MM['fbv_src'] = srcs['fbv'].replace(a, b)
            else:
                MM[f] = load(f, srcs[f].replace(a, b))
            dead = not all(ok for _, ok, _ in kats(MM, only={owner}))
        except Exception as e:                                       # noqa: BLE001 — a crash is a caught mutant
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    print(f'\nr36a S7 KAT-block KATs: {len(res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if caught == len(MUTANTS) else 1


if __name__ == '__main__':
    sys.exit(main())
