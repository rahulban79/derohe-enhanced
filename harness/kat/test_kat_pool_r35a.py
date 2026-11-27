#!/usr/bin/env python3
"""test_kat_pool_r35a.py — KAT: the S3k KAT pool, the B388 collect-all abort and the record preflight
(R35 B370 HT-01/HT-02, B388 CR-3; harness/pipeline/fix_build_verify.py).

HT-01: S3k ran the 235 KAT files one at a time (pipeline_20261123T115502: 4,911 s of S3k KAT events). s3k_kats now runs
them through kat_pool, a bounded worker pool, and names failures in the serial order. CR-3: a HUNG / RSS / external_write
abort called finish(13) naming only its own KAT, so the failures collected before it were not reported. HT-02: G36 was
judged only at the end of S7 (115502 failed it after 20,328 s on a defect its BEGIN commit already held).
Offline: s3k_kats / kat_pool / kat_jobs / g36_preflight / records_preflight / event are exec'd from the pipeline source
with fake KAT runs, a fake census and a temp tree; the real harness/gametheory/gt_gate.py judges the planted records.
  K1  kat_pool jobs 1: the given order, one at a time; stop() ends it before the next start
  K2  kat_pool jobs 4: every item once, 2..4 at a time, wall below the serial sum
  K3  s3k_kats pool vs serial: the same FAIL event (kat, failed, n_failed, tail) and the same PASS results, although
      the pool finishes the failures in another order
  K4  a planted coupled pair (y reads what x writes): the pool without the allow-list changes y's verdict; with both in
      KAT_SERIAL the pool gives the serial verdict
  K5  B388: a failure, then a hang: ONE FAIL naming the hang AND the earlier failure, the later KAT not run (jobs 1 and
      jobs 3); an external write after a failure names both too
  K6  kat_jobs: DERO_KAT_JOBS, half the free cores, the KAT_JOBS_MAX cap, the preflight clamp, unknown census = 1
  K7  record preflight G36: a planted stale audit (newest cycle record is not the game_settled evidence) FAILs in
      < 120 s naming G36; a matching audit PASSes; a re-derivable one (newest == evidence) only WARNs
  K8  record preflight regen: a dirty source FAILs a project-only run, dirty outputs pass, --no-regen skips the check
  K9  event(): 8 threads x 40 events of 20 kB, every record line parses; main() runs records_preflight before S1
Planted defects: the pool is serial; the allow-list is ignored; failures in completion order; the abort names only its
KAT; a hang does not stop new starts; the external-write abort is dropped; DERO_KAT_JOBS is ignored; no cap; G36 fails a
re-derivable audit; G36 only warns on a stale one; the regen check is gone; jobs-1 ignores stop().
  python3 -I harness/kat/test_kat_pool_r35a.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import ast, importlib.util, json, os, sys, tempfile, threading, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
FBV = ROOT / 'harness/pipeline/fix_build_verify.py'
GG_PATH = ROOT / 'harness/gametheory/gt_gate.py'
NAMES = ['test_a.py', 'test_b.py', 'test_c.py', 'test_d.py', 'test_e.py']
FUNCS = ('kat_pool', 'kat_jobs', 's3k_kats', 'g36_preflight', 'records_preflight', 'tree_dirt', 'porcelain_paths', '_gitporcelain', 'event')
CONSTS = ('KAT_JOBS_MAX', 'CYCLE_REC', 'PIPELINE_OUTPUT_PREFIXES', 'REGEN_OUTPUT_PREFIXES', 'REGEN_SOURCE_SUFFIXES',
          'REGEN_SOURCE_DIRS', 'REGEN_SOURCE_DOCS')


class Exit(Exception):
    pass


_CODE = {}


def extract(src, extra=None):
    """the named top-level functions and constants of the pipeline source, exec'd into a namespace of fakes"""
    if src not in _CODE:
        body = []
        for n in ast.parse(src).body:
            if isinstance(n, ast.FunctionDef) and n.name in FUNCS:
                body.append(n)
            elif isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id in CONSTS for t in n.targets):
                body.append(n)
        _CODE.clear()
        _CODE[src] = compile(ast.Module(body=body, type_ignores=[]), str(FBV), 'exec')
    ns = {'Path': Path, 'sys': sys, 'time': time, 'json': json, 'os': os, 'importlib': importlib, 'threading': threading,
          'RT': None, 'KAT_SERIAL': (), 'HARNESS': ROOT / 'harness'}
    ns.update(extra or {})
    exec(_CODE[src], ns)   # noqa: S102 — this repo's own code
    return ns


def fake_s3k(src, plan, jobs, serial=(), ext_after=None):
    """run s3k_kats on fake KAT files; plan: name -> (rc, seconds, hang)"""
    events, ran, live, peak = [], [], [0], [0]
    lock = threading.Lock()
    with tempfile.TemporaryDirectory(prefix='katpool-') as d:
        h = Path(d) / 'harness'
        (h / 'kat').mkdir(parents=True)
        for n in plan:
            (h / 'kat' / n).write_text('')

        def run_step(argv, limit, sh, hk):
            n = Path(argv[-1]).name
            with lock:
                ran.append(n)
                live[0] += 1
                peak[0] = max(peak[0], live[0])
            rc, secs, hang = plan[n]
            time.sleep(secs)
            with lock:
                live[0] -= 1
            if hang:
                return None, '', '', {'bound': 'HUNG', 'timeout': limit, 'diagnosis': 'leaf', 'tail': f'{n} hung'}
            return rc, f'{n} KATs: {"0/1" if rc else "1/1"} ok\n', '', None

        def finish(code):
            raise Exit(code)
        ns = extract(src, {'HARNESS': h, 'ROOT': Path(d), 'finish': finish, '_hangkit': lambda: None,
                           '_stepbudget': lambda: None, 'ab_census': lambda: {}, 'contention_factor': lambda c: 1.0,
                           'step_timeout': lambda *a: 30, 'sh': None, 'run_step': run_step,
                           'fence_check': lambda st, k: (['harness/runtime/gt_pool_mainnet_x.json'] if k == ext_after else []),
                           'KAT_SERIAL': tuple(serial)})
        ns['event'] = lambda stage, status, **k: events.append((stage, status, k))
        ns['kat_jobs'] = lambda census: jobs
        try:
            ns['s3k_kats']()
            code = 0
        except Exit as e:
            code = e.args[0]
    fails = [k for st, s, k in events if st == 'kats' and s == 'FAIL']
    passes = [k for st, s, k in events if st == 'kats' and s == 'PASS']
    return code, ran, fails, passes, peak[0]


def verdict(r):
    code, _, fails, passes, _ = r
    f = [{k: v for k, v in x.items() if k in ('kat', 'why', 'failed', 'n_failed', 'n_kats', 'tail', 'tails', 'not_run')} for x in fails]
    return code, f, [list(p['results'].items()) for p in passes]


def k1(src):
    ns = extract(src)
    got, stop = [], [False]

    def run(p):
        got.append(p.name)
        if p.name == 'test_b.py':
            stop[0] = True
        return p.name
    items = [Path(n) for n in NAMES]
    out = list(ns['kat_pool'](items, run, 1, lambda: stop[0], (), lambda p: -NAMES.index(p.name)))
    return out == ['test_a.py', 'test_b.py'] and got == out, (out, got)


def k2(src):
    ns = extract(src)
    live, peak, lock = [0], [0], threading.Lock()

    def run(p):
        with lock:
            live[0] += 1
            peak[0] = max(peak[0], live[0])
        time.sleep(0.1)
        with lock:
            live[0] -= 1
        return p.name
    items = [Path(f'test_{i}.py') for i in range(8)]
    t0 = time.monotonic()
    out = list(ns['kat_pool'](items, run, 4, lambda: False, (), None))
    wall = time.monotonic() - t0
    return sorted(out) == sorted(p.name for p in items) and len(out) == 8 and 2 <= peak[0] <= 4 and wall < 0.65, (peak[0], round(wall, 2))


PLAN3 = {'test_a.py': (0, 0.02, False), 'test_b.py': (1, 0.15, False), 'test_c.py': (0, 0.04, False),
         'test_d.py': (1, 0.01, False), 'test_e.py': (0, 0.06, False)}


def k3(src):
    s1, p4 = fake_s3k(src, PLAN3, 1), fake_s3k(src, PLAN3, 4)
    allpass = {n: (0, v[1], False) for n, v in PLAN3.items()}
    a1, a4 = fake_s3k(src, allpass, 1), fake_s3k(src, allpass, 4)
    ok = (verdict(s1) == verdict(p4) and s1[0] == 13 and verdict(s1)[1][0]['failed'] == ['test_b.py', 'test_d.py']
          and verdict(a1) == verdict(a4) and a1[0] == 0 and p4[4] > 1)
    return ok, (verdict(s1)[1][:1], verdict(p4)[1][:1], p4[4])


def k4(src):
    ns = extract(src)

    def go(jobs, serial):
        state = {}

        def run(p):
            if p.name == 'test_x.py':
                time.sleep(0.08)
                state['x'] = True
                return p.name, 0
            return p.name, 0 if state.get('x') else 1   # y passes only after x wrote its state
        items = [Path('test_a.py'), Path('test_x.py'), Path('test_y.py')]
        out = ns['kat_pool'](items, run, jobs, lambda: False, serial, lambda p: {'test_y.py': 9}.get(p.name, 1))
        return sorted(out)
    ser = go(1, ())
    hazard = go(4, ())
    fixed = go(4, ('test_x.py', 'test_y.py'))
    return ser == fixed and hazard != ser and dict(ser)['test_y.py'] == 0, (ser, hazard, fixed)


def k5(src):
    plan = {'test_a.py': (0, 0.01, False), 'test_b.py': (1, 0.01, False), 'test_c.py': (0, 0.01, True),
            'test_d.py': (0, 0.01, False), 'test_e.py': (0, 0.01, False)}
    out, det = [], []
    for jobs in (1, 3):
        p = dict(plan)
        if jobs == 3:   # b fails while c hangs; d, e are queued behind them and must not start after the hang
            p['test_a.py'] = (0, 0.15, False)
        code, ran, fails, _, _ = fake_s3k(src, p, jobs)
        f = fails[0] if len(fails) == 1 else {}
        good = (code == 13 and f.get('kat') == 'test_c.py' and f.get('why') == 'HUNG'
                and f.get('failed') == ['test_b.py', 'test_c.py'] and f.get('n_failed') == 2
                and 'test_e.py' not in ran and 'test_e.py' in f.get('not_run', []))
        out.append(good)
        det.append((jobs, code, f.get('failed'), f.get('not_run'), ran))
    code, ran, fails, _, _ = fake_s3k(src, {n: (1 if n == 'test_a.py' else 0, 0.01, False) for n in NAMES}, 1, ext_after='test_b.py')
    f = fails[0] if len(fails) == 1 else {}
    out.append(code == 13 and f.get('why') == 'external_write' and f.get('kat') == 'test_b.py'
               and f.get('failed') == ['test_a.py'] and 'test_c.py' not in ran)
    det.append(('ext', code, f.get('failed'), ran))
    return all(out), det


def k6(src):
    ns = extract(src)
    calls = []

    def pre(stage, planned):
        calls.append((stage, planned))
        return min(planned, 4)
    J = ns['kat_jobs']
    c20 = {'ncpu': 20, 'miner_cores': 0, 'foreign_cores': 2, 'node_cores': 2}
    v = (J({}, {}, pre), J(c20, {}, pre), J(c20, {'DERO_KAT_JOBS': '3'}, pre), J(c20, {'DERO_KAT_JOBS': '1'}, pre),
         J(c20, {'DERO_KAT_JOBS': 'x'}, pre), J({'ncpu': 4, 'miner_cores': 3}, {}, pre), J({'ncpu': 64}, {}, lambda s, p: p))
    want = (1, 4, 3, 1, 4, 1, ns['KAT_JOBS_MAX'])
    return v == want and ('kats', 6) in calls and ('kats', 3) in calls, (v, calls)


def gg_mod():
    spec = importlib.util.spec_from_file_location('gt_gate_kat35a', GG_PATH)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def plant(root, evidence, newest, audit_record, settled=True):
    rt = root / 'harness/runtime'
    rt.mkdir(parents=True, exist_ok=True)
    for f in rt.glob('gt_cycle_mainnet_*.json'):
        f.unlink()
    for n in sorted({evidence, newest}):
        (rt / n).write_text('{}\n')
    steps = {s: {'status': 'measured', 'evidence': f'harness/runtime/{evidence}'} for s in
             ('registered', 'mined_credited', 'roles_funded', 'contract_deployed', 'game_settled')}
    (rt / 'gt_mainnet_cycle.json').write_text(json.dumps({'steps': steps}))
    (rt / 'gt_cycle_audit_mainnet.json').write_text(json.dumps({
        'record': f'harness/runtime/{audit_record}', 'game_settled': settled, 'sum_check': {'ok': True}}))


def preflight(src, root, gg, project_only=False, regen=True, porcelain=''):
    events = []

    def finish(code):
        raise Exit(code)
    ns = extract(src, {'ROOT': root, 'finish': finish, 'sh': None})
    ns['event'] = lambda stage, status, **k: events.append((stage, status, k))
    t0 = time.monotonic()
    try:
        ns['records_preflight'](project_only=project_only, regen=regen, root=root, gg=gg, porcelain=porcelain)
        code = 0
    except Exit as e:
        code = e.args[0]
    return code, events, time.monotonic() - t0


def k7(src):
    gg, res, det = gg_mod(), [], []
    A, B = 'gt_cycle_mainnet_20261121T010441.json', 'gt_cycle_mainnet_20261122T220227.json'
    with tempfile.TemporaryDirectory(prefix='katpool-rec-') as d:
        root = Path(d)
        plant(root, A, B, B, settled=False)        # the 115502 shape: the audit is of a newer, unsettled record
        code, ev, secs = preflight(src, root, gg)
        st = [e for e in ev if e[0] == 'records']
        res.append(code == 10 and st and st[-1][1] == 'FAIL' and any('G36' in w for w in st[-1][2]['why']) and secs < 120)
        det.append(('stale', code, round(secs, 3)))
        plant(root, A, B, A, settled=True)         # the audit confirms the evidence: PASS (S7 keeps it)
        code, ev, _ = preflight(src, root, gg)
        res.append(code == 0 and ev[-1][1] == 'PASS' and not ev[-1][2]['warnings'])
        det.append(('ok', code))
        plant(root, A, A, B, settled=False)        # newest == evidence: S7 re-audits it, so only a WARN
        code, ev, _ = preflight(src, root, gg)
        res.append(code == 0 and ev[-1][1] == 'PASS' and ev[-1][2]['warnings'])
        det.append(('re-derivable', code))
    return all(res), det


def k8(src):
    gg, res = gg_mod(), []
    with tempfile.TemporaryDirectory(prefix='katpool-regen-') as d:
        root = Path(d)
        plant(root, 'gt_cycle_mainnet_1.json', 'gt_cycle_mainnet_1.json', 'gt_cycle_mainnet_1.json')
        c1, e1, _ = preflight(src, root, gg, True, True, ' M harness/pipeline/x.py\n?? harness/runtime/y.json\n')
        c2, _, _ = preflight(src, root, gg, True, True, ' M harness/runtime/y.json\n M artifacts/dero-x.html\n')
        c3, _, _ = preflight(src, root, gg, True, False, ' M harness/pipeline/x.py\n')
        c4, _, _ = preflight(src, root, gg, False, True, ' M harness/pipeline/x.py\n')
        res = [c1 == 10 and any('harness/pipeline/x.py' in w for w in e1[-1][2]['why']), c2 == 0, c3 == 0, c4 == 0]
    return all(res), (c1, c2, c3, c4)


def k9(src):
    with tempfile.TemporaryDirectory(prefix='katpool-ev-') as d:
        evp = Path(d) / 'ev.jsonl'
        summ = {'stages': {}}
        ns = extract(src, {'EVENTS': evp, 'SUMMARY': summ, 'LAST_START': ['run'], 'now': lambda: 'T',
                           'EVENT_LOCK': threading.Lock()})
        import contextlib, io
        with contextlib.redirect_stdout(io.StringIO()):
            ts = [threading.Thread(target=lambda i=i: [ns['event']('kats', 'INFO', i=i, j=j, pad='x' * 20000) for j in range(40)])
                  for i in range(8)]
            [t.start() for t in ts]
            [t.join() for t in ts]
        lines = evp.read_text().splitlines()
        try:
            ok_lines = len([json.loads(l) for l in lines]) == 320
        except ValueError:
            ok_lines = False
    main = next(n for n in ast.parse(src).body if isinstance(n, ast.FunctionDef) and n.name == 'main')
    ms = ast.unparse(main)
    wired = (ms.count('records_preflight(') == 2 and ms.index('records_preflight()') < ms.rindex('s1_guard()')
             and ms.index('records_preflight(project_only=True') < ms.index('s7_project()'))
    return ok_lines and wired, (len(lines), wired)


def kats(src):
    return [(k, *f(src)) for k, f in (('K1', k1), ('K2', k2), ('K3', k3), ('K4', k4), ('K5', k5), ('K6', k6),
                                       ('K7', k7), ('K8', k8), ('K9', k9))]


MUTANTS = [
    ("            while len(live) < jobs and not stop():", "            while len(live) < 1 and not stop():", 'the pool is serial'),
    ("    alone = [p for p in items if p.name in serial]\n    pool = [p for p in items if p.name not in serial]",
     "    alone = []\n    pool = list(items)", 'the KAT_SERIAL allow-list is ignored'),
    ("    failed.sort(key=rank.get)", "    pass", 'failures are named in completion order'),
    ("        event('kats', 'FAIL', **abort, failed=failed, n_failed=len(failed),",
     "        event('kats', 'FAIL', **abort, failed=[abort['kat']], n_failed=1,", 'B388: the abort names only its own KAT'),
    ("            if not abort:\n                abort.update(hung)", "            if False:\n                abort.update(hung)",
     'a hang does not stop new KAT starts'),
    ("        if ext and not abort:\n            abort.update(kat=p.name, why='external_write', files=ext[:20])",
     "        if False:\n            pass", 'the external-write abort is dropped'),
    ("    v = str(env.get('DERO_KAT_JOBS') or '').strip()", "    v = ''", 'DERO_KAT_JOBS is ignored'),
    ("min(KAT_JOBS_MAX, (n - busy) // 2)", "(n - busy) // 2", 'the worker count has no cap'),
    ("    if full and ev and newest != ev:", "    if full and ev:", 'G36 preflight fails an audit S7 re-derives'),
    ("        return 'FAIL', (f'G36 {det}; S7", "        return 'WARN', (f'G36 {det}; S7", 'G36 preflight only warns on a stale audit'),
    ("    if project_only and regen:\n        if porcelain is None:", "    if False:\n        if porcelain is None:",
     'the regen dirty-source check is gone'),
    ("        for p in items:\n            if stop():\n                return\n            yield run(p)\n        return\n",
     "        for p in items:\n            yield run(p)\n        return\n", 'jobs 1 ignores stop()'),
]


def main():
    src = FBV.read_text()
    res = kats(src)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:220]}")
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(src.replace(a, b)))
        except Exception as e:            # noqa: BLE001 — a mutant that breaks the code is caught
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
            dead = True
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r35a KAT pool / B388 / record preflight KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · '
          f'planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
