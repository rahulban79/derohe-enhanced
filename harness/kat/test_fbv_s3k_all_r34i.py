#!/usr/bin/env python3
"""test_fbv_s3k_all_r34i.py — KAT: pipeline S3k runs every KAT and fails once naming all failing ones (R34 close, GT-B118,
D-GT-82: S3k stopped at its first failing KAT, so run 4 of 2026-11-22 hid 7 failures behind the first and each hidden one
cost another ~2 h full run; run 5j needed a 131-KAT sweep by hand to show none was hidden).

s3k_kats runs on fake KAT files with every helper faked (the PH6 harness of test_pipeline_hang_r29).
  K1 4 KATs, the 2nd and 4th fail: all 4 run, one INFO each, then ONE FAIL with failed [2nd, 4th], n_failed 2, finish 13
  K2 all pass: PASS after the last INFO, no FAIL
  K3 a hang still stops the stage at once (the KATs after it never run)
Planted defects: fail-fast is back; the FAIL names only the first failure.
  python3 -I harness/kat/test_fbv_s3k_all_r34i.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import ast, sys, tempfile, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
FBV = ROOT / 'harness/pipeline/fix_build_verify.py'
NAMES = ['test_a.py', 'test_b.py', 'test_c.py', 'test_d.py']


def run(src, rcs, hang=None):
    fn = next(n for n in ast.parse(src).body if isinstance(n, ast.FunctionDef) and n.name == 's3k_kats')
    pool = next(n for n in ast.parse(src).body if isinstance(n, ast.FunctionDef) and n.name == 'kat_pool')   # R35 B370
    events, ran = [], []
    with tempfile.TemporaryDirectory(prefix='s3kall-') as d:
        h = Path(d) / 'harness'
        (h / 'kat').mkdir(parents=True)
        for n in NAMES:
            (h / 'kat' / n).write_text('')

        def run_step(argv, limit, sh, hk):
            n = Path(argv[-1]).name
            ran.append(n)
            if n == hang:
                return None, '', '', {'bound': 'HUNG', 'timeout': limit}
            return rcs.get(n, 0), f'{n} KATs: {"0/1" if rcs.get(n) else "1/1"} ok\n', '', None
        ns = {'Path': Path, 'sys': sys, 'time': time, 'HARNESS': h, 'ROOT': Path(d),
              'event': lambda stage, status, **k: events.append((stage, status, k)),
              'finish': lambda code: (_ for _ in ()).throw(SystemExit(code)),
              '_hangkit': lambda: None, '_stepbudget': lambda: None, 'ab_census': lambda: {}, 'contention_factor': lambda c: 1.0,
              'step_timeout': lambda *a: 30, 'sh': None, 'fence_check': lambda *a: [], 'run_step': run_step,
              'kat_jobs': lambda *a, **k: 1, 'KAT_SERIAL': ()}   # R35 B370: the serial pool (jobs 1)
        exec(compile(ast.Module(body=[pool, fn], type_ignores=[]), str(FBV), 'exec'), ns)   # noqa: S102 — this repo's own code
        try:
            ns['s3k_kats']()
            code = 0
        except SystemExit as e:
            code = e.code
    return code, ran, events


def kats(src):
    out = []
    code, ran, ev = run(src, {'test_b.py': 1, 'test_d.py': 1})
    fails = [k for st, s, k in ev if st == 'kats' and s == 'FAIL']
    infos = [k['kat'] for st, s, k in ev if st == 'kats' and s == 'INFO' and 'kat' in k]
    out.append(('K1', code == 13 and ran == NAMES and infos == NAMES and len(fails) == 1
                and fails[0].get('failed') == ['test_b.py', 'test_d.py'] and fails[0].get('n_failed') == 2, (code, ran, fails[:1])))
    code, ran, ev = run(src, {})
    st = [s for g, s, k in ev if g == 'kats']
    out.append(('K2', code == 0 and st[-1] == 'PASS' and 'FAIL' not in st, (code, st[-2:])))
    code, ran, ev = run(src, {}, hang='test_b.py')
    out.append(('K3', code == 13 and ran == ['test_a.py', 'test_b.py'], (code, ran)))
    return out


MUTANTS = [("            failed.append(p.name)\n", "            failed.append(p.name)\n            event('kats', 'FAIL', kat=p.name); finish(13)\n",
            'fail-fast is back'),
           ("        event('kats', 'FAIL', kat=failed[0], failed=failed, n_failed=len(failed),",
            "        event('kats', 'FAIL', kat=failed[0], failed=failed[:1], n_failed=1,", 'the FAIL names only the first failure')]


def main():
    src = FBV.read_text()
    res = kats(src)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200]}")
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(src.replace(a, b)))
        except Exception as e:
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34i S3k collect-all KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
