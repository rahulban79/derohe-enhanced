#!/usr/bin/env python3
"""test_fbv_s3a_chunks_r34f.py — KAT: S3a runs a package's new tests in bounded go test calls (R34 close, 2026-11-22,
pipeline_20261122T093743: ./dvm's 348 R34 tests x 3 under -race in ONE call hit go test's 29 m -timeout, 'panic: test
timed out', 822 of 1,044 runs passed, none failed, and S3a reported broken ['<package>']).

  C1 chunks(): at most FLAKY_CHUNK names per part, order kept, every name exactly once
  C2 s3a_flaky over a fake package of 95 tests: 3 go test calls of <= 40 names, every test run, the stage PASSes
  C3 a timeout in ONE call (rc != 0, its tests all passed) still makes the stage FAIL with broken ['<package>']
Planted defects: the stage runs one call per package again; chunks() ignores its size.
  python3 -I harness/kat/test_fbv_s3a_chunks_r34f.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, re, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
FBV = ROOT / 'harness/pipeline/fix_build_verify.py'


def load(src=None):
    sys.path.insert(0, str(FBV.parent))
    spec = importlib.util.spec_from_file_location('fbv_chunks_kat', FBV)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(FBV)
    exec(compile(src if src is not None else FBV.read_text(), str(FBV), 'exec'), m.__dict__)
    return m


class Stop(Exception):
    pass


def run_stage(m, n_tests, fail_call=None):
    names = [f'TestK{i:03d}' for i in range(n_tests)]
    calls, events = [], []
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        (root / 'pkg').mkdir()
        (root / 'pkg/k_test.go').write_text('package pkg\n')
        (root / 'harness/loop/runs').mkdir(parents=True)

        def sh(cmd, timeout=1800, cwd=None, env=None):
            run = re.search(r'\^\((.*)\)\$', cmd[cmd.index('-run') + 1]).group(1).split('|')
            calls.append(run)
            out = ''.join(f'=== RUN   {t}\n--- PASS: {t} (0.00s)\n' for _ in range(m.FLAKY_COUNT) for t in run)
            return (2 if fail_call == len(calls) else 0), out, ''
        m.ROOT, m.HARNESS, m.TS = root, root / 'harness', 'kat'
        m.collect_new_tests = lambda base: {'./pkg/': names}
        m.sh, m.event = sh, (lambda *a, **k: events.append((a, k)))
        m.known_failures = lambda: {}

        def finish(code):
            raise Stop(code)
        m.finish = finish
        try:
            m.s3a_flaky()
            rc = 0
        except Stop as e:
            rc = e.args[0]
    return calls, events, rc


def kats(m):
    out = []
    names = [f'n{i}' for i in range(95)]
    ch = m.chunks(names, 40)
    out.append(('C1', [len(c) for c in ch] == [40, 40, 15] and sum(ch, []) == names and m.chunks([], 40) == [], [len(c) for c in ch]))
    calls, events, rc = run_stage(m, 95)
    ran = sorted(sum(calls, []))
    c2 = (rc == 0 and len(calls) == 3 and all(len(c) <= m.FLAKY_CHUNK for c in calls)
          and ran == sorted(f'TestK{i:03d}' for i in range(95)))
    out.append(('C2', c2, (rc, [len(c) for c in calls])))
    calls, events, rc = run_stage(m, 95, fail_call=2)
    fail = [k for a, k in events if a[:2] == ('flaky', 'FAIL')]
    out.append(('C3', rc == 7 and bool(fail) and fail[0]['broken'] == {'./pkg/': ['<package>']}, (rc, fail[:1])))
    return out


MUTANTS = [("            for part in chunks(subset):\n", "            for part in [subset]:\n", 'one go test call per package again'),
           ("    return [names[i:i + n] for i in range(0, len(names), n)]\n", "    return [names] if names else []\n",
            'chunks() ignores its size')]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200]}")
    src = FBV.read_text()
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(load(src.replace(a, b))))
        except Exception as e:
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34f S3a chunk KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
