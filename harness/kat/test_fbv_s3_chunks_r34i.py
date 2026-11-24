#!/usr/bin/env python3
"""test_fbv_s3_chunks_r34i.py — KAT: S3 runs a package's new tests in bounded go test calls and names why a call failed
(R34 close, pipeline run 5i, 2026-11-23: ./dvm's 461 alternatives under -race in ONE call hit -timeout=840s, 'FAIL
./dvm 840.385s'; the test in the dump, TestR34R3RA1PartialFillBounded, passes alone in 2 s; the 800-char tail kept only
the goroutine dump).

  S1 s3_test over a fake package of 95 alternatives: 3 go test calls of <= FLAKY_CHUNK names, every test run, PASS
  S2 one call times out (rc 1, 'panic: test timed out'): the stage FAILs (finish 7) and the event's why names the panic
  S3 s3_why keeps --- FAIL / panic: / _test.go:N: / FAIL<tab>pkg lines in order and nothing else
Planted defects: S3 runs one call per package again; s3_why returns nothing.
  python3 -I harness/kat/test_fbv_s3_chunks_r34i.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
FBV = ROOT / 'harness/pipeline/fix_build_verify.py'


def load(src=None):
    sys.path.insert(0, str(FBV.parent))
    spec = importlib.util.spec_from_file_location('fbv_s3chunks_kat', FBV)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(FBV)
    exec(compile(src if src is not None else FBV.read_text(), str(FBV), 'exec'), m.__dict__)
    return m


class Stop(Exception):
    pass


PANIC = 'panic: test timed out after 14m0s'


def run_stage(m, n, fail_call=None):
    names = [f'TestK{i:03d}' for i in range(n)]
    calls, events = [], []

    def sh(cmd, timeout=1800, cwd=None, env=None):
        if cmd[:2] == ['go', 'test'] and '-run' in cmd:
            run = cmd[cmd.index('-run') + 1].split('|')
            calls.append(run)
            if fail_call == len(calls):
                return 1, f'=== RUN   {run[0]}\n{PANIC}\nFAIL\t./pkg/\t840.385s\n', ''
            return 0, ''.join(f'=== RUN   {t}\n--- PASS: {t} (0.00s)\n' for t in run), ''
        return 0, 'ok\n', ''

    def finish(code):
        raise Stop(code)
    m.sh, m.finish, m.event = sh, finish, (lambda *a, **k: events.append((a, k)))
    m.NEW_TESTS, m.NORACE_NEW_TESTS = {'./pkg/': '|'.join(names)}, {}
    m.known_failures = lambda: {}
    try:
        m.s3_test()
        rc = 0
    except Stop as e:
        rc = e.args[0]
    return calls, events, rc, names


def kats(m):
    out = []
    calls, events, rc, names = run_stage(m, 95)
    ok = [k for a, k in events if a[:2] == ('test', 'PASS')]
    s1 = (rc == 0 and len(calls) == 3 and all(len(c) <= m.FLAKY_CHUNK for c in calls) and sorted(sum(calls, [])) == names
          and bool(ok) and sorted(ok[0]['new_tests']['./pkg/']['passed']) == names)
    out.append(('S1', s1, (rc, [len(c) for c in calls])))
    calls, events, rc, _ = run_stage(m, 95, fail_call=2)
    fail = [k for a, k in events if a[:2] == ('test', 'FAIL')]
    s2 = rc == 7 and len(calls) == 2 and bool(fail) and PANIC in (fail[0].get('why') or [])
    out.append(('S2', s2, (rc, len(calls), fail[0].get('why') if fail else None)))
    txt = ('=== RUN   TestA\n    a_test.go:12: gs 5, want 6\n--- FAIL: TestA (0.01s)\ngoroutine 7 [running]:\n'
           'panic: boom\nok  \tother\t1s\nFAIL\tgithub.com/x/dvm\t2.0s\n')
    want = ['    a_test.go:12: gs 5, want 6', '--- FAIL: TestA (0.01s)', 'panic: boom', 'FAIL\tgithub.com/x/dvm\t2.0s']
    got = m.s3_why(txt)
    out.append(('S3', got == want and m.s3_why('') == [], got))
    return out


MUTANTS = [("        for part in chunks(pat.split('|')):\n", "        for part in [pat.split('|')]:\n",
            'one go test call per package again'),
           ("    return [m.group(1)[:300] for m in S3_WHY.finditer(text or '')][:n]\n", "    return []\n",
            's3_why returns nothing')]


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
    print(f'r34i S3 chunk KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
