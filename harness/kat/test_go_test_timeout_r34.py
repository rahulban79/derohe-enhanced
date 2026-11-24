#!/usr/bin/env python3
"""test_go_test_timeout_r34.py — KATs for fix_build_verify.go_test_timeout (r34).

pipeline_20261119T015745 S3a: 148 new dvm tests x 3 under -race all passed, yet the package run panicked 'test timed
out after 10m0s' (go test's own default -timeout) at 600 s of the pipeline's 1800 s limit, and S3a recorded the
package as broken. sh() now gives every `go test` command without a -timeout the pipeline's limit less 60 s.

  GT1 a go test command gains -timeout=<limit-60>s right after `go test`, the rest unchanged and in order
  GT2 a command that already names -timeout (either spelling) is left alone
  GT3 any other command (go build, a shell string) is left alone; the floor is 60 s
  GT4 sh() applies it (sh with a stub runner receives the -timeout command)
Planted defects (each must be caught): the timeout not subtracted, an explicit -timeout overridden, go build touched,
sh() not calling it.

  python3 -I harness/kat/test_go_test_timeout_r34.py      exit 0 all pass · 1 a KAT failed or a planted defect survived
"""
import importlib.util, sys, types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/pipeline/fix_build_verify.py'


def load(src_text=None):
    spec = importlib.util.spec_from_file_location('fbv_gtt_kat', SRC)
    m = importlib.util.module_from_spec(spec)
    if src_text is None:
        spec.loader.exec_module(m)
    else:
        exec(compile(src_text, str(SRC), 'exec'), m.__dict__)
    return m


def kats(m):
    f = m.go_test_timeout
    out = []
    a = f(['go', 'test', './dvm/', '-run', '^(X)$', '-count=3', '-race', '-v'], 1800)
    out.append(('GT1', a == ['go', 'test', '-timeout=1740s', './dvm/', '-run', '^(X)$', '-count=3', '-race', '-v'], a))
    b = [f(['go', 'test', '-timeout=5m', 'p'], 1800), f(['go', 'test', 'p', '--timeout', '9m'], 1800)]
    out.append(('GT2', b == [['go', 'test', '-timeout=5m', 'p'], ['go', 'test', 'p', '--timeout', '9m']], b))
    c = [f(['go', 'build', './...'], 1800), f('go test ./x', 900), f(['go', 'test', 'p'], 30)]
    out.append(('GT3', c == [['go', 'build', './...'], 'go test ./x', ['go', 'test', '-timeout=60s', 'p']], c))
    seen = []                                  # sh() with no hangkit runs subprocess.run: capture what it is given

    class _R:
        returncode, stdout, stderr = 0, '', ''
    saved = (m._hangkit, m.subprocess)
    m._hangkit = lambda: None
    m.subprocess = types.SimpleNamespace(run=lambda cmd, **kw: (seen.append(cmd), _R())[1])
    try:
        m.sh(['go', 'test', './p'], timeout=900)
    finally:
        m._hangkit, m.subprocess = saved
    out.append(('GT4', seen == [['go', 'test', '-timeout=840s', './p']], seen))
    return out


MUTANTS = [
    ("[f'-timeout={max(60, int(timeout) - 60)}s']", "[f'-timeout={max(60, int(timeout))}s']", 'the timeout not subtracted'),
    ("or any(str(x).startswith(('-timeout', '--timeout')) for x in cmd)", "or False", 'an explicit -timeout overridden'),
    ("cmd[:2] != ['go', 'test']", "cmd[:1] != ['go']", 'go build touched'),
    ("    cmd = go_test_timeout(cmd, timeout)\n    HK = _hangkit()", "    HK = _hangkit()", 'sh() not calling it'),
]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {d}")
    src = SRC.read_text()
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            r = kats(load(src.replace(a, b)))
            dead = not all(ok for _, ok, _ in r)
        except Exception as e:                 # a crash is INVALID, not CAUGHT (R22 lesson)
            print(f'  INVALID  {why}: {type(e).__name__}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34 go-test-timeout KATs: {sum(ok for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
