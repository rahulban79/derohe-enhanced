#!/usr/bin/env python3
"""gofmt_owned.py — the pipeline's S2 format rule, run at every regen (R34 close, 2026-11-22: the full pipeline
pipeline_20261122T093122 stopped at S2 after 2.5 min on 3 R34 dvm test files that gofmt would re-align; regen_round
had passed all round because nothing in it ran gofmt).

Reads OWNED from harness/pipeline/fix_build_verify.py (the same list S2 checks, built across that module) and runs
`gofmt -l` on it, with S2's one exception (blockchain/transaction_execute.go). Read-only: never rewrites a file.
  python3 -I harness/kit/gofmt_owned.py      exit 0 clean · 1 unformatted files listed · 2 gofmt failed
"""
import argparse, importlib.util, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
FBV = ROOT / 'harness/pipeline/fix_build_verify.py'
EXCEPT = ('blockchain/transaction_execute.go',)


def owned():
    spec = importlib.util.spec_from_file_location('fbv_owned', FBV)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return list(m.OWNED)


def check(files, run=None):
    """(rc, unformatted, err). Pure apart from `run` (default: gofmt -l in ROOT)."""
    run = run or (lambda f: subprocess.run(['gofmt', '-l', *f], cwd=ROOT, capture_output=True, text=True, timeout=600))
    try:
        r = run(files)
    except FileNotFoundError as e:      # R34 close: no gofmt on PATH is rc 2 with the reason, never a traceback
        return 2, [], f'gofmt not runnable: {e}'
    if r.returncode != 0 or (r.stderr or '').strip():
        return 2, [], (r.stderr or '')[-400:]
    bad = [l for l in r.stdout.split() if l not in EXCEPT]
    return (1 if bad else 0), bad, ''


def main(argv=None):
    # R34 close: --help answers without running gofmt (test_tools_kats_r27 TK1 runs every tool's --help in a sandbox
    # with no Go toolchain on PATH; the bare tool crashed there with FileNotFoundError)
    argparse.ArgumentParser(description=__doc__.split('\n')[0]).parse_args(argv)
    files = owned()
    rc, bad, err = check(files)
    if rc == 2:
        print(f'gofmt_owned: gofmt failed: {err}')
    elif bad:
        print(f'gofmt_owned: {len(bad)} of {len(files)} OWNED file(s) unformatted (S2 would FAIL): {bad} · fix: gofmt -w <file>')
    else:
        print(f'gofmt_owned: {len(files)} OWNED file(s) gofmt-clean')
    return rc


if __name__ == '__main__':
    sys.exit(main())
