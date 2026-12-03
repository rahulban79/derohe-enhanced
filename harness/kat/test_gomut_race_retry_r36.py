#!/usr/bin/env python3
"""test_gomut_race_retry_r36.py: KAT for B429 (R36 full run 13): a -race mutation that reads MISSED is retried.

gm-r36-b382-height-plain-store (blockchain/mempool/mempool.go: atomic.StoreUint64 -> a plain store, guarded by the -race
test TestR35HouseKeepingHeightRace) was CAUGHT in runs 9, 10 and 12 and MISSED in run 13 under four parallel worktrees;
in isolation 10 of 10 separate processes report the race. The detector reports no false races, so harness/intel/
go_mutate.py run_mutation retries a MISSED race mutation up to RACE_RETRIES times, each in its own process.
  R1  race mutation: first run passes, a retry fails -> CAUGHT, the why names the retry; the runner ran 1 + k times
  R2  race mutation that every run passes -> MISSED after exactly 1 + RACE_RETRIES runs
  R3  a NON-race mutation that passes -> MISSED after 1 run (never retried)
  R4  a race mutation caught on the first run -> CAUGHT after 1 run; RACE_RETRIES is 3
  R5  a retry whose package does not build is not a catch (INVALID read stays MISSED)
Offline: a fake runner, a temp worktree. Planted defects in a copy of go_mutate.py are each caught by a failed named
check (a crash is not a catch).
  python3 -I harness/kat/test_gomut_race_retry_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/intel/go_mutate.py'


def load(text=None, tag='real'):
    path = SRC
    if text is not None:
        d = Path(tempfile.mkdtemp(prefix='kat-gomut-race-'))
        path = d / SRC.name
        path.write_text(text)
    spec = importlib.util.spec_from_file_location(f'go_mutate_{tag}', path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def run(g, outcomes, race=True):
    """outcomes: list of (rc, text) the fake runner returns in order; returns (result row, calls)."""
    wt = Path(tempfile.mkdtemp(prefix='kat-gomut-race-wt-')) / 'scratch-tree-0'
    (wt / 'pkg').mkdir(parents=True)
    (wt / 'pkg' / 'a.go').write_text('package pkg\nvar x = 1\n')
    calls = []
    seq = list(outcomes)
    def runner(argv, cwd=None, **k):
        calls.append(argv)
        if len(calls) > 25:                       # an unbounded retry loop is a failed check, never a hang
            raise subprocess.TimeoutExpired(argv, 0)
        rc, out = seq.pop(0) if seq else (0, 'ok')
        return subprocess.CompletedProcess(argv, rc, out, '')
    m = {'id': 'm', 'file': 'pkg/a.go', 'pkg': './pkg/', 'test': 'TestX', 'find': 'x = 1', 'replace': 'x = 2', 'race': race}
    row = g.run_mutation(m, (wt / 'pkg' / 'a.go').read_text(), {}, wt, runner=runner)
    return row, calls


def r1(g):
    row, calls = run(g, [(0, 'ok'), (0, 'ok'), (1, 'WARNING: DATA RACE\nFAIL')])
    return row['result'] == 'CAUGHT' and 'retry 2/' in str(row['why']) and len(calls) == 3, (row['result'], row['why'], len(calls))


def r2(g):
    row, calls = run(g, [(0, 'ok')] * 10)
    return row['result'] == 'MISSED' and len(calls) == 1 + g.RACE_RETRIES <= 25, (row['result'], len(calls))


def r3(g):
    row, calls = run(g, [(0, 'ok')] * 10, race=False)
    return row['result'] == 'MISSED' and len(calls) == 1, (row['result'], len(calls))


def r4(g):
    row, calls = run(g, [(1, 'FAIL')])
    return row['result'] == 'CAUGHT' and len(calls) == 1 and g.RACE_RETRIES == 3, (row['result'], len(calls))


def r5(g):
    row, calls = run(g, [(0, 'ok')] + [(2, '# pkg\n[build failed]')] * 5)
    return row['result'] == 'MISSED', (row['result'], row['why'])


CHECKS = [('R1', 'a retry that reports the race catches', r1), ('R2', 'bounded retries', r2),
          ('R3', 'non-race never retried', r3), ('R4', 'first-run catch, no retry', r4), ('R5', 'a build failure is no catch', r5)]
MUTANTS = [
    ("            while result == 'MISSED' and m.get('race') and k < RACE_RETRIES:     # R36 B429",
     "            while False:", 'R1/R2: no retry'),
    ("            while result == 'MISSED' and m.get('race') and k < RACE_RETRIES:     # R36 B429",
     "            while result == 'MISSED' and k < RACE_RETRIES:     # R36 B429", 'R3: a non-race mutation retried'),
    ("            while result == 'MISSED' and m.get('race') and k < RACE_RETRIES:     # R36 B429",
     "            while result == 'MISSED' and m.get('race'):     # R36 B429", 'R2: unbounded retries'),
    ("                if mutation_result(r.returncode, r.stdout + r.stderr) == 'CAUGHT':",
     "                if r.returncode != 0:", 'R5: a build failure counted as a catch'),
    ("RACE_RETRIES = 3", "RACE_RETRIES = 1", 'R1/R4: retries cut to one'),
]


def kats(g):
    out = []
    for cid, name, fn in CHECKS:
        try:
            ok, d = fn(g)
            out.append((cid, name, 'ok' if ok else 'FAIL', d))
        except Exception as e:
            out.append((cid, name, 'CRASH', f'{type(e).__name__}: {e}'))
    return out


def main():
    res = kats(load())
    for cid, name, st, d in res:
        print(f"{st:5} {cid} {name} {'' if st == 'ok' else str(d)[:200]}")
    src = SRC.read_text()
    caught = 0
    for n, (a, b, why) in enumerate(MUTANTS):
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        named = set(why.split(':')[0].split('/'))
        r = kats(load(src.replace(a, b), f'm{n}'))
        hit = bool(named & {cid for cid, _, st, _ in r if st == 'FAIL'})
        caught += hit
        print(f"  {'caught  ' if hit else 'SURVIVED'} {why}")
    good = all(st == 'ok' for _, _, st, _ in res) and caught == len(MUTANTS)
    print(f'r36 gomut race-retry KATs: {sum(st == "ok" for _, _, st, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
