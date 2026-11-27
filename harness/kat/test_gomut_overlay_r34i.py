#!/usr/bin/env python3
"""test_gomut_overlay_r34i.py — KAT: go_mutate never writes the work tree and every mutation is seen by its test however
the test reads (R34 INF-H10, GT-B108, 2026-11-22: each of 1,763 mutations edited the work tree in place, serially; GT-B108
moved them to `go test -overlay`. GT-B120, 2026-11-23: an overlay reaches only the compiler, so the full pre-run after
pipeline run 5k read 104, then 7, mutations MISSED whose tests read files from disk (os.ReadFile of the target, repo
globs, a .swift kernel), all CAUGHT in place on 2026-11-19; now each mutation runs in place in one of --jobs scratch git
worktrees. GT-B119, run 5k: a mutated test printed byte 0x9e and the strict decode killed the run). The file keeps its
GT-B108 name (registered); it tests the worktree design.

  W1 run_mutation in a scratch worktree: a test that READS its target from disk sees the mutation -> CAUGHT; a passing
     test -> MISSED; '[build failed]' -> INVALID; the worktree file is restored and the work tree is untouched
  W2 a listed-flaky target's re-run runs with the mutation still in place
  W3 a hang -> CAUGHT with the hang reason, file restored
  W4 a real child printing byte 0x9e is read with errors='replace': CAUGHT, no decode crash (GT-B119)
  W5 run_all over 6 mutations and 2 worktrees: every test runs in a worktree that holds only its own mutation, rows in
     order, the work tree untouched
  W6 scratch_tree on a real git repo: HEAD plus the modified and the untracked files of the work tree, which stays
     unchanged; drop_scratch_tree removes it
Planted defects: no restore; the mutation written into the work tree; one worktree shared by concurrent mutations; the
strict decode back; scratch_tree skips the work tree's changes.
  python3 -I harness/kat/test_gomut_overlay_r34i.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, json, subprocess, sys, tempfile, threading, time, types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
GM = ROOT / 'harness/intel/go_mutate.py'
PRISTINE = 'package a\nfunc A() int { return 1 }\n'


def load(src=None):
    spec = importlib.util.spec_from_file_location('gomut_worktree_kat', GM)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(GM)
    exec(compile(src if src is not None else GM.read_text(), str(GM), 'exec'), m.__dict__)
    return m


def mut(i=''):
    return {'id': f'gm-x{i}', 'file': f'pkg/a{i}.go', 'pkg': './pkg/', 'test': 'TestA', 'find': 'return 1', 'replace': 'return 2'}


def trees(d, n, files=('',)):
    root = Path(d) / 'repo'
    out = []
    for base in [root] + [Path(d) / f'wt{k}' for k in range(n)]:
        (base / 'pkg').mkdir(parents=True)
        for i in files:
            (base / f'pkg/a{i}.go').write_text(PRISTINE)
        out.append(base)
    return out[0], out[1:]


def disk_runner(verdict, log=None):
    """a fake `go test` that READS the target from disk in its cwd, the way a source-scan test does"""
    def run(argv, **kw):
        cwd = Path(kw['cwd'])
        text = {p.name: p.read_text() for p in (cwd / 'pkg').glob('*.go')}
        if log is not None:
            log.append((str(cwd), argv, sorted(n for n, t in text.items() if 'return 2' in t)))
        rc, out = verdict(text, argv)
        if rc == 'hang':
            raise subprocess.TimeoutExpired(argv, 1)
        return types.SimpleNamespace(returncode=rc, stdout=out, stderr='')
    return run


def one(G, verdict, flaky=False):
    with tempfile.TemporaryDirectory() as d:
        root, (wt,) = trees(d, 1)
        G.ROOT = root
        log = []
        known = {'flaky': {'./pkg/': {'TestA'}}} if flaky else {}
        row = G.run_mutation(mut(), PRISTINE, known, wt, runner=disk_runner(verdict, log))
        clean = (wt / 'pkg/a.go').read_text() == PRISTINE and (root / 'pkg/a.go').read_text() == PRISTINE
        return row, log, clean, str(wt)


def kats(G):
    out = []
    fails = lambda text, argv: (1, '--- FAIL: TestA\nFAIL') if 'return 2' in text['a.go'] else (0, 'ok')
    row, log, clean, wt = one(G, fails)
    r2, _, c2, _ = one(G, lambda text, argv: (0, 'ok'))
    r3, _, c3, _ = one(G, lambda text, argv: (1, '# pkg\npkg/a.go:2:3: undefined: x\nFAIL [build failed]'))
    out.append(('W1', (row['result'], r2['result'], r3['result']) == ('CAUGHT', 'MISSED', 'INVALID') and clean and c2 and c3
                and log and log[0][0] == wt and 'secs' in row, (row['result'], r2['result'], r3['result'], clean)))

    def flaky_v(text, argv):
        if any(a.startswith('-count=') and a != '-count=1' for a in argv):
            res = 'fail' if 'return 2' in text['a.go'] else 'pass'
            return (1 if res == 'fail' else 0), '\n'.join(json.dumps({'Action': res, 'Test': 'TestA'}) for _ in range(3))
        return (1, 'FAIL') if 'return 2' in text['a.go'] else (0, 'ok')
    r4, log4, c4, _ = one(G, flaky_v, flaky=True)
    out.append(('W2', len(log4) == 2 and log4[1][2] == ['a.go'] and r4['result'] == 'CAUGHT' and c4, (len(log4), r4['result'])))
    r5, _, c5, _ = one(G, lambda text, argv: ('hang', ''))
    out.append(('W3', r5['result'] == 'CAUGHT' and 'hung' in str(r5['why']) and c5, r5['why']))

    def raw_byte(argv, **kw):                     # a REAL child prints byte 0x9e and fails
        kw = {k: v for k, v in kw.items() if k != 'cwd'}
        try:
            return subprocess.run(['sh', '-c', "printf 'got \\236 want x\\n--- FAIL: TestA\\n'; exit 1"], **kw)
        except UnicodeDecodeError as e:
            return types.SimpleNamespace(returncode=99, stdout=f'DECODE-CRASH {e}', stderr='')
    with tempfile.TemporaryDirectory() as d:
        root, (wt,) = trees(d, 1)
        G.ROOT = root
        r6 = G.run_mutation(mut(), PRISTINE, {}, wt, runner=raw_byte)
    out.append(('W4', r6['result'] == 'CAUGHT' and 'DECODE-CRASH' not in str(r6['why']), (r6['result'], r6['why'])))

    with tempfile.TemporaryDirectory() as d:
        ids = [str(i) for i in range(6)]
        root, wts = trees(d, 2, files=ids)
        G.ROOT = root
        log, lock = [], threading.Lock()

        def slow(argv, **kw):
            time.sleep(0.05)                      # overlap the two workers
            cwd = Path(kw['cwd'])
            mutated = sorted(p.name for p in (cwd / 'pkg').glob('*.go') if 'return 2' in p.read_text())
            with lock:
                log.append((str(cwd), mutated))
            return types.SimpleNamespace(returncode=1 if mutated else 0, stdout='--- FAIL: TestA', stderr='')
        rows = G.run_all([(mut(i), PRISTINE) for i in ids], {}, wts, runner=slow)
        untouched = all((root / f'pkg/a{i}.go').read_text() == PRISTINE for i in ids)
        restored = all((w / f'pkg/a{i}.go').read_text() == PRISTINE for w in wts for i in ids)
    ok5 = ([r['id'] for r in rows] == [f'gm-x{i}' for i in ids] and all(r['result'] == 'CAUGHT' for r in rows)
           and len(log) == 6 and all(c in {str(w) for w in wts} and len(m) == 1 for c, m in log) and untouched and restored)
    out.append(('W5', ok5, (len(log), [m for _, m in log], untouched, restored)))

    with tempfile.TemporaryDirectory() as d:
        repo = Path(d) / 'repo'
        (repo / 'pkg').mkdir(parents=True)
        g = lambda *a: subprocess.run(['git', *a], cwd=repo, capture_output=True, text=True, timeout=300)
        g('init', '-q')
        (repo / 'pkg/a.go').write_text(PRISTINE)
        (repo / 'pkg/b.go').write_text(PRISTINE)
        g('add', '.')
        g('-c', 'user.name=k', '-c', 'user.email=k@k', 'commit', '-qm', 'base')
        (repo / 'pkg/a.go').write_text('package a\nfunc A() int { return 7 }\n')       # modified, uncommitted
        (repo / 'pkg/new.go').write_text('package a\n')                                  # untracked
        (repo / 'pkg/b.go').unlink()                                                      # deleted
        before = sorted((p.name, p.read_text()) for p in (repo / 'pkg').iterdir())
        G.ROOT = repo
        wt = G.scratch_tree(d, root=repo)
        got = sorted((p.name, p.read_text()) for p in (wt / 'pkg').iterdir())
        after = sorted((p.name, p.read_text()) for p in (repo / 'pkg').iterdir())
        G.drop_scratch_tree(wt, root=repo)
        gone = not wt.exists()
    out.append(('W6', got == before and after == before and gone, (got, gone)))
    return out


MUTANTS = [("    finally:\n        target.write_bytes(orig)", "    finally:\n        pass", 'the worktree mutation is never restored'),
           ("    target = Path(wt) / m['file']\n", "    target = ROOT / m['file']\n", 'the mutation is written into the work tree'),
           ("        wt = free.get()\n", "        wt = trees[0]\n", 'one worktree shared by concurrent mutations'),
           ("                   cwd=str(wt), capture_output=True, text=True, errors='replace', timeout=900)",
            "                   cwd=str(wt), capture_output=True, text=True, timeout=900)", 'the strict decode is back'),
           ("            shutil.copy2(src, dst)\n", "            pass\n", "scratch_tree skips the work tree's changes")]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200]}")
    src = GM.read_text()
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(load(src.replace(a, b))))
        except Exception as e:
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34i go_mutate worktree KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
