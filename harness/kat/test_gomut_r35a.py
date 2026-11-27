#!/usr/bin/env python3
"""test_gomut_r35a.py — KAT: R35 code-review rows B386, B387, B391-B394 on harness/intel/go_mutate.py and the shared
`git status --porcelain` parser (harness/kit/gitporcelain.py) behind it and fix_build_verify.porcelain_paths.

  P1 gitporcelain.entries/paths: a -z rename/copy is two fields (the source keeps all its characters), the line form
     'R  old -> new' names both sides, C-quoted names are decoded (\\t, octal UTF-8)                       (B386, B394)
  P2 fix_build_verify.porcelain_paths names a rename's SOURCE: a source file renamed into a pipeline output path is
     judged dirty by build_provenance (the old parser read it as 'only pipeline outputs')                  (B394)
  G1 scratch_tree on a real git repo with a staged rename, a rename into a new directory, a modified, a deleted, a
     spaced and a non-ASCII untracked file: the worktree holds exactly the work tree's files                (B386)
  G2 the unmutated control: a test that fails unmutated in the worktree makes its mutation INVALID (never CAUGHT) and
     the worktree's 'control' row INVALID; a package that does not build or panics with no test named there does the same; a clean control leaves
     CAUGHT/MISSED as they were; a listed-flaky red control test does not invalidate                       (B387)
     a -race mutation's control runs under -race (r35a verifier)                                           (B387)
  G3 jobs_for and mutate_in_trees: 0 mutations make 0 worktrees, 2 mutations at --jobs 4 make 2           (B391)
  G4 run_group: on a timeout the whole process group dies (a real grandchild `sleep` is gone), output decodes with
     errors='replace'; run_mutation's default runner is run_group                                          (B392)
  G5 scratch_tree: a `git status` that fails (rc != 0) or raises after `git worktree add` removes the worktree again and
     raises                                                                                                 (B393)
  G6 drop_scratch_tree: rc 0 -> None; a failed remove falls back to rmtree + prune (None when that cleans it); residue
     is a why, and mutate_in_trees books it as a BROKEN 'scratch-drop' row                                 (B393)
Planted defects (exact source replacements, each anchor once): listed in MUTANTS.
  python3 -I harness/kat/test_gomut_r35a.py      exit 0 all pass and all defects caught · 1 otherwise
"""
import contextlib, importlib.util, io, os, shutil, subprocess, sys, tempfile, time, types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
GM = ROOT / 'harness/intel/go_mutate.py'
GP = ROOT / 'harness/kit/gitporcelain.py'
FBV = ROOT / 'harness/pipeline/fix_build_verify.py'
SRC = {'gm': GM, 'gp': GP, 'fbv': FBV}


def load_from(srcs, d):
    """a copy of the three modules (with their sources replaced as given) in a temp tree, loaded from there, so a
    planted defect in kit/gitporcelain.py reaches both go_mutate and fix_build_verify"""
    for key, p in SRC.items():
        dst = d / p.relative_to(ROOT)
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(srcs[key])
    for sub in ('kit/hangkit.py',):                       # fix_build_verify's sh() loads it lazily; copied for parity
        dst = d / 'harness' / sub
        if not dst.exists():
            shutil.copy2(ROOT / 'harness' / sub, dst)
    mods = {}
    for key, name in (('gm', 'harness/intel/go_mutate.py'), ('fbv', 'harness/pipeline/fix_build_verify.py'),
                      ('gp', 'harness/kit/gitporcelain.py')):
        spec = importlib.util.spec_from_file_location(f'r35a_{key}_{id(d)}', d / name)
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        mods[key] = m
    return mods


def git(repo, *a):
    return subprocess.run(['git', *a], cwd=repo, capture_output=True, text=True, errors='replace', timeout=60)


def files_of(base):
    return sorted((str(p.relative_to(base)), p.read_bytes()) for p in base.rglob('*') if p.is_file() and '.git' not in p.parts)


def k_p1(M):
    gp = M['gp']
    z = 'R  pkg/new.go\0pkg/old.go\0 M pkg/keep.go\0C  pkg/c2.go\0pkg/c1.go\0?? pkg/sp ace.go\0D  pkg/del.go\0'
    e = gp.entries(z)
    line = 'R  pkg/old.go -> pkg/new.go\n?? "pkg/t\\tab.go"\n?? "pkg/\\303\\274.go"\nR  "pkg/a b\\".go" -> "pkg/z.go"\n M x.go\n'
    lp = gp.paths(line)
    want_e = [('R ', 'pkg/new.go', 'pkg/old.go'), (' M', 'pkg/keep.go', None), ('C ', 'pkg/c2.go', 'pkg/c1.go'),
              ('??', 'pkg/sp ace.go', None), ('D ', 'pkg/del.go', None)]
    want_l = ['pkg/new.go', 'pkg/old.go', 'pkg/t\tab.go', 'pkg/ü.go', 'pkg/z.go', 'pkg/a b".go', 'x.go']
    ok = e == want_e and gp.paths(z) == ['pkg/new.go', 'pkg/old.go', 'pkg/keep.go', 'pkg/c2.go', 'pkg/c1.go',
                                         'pkg/sp ace.go', 'pkg/del.go'] and lp == want_l and gp.paths('') == []
    return ok, (e, lp)


def k_p2(M):
    F = M['fbv']
    head = '3ed6e8f0123456789abcdef0123456789abcdef0'
    vm = f'bin/derod: go1.26.6\n\tbuild\tvcs=git\n\tbuild\tvcs.revision={head}\n\tbuild\tvcs.modified=true\n'
    ren = F.porcelain_paths('R  cmd/derod/main.go\0harness/loop/PIPELINE_LAST.json\0')
    ren_l = F.porcelain_paths('R  cmd/derod/main.go -> harness/loop/PIPELINE_LAST.json\n')
    out_only = F.porcelain_paths(' M harness/loop/PIPELINE_LAST.json\0?? harness/runtime/gomut_x.json\0')
    ok = ('cmd/derod/main.go' in ren and 'cmd/derod/main.go' in ren_l
          and F.build_provenance(vm, head, ren)[0] is False and F.build_provenance(vm, head, out_only) == (True, None))
    return ok, (ren, ren_l, F.build_provenance(vm, head, ren))


def k_g1(M, d):
    G = M['gm']
    repo = d / 'repo'
    (repo / 'pkg').mkdir(parents=True)
    git(repo, 'init', '-q')
    for n in ('old.go', 'keep.go', 'del.go', 'mv2.go'):
        (repo / 'pkg' / n).write_text(f'package a // {n}\n')
    git(repo, 'add', '.')
    git(repo, '-c', 'user.name=k', '-c', 'user.email=k@k', 'commit', '-qm', 'base')
    git(repo, 'mv', 'pkg/old.go', 'pkg/new.go')                                   # staged rename
    (repo / 'sub').mkdir()
    git(repo, 'mv', 'pkg/mv2.go', 'sub/mv2.go')                                   # staged rename into a new dir
    (repo / 'pkg/keep.go').write_text('package a // changed\n')                   # modified
    (repo / 'pkg/del.go').unlink()                                                 # deleted
    (repo / 'pkg/sp ace.go').write_text('package a // space\n')                   # untracked, spaced
    (repo / 'pkg/ü.go').write_text('package a // umlaut\n')                  # untracked, non-ASCII
    before = files_of(repo)
    G.ROOT = repo
    wt = G.scratch_tree(d, root=repo)
    got = files_of(wt)
    why = G.drop_scratch_tree(wt, root=repo)
    return got == before and files_of(repo) == before and why is None and not wt.exists(), \
        (sorted(set(n for n, _ in got) ^ set(n for n, _ in before)), why)


def mut(i, test='TestA', pkg='./pkg/'):
    return {'id': f'gm-r35-{i}', 'file': 'pkg/a.go', 'pkg': pkg, 'test': test, 'find': 'return 1', 'replace': 'return 2'}


def k_g2(M, d):
    G = M['gm']
    root = d / 'g2'
    PRISTINE = 'package a\nfunc A() int { return 1 }\n'

    def make(tmpdir, name):
        wt = Path(tmpdir) / name
        (wt / 'pkg').mkdir(parents=True)
        (wt / 'pkg/a.go').write_text(PRISTINE)
        return wt
    calls = []

    def runner_for(red):
        """`go test`: TestA fails when mutated; the tests in `red` also fail UNMUTATED (what the worktree causes);
        a 'build' red is a package that does not build in the worktree"""
        def run(argv, **kw):
            text = (Path(kw['cwd']) / 'pkg/a.go').read_text()
            calls.append(argv)
            if 'panic' in red:                       # TestMain/init panics: a failing run that names no test
                return types.SimpleNamespace(returncode=1, stdout='panic: fixture missing in TestMain\nFAIL\t./pkg/\t0.1s\n', stderr='')
            if 'build' in red:
                return types.SimpleNamespace(returncode=1, stdout='# pkg\npkg/a.go:2:3: undefined: x\nFAIL ./pkg/ [build failed]\n', stderr='')
            names = argv[argv.index('-run') + 1].strip('^$()').split('|')
            failing = [n for n in names if n in red or (n == 'TestA' and 'return 2' in text)]
            if '-json' in argv:
                out = '\n'.join('{"Action":"fail","Test":"%s"}' % n for n in failing)
            else:
                out = '--- FAIL: TestA\nFAIL' if failing else 'ok'
            return types.SimpleNamespace(returncode=1 if failing else 0, stdout=out, stderr='')
        return run
    res = {}
    for case, red, known in (('clean', set(), {}), ('red', {'TestA'}, {}), ('build', {'build'}, {}), ('panic', {'panic'}, {}),
                             ('flaky', {'TestB'}, {'flaky': {'./pkg/': {'TestB'}}})):
        rows = G.mutate_in_trees([(mut(1), PRISTINE), (mut(2, test='TestB'), PRISTINE)], known, 1, tmp_root=str(root.parent),
                                 make=make, drop=lambda wt: None, runner=runner_for(red))
        res[case] = {r['id']: r['result'] for r in rows}
    ok = (res['clean'] == {'control scratch-tree-0': 'OK', 'gm-r35-1': 'CAUGHT', 'gm-r35-2': 'MISSED'}
          and res['red'] == {'control scratch-tree-0': 'INVALID', 'gm-r35-1': 'INVALID', 'gm-r35-2': 'MISSED'}
          and res['build'] == {'control scratch-tree-0': 'INVALID', 'gm-r35-1': 'INVALID', 'gm-r35-2': 'INVALID'}
          and res['panic'] == {'control scratch-tree-0': 'INVALID', 'gm-r35-1': 'INVALID', 'gm-r35-2': 'INVALID'}
          and res['flaky']['control scratch-tree-0'] == 'OK' and res['flaky']['gm-r35-1'] == 'CAUGHT')
    seen = []                                        # a -race mutation's control runs under -race too, apart from the plain one
    G.control_failures(root, [({**mut(3), 'race': True}, PRISTINE), (mut(4), PRISTINE)],
                       runner=lambda argv, **kw: seen.append(argv) or types.SimpleNamespace(returncode=0, stdout='', stderr=''))
    ok = ok and sorted('-race' in a for a in seen) == [False, True]
    return ok, (res, [a[-1] for a in seen])


def k_g3(M, d):
    G = M['gm']
    made = []

    def make(tmpdir, name):
        made.append(name)
        (Path(tmpdir) / name).mkdir()
        return Path(tmpdir) / name
    ok_rows = lambda argv, **kw: types.SimpleNamespace(returncode=0, stdout='ok', stderr='')
    r0 = G.mutate_in_trees([], {}, 4, tmp_root=str(d), make=make, drop=lambda wt: None, runner=ok_rows)
    n0 = len(made)
    G.mutate_in_trees([(mut(1), 'x'), (mut(2), 'x')], {}, 4, tmp_root=str(d), make=make, drop=lambda wt: None,
                      control=lambda wt, todo, runner=None: {}, runner=lambda argv, **kw: types.SimpleNamespace(returncode=1, stdout='FAIL', stderr=''))
    pure = (G.jobs_for(0, 4), G.jobs_for(2, 4), G.jobs_for(10, 4), G.jobs_for(5, 0), G.jobs_for(-3, 4))
    ok = r0 == [] and n0 == 0 and len(made) == 2 and pure == (0, 2, 4, 1, 0)
    return ok, (n0, made, pure)


def alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def k_g4(M, d):
    G = M['gm']
    pidf = d / 'grandchild.pid'
    t0 = time.monotonic()
    hit = False
    try:
        G.run_group(['sh', '-c', f'sleep 47.3 & echo $! > "{pidf}"; wait'], cwd=str(d), timeout=1.5)
    except subprocess.TimeoutExpired:
        hit = True
    secs = time.monotonic() - t0
    pid = int(pidf.read_text().strip()) if pidf.exists() else None
    gone = False
    for _ in range(30):
        if pid and not alive(pid):
            gone = True
            break
        time.sleep(0.1)
    if pid and not gone:
        try:
            os.kill(pid, 9)                                # our own grandchild: never leave it running
        except ProcessLookupError:
            pass
    r = G.run_group(['sh', '-c', "printf 'a\\236b\\n'; exit 3"], timeout=30)
    dec = r.returncode == 3 and '�' in r.stdout
    seen = []
    saved_rg, saved_sp = G.run_group, G.subprocess
    G.run_group = lambda argv, **kw: seen.append(argv) or types.SimpleNamespace(returncode=1, stdout='--- FAIL: TestA', stderr='')
    G.subprocess = types.SimpleNamespace(run=lambda *a, **k: types.SimpleNamespace(returncode=0, stdout='ok', stderr=''),
                                         TimeoutExpired=subprocess.TimeoutExpired, CompletedProcess=subprocess.CompletedProcess)
    try:
        wt = d / 'g4wt'
        (wt / 'pkg').mkdir(parents=True)
        (wt / 'pkg/a.go').write_text('return 1')
        row = G.run_mutation(mut(1), 'return 1', {}, wt)
    finally:
        G.run_group, G.subprocess = saved_rg, saved_sp
    ok = hit and gone and secs < 15 and dec and len(seen) == 1 and row['result'] == 'CAUGHT'
    return ok, (hit, pid, gone, round(secs, 1), dec, len(seen), row['result'])


def fake_git(log, status=None, remove_rc=0, prune_rc=0):
    def run(argv, **kw):
        log.append(argv[1:3])
        if argv[1:3] == ['worktree', 'add']:
            Path(argv[-2]).mkdir(parents=True)
            return types.SimpleNamespace(returncode=0, stdout='', stderr='')
        if argv[1] == 'status':
            if status == 'raise':
                raise subprocess.TimeoutExpired(argv, 1)
            return types.SimpleNamespace(returncode=status or 0, stdout='', stderr='fatal: index locked')
        if argv[1:3] == ['worktree', 'remove']:
            if remove_rc == 0:
                shutil.rmtree(argv[-1], ignore_errors=True)
            return types.SimpleNamespace(returncode=remove_rc, stdout='', stderr='error: busy')
        if argv[1:3] == ['worktree', 'prune']:
            return types.SimpleNamespace(returncode=prune_rc, stdout='', stderr='')
        return types.SimpleNamespace(returncode=0, stdout='', stderr='')
    return run


def k_g5(M, d):
    G = M['gm']
    res = {}
    for case in (128, 'raise'):
        log = []
        root = d / f'g5-{case}'
        root.mkdir()
        try:
            G.scratch_tree(root, runner=fake_git(log, status=case), root=root, name='t')
            res[case] = ('no raise', log)
        except (RuntimeError, subprocess.TimeoutExpired) as e:
            res[case] = (type(e).__name__, ['worktree', 'remove'] in log and not (root / 't').exists())
    ok = res[128] == ('RuntimeError', True) and res['raise'] == ('TimeoutExpired', True)
    return ok, res


def k_g6(M, d):
    G = M['gm']
    out = {}
    for case, rrc, prc in (('ok', 0, 0), ('fallback', 1, 0), ('residue', 1, 1)):
        wt = d / f'g6-{case}'
        wt.mkdir()
        out[case] = G.drop_scratch_tree(wt, runner=fake_git([], remove_rc=rrc, prune_rc=prc), root=d)
    rows = G.mutate_in_trees([(mut(1), 'x')], {}, 1, tmp_root=str(d), make=lambda tmpdir, name: Path(tmpdir),
                             drop=lambda wt: 'left behind', control=lambda wt, todo, runner=None: {},
                             runner=lambda argv, **kw: types.SimpleNamespace(returncode=1, stdout='FAIL', stderr=''))
    broken = [r for r in rows if r['id'].startswith('scratch-drop') and r['result'] == 'BROKEN']
    ok = out['ok'] is None and out['fallback'] is None and out['residue'] and 'rc=1' in out['residue'] and len(broken) == 1
    return ok, (out, len(broken))


KATS = [('P1', k_p1, False), ('P2', k_p2, False), ('G1', k_g1, True), ('G2', k_g2, True), ('G3', k_g3, True),
        ('G4', k_g4, True), ('G5', k_g5, True), ('G6', k_g6, True)]


def kats(srcs):
    out = []
    with tempfile.TemporaryDirectory(prefix='r35a-') as d:
        d = Path(d)
        M = load_from(srcs, d / 'tree')
        for k, fn, needs_dir in KATS:
            quiet = io.StringIO()
            sub = d / k
            sub.mkdir()
            try:
                with contextlib.redirect_stdout(quiet):        # mutate_in_trees prints its summary line
                    ok, det = fn(M, sub) if needs_dir else fn(M)
            except Exception as e:                              # noqa: BLE001
                ok, det = False, f'{type(e).__name__}: {e}'
            out.append((k, bool(ok), det))
    return out


MUTANTS = [
    ('gp', "                orig = f[i]                                # -z: the source is the NEXT field, with no 'XY ' prefix\n"
           "                i += 1\n", "                pass\n", 'B386: a -z rename source is read as an entry and clipped'),
    ('gp', "        for p in (path, orig):\n", "        for p in (path,):\n", "B394: a rename's source path is dropped (the old fbv bug)"),
    ('gp', "    if not s.startswith('\"'):\n        return s, ''\n", "    if True:\n        return s, ''\n", 'B394: C-quoted names stay escaped'),
    ('fbv', "    return _gitporcelain().paths(out)\n",
     "    return [l[3:].split(' -> ')[-1].strip().strip('\"') for l in out.splitlines() if len(l) > 3]\n",
     'B394: fix_build_verify keeps its own line parser'),
    ('gm', "        for rel in _porcelain().paths(st.stdout):\n", "        for rel in [e[3:] for e in st.stdout.split('\\0') if e]:\n",
     'B386: scratch_tree back on the per-field parser'),
    ('gm', "    bad = control_bad(m, control, known)\n    if bad:\n", "    bad = control_bad(m, control, known)\n    if False:\n",
     'B387: a mutation whose test is red unmutated is still run (CAUGHT)'),
    ('gm', "'result': 'INVALID' if invalid else 'OK'", "'result': 'OK'", "B387: a red control leaves the worktree's row OK"),
    ('gm', "            + (['-race'] if race else [])\n", "\n", "B387: a -race mutation's control runs without -race"),
    ('gm', "    if failed & PKG_FAIL:\n        return sorted(failed & PKG_FAIL)\n", "",
     'B387: a package that fails with no test named (TestMain panic) is not a control failure'),
    ('gm', "    return min(max(1, int(jobs)), max(0, int(n_todo)))\n", "    return max(1, int(jobs))\n",
     'B391: --jobs worktrees whatever the mutation count'),
    ('gm', "    except subprocess.TimeoutExpired:\n        kill_group(p.pid)\n", "    except subprocess.TimeoutExpired:\n        p.kill()\n",
     'B392: only the direct child is killed on a timeout'),
    ('gm', "    runner = runner or run_group\n    t0 = clock()\n", "    runner = runner or subprocess.run\n    t0 = clock()\n",
     'B392: run_mutation defaults to subprocess.run again'),
    ('gm', "        drop_scratch_tree(wt, runner=runner, root=root)    # r35 (B393): never leave a half-made worktree registered\n",
     "        pass\n", 'B393: a failed setup leaks the registered worktree'),
    ('gm', "        if st.returncode != 0:\n            raise RuntimeError(f'git status failed",
     "        if False:\n            raise RuntimeError(f'git status failed", 'B393: a failed git status yields a tree without the changes'),
    ('gm', "    if r.returncode == 0:\n        return None\n    why = ", "    if True:\n        return None\n    why = ",
     'B393: the remove rc is ignored'),
    ('gm', "                if why:\n                    rows.append({'id': f'scratch-drop", "                if False:\n                    rows.append({'id': f'scratch-drop",
     'B393: a left-behind worktree is not booked'),
]


def main():
    srcs = {k: p.read_text() for k, p in SRC.items()}
    res = kats(srcs)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:220]}")
    caught = 0
    for key, a, b, why in MUTANTS:
        if srcs[key].count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({srcs[key].count(a)}x): {why}')
            continue
        dead = not all(ok for _, ok, _ in kats({**srcs, key: srcs[key].replace(a, b)}))
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r35a go_mutate KATs: {sum(ok for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
