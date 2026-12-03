#!/usr/bin/env python3
"""test_gomut_tmpdir_r36.py: KAT for B428 (R36 full run 12): each go_mutate scratch worktree gets its own TMPDIR.

Upstream walletapi tests write FIXED file names under os.TempDir() (tx_payload_test.go:42-43
'1dero_temporary_test_wallet_src.db'); go_mutate ran four scratch worktrees in parallel with one shared TMPDIR, and
Test_Payload_TX went red UNMUTATED in scratch-tree-2 (control INVALID; gomut_20261201T170138.json) while the other
three were green.
  T1  run_group in a scratch worktree runs with TMPDIR (and GOTMPDIR) = the sibling '<tree>.tmp', which exists
  T2  two scratch worktrees get different TMPDIRs; a cwd that is not a scratch worktree, or none, inherits TMPDIR
  T3  two concurrent commands writing the SAME fixed name under $TMPDIR in two worktrees keep both values
  T4  drop_scratch_tree removes the tree's TMPDIR (source check: the rmtree precedes the worktree removal)
Offline; temp dirs only. Planted defects in a copy of harness/intel/go_mutate.py are each caught by a failed named
check (a crash is not a catch).
  python3 -I harness/kat/test_gomut_tmpdir_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, os, sys, tempfile, threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/intel/go_mutate.py'


def load(text=None, tag='real'):
    path = SRC
    if text is not None:
        d = Path(tempfile.mkdtemp(prefix='kat-gomut-tmp-'))
        path = d / SRC.name
        path.write_text(text)
    spec = importlib.util.spec_from_file_location(f'go_mutate_{tag}', path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def trees():
    base = Path(tempfile.mkdtemp(prefix='kat-gomut-trees-'))
    a, b, other = base / 'scratch-tree-0', base / 'scratch-tree-1', base / 'plain'
    for x in (a, b, other):
        x.mkdir()
    return base, a, b, other


def t1(g):
    base, a, _, _ = trees()
    r = g.run_group(['sh', '-c', 'printf "%s|%s" "$TMPDIR" "$GOTMPDIR"'], cwd=str(a), timeout=30)
    want = str(base / 'scratch-tree-0.tmp')
    return r.stdout == f'{want}|{want}' and Path(want).is_dir(), r.stdout


def t2(g):
    base, a, b, other = trees()
    ra = g.run_group(['sh', '-c', 'printf %s "$TMPDIR"'], cwd=str(a), timeout=30).stdout
    rb = g.run_group(['sh', '-c', 'printf %s "$TMPDIR"'], cwd=str(b), timeout=30).stdout
    ro = g.run_group(['sh', '-c', 'printf %s "$TMPDIR"'], cwd=str(other), timeout=30).stdout
    rn = g.run_group(['sh', '-c', 'printf %s "$TMPDIR"'], timeout=30).stdout
    inherit = os.environ.get('TMPDIR', '')
    return ra != rb and ro == inherit and rn == inherit and g.tree_env(None) is None, (ra, rb, ro, rn)


def t3(g):
    base, a, b, _ = trees()
    out = {}
    def w(tree, val):
        g.run_group(['sh', '-c', f'printf {val} > "$TMPDIR/1dero_temporary_test_wallet_src.db"; sleep 0.3; '
                                 'cat "$TMPDIR/1dero_temporary_test_wallet_src.db"'], cwd=str(tree), timeout=30)
        out[val] = (Path(str(tree) + '.tmp') / '1dero_temporary_test_wallet_src.db').read_text()
    th = [threading.Thread(target=w, args=(a, 'AAA')), threading.Thread(target=w, args=(b, 'BBB'))]
    for t in th:
        t.start()
    for t in th:
        t.join()
    return out == {'AAA': 'AAA', 'BBB': 'BBB'}, out


def t4(g):
    src = Path(g.__file__).read_text()
    i = src.find('def drop_scratch_tree(')
    body = src[i:i + 1200]
    j, k = body.find("shutil.rmtree(Path(wt).parent / (Path(wt).name + '.tmp')"), body.find("['git', 'worktree', 'remove'")
    return 0 < j < k, (j, k)


CHECKS = [('T1', 'own TMPDIR per scratch worktree', t1), ('T2', 'distinct per tree, inherited elsewhere', t2),
          ('T3', 'fixed temp names do not collide across parallel trees', t3), ('T4', 'cleanup', t4)]
MUTANTS = [
    ("                         text=True, errors='replace', start_new_session=True, env=tree_env(cwd))",
     "                         text=True, errors='replace', start_new_session=True)", 'T1/T2/T3: the env is not passed'),
    ("    tmp = Path(cwd).parent / (Path(cwd).name + '.tmp')", "    tmp = Path(tempfile.gettempdir()) / 'gomut.tmp'",
     'T1/T2/T3: one shared TMPDIR for every tree'),
    ("    if not cwd or not Path(cwd).name.startswith('scratch-tree'):", "    if not cwd:",
     'T2: a non-scratch cwd gets a TMPDIR'),
    ("    return dict(os.environ, TMPDIR=str(tmp), GOTMPDIR=str(tmp))", "    return dict(os.environ, TMPDIR=str(tmp))",
     'T1: GOTMPDIR not set'),
    ("    shutil.rmtree(Path(wt).parent / (Path(wt).name + '.tmp'), ignore_errors=True)   # R36 B428: its own TMPDIR\n", "",
     'T4: the tree TMPDIR is left behind'),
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
    print(f'r36 gomut tmpdir KATs: {sum(st == "ok" for _, _, st, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
