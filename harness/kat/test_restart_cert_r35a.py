#!/usr/bin/env python3
"""test_restart_cert_r35a.py — KAT: R35 B379 (finding HK-01). harness/kit/restart_cert.py F1 refuses a run unless every
code stage of the full pipeline PASSED (race, build, shadow and install included) and no code stage FAILed; F5 counts
untracked (non-ignored) files as dirty (harness/pipeline/fix_build_verify.run_head writes dirty_scope).

The fixtures are the stage/status sequences of real pipeline records (harness/loop/runs, a head and a clean BEGIN
injected): 20261109T071234 and 20261113T163055 FAIL race after kats + mutate PASS, 20261103T165745 FAILs shadow,
20261028T165818 FAILs install, 20261123T115502 passes every code stage and FAILs only 'project'.

  K1  the real race-FAIL / shadow-FAIL / install-FAIL shapes (each with done END ok false) -> none
  K2  each of the 10 FULL stages absent from an otherwise complete run -> none (no PASS for <stage>)
  K3  a FAIL in a stage outside FULL_STAGES (minerbench) and a FAIL beside a PASS (race retry) -> none
  K4  a SKIP in a FULL stage (install SKIP of --no-install; a shadow SKIP beside a PASS) -> none
  K5  'flaky' with its own SKIP certifies; 'flaky' absent -> none
  K6  the real 20261123T115502 shape (only 'project' FAILs, after install) certifies; main --json reports run_ok false
  K7  F5: dirty false without dirty_scope (pre-R35 tracked-only writer) -> none; no dirty key -> none; dirty false with
      dirty_scope 'tracked+untracked' certifies
  K8  fix_build_verify.run_head in a temp git repo: clean -> dirty false; an untracked file -> dirty true; an ignored
      file only -> dirty false; a tracked change -> dirty true; dirty_scope == restart_cert.DIRTY_SCOPE
Planted defects (each must fail a KAT): each of the 10 FULL stages dropped from FULL_STAGES; the any-stage FAIL check
dropped; POST_STAGES exemption dropped; the SKIP check dropped; flaky requirement dropped; flaky SKIP refused; F5
tracked-only accepted; F5 absent accepted; run_ok reported as true; run_head back to --untracked-files=no; run_head
without dirty_scope.
  python3 -I harness/kat/test_restart_cert_r35a.py      exit 0 all pass and all caught · 1 otherwise
"""
import ast, contextlib, importlib.util, io, json, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/kit/restart_cert.py'
FBV = ROOT / 'harness/pipeline/fix_build_verify.py'


def load(src=None):
    spec = importlib.util.spec_from_file_location('restart_cert_kat35', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def load_run_head(src=None):
    """RUN_DIRTY_SCOPE + run_head() only, cut out of fix_build_verify.py by ast (the module itself starts a pipeline)."""
    src = src if src is not None else FBV.read_text()
    tree = ast.parse(src)
    parts = []
    for n in tree.body:
        if isinstance(n, ast.FunctionDef) and n.name == 'run_head':
            parts.append(ast.get_source_segment(src, n))
        elif isinstance(n, ast.Assign) and any(getattr(t, 'id', '') == 'RUN_DIRTY_SCOPE' for t in n.targets):
            parts.append(ast.get_source_segment(src, n))
    ns = {'subprocess': subprocess, 'ROOT': ROOT}
    exec('\n\n'.join(parts), ns)
    return ns


C, H = 'c' * 40, 'a' * 40
SCOPE = 'tracked+untracked'


def contains(c, h):
    return h == H and c in (C, H)


def rec(seq, ok=False, begin=None):
    """events of one run: BEGIN (head H, clean, scoped), the (stage, status) sequence, done END ok."""
    b = {'stage': 'run', 'status': 'BEGIN', 'round': 'r35', 'head': H, 'dirty': False, 'dirty_scope': SCOPE}
    if begin is not None:
        b = begin
    return [b] + [{'stage': s, 'status': st} for s, st in seq] + [{'stage': 'done', 'status': 'END', 'ok': ok}]


P = 'PASS'
CODE = [('pages', P), ('guard', P), ('format', P), ('flaky', P), ('test', P), ('soundness', P), ('kats', P),
        ('mutate', P), ('race', P), ('build', P), ('shadow', P), ('install', P)]
# real shapes (stage/status order as recorded)
RACE_1109 = [('guard', P), ('format', P), ('flaky', P), ('test', P), ('soundness', P), ('kats', P), ('mutate', P), ('race', 'FAIL')]
RACE_1113 = [('pages', P)] + RACE_1109
SHADOW_1103 = RACE_1109[:-1] + [('race', P), ('build', P), ('shadow', 'FAIL')]
INSTALL_1028 = RACE_1109[:-1] + [('race', P), ('build', P), ('minerbench', P), ('shadow', P), ('install', 'FAIL')]
PROJECT_1123 = CODE + [('project', 'FAIL')]


ALL_FULL = ('guard', 'format', 'test', 'soundness', 'kats', 'mutate', 'race', 'build', 'shadow', 'install')


def without(stage):
    return [x for x in CODE if x[0] != stage]


def one(m, ev):
    """(name, [why]) of a one-run certify; [why] is [''] when nothing was rejected (a mutant certified it)."""
    n, rej = m.certify({'pipeline_20261125T010000': ev}, C, contains=contains)
    return n, [w for _, w in rej] or ['']


def kats(m, rh):
    out = []
    res = [one(m, rec(s)) for s in (RACE_1109, RACE_1113, SHADOW_1103, INSTALL_1028)]
    out.append(('K1', all(n is None for n, _ in res) and all('not full' in r[0] for _, r in res),
                [r[0][:60] for _, r in res]))
    res = {s: one(m, rec(without(s), ok=True)) for s in ALL_FULL}   # every FULL stage pinned (verifier r35)
    out.append(('K2', all(n is None and s in r[0] for s, (n, r) in res.items()), {s: r[0][:50] for s, (_, r) in res.items()}))
    n1, r1 = one(m, rec(CODE + [('minerbench', 'FAIL')]))
    n2, r2 = one(m, rec(CODE + [('race', 'FAIL')]))
    out.append(('K3', n1 is None and n2 is None and 'minerbench' in r1[0] and 'race' in r2[0], (r1[:1], r2[:1])))
    n1, r1 = one(m, rec(without('install') + [('install', 'SKIP')]))
    n2, r2 = one(m, rec(CODE + [('shadow', 'SKIP')]))
    out.append(('K4', n1 is None and n2 is None and 'SKIP' in r2[0], (r1[:1], r2[:1])))
    n1, _ = one(m, rec(without('flaky') + [('flaky', 'SKIP')], ok=True))
    n2, r2 = one(m, rec(without('flaky'), ok=True))
    out.append(('K5', n1 is not None and n2 is None and 'flaky' in r2[0], (n1, r2[:1])))
    n, _ = one(m, rec(PROJECT_1123))
    head = subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=ROOT, capture_output=True, text=True, timeout=60).stdout.strip()
    with tempfile.TemporaryDirectory() as td:
        ev = rec(PROJECT_1123)
        ev[0]['head'] = head
        (Path(td) / 'pipeline_20261125T010000.jsonl').write_text('\n'.join(json.dumps(e) for e in ev) + '\n')
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = m.main(['--commit', 'HEAD', '--runs', td, '--json'])
        try:
            js = json.loads(buf.getvalue())
        except ValueError:
            js = {}
    out.append(('K6', n is not None and rc == 0 and js.get('certified_by') == 'pipeline_20261125T010000'
                and js.get('run_ok') is False, (n, rc, js.get('run_ok'))))
    nt, rt = one(m, rec(CODE, ok=True, begin={'stage': 'run', 'status': 'BEGIN', 'head': H, 'dirty': False}))
    na, ra = one(m, rec(CODE, ok=True, begin={'stage': 'run', 'status': 'BEGIN', 'head': H}))
    nc, _ = one(m, rec(CODE, ok=True))
    out.append(('K7', nt is None and 'tracked files only' in rt[0] and na is None and 'no dirty flag' in ra[0]
                and nc is not None, (rt[:1], ra[:1], nc)))
    # K8: run_head in a throw-away git repo (never the real tree)
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)

        def git(*a):
            return subprocess.run(['git', '-c', 'user.name=kat', '-c', 'user.email=kat@example.invalid', '-c', 'commit.gpgsign=false', *a],
                                  cwd=d, capture_output=True, text=True, timeout=60)
        git('init', '-q')
        (d / '.gitignore').write_text('runtime/\n')
        (d / 'a.go').write_text('package a\n')
        git('add', '.')
        git('commit', '-q', '-m', 'kat')
        r_clean = rh['run_head'](d)
        (d / 'runtime').mkdir()
        (d / 'runtime' / 'x.json').write_text('{}')
        r_ign = rh['run_head'](d)
        (d / 'b.go').write_text('package a\n')
        r_untr = rh['run_head'](d)
        (d / 'b.go').unlink()
        (d / 'a.go').write_text('package a // changed\n')
        r_trk = rh['run_head'](d)
    out.append(('K8', r_clean.get('dirty') is False and r_ign.get('dirty') is False and r_untr.get('dirty') is True
                and r_trk.get('dirty') is True and r_clean.get('dirty_scope') == m.DIRTY_SCOPE == SCOPE
                and HEXOK(r_clean.get('head')), (r_clean, r_ign.get('dirty'), r_untr.get('dirty'), r_trk.get('dirty'))))
    return out


def HEXOK(h):
    return isinstance(h, str) and len(h) == 40 and all(c in '0123456789abcdef' for c in h)


FS = "FULL_STAGES = ('guard', 'format', 'test', 'soundness', 'kats', 'mutate', 'race', 'build', 'shadow', 'install')\n"
MUTANTS = [   # (file, anchor, replacement, why)
    (SRC, FS, FS.replace("'race', ", ''), 'race dropped from FULL_STAGES'),
    (SRC, FS, FS.replace("'build', ", ''), 'build dropped from FULL_STAGES'),
    (SRC, FS, FS.replace("'shadow', ", ''), 'shadow dropped from FULL_STAGES'),
    (SRC, FS, FS.replace(", 'install'", ''), 'install dropped from FULL_STAGES'),
    (SRC, FS, FS.replace("'guard', ", ''), 'guard dropped from FULL_STAGES'),
    (SRC, FS, FS.replace("'format', ", ''), 'format dropped from FULL_STAGES'),
    (SRC, FS, FS.replace("'test', ", ''), 'test dropped from FULL_STAGES'),
    (SRC, FS, FS.replace("'soundness', ", ''), 'soundness dropped from FULL_STAGES'),
    (SRC, FS, FS.replace("'kats', ", ''), 'kats dropped from FULL_STAGES'),
    (SRC, FS, FS.replace("'mutate', ", ''), 'mutate dropped from FULL_STAGES'),
    (SRC, "    failed = sorted(s for s, v in st.items() if 'FAIL' in v and s not in POST_STAGES)\n",
     "    failed = sorted(s for s in FULL_STAGES if 'FAIL' in st.get(s, set()))\n", 'a FAIL outside FULL_STAGES ignored'),
    (SRC, "    failed = sorted(s for s, v in st.items() if 'FAIL' in v and s not in POST_STAGES)\n",
     "    failed = sorted(s for s, v in st.items() if 'FAIL' in v)\n", 'POST_STAGES exemption dropped'),
    (SRC, "    if missing or failed or skipped:\n", "    if missing or failed:\n", 'a SKIP in a FULL stage ignored'),
    (SRC, "    missing += [s for s in SKIP_OK_STAGES if not st.get(s, set()) & {'PASS', 'SKIP'}]\n", "",
     'flaky requirement dropped'),
    (SRC, "    missing += [s for s in SKIP_OK_STAGES if not st.get(s, set()) & {'PASS', 'SKIP'}]\n",
     "    missing += [s for s in SKIP_OK_STAGES if not st.get(s, set()) & {'PASS'}]\n", 'flaky SKIP refused'),
    (SRC, "            if e['dirty'] is False and e.get('dirty_scope') != DIRTY_SCOPE:\n", "            if False:\n",
     'F5 tracked-only dirty accepted'),
    (SRC, "            if 'dirty' not in e:\n                return 'absent'\n",
     "            if 'dirty' not in e:\n                return False\n", 'F5 absent dirty accepted'),
    (SRC, "    ok = run_ok(runs[name]) if name else None\n", "    ok = True if name else None\n", 'run_ok reported as true'),
    (FBV, "    st = g('status', '--porcelain', '--untracked-files=normal')\n",
     "    st = g('status', '--porcelain', '--untracked-files=no')\n", 'run_head ignores untracked files'),
    (FBV, "'dirty_scope': RUN_DIRTY_SCOPE}", "}", 'run_head without dirty_scope'),
]


def main():
    res = kats(load(), load_run_head())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200] if d is not None else ''}")
    srcs = {SRC: SRC.read_text(), FBV: FBV.read_text()}
    caught = 0
    for f, a, b, why in MUTANTS:
        if srcs[f].count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        mut = srcs[f].replace(a, b)
        try:
            r = kats(load(mut) if f == SRC else load(), load_run_head(mut) if f == FBV else load_run_head())
            dead = not all(ok for _, ok, _ in r)
        except Exception as e:                 # a crash is INVALID, not CAUGHT
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r35a restart_cert KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
