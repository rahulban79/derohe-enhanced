#!/usr/bin/env python3
"""test_regen_close_r34.py — r34 (child rft §7 GT-B52): the round-open step (harness/kit/soundpage.py --open) and the
regen-close check (harness/kit/regenclose.py, pre-commit hook and regen_round page gate). Offline: temp trees and temp git
repositories; the soundness generators are stubbed where they would read the real records (the real-tree opening is
proved by the run in the GT-B52 row: G22 PASS on the opened page).

  RC1 open_page on a forged tree (r33, r34 and r28d pages, current r35): the page is created from the NEWEST earlier
      page (r34), its <title> and the head claim read R35, SOUNDNESS_CLAIMS.json `page` names it, write_gen and
      write_measured are called once each
  RC2 an existing current page is never touched (no write, no generator call); a tree with no earlier page is refused
  RC3 a generator failure undoes the opening: the new page is removed and the claim registry is byte-identical
  RC4 decide(): no record -> pass; a record with a failing check -> refused, naming the check; a record with an unstaged
      derived output -> refused, naming the path; a record with every check passing -> pass
  RC5 the classification: runtime records, pipeline run records, *_LAST.json are records; tools are not; pages, the
      model, the stamp and the claim registry are derived outputs
  RC6 the wiring: regen_round plans `soundpage.py --open` as its last pre step and the `regen close` gate before
      coherence (a bare tree plans neither); fix_build_verify S7 runs `soundpage.py --open` right before `--check-gen`
  RC7 a temp git repository: a staged runtime record with a stale page is REFUSED (exit 3) and the refusal names the
      unstaged page; an untracked derived page (the one soundpage --open creates) is refused and named too (r34
      verifier); a code-only commit passes without running a check; staging the pages and passing checks -> exit 0
  RC8 install_hook writes an executable pre-commit hook once, reports 'already installed' the second time and never
      overwrites a different hook
Planted defects (each must be caught by an assertion; a mutant that crashes the KAT is INVALID, not caught).

  python3 -I harness/kat/test_regen_close_r34.py      exit 0 all pass · 1 a KAT failed or a planted defect survived
"""
import contextlib, importlib.util, io, json, os, subprocess, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = {'sp': ROOT / 'harness/kit/soundpage.py', 'rc': ROOT / 'harness/kit/regenclose.py',
       'rg': ROOT / 'harness/pipeline/regen_round.py', 'fbv': ROOT / 'harness/pipeline/fix_build_verify.py'}


def load(key, text=None):
    spec = importlib.util.spec_from_file_location(f'rc34_{key}_{uuid.uuid4().hex[:6]}', SRC[key])
    m = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = m
    exec(compile(text if text is not None else SRC[key].read_text(), str(SRC[key]), 'exec'), m.__dict__)
    return m


def forge_tree(d, current='r35', pages=('r28d', 'r33', 'r34')):
    r = Path(d)
    (r / 'harness/loop').mkdir(parents=True)
    (r / 'artifacts').mkdir()
    (r / 'harness/round.json').write_text(json.dumps({'current': current, 'rounds': [{'id': current, 'status': 'planned'}]}))
    for p in pages:
        (r / f'artifacts/dero-soundness-{p}.html').write_text(f'<title>DERO Soundness Review {p.upper()}</title>\n<p>body {p}</p>\n')
    (r / 'harness/loop/SOUNDNESS_CLAIMS.json').write_text(json.dumps(
        {'page': f'artifacts/dero-soundness-{pages[-1]}.html' if pages else '', 'claims': [
            {'id': 'head-dero-soundness-review', 'kind': 'scope', 'match': f'DERO Soundness Review {(pages[-1] if pages else "").upper()}', 'exact': True},
            {'id': 'other', 'match': 'x'}]}, indent=1) + '\n')
    return r


def stub(m, fail=False):
    calls = []

    def wg(root, check=False, retire=()):
        calls.append('gen')
        if fail:
            raise OSError('planted generator failure')
        return True, ''

    def wm(root, check=False):
        calls.append('measured')
        return True, ''
    m.write_gen, m.write_measured = wg, wm
    return calls


def rc1(M):
    sp = M['sp']
    with tempfile.TemporaryDirectory() as d:
        r = forge_tree(d)
        calls = stub(sp)
        made, rel, src = sp.open_page(r)
        page = (r / 'artifacts/dero-soundness-r35.html').read_text()
        reg = json.loads((r / 'harness/loop/SOUNDNESS_CLAIMS.json').read_text())
        head = [c for c in reg['claims'] if c['id'] == 'head-dero-soundness-review'][0]['match']
        ok = (made and src == 'dero-soundness-r34.html' and '<title>DERO Soundness Review R35</title>' in page and 'body r34' in page
              and reg['page'] == 'artifacts/dero-soundness-r35.html' and head == 'DERO Soundness Review R35' and calls == ['gen', 'measured'])
        return ok, f'made {made} from {src}, head {head!r}, calls {calls}'


def rc2(M):
    sp = M['sp']
    with tempfile.TemporaryDirectory() as d:
        r = forge_tree(d, current='r34')
        before = {p.name: p.read_text() for p in (r / 'artifacts').iterdir()}
        cl = (r / 'harness/loop/SOUNDNESS_CLAIMS.json').read_text()
        calls = stub(sp)
        made, _, _ = sp.open_page(r)
        same = before == {p.name: p.read_text() for p in (r / 'artifacts').iterdir()} and cl == (r / 'harness/loop/SOUNDNESS_CLAIMS.json').read_text()
    with tempfile.TemporaryDirectory() as d:
        r = forge_tree(d, current='r35', pages=('r36',))
        stub(sp)
        try:
            sp.open_page(r)
            refused = False
        except ValueError:
            refused = True
    return (not made and same and not calls and refused), f'made {made}, untouched {same}, calls {calls}, no-earlier refused {refused}'


def rc3(M):
    sp = M['sp']
    with tempfile.TemporaryDirectory() as d:
        r = forge_tree(d)
        cl = (r / 'harness/loop/SOUNDNESS_CLAIMS.json').read_text()
        stub(sp, fail=True)
        try:
            sp.open_page(r)
            raised = False
        except ValueError:
            raised = True
        gone = not (r / 'artifacts/dero-soundness-r35.html').exists()
        same = cl == (r / 'harness/loop/SOUNDNESS_CLAIMS.json').read_text()
    return raised and gone and same, f'raised {raised}, page removed {gone}, claims restored {same}'


def rc4(M):
    rc = M['rc']
    good = [('coherence', 0, (0,), ''), ('game-theory page', 0, (0,), '')]
    bad = [('coherence', 4, (0,), 'DRIFT'), ('game-theory page', 0, (0,), '')]
    a = rc.decide([], ['artifacts/x.html'], bad)
    b = rc.decide(['harness/runtime/a.json'], [], bad)
    c = rc.decide(['harness/runtime/a.json'], ['artifacts/dero-src-arch.html'], good)
    e = rc.decide(['harness/runtime/a.json'], [], good)
    ok = (a == (True, []) and not b[0] and any(w.startswith('coherence: rc 4') for w in b[1])
          and not c[0] and any('artifacts/dero-src-arch.html' in w for w in c[1]) and e == (True, []))
    return ok, f'none {a[0]}, failing {b}, unstaged {c[0]}, clean {e[0]}'


def rc5(M):
    rc = M['rc']
    recs = ['harness/runtime/area_intel.json', 'harness/loop/runs/pipeline_20261119T093319.jsonl', 'harness/loop/PIPELINE_LAST.json',
            'harness/runtime/consensus_series.jsonl']
    nonrecs = ['harness/kit/regenclose.py', 'artifacts/dero-src-arch.html', 'harness/loop/STEP_BUDGETS.json']
    der = ['artifacts/dero-soundness-r34.html', 'harness/model/verified.json', 'harness/stamp.json', 'harness/loop/SOUNDNESS_CLAIMS.json']
    ok = all(rc.is_record(p) for p in recs) and not any(rc.is_record(p) for p in nonrecs) and all(rc.is_derived(p) for p in der) \
        and not rc.is_derived('harness/runtime/area_intel.json')
    return ok, 'records / derived classified'


def rc6(M):
    rg = M['rg']
    bad = []
    with tempfile.TemporaryDirectory() as d:
        r = Path(d)
        for f in ('harness/kit/soundpage.py', 'harness/kit/regenclose.py'):
            (r / f).parent.mkdir(parents=True, exist_ok=True)
            (r / f).write_text('')
        pre = [' '.join(x) for x in rg.pre_steps(r)]
        if pre[-1:] != ['harness/kit/soundpage.py --open']:
            bad.append(f'pre {pre}')
        names = [g[0] for g in rg.gate_plan(r, r / 'nopubscrub.py', r / 'out')]
        if 'regen close' not in names or names.index('regen close') > names.index('coherence'):
            bad.append(f'gates {names}')
        argv = [g[1] for g in rg.gate_plan(r, r / 'nopubscrub.py', r / 'out') if g[0] == 'regen close']
        if not argv or '--worktree' not in argv[0]:
            bad.append(f'gate argv {argv}')
        b = r / 'bare'
        b.mkdir()
        if any('soundpage.py' in ' '.join(x) for x in rg.pre_steps(b)) or 'regen close' in [g[0] for g in rg.gate_plan(b, b / 'x', b / 'o')]:
            bad.append('a bare tree plans the round-open step or the gate')
    src = M['fbv_text']
    i_open, i_gen = src.find("'harness/kit/soundpage.py', '--open']"), src.find("'harness/kit/soundpage.py', '--check-gen']]")
    if i_open < 0 or i_gen < 0 or not 0 < i_gen - i_open < 200:
        bad.append('fix_build_verify S7 does not run --open right before --check-gen')
    return not bad, '; '.join(bad) or 'pre step, gate before coherence, S7 open step'


def _git(r, *a):
    subprocess.run(['git', '-c', 'user.name=k', '-c', 'user.email=k@l', *a], cwd=r, check=True, capture_output=True, timeout=60)


def rc7(M):
    rc = M['rc']
    with tempfile.TemporaryDirectory() as d:
        r = Path(d)
        _git(r, 'init', '-q')
        for f, t in (('harness/runtime/a.json', '{}'), ('artifacts/p.html', 'old'), ('harness/kit/t.py', 'x=1')):
            (r / f).parent.mkdir(parents=True, exist_ok=True)
            (r / f).write_text(t)
        _git(r, 'add', '-A')
        _git(r, 'commit', '-qm', 'base')
        ran = []
        verdict = {'rc': 4}
        rc.ROOT = r
        rc.run_checks = lambda root, run=None: (ran.append(1), [('coherence', verdict['rc'], (0,), 'DRIFT' if verdict['rc'] else '')])[1]
        out = io.StringIO()
        (r / 'harness/kit/t.py').write_text('x=2')
        _git(r, 'add', 'harness/kit/t.py')
        with contextlib.redirect_stdout(out):
            code_only = rc.main(['--staged'])
        no_check = not ran
        (r / 'harness/runtime/a.json').write_text('{"n": 1}')
        (r / 'artifacts/p.html').write_text('new')
        _git(r, 'add', 'harness/runtime/a.json')
        out2 = io.StringIO()
        with contextlib.redirect_stdout(out2):
            refused = rc.main(['--staged'])
        names_page = 'artifacts/p.html' in out2.getvalue() and 'coherence: rc 4' in out2.getvalue()
        _git(r, 'add', 'artifacts/p.html')
        verdict['rc'] = 0
        (r / 'artifacts/new-r35.html').write_text('opened')          # r34 verifier: an untracked opened page
        out3 = io.StringIO()
        with contextlib.redirect_stdout(out3):
            untracked = rc.main(['--staged'])
        names_new = 'artifacts/new-r35.html' in out3.getvalue()
        _git(r, 'add', 'artifacts/new-r35.html')
        with contextlib.redirect_stdout(io.StringIO()):
            passed = rc.main(['--staged'])
            wt = rc.changed_paths(r, False)[0]
    ok = (code_only == 0 and no_check and refused == 3 and names_page and untracked == 3 and names_new and passed == 0
          and wt == ['harness/runtime/a.json'])
    return ok, (f'code-only {code_only} (checks run: {not no_check}), stale {refused} names page {names_page}, untracked page '
                f'{untracked} named {names_new}, staged+clean {passed}, worktree {wt}')


def rc8(M):
    rc = M['rc']
    with tempfile.TemporaryDirectory() as d:
        h = Path(d) / 'hooks'
        a = rc.install_hook(Path(d), h)
        mode = os.stat(h / 'pre-commit').st_mode & 0o111
        b = rc.install_hook(Path(d), h)
        (h / 'pre-commit').write_text('#!/bin/sh\necho other\n')
        c = rc.install_hook(Path(d), h)
        kept = (h / 'pre-commit').read_text() == '#!/bin/sh\necho other\n'
    ok = a[0] and mode and not b[0] and b[2] == 'already installed' and not c[0] and kept and 'regenclose.py --staged' in rc.HOOK
    return ok, f'first {a[2]}, second {b[2]}, other {c[2]} kept {kept}'


KATS = [('RC1', rc1), ('RC2', rc2), ('RC3', rc3), ('RC4', rc4), ('RC5', rc5), ('RC6', rc6), ('RC7', rc7), ('RC8', rc8)]


def mods(over=None):
    over = over or {}
    M = {k: load(k, over.get(k)) for k in ('sp', 'rc', 'rg')}
    M['fbv_text'] = over.get('fbv', SRC['fbv'].read_text())
    return M


def run(over=None):
    res = []
    for n, f in KATS:
        M = mods(over)
        with contextlib.redirect_stdout(io.StringIO()):
            ok, det = f(M)
        res.append((n, bool(ok), det))
    return res


MUTANTS = [
    ('sp', "    src = earlier[-1]\n", "    src = earlier[0]\n", 'the round opens from the OLDEST earlier page'),
    ('sp', "        pp.unlink(missing_ok=True)\n        cp.write_text(claims_old)\n", "        pass\n", 'a failed opening is left half-done'),
    ('sp', "    if pp.exists():\n        return False, rel(root), None", "    if False:\n        return False, rel(root), None", 'an existing page is overwritten'),
    ('sp', "    head[0]['match'] = new_t[len('<title>'):-len('</title>')]\n", "", 'the head claim keeps the old round'),
    ('sp', "        write_gen(root)\n        write_measured(root)\n", "        write_gen(root)\n", 'the measured line is not written'),
    ('rc', "    why = [f'{p} is modified or new but not staged", "    why = [] and [f'{p} is modified or new but not staged", 'an unstaged page is ignored'),
    ('rc', "+ _git(['ls-files', '--others', '--exclude-standard'], root)\n               if is_derived(p)]", "\n               if is_derived(p)]",
     'an untracked derived output (a page soundpage --open created) is not seen by the hook'),
    ('rc', "    why += [f'{n}: rc {rc} {tail}'.rstrip() for n, rc, okc, tail in results if rc not in okc]", "    why += []", 'a failing check passes'),
    ('rc', "RECORD_RX = (r'^harness/runtime/', r'^harness/loop/runs/',", "RECORD_RX = (r'^harness/runtime/',", 'pipeline run records are not records'),
    ('rc', "        recs = [p for p in _git(['diff', '--cached', '--name-only', '--diff-filter=ACMR'], root) if is_record(p)]",
     "        recs = [p for p in _git(['diff', '--name-only', '--diff-filter=ACMR'], root) if is_record(p)]", 'the hook reads the work tree, not the index'),
    ('rc', "        return False, hp, 'a different pre-commit hook exists", "        hp.write_text(HOOK)\n        return False, hp, 'a different pre-commit hook exists", 'a different hook is overwritten'),
    ('rg', "        g.append(('regen close', [PY, '-I', REGENCLOSE, '--worktree'], None, {}))\n", "        pass\n", 'regen_round has no regen-close gate'),
    ('rg', "           ([[SOUNDPAGE, '--open']] if", "           ([] if", 'regen_round never opens the round page'),
    ('fbv', "    steps += [[sys.executable, 'harness/kit/soundpage.py', '--open'],\n              [sys.executable, 'harness/kit/soundpage.py', '--check-gen']]",
     "    steps += [[sys.executable, 'harness/kit/soundpage.py', '--check-gen']]", 'S7 has no round-open step'),
]


def main():
    res = run()
    for n, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {n} {d}")
    caught = 0
    for key, a, b, why in MUTANTS:
        text = SRC[key].read_text()
        if text.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({text.count(a)}): {why}')
            continue
        try:
            r = run({key: text.replace(a, b)})
            dead = not all(ok for _, ok, _ in r)
            tag = 'caught  ' if dead else 'SURVIVED'
        except Exception as e:                                   # noqa: BLE001 — a crash proves nothing
            dead, tag = False, f'INVALID ({type(e).__name__})'
        caught += dead
        print(f'  {tag} {why}')
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34 regen-close KATs: {sum(ok for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
