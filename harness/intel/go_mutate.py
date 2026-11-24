#!/usr/bin/env python3
"""go_mutate.py — mutation coverage of the locally changed Go code.

For each entry of go_mutations.json: apply the source edit (which undoes a fix or weakens a rule), run the one test
that guards it, and restore the file byte-for-byte whatever happens. A mutation that leaves its test green is
MISSED: that fix is not really tested. A mutation whose `find` text is gone is STALE: the spec no longer matches the
code and must be updated, never skipped silently. r29 (B168): so is a mutation whose test name the package no longer
defines (`go test -list .` before the run); it used to pass over '[no tests to run]' and read MISSED.

The restore-check after the mutations runs only the mutation tests of each package (r19), so an upstream test that
is red on the pristine base cannot break it. That made those failures invisible. --baseline REV (R20) adds a separate
comparison: every mutation package's FULL test run on this tree vs on REV (a detached worktree). A test that fails
on both is UPSTREAM and is recorded, not ignored. A test that fails only on this tree is OURS and fails the run (exit 7).

R22 (harness): two ways a mutation run hid a failure.
  * A mutation whose edited source does not COMPILE made `go test` fail with '[build failed]' and was counted CAUGHT:
    the test never ran, so the fix it claims to guard was never exercised. It is now INVALID (a spec bug, counted
    as a problem like STALE), never CAUGHT.
  * The source was restored in a `finally`, which a SIGKILL, a power cut or an OOM kill skips: the tree was left
    MUTATED (a weakened guard) and the next build shipped it. Before each edit the original bytes and their path go to
    a journal next to the spec (.go_mutate.journal + .go_mutate.orig, fsynced); the restore removes it, and every
    start restores a journal a dead run left behind before anything else.

r24 (B21): harness/loop/KNOWN_TEST_FAILURES.json lists the tests known to fail for reasons this tree did not introduce,
with evidence. The --baseline comparison still decides per run; the list adds two honest labels: an upstream failure
nobody listed is named ('upstream_unlisted'), and an OURS failure of a listed FLAKY test is re-run -count=3 here and
moves to 'known_flaky' only when at least FLAKY_MIN_PASS of FLAKY_RERUNS re-runs pass with no data race; otherwise it
stays OURS (NEWFAIL). Before r24 a load flake of Test_R22_MultiPayload_Distinct_Blinders (1 of 8 on 2026-11-02) failed
the whole S3b as if the change broke it.

R34 (INF-H10, GT-B108, corrected by GT-B120): a mutation never edits the work tree. Each runs in place in one of --jobs
scratch git worktrees (default 4) of HEAD plus the work tree's changed and untracked files, made under a temp dir and
removed after the run, so a concurrent reader (a build, the autosync hook, another agent) never sees weakened source and
a killed run leaves nothing in the tree (the journal is kept only to restore a run of an older version). GT-B108 first
used `go test -overlay`; an overlay reaches only the compiler, so tests that read files from disk (source scans, repo
globs, a .swift kernel) passed under 111 mutations. Every result records its seconds ('secs').

  python3 harness/intel/go_mutate.py [--json out.json] [--only id-prefix] [--baseline REV] [--jobs N]
  exit 0 all caught · 7 any missed, stale, invalid, broken or a new package-test failure
"""
import argparse, hashlib, json, os, re, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
JOURNAL = HERE / '.go_mutate.journal'
ORIG = HERE / '.go_mutate.orig'
BUILD_FAILED = re.compile(r'\[(build|setup) failed\]|^# \S+\n.*\.go:\d+:\d+: ', re.M)


def scratch_tree(tmpdir, runner=subprocess.run, root=None, name='scratch-tree-0'):
    """r34 close (GT-B120): a detached git worktree of HEAD under tmpdir whose changed and untracked files are copied from
    the work tree, so it holds exactly the files the pipeline tests; the work tree is only read. Returns its path."""
    import shutil
    root = Path(root or ROOT)
    wt = Path(tmpdir) / name
    r = runner(['git', 'worktree', 'add', '--detach', str(wt), 'HEAD'], cwd=root, capture_output=True, text=True,
               errors='replace', timeout=900)
    if r.returncode != 0:
        raise RuntimeError(f'git worktree add failed: {(r.stdout + r.stderr).strip()[-300:]}')
    st = runner(['git', 'status', '--porcelain', '--untracked-files=all', '-z'], cwd=root, capture_output=True, text=True,
                errors='replace', timeout=300).stdout
    for ent in [e for e in st.split('\0') if e]:
        rel = ent[3:]
        src, dst = root / rel, wt / rel
        if src.is_file():
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
        elif not src.exists() and dst.exists():
            dst.unlink()
    return wt


def drop_scratch_tree(wt, runner=subprocess.run, root=None):
    runner(['git', 'worktree', 'remove', '--force', str(wt)], cwd=Path(root or ROOT), capture_output=True, text=True,
           errors='replace', timeout=300)


def run_mutation(m, text, known, wt, runner=subprocess.run, clock=None):
    """R34 (INF-H10 GT-B108, corrected by GT-B120): one mutation written into the scratch worktree `wt` (never the work
    tree), tested there, and restored. A worktree holds one mutation at a time. GT-B108 first used `go test -overlay`,
    which changes only what the compiler builds: the pre-run after pipeline run 5k read 104, then 7, mutations MISSED
    whose tests read files from disk (os.ReadFile of the target, filepath.Glob / WalkDir over the repo, a .swift kernel),
    all CAUGHT in place on 2026-11-19. Every go test read decodes with errors='replace' (GT-B119, run 5k: byte 0x9e)."""
    import time as _t
    clock = clock or _t.monotonic
    t0 = clock()
    target = Path(wt) / m['file']
    orig = target.read_bytes()
    race = ['-race'] if m.get('race') else []
    try:
        target.write_text(text.replace(m['find'], m['replace'], 1))
        r = runner(['go', 'test', m['pkg'], '-run', f"^{m['test']}$", '-count=1', '-timeout', '120s'] + race,
                   cwd=str(wt), capture_output=True, text=True, errors='replace', timeout=900)
        out = r.stdout + r.stderr
        result = mutation_result(r.returncode, out)
        why = out.strip().splitlines()[-1:] if out.strip() else ''
        if result == 'CAUGHT' and m['test'] in (known.get('flaky', {}).get(m['pkg']) or set()):
            rr = runner(['go', 'test', m['pkg'], '-run', f"^{m['test']}$", f'-count={FLAKY_RERUNS}', '-timeout', '360s', '-json']
                        + race, cwd=str(wt), capture_output=True, text=True, errors='replace', timeout=1800)
            result, why = flaky_target_result(rerun_counts(rr.stdout + rr.stderr)[0].get(m['test']), m['test'])
    except subprocess.TimeoutExpired:
        result, why = 'CAUGHT', 'the test hung under the mutation (a hang is a failure)'
    finally:
        target.write_bytes(orig)
    return {**m, 'result': result, 'why': why, 'secs': round(clock() - t0, 2)}


def run_all(todo, known, trees, runner=subprocess.run):
    """R34 (GT-B120): every (mutation, text) of `todo`, len(trees) at a time, each in a worktree no other mutation
    holds meanwhile; result rows in `todo` order."""
    import queue
    from concurrent.futures import ThreadPoolExecutor
    free = queue.Queue()
    for t in trees:
        free.put(t)

    def one(mt):
        wt = free.get()
        try:
            return run_mutation(mt[0], mt[1], known, wt, runner=runner)
        finally:
            free.put(wt)
    with ThreadPoolExecutor(max(1, len(trees))) as pool:
        return list(pool.map(one, todo))


def mutation_result(rc, text):
    """CAUGHT / MISSED / INVALID from one mutated test run. Pure. A run whose package did not build never ran the
    test: INVALID, not CAUGHT (R22)."""
    if rc == 0:
        return 'MISSED'
    if BUILD_FAILED.search(text or ''):
        return 'INVALID'
    return 'CAUGHT'


TEST_NAME_RX = re.compile(r'(Test|Fuzz|Example|Benchmark)\w*')


def listed_tests(text):
    """r29 (B168): the names `go test -list .` printed, one per line (the trailing 'ok <pkg>' line is not a name). Pure."""
    return {l.strip() for l in (text or '').splitlines() if TEST_NAME_RX.fullmatch(l.strip())}


def missing_tests(test, listed):
    """r29 (B168): the names of a mutation's `test` (an exact name or an a|b alternation) that the package does not
    define, [] when `listed` is None (the list could not be read: never STALE on a guess). A mutation whose test is
    gone runs `go test -run ^X$` over no test, which passes with '[no tests to run]' and was counted MISSED. Pure."""
    if listed is None:
        return []
    return [n for n in str(test).split('|') if n and n not in listed]


def _fsync_write(path, data):
    with open(path, 'wb') as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def journal_begin(path, orig, journal=None, origf=None):
    """record the file about to be mutated and its exact bytes, durably, BEFORE the edit"""
    journal, origf = journal or JOURNAL, origf or ORIG
    _fsync_write(origf, orig)
    _fsync_write(journal, json.dumps({'file': str(path), 'sha256': hashlib.sha256(orig).hexdigest()}).encode())


def journal_end(journal=None, origf=None):
    for p in (journal or JOURNAL, origf or ORIG):
        try:
            os.unlink(p)
        except FileNotFoundError:
            pass


def journal_recover(journal=None, origf=None):
    """a journal left by a killed run: put the original bytes back (verified by hash). Returns the restored path, or
    None. A journal whose saved bytes do not match its hash is an error: the tree must be checked by hand."""
    journal, origf = Path(journal or JOURNAL), Path(origf or ORIG)
    if not journal.exists():
        return None
    j = json.loads(journal.read_text())
    data = origf.read_bytes()
    if hashlib.sha256(data).hexdigest() != j['sha256']:
        raise RuntimeError(f"go_mutate journal for {j['file']}: saved bytes do not match their hash; restore by hand (git)")
    _fsync_write(j['file'], data)
    journal_end(journal, origf)
    return j['file']


def failed_tests(go_test_json):
    """names of the tests that FAILED in `go test -json` output (top-level tests only; a subtest's failure also
    fails its parent). A package that does not build is reported as '<build>'."""
    out = set()
    for l in go_test_json.splitlines():
        try:
            e = json.loads(l)
        except ValueError:
            if re.match(r'^(FAIL\s+\S+\s+\[(build|setup) failed\]|# )', l):
                out.add('<build>')
            continue
        if e.get('Action') == 'fail':
            t = e.get('Test')
            if t is None:
                continue
            out.add(t.split('/')[0])
        elif e.get('Action') == 'output' and '[build failed]' in str(e.get('Output', '')):
            out.add('<build>')
    return out


def compare_failures(tree, base):
    """{pkg: set(failing tests)} on this tree and on the base -> {'ours': {...}, 'upstream': {...}} per package.
    Pure, so a KAT can feed it sets. A package missing on the base (new package) has no upstream failures."""
    res = {}
    for pkg in sorted(tree):
        b = base.get(pkg, set())
        res[pkg] = {'ours': sorted(tree[pkg] - b), 'upstream': sorted(tree[pkg] & b),
                    'fixed_here': sorted(b - tree[pkg])}
    return res


KNOWN = ROOT / 'harness/loop/KNOWN_TEST_FAILURES.json'
KNOWN_CLASSES = ('upstream-red', 'flaky')
FLAKY_RERUNS, FLAKY_MIN_PASS = 3, 2       # r24: a listed flaky test must pass at least 2 of 3 re-runs


def load_known(path=None):
    """{class: {pkg: set(tests)}} from KNOWN_TEST_FAILURES.json; empty when it is missing or unreadable (then nothing
    is relabelled: the pre-r24 behaviour)"""
    out = {c: {} for c in KNOWN_CLASSES}
    try:
        d = json.loads(Path(path or KNOWN).read_text())
    except (OSError, ValueError):
        return out
    for e in d.get('tests') or []:
        if isinstance(e, dict) and e.get('class') in KNOWN_CLASSES and e.get('pkg') and e.get('test'):
            out[e['class']].setdefault(e['pkg'], set()).add(e['test'])
    return out


def rerun_counts(go_test_json):
    """{test: {'pass': n, 'fail': n}} of top-level tests in `go test -count=N -json` output, and whether a data race
    was reported anywhere in it. Pure."""
    res, race = {}, False
    for l in go_test_json.splitlines():
        try:
            e = json.loads(l)
        except ValueError:
            race |= 'WARNING: DATA RACE' in l
            continue
        race |= 'WARNING: DATA RACE' in str(e.get('Output', ''))
        t = e.get('Test')
        if t and '/' not in t and e.get('Action') in ('pass', 'fail'):
            r = res.setdefault(t, {'pass': 0, 'fail': 0})
            r[e['Action']] += 1
    return res, race


def flaky_verdict(counts, race):
    """r24: a listed flaky test's re-runs -> 'known_flaky' (>= FLAKY_MIN_PASS passes, no race) or 'ours'. Pure."""
    return 'known_flaky' if not race and (counts or {}).get('pass', 0) >= FLAKY_MIN_PASS else 'ours'


def relabel(cmp_, known, rerun):
    """r24: compare_failures' result with the known list applied. `rerun(pkg, tests)` -> (counts, race) re-runs the
    listed-flaky OURS tests of one package -count=FLAKY_RERUNS. Adds per package 'known_flaky' {test: counts} and
    'upstream_unlisted'; a listed-flaky test whose re-runs do not clear it stays in 'ours'. Pure given `rerun`."""
    for pkg, c in cmp_.items():
        fl = sorted(set(c['ours']) & (known.get('flaky', {}).get(pkg) or set()))
        c['known_flaky'] = {}
        if fl:
            counts, race = rerun(pkg, fl)
            for tname in fl:
                if flaky_verdict(counts.get(tname), race) == 'known_flaky':
                    c['known_flaky'][tname] = counts.get(tname)
            c['ours'] = [x for x in c['ours'] if x not in c['known_flaky']]
        c['upstream_unlisted'] = sorted(set(c['upstream']) - (known.get('upstream-red', {}).get(pkg) or set()))
    return cmp_


def flaky_target_result(counts, test):
    """r25 (B49): the verdict of a mutation whose guarding test is listed flaky, from its -count=FLAKY_RERUNS re-runs
    UNDER the mutation: CAUGHT only when at least FLAKY_MIN_PASS of them fail (the mirror of the flaky rule: a listed
    flaky test passes 2 of 3 to be excused, a mutant must fail 2 of 3 to count as caught); otherwise MISSED, because
    the first red run may have been the flake. Pure."""
    c = counts or {}
    if c.get('fail', 0) >= FLAKY_MIN_PASS:
        return 'CAUGHT', f"{test} is listed flaky: the mutant failed {c.get('fail', 0)}/{FLAKY_RERUNS} re-runs"
    return 'MISSED', (f"{test} is listed flaky: the mutant failed only {c.get('fail', 0)}/{FLAKY_RERUNS} re-runs, so the "
                      'first failure may have been the flake (harness/loop/KNOWN_TEST_FAILURES.json)')


def rerun_here(pkg, tests, cwd=ROOT, timeout=1800):
    r = subprocess.run(['go', 'test', pkg, '-run', '^(' + '|'.join(tests) + ')$', f'-count={FLAKY_RERUNS}', '-json'],
                       cwd=cwd, capture_output=True, text=True, errors='replace', timeout=timeout)
    return rerun_counts(r.stdout + r.stderr)


def package_result(rc, text):
    """failing tests of one package run; a failing run with no failing test named (timeout panic, TestMain or init
    panic) is '<package>', never OK (r20 merge, HR20-6 review). Pure."""
    if rc == 0:
        return set()
    f = failed_tests(text)
    return f or {'<package>'}


def package_failures(pkgs, cwd, timeout=1800):
    out = {}
    for pkg in pkgs:
        try:
            r = subprocess.run(['go', 'test', pkg, '-count=1', '-json'], cwd=cwd, capture_output=True, text=True, errors='replace',
                               timeout=timeout)
        except subprocess.TimeoutExpired:
            out[pkg] = {'<timeout>'}                       # recorded, not a crash of the whole run
            continue
        out[pkg] = package_result(r.returncode, r.stdout + r.stderr)
    return out


def baseline_compare(pkgs, rev):
    wt = Path(tempfile.mkdtemp(prefix='gomut-base-'))
    subprocess.run(['git', 'worktree', 'add', '--detach', str(wt), rev], cwd=ROOT, capture_output=True, text=True)
    try:
        if not (wt / 'go.mod').exists():
            return None, f'could not check out {rev}'
        base = package_failures([p for p in pkgs if (wt / p).is_dir()], wt)
        tree = package_failures(pkgs, ROOT)
        return relabel(compare_failures(tree, base), load_known(), rerun_here), None   # r24: B21 known list
    finally:
        subprocess.run(['git', 'worktree', 'remove', '--force', str(wt)], cwd=ROOT, capture_output=True, text=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--json')
    ap.add_argument('--only', help='run only the mutations whose id starts with this prefix')
    ap.add_argument('--baseline', help='also compare each mutation package\'s FULL test run with this git revision')
    ap.add_argument('--jobs', type=int, default=4, help='R34 INF-H10: mutations run at a time (each in its own scratch worktree, GT-B120)')
    a = ap.parse_args()
    restored = journal_recover()
    if restored:
        print(f'  RESTORED {restored}: a previous run was killed while it was mutated (journal)')
    spec = json.loads((HERE / 'go_mutations.json').read_text())
    known = load_known()                                  # r25 (B49): mutations that target a listed-flaky test
    if a.only:
        spec['mutations'] = [m for m in spec['mutations'] if m['id'].startswith(a.only)]
    res, todo = [], []
    lists = {}                                            # r29 (B168): (pkg, race) -> the package's test names
    for m in spec['mutations']:
        p = ROOT / m['file']
        orig = p.read_bytes()
        text = orig.decode()
        if text.count(m['find']) != 1:
            res.append({**m, 'result': 'STALE', 'why': f"find text occurs {text.count(m['find'])} time(s)"})
            continue
        key = (m['pkg'], bool(m.get('race')))
        if key not in lists:
            lr = subprocess.run(['go', 'test', m['pkg'], '-list', '.'] + (['-race'] if m.get('race') else []), cwd=ROOT,
                                capture_output=True, text=True, errors='replace', timeout=900)
            lists[key] = listed_tests(lr.stdout) if lr.returncode == 0 else None
        gone = missing_tests(m['test'], lists[key])
        if gone:
            res.append({**m, 'result': 'STALE', 'why': f"test {gone} is not in `go test {m['pkg']} -list .` (renamed or removed)"})
            continue
        todo.append((m, text))
    # R34 (INF-H10 GT-B108, GT-B120): the mutations, --jobs at a time, each in place in its own scratch worktree of HEAD
    # plus the work tree's changes (the work tree is only read; an overlay missed tests that read files from disk)
    with tempfile.TemporaryDirectory(prefix='go-mutate-') as tmpdir:
        trees = []
        try:
            for i in range(max(1, a.jobs)):
                trees.append(scratch_tree(tmpdir, name=f'scratch-tree-{i}'))
            res += run_all(todo, known, trees)
        finally:
            for wt in trees:
                drop_scratch_tree(wt)
    print(f'  mutations: {len(todo)} in {len(trees)} scratch worktrees')
    # the tree must build and pass the mutation tests, or the run itself is invalid
    # r19: run the mutation tests of each package, not the whole package: walletapi and walletapi/xswd carry upstream
    # tests that fail on the pristine base too (Test_Creation_TX, TestXSWDServer, ...), which made this check BROKEN
    # for reasons no mutation touches.
    for pkg in sorted({m['pkg'] for m in spec['mutations']}):
        tests = sorted({m['test'] for m in spec['mutations'] if m['pkg'] == pkg})
        r = subprocess.run(['go', 'test', pkg, '-run', '^(' + '|'.join(tests) + ')$', '-count=1'], cwd=ROOT,
                           capture_output=True, text=True, errors='replace', timeout=1500)
        res.append({'id': f'restore-check {pkg}', 'result': 'OK' if r.returncode == 0 else 'BROKEN',
                    'why': (r.stdout + r.stderr).strip().splitlines()[-1:]})
    upstream, known_flaky = {}, {}
    if a.baseline:
        cmp_, err = baseline_compare(sorted({m['pkg'] for m in spec['mutations']}), a.baseline)
        if err:
            res.append({'id': f'baseline {a.baseline}', 'result': 'BROKEN', 'why': err})
        for pkg, c in (cmp_ or {}).items():
            if c['upstream']:
                upstream[pkg] = c['upstream']
            if c.get('known_flaky'):
                known_flaky[pkg] = c['known_flaky']
            res.append({'id': f'baseline {pkg}', 'result': 'NEWFAIL' if c['ours'] else 'OK',
                        'why': (f"fails only here: {c['ours']}; " if c['ours'] else '')
                               + f"upstream (also red on {a.baseline}): {c['upstream']}"
                               + (f"; known flaky (re-run x{FLAKY_RERUNS}, harness/loop/KNOWN_TEST_FAILURES.json): {c['known_flaky']}"
                                  if c.get('known_flaky') else '')
                               + (f"; upstream NOT in the known list: {c['upstream_unlisted']}" if c.get('upstream_unlisted') else '')})
    bad = [x for x in res if x['result'] in ('MISSED', 'STALE', 'INVALID', 'BROKEN', 'NEWFAIL')]
    for x in res:
        print(f"  {x['result']:7s} {x['id']:28s} {x.get('test', '')}")
    caught = sum(1 for x in res if x['result'] == 'CAUGHT')
    print(f"go mutations: {caught}/{len(spec['mutations'])} caught" + (f" · PROBLEMS {[x['id'] for x in bad]}" if bad else '')
          + (f" · upstream failures recorded {sum(len(v) for v in upstream.values())}" if a.baseline else '')
          + (f" · known flaky re-run clean {sum(len(v) for v in known_flaky.values())}" if known_flaky else ''))
    if a.json:
        Path(a.json).write_text(json.dumps({'caught': caught, 'total': len(spec['mutations']), 'results': res,
                                            'baseline': a.baseline, 'upstream_failures': upstream,
                                            'known_flaky': known_flaky}, indent=1))
    return 0 if not bad else 7


if __name__ == '__main__':
    sys.exit(main())
