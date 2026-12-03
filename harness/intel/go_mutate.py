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

R35 (B386, B387, B391-B394; code-review candidates CR-1, CR-2, CR-6..CR-9):
  * the work tree's changes are read with the shared kit/gitporcelain parser (one for the harness, also behind
    fix_build_verify.porcelain_paths): a staged rename is two -z fields, and the old one was clipped, so the renamed-away
    file stayed in every scratch worktree (B386, B394).
  * every scratch worktree first runs the mutation tests of each package UNMUTATED (the control). A test that fails
    there fails for a reason the worktree itself causes (a gitignored file it lacks, an absolute path), so a mutation
    guarded by it is INVALID, never CAUGHT, and the worktree's 'control' row is INVALID (B387, the GT-B120 class).
  * no worktree is made when no mutation is left to run, and never more than there are mutations (B391).
  * each go test runs in its own process group, and a timeout kills the WHOLE group: subprocess.run killed only `go`,
    and its test binary kept running in a worktree that went back to the pool (B392).
  * a worktree whose setup fails after `git worktree add` is removed before the error propagates, and a failed
    `git worktree remove` is retried by rmtree + `git worktree prune`; residue is a BROKEN row (B393).

  python3 harness/intel/go_mutate.py [--json out.json] [--only id-prefix] [--baseline REV] [--jobs N]
  exit 0 all caught · 7 any missed, stale, invalid, broken or a new package-test failure
"""
import argparse, hashlib, importlib.util, json, os, re, signal, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
JOURNAL = HERE / '.go_mutate.journal'
ORIG = HERE / '.go_mutate.orig'
BUILD_FAILED = re.compile(r'\[(build|setup) failed\]|^# \S+\n.*\.go:\d+:\d+: ', re.M)


def _porcelain():
    """r35 (B394): kit/gitporcelain.py, the harness's one `git status --porcelain` parser, loaded once."""
    if not hasattr(_porcelain, 'mod'):
        spec = importlib.util.spec_from_file_location(f'gitporcelain_for_gomut_{id(HERE)}', HERE.parent / 'kit/gitporcelain.py')
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        _porcelain.mod = m
    return _porcelain.mod


def kill_group(pid):
    """r35 (B392): SIGKILL every process of the group `pid` leads (go and the test binary it started)."""
    try:
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def tree_env(cwd):
    """R36 full run 12 (B428): the environment for a command run in a scratch worktree: its own TMPDIR, the sibling
    directory '<tree>.tmp' (created). Upstream walletapi tests write FIXED names under os.TempDir()
    (1dero_temporary_test_wallet_src.db, ...): four worktrees run in parallel shared one TMPDIR, and Test_Payload_TX
    went red UNMUTATED in scratch-tree-2 (control INVALID) while the other three were green. Only a scratch worktree
    (name 'scratch-tree-*') gets one; any other cwd, or none, inherits the environment (None)."""
    if not cwd or not Path(cwd).name.startswith('scratch-tree'):
        return None
    tmp = Path(cwd).parent / (Path(cwd).name + '.tmp')
    tmp.mkdir(parents=True, exist_ok=True)
    return dict(os.environ, TMPDIR=str(tmp), GOTMPDIR=str(tmp))


def run_group(argv, cwd=None, timeout=None, **_):
    """r35 (B392): subprocess.run's (returncode, stdout, stderr) for one command run in its OWN process group, decoded
    with errors='replace' (GT-B119). Past `timeout` the whole group is killed and TimeoutExpired is raised:
    subprocess.run(timeout=) kills only the direct child, so a hung test binary outlived its `go test`.
    R36 (B428): a command with a cwd gets that tree's own TMPDIR (tree_env)."""
    p = subprocess.Popen(argv, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         text=True, errors='replace', start_new_session=True, env=tree_env(cwd))
    try:
        out, err = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        kill_group(p.pid)
        try:
            p.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            pass
        raise
    return subprocess.CompletedProcess(argv, p.returncode, out, err)


def scratch_tree(tmpdir, runner=subprocess.run, root=None, name='scratch-tree-0'):
    """r34 close (GT-B120): a detached git worktree of HEAD under tmpdir whose changed and untracked files are copied from
    the work tree, so it holds exactly the files the pipeline tests; the work tree is only read. Returns its path.
    r35: a rename's old path is removed too (B386), and a worktree whose setup fails is removed again (B393)."""
    import shutil
    root = Path(root or ROOT)
    wt = Path(tmpdir) / name
    r = runner(['git', 'worktree', 'add', '--detach', str(wt), 'HEAD'], cwd=root, capture_output=True, text=True,
               errors='replace', timeout=900)
    if r.returncode != 0:
        raise RuntimeError(f'git worktree add failed: {(r.stdout + r.stderr).strip()[-300:]}')
    try:
        st = runner(['git', 'status', '--porcelain', '--untracked-files=all', '-z'], cwd=root, capture_output=True,
                    text=True, errors='replace', timeout=300)
        if st.returncode != 0:
            raise RuntimeError(f'git status failed: {(st.stdout + st.stderr).strip()[-300:]}')
        for rel in _porcelain().paths(st.stdout):
            src, dst = root / rel, wt / rel
            if src.is_file():
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
            elif not src.exists() and (dst.exists() or dst.is_symlink()):
                dst.unlink()
    except BaseException:
        drop_scratch_tree(wt, runner=runner, root=root)    # r35 (B393): never leave a half-made worktree registered
        raise
    return wt


def drop_scratch_tree(wt, runner=subprocess.run, root=None):
    """remove a scratch worktree. r35 (B393): returns None when it is gone, else why. A failed `git worktree remove`
    is followed by rmtree + `git worktree prune`; only residue after that is reported."""
    import shutil
    root = Path(root or ROOT)
    shutil.rmtree(Path(wt).parent / (Path(wt).name + '.tmp'), ignore_errors=True)   # R36 B428: its own TMPDIR
    r = runner(['git', 'worktree', 'remove', '--force', str(wt)], cwd=root, capture_output=True, text=True,
               errors='replace', timeout=300)
    if r.returncode == 0:
        return None
    why = f'git worktree remove rc={r.returncode}: {(r.stdout + r.stderr).strip()[-200:]}'
    shutil.rmtree(wt, ignore_errors=True)
    p = runner(['git', 'worktree', 'prune'], cwd=root, capture_output=True, text=True, errors='replace', timeout=300)
    if p.returncode == 0 and not Path(wt).exists():
        return None
    return why + f'; rmtree + prune left it (prune rc={p.returncode}, exists={Path(wt).exists()})'


def control_key(m):
    return m['pkg'], bool(m.get('race'))


def control_failures(wt, todo, runner=None):
    """r35 (B387): {(pkg, race): failing tests} of the mutation tests of each package, run UNMUTATED in the scratch
    worktree `wt` ('<package>' / '<build>' / '<timeout>' when no test is named). A test red here is red for a reason the
    worktree causes, so a mutation it guards proves nothing."""
    runner = runner or run_group
    groups = {}
    for m, _ in todo:
        groups.setdefault(control_key(m), set()).update(n for n in str(m['test']).split('|') if n)
    out = {}
    for (pkg, race), tests in sorted(groups.items()):
        argv = ['go', 'test', pkg, '-run', '^(' + '|'.join(sorted(tests)) + ')$', '-count=1', '-json', '-timeout', '600s'] \
            + (['-race'] if race else [])
        try:
            with port_lock(wt, pkg):                  # r35 (run-7 S4): fixed-port packages one worktree at a time
                r = runner(argv, cwd=str(wt), capture_output=True, text=True, errors='replace', timeout=1500)
            out[(pkg, race)] = package_result(r.returncode, r.stdout + r.stderr)
        except subprocess.TimeoutExpired:
            out[(pkg, race)] = {'<timeout>'}
    return out


PKG_FAIL = {'<package>', '<build>', '<timeout>'}

# r35 (run-7 S4): a package whose tests bind a FIXED local port (walletapi's simulator daemons: 127.0.0.1:26000,
# :26223, :26233, ...) cannot run in two scratch worktrees at once: the controls run every package in every worktree at
# the same moment, so 3 of 4 walletapi controls failed on port collisions (run 7, gomut_20261125T194935.json), and a
# mutation run colliding with another tree's would read CAUGHT for a reason the mutation did not cause. Such packages
# take one cross-worktree lock per package; every other package stays fully parallel.
# A test file "binds a fixed port" when it starts a daemon from parsed arguments (ParseArgs + a --*-bind flag) and holds
# a non-zero host:port literal; a literal that is only data (p2p's "127.0.0.1:11011" netgroup fixtures, rpc's
# bind-policy table) does not lock its package.
FIXED_PORT = re.compile(r'"(?:127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\])?:[1-9]\d{3,4}"')
BIND_FLAG = re.compile(r'--(?:rpc|p2p|getwork)-bind')
_PKG_LOCKS, _FIXED_PORT_CACHE = {}, {}


def file_binds_fixed_port(text):
    """Pure: the rule above for one _test.go text."""
    return 'ParseArgs(' in text and bool(BIND_FLAG.search(text)) and bool(FIXED_PORT.search(text))


def binds_fixed_port(wt, pkg):
    """True when a _test.go file of `pkg` (in worktree `wt`) binds a fixed port (file_binds_fixed_port). Cached."""
    if pkg not in _FIXED_PORT_CACHE:
        d = Path(wt) / pkg
        _FIXED_PORT_CACHE[pkg] = any(file_binds_fixed_port(f.read_text(errors='replace'))
                                     for f in (sorted(d.glob('*_test.go')) if d.is_dir() else []))
    return _FIXED_PORT_CACHE[pkg]


def port_lock(wt, pkg):
    """The cross-worktree lock of a fixed-port package; a no-op context for every other package."""
    import contextlib, threading
    if not binds_fixed_port(wt, pkg):
        return contextlib.nullcontext()
    return _PKG_LOCKS.setdefault(pkg, threading.Lock())



def control_bad(m, control, known=None):
    """r35 (B387): the names of `m`'s tests that failed the unmutated control (a package-level failure counts for every
    test), listed-flaky tests excepted (their mutants need 2 of 3 failing re-runs anyway); [] when there is no control
    or it is clean. Pure."""
    if control is None:
        return []
    failed = control.get(control_key(m))
    if failed is None:
        return ['<no control run>']
    if failed & PKG_FAIL:
        return sorted(failed & PKG_FAIL)
    flaky = (known or {}).get('flaky', {}).get(m['pkg']) or set()
    return [n for n in str(m['test']).split('|') if n and n in failed and n not in flaky]


def run_mutation(m, text, known, wt, runner=None, clock=None, control=None):
    """R34 (INF-H10 GT-B108, corrected by GT-B120): one mutation written into the scratch worktree `wt` (never the work
    tree), tested there, and restored. A worktree holds one mutation at a time. GT-B108 first used `go test -overlay`,
    which changes only what the compiler builds: the pre-run after pipeline run 5k read 104, then 7, mutations MISSED
    whose tests read files from disk (os.ReadFile of the target, filepath.Glob / WalkDir over the repo, a .swift kernel),
    all CAUGHT in place on 2026-11-19. Every go test read decodes with errors='replace' (GT-B119, run 5k: byte 0x9e).
    r35: a mutation whose test failed the worktree's unmutated control is INVALID without being run (B387); the default
    runner kills the whole process group on a timeout (B392)."""
    import time as _t
    clock = clock or _t.monotonic
    runner = runner or run_group
    t0 = clock()
    bad = control_bad(m, control, known)
    if bad:
        return {**m, 'result': 'INVALID', 'secs': round(clock() - t0, 2),
                'why': f'control: {bad} failed UNMUTATED in {Path(wt).name}; a failure there proves nothing about the mutation'}
    target = Path(wt) / m['file']
    orig = target.read_bytes()
    race = ['-race'] if m.get('race') else []
    try:
        target.write_text(text.replace(m['find'], m['replace'], 1))
        with port_lock(wt, m['pkg']):                 # r35 (run-7 S4): a port collision is not a caught mutation
            r = runner(['go', 'test', m['pkg'], '-run', f"^{m['test']}$", '-count=1', '-timeout', '120s'] + race,
                       cwd=str(wt), capture_output=True, text=True, errors='replace', timeout=900)
            out = r.stdout + r.stderr
            result = mutation_result(r.returncode, out)
            why = out.strip().splitlines()[-1:] if out.strip() else ''
            if result == 'CAUGHT' and m['test'] in (known.get('flaky', {}).get(m['pkg']) or set()):
                rr = runner(['go', 'test', m['pkg'], '-run', f"^{m['test']}$", f'-count={FLAKY_RERUNS}', '-timeout', '360s', '-json']
                            + race, cwd=str(wt), capture_output=True, text=True, errors='replace', timeout=1800)
                result, why = flaky_target_result(rerun_counts(rr.stdout + rr.stderr)[0].get(m['test']), m['test'])
            k = 0
            while result == 'MISSED' and m.get('race') and k < RACE_RETRIES:     # R36 B429
                k += 1
                r = runner(['go', 'test', m['pkg'], '-run', f"^{m['test']}$", '-count=1', '-timeout', '120s'] + race,
                           cwd=str(wt), capture_output=True, text=True, timeout=900, errors='replace')   # one retry
                if mutation_result(r.returncode, r.stdout + r.stderr) == 'CAUGHT':
                    result, why = 'CAUGHT', [f'race reported on retry {k}/{RACE_RETRIES} (the detector has no false positives)']
    except subprocess.TimeoutExpired:                 # r35 (B392): run_group has killed the whole process group
        result, why = 'CAUGHT', 'the test hung under the mutation (a hang is a failure)'
    finally:
        target.write_bytes(orig)
    return {**m, 'result': result, 'why': why, 'secs': round(clock() - t0, 2)}


def run_all(todo, known, trees, runner=None, control=None):
    """R34 (GT-B120): every (mutation, text) of `todo`, len(trees) at a time, each in a worktree no other mutation
    holds meanwhile; result rows in `todo` order. r35 (B387): control = {str(wt): control_failures(wt, todo)}."""
    import queue
    from concurrent.futures import ThreadPoolExecutor
    free = queue.Queue()
    for t in trees:
        free.put(t)

    def one(mt):
        wt = free.get()
        try:
            return run_mutation(mt[0], mt[1], known, wt, runner=runner,
                                control=None if control is None else control.get(str(wt)))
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
# R36 B429 (full run 13): a -race mutation reads MISSED when the racing accesses happen to be ordered in that run
# (gm-r36-b382-height-plain-store: CAUGHT in runs 9, 10, 12; MISSED in 13 under four parallel worktrees; 10/10 separate
# processes CAUGHT in isolation). The race detector reports no false races, so a race mutation is retried up to
# RACE_RETRIES times, each in its own process, and is CAUGHT when any retry reports it; a non-race MISSED is never retried.
RACE_RETRIES = 3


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
    # R35 (B371, HT-03): bounded and decode-safe like scratch_tree (GT-B119 class); a hung add is a failed checkout
    try:
        subprocess.run(['git', 'worktree', 'add', '--detach', str(wt), rev], cwd=ROOT, capture_output=True, text=True,
                       errors='replace', timeout=900)
    except subprocess.TimeoutExpired:
        pass
    try:
        if not (wt / 'go.mod').exists():
            return None, f'could not check out {rev}'
        base = package_failures([p for p in pkgs if (wt / p).is_dir()], wt)
        tree = package_failures(pkgs, ROOT)
        return relabel(compare_failures(tree, base), load_known(), rerun_here), None   # r24: B21 known list
    finally:
        try:
            subprocess.run(['git', 'worktree', 'remove', '--force', str(wt)], cwd=ROOT, capture_output=True, text=True,
                           errors='replace', timeout=900)
        except subprocess.TimeoutExpired:
            pass


def jobs_for(n_todo, jobs):
    """r35 (B391): the scratch worktrees to make: --jobs, at least 1, but never more than the mutations to run (0 for
    none). Pure."""
    return min(max(1, int(jobs)), max(0, int(n_todo)))


def mutate_in_trees(todo, known, jobs, tmp_root=None, make=None, drop=None, control=None, runner=None):
    """R34 (INF-H10 GT-B108, GT-B120): the mutations, `jobs` at a time, each in place in its own scratch worktree of HEAD
    plus the work tree's changes (the work tree is only read; an overlay missed tests that read files from disk).
    r35: no worktree without a mutation (B391); each worktree's unmutated control first, one 'control <tree>' row each,
    INVALID when any of its tests fails (B387); a worktree left behind is a BROKEN 'scratch-drop' row (B393)."""
    from concurrent.futures import ThreadPoolExecutor
    make, drop, control = make or scratch_tree, drop or drop_scratch_tree, control or control_failures
    rows, trees = [], []
    n = jobs_for(len(todo), jobs)
    with tempfile.TemporaryDirectory(prefix='go-mutate-', dir=tmp_root) as tmpdir:
        try:
            for i in range(n):
                trees.append(make(tmpdir, name=f'scratch-tree-{i}'))
            ctl = {}
            if trees:
                with ThreadPoolExecutor(len(trees)) as pool:
                    ctl = dict(zip([str(t) for t in trees], pool.map(lambda t: control(t, todo, runner=runner), trees)))
            for t in trees:
                failed = {f'{k[0]}{" -race" if k[1] else ""}': sorted(v) for k, v in ctl[str(t)].items() if v}
                invalid = {k: v for k, v in ctl[str(t)].items()
                           if control_bad({'pkg': k[0], 'race': k[1], 'test': '|'.join(sorted(v))}, ctl[str(t)], known)}
                rows.append({'id': f'control {Path(t).name}', 'result': 'INVALID' if invalid else 'OK',
                             'why': (f'red UNMUTATED in this worktree: {failed}' if invalid else
                                     f'{len(ctl[str(t)])} package run(s) green unmutated'
                                     + (f'; listed flaky red: {failed}' if failed else ''))})
            rows += run_all(todo, known, trees, runner=runner, control=ctl)
        finally:
            for wt in trees:
                why = drop(wt)
                if why:
                    rows.append({'id': f'scratch-drop {Path(wt).name}', 'result': 'BROKEN', 'why': why})
    print(f'  mutations: {len(todo)} in {len(trees)} scratch worktrees')
    return rows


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
    res += mutate_in_trees(todo, known, a.jobs)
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
