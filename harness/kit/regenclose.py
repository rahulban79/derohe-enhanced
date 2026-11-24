#!/usr/bin/env python3
"""regenclose.py — r34 (child rft §7 GT-B52): refuse a commit of runtime records while a derived page is stale.

At 4e985ddc the failed project-only run's records (area_intel.json, consensus_intel.json, consensus_series.jsonl,
payout_daily.jsonl, PIPELINE_LAST) were committed WITHOUT the regen close, so test_src_arch_page_r33 fell to 6/9 (SA0
STALE, SA3 4 disagreements, SA8 335 citations), coherence.py found 5 drifts of this one class, and the soundness page's
generated blocks went stale the same way (fixed by hand in cd3ad6a8). The rule (lesson 40: a record and the pages
rendered from it land in ONE commit) was a habit, not a check. This tool is the check:

  records   a path the commit adds or changes under harness/runtime/, harness/loop/runs/ or harness/loop/*_LAST.json
            (RECORD_RX); a commit with none passes at once (code-only commits are not slowed down)
  derived   the generated outputs (DERIVED_RX: artifacts/, harness/model/, harness/stamp.json, harness/corpus/,
            harness/loop/SOUNDNESS_CLAIMS.json): with --staged (the pre-commit hook) any of them modified in the work
            tree (or untracked, e.g. a page soundpage --open just created) but NOT staged refuses the commit, because the checks below judge the work tree and the commit would
            leave the regenerated page behind
  checks    the current round's soundness page exists (soundpage.py --open creates it), its generated blocks and
            measured line are current (soundpage --check-gen / --check-measured), the game-theory and enhancement pages
            are current (gen_gametheory --check, gen_enhancements --check) and coherence.py finds no drift (src-arch
            stamp, evolution rows, observatory captures, ledger figures)
A refusal names each failed check and the cure: python3 -I harness/pipeline/regen_round.py --apply, then stage its
outputs. Read-only: it runs the checks' read-only modes and git; it never edits the tree.

  python3 -I harness/kit/regenclose.py --staged        the pre-commit hook: the index's records
  python3 -I harness/kit/regenclose.py --worktree      records changed against HEAD (incl. untracked): regen_round's
                                                       page gate 'regen close' after --apply
  python3 -I harness/kit/regenclose.py --install-hook [--hooks-dir DIR]
                                                       write <git dir>/hooks/pre-commit calling --staged (refuses to
                                                       overwrite a different hook)
exit 0 pass (or no record in the commit) · 3 refused · 2 git or a check could not run
KAT: harness/kat/test_regen_close_r34.py (RC4-RC8, planted defects).
"""
import os, re, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
PY = sys.executable
RECORD_RX = (r'^harness/runtime/', r'^harness/loop/runs/', r'^harness/loop/[A-Z_]+_LAST\.json$')
DERIVED_RX = (r'^artifacts/', r'^harness/model/', r'^harness/stamp\.json$', r'^harness/corpus/',
              r'^harness/loop/SOUNDNESS_CLAIMS\.json$')
CURE = 'python3 -I harness/pipeline/regen_round.py --apply, then stage its outputs'
# (name, argv relative to the repo, exit codes that pass)
CHECKS = (('soundness page open', ['harness/kit/soundpage.py', '--check-open'], (0,)),
          ('soundness generated blocks', ['harness/kit/soundpage.py', '--check-gen'], (0,)),
          ('soundness measured line', ['harness/kit/soundpage.py', '--check-measured'], (0,)),
          ('game-theory page', ['artifacts/src/gen_gametheory.py', '--check'], (0,)),
          ('enhancements page', ['artifacts/src/gen_enhancements.py', '--check'], (0,)),
          ('coherence', ['harness/intel/coherence.py'], (0,)))
HOOK = ('#!/bin/sh\n# r34 GT-B52: refuse runtime records committed without the regen close (harness/kit/regenclose.py)\n'
        'exec python3 -I harness/kit/regenclose.py --staged\n')


def is_record(path):
    return any(re.search(rx, path) for rx in RECORD_RX)


def is_derived(path):
    return any(re.search(rx, path) for rx in DERIVED_RX)


def decide(records, unstaged_derived, results):
    """(ok, reasons). records = record paths in the commit; unstaged_derived = generated outputs changed but not
    staged (only in --staged mode); results = [(name, rc, passing codes, tail)]. Pure."""
    if not records:
        return True, []
    why = [f'{p} is modified or new but not staged: the commit would leave a regenerated output behind'
           for p in sorted(unstaged_derived)]
    why += [f'{n}: rc {rc} {tail}'.rstrip() for n, rc, okc, tail in results if rc not in okc]
    return not why, why


def _git(args, cwd):
    r = subprocess.run(['git'] + args, cwd=cwd, capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise RuntimeError(f'git {" ".join(args)}: {r.stderr.strip()[:200]}')
    return [x for x in r.stdout.splitlines() if x.strip()]


def changed_paths(root, staged):
    """(record paths, unstaged derived paths) of the commit (staged) or of the work tree against HEAD."""
    if staged:
        recs = [p for p in _git(['diff', '--cached', '--name-only', '--diff-filter=ACMR'], root) if is_record(p)]
        # r34 verifier: an UNTRACKED derived output counts too (the page soundpage.py --open just created is untracked
        # until it is added; a commit without it would leave the opened round's page behind)
        uns = [p for p in _git(['diff', '--name-only'], root) + _git(['ls-files', '--others', '--exclude-standard'], root)
               if is_derived(p)]
        return recs, sorted(set(uns))
    recs = [p for p in _git(['diff', 'HEAD', '--name-only', '--diff-filter=ACMR'], root)
            + _git(['ls-files', '--others', '--exclude-standard'], root) if is_record(p)]
    return sorted(set(recs)), []


def run_checks(root, run=None):
    """[(name, rc, passing codes, last line)] of CHECKS in `root`; `run(argv, cwd)` -> (rc, tail) is injectable."""
    def _run(argv, cwd):
        r = subprocess.run(['nice', '-n', '15', PY, '-I'] + argv, cwd=cwd, capture_output=True, text=True, timeout=600)
        out = (r.stdout + r.stderr).strip().splitlines()
        return r.returncode, (out[-1] if out else '')[:300]
    run = run or _run
    res = []
    for n, argv, okc in CHECKS:
        rc, tail = run(argv, str(root))
        res.append((n, rc, okc, tail))
    return res


def install_hook(root, hooks_dir=None):
    """(written?, path, message). Never overwrites a different hook."""
    if hooks_dir is None:
        gd = _git(['rev-parse', '--git-path', 'hooks'], root)[0]
        hooks_dir = Path(gd) if os.path.isabs(gd) else Path(root) / gd
    hp = Path(hooks_dir) / 'pre-commit'
    if hp.exists():
        if hp.read_text() == HOOK:
            return False, hp, 'already installed'
        return False, hp, 'a different pre-commit hook exists: not overwritten (merge it by hand)'
    hp.parent.mkdir(parents=True, exist_ok=True)
    hp.write_text(HOOK)
    hp.chmod(0o755)
    return True, hp, 'installed'


def main(argv):
    if {'-h', '--help'} & set(argv) or not argv:
        print(__doc__)
        return 0
    root = ROOT
    if '--install-hook' in argv:
        hd = argv[argv.index('--hooks-dir') + 1] if '--hooks-dir' in argv else None
        try:
            made, hp, msg = install_hook(root, hd)
        except RuntimeError as e:
            print(f'regenclose: {e}')
            return 2
        print(f'regenclose: pre-commit hook {msg} ({hp.name})')
        return 0 if made or msg == 'already installed' else 3
    staged = '--staged' in argv
    if not staged and '--worktree' not in argv:
        print('regenclose: --staged or --worktree')
        return 2
    try:
        recs, uns = changed_paths(root, staged)
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as e:
        print(f'regenclose: {e}')
        return 2
    if not recs:
        print('regenclose: no runtime record in the change: PASS')
        return 0
    try:
        res = run_checks(root)
    except (OSError, subprocess.TimeoutExpired) as e:
        print(f'regenclose: a check could not run ({type(e).__name__}: {e})')
        return 2
    ok, why = decide(recs, uns, res)
    if ok:
        print(f'regenclose: {len(recs)} record(s), {len(res)} checks current: PASS')
        return 0
    print(f'regenclose: REFUSED: {len(recs)} runtime record(s) ({", ".join(recs[:3])}{" ..." if len(recs) > 3 else ""}) '
          f'with a stale derived output:')
    for w in why:
        print(f'  - {w}')
    print(f'  cure: {CURE}')
    return 3


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
