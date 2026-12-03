#!/usr/bin/env python3
"""restart_cert.py — r34h GT-B106 (artifacts/dero-game-theory-rft.md §7 GT-B106): before a derod restart notification,
name the FULL pipeline run that certifies the binary's source commit, or say "none".

A run (harness/loop/runs/pipeline_<TS>.jsonl, one JSON event per line, written by harness/pipeline/fix_build_verify.py
event()) certifies commit C when:
  F1 it is FULL: every stage of FULL_STAGES (the whole code pipeline of fix_build_verify.main: guard, format, test,
     soundness, kats, mutate = the Go mutations, race, build, shadow, install) has a PASS event, none of them was
     SKIPped (an install SKIP of --no-install is not full), 'flaky' has a PASS or its own decided SKIP (no test added),
     and NO stage other than POST_STAGES ('project', 'regen': the page projection after install) has a FAIL event
     anywhere in the run (R35 B379 / HK-01: s3c_race runs AFTER kats and mutate and finish(12) still writes done END,
     so a run with a DATA RACE, a shadow regression or a failed install had passed the old test/mutate/kats-only F1);
  F2 it ended: a 'done' 'END' event (a run still running or killed before its end is not counted; a POST_STAGES
     stage may have failed: the run's own done ok is reported beside the certificate, the code checks of F1 certify);
  F3 its recorded head CONTAINS C: the run names its head (a 'head' or 'commit' field on the 'run' 'BEGIN' event, or
     on any event of stage 'run' / 'done'; a 40- or 7+-hex value) and C is an ancestor of (or equal to) that head
     (git merge-base --is-ancestor C head). A run that names no head certifies nothing (its head is unknown, never
     guessed from the time stamp), a run on an OLDER head (one that does not contain C) certifies nothing;
  F4 with --binary-sha S (>= 12 hex): some event of stage 'build' or 'install' in the run carries a string value
     starting with S (the run built / installed that binary). Without --binary-sha F4 is not applied.
  F5 (R34 GT-B106, R35 B379) the tree was clean: the 'run' 'BEGIN' event's `dirty` (fix_build_verify.run_head():
     tracked files changed OR untracked, non-ignored files present when the run began) is false AND the event says
     dirty_scope 'tracked+untracked'. A dirty tree certifies no commit (the run tested uncommitted code: an untracked
     new .go file is compiled into the binary but is in no commit); dirty null (git could not tell), a BEGIN event
     without the dirty key, and a pre-R35 BEGIN whose dirty counted tracked files only certify nothing either.
  F6 (R35 B378, HK-03) the 'test' stage ran the whole upstream suites: a 'test' PASS event that carries
     `full_suites` (fix_build_verify.FULL_PKGS, written from R35 on) must name every package of FULL_SUITES; a PASS
     event without the key (an older writer: its head predates this change, so F3 keeps it from certifying a later commit)
     is not refused by F6.
The newest certifying run (by its file time stamp) is named.
  F7 (R36 B344, R35-B9) with --install (the pre-install gate): the newest harness/runtime/storecheck_full_<ts>.json
     record says tools/storecheck --full ran on a CLONE of node 1's store taken in the current round (clone_at newer
     than the round start, gt_gate.round_start) and found 0 problems (a non-empty problems list, a report without the
     `full` census, a record of another node, a clone taken before the round, or no record at all certifies no
     install). Write the record with --record-storecheck REPORT.json --clone-at ISO (the store path is not kept).

Status 2026-11-22: fix_build_verify.py's 'run' 'BEGIN' event now carries head and dirty (**run_head()), so runs from
that writer on can certify; older runs record no head and certify nothing (F3).
Status R35 (B379): run_head() now also counts untracked (non-ignored) files and writes dirty_scope; runs written
before that certify nothing (F5 'tracked-only'), so the next full pipeline run is the first that can certify.

  python3 -I harness/kit/restart_cert.py --commit C [--binary-sha S] [--runs DIR] [--json]
Exit 0 a run certifies C (its name is printed) · 1 none (printed "none" and why) · 2 usage / input error (bad commit,
no runs directory, git unavailable).
"""
import argparse, ast, json, re, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
RUNS = ROOT / 'harness/loop/runs'
FULL_STAGES = ('guard', 'format', 'test', 'soundness', 'kats', 'mutate', 'race', 'build', 'shadow', 'install')
SKIP_OK_STAGES = ('flaky',)            # PASS, or SKIP with the run's own reason (no test added since the base)
POST_STAGES = ('project', 'regen')     # after install, no code check: a FAIL there does not un-certify
DIRTY_SCOPE = 'tracked+untracked'      # fix_build_verify.run_head() R35: untracked (non-ignored) files count as dirty
FBV = ROOT / 'harness/pipeline/fix_build_verify.py'


def full_pkgs(src_path=FBV):
    """R35 w2: fix_build_verify.FULL_PKGS read as a literal (ast, no import of the pipeline): the single source of the
    suites a full run's S3 runs whole. None when the file or the assignment cannot be read (F6 then certifies nothing)."""
    try:
        tree = ast.parse(Path(src_path).read_text(encoding='utf-8'))
    except (OSError, SyntaxError, ValueError):
        return None
    for n in tree.body:
        if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'FULL_PKGS' for t in n.targets):
            try:
                v = ast.literal_eval(n.value)
            except ValueError:
                return None
            return tuple(v) if isinstance(v, (tuple, list)) and v and all(isinstance(x, str) for x in v) else None
    return None


# R35 B378 (HK-03): the consensus-package suites a full run's S3 must have run whole (besides p2p/ and blockchain/);
# R35 w2: no second copy, the list is fix_build_verify.FULL_PKGS
FULL_SUITES = full_pkgs()
HEXRX = re.compile(r'^[0-9a-f]{7,40}$')
HEAD_KEYS = ('head', 'commit')


def read_events(path):
    """[event dict] of one run log; unreadable lines are skipped (a torn last line of a live run). Pure apart from the read."""
    out = []
    for line in Path(path).read_text(errors='replace').splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if isinstance(e, dict):
            out.append(e)
    return out


def run_head(events):
    """the head commit a run recorded (F3), or None. Pure."""
    for e in events:
        if e.get('stage') in ('run', 'done'):
            for k in HEAD_KEYS:
                v = e.get(k)
                if isinstance(v, str) and HEXRX.match(v.strip().lower()):
                    return v.strip().lower()
    return None


def run_dirty(events):
    """F5: the 'run' 'BEGIN' event's dirty flag: True / False / None (git could not tell), 'absent' when that event
    has no dirty key (an older writer), 'tracked-only' when it says dirty false but not dirty_scope DIRTY_SCOPE (a
    pre-R35 writer that ignored untracked files). Pure."""
    for e in events:
        if e.get('stage') == 'run' and e.get('status') == 'BEGIN':
            if 'dirty' not in e:
                return 'absent'
            if e['dirty'] is False and e.get('dirty_scope') != DIRTY_SCOPE:
                return 'tracked-only'
            return e['dirty']
    return 'absent'


def run_ok(events):
    """the run's own done END ok (True / False / None when absent). Pure."""
    for e in events:
        if e.get('stage') == 'done' and e.get('status') == 'END':
            return e.get('ok')
    return None


def is_full(events):
    """(F1 and F2, why-not). Pure."""
    st = {}
    for e in events:
        s = e.get('stage')
        if isinstance(s, str) and e.get('status') in ('PASS', 'FAIL', 'SKIP'):
            st.setdefault(s, set()).add(e['status'])
    missing = [s for s in FULL_STAGES if 'PASS' not in st.get(s, set())]
    missing += [s for s in SKIP_OK_STAGES if not st.get(s, set()) & {'PASS', 'SKIP'}]
    skipped = [s for s in FULL_STAGES if 'SKIP' in st.get(s, set())]
    failed = sorted(s for s, v in st.items() if 'FAIL' in v and s not in POST_STAGES)
    if missing or failed or skipped:
        return False, ('not full: ' + '; '.join(x for x in (f'no PASS for {missing}' if missing else '',
                                                             f'SKIP in {skipped}' if skipped else '',
                                                             f'FAIL in {failed}' if failed else '') if x))
    if not any(e.get('stage') == 'done' and e.get('status') == 'END' for e in events):
        return False, 'not ended (no done END event)'
    if not FULL_SUITES:                                 # R35 w2: the single source is unreadable: certify nothing
        return False, 'not full: fix_build_verify.FULL_PKGS unreadable (F6 cannot be judged)'
    for e in events:                                    # F6 (R35 B378)
        if e.get('stage') == 'test' and e.get('status') == 'PASS' and 'full_suites' in e:
            fs = e['full_suites'] if isinstance(e['full_suites'], list) else []
            miss = [p for p in FULL_SUITES if p not in fs]
            if miss:
                return False, f'not full: the test stage did not run the whole suites {miss} (F6)'
    return True, ''


def _strings(v):
    if isinstance(v, str):
        yield v
    elif isinstance(v, dict):
        for x in v.values():
            yield from _strings(x)
    elif isinstance(v, list):
        for x in v:
            yield from _strings(x)


def has_binary(events, sha):
    """F4. Pure."""
    s = sha.lower()
    return any(x.strip().lower().startswith(s) for e in events if e.get('stage') in ('build', 'install')
               for x in _strings({k: v for k, v in e.items() if k not in ('stage', 'status', 't')}))


def git_contains(commit, head, root=ROOT):
    """True when commit is an ancestor of (or equal to) head; None when git cannot tell (an unknown object)."""
    r = subprocess.run(['git', 'merge-base', '--is-ancestor', commit, head], cwd=root, capture_output=True, text=True, timeout=60)
    if r.returncode == 0:
        return True
    if r.returncode == 1:
        return False
    return None


def certify(runs, commit, binary_sha=None, contains=git_contains):
    """(run name or None, [(run name, why not)]) over {name: events}; newest name first. `contains(commit, head)` is
    the ancestry test (injected by the KAT). Pure apart from `contains`."""
    rejected = []
    for name in sorted(runs, reverse=True):
        ev = runs[name]
        ok, why = is_full(ev)
        if not ok:
            rejected.append((name, why))
            continue
        head = run_head(ev)
        if head is None:
            rejected.append((name, 'records no head (F3: certifies nothing)'))
            continue
        dirty = run_dirty(ev)
        if dirty is not False:
            rejected.append((name, {True: 'began on a dirty tree (F5: tested uncommitted code, certifies no commit)',
                                    None: 'its BEGIN event cannot say whether the tree was clean (F5: dirty null)',
                                    'absent': 'its BEGIN event records no dirty flag (F5: clean tree unknown)',
                                    'tracked-only': 'its BEGIN dirty flag counted tracked files only (F5: untracked '
                                                    'files unknown, pre-R35 writer)'}.get(dirty, f'F5: dirty {dirty!r}')))
            continue
        c = contains(commit, head)
        if c is not True:
            rejected.append((name, f'head {head[:12]} does not contain {commit[:12]}' if c is False else
                             f'git cannot relate {commit[:12]} to head {head[:12]}'))
            continue
        if binary_sha and not has_binary(ev, binary_sha):
            rejected.append((name, f'no build / install event names binary {binary_sha[:12]}'))
            continue
        return name, rejected
    return None, rejected


STORECHECK_GLOB = 'storecheck_full_*.json'       # R36 B344 F7
STORECHECK_DIR = ROOT / 'harness/runtime'


def storecheck_record(report, clone_at, clone_of='node1', rc=None):
    """R36 B344: the F7 record of one `storecheck --full --json` report (the store path is dropped: counts only). Pure."""
    rep_ = {k: v for k, v in (report or {}).items() if k != 'store'}
    return {'tool': 'storecheck --full', 'clone_of': clone_of, 'clone_at': clone_at, 'exit': rc,
            'problems': len(rep_.get('problems') or []), 'tip_race': len(rep_.get('tip_race') or []), 'report': rep_}


def storecheck_gate(recs, start):
    """R36 B344 F7: (ok, why, name) over [(name, record)] (newest last) and the round start (aware datetime). Pure."""
    import datetime as _dt
    if not recs:
        return False, 'no storecheck_full_<ts>.json record (F7: run storecheck --full on a node-1 clone this round)', None
    name, r = recs[-1]
    if not isinstance(r, dict) or r.get('tool') != 'storecheck --full' or not isinstance((r.get('report') or {}).get('full'), dict):
        return False, f'{name}: not a storecheck --full record (F7)', name
    if r.get('clone_of') != 'node1':
        return False, f"{name}: a clone of {r.get('clone_of')!r}, not node 1 (F7)", name
    try:
        t = _dt.datetime.fromisoformat(str(r.get('clone_at')).replace('Z', '+00:00'))
    except ValueError:
        t = None
    if t is None or t.tzinfo is None or start is None or t <= start:
        return False, f"{name}: clone_at {r.get('clone_at')} is not inside the current round (start {start}) (F7)", name
    probs = (r.get('report') or {}).get('problems')
    if not isinstance(probs, list) or probs or r.get('problems') != 0:
        return False, f"{name}: storecheck --full found {len(probs) if isinstance(probs, list) else '?'} problem(s) (F7)", name
    return True, f"{name}: storecheck --full on a node-1 clone of {r.get('clone_at')}: 0 problems", name


def load_storecheck(d=STORECHECK_DIR):
    out = []
    for p in sorted(Path(d).glob(STORECHECK_GLOB)):
        try:
            out.append((p.name, json.loads(p.read_text())))
        except (OSError, ValueError):
            out.append((p.name, None))
    return out


def _round_start(root=ROOT):
    import importlib.util as iu
    sp = iu.spec_from_file_location(f'rc_gg_{id(root)}', Path(root) / 'harness/gametheory/gt_gate.py')
    gg = iu.module_from_spec(sp)
    sp.loader.exec_module(gg)
    return gg.round_start(root)


def load_runs(d):
    return {p.stem: read_events(p) for p in sorted(Path(d).glob('pipeline_*.jsonl'))}


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--commit', required=True)
    ap.add_argument('--binary-sha', default=None)
    ap.add_argument('--runs', default=str(RUNS))
    ap.add_argument('--json', action='store_true')
    ap.add_argument('--install', action='store_true', help='R36 B344: the pre-install gate: F7 (storecheck --full record) too')
    ap.add_argument('--storecheck-dir', default=str(STORECHECK_DIR))
    ap.add_argument('--record-storecheck', default=None, help='R36 B344: write the F7 record of this storecheck --full --json report')
    ap.add_argument('--clone-at', default=None, help='--record-storecheck: when the node-1 clone was taken (ISO with offset)')
    ap.add_argument('--storecheck-exit', type=int, default=None)
    if '--record-storecheck' in argv:                 # R36 B344: no --commit needed to write the record
        argv = list(argv) + (['--commit', 'HEAD'] if '--commit' not in argv else [])
    a = ap.parse_args(argv)
    if a.record_storecheck:
        import time as _t
        try:
            rec = storecheck_record(json.loads(Path(a.record_storecheck).read_text()), a.clone_at, rc=a.storecheck_exit)
        except (OSError, ValueError) as e:
            print(f'restart_cert: cannot read {a.record_storecheck}: {e}')
            return 2
        out = Path(a.storecheck_dir) / f"storecheck_full_{_t.strftime('%Y%m%dT%H%M%S')}.json"
        out.write_text(json.dumps(rec, indent=1, sort_keys=True) + '\n')
        print(f"wrote {out.name}: problems {rec['problems']}, tip_race {rec['tip_race']}")
        return 0
    if a.binary_sha is not None and not re.match(r'^[0-9a-fA-F]{12,64}$', a.binary_sha):
        print('restart_cert: --binary-sha must be 12..64 hex')
        return 2
    r = subprocess.run(['git', 'rev-parse', '--verify', '-q', f'{a.commit}^{{commit}}'], cwd=ROOT, capture_output=True, text=True, timeout=300)
    if r.returncode != 0:
        print(f'restart_cert: {a.commit!r} is not a commit of this repository')
        return 2
    commit = r.stdout.strip()
    if not Path(a.runs).is_dir():
        print(f'restart_cert: no runs directory {a.runs}')
        return 2
    runs = load_runs(a.runs)
    name, rej = certify(runs, commit, a.binary_sha)
    ok = run_ok(runs[name]) if name else None
    f7 = storecheck_gate(load_storecheck(a.storecheck_dir), _round_start()) if a.install else None
    if f7 is not None and not f7[0]:
        rej = [('F7', f7[1])] + rej
        name_ok = None
    else:
        name_ok = name
    if a.json:
        print(json.dumps({'commit': commit, 'binary_sha': a.binary_sha, 'certified_by': name, 'run_ok': ok,
                          'install_gate': ({'ok': f7[0], 'why': f7[1]} if f7 else None),
                          'rejected_newest': rej[:10], 'runs_seen': len(rej) + (1 if name else 0)}, indent=1))
        return 0 if name_ok else 1
    if f7 is not None:
        print(('F7 PASS ' if f7[0] else 'F7 FAIL ') + f7[1])
    if name:
        print(f'certified by {name} (full pipeline: {", ".join(FULL_STAGES)} PASS, no code-stage FAIL; clean tree; '
              f'head contains {commit[:12]}; the run\'s own done ok={ok})')
    else:
        print('none')
        for n, why in rej[:5]:
            print(f'  {n}: {why}')
        print(f'  ({len(rej)} run(s) checked, none certifies {commit[:12]})')
    return 0 if name_ok else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
