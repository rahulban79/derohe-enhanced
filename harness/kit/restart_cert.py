#!/usr/bin/env python3
"""restart_cert.py — r34h GT-B106 (artifacts/dero-game-theory-rft.md §7 GT-B106): before a derod restart notification,
name the FULL pipeline run that certifies the binary's source commit, or say "none".

A run (harness/loop/runs/pipeline_<TS>.jsonl, one JSON event per line, written by harness/pipeline/fix_build_verify.py
event()) certifies commit C when:
  F1 it is FULL: every stage of FULL_STAGES ('test', 'mutate' = the Go mutations, 'kats') has a PASS event and none
     has a FAIL event in that run (a project-only, kats-only or test-only run is not full);
  F2 it ended: a 'done' 'END' event (a run still running or killed before its end is not counted; a later stage such
     as 'project' may have failed: the run's ok is reported, the code checks of F1 are what certify);
  F3 its recorded head CONTAINS C: the run names its head (a 'head' or 'commit' field on the 'run' 'BEGIN' event, or
     on any event of stage 'run' / 'done'; a 40- or 7+-hex value) and C is an ancestor of (or equal to) that head
     (git merge-base --is-ancestor C head). A run that names no head certifies nothing (its head is unknown, never
     guessed from the time stamp), a run on an OLDER head (one that does not contain C) certifies nothing;
  F4 with --binary-sha S (>= 12 hex): some event of stage 'build' or 'install' in the run carries a string value
     starting with S (the run built / installed that binary). Without --binary-sha F4 is not applied.
  F5 (R34 GT-B106) the tree was clean: the 'run' 'BEGIN' event's `dirty` (fix_build_verify.run_head(): tracked files
     changed when the run began) is not true. A dirty tree certifies no commit (the run tested uncommitted code); a
     BEGIN event that says dirty null (git could not tell) certifies nothing either. A BEGIN event without the key (an
     older writer) is not refused by F5.
The newest certifying run (by its file time stamp) is named.

Status 2026-11-22: fix_build_verify.py's 'run' 'BEGIN' event now carries head and dirty (**run_head()), so runs from
that writer on can certify; older runs record no head and certify nothing (F3).

  python3 -I harness/kit/restart_cert.py --commit C [--binary-sha S] [--runs DIR] [--json]
Exit 0 a run certifies C (its name is printed) · 1 none (printed "none" and why) · 2 usage / input error (bad commit,
no runs directory, git unavailable).
"""
import argparse, json, re, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
RUNS = ROOT / 'harness/loop/runs'
FULL_STAGES = ('test', 'mutate', 'kats')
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
    """F5: the 'run' 'BEGIN' event's dirty flag: True / False / None (git could not tell), or 'absent' when that event
    has no dirty key (an older writer). Pure."""
    for e in events:
        if e.get('stage') == 'run' and e.get('status') == 'BEGIN':
            return e['dirty'] if 'dirty' in e else 'absent'
    return 'absent'


def is_full(events):
    """(F1 and F2, why-not). Pure."""
    st = {}
    for e in events:
        s = e.get('stage')
        if s in FULL_STAGES and e.get('status') in ('PASS', 'FAIL'):
            st.setdefault(s, set()).add(e['status'])
    missing = [s for s in FULL_STAGES if 'PASS' not in st.get(s, set())]
    failed = [s for s in FULL_STAGES if 'FAIL' in st.get(s, set())]
    if missing or failed:
        return False, f'not full: no PASS for {missing}' + (f', FAIL in {failed}' if failed else '')
    if not any(e.get('stage') == 'done' and e.get('status') == 'END' for e in events):
        return False, 'not ended (no done END event)'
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
        if dirty is True or dirty is None:
            rejected.append((name, 'began on a dirty tree (F5: tested uncommitted code, certifies no commit)' if dirty
                             else 'its BEGIN event cannot say whether the tree was clean (F5: dirty null)'))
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


def load_runs(d):
    return {p.stem: read_events(p) for p in sorted(Path(d).glob('pipeline_*.jsonl'))}


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--commit', required=True)
    ap.add_argument('--binary-sha', default=None)
    ap.add_argument('--runs', default=str(RUNS))
    ap.add_argument('--json', action='store_true')
    a = ap.parse_args(argv)
    if a.binary_sha is not None and not re.match(r'^[0-9a-fA-F]{12,64}$', a.binary_sha):
        print('restart_cert: --binary-sha must be 12..64 hex')
        return 2
    r = subprocess.run(['git', 'rev-parse', '--verify', '-q', f'{a.commit}^{{commit}}'], cwd=ROOT, capture_output=True, text=True)
    if r.returncode != 0:
        print(f'restart_cert: {a.commit!r} is not a commit of this repository')
        return 2
    commit = r.stdout.strip()
    if not Path(a.runs).is_dir():
        print(f'restart_cert: no runs directory {a.runs}')
        return 2
    name, rej = certify(load_runs(a.runs), commit, a.binary_sha)
    if a.json:
        print(json.dumps({'commit': commit, 'binary_sha': a.binary_sha, 'certified_by': name,
                          'rejected_newest': rej[:10], 'runs_seen': len(rej) + (1 if name else 0)}, indent=1))
    elif name:
        print(f'certified by {name} (full pipeline: {", ".join(FULL_STAGES)} PASS; head contains {commit[:12]})')
    else:
        print('none')
        for n, why in rej[:5]:
            print(f'  {n}: {why}')
        print(f'  ({len(rej)} run(s) checked, none certifies {commit[:12]})')
    return 0 if name else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
