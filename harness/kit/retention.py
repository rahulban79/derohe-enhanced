#!/usr/bin/env python3
"""retention.py (R36 B375, HT-08) — the runtime retention policy: newest N per record family, plus every cited record.

harness/runtime/ grows by every capture (tooling_<ts>.json, coverage_<ts>.json, event_scenarios_<ts>.json, ...), and
until R36 nothing decided which records may go. The policy: a record is KEPT when it is one of the newest KEEP_N of
its family (the file name with its timestamp folded: tooling_<TS>.json), or when its name is CITED anywhere the
evidence lives (both rfts, harness/round.json, harness/loop/** text, and every other runtime record, so a record a
record cites is kept). Everything else is a candidate. Dry-run is the default: it only lists. --apply deletes only
UNTRACKED candidates (a tracked record leaves the tree by a commit, which is the coordinator's), and never a cited one.

  python3 -I harness/kit/retention.py [--keep 5] [--json]   # dry run: kept / candidates (tracked and untracked)
  python3 -I harness/kit/retention.py --apply [--keep 5]    # delete the untracked candidates only
KAT harness/kat/test_retention_r36a.py.
"""
import json, re, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
RUNTIME = 'harness/runtime'
KEEP_N = 5
TS_RX = re.compile(r'\d{8}(?:T\d{4,6})?Z?')
CITE_SOURCES = ('artifacts/dero-rft.md', 'artifacts/dero-game-theory-rft.md', 'harness/round.json')
CITE_GLOBS = ('harness/loop/**/*.json', 'harness/loop/**/*.jsonl', 'harness/loop/**/*.md', 'harness/runtime/**/*.json',
              'harness/runtime/**/*.txt', 'harness/runtime/**/*.md', 'harness/areas.json', 'harness/model/**/*.json')


def family(name):
    """the family key of a record name: its timestamps folded. Pure."""
    return TS_RX.sub('<TS>', name)


def plan(files, cited, tracked, keep_n=KEEP_N):
    """{'keep': [...], 'cited': [...], 'delete': [...untracked candidates], 'tracked_candidates': [...]} over `files`
    (repo-relative runtime paths). A file is kept when it is among the newest keep_n of its family (names sort by
    their timestamps) or its NAME is in the set `cited`. Only a file without a timestamp in its name is always kept (it
    is a current-state file, not a series). Pure."""
    fams = {}
    for f in files:
        n = Path(f).name
        if not TS_RX.search(n):
            continue
        fams.setdefault((str(Path(f).parent), family(n)), []).append(f)
    newest = set()
    for fs in fams.values():
        newest.update(sorted(fs, key=lambda x: Path(x).name)[-keep_n:])
    keep, kept_cited, delete, trk = [], [], [], []
    for f in sorted(files):
        n = Path(f).name
        if not TS_RX.search(n) or f in newest:
            keep.append(f)
        elif n in cited:
            kept_cited.append(f)
        elif f in tracked:
            trk.append(f)
        else:
            delete.append(f)
    return {'keep': keep, 'cited': kept_cited, 'delete': delete, 'tracked_candidates': trk}


NAME_RX = re.compile(r'[\w.+-]+\.(?:json|jsonl|txt|md|log|csv|html|gz|tar|bundle)\b')


def cite_sources(root=ROOT):
    """[(rel path, text)] of the citation corpus. Reads files."""
    root = Path(root)
    out, seen = [], set()
    for p in [root / q for q in CITE_SOURCES] + [p for g in CITE_GLOBS for p in sorted(root.glob(g))]:
        r = str(p.relative_to(root))
        if r in seen or not p.is_file():
            continue
        seen.add(r)
        try:
            if p.stat().st_size <= 20 * 1024 * 1024:
                out.append((r, p.read_text(errors='replace')))
        except OSError:
            continue
    return out


def cited_by_others(files, sources):
    """the names of `files` that some source OTHER than the file itself names (a record never keeps itself). Pure."""
    want = {Path(f).name: f for f in files}
    out = set()
    for rel, text in sources:
        for n in set(NAME_RX.findall(text)) & set(want):
            if want[n] != rel:
                out.add(n)
    return out


def runtime_files(root=ROOT):
    return sorted(str(p.relative_to(root)) for p in (Path(root) / RUNTIME).glob('*') if p.is_file())


def tracked_files(root=ROOT):
    r = subprocess.run(['git', 'ls-files', '-z', '--', RUNTIME], cwd=str(root), capture_output=True, timeout=120)
    if r.returncode != 0:
        raise RuntimeError(f'git ls-files rc {r.returncode}')
    return {x for x in r.stdout.decode().split('\0') if x}


def apply(root, p):
    """delete p['delete'] (untracked, uncited candidates) and nothing else; returns the deleted paths."""
    gone = []
    for f in p['delete']:
        q = Path(root) / f
        if q.is_file():
            q.unlink()
            gone.append(f)
    return gone


def main(argv):
    if {'-h', '--help'} & set(argv):
        print(__doc__)
        return 0
    keep_n = int(argv[argv.index('--keep') + 1]) if '--keep' in argv else KEEP_N
    try:
        files = runtime_files(ROOT)
        names = cited_by_others(files, cite_sources(ROOT))
        p = plan(files, names, tracked_files(ROOT), keep_n)
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as e:
        print(f'retention: unreadable ({type(e).__name__}: {e})')
        return 2
    if '--json' in argv:
        print(json.dumps({k: (v if k == 'delete' else len(v)) for k, v in p.items()}, indent=1))
    print(f"retention (keep newest {keep_n} per family + cited): {len(files)} runtime files · keep {len(p['keep'])} · "
          f"cited {len(p['cited'])} · untracked candidates {len(p['delete'])} · tracked candidates "
          f"{len(p['tracked_candidates'])} (a commit, the coordinator's){'' if '--apply' in argv else ' · dry run'}")
    if '--apply' in argv:
        gone = apply(ROOT, p)
        print(f'retention: deleted {len(gone)} untracked file(s)')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
