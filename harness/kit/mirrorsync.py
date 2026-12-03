#!/usr/bin/env python3
"""mirrorsync.py — r34 (INF-H12): the memory-mirror drift becomes an action and a gate instead of a number.

memory-mirror/ is the scrubbed in-repo copy of the session memory (rft §0.9 rule 5, B88): tools/memory-mirror/
backup_memory.sh writes a private versioned stamp OUTSIDE the repo, then sync_mirror.py rebuilds memory-mirror/ from it
through pubscrub and refuses any file that still carries a private identifier; MANIFEST.sha256 binds each mirror file
to its source hash. tooling_intel.mirror_drift counts the files out of step ("0 required at round end"), but the
count was report-only: tooling_intel's exit 5 is an allowed S7 code, no gate read it, and the mirror sat 4 days
behind (last sync e47661a9, 2026-11-14; drift 8 in tooling_20261118T103427.json while that pipeline PASSED; 9 when
this tool was written).

  python3 -I harness/kit/mirrorsync.py --check   # each drifted file with its reason and the command that fixes it;
                                                 # exit 0 drift 0 (or SKIP: no memory dir on this box) · 5 drift
  python3 -I harness/kit/mirrorsync.py --sync    # run backup_memory.sh --repo <this tree> (private stamp + scrubbed
                                                 # mirror), then --check; exit as --check, 3 the sync tool failed

r34 WS1: --check also requires the entries of sync_mirror.REQUIRED_ENTRIES (the child rft mirror, the standing O9
lock-supply objective and, since the R34 integration, the value-to-miners, audit-integrity and coherence entries) in memory-mirror/ and in its MANIFEST: a missing one is drift, in this tree, with or without a
memory dir on this box.

regen_round --apply runs --sync before its regeneration, and its page gates run --check ('memory mirror'), so the round
close cannot pass with a stale mirror; a file refused for a private identifier stays drift and is named by file only
(nothing here prints memory contents).
"""
import importlib.util, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
TOOLING = 'harness/intel/tooling_intel.py'
BACKUP = 'tools/memory-mirror/backup_memory.sh'
MIRROR = 'memory-mirror'
FIX = f'bash {BACKUP} --repo <repo root>   (or: python3 -I harness/kit/mirrorsync.py --sync), then commit {MIRROR}/'


def _tooling(root=ROOT):
    spec = importlib.util.spec_from_file_location(f'ms_tooling_{abs(hash(str(root)))}', Path(root) / TOOLING)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def advice(reason):
    """the action for one mirror_drift reason line ('<file>: <why>'). Pure."""
    why = reason.split(': ', 1)[-1]
    if 'private identifier' in why or 'refused by the scrub' in why:
        return 'scrub the SOURCE memory file (a private identifier survives pubscrub; sync_mirror refuses it), then sync'
    if 'over the' in why and 'target (HT-14)' in why:
        return 'compact the SOURCE MEMORY.md (merge the round lines, shorten descriptions, keep every link), then sync'
    if 'required entry' in why:
        return 'write the memory entry (round-close memory step), then sync: the mirror must carry it (r34 WS1)'
    if 'hand-edited' in why or 'in the mirror but not in the manifest' in why:
        return 'never edit memory-mirror/ by hand: sync (it rewrites the mirror from the source)'
    return 'sync'


SYNC_MIRROR = 'tools/memory-mirror/sync_mirror.py'


def required_entries(root=ROOT):
    """R35 B372 (HT-13): sync_mirror.REQUIRED_ENTRIES of `root`, loaded from that file: the gate and the sync read ONE
    list (this was a literal copy marked '# = sync_mirror.REQUIRED_ENTRIES'; a new required entry added to one file
    only would make the gate and the sync disagree in silence). () when the tree has no sync_mirror.py."""
    f = Path(root) / SYNC_MIRROR
    if not f.is_file():
        return ()
    spec = importlib.util.spec_from_file_location(f'ms_sync_mirror_{abs(hash(str(f)))}', f)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return tuple(m.REQUIRED_ENTRIES)


REQUIRED = required_entries(ROOT)


def required_drift(root=ROOT, required=REQUIRED):
    """['<file>: required ...'] for each required entry missing from memory-mirror/ or its MANIFEST. Reads files only."""
    m = Path(root) / MIRROR
    man = (m / 'MANIFEST.sha256').read_text() if (m / 'MANIFEST.sha256').is_file() else ''
    listed = {l.split()[-1] for l in man.splitlines() if l.strip()}
    out = []
    for n in required:
        if not (m / n).is_file():
            out.append(f'{n}: required entry missing from the mirror')
        elif n not in listed:
            out.append(f'{n}: required entry in the mirror but not in the manifest')
    return out


def index_target(root=ROOT):
    """tooling_intel's INDEX_TARGET_BYTES read from its one definition line (a fake tooling module of a KAT has none),
    else None. Reads one file."""
    import re
    try:
        m = re.findall(r'^INDEX_TARGET_BYTES = (\d+)\b', (Path(root) / TOOLING).read_text(encoding='utf-8'), re.M)
    except OSError:
        return None
    return int(m[0]) if len(m) == 1 else None


def index_size_drift(index, limit):
    """['MEMORY.md: ...'] when the index is over `limit` bytes (a limit of None: the tooling module has no target, so
    the check cannot be judged and is drift). Reads one file."""
    if limit is None:
        return ['MEMORY.md: index size target unknown (tooling_intel.INDEX_TARGET_BYTES missing)']
    try:
        n = Path(index).stat().st_size
    except OSError:
        return []
    return [f'MEMORY.md: index {n} B over the {limit} B target (HT-14): compact it, every pointer kept'] if n > limit else []


def check(root=ROOT, mdir=None, T=None, required=None):
    """(rc, lines): rc 0 drift 0 or SKIP (no memory dir), 5 drift. Reads files only. required: the entries this mirror
    must carry (default: REQUIRED for this repository, none for another root such as a KAT fixture)."""
    T = T or _tooling(root)
    mdir = Path(mdir) if mdir else T.default_memory_dir()
    if required is None:
        required = REQUIRED if Path(root).resolve() == ROOT.resolve() else ()
    req = required_drift(root, required)
    # ── R36 B372 (HT-14, lane L4): the memory index size is drift too: the live index where the memory lives, else
    # the mirror's copy; the limit is tooling_intel.INDEX_TARGET_BYTES (one source)
    req += index_size_drift(mdir / 'MEMORY.md' if mdir.is_dir() else Path(root) / MIRROR / 'MEMORY.md',
                            getattr(T, 'INDEX_TARGET_BYTES', None) or index_target())
    if not mdir.is_dir():
        if req:
            return 5, [f'DRIFT {r} -> {advice(r)}' for r in req] + [f'mirrorsync: drift {len(req)} (required entries) · fix: {FIX}']
        return 0, [f'mirrorsync: SKIP (no memory dir on this box: {mdir.name}); the drift is judged where the memory lives']
    n, reasons = T.mirror_drift(mdir, Path(root) / MIRROR)
    reasons = list(reasons) + [r for r in req if r.split(':')[0] not in ' '.join(reasons)]
    n = max(n, len(reasons)) if req else n
    lines = [f'DRIFT {r} -> {advice(r)}' for r in reasons]
    lines.append(f'mirrorsync: drift {n}' + (f' · fix: {FIX}' if n else ' · mirror current'))
    return (5 if n else 0), lines


def sync(root=ROOT, run=None):
    """run backup_memory.sh --repo root; returns its rc (injectable `run(argv)` -> rc for the KAT)."""
    tool = Path(root) / BACKUP
    if not tool.is_file():
        return None
    run = run or (lambda argv: subprocess.run(argv, cwd=str(root), timeout=600).returncode)
    return run(['nice', '-n', '15', 'bash', str(tool), '--repo', str(Path(root).resolve())])


def main(argv):
    if not argv or {'-h', '--help'} & set(argv):
        print(__doc__)
        return 0
    if argv[0] == '--sync':
        T = _tooling(ROOT)
        if not T.default_memory_dir().is_dir():
            print('mirrorsync: SKIP (no memory dir on this box)')
            return 0
        rc = sync(ROOT)
        if rc is None:
            print(f'mirrorsync: no {BACKUP} in this tree')
            return 3
        if rc not in (0, 1):                 # sync_mirror 1 = a file refused (the others mirrored): --check names it
            print(f'mirrorsync: {BACKUP} exit {rc}')
            return 3
        rc2, lines = check(ROOT, T=T)
        print('\n'.join(lines))
        return rc2
    if argv[0] == '--check':
        rc, lines = check(ROOT)
        print('\n'.join(lines))
        return rc
    print('usage: mirrorsync.py --check | --sync')
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
