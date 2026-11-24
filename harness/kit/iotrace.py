#!/usr/bin/env python3
"""iotrace.py — r34 (INF-H2 prototype): the files one Python pipeline step READS and WRITES inside the repo, measured.

Lessons 14 and 40 (dero-game-theory-rft §10) were found by hand after failed pipeline runs: a step rewrote a record
that an EARLIER page render or a LATER KAT depended on. The order rule ("a page's KAT runs after the last step that
rewrites the page or its inputs") can only be checked when every step's read and write sets are known. This wrapper
measures them for a Python step with a CPython audit hook, then runs the step unchanged via runpy:
  reads / writes   `open` events (path + mode / flags; a write is any of w a x + or O_WRONLY / O_RDWR / O_CREAT /
                   O_TRUNC / O_APPEND) and `os.rename` (its destination is a write), repo-relative, __pycache__ / .git /
                   .pyc ignored; a file both read and written is listed under read_and_written, not reads
  writes_by_subprocess  the files a subprocess changed: a tree_stat() (mtime_ns, size) diff of the repo before and
                   after the step, minus the hook's own writes; subprocess READS are not seen (only the step's own)
  subprocesses     the first 50 `subprocess.Popen` command lines (200 chars each)
  rc               the step's exit code (SystemExit), so a traced step still reports its verdict
Record: {step, rc, reads, writes, writes_by_subprocess, read_and_written, subprocesses}.
r34 GT-B56: this docstring said subprocesses were "listed but not traced" and named neither the tree diff nor the
rename events that trace() (below) records; it now states what the record holds.

  python3 -I harness/kit/iotrace.py --out TRACE.json -- harness/kat/test_gt_page_r33.py [args...]
  python3 -I harness/kit/iotrace.py --order T1.json T2.json ...   # in pipeline order: exit 4 when a step reads a file a
                                                                  # LATER step writes (the lesson-40 class), else 0
Library + command; no network, no writes except --out.
"""
import json, os, runpy, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
IGNORE = ('__pycache__', '.git/', '/.pyc')


def rel(p):
    try:
        r = Path(os.path.abspath(os.fsdecode(p))).relative_to(ROOT)
    except (ValueError, TypeError):
        return None
    s = str(r)
    return None if any(x in s for x in IGNORE) or s.endswith('.pyc') else s


def is_write(mode, flags):
    if isinstance(mode, str) and any(c in mode for c in 'wax+'):
        return True
    return isinstance(flags, int) and bool(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND))


def tree_stat(root=ROOT):
    """{rel path: (mtime_ns, size)} of every file under root except .git and __pycache__ (~0.06 s for 11k files)."""
    out = {}
    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if d not in ('.git', '__pycache__')]
        for f in fn:
            q = os.path.join(dp, f)
            try:
                st = os.stat(q)
            except OSError:
                continue
            out[os.path.relpath(q, root)] = (st.st_mtime_ns, st.st_size)
    return out


def changed(before, after):
    """paths created, modified or removed between two tree_stat() maps. Pure."""
    return sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))


def trace(argv):
    reads, writes, procs = set(), set(), []
    before = tree_stat()

    def hook(ev, args):
        if ev == 'open' and args:
            r = rel(args[0]) if isinstance(args[0], (str, bytes, os.PathLike)) else None
            if r:
                (writes if is_write(args[1] if len(args) > 1 else None, args[2] if len(args) > 2 else None) else reads).add(r)
        elif ev == 'os.rename' and len(args) >= 2:
            r = rel(args[1])
            if r:
                writes.add(r)
        elif ev == 'subprocess.Popen' and len(args) >= 2:
            procs.append(' '.join(map(str, args[1]))[:200] if isinstance(args[1], (list, tuple)) else str(args[1])[:200])

    sys.addaudithook(hook)
    sys.argv = list(argv)
    rc = 0
    try:
        runpy.run_path(argv[0], run_name='__main__')
    except SystemExit as e:
        rc = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
    sub_writes = set(changed(before, tree_stat())) - writes      # writes by subprocesses (not seen by the hook)
    writes |= sub_writes
    return {'step': ' '.join(argv), 'rc': rc, 'reads': sorted(reads - writes), 'writes': sorted(writes),
            'writes_by_subprocess': sorted(sub_writes),
            'read_and_written': sorted(reads & writes), 'subprocesses': procs[:50]}


def order_violations(traces):
    """[(reader step, file, later writer step)] for traces in pipeline order. Pure."""
    out = []
    for i, t in enumerate(traces):
        rs = set(t['reads']) | set(t.get('read_and_written', []))
        for u in traces[i + 1:]:
            for f in sorted(rs & set(u['writes'])):
                out.append((t['step'], f, u['step']))
    return out


def main(argv):
    if not argv or {'-h', '--help'} & set(argv):
        print(__doc__)
        return 0
    if argv[0] == '--order':
        v = order_violations([json.loads(Path(p).read_text()) for p in argv[1:]])
        for r, f, w in v:
            print(f'ORDER  {r}  reads  {f}  which the later step  {w}  writes')
        print(f'iotrace order: {len(v)} violation(s)')
        return 4 if v else 0
    if argv[0] != '--out' or '--' not in argv:
        print('usage: iotrace.py --out TRACE.json -- step.py [args]')
        return 2
    out = Path(argv[1])
    res = trace(argv[argv.index('--') + 1:])
    sys.audit  # noqa: B018 (hooks cannot be removed; the write below is the tracer's own and is not recorded as a step write)
    out.write_text(json.dumps(res, indent=1))
    return 0


if __name__ == '__main__':
    code = main(sys.argv[1:])
    sys.stdout.flush()
    os._exit(code if isinstance(code, int) else 0)
