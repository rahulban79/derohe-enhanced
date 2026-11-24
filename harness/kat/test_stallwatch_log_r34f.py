#!/usr/bin/env python3
"""test_stallwatch_log_r34f.py — KAT: a stallwatch launched without --log still starts and logs next to its cmd file
(R34f, 2026-11-22: the GT-B69 watcher was launched without --log, died on argparse's usage error in stallwatch.out,
and the mainnet sponsor run ran unwatched; nobody read the watcher's start line).

  W1 no --log: parse succeeds and the log is <dir of --cmd-file>/stallwatch.log
  W2 an explicit --log is kept
  W4 a --cmd-file inside the repo without --log is refused (the default log would land in the tracked tree)
  W3 --done naming an existing directory is refused (2026-11-22 09:14: the round-state dir as --done ended the watcher
     at its first step); a marker file path passes
Planted defects: --log required again (the launch dies); a directory as --done accepted.
  python3 -I harness/kat/test_stallwatch_log_r34f.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SW = ROOT / 'harness/kit/stallwatch.py'


def load(src=None):
    spec = importlib.util.spec_from_file_location('sw_log_kat', SW)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SW)
    exec(compile(src if src is not None else SW.read_text(), str(SW), 'exec'), m.__dict__)
    return m


def kats(m):
    out = []
    with tempfile.TemporaryDirectory() as d:
        cmd = Path(d) / 'job.cmd'
        cmd.write_text('true\n')
        base = ['--match', 'playbooks/x_job.py', '--cmd-file', str(cmd)]
        try:
            a = m.parse(base)
            ok = Path(a.log) == cmd.resolve().parent / 'stallwatch.log'
            d1 = a.log
        except SystemExit as e:
            ok, d1 = False, f'SystemExit {e.code}'
        out.append(('W1', ok, d1))
        try:
            a = m.parse(base + ['--log', str(Path(d) / 'mine.log')])
            out.append(('W2', a.log == str(Path(d) / 'mine.log'), a.log))
        except SystemExit as e:
            out.append(('W2', False, f'SystemExit {e.code}'))
        import contextlib, io
        with contextlib.redirect_stderr(io.StringIO()):
            try:
                m.parse(base + ['--done', d])
                w3a = False
            except SystemExit:
                w3a = True
        try:
            m.parse(base + ['--done', str(Path(d) / 'job.DONE')])
            w3b = True
        except SystemExit:
            w3b = False
        out.append(('W3', w3a and w3b, (w3a, w3b)))
        # W4 (R34 close): a cmd file inside the repo with no --log is refused (the default would write into the tree)
        with contextlib.redirect_stderr(io.StringIO()):
            try:
                m.parse(['--match', 'playbooks/x_job.py', '--cmd-file', str(SW)])
                w4 = False
            except SystemExit:
                w4 = True
        out.append(('W4', w4, w4))
    return out


MUTANTS = [("    if not a.log:\n", "    if not a.log:\n        p.error('--log is required')\n", '--log required again'),
           ("    if a.done and Path(a.done).is_dir():\n", "    if False:\n", 'a directory as --done accepted'),
           ("        if Path(a.log).resolve().is_relative_to(repo):\n", "        if False:\n", 'a default log inside the repo accepted')]


def main():
    import contextlib, io
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {d}")
    src = SW.read_text()
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        with contextlib.redirect_stderr(io.StringIO()):
            dead = not all(ok for _, ok, _ in kats(load(src.replace(a, b))))
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34f stallwatch default-log KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
