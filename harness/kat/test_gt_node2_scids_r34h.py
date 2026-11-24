#!/usr/bin/env python3
"""test_gt_node2_scids_r34h.py — KAT: node2_check A4's SCID list from an explicit caller-written file outside the
repository, A4 read at one topoheight, and no header asked under the node floors (R34 GT-B89 / GT-B88, D-GT-75,
2026-11-22; harness/gametheory/node2_check.py). Offline: the fake nodes of test_gt_node2_r34 (loaded from that KAT),
a temp dir outside the tree; nothing is written to the tree.

  S1 read_scids refuses a path inside the repository (nothing read), a line that is not a 64-hex SCID, an empty list;
     it keeps '#' comments out, lower-cases and de-duplicates
  S2 the file supply_lock.export_scids writes (outside the repository, 0600) is read back to the same list
  S3 live(): A4's GetSC on BOTH nodes carries the one common topoheight (top), the record names it, and no block
     header under max(node floors) = 7,930,057 is asked of either node
  S4 main(): a --scids path inside the repository exits 2 before any node is read
Planted defects: a list inside the repository accepted; a non-SCID line accepted; an empty list accepted; A4 read at
each node's tip; the header search starts at 0.
  python3 -I harness/kat/test_gt_node2_scids_r34h.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import contextlib, importlib.util, io, os, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/gametheory/node2_check.py'
SL = ROOT / 'harness/gametheory/supply_lock.py'
BASE_KAT = ROOT / 'harness/kat/test_gt_node2_r34.py'
TMP = Path(tempfile.mkdtemp(prefix='kat_n2scids_'))
os.environ.update(GT_HOME=str(TMP / 'home'), DERO_RECORD_OUTBOX=str(TMP / 'box'))


def load(path, src=None):
    for sub in ('playbooks', 'harness/gametheory'):
        if str(ROOT / sub) not in sys.path:
            sys.path.insert(0, str(ROOT / sub))
    spec = importlib.util.spec_from_file_location(f'kn2s_{path.stem}_{uuid.uuid4().hex[:6]}', path)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(path)
    exec(compile(src if src is not None else path.read_text(), str(path), 'exec'), m.__dict__)
    return m


def guard(fn):
    try:
        return fn()
    except Exception as ex:  # noqa: BLE001
        return False, f'CRASH {type(ex).__name__}: {ex}'


def refused(fn):
    try:
        fn()
        return False
    except Exception as ex:  # noqa: BLE001 — only a refusal counts; a read attempt (no such file) is not one
        return isinstance(ex, ValueError) and 'refused' in str(ex)


def kats(m):
    out = []
    A, B = 'ab' * 32, 'cd' * 32

    def s1():
        inside = refused(lambda: m.read_scids(ROOT / 'harness/runtime/never_written_scids.txt'))
        f = TMP / f'l_{uuid.uuid4().hex[:6]}.txt'
        f.write_text(f'# list\n{A.upper()}\n{B}\n{A}\n\n')
        got = m.read_scids(f)
        g = TMP / f'b_{uuid.uuid4().hex[:6]}.txt'
        g.write_text(f'{A}\nnot-a-scid\n')
        badline = refused(lambda: m.read_scids(g))
        e = TMP / f'e_{uuid.uuid4().hex[:6]}.txt'
        e.write_text('# nothing\n\n')
        empty = refused(lambda: m.read_scids(e))
        return inside and got == [A, B] and badline and empty, (inside, got == [A, B], badline, empty)
    out.append(('S1',) + tuple(guard(s1)))

    def s2():
        sl = load(SL)
        p = sl.export_scids(TMP / 'private' / f'live_{uuid.uuid4().hex[:6]}.txt', [B, A, A])
        return m.read_scids(p) == [A, B] and (p.stat().st_mode & 0o777) == 0o600, (m.read_scids(p), oct(p.stat().st_mode & 0o777))
    out.append(('S2',) + tuple(guard(s2)))

    def s3():
        K = load(BASE_KAT)
        logs = {'n1': [], 'n2': []}

        class LNode(K.FakeNode):
            def __init__(self, name, *a, **k):
                super().__init__(*a, **k)
                self.name = name

            def __call__(self, method, params=None):
                logs[self.name].append((method, dict(params or {})))
                return super().__call__(method, params)
        top = 7930500
        r = K.run_live(m, LNode('n1', 0, top, started=1000),
                       LNode('n2', 7930057, top, peers=('peer-b.example:18089',), started=5000, pruned=7930057))
        common = r['sc']['read_at_topoheight']
        sc_t = {n: [p.get('topoheight') for mm, p in lg if mm == 'DERO.GetSC'] for n, lg in logs.items()}
        low = [p['topoheight'] for lg in logs.values() for mm, p in lg
               if mm == 'DERO.GetBlockHeaderByTopoHeight' and int(p['topoheight']) < 7930057]
        ok = (r['ok'] and common == r['headers']['top'] and sc_t['n1'] == [common, common] and sc_t['n2'] == [common, common]
              and not low)
        return ok, (r['checks'], common, sc_t, low[:5])
    out.append(('S3',) + tuple(guard(s3)))

    def s4():
        called = []
        m.live = lambda *a, **k: called.append(1)
        with contextlib.redirect_stdout(io.StringIO()):
            rc = m.main(['--scids', str(ROOT / 'harness/runtime/never_written_scids.txt')])
        return rc == 2 and not called, (rc, called)
    out.append(('S4',) + tuple(guard(s4)))
    return out


MUTANTS = [
    ("    if inside:\n        raise ValueError(f'refused: the SCID list {path} is inside the repository')\n", "",
     'a list inside the repository accepted'),
    ("    if bad:\n        raise ValueError(", "    if False:\n        raise ValueError(", 'a non-SCID line accepted'),
    ("    if not out:\n        raise ValueError('refused: the SCID list is empty", "    if False:\n        raise ValueError('refused: the SCID list is empty",
     'an empty list accepted'),
    ("    p = {'code': True, 'variables': True, 'topoheight': int(top)}\n", "    p = {'code': True, 'variables': True}\n",
     "A4 read at each node's tip"),
    ("    first = first_topo(n2, top, floor)\n", "    first = first_topo(n2, top)\n", 'the header search starts at 0'),
]


def main():
    res = kats(load(SRC))
    for k, ok, d in res:
        print(f"{'ok  ' if ok is True else 'FAIL'} {k} {str(d)[:240] if d else ''}")
    src = SRC.read_text()
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            r = kats(load(SRC, src.replace(a, b)))
        except Exception as e:  # noqa: BLE001 — a crash is INVALID, not CAUGHT
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        bad = [(k, d) for k, ok, d in r if ok is not True]
        if bad and all(str(d).startswith('CRASH') for _, d in bad):
            print(f'  INVALID  {why}: crash {bad[0][1][:120]}')
            continue
        caught += bool(bad)
        print(f"  {'caught  ' if bad else 'SURVIVED'} {why}")
    good = all(ok is True for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34h node2 SCID list KATs: {sum(ok is True for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
