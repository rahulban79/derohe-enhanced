#!/usr/bin/env python3
"""test_consensus_compare_r34h.py — KAT: consensus_intel compare, node 1 vs node 2 block headers field by field over
topoheights >= max(both node floors) (R34 GT-B91, D-GT-75, 2026-11-22; harness/intel/consensus_intel.py compare_nodes and
the `compare` command). Offline: two fake nodes, a temp --out; nothing is written to the tree.

  C1 agreeing nodes: agree, every header of [hi - window + 1, hi] checked (hi = min(tips) - 8), the range and both
     node fingerprints (prunedheight, floor) stated
  C2 node 2 with one header whose miners differ and one it does not serve: mismatch 1, absent 1, by_field names miners,
     first_diffs hold field names and 12-hex hash prefixes only (no miner address in the output); a node that only
     lacks one header does not agree either
  C3 a window reaching under node 2's floor (7,930,057) starts at the floor; --start under it is refused
     (gtlib.BelowFloor) before any header range is read; the CLI exits 2
  C4 the CLI writes --out and exits 0 (agree) / 4 (a difference); without --out it exits 2
Planted defects: the lower floor; the floor check dropped; hi from the higher tip; miners not compared; an absent
header counted as a match; agree ignores absent headers.
  python3 -I harness/kat/test_consensus_compare_r34h.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import contextlib, importlib.util, io, json, sys, tempfile, time, types, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/intel/consensus_intel.py'
TMP = Path(tempfile.mkdtemp(prefix='kat_ccmp_'))
ADDR = 'dero1qy' + 'x' * 58


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'kcc_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    m.time = types.SimpleNamespace(sleep=lambda s: None, time=time.time, strftime=time.strftime)
    return m


class Node:
    def __init__(self, tip, pruned, odd=None, missing=None):
        self.tip, self.pruned, self.odd, self.missing, self.log = tip, pruned, odd, missing, []

    def hdr(self, t):
        return {'topoheight': t, 'height': t, 'hash': f'{t:064x}', 'timestamp': t * 18000, 'difficulty': 1000, 'reward': 30750,
                'txcount': 0, 'major_version': 4, 'minor_version': 0, 'tips': [f'{t - 1:064x}'], 'fees': 0, 'sideblock': False,
                'orphan_status': False, 'depth': self.tip - t, 'first_seen_ms': t,
                'miners': [ADDR] * 9 + ([ADDR[:-1] + 'y'] if t == self.odd else [ADDR])}

    def __call__(self, method, params=None, url=None):
        p = params or {}
        self.log.append((method, p))
        if method == 'DERO.GetInfo':
            return {'topoheight': self.tip, 'height': self.tip, 'prunedheight': self.pruned, 'version': 'fake'}
        if method == 'DERO.GetBlockHeadersRange':
            return {'headers': [self.hdr(t) for t in range(int(p['start_topoheight']), int(p['end_topoheight']) + 1)
                                if t != self.missing]}
        raise RuntimeError(method)

    def ranges(self):
        return [(p['start_topoheight'], p['end_topoheight']) for m, p in self.log if m == 'DERO.GetBlockHeadersRange']


def two(n1, n2):
    return lambda m, p=None, url=None: (n1 if url == 'u1' else n2)(m, p)


def guard(fn):
    try:
        return fn()
    except Exception as ex:  # noqa: BLE001
        return False, f'CRASH {type(ex).__name__}: {ex}'


def kats(m):
    out = []
    gl = m._gtlib()

    def c1():
        n1, n2 = Node(7940108, 7498540), Node(7940100, 7930057)
        r = m.compare_nodes('u1', 'u2', 150, call=two(n1, n2), sleep_s=0)
        hi = 7940100 - 8
        ok = (r['agree'] and r['range'] == [hi - 149, hi] and r['headers']['checked'] == 150 and r['headers']['match'] == 150
              and r['floor'] == 7930057 and [x['floor'] for x in r['nodes']] == [7498540, 7930057])
        return ok, (r['range'], r['headers']['checked'], r['agree'])
    out.append(('C1',) + tuple(guard(c1)))

    def c2():
        n1, n2 = Node(7940108, 7498540), Node(7940108, 7930057, odd=7940050, missing=7940060)
        r = m.compare_nodes('u1', 'u2', 150, call=two(n1, n2), sleep_s=0)
        h = r['headers']
        txt = json.dumps(r)
        ra = m.compare_nodes('u1', 'u2', 150, call=two(Node(7940108, 7498540), Node(7940108, 7930057, missing=7940060)), sleep_s=0)
        ok = (not ra['agree'] and ra['headers']['mismatch'] == 0 and not r['agree'] and h['mismatch'] == 1 and h['absent'] == 1 and h['by_field'] == {'miners': 1, 'absent': 1}
              and [d['topoheight'] for d in h['first_diffs']] == [7940050, 7940060] and h['first_diffs'][0]['fields'] == ['miners']
              and 'dero1' not in txt and not m.leaks(txt) and all(len(x) <= 12 for d in h['first_diffs'] for x in d['hash12']))
        return ok, (h['mismatch'], h['absent'], h['by_field'], h['first_diffs'][:2])
    out.append(('C2',) + tuple(guard(c2)))

    def c3():
        n1, n2 = Node(7930208, 7498540), Node(7930208, 7930057)
        r = m.compare_nodes('u1', 'u2', 3000, call=two(n1, n2), sleep_s=0)
        clamped = r['range'][0] == 7930057 and min(s for s, _ in n1.ranges() + n2.ranges()) == 7930057
        n1b, n2b = Node(7930208, 7498540), Node(7930208, 7930057)
        try:
            m.compare_nodes('u1', 'u2', 150, start=7929000, call=two(n1b, n2b), sleep_s=0)
            ref = False
        except gl.BelowFloor:
            ref = True
        n1c, n2c = Node(7930208, 7498540), Node(7930208, 7930057)
        m.rpc = lambda method, params=None, url=None, timeout=60: two(n1c, n2c)(method, params, url)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc = m.main(['compare', '--rpc', 'u1', '--rpc2', 'u2', '--start', '7929000', '--out', str(TMP / 'c3.json')])
        ok = clamped and ref and not n1b.ranges() and not n2b.ranges() and rc == 2 and not n1c.ranges()
        return ok, (r['range'], ref, rc)
    out.append(('C3',) + tuple(guard(c3)))

    def c4():
        res = []
        for odd in (None, 7940050):
            n1, n2 = Node(7940108, 7498540), Node(7940108, 7930057, odd=odd)
            m.rpc = lambda method, params=None, url=None, timeout=60, n1=n1, n2=n2: two(n1, n2)(method, params, url)
            o = TMP / f'c4_{uuid.uuid4().hex[:6]}.json'
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc = m.main(['compare', '--rpc', 'u1', '--rpc2', 'u2', '--window', '150', '--out', str(o)])
            res.append((rc, o.exists() and json.loads(o.read_text())['agree']))
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc_no = m.main(['compare', '--rpc', 'u1', '--rpc2', 'u2'])
        return res == [(0, True), (4, False)] and rc_no == 2, (res, rc_no)
    out.append(('C4',) + tuple(guard(c4)))
    return out


MUTANTS = [
    ("    floor = max(f1, f2)\n", "    floor = min(f1, f2)\n", 'the lower floor'),
    ("    gl.floor_check(f'{url1} + {url2}', lo, floor=floor)\n", "    pass\n", 'the floor check dropped'),
    ("    hi = min(int(i1['topoheight']), int(i2['topoheight'])) - int(settle)\n",
     "    hi = max(int(i1['topoheight']), int(i2['topoheight'])) - int(settle)\n", 'hi from the higher tip'),
    ("                  'minor_version', 'tips', 'miners', 'fees', 'sideblock', 'orphan_status')",
     "                  'minor_version', 'tips', 'fees', 'sideblock', 'orphan_status')", 'miners not compared'),
    ("    if a is None or b is None:\n        return ['absent']\n", "    if a is None or b is None:\n        return []\n",
     'an absent header counted as a match'),
    ("'agree': out['mismatch'] == 0 and out['absent'] == 0 and out['checked'] > 0}",
     "'agree': out['mismatch'] == 0 and out['checked'] > 0}", 'agree ignores absent headers'),
]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok is True else 'FAIL'} {k} {str(d)[:240] if d else ''}")
    src = SRC.read_text()
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            r = kats(load(src.replace(a, b)))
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
    print(f'r34h consensus compare KATs: {sum(ok is True for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
