#!/usr/bin/env python3
"""test_hf4_gate_r36a.py — KAT: the round gate on the HF4 fork watch record is falsifiable (R36 rft §7 B336 / B184).
harness/intel/hf4_watch.py gate() + round_records(), read by run_gates.py G41.

Before R36 no gate read the hf4_watch record: R35 ran the watch by hand (r35_b184_watch_20261125.json) and nothing
failed when a round produced none. Offline: the records are synthetic dicts in a temp tree; no network, no RPC.

  K1  a network record of this round, newer than the round start, UNCHANGED with blocks_left >= 30,000 -> PASS
  K2  no record of this round (only the previous round's, even if fresh) -> FAIL
  K3  a record of this round older than the round start -> FAIL
  K4  a replay (source 'file', from --ls-remote-file) -> FAIL
  K5  no verdict / an unknown verdict -> FAIL; no estimate.blocks_left -> FAIL
  K6  blocks_left < 30,000 with verdict UNCHANGED or CHECK -> FAIL (contradicts the tool's own rule)
  K7  ESCALATE / CHECK -> PASS with 'REPORT TO THE USER' and the reasons in the detail
  K8  the newest fresh record decides (an older fresh ESCALATE does not hide a newer UNCHANGED, and vice versa)
  K9  round_records reads only <cur>_b184_watch_*.json, an unreadable file is skipped by gate (not a pass)
  K10 a record written by main() from --ls-remote-file carries source 'file' (so K4 holds for the real writer)
Planted defects: one per condition above (each anchor occurs exactly once in the module).
  python3 -I harness/kat/test_hf4_gate_r36a.py      exit 0 all pass and all caught · 1 otherwise
"""
import datetime, importlib.util, io, json, sys, tempfile, uuid
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/intel/hf4_watch.py'
TMP = Path(tempfile.mkdtemp(prefix='kat_hf4gate_'))
UTC = datetime.timezone.utc
START = datetime.datetime(2026, 11, 27, 13, 5, 6, tzinfo=UTC)


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'khg_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def rec(when, result='UNCHANGED', left=40_000, source='network', reasons=None):
    d = {'when': when.strftime('%Y-%m-%dT%H:%M:%SZ'), 'result': result, 'reasons': reasons or [],
         'estimate': {'tip': 8_000_000 - left, 'hf4_height': 8_000_000, 'blocks_left': left, 'eta_utc': 'x'}}
    if source is not None:
        d['source'] = source
    return d


LATER = START + datetime.timedelta(hours=5)
EARLIER = START - datetime.timedelta(hours=5)


def checks(m):
    """[(name, ok)] — every K must hold on the real module."""
    out = []
    g = m.gate
    ok, det = g('r36', START, [('r36_b184_watch_20261128.json', rec(LATER))])
    out.append(('K1 fresh network UNCHANGED passes', ok is True and 'UNCHANGED' in det and 'REPORT' not in det))
    ok, _ = g('r36', START, [('r35_b184_watch_20261128.json', rec(LATER))])
    out.append(('K2 previous-round record refused', ok is False))
    ok, _ = g('r36', START, [])
    out.append(('K2 no record refused', ok is False))
    ok, _ = g('r36', START, [('r36_b184_watch_20261126.json', rec(EARLIER))])
    out.append(('K3 record before the round start refused', ok is False))
    ok, _ = g('r36', None, [('r36_b184_watch_20261128.json', rec(LATER))])
    out.append(('K3 unknown round start refused', ok is False))
    ok, _ = g('r36', START, [('r36_b184_watch_20261128.json', rec(LATER, source='file'))])
    out.append(('K4 replay refused', ok is False))
    ok, _ = g('r36', START, [('r36_b184_watch_20261128.json', rec(LATER, source=None))])
    out.append(('K4 a record without source (pre-r36 writer) counts as network', ok is True))
    ok, _ = g('r36', START, [('r36_b184_watch_20261128.json', rec(LATER, result=None))])
    out.append(('K5 no verdict refused', ok is False))
    ok, _ = g('r36', START, [('r36_b184_watch_20261128.json', rec(LATER, result='FINE'))])
    out.append(('K5 unknown verdict refused', ok is False))
    d = rec(LATER)
    d['estimate'].pop('blocks_left')
    ok, _ = g('r36', START, [('r36_b184_watch_20261128.json', d)])
    out.append(('K5 no blocks_left refused', ok is False))
    for v in ('UNCHANGED', 'CHECK'):
        ok, _ = g('r36', START, [('r36_b184_watch_20261128.json', rec(LATER, result=v, left=29_999))])
        out.append((f'K6 {v} with blocks_left < 30,000 refused', ok is False))
    ok, _ = g('r36', START, [('r36_b184_watch_20261128.json', rec(LATER, result='UNCHANGED', left=30_000))])
    out.append(('K6 exactly 30,000 left is not an escalation', ok is True))
    ok, det = g('r36', START, [('r36_b184_watch_20261128.json', rec(LATER, result='ESCALATE', left=29_000, reasons=['29,000 blocks']))])
    out.append(('K7 ESCALATE passes as a report', ok is True and 'REPORT TO THE USER' in det and '29,000 blocks' in det))
    ok, det = g('r36', START, [('r36_b184_watch_20261128.json', rec(LATER, result='CHECK', reasons=['head main moved']))])
    out.append(('K7 CHECK passes as a report', ok is True and 'REPORT TO THE USER' in det and 'head main moved' in det))
    newer = LATER + datetime.timedelta(hours=1)
    ok, det = g('r36', START, [('r36_b184_watch_a.json', rec(LATER, result='ESCALATE', left=29_000)),
                               ('r36_b184_watch_b.json', rec(newer, result='UNCHANGED', left=40_000))])
    out.append(('K8 the newest fresh record decides (UNCHANGED)', ok is True and 'REPORT' not in det and 'watch_b' in det))
    ok, _ = g('r36', START, [('r36_b184_watch_a.json', rec(newer, source='file')),
                             ('r36_b184_watch_b.json', rec(LATER))])
    out.append(('K8 a newer replay is not hidden by an older watch', ok is False))
    # K9 round_records on a temp tree
    root = TMP / uuid.uuid4().hex[:6]
    (root / 'harness/runtime').mkdir(parents=True)
    (root / 'harness/runtime/r36_b184_watch_1.json').write_text(json.dumps(rec(LATER)))
    (root / 'harness/runtime/r35_b184_watch_1.json').write_text(json.dumps(rec(newer)))
    (root / 'harness/runtime/r36_b184_watch_2.json').write_text('{not json')
    rr = m.round_records(root, 'r36')
    out.append(('K9 round_records: this round only, unreadable kept as None',
                sorted(n for n, _ in rr) == ['r36_b184_watch_1.json', 'r36_b184_watch_2.json']
                and dict(rr)['r36_b184_watch_2.json'] is None))
    ok, _ = g('r36', START, [('r36_b184_watch_2.json', None)])
    out.append(('K9 an unreadable record alone is not a pass', ok is False))
    # K10 the writer: main() with a saved ls-remote file marks the record as a replay
    lsr = TMP / f'lsr_{uuid.uuid4().hex[:6]}.txt'
    lsr.write_text('e9df1205b6603c62f0651d0e18e5e77a2584b15e\trefs/heads/main\n'
                   '898730ea00000000000000000000000000000000\trefs/tags/Release151\n')
    base = TMP / f'base_{uuid.uuid4().hex[:6]}.json'
    base.write_text(json.dumps({'heads': {'main': 'e9df1205'}, 'tags': 1, 'tags_all': {'Release151': '898730ea'}}))
    o = TMP / f'out_{uuid.uuid4().hex[:6]}.json'
    with redirect_stdout(io.StringIO()):
        m.main(['--ls-remote-file', str(lsr), '--baseline', str(base), '--tip', '7960000', '--out', str(o)])
    w = json.loads(o.read_text())
    out.append(('K10 a --ls-remote-file record has source file', w.get('source') == 'file' and 'NOT a watch' in w.get('method', '')))
    return out


MUTANTS = [
    ("    mine = [(n, d) for n, d in records if n.startswith(f'{cur}_b184_watch_') and isinstance(d, dict)]",
     "    mine = [(n, d) for n, d in records if '_b184_watch_' in n and isinstance(d, dict)]",
     'K2: a previous-round record is accepted'),
    ("    fresh = [(n, d) for n, d in mine if _when(d) and _when(d) > start]",
     "    fresh = [(n, d) for n, d in mine if _when(d)]",
     'K3: a record older than the round start is accepted'),
    ("    if start is None:\n        return False, f'{cur}: the round start is unknown'",
     "    if start is None:\n        start = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)",
     'K3: an unknown round start is treated as the epoch'),
    ("    if d.get('source', 'network') != 'network':",
     "    if d.get('source', 'network') not in ('network', 'file'):",
     'K4: a replay is accepted'),
    ("    if v not in VERDICTS:",
     "    if False:",
     'K5: no verdict is accepted'),
    ("    if not isinstance(left, int):\n        return False, f'{n}: no estimate.blocks_left'",
     "    if not isinstance(left, int):\n        left = ESCALATE_BLOCKS",
     'K5: a missing estimate is accepted'),
    ("    if left < ESCALATE_BLOCKS and v != 'ESCALATE':",
     "    if left < ESCALATE_BLOCKS and v == 'UNCHANGED' and False:",
     'K6: an UNCHANGED/CHECK verdict below the escalation height is accepted'),
    ("        det += ' · REPORT TO THE USER: ' + '; '.join(d.get('reasons') or [])",
     "        det += ''",
     'K7: an ESCALATE/CHECK is not reported'),
    ("    n, d = max(fresh, key=lambda x: _when(x[1]))",
     "    n, d = min(fresh, key=lambda x: _when(x[1]))",
     'K8: the oldest fresh record decides'),
    ("    for p in sorted(Path(root).glob(f'harness/runtime/{cur}_b184_watch_*.json')):",
     "    for p in sorted(Path(root).glob('harness/runtime/r*_b184_watch_*.json')):",
     'K9: round_records reads every round'),
    ("           'source': 'file' if a.ls_remote_file else 'network',",
     "           'source': 'network',",
     'K10: the writer marks a replay as a network watch'),
]


def main():
    src = SRC.read_text()
    res = checks(load())
    bad = [n for n, ok in res if not ok]
    for n, ok in res:
        print(f"  {'ok  ' if ok else 'FAIL'} {n}")
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR NOT UNIQUE ({src.count(a)}): {why}')
            continue
        try:
            mres = checks(load(src.replace(a, b, 1)))
            hit = any(not ok for _, ok in mres)
        except Exception:  # noqa: BLE001 — a crash on the mutant is a catch
            hit = True
        caught += hit
        print(f"  {'caught  ' if hit else 'SURVIVED'} {why}")
    print(f'checks {len(res) - len(bad)}/{len(res)} · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if not bad and caught == len(MUTANTS) else 1


if __name__ == '__main__':
    sys.exit(main())
