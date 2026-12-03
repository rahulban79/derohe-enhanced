#!/usr/bin/env python3
"""test_restart_cert_storecheck_r36a.py — KAT: restart_cert F7, the storecheck --full pre-install gate (R36 rft §7
B344, R35-B9). harness/kit/restart_cert.py storecheck_record / storecheck_gate / main --install / --record-storecheck.

  S1  a record of a node-1 clone taken in the round with 0 problems PASSES
  S2  problems > 0 FAILS (also when the record's own count says 0 but the report lists one)
  S3  a clone taken before the round start FAILS; no round start FAILS
  S4  a report without the --full census FAILS; a clone of node 2 FAILS; no record FAILS
  S5  storecheck_record keeps counts and drops the store path (no home path in a record)
  S6  main --record-storecheck writes storecheck_full_<ts>.json; main --install --json reports install_gate and exits
      1 when F7 fails
Offline: temp dirs only. Planted defects: F7 accepts problems > 0, F7 ignores the round start, F7 accepts a report
without the census, the store path kept, --install not applied.
  python3 -I harness/kat/test_restart_cert_storecheck_r36a.py      exit 0 all pass and all caught · 1 otherwise
"""
import contextlib, datetime, importlib.util, io, json, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/kit/restart_cert.py'
UTC = datetime.timezone.utc
START = datetime.datetime(2026, 11, 27, 13, 5, tzinfo=UTC)
REPORT = {'store': '/home/someone/clones/x/mainnet', 'topo_records': 7961000, 'from_topo': 0, 'blocks_checked': 463000,
          'placeholder_records': 7498000, 'txs_checked': 120000, 'problems': [], 'tip_race': [],
          'full': {'tx_files': 120000, 'block_files': 463000, 'other_files': 0, 'first_block_topo': 7498540}}


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'krs_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def kats(m):
    out = []
    good = m.storecheck_record(REPORT, '2026-11-28T10:30:00+00:00', rc=0)
    g = lambda r, st=START: m.storecheck_gate([('storecheck_full_20261128T103000.json', r)], st)[0]   # noqa: E731
    out.append(('S1', g(good) is True, m.storecheck_gate([('n', good)], START)))
    bad = m.storecheck_record(dict(REPORT, problems=[{'kind': 'tx_mismatch', 'topo': 1, 'id': 'ab'}]), '2026-11-28T10:30:00+00:00', rc=3)
    lie = json.loads(json.dumps(bad))
    lie['problems'] = 0
    out.append(('S2', g(bad) is False and g(lie) is False, (bad['problems'], lie['problems'])))
    old = m.storecheck_record(REPORT, '2026-11-26T10:30:00+00:00', rc=0)
    out.append(('S3', g(old) is False and g(good, None) is False, None))
    nofull = m.storecheck_record({k: v for k, v in REPORT.items() if k != 'full'}, '2026-11-28T10:30:00+00:00', rc=0)
    n2 = m.storecheck_record(REPORT, '2026-11-28T10:30:00+00:00', clone_of='node2', rc=0)
    out.append(('S4', g(nofull) is False and g(n2) is False and m.storecheck_gate([], START)[0] is False, None))
    txt = json.dumps(good)
    out.append(('S5', '/home/' not in txt and 'store' not in good['report'] and good['problems'] == 0
                and good['report']['full']['block_files'] == 463000, txt[:120]))
    with tempfile.TemporaryDirectory() as td:
        rp = Path(td) / 'rep.json'
        rp.write_text(json.dumps(REPORT))
        sd = Path(td) / 'sc'
        sd.mkdir()
        runs = Path(td) / 'runs'
        runs.mkdir()
        with contextlib.redirect_stdout(io.StringIO()):
            rc1 = m.main(['--record-storecheck', str(rp), '--clone-at', '2026-11-28T10:30:00+00:00', '--storecheck-dir', str(sd)])
        files = sorted(sd.glob('storecheck_full_*.json'))
        rec = json.loads(files[0].read_text()) if files else {}
        (sd / files[0].name).write_text(json.dumps(dict(rec, problems=1, report=dict(rec['report'], problems=[{'kind': 'x'}])))) if files else None
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc2 = m.main(['--commit', 'HEAD', '--runs', str(runs), '--json', '--install', '--storecheck-dir', str(sd)])
        try:
            js = json.loads(buf.getvalue())
        except ValueError:
            js = {}
    out.append(('S6', rc1 == 0 and len(files) == 1 and rec.get('clone_of') == 'node1' and rc2 == 1
                and (js.get('install_gate') or {}).get('ok') is False, (rc1, len(files), rc2, js.get('install_gate'))))
    return out


MUTANTS = [
    ("    if not isinstance(probs, list) or probs or r.get('problems') != 0:\n", "    if not isinstance(probs, list):\n",
     'F7 accepts problems > 0'),
    ("    if t is None or t.tzinfo is None or start is None or t <= start:\n", "    if t is None:\n", 'F7 ignores the round start'),
    ("or not isinstance((r.get('report') or {}).get('full'), dict):", ":", 'F7 accepts a report without the --full census'),
    ("    rep_ = {k: v for k, v in (report or {}).items() if k != 'store'}\n", "    rep_ = dict(report or {})\n",
     'the store path kept in the record'),
    ("    f7 = storecheck_gate(load_storecheck(a.storecheck_dir), _round_start()) if a.install else None\n",
     "    f7 = None\n", '--install not applied'),
]


def main():
    src = SRC.read_text()
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:300]}")
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(load(src.replace(a, b))))
        except Exception as e:                                       # noqa: BLE001 — a crash is a caught mutant
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36a restart_cert F7 KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
