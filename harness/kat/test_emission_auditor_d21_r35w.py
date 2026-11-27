#!/usr/bin/env python3
"""test_emission_auditor_d21_r35w.py — KAT: every emission zero carries its denominator (R35 B338 / R35-P2, finding
FX35-04; harness/intel/consensus_intel.py emission_kpis, auditor_advancing = D21, last_series_row, series_row).
Before R35 the captured emission series were alerts_total 0 and consistent 1 only (184 of 184 area_prom snapshots):
a stuck auditor and a healthy one read the same. Offline: synthetic /metrics dicts and captures (the r24 KAT's synth()),
an out-dir in a temp dir; no RPC.

  Z1 emission_kpis: blocks_total is summed over its verdict labels; an absent series is 'pending' (never 0); an
     unreadable /metrics ('_error') is 'pending'
  Z2 D21 NO-DATA without the counter, and without a previous capture that has it
  Z3 D21 NORMAL when the tip and the audited count both advanced (delta KPIs set); NORMAL when the tip did not move
  Z4 D21 ANOMALY when the tip advanced and the audited count did not
  Z5 a derod restart (counter below the previous): NORMAL when it audits again, ANOMALY while it is still 0
  Z6 alerts_total > 0 is ANOMALY; the value names 'alerts A of N audited'
  Z7 series_row carries the emission fields; last_series_row skips a torn last line
  Z8 main() end to end: a previous series row in the out-dir is read, D21 grades NORMAL on +N/+N and is in DETECTOR_IDS
Planted defects: labels not summed (first only), absent series read as 0, the stall test dropped, the restart rule
  dropped, the alert rule dropped, the series fields dropped, the torn-line skip dropped, main not reading the series.
  python3 -I harness/kat/test_emission_auditor_d21_r35w.py   exit 0 all pass · 1 a KAT failed or a defect survived
"""
import contextlib, copy, importlib.util, io, json, random, shutil, sys, tempfile, uuid
from pathlib import Path

HARNESS = Path(__file__).resolve().parent.parent
ROOT = HARNESS.parent
SRC = HARNESS / 'intel/consensus_intel.py'
TMP = Path(tempfile.mkdtemp(prefix='kat_d21_'))


def load_mod(path, name):
    sp = importlib.util.spec_from_file_location(f'{name}_{random.random()}', path)
    m = importlib.util.module_from_spec(sp)
    sp.loader.exec_module(m)
    return m


K24 = load_mod(HARNESS / 'kat/test_consensus_intel_r24.py', 'k24')   # its synth() capture


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'kd21_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


MET = {'dero_emission_audit_blocks_total{verdict="ok"}': 900.0, 'dero_emission_audit_blocks_total{verdict="ok_sc"}': 100.0,
       'dero_emission_audit_verified_heights': 1000.0, 'dero_emission_audit_alerts_total': 0.0,
       'dero_emission_audit_errors_total': 0.0}


def grade(m, R, met, prev, tip=5000):
    k = {'window_height_last': tip, **m.emission_kpis(met)}
    d = m.auditor_advancing({'_prev_series': prev}, R, k)
    return d['grade'], d['value'], k


def kats(m):
    out = []
    R, miss = m.load_rules(ROOT)
    if miss:
        return [('Z0', False, f'rules missing {miss}')]
    k1 = m.emission_kpis(MET)
    k1b = m.emission_kpis({'dero_emission_audit_alerts_total': 0.0})
    k1c = m.emission_kpis({'_error': 'refused'})
    out.append(('Z1', k1 == {'emission_blocks_audited': 1000, 'emission_verified_heights': 1000, 'emission_alerts_total': 0,
                             'emission_errors_total': 0}
                and k1b['emission_blocks_audited'] == 'pending' and k1b['emission_alerts_total'] == 0
                and set(k1c.values()) == {'pending'}, (k1, k1b, k1c)))
    g2a = grade(m, R, {'dero_emission_audit_alerts_total': 0.0}, {})[0]
    g2b = grade(m, R, MET, {'window_height_last': 4900})[0]          # a pre-R35 row: no counter
    out.append(('Z2', (g2a, g2b) == ('NO-DATA', 'NO-DATA'), (g2a, g2b)))
    g3, v3, k3 = grade(m, R, MET, {'window_height_last': 4900, 'emission_blocks_audited': 900})
    g3b = grade(m, R, MET, {'window_height_last': 5000, 'emission_blocks_audited': 1000})[0]
    out.append(('Z3', g3 == 'NORMAL' and k3['emission_blocks_audited_delta'] == 100 and k3['emission_tip_delta'] == 100
                and g3b == 'NORMAL', (g3, v3, g3b)))
    g4 = grade(m, R, MET, {'window_height_last': 4900, 'emission_blocks_audited': 1000})[0]
    out.append(('Z4', g4 == 'ANOMALY', g4))
    re_ok = grade(m, R, {**MET}, {'window_height_last': 4000, 'emission_blocks_audited': 50000})[0]
    zero = {kk: (0.0 if 'blocks_total' in kk else v) for kk, v in MET.items()}
    re_bad = grade(m, R, zero, {'window_height_last': 4000, 'emission_blocks_audited': 50000})[0]
    out.append(('Z5', (re_ok, re_bad) == ('NORMAL', 'ANOMALY'), (re_ok, re_bad)))
    g6, v6, _ = grade(m, R, {**MET, 'dero_emission_audit_alerts_total': 2.0},
                      {'window_height_last': 4900, 'emission_blocks_audited': 900})
    out.append(('Z6', g6 == 'ANOMALY' and v6.startswith('alerts 2 of 1000 audited'), (g6, v6)))
    row = m.series_row({'kpis': {'emission_blocks_audited': 7, 'emission_verified_heights': 6, 'emission_alerts_total': 0,
                                 'emission_errors_total': 0}}, 'T', 'c.txt')
    sp = TMP / 's.jsonl'
    sp.write_text(json.dumps({'ts': 'A', 'emission_blocks_audited': 1}) + '\n' + json.dumps({'ts': 'B'}) + '\n{"torn')
    lr = m.last_series_row(sp)
    out.append(('Z7', (row.get('emission_blocks_audited'), row.get('emission_verified_heights'), row.get('emission_alerts_total'),
                       row.get('emission_errors_total'), lr.get('ts')) == (7, 6, 0, 0, 'B'), (row, lr)))
    od = TMP / uuid.uuid4().hex[:6]
    od.mkdir()
    cap = copy.deepcopy(K24.synth())
    cap['metrics'] = dict(MET)
    tip = cap['headers'][-1]['height']
    (od / 'consensus_series.jsonl').write_text(json.dumps({'ts': 'prev', 'window_height_last': tip - 40,
                                                          'emission_blocks_audited': 960}) + '\n')
    cf = od / 'cap.json'
    cf.write_text(json.dumps(cap))
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        rc = m.main(['run', '--from', str(cf), '--out-dir', str(od), '--root', str(ROOT), '--no-raw', '--json-only'])
    try:
        doc = json.loads((od / 'consensus_intel.json').read_text())
        d21 = next((d for d in doc['detectors'] if d['id'] == 'D21-emission-auditor'), {})
        z8 = (rc in (0, 5), d21.get('grade'), doc['kpis'].get('emission_blocks_audited_delta'), 'D21-emission-auditor' in m.DETECTOR_IDS)
    except (OSError, ValueError, KeyError) as e:
        z8 = (False, type(e).__name__)
    out.append(('Z8', z8 == (True, 'NORMAL', 40, True), z8))
    return out


MUTANTS = [
    ("    return {'emission_blocks_audited': int(sum(bl)) if bl else 'pending',",
     "    return {'emission_blocks_audited': int(bl[0]) if bl else 'pending',", 'Z1: verdict labels not summed'),
    ("    return {'emission_blocks_audited': int(sum(bl)) if bl else 'pending',",
     "    return {'emission_blocks_audited': int(sum(bl)),", 'Z1: an absent series read as 0'),
    ("        bad, note = dT > 0 and dB == 0, ''\n", "        bad, note = False, ''\n", 'Z4: the stall test dropped'),
    ("        bad, note = B <= 0, 'counter below", "        bad, note = False, 'counter below", 'Z5: the restart rule dropped'),
    ("    if num(Al) and Al > 0:\n", "    if False:\n", 'Z6: the alert rule dropped'),
    ("    'emission_blocks_audited': 'since-start', 'emission_verified_heights': 'since-start', 'emission_alerts_total': 'since-start',\n    'emission_errors_total': 'since-start',\n",
     "", 'Z7: the series fields dropped (R35 merge: series fields come from SERIES_SCOPE)'),
    ("        try:\n            r = json.loads(l)\n        except ValueError:\n            continue\n",
     "        r = json.loads(l)\n", 'Z7: the torn-line skip dropped'),
    ("        cap['_prev_series'] = last_series_row(rt / 'consensus_series.jsonl')",
     "        cap['_prev_series'] = {}", 'Z8: main does not read the previous series row'),
]


def main():
    try:
        res = kats(load())
        for k, ok, d in res:
            print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200]}")
        src = SRC.read_text()
        caught = 0
        for a, b, why in MUTANTS:
            if src.count(a) != 1:
                print(f'  MUTANT ANCHOR LOST ({src.count(a)}): {why}')
                continue
            try:
                dead = not all(ok for _, ok, _ in kats(load(src.replace(a, b))))
            except Exception as e:
                dead = True
                print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
            caught += dead
            print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
        good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
        print(f'r35 emission auditor D21 KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
        return 0 if good else 1
    finally:
        shutil.rmtree(TMP, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())
