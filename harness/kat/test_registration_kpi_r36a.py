#!/usr/bin/env python3
"""test_registration_kpi_r36a.py — KAT: the observatory exports block_tx_registration_noncanonical_total (R36 rft §7
B380, R35-B45). harness/intel/consensus_intel.py METRIC_NAMES / registration_kpis / SERIES_SCOPE.

  R1  the family is read from /metrics (METRIC_NAMES) and kept per class: a scrape with the 5 classes (one at 2) gives
      total 2 and the per-class counts, every class of glue/txcanon/txcanon.go present
  R2  a node that does not export the family is 'pending', never 0
  R3  the KPI is a since-start series field (the series row carries it)
Planted defects: the family not read, absent read as 0, a class dropped, the series field dropped.
  python3 -I harness/kat/test_registration_kpi_r36a.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, re, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/intel/consensus_intel.py'
FAM = 'block_tx_registration_noncanonical_total'


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'krk_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def kats(m):
    out = []
    go = (ROOT / 'glue/txcanon/txcanon.go').read_text()
    classes = set(re.findall(FAM + r'\{class="(\w+)"\}', go))
    met = {f'{FAM}{{class="{c}"}}': (2.0 if c == 'identity' else 0.0) for c in sorted(classes)}
    k = m.registration_kpis(met)
    out.append(('R1', FAM in m.METRIC_NAMES and len(classes) == 5 and k['registration_noncanonical_total'] == 2
                and k['registration_noncanonical_by_class'] == {c: (2 if c == 'identity' else 0) for c in classes},
                (classes, k)))
    k0 = m.registration_kpis({'dero_emission_audit_alerts_total': 0.0})
    out.append(('R2', k0 == {'registration_noncanonical_total': 'pending', 'registration_noncanonical_by_class': 'pending'}, k0))
    row = m.series_row({'kpis': {'registration_noncanonical_total': 2}, 'captured': 'x'}, 'ts', 'cap')
    out.append(('R3', m.SERIES_SCOPE.get('registration_noncanonical_total') == 'since-start'
                and row.get('registration_noncanonical_total') == 2, row.get('registration_noncanonical_total')))
    return out


MUTANTS = [
    ("                'block_tx_registration_noncanonical_total',\n", "", 'the family not read from /metrics'),   # R36: the state-hash gauges follow it
    ("    return {'registration_noncanonical_total': sum(by.values()) if by else 'pending',",
     "    return {'registration_noncanonical_total': sum(by.values()) if by else 0,", 'absent read as 0'),
    ("REG_CLASSES = ('undecodable', 'identity', 'alias_flag', 's_unreduced', 'c_unreduced')",
     "REG_CLASSES = ('undecodable', 'identity', 'alias_flag', 's_unreduced')", 'a class dropped'),
    ("    'registration_noncanonical_total': 'since-start',    # R36 B380 (derod /metrics, reset on restart)\n", "",
     'the series field dropped'),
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
    print(f'r36a registration-KPI KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
