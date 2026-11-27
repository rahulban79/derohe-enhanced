#!/usr/bin/env python3
"""test_metrics_emission_r35a.py — KAT: metrics_intel reads the emission auditor with its denominators, and an absent
family is absent, never 0 (R35 rft §7 B339 / R35-B4, FX35-04: 184 of 184 scrapes held only alerts_total 0 /
consistent 1; verified_heights, errors_total and blocks_total{verdict} were never captured). harness/intel/metrics_intel.py.
Offline: both /metrics endpoints are fakes (no socket is opened).

  E1 a current derod: the card reads alerts 0 of 1,010 audited (by verdict ok 1,000 / ok_sc 10), verified_heights,
     errors 0, audited_delta 10 over the sample, advancing True; no emission rule fires; the fact line carries them
  E2 a derod with no emission family: every field None and listed absent, the fact line says 'absent' (not 0) and the
     WARN emission_metrics_absent fires
  E3 alerts_total 1 -> ALERT emission_alert; blocks_total{verdict="ALERT"} 1 with alerts_total absent -> ALERT too
  E4 the tip advanced 3 heights while blocks_total did not move -> advancing False and WARN emission_stalled; the tip
     did not move -> advancing None (no data), no WARN
  E5 a derod restart inside the sample (blocks_total 1000 -> 20, delta < 0) -> advancing None, never True
Planted defects: absent read as 0; the alert rule dropped; the ALERT-verdict branch dropped; the stalled branch read as
no-data; the absent WARN dropped; the fact line printing 0 for absent; a negative delta read as advancing.
  python3 -I harness/kat/test_metrics_emission_r35a.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/intel/metrics_intel.py'


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'kme_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def derod(height, audited=None, alerts=0, alert_blocks=0, families=True):
    l = ['app_version{version="kat"} 1', f'dero_chain_height {height}', 'dero_tip_age_seconds 3',
         'dero_sync_status{status="synced"} 1', 'p2p_peer_outgoing_count 8', 'dero_getwork_miners 1']
    if families:
        a = audited if audited is not None else height
        l += [f'dero_emission_audit_alerts_total {alerts}', 'dero_emission_audit_consistent 1',
              f'dero_emission_audit_verified_heights {a - 10}', 'dero_emission_audit_errors_total 0',
              f'dero_emission_audit_blocks_total{{verdict="ok"}} {a - 10 - alert_blocks}',
              'dero_emission_audit_blocks_total{verdict="ok_sc"} 10']
        if alert_blocks:
            l.append(f'dero_emission_audit_blocks_total{{verdict="ALERT"}} {alert_blocks}')
    return '\n'.join(l) + '\n'


def snap(m, t0, t1):
    seq = iter([t0, None, t1, None])

    def get(url):
        v = next(seq)
        if v is None:
            raise OSError('refused')
        return v
    ck = iter([1000.0, 1060.0])
    return m.snapshot('d', 'm', 60, get=get, sleep=lambda s: None, clock=lambda: next(ck), ps=None, ncpu=18, load1=1.0)


def rules_of(r):
    return {a['rule']: a['level'] for a in r['alerts'] if a['rule'].startswith('emission')}


def kats(m):
    out = []
    r = snap(m, derod(1000), derod(1010))
    e = r.get('emission') or {}
    fact = next((f for f in r['facts'] if f.startswith('live emission ')), '')
    out.append(('E1', e.get('alerts') == 0 and e.get('audited') == 1010 and e.get('by_verdict') == {'ok': 1000, 'ok_sc': 10}
                and e.get('verified_heights') == 1000 and e.get('errors') == 0 and e.get('audited_delta') == 10
                and e.get('advancing') is True and not e.get('absent') and not rules_of(r)
                and 'alerts=0 of audited=1010 verified_heights=1000 errors=0' in fact, (e, rules_of(r), fact)))
    r = snap(m, derod(1000, families=False), derod(1010, families=False))
    e = r.get('emission') or {}
    fact = next((f for f in r['facts'] if f.startswith('live emission ')), '')
    out.append(('E2', all(e.get(k) is None for k in ('alerts', 'audited', 'verified_heights', 'errors', 'consistent'))
                and len(e.get('absent') or []) == 5 and 'alerts=absent of audited=absent' in fact and 'errors=absent' in fact
                and rules_of(r).get('emission_metrics_absent') == 'WARN', (e, rules_of(r), fact)))
    r1 = snap(m, derod(1000), derod(1010, alerts=1))
    t = derod(1010, alert_blocks=1).replace('dero_emission_audit_alerts_total 0\n', '')
    r2 = snap(m, derod(1000), t)
    out.append(('E3', rules_of(r1).get('emission_alert') == 'ALERT' and rules_of(r2).get('emission_alert') == 'ALERT',
                (rules_of(r1), rules_of(r2))))
    r1 = snap(m, derod(1000, audited=1000), derod(1003, audited=1000))
    r2 = snap(m, derod(1000, audited=1000), derod(1000, audited=1000))
    e1, e2 = r1.get('emission') or {}, r2.get('emission') or {}
    out.append(('E4', e1.get('advancing') is False and rules_of(r1).get('emission_stalled') == 'WARN'
                and e2.get('advancing') is None and 'emission_stalled' not in rules_of(r2),
                (e1.get('advancing'), rules_of(r1), e2.get('advancing'), rules_of(r2))))
    # E5: a derod restart inside the sample resets blocks_total (delta < 0): that is no data, never 'advancing'
    r3 = snap(m, derod(1000, audited=1000), derod(1003, audited=20))
    e3 = r3.get('emission') or {}
    out.append(('E5', e3.get('audited_delta') == -980 and e3.get('advancing') is None, (e3.get('audited_delta'), e3.get('advancing'))))
    return out


MUTANTS = [
    ("    card = {k: (val(d1, name) if name in d1 else None) for k, name in EMISSION_FAMILIES.items()}\n",
     "    card = {k: val(d1, name, 0) for k, name in EMISSION_FAMILIES.items()}\n", 'absent read as 0 (the bare-0 bug back)'),
    ("        if (e.get('alerts') or 0) > 0 or (e.get('alert_blocks') or 0) > 0:\n", "        if False:\n",
     'the emission alert rule dropped'),
    ("        if (e.get('alerts') or 0) > 0 or (e.get('alert_blocks') or 0) > 0:\n", "        if (e.get('alerts') or 0) > 0:\n",
     'an ALERT verdict block ignored when alerts_total is absent'),
    ("False if card['audited_delta'] == 0 and (card['height_delta'] or 0) > 0 else None)",
     "None if card['audited_delta'] == 0 and (card['height_delta'] or 0) > 0 else None)", 'a stalled auditor read as no-data'),
    ("        if e.get('absent'):\n", "        if False:\n", 'the absent-family WARN dropped'),
    ("    card['advancing'] = (True if (card['audited_delta'] or 0) > 0 else\n",
     "    card['advancing'] = (True if card['audited_delta'] else\n", 'a counter reset (negative delta) read as advancing'),
    ("ab = lambda x: 'absent' if x is None else n(x)", "ab = lambda x: 0 if x is None else n(x)", 'the fact line prints 0 for absent'),
]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:300]}")
    src = SRC.read_text()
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
    print(f'r35a metrics-emission KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
