#!/usr/bin/env python3
"""test_area_pending_scan_r36a.py — KAT: area_intel live families (R36 rft §7 B304, B339, B381).
harness/intel/area_intel.py (live_capture, current_values, event_scan, event_gate) and harness/areas.json.

  P1  B304: tx_pool_refused_total is a registered, summed family (mempool.tx_pool_refused): live_capture keeps all 12
      labelled series of a fixture scrape (11 reasons + other) and drops an unregistered family; current_values reads
      their sum with 'sum of 12 labelled series'
  P2  B339: emission_alerts renders 'alerts 0 of 1234 audited' (N = dero_emission_audit_blocks_total summed over
      verdict); with blocks_total absent or 0 it is pending ('no denominator'), never a bare 0; verified_heights,
      errors_total and blocks_total are registered cryptosupply metrics read from the same capture; the
      denominator family is captured (and summed) for emission_alerts on its own
  P3  B381: a needs_event family (dvm.sc_reverts on sc_invoke_total) is a 0 reading when the event was seen in an OLDER
      capture of the same build (display 'since the build'); the newest capture alone would say 'pending: no event'
  P4  B381: an event seen only under another build, or in captures with no '# version' line, does not count
Offline: /metrics is a fake (urllib.request.urlopen replaced for the call; no socket is opened); a temp tree holds the
captures. Planted defects: in area_intel.py and in areas.json (each anchor occurs exactly once in its file).
  python3 -I harness/kat/test_area_pending_scan_r36a.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, json, sys, tempfile, urllib.request, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/intel/area_intel.py'
REG = ROOT / 'harness/areas.json'
V35 = '# version 3.6.0-153.DEROHE.STARGATE+22102026.r35\n'
V34 = '# version 3.6.0-153.DEROHE.STARGATE+22102026.r34\n'
REASONS = ['oversize', 'type', 'registration', 'known', 'reference', 'low_fee', 'scid', 'nonce', 'proof', 'pool', 'other']
assert len(REASONS) == 11
SCRAPE = ('# HELP tx_pool_refused_total x\n'
          + ''.join(f'tx_pool_refused_total{{reason="{r}"}} {2 if r == "known" else 0}\n' for r in REASONS + ['oversize2'])
          + 'some_unregistered_family_total 5\nmempool_count 3\n')


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'kps_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def sub_reg(regtext):
    reg = json.loads(regtext)
    keep = {'mempool', 'cryptosupply', 'dvm'}
    reg['areas'] = [dict(a, metrics=[x for x in a.get('metrics', []) if (x.get('source') or {}).get('kind') == 'prom'])
                    for a in reg['areas'] if a['id'] in keep]
    return reg


def tree(caps):
    t = Path(tempfile.mkdtemp(prefix='kat_pscan_'))
    (t / 'harness/runtime').mkdir(parents=True)
    for name, body in caps:
        (t / 'harness/runtime' / name).write_text(body)
    return t


class _Resp:
    def __init__(self, b):
        self.b = b

    def read(self):
        return self.b


def kats(m, regtext):
    out = []
    reg = sub_reg(regtext)
    mp = {x['id']: x for x in next(a for a in reg['areas'] if a['id'] == 'mempool')['metrics']}
    t = tree([])
    real = urllib.request.urlopen

    def fake(req, timeout=None):
        if req.full_url.endswith('/metrics'):
            return _Resp(SCRAPE.encode())
        return _Resp(json.dumps({'result': {'version': '3.6.0-153.DEROHE.STARGATE+22102026.r35'}}).encode())
    urllib.request.urlopen = fake
    try:
        p, err = m.live_capture(t, reg)
    finally:
        urllib.request.urlopen = real
    kept = p.read_text().splitlines() if p else []
    n_kept = sum(1 for l in kept if l.startswith('tx_pool_refused_total{'))
    vals, _ = m.current_values(t, reg)
    e = vals['mempool'].get('tx_pool_refused') or {}
    out.append(('P1', err is None and n_kept == 12 and not any('some_unregistered' in l for l in kept)
                and e.get('value') == 2.0 and 'sum of 12 labelled series' in str(e.get('display'))
                and (mp.get('tx_pool_refused') or {}).get('source', {}).get('sum_labels') is True,
                {'kept': n_kept, 'e': e, 'err': err}))

    base = V35 + 'dero_emission_audit_alerts_total 0\ndero_emission_audit_errors_total 0\ndero_emission_audit_verified_heights 1230\n'
    full = base + 'dero_emission_audit_blocks_total{verdict="ok"} 1200\ndero_emission_audit_blocks_total{verdict="ok_sc"} 34\n'
    zero = base + 'dero_emission_audit_blocks_total{verdict="ok"} 0\n'
    r = {}
    for k, body in (('full', full), ('absent', base), ('zero', zero)):
        r[k] = m.current_values(tree([('area_prom_20261127T000000.txt', body)]), reg)[0]['cryptosupply']
    a = r['full'].get('emission_alerts') or {}
    ea = next(x for x in next(z for z in reg['areas'] if z['id'] == 'cryptosupply')['metrics'] if x['id'] == 'emission_alerts')
    alone = {'areas': [{'id': 'cryptosupply', 'metrics': [ea]}]}              # the denominator is captured on its own
    den_ok = 'dero_emission_audit_blocks_total' in m.prom_names(alone, summed_only=True)
    out.append(('P2', den_ok and a.get('value') == 0.0 and a.get('display') == 'alerts 0 of 1234 audited'
                and all(m.is_pending((r[k].get('emission_alerts') or {}).get('value')) and 'no denominator' in r[k]['emission_alerts']['why']
                        for k in ('absent', 'zero'))
                and (r['full'].get('emission_verified_heights') or {}).get('value') == 1230.0
                and (r['full'].get('emission_audit_errors') or {}).get('value') == 0.0
                and (r['full'].get('emission_blocks_audited') or {}).get('value') == 1234.0,
                {k: {i: (x.get('display') or x.get('value')) for i, x in v.items() if i.startswith('emission')} for k, v in r.items()}))

    old = V35 + 'sc_invoke_total{result="ok"} 47\nsc_invoke_total{result="error"} 15\nsc_revert_total{reason="x"} 0\n'
    new = V35 + 'sc_invoke_total{result="ok"} 0\nsc_invoke_total{result="error"} 0\nsc_revert_total{reason="x"} 0\n'
    t3 = tree([('area_prom_20261126T000000.txt', old), ('area_prom_20261127T000000.txt', new)])
    e3 = m.current_values(t3, reg)[0]['dvm'].get('sc_reverts') or {}
    t3b = tree([('area_prom_20261127T000000.txt', new)])
    e3b = m.current_values(t3b, reg)[0]['dvm'].get('sc_reverts') or {}
    out.append(('P3', e3.get('value') == 0.0 and 'since the build' in str(e3.get('display')) and e3.get('event_anchor')
                and m.is_pending(e3b.get('value')) and 'no event' in e3b.get('why', ''), {'scan': e3, 'newest_only': e3b}))

    t4 = tree([('area_prom_20261126T000000.txt', old.replace(V35, V34)), ('area_prom_20261127T000000.txt', new)])
    e4 = m.current_values(t4, reg)[0]['dvm'].get('sc_reverts') or {}
    t4b = tree([('area_prom_20261126T000000.txt', old.replace(V35, '')), ('area_prom_20261127T000000.txt', new.replace(V35, ''))])
    e4b = m.current_values(t4b, reg)[0]['dvm'].get('sc_reverts') or {}
    out.append(('P4', m.is_pending(e4.get('value')) and m.is_pending(e4b.get('value')), {'other_build': e4, 'unversioned': e4b}))
    return out


MUTANTS = [
    ('src', "    seen = event_scan(root, reg, prom_round) if pp else {}             # R36 B381\n",
     "    seen = {}\n", 'B381: the newest capture only (no scan since the build)'),
    ('src', "        if capture_round(t, order) != build_round:\n            continue\n", "",
     'B381: captures of any build counted'),
    ('src', "    if not names or not build_round or build_round == UNKNOWN_ROUND:\n",
     "    if not names:\n", 'B381: an unknown build scans everything'),
    ('src', "                        if not den or den[0] <= 0:\n", "                        if False:\n",
     'B339: no denominator check (a bare count passes)'),
    ('src', '''                            e['display'] = f"{of.get('label', 'alerts')} {v:g} of {den[0]:g} {of.get('what', 'audited')}"\n''',
     '''                            e['display'] = f"{v:g}"\n''', 'B339: the denominator dropped from the render'),
    ('src', "            if s.get('kind') == 'prom' and (s.get('of') or {}).get('name'):    # R36 B339: the denominator, summed\n",
     "            if False:\n", 'B339: the denominator family not captured'),
    ('reg', '"name": "tx_pool_refused_total",', '"name": "tx_pool_refused_total_x",', 'B304: the family name dropped from the registry'),
    ('reg', '"name": "tx_pool_refused_total",\n      "sum_labels": true', '"name": "tx_pool_refused_total",\n      "sum_labels": false',
     'B304: the labelled series not summed'),
    ('reg', '"of": {', '"of_x": {', 'B339: emission_alerts without its denominator'),
    ('reg', '"name": "dero_emission_audit_verified_heights"', '"name": "dero_emission_audit_verified_heights_x"',
     'B339: verified_heights not registered'),
]


def main():
    src, regt = SRC.read_text(), REG.read_text()
    res = kats(load(), regt)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:400]}")
    caught = 0
    for where, a, b, why in MUTANTS:
        txt = src if where == 'src' else regt
        if txt.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({txt.count(a)}x): {why}')
            continue
        try:
            if where == 'src':
                dead = not all(ok for _, ok, _ in kats(load(src.replace(a, b)), regt))
            else:
                dead = not all(ok for _, ok, _ in kats(load(), regt.replace(a, b)))
        except Exception as e:                                       # noqa: BLE001 — a crash is a caught mutant
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36a area live-family KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
