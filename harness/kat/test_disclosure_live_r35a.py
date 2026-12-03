#!/usr/bin/env python3
"""test_disclosure_live_r35a.py — KAT: the disclosure live verdict is falsifiable (R35 rft §7 B337 / R35-B2, FX35-02;
B339 / R35-B4, FX35-04; R35-P3, GT35-05 / DVM35-01 / CPT35-01). harness/intel/disclosure_track.py.

Before R35 the live read could not fail on an emission alert: S1 compared GetInfo.total_supply with the formula (an
identity: it reads the same on an inflated chain), S2 was skipped when segment_to was missing, S3 compared the two
emission RPCs for equality only, and nothing required alerts 0 or audited > 0. Offline: the RPC and /metrics readings
are fakes; the supply formula is the tree's own (supply_formula re-reads config/ and blockchain/).

  K1  a healthy reading passes S0..S6
  K2  forged alerts > 0 (in both RPCs, so S3 still agrees) -> S5 FAIL
  K3  forged audited 0 -> S5 FAIL
  K4  segment_to missing -> S2 FAIL (it used to be skipped) and S1 FAIL (cannot judge)
  K5  enabled False / emission_consistent False / issued_matches_formula False / a payee unexplained / gaps 1 -> S5 FAIL each
  K6  S1 is independent of the identity: issued_emission one atomic unit above the recomputed formula FAILS S1 while S0
      PASSES; a partial segment (unverified > 0) passes with issued <= formula and fails above it; verified_heights
      absent -> S1 FAIL (absent is not 0)
  K7  S3 needs the core fields in both RPCs: both drop 'alerts' -> S3 FAIL (equal by omission)
  K8  S6 (B339): no /metrics reading, or verified_heights / errors_total / blocks_total absent -> FAIL; the parser sums
      blocks_total{verdict} and keeps an absent family absent
  K9  run_live with fakes: the record carries verified_heights, unverified_heights, verdicts, the independent formula and
      the metrics families; an absent field is written 'absent', never 0; an unreadable /metrics FAILS S6
  K10 L9 classes: the committed track books the required classes (9 since r36, 10 with CL-PARITY-BIND since R36 2026-11-30) with due states and passes; a dropped
      class, a bad due_state, a due-user-send without notify 'push' or due_by, a class with no resolving anchor, a
      consensus-false class without a scope or with an unknown one, and a published note with no anchor of its class
      each FAIL (r36 B398); r36 L7: a class without its mitigations list, a mitigation with an unknown status, an
      implemented one whose implemented_in is not in the tree, with no test or with no resolving anchor, and a
      not-possible one without its reason each FAIL with its own message; every required class books mitigations
Planted defects: one per condition above (each anchor occurs exactly once in the module).
  python3 -I harness/kat/test_disclosure_live_r35a.py      exit 0 all pass and all caught · 1 otherwise
"""
import copy, importlib.util, json, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/intel/disclosure_track.py'
TMP = Path(tempfile.mkdtemp(prefix='kat_disclive_'))

PROM_OK = ('# HELP x\ndero_emission_audit_alerts_total 0\ndero_emission_audit_consistent 1\n'
           'dero_emission_audit_verified_heights 100\ndero_emission_audit_errors_total 0\n'
           'dero_emission_audit_blocks_total{verdict="ok"} 98\ndero_emission_audit_blocks_total{verdict="ok_sc"} 2\n'
           'dero_emission_audit_seconds_total 0.5\n')


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'kdl_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def reading(m, calc):
    sf, st = 7_945_502, 7_945_601                     # 100 heights (synthetic segment; the formula is the tree's)
    audit = {'enabled': True, 'status': 'OK', 'audited': 100, 'verdicts': {'ok': 98, 'ok_sc': 2}, 'alerts': 0,
             'segment_from': sf, 'segment_to': st, 'verified_heights': 100, 'unverified_heights': 0,
             'observed_emission': calc(st) - calc(sf - 1), 'formula_emission': calc(st) - calc(sf - 1),
             'emission_consistent': True, 'formula_supply': calc(st), 'issued_emission': calc(st) - calc(sf - 1),
             'issued_matches_formula': True, 'payees': 600, 'payees_verified': 598, 'payees_explained': 600,
             'burns': 0, 'gaps': 0, 'reorgs': 3, 'deep_rewinds': 0}
    integ = {'emission': {k: v for k, v in audit.items() if k in m.SHARED_EMISSION},
             'hf3_exemption': {'window_closed': True, 'all_below_hf3': True, 'entries': 75}}
    info = {'height': st, 'total_supply': calc(st) // 100000, 'version': 'kat'}
    return info, audit, integ


def both(audit, integ, **kv):
    """the same forged values in GetEmissionAudit AND GetMonetaryIntegrity (so S3 still agrees)"""
    a, g = dict(audit, **kv), copy.deepcopy(integ)
    g['emission'].update({k: v for k, v in kv.items() if k in g['emission'] or k in audit})
    return a, g


def failed(m, info, audit, integ, calc, prom):
    checks, ok = m.live_checks(info, audit, integ, calc, prom)
    return ok, [n.split()[0] for n, c, _ in checks if not c]


def kats(m):
    out = []
    calc, _ = m.supply_formula(ROOT)
    prom = m.parse_emission_prom(PROM_OK)
    info, audit, integ = reading(m, calc)
    ok, f = failed(m, info, audit, integ, calc, prom)
    checks, _ = m.live_checks(info, audit, integ, calc, prom)
    out.append(('K1', ok and not f and [n.split()[0] for n, _, _ in checks] == ['S0', 'S1', 'S2', 'S3', 'S4', 'S5', 'S6'],
                (ok, f, [n.split()[0] for n, _, _ in checks])))

    a, g = both(audit, integ, alerts=5)
    ok, f = failed(m, info, a, g, calc, prom)
    out.append(('K2', not ok and 'S5' in f and 'S3' not in f, f))
    a, g = both(audit, integ, audited=0)
    ok, f = failed(m, info, a, g, calc, prom)
    out.append(('K3', not ok and 'S5' in f, f))
    a = {k: v for k, v in audit.items() if k != 'segment_to'}
    g = copy.deepcopy(integ)
    g['emission'].pop('segment_to')
    ok, f = failed(m, info, a, g, calc, prom)
    out.append(('K4', not ok and 'S2' in f and 'S1' in f, f))

    k5 = []
    for kv in ({'enabled': False}, {'emission_consistent': False}, {'issued_matches_formula': False},
               {'payees_explained': 599}, {'gaps': 1}):
        a, g = both(audit, integ, **kv)
        ok, f = failed(m, info, a, g, calc, prom)
        k5.append((list(kv)[0], not ok and 'S5' in f))
    out.append(('K5', all(x for _, x in k5), k5))

    hf = audit['issued_emission']
    a, g = both(audit, integ, issued_emission=hf + 1)
    ok1, f1 = failed(m, info, a, g, calc, prom)
    a, g = both(audit, integ, verified_heights=99, unverified_heights=1, issued_emission=hf - 30750)
    ok2, f2 = failed(m, info, a, g, calc, prom)
    a, g = both(audit, integ, verified_heights=99, unverified_heights=1, issued_emission=hf + 1)
    ok3, f3 = failed(m, info, a, g, calc, prom)
    a = {k: v for k, v in audit.items() if k != 'verified_heights'}
    ok4, f4 = failed(m, info, a, integ, calc, prom)
    out.append(('K6', 'S1' in f1 and 'S0' not in f1 and 'S1' not in f2 and 'S1' in f3 and 'S1' in f4,
                {'inflated': f1, 'partial_ok': f2, 'partial_over': f3, 'vh_absent': f4}))

    a = {k: v for k, v in audit.items() if k != 'alerts'}
    g = copy.deepcopy(integ)
    g['emission'].pop('alerts')
    ok, f = failed(m, info, a, g, calc, prom)
    out.append(('K7', not ok and 'S3' in f, f))

    k8 = {'none': failed(m, info, audit, integ, calc, None)[1]}
    for fam in ('dero_emission_audit_verified_heights', 'dero_emission_audit_errors_total', 'dero_emission_audit_blocks_total'):
        k8[fam] = failed(m, info, audit, integ, calc, m.parse_emission_prom(
            '\n'.join(l for l in PROM_OK.splitlines() if not l.startswith(fam))))[1]
    parsed = m.parse_emission_prom(PROM_OK)
    no_err = m.parse_emission_prom(PROM_OK.replace('dero_emission_audit_errors_total 0\n', ''))
    out.append(('K8', all('S6' in v for v in k8.values()) and parsed.get('dero_emission_audit_blocks_total') == 100
                and parsed.get('blocks_total_by_verdict') == {'ok': 98, 'ok_sc': 2}
                and 'dero_emission_audit_errors_total' not in no_err, (k8, parsed)))

    tree = TMP / uuid.uuid4().hex[:6]
    (tree / 'harness/runtime').mkdir(parents=True)
    m.ROOT, m.RUNTIME = tree, tree / 'harness/runtime'
    a = {k: v for k, v in audit.items() if k != 'deep_rewinds'}
    fake = {'DERO.GetInfo': info, 'DERO.GetEmissionAudit': a, 'DERO.GetMonetaryIntegrity': integ}
    r = m.run_live(root=ROOT, get=lambda meth: fake[meth], metrics=lambda: PROM_OK.replace('dero_emission_audit_errors_total 0\n', ''))
    txt = (tree / r['file']).read_text()
    want = ['audit.verified_heights 100', 'audit.unverified_heights 0', 'audit.deep_rewinds absent', 'audit.verdicts.ok 98',
            f"independent.formula_emission {hf} ", 'metrics.dero_emission_audit_blocks_total 100',
            'metrics.dero_emission_audit_errors_total absent', 'metrics.dero_emission_audit_blocks_total{verdict="ok_sc"} 2',
            'check FAIL S6']
    miss = [w for w in want if w not in txt]

    def boom():
        raise OSError('refused')
    r2 = m.run_live(root=ROOT, get=lambda meth: fake[meth], metrics=boom)
    t2 = (tree / r2['file']).read_text()
    k9 = not miss and r['ok'] is False and 'metrics.emission unreadable' in t2 and 'check FAIL S6' in t2 and r2['ok'] is False
    out.append(('K9', k9, {'missing': miss, 'ok': r['ok'], 'ok2': r2['ok']}))

    track, legacy = m.load(ROOT)
    rep = m.evaluate(track, root=ROOT, legacy=legacy, round_checks=True)
    cls = rep.get('classes') or {}
    base_ok = (set(cls) == set(m.REQUIRED_CLASSES) and all(v in m.CLASS_DUE for v in cls.values())
               and not [w for w in rep['why'] if 'class' in w])
    k10 = {}

    def forged(fn):
        t = copy.deepcopy(track)
        fn(t)
        return [w for w in m.evaluate(t, root=ROOT, legacy=legacy)['why'] if 'class' in w]
    k10['dropped'] = forged(lambda t: t.__setitem__('classes', [c for c in t['classes'] if c['id'] != 'CL-DVM-HEX']))
    k10['bad_state'] = forged(lambda t: t['classes'][1].__setitem__('due_state', 'someday'))
    k10['no_push'] = forged(lambda t: t['classes'][1].pop('notify'))
    k10['no_due_by'] = forged(lambda t: t['classes'][1].pop('due_by'))
    k10['no_anchor'] = [w for w in forged(lambda t: t['classes'][2].__setitem__('anchors', [])) if 'no resolving non-EXT anchor' in w]
    # r36 (B398): a non-consensus class must name its scope; a published note needs a resolving anchor of the class
    wi = next(i for i, c in enumerate(track['classes']) if c['id'] == 'CL-WALLET-PROOF')
    k10['no_scope'] = [w for w in forged(lambda t: t['classes'][wi].pop('scope')) if 'names its scope' in w]
    k10['bad_scope'] = [w for w in forged(lambda t: t['classes'][wi].__setitem__('scope', 'anything')) if 'names its scope' in w]
    k10['published_unanchored'] = [w for w in forged(lambda t: t['classes'][wi].__setitem__('published', 'gametheory/research/r36/none.md'))
                                   if 'has no resolving anchor of this class' in w]
    # r36 (D-57, B399): the send lifecycle; each forged case must raise its own message
    def setc(**kv):
        return lambda t: t['classes'][wi].update(kv)
    k10['sent_no_date'] = [w for w in forged(setc(due_state='sent')) if 'without sent_at' in w]
    k10['ack_no_reply'] = [w for w in forged(setc(due_state='acknowledged', sent_at='2026-11-28')) if 'without responses' in w]
    k10['bad_reply'] = [w for w in forged(setc(due_state='acknowledged', sent_at='2026-11-28',
                                                responses=[{'at': '2026-12-01', 'by': 'me', 'summary': 'the Foundation confirmed receipt'}])) if 'a response needs' in w]   # one defect only: the source
    k10['closed_no_why'] = [w for w in forged(setc(due_state='closed', sent_at='2026-11-28', responses=[
        {'at': '2026-12-01', 'by': 'user-report', 'summary': 'the Foundation confirmed receipt and a timeline'}])) if 'without closed_why' in w]
    good = copy.deepcopy(track)
    setc(due_state='acknowledged', sent_at='2026-11-28', responses=[
        {'at': '2026-12-01', 'by': 'user-report', 'summary': 'the Foundation confirmed receipt and a timeline'}])(good)
    setc_s = copy.deepcopy(track); setc(due_state='sent', sent_at='2026-11-28')(setc_s)
    rs_s = m.evaluate(setc_s, root=ROOT, legacy=legacy)
    k10['lifecycle_clean'] = ([1] if not [w for w in m.evaluate(good, root=ROOT, legacy=legacy)['why'] if 'class' in w]
                              and rs_s.get('awaiting_reply') == ['CL-WALLET-PROOF'] and 'CL-WALLET-PROOF' not in rs_s.get('awaiting_send') else [])
    # r36 (L7): every class carries its node-local mitigations; each forged entry must raise its own message
    si = next(i for i, c in enumerate(track['classes']) if c['id'] == 'CL-SC-STATE')
    ii = next(i for i, m in enumerate(track['classes'][si]['mitigations']) if m['status'] == 'implemented')
    ni = next(i for i, m in enumerate(track['classes'][si]['mitigations']) if m['status'] == 'not-possible')

    def setm(idx, **kv):
        return lambda t: t['classes'][si]['mitigations'][idx].update(kv)
    k10['mit_missing'] = [w for w in forged(lambda t: t['classes'][si].pop('mitigations')) if 'no mitigations list' in w]
    k10['mit_bad_status'] = [w for w in forged(setm(ii, status='maybe')) if "status 'maybe' not in" in w]
    k10['mit_no_file'] = [w for w in forged(setm(ii, implemented_in='glue/none/none.go')) if 'implemented without implemented_in' in w]
    k10['mit_no_test'] = [w for w in forged(setm(ii, test='')) if 'implemented without its test' in w]
    k10['mit_no_anchor'] = [w for w in forged(setm(ii, anchors=[])) if 'implemented without a resolving non-EXT anchor' in w]
    k10['mit_np_no_why'] = [w for w in forged(setm(ni, why='none')) if 'not-possible without why' in w]
    k10['mit_all_classes'] = [1] if all(c.get('mitigations') for c in track['classes']) and len(track['classes']) == len(m.REQUIRED_CLASSES) else []
    out.append(('K10', base_ok and all(k10.values()), {'classes': cls, **{k: len(v) for k, v in k10.items()},
                                                        'committed_why': [w for w in rep['why'] if 'class' in w][:2]}))
    return out


MUTANTS = [
    ("    if _int(audit.get('alerts')) != 0:\n", "    if False:\n", 'S5: alerts > 0 accepted'),
    ("    if not (_int(audit.get('audited')) or 0) > 0:\n", "    if False:\n", 'S5: audited 0 accepted'),
    ("    out.append(('S2 auditor formula_supply == CalcSupply(segment_to)', False,\n",
     "    out.append(('S2 auditor formula_supply == CalcSupply(segment_to)', True,\n", 'S2: a missing segment_to passes (skip back)'),
    ("        s1 = (iss == hf) if full else (vh + uh == span and iss <= hf)\n", "        s1 = True\n",
     'S1: credited emission not compared (tautology back)'),
    ("    out.append(('S1 credited emission == formula recomputed here over the audited segment', False,\n",
     "    out.append(('S1 credited emission == formula recomputed here over the audited segment', True,\n",
     'S1: an unjudgeable reading passes (absent read as 0)'),
    ("    if audit.get('enabled') is not True:\n", "    if False:\n", 'S5: a disabled auditor accepted'),
    ("    if audit.get('emission_consistent') is not True:\n", "    if False:\n", 'S5: emission_consistent False accepted'),
    ("    if audit.get('issued_matches_formula') is not True:\n", "    if False:\n", 'S5: issued_matches_formula False accepted'),
    ("    if _int(audit.get('payees')) is None or audit.get('payees_explained') != audit.get('payees'):\n", "    if False:\n",
     'S5: an unexplained payee accepted'),
    ("    if _int(audit.get('gaps')) != 0:\n", "    if False:\n", 'S5: gaps accepted'),
    ("    need = [k for k in REQUIRED_SHARED if k not in audit or k not in em]\n", "    need = []\n",
     'S3: equality by omission passes'),
    ("prom is not None and not absent,\n", "True,\n", 'S6: absent /metrics families pass'),
    ('{audit[k] if k in audit else "absent"}', '{audit.get(k, 0)}', 'record: an absent audit field written as 0'),
    ('{prom[k] if k in prom else "absent"}', '{prom.get(k, 0)}', 'record: an absent metrics family written as 0'),
    ("        lines.append('metrics.emission unreadable')\n", "        pass\n", 'record: an unreadable /metrics not said'),
    ("        if need not in cls_seen:\n", "        if False:\n", 'L9: a dropped class passes'),
    ("        if x.get('due_state') not in CLASS_DUE:\n", "        if False:\n", 'L9: any due_state accepted'),
    ("            if x.get('notify') != 'push':\n", "            if False:\n", 'L9: a user send need not be push-notified'),
    ("            if not re.fullmatch(r'R\\d+\\w*', str(x.get('due_by') or '')):\n", "            if False:\n",
     'L9: a user send need not name due_by'),
    ("            why.append(f'{tag}: no resolving non-EXT anchor')\n", "            pass\n", 'L9: an unanchored class passes'),
    ("        if x.get('consensus') is not True and not (x.get('consensus') is False and x.get('scope') in CLASS_SCOPES):\n",
     "        if x.get('consensus') is not True and not (x.get('consensus') is False):\n", 'L9 r36: any scope accepted'),
    ("            why.append(f'{tag}: published note {x[\"published\"]} has no resolving anchor of this class')\n", "            pass\n",
     'L9 r36: an unanchored published note passes'),
    ("        if x.get('due_state') in ('sent', 'acknowledged', 'closed'):\n", "        if False:\n", 'L9 r36: a send without its date passes'),
    ("            if not rsp:\n", "            if False:\n", 'L9 r36: an acknowledged class without the reply passes'),
    ("                        or len(norm(r.get('summary'))) < 20):\n", "                        and len(norm(r.get('summary'))) < 20):\n",
     'L9 r36: a reply missing its date or source passes'),
    ("        if x.get('due_state') == 'closed' and len(norm(x.get('closed_why'))) < 20:\n", "        if False:\n", 'L9 r36: closed without why passes'),
    ("            'awaiting_reply': [x.get('id') for x in track.get('classes') or [] if isinstance(x, dict) and x.get('due_state') == 'sent'],\n",
     "            'awaiting_reply': [],\n", 'L9 r36: the awaiting-reply list is empty'),
    # r36 (L7): the node-local mitigations of every class
    ("        if not isinstance(mits, list) or not mits:\n", "        if False:\n", 'L9 r36 L7: a class without mitigations passes'),
    ("            if m.get('status') not in MITIGATION_STATUS:\n", "            if False:\n", 'L9 r36 L7: any mitigation status accepted'),
    ("                if not m.get('implemented_in') or file_lines(str(m['implemented_in']), root, rev) is None:\n",
     "                if not m.get('implemented_in'):\n", 'L9 r36 L7: implemented_in need not exist in the tree'),
    ("                if len(norm(m.get('test'))) < 10:\n", "                if False:\n", 'L9 r36 L7: an implemented mitigation without a test passes'),
    ("                if not [r for r in mrs if r['status'] in ANCHOR_OK and not is_external(r)]:\n", "                if False:\n",
     'L9 r36 L7: an implemented mitigation without a resolving anchor passes'),
    ("            elif m.get('status') == 'not-possible' and len(norm(m.get('why'))) < 40:\n", "            elif False:\n",
     'L9 r36 L7: not-possible without why passes'),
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
    print(f'r35a disclosure-live KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
