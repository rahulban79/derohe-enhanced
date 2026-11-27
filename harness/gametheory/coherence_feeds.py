#!/usr/bin/env python3
"""coherence_feeds.py — r34 integration (child rft D-GT-47, GT-B66/B85): the fields gt_coherence reads from the
WS2-WS4 records, derived from each record's OWN measured fields (never a new figure) and attached to it.

WS1's gt_coherence reads one shape per record (its docstring: kpis.K<n> {value, ours, external, unit}, ok,
detectability, threshold, transfer_bound.ok); the workstreams wrote their records in their own shapes. This tool is
the one, tested mapping between them, so a producer can rebuild its record freely and the step-G record still has
evidence (pipeline order: producers -> coherence_feeds --attach -> gt_coherence --write -> gen_gametheory).

  omv (gt_omv_mainnet.json, WS2)
      kpis.K1  recurring value to miners, % of the block reward, over the NEWEST round of the record:
               100 x (fees_recurring + external payouts) / (days x R_day) of rounds.<R>.per_day; ours = the fee part
               our own keys mined, external = the rest (outside + external labels) + omv_payout_total;
               counts ['fees', 'external_payouts']; components {fees, external_payouts}
      detectability / threshold  windows measured (detect.windows) vs windows needed to see the OMV bound
               (detect.n_windows_needed): a hashrate gain may be claimed as measured only when detectability >= threshold
  audit_verify (gt_audit_verify_mainnet.json, WS3)
      ok       audit_verify.check() passes, no failed positive control (drill_failures empty) and every alarm answered
               by a sentinel response (audit_security_gate V1)  -> R6
  auditor_identity (gt_auditor_identity_mainnet.json, WS3)
      ok       auditor_identity.check() passes and tags_ok (audit_security_gate V2)  -> R7
      kpis.K4  external auditor identities with weight > 0 (value = external); ours = our auditor identities
  supply_lock (gt_supply_lock_mainnet.json, WS4)
      kpis.K2  locked DERO (atomic, circulating float held, never emission): K2.locked / locked_ours / locked_external
      kpis.K3  burned-held against one day's emission, %: 100 x K3.burned_over_daily_emission; split from the
               per-contract sides (ours_at_least, external_upper_bound: the external side is an UPPER bound)
      transfer_bound  pool_audit.records_transfer over the committed epoch audits: ok = every epoch within
               3 - 2 sqrt 2 and the capped member bound, and at least one epoch audited  -> R2; R35 GT-B143:
               exercised = epochs with share_transfer > 0 (0 = the bound holds vacuously: gt_coherence VACUOUS)
A record that is absent stays absent (gt_coherence renders UNMEASURED); a record whose own check fails gets no
fields (ok False is written for the ok-type fields, the KPI blocks are withheld), so a broken record never proves a rule.

  python3 -I harness/gametheory/coherence_feeds.py            print the derived fields (writes nothing)
  python3 -I harness/gametheory/coherence_feeds.py --attach   write them into the records (harness/runtime)
  python3 -I harness/gametheory/coherence_feeds.py --check    the committed fields equal the derivation
exit 0 ok · 3 (--check) stale or missing fields · 4 a record's own check failed (fields withheld)
KAT: harness/kat/test_gt_coherence_feeds_r34.py (planted defects, mutations caught by assertion).
"""
import argparse, importlib.util, json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
RT = 'harness/runtime'
REC = {'omv': f'{RT}/gt_omv_mainnet.json', 'audit_verify': f'{RT}/gt_audit_verify_mainnet.json',
       'auditor_identity': f'{RT}/gt_auditor_identity_mainnet.json', 'supply_lock': f'{RT}/gt_supply_lock_mainnet.json'}
ROUND_ORDER = ('R32', 'R32a', 'R33', 'R34', 'R35', 'R36')
FEED_KEYS = {'omv': ('kpis', 'detectability', 'threshold'), 'audit_verify': ('ok', 'ok_basis'),
             'auditor_identity': ('ok', 'ok_basis', 'kpis'), 'supply_lock': ('kpis', 'transfer_bound')}


def _mod(rel, name, root=ROOT):
    p = Path(root) / rel
    sys.path.insert(0, str(p.parent))
    spec = importlib.util.spec_from_file_location(name, p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def isnum(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


# ───────────────────────────── pure derivations ─────────────────────────────
def newest_round(rounds):
    """the newest round key of an OMV record's rounds that has a per-day span. Pure."""
    have = [r for r in (rounds or {}) if isinstance((rounds[r] or {}).get('per_day'), dict)]
    have.sort(key=lambda r: (ROUND_ORDER.index(r) if r in ROUND_ORDER else len(ROUND_ORDER), r))
    return have[-1] if have else None


def omv_fields(rec):
    """K1, detectability, threshold from the OMV record's own rounds / payout / detect sections. Pure."""
    r = newest_round(rec.get('rounds'))
    out = {}
    if r is not None:
        x = rec['rounds'][r]
        pd = x['per_day']
        den = pd.get('days', 0) * pd.get('R_day', 0)
        sp = x.get('split_recurring') or {}
        if den > 0 and sum(sp.values()) == x.get('fees_recurring'):
            pay = int((rec.get('payout') or {}).get('omv_payout_total') or 0)
            ours = 100 * sp.get('ours', 0) / den
            ext = 100 * (sum(v for k, v in sp.items() if k not in ('ours', 'unknown')) + pay) / den
            fees = 100 * (x['fees_recurring'] - sp.get('unknown', 0)) / den
            v = round(fees + 100 * pay / den, 4)
            out['kpis'] = {'K1': {'value': v, 'ours': round(ours, 4), 'external': round(v - round(ours, 4), 4),
                                  'unit': '% of the block reward', 'counts': ['fees', 'external_payouts'],
                                  'components': {'fees': round(fees, 4), 'external_payouts': round(100 * pay / den, 4)},
                                  'round': r, 'blocks': x.get('blocks'), 'external_fee_part': round(ext - 100 * pay / den, 4),
                                  'source': f'rounds.{r} fees_recurring / split_recurring / per_day; payout.omv_payout_total',
                                  'note': 'internal prizes, bounties and lock transfers count 0 (R1); MAT is valued 0 DERO'}}
    d = rec.get('detect') or {}
    if isnum(d.get('windows')) and isnum(d.get('n_windows_needed')):
        out['detectability'] = d['windows']
        out['threshold'] = d['n_windows_needed']
    return out


def audit_verify_fields(rec, gate_v1):
    """ok for R6 from the audit_security_gate V1 verdict on this record ({ok, why}). Pure."""
    ok = bool(gate_v1 and gate_v1.get('ok') is True and not rec.get('drill_failures'))
    return {'ok': ok, 'ok_basis': {'gate': 'audit_security_gate V1', 'why': (gate_v1 or {}).get('why'),
                                   'rounds': len(rec.get('rounds') or []), 'drill_failures': len(rec.get('drill_failures') or []),
                                   'alarms_not_drill': len(rec.get('alarms_not_drill') or [])}}


def auditor_identity_fields(rec, gate_v2):
    """ok for R7 (V2) and K4 from the rounds' auditors. Pure."""
    ok = bool(gate_v2 and gate_v2.get('ok') is True and (rec.get('summary') or {}).get('tags_ok') is True)
    ours, ext = set(), set()
    for r in rec.get('rounds') or []:
        for a in r.get('auditors') or []:
            if a.get('role') != 'auditor':
                continue
            if a.get('ours'):
                ours.add(a.get('label'))
            elif isnum(a.get('weight')) and a['weight'] > 0:
                ext.add(a.get('label'))
    out = {'ok': ok, 'ok_basis': {'gate': 'audit_security_gate V2', 'why': (gate_v2 or {}).get('why')}}
    if ok:
        out['kpis'] = {'K4': {'value': len(ext), 'ours': len(ours), 'external': len(ext), 'unit': 'identities',
                              'source': 'rounds[].auditors (role auditor; external counted only with weight > 0)',
                              'note': 'weight = proven-work credits x lock factor, never a raw count (D-GT-51)'}}
    return out


def supply_lock_fields(rec, transfer_rows):
    """K2, K3 and transfer_bound from the supply_lock record and pool_audit.records_transfer rows. Pure."""
    k2, k3 = rec.get('K2') or {}, rec.get('K3') or {}
    out = {'kpis': {}}
    if all(isnum(k2.get(k)) for k in ('locked', 'locked_ours', 'locked_external')) and k2['locked_ours'] + k2['locked_external'] == k2['locked']:
        out['kpis']['K2'] = {'value': k2['locked'], 'ours': k2['locked_ours'], 'external': k2['locked_external'], 'unit': 'atomic',
                             'locked_over_formula_supply': k2.get('locked_over_formula_supply'),
                             'source': 'K2 (supply_lock)', 'note': 'circulating float held for the lock duration; emission unchanged (D-21)'}
    bh = k3.get('burned_held')
    sides = [((c.get('sides') or {}).get('burned_held') or {}) for c in rec.get('contracts') or []]
    ext_ub = sum(int(s.get('external_upper_bound') or 0) for s in sides)
    if isnum(bh) and isnum(k3.get('burned_over_daily_emission')) and bh > 0 and 0 <= ext_ub <= bh:
        v = round(100 * k3['burned_over_daily_emission'], 4)
        x = round(v * ext_ub / bh, 4)
        out['kpis']['K3'] = {'value': v, 'ours': round(v - x, 4), 'external': x, 'unit': "% of one day's emission",
                             'external_is': 'upper bound', 'burned_held_atomic': bh, 'daily_emission_atomic': k3.get('daily_emission'),
                             'source': 'K3 (supply_lock) and contracts[].sides.burned_held',
                             'note': 'burned-held to date against ONE day of emission; burns are permanent, emission is unchanged'}
    elif isnum(bh) and bh == 0:
        out['kpis']['K3'] = {'value': 0.0, 'ours': 0.0, 'external': 0.0, 'unit': "% of one day's emission", 'source': 'K3 (supply_lock)'}
    rows = list(transfer_rows or [])
    out['transfer_bound'] = {'ok': bool(rows) and all(r.get('ok') for r in rows), 'epochs': len(rows),
                             'within': sum(1 for r in rows if r.get('ok')),
                             'max_share_transfer': max((r.get('share_transfer') or 0 for r in rows), default=None),
                             # R35 GT-B143: epochs that moved a share at all; 0 = the bound held VACUOUSLY (nothing to bound)
                             'exercised': sum(1 for r in rows if (r.get('share_transfer') or 0) > 0),
                             'bound_share': 0.171573, 'source': 'pool_audit.records_transfer (committed epoch audits)'}
    if not out['kpis']:
        del out['kpis']
    return out


# ───────────────────────────── tree I/O ─────────────────────────────
def load(rel, root=ROOT):
    try:
        return json.loads((Path(root) / rel).read_text())
    except (OSError, ValueError):
        return None


def derive(root=ROOT):
    """{name: (fields | None, problems)} for every record of REC. A missing record -> (None, ['absent'])."""
    root = Path(root)
    out = {}
    o = load(REC['omv'], root)
    if o is None:
        out['omv'] = (None, ['absent'])
    else:
        MV = _mod('harness/gametheory/miner_value.py', 'cf_miner_value', root)
        bad = MV.check({k: v for k, v in o.items() if k not in FEED_KEYS['omv']})
        out['omv'] = (None if bad else omv_fields(o), bad)
    g = None
    if load(REC['audit_verify'], root) is not None or load(REC['auditor_identity'], root) is not None:
        AG = _mod('harness/kit/audit_security_gate.py', 'cf_audit_gate', root)
        g = {c['id']: c for c in AG.gate('mainnet')['checks']}
    av = load(REC['audit_verify'], root)
    out['audit_verify'] = (None, ['absent']) if av is None else (audit_verify_fields(av, g.get('V1')), [] if (g.get('V1') or {}).get('ok') else [f"V1 {(g.get('V1') or {}).get('why')}"])
    ai = load(REC['auditor_identity'], root)
    out['auditor_identity'] = (None, ['absent']) if ai is None else (auditor_identity_fields(ai, g.get('V2')), [] if (g.get('V2') or {}).get('ok') else [f"V2 {(g.get('V2') or {}).get('why')}"])
    sl = load(REC['supply_lock'], root)
    if sl is None:
        out['supply_lock'] = (None, ['absent'])
    else:
        SL = _mod('harness/gametheory/supply_lock.py', 'cf_supply_lock', root)
        PA = _mod('harness/gametheory/pool_audit.py', 'cf_pool_audit', root)
        bad = SL.check({k: v for k, v in sl.items() if k not in FEED_KEYS['supply_lock']}, root)
        out['supply_lock'] = (None if bad else supply_lock_fields(sl, PA.records_transfer(root)), bad)
    return out


def stale(root=ROOT, derived=None):
    """[(name, why)] where the committed record's fields differ from the derivation. Pure given derived."""
    d = derived or derive(root)
    bad = []
    for name, (fields, probs) in d.items():
        if fields is None:
            continue
        rec = load(REC[name], root) or {}
        for k, v in fields.items():
            if json.dumps(rec.get(k), sort_keys=True) != json.dumps(v, sort_keys=True):
                bad.append((name, f'{k} differs from the derivation'))
        for k in FEED_KEYS[name]:
            if k in rec and k not in fields:
                bad.append((name, f'{k} present but not derivable'))
    return bad


def attach(root=ROOT, derived=None):
    d = derived or derive(root)
    wrote = []
    for name, (fields, probs) in d.items():
        p = Path(root) / REC[name]
        rec = load(REC[name], root)
        if rec is None:
            continue
        new = {k: v for k, v in rec.items() if k not in FEED_KEYS[name]}
        new.update(fields or {})
        if new != rec:
            p.write_text(json.dumps(new, indent=1, sort_keys=name in ('audit_verify', 'auditor_identity')) + '\n')
            wrote.append(REC[name])
    return wrote


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group()
    g.add_argument('--attach', action='store_true')
    g.add_argument('--check', action='store_true')
    ap.add_argument('--root', default=str(ROOT))
    a = ap.parse_args(argv)
    root = Path(a.root)
    d = derive(root)
    failed = [n for n, (f, p) in d.items() if p and p != ['absent']]
    for n, (f, p) in d.items():
        print(f"{n}: {'absent' if p == ['absent'] else ('FAIL ' + '; '.join(map(str, p))[:300] if p else json.dumps(f)[:400])}")
    if a.attach:
        for w in attach(root, d):
            print(f'wrote {w}')
    if a.check:
        s = stale(root, d)
        for n, why in s:
            print(f'STALE {n}: {why}')
        if s:
            return 3
    return 4 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
