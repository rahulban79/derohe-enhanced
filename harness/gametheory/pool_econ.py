#!/usr/bin/env python3
"""pool_econ.py — R35 GT-B140 / GT-B141 / GT-B146 / GT-B148 (child rft D-GT-86): the gt_pool economics, re-derived from
the committed records, and the v5 design run on the econsim. stdlib only, python3 -I, offline (no node, no wallet).

  K6  per v4 epoch and in total: fees paid (proof / anchor / claim / rollover / fund / publish calls) against claimed
      and refunded (the contract's prover fee Fp), per credit; member_net = claims + refunds - (proof + anchor + claim
      fees) is what a member that proves its own work keeps. Every v4 claimant so far is an operator wallet and the
      provers rotate over all five (operator-proved, never self-proved by an outsider): the split says so per epoch.
  K7  the sponsor inflow of the live pool and where it went (gt_status provenance: inF + inS = burned + pots + outP +
      outC), the pots of every pool generation (supply_lock), and the parked total split by how it can leave:
      'conditional' (an entrypoint pays it only after future work: Claim after credited proofs, Rollover, a prize round),
      'stranded' (a retired generation nobody proves for), 'unverified' (the record does not show the entrypoint).
  K8  the expected net of a self-prover per epoch, v4 rules against the v5 design (econsim.r35_pool_v5), with the
      measured member share (econsim.W13_MEMBER_SHARE) and the measured walks / fees
  O9  the GT-B146 lock plan: the largest lock at or below the measured surplus on the shortest tier, its committed
      lock-DERO-blocks and its v4 / v5 credit weight (v4's 100 base floors the boost of any lock < 4 % of S to 0)
  GT-B148 participation figures (externals, outside members, OMV detectability) from the records

  python3 -I harness/gametheory/pool_econ.py [--json OUT] [--write]   --write: harness/runtime/gt_poolecon_mainnet.json
exit 0 · 3 an identity failed (a figure does not re-derive) · 2 no v4 record · 6 refused (an address would be written)
"""
import argparse, glob, json, statistics, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
RT = ROOT / 'harness/runtime'
_KIT = str(ROOT / 'harness/kit')
if _KIT not in sys.path:
    sys.path.append(_KIT)
import privkit  # noqa: E402
sys.path.insert(0, str(HERE))
import econsim  # noqa: E402

OUT = RT / 'gt_poolecon_mainnet.json'
PROOF_ENTRIES = ('ProveBlock', 'ProveParent', 'ProveBlockC', 'ProveParentC', 'ProveS', 'Stage', 'DropStage')
# v4 pool tiers (gt_pool_v4.bas tierf): the shortest tier and the weight base
V4_BASE, V5_BASE = 100, 10000


def load(pattern, root=None):
    out = []
    for f in sorted(glob.glob(str((Path(root) if root else RT) / pattern))):
        try:
            d = json.loads(Path(f).read_text())
        except (OSError, ValueError):
            continue
        d['_file'] = Path(f).name
        out.append(d)
    return out


def epoch_row(d):
    """one v4 epoch record -> its K6 row. Pure."""
    au = d.get('audit') or {}
    fees = {}
    for c in d.get('calls') or []:
        k = 'proof' if c.get('entry') in PROOF_ENTRIES else str(c.get('entry', '?')).lower()
        fees[k] = fees.get(k, 0) + int(c.get('fee') or 0)
    credits = sum(int(x) for x in (au.get('credits') or {}).values())
    claims = sum(int(x) for x in (d.get('claims') or {}).values())
    prov = au.get('provenance') or {}
    refund = int(prov.get('Fp') or 0)
    member_cost = fees.get('proof', 0) + fees.get('anchor', 0) + fees.get('claim', 0)
    provers = sorted({p.get('who') for p in d.get('proofs') or [] if p.get('who')})
    claimers = sorted(d.get('claims') or {})
    row = {'epoch': d.get('epoch'), 'record': d['_file'], 'fees_total': int(d.get('fees_total_atomic') or 0), 'fees': fees,
           'proofs': len(d.get('proofs') or []), 'credits': credits, 'credited_tags': len(au.get('credits') or {}),
           'claims': claims, 'refund_Fp': refund, 'P0': au.get('P0'), 'member_cost': member_cost,
           'member_net': claims + refund - member_cost,
           'proved_by': 'operator-proved' if set(provers) - set(claimers) else ('self-proved' if provers else 'unproven'),
           'provers': provers, 'claimers': claimers,
           'cap_bound': bool(au.get('P0')) and len(claimers) == 1 and claims == int(au['P0']) * 30 // 100}
    if credits:
        row.update(proof_anchor_per_credit=round((fees.get('proof', 0) + fees.get('anchor', 0)) / credits),
                   claim_per_credit=round(claims / credits), refund_per_credit=round(refund / credits),
                   net_per_credit=round(row['member_net'] / credits))
    return row


K6_VERSION = 4     # the pool generation whose epoch records K6 aggregates


def k6(records):
    rows = [epoch_row(d) for d in records if d.get('pool_version') == 4 and str(d.get('network')).lower() == 'mainnet']
    t = {k: sum(r[k] for r in rows) for k in ('fees_total', 'claims', 'refund_Fp', 'credits', 'proofs', 'member_cost', 'member_net')}
    t['proof_anchor'] = sum(r['fees'].get('proof', 0) + r['fees'].get('anchor', 0) for r in rows)
    t['epochs'] = len(rows)
    t['epochs_net_negative'] = sum(1 for r in rows if r['member_net'] < 0)
    t['epochs_cap_bound'] = sum(1 for r in rows if r['cap_bound'])
    t['self_proved_epochs'] = sum(1 for r in rows if r['proved_by'] == 'self-proved')
    if t['credits']:
        t.update(proof_anchor_per_credit=round(t['proof_anchor'] / t['credits']), claim_per_credit=round(t['claims'] / t['credits']),
                 refund_per_credit=round(t['refund_Fp'] / t['credits']), net_per_credit=round(t['member_net'] / t['credits']))
    chunk = sorted(int(c['fee']) for d in records if d.get('pool_version') == 4
                   for c in d.get('calls') or [] if c.get('entry') in ('ProveBlockC', 'ProveParentC') and c.get('fee'))
    allp = sorted(int(c['fee']) for d in records if d.get('pool_version') == 4
                  for c in d.get('calls') or [] if c.get('entry') in PROOF_ENTRIES and c.get('fee'))
    t['proof_fee_median'] = {'chunk': statistics.median(chunk) if chunk else None, 'all': statistics.median(allp) if allp else None,
                             'n_chunk': len(chunk), 'n_all': len(allp)}
    return {'epochs': rows, 'totals': t}


def _dict(x):
    """gt_status stores some parts as Python repr strings: parse them read-only (ast.literal_eval)."""
    if isinstance(x, dict):
        return x
    import ast
    try:
        v = ast.literal_eval(str(x))
    except (ValueError, SyntaxError):
        return {}
    return v if isinstance(v, dict) else {}


# how each contract class's temporary DERO can leave (read from the .bas sources; 'unverified' where a record does not
# show which keys hold it)
EXIT_CLASS = {'pool': 'conditional: Claim after credited proofs of a later epoch (Rollover moves it; v4 has no other exit)',
              'prize': 'conditional: paid to a later round winner (carried pot)',
              'attest': 'unverified: the records do not show which keys hold it (juror stakes leave by Unstake)'}


def k7(status, supply):
    pool = (status.get('contracts') or {}).get('pool') or {}
    prov = _dict(pool.get('provenance_totals'))
    dec = _dict(pool.get('decomposition'))
    inflow = int(prov.get('inF', 0)) + int(prov.get('inS', 0))
    out = {'live_pool': {'scid': pool.get('scid'), 'version': pool.get('version'), 'inflow': inflow, 'inF': prov.get('inF'),
                         'inS': prov.get('inS'), 'outC': prov.get('outC'), 'outP': prov.get('outP'), 'burned': dec.get('burned'),
                         'unclaimed_pots': dec.get('unclaimed_pots'), 'current_epoch': pool.get('current_epoch'),
                         'last_epoch_with_proofs': pool.get('last_epoch_with_proofs')}}
    lp = out['live_pool']
    if inflow:
        lp['identity'] = inflow == int(dec.get('burned', 0)) + int(dec.get('unclaimed_pots', 0)) + int(prov.get('outP', 0)) + int(prov.get('outC', 0))
        lp['delivered_claims_fraction'] = round(int(prov.get('outC', 0)) / inflow, 4)
        lp['delivered_claims_and_refunds_fraction'] = round((int(prov.get('outC', 0)) + int(prov.get('outP', 0))) / inflow, 4)
        lp['unclaimed_fraction'] = round(int(dec.get('unclaimed_pots', 0)) / inflow, 4)
        lp['idle_epochs'] = int(pool.get('current_epoch') or 0) - int(pool.get('last_epoch_with_proofs') or 0)
    parked, pots = [], []
    for c in supply.get('contracts') or []:
        tmp = int((c.get('classes') or {}).get('temporary') or 0)
        if not tmp:
            continue
        kind = c.get('contract')
        cls = 'stranded: retired generation, no prover runs for it' if (kind == 'pool' and c.get('status') == 'retired') \
            else EXIT_CLASS.get(kind, 'unverified')
        parked.append({'contract': kind, 'generation': c.get('generation'), 'scid': c.get('scid'), 'status': c.get('status'),
                       'temporary': tmp, 'exit': cls})
        if kind == 'pool':
            pots.append(tmp)
    tot = {}
    for p in parked:
        key = p['exit'].split(':')[0]
        tot[key] = tot.get(key, 0) + p['temporary']
    out['parked'] = parked
    out['parked_total'] = sum(p['temporary'] for p in parked)
    out['parked_by_exit'] = tot
    out['pool_pots_all_generations'] = sum(pots)
    out['pool_generations'] = len(pots)
    out['supply_lock_temporary'] = (supply.get('totals') or {}).get('temporary')
    out['supply_lock_height'] = supply.get('height')
    out['status_height'] = status.get('height')
    return out


def lock_plan(surplus, S, tier=2000, epochlen=400):
    """GT-B146: the O9 lock at or below the surplus on the shortest tier, for one tier period. Pure.
    v4 credit (gt_pool_v4.bas credit lines 90-110): wt = 100 + min(100 s / S, 100) x tierf / 100, tierf 25 while the
    remaining commitment is <= 2,000; v5: the same on a 10,000 base."""
    s = int(surplus)
    v4 = V4_BASE + min(V4_BASE * s // int(S), V4_BASE) * 25 // 100
    v5 = V5_BASE + min(V5_BASE * s // int(S), V5_BASE) * 25 // 100
    need_v4 = -(-4 * int(S) // 100)                       # smallest s with floor(100 s / S) >= 4: a v4 boost of 1
    return {'amount': s, 'tier': tier, 'S': int(S), 'lock_dero_blocks': s * tier, 'unlock_after_blocks': tier,
            'epochs_held': -(-tier // epochlen), 'v4_weight': v4, 'v4_boost': (v4 - V4_BASE) / V4_BASE,
            'v5_weight': v5, 'v5_boost': (v5 - V5_BASE) / V5_BASE, 'v4_min_amount_for_any_boost': need_v4,
            'transfer_bound_share': round(3 - 2 * 2 ** 0.5, 6),
            'parameter_defect': (f'v4: a lock of {s:,} at S {int(S):,} credits weight {v4} (boost 0): the exercise moves no '
                                 f'pot share; the v4 weight base floors every lock < {need_v4:,} on this tier to 0'
                                 if v4 == V4_BASE else None)}


def participation(ext, omv, supply, payoff):
    """GT-B148: the participation figures, each with the record and height it comes from. Pure."""
    xs = [x for x in (ext.get('externals') or []) if isinstance(x, dict)]
    acts = [a for x in xs for a in (x.get('actions') or []) if isinstance(a, dict)]
    pm = supply.get('pool_members') or {}
    det = (omv.get('detect') or {}) if isinstance(omv, dict) else {}
    resp = (omv.get('response') or []) if isinstance(omv, dict) else []
    resp = resp[0] if isinstance(resp, list) and resp else (resp if isinstance(resp, dict) else {})
    cyc = [c for c in (payoff.get('cycles') or []) if isinstance(c, dict)]
    return {'externals': len(xs), 'external_actions': len(acts),
            'external_action_heights': sorted(int(a['height']) for a in acts if a.get('height')),
            'external_contracts': sorted({f"{a.get('contract')} {a.get('generation')}" for a in acts}),
            'pool_members': pm.get('n'), 'outside_pool_members': pm.get('external'),
            'omv_windows': det.get('windows'), 'omv_cv': det.get('cv'), 'omv_delta': det.get('delta'),
            'omv_n_windows_needed': det.get('n_windows_needed'), 'omv_days_needed': det.get('days_needed'),
            'response_p': resp.get('p_value'), 'response_min_detectable_ratio': resp.get('min_detectable_ratio'),
            'game_cycles': [{'run': c.get('run'), 'viable': c.get('viable')} for c in cyc],
            'heights': {'external': ext.get('height'), 'omv': omv.get('height') if isinstance(omv, dict) else None,
                        'supply': supply.get('height')}}


def analyse(root=None, epochs=120, seed=35):
    rt = Path(root) / 'harness/runtime' if root else RT
    recs = load('gt_pool_mainnet_*.json', rt)
    rd = lambda n: json.loads((rt / n).read_text()) if (rt / n).exists() else {}      # noqa: E731
    status, supply, sizing = rd('gt_status_mainnet.json'), rd('gt_supply_lock_mainnet.json'), rd('gt_sizing_last.json')
    res = {'k6': k6(recs), 'k7': k7(status, supply)}
    pool = (status.get('contracts') or {}).get('pool') or {}
    S = int(_dict(pool.get('params')).get('S') or 500000)
    surplus = int(((sizing.get('r8') or {}).get('surplus_atomic')) or 0)
    res['o9_lock_plan'] = lock_plan(surplus, S) if surplus > 0 else {'refused': 'no sizing surplus record'}
    res['o9_lock_plan']['surplus_source'] = 'harness/runtime/gt_sizing_last.json r8.surplus_atomic (R34 plan, 200,000 budget)'
    tab = econsim.r35_pool_v5(seed=seed, epochs=epochs)
    ok, bad = econsim.r35_pool_v5_check(tab)
    res['k8'] = {'member_share': econsim.W13_MEMBER_SHARE_SOURCE, 'proof_fee_chunk': econsim.R35_PROOF_FEE_CHUNK,
                 'v5_pf': econsim.R35_V5_PF, 'check_ok': ok, 'check_problems': bad,
                 'rows': [{'scenario': r['scenario'], 'inflow': r['inflow_per_epoch'], 'version': r['version'], 'policy': r['policy'],
                           'stranded': r['stranded_fraction_mean'],
                           'members': {k: {'net': v['mean_net_per_epoch'], 'neg': v['neg_epochs'], 'walks': v['walks_made'],
                                           'blocks': v['member_blocks']} for k, v in r['members'].items()}} for r in tab['rows']],
                 'epochs': epochs, 'seed': seed}
    res['participation'] = participation(rd('gt_external_mainnet.json'), rd('gt_omv_mainnet.json'), supply, rd('gt_payoff_spread_mainnet.json'))
    res['identities'] = identities(res)
    res['ok'] = all(i['ok'] for i in res['identities']) and ok
    return res


def identities(res):
    """the figures that must re-derive from two sources (exit 3 when one does not)."""
    t, lp, k7_ = res['k6']['totals'], res['k7']['live_pool'], res['k7']
    out = [{'id': 'claims == provenance outC', 'lhs': t['claims'], 'rhs': lp.get('outC')},
           {'id': 'refunds == provenance outP', 'lhs': t['refund_Fp'], 'rhs': lp.get('outP')},
           {'id': 'inflow == burned + pots + outP + outC', 'lhs': lp.get('inflow'),
            'rhs': sum(int(lp.get(k) or 0) for k in ('burned', 'unclaimed_pots', 'outP', 'outC'))},
           {'id': 'parked == supply_lock temporary', 'lhs': k7_['parked_total'], 'rhs': k7_['supply_lock_temporary']}]
    for i in out:
        i['ok'] = i['lhs'] is not None and i['lhs'] == i['rhs']
    # R36 GT-B141 (2026-11-29): K6 covers the v4 epoch records only, so its claims / refunds re-derive the provenance of a
    # v4 live pool only. With v5 live (v4 retired) the two rows compared v4 totals with the fresh v5 counters (0) and the
    # regen failed; they are now kept but marked not applicable, with the reason (never silently dropped).
    if lp.get('version') is not None and int(lp['version']) != K6_VERSION:
        for i in out[:2]:
            i.update(ok=True, applies=False, why=f"K6 covers v{K6_VERSION} epoch records; the live pool is v{lp['version']}")
    return out


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--json', default=None)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--epochs', type=int, default=120)
    ap.add_argument('--seed', type=int, default=35)
    a = ap.parse_args(argv)
    res = analyse(epochs=a.epochs, seed=a.seed)
    if not res['k6']['epochs']:
        print('pool_econ: no v4 mainnet record')
        return 2
    text = json.dumps(res, indent=1, sort_keys=True)
    if privkit.ADDR_RX.search(text):
        print('pool_econ: refused: an address would be written')
        return 6
    t = res['k6']['totals']
    print(f"K6 v4 {t['epochs']} epochs: fees {t['fees_total']:,} (proof+anchor {t['proof_anchor']:,}) vs claims {t['claims']:,} + "
          f"refunds {t['refund_Fp']:,} over {t['credits']} credits; member net {t['member_net']:,} "
          f"({t.get('net_per_credit')}/credit), negative in {t['epochs_net_negative']}/{t['epochs']} epochs")
    lp = res['k7']['live_pool']
    print(f"K7 live pool: inflow {lp.get('inflow'):,}, unclaimed {lp.get('unclaimed_pots'):,} ({lp.get('unclaimed_fraction')}), "
          f"pots over {res['k7']['pool_generations']} generations {res['k7']['pool_pots_all_generations']:,}, parked {res['k7']['parked_total']:,} "
          f"{res['k7']['parked_by_exit']}")
    print(f"K8 econsim v5 check {'ok' if res['k8']['check_ok'] else 'FAIL ' + str(res['k8']['check_problems'][:3])}")
    for i in res['identities']:
        print(f"{'ok  ' if i['ok'] else 'FAIL'} {i['id']}: {i['lhs']} vs {i['rhs']}")
    if a.json:
        Path(a.json).write_text(text + '\n')
    if a.write:
        OUT.write_text(text + '\n')
    return 0 if res['ok'] else 3


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
