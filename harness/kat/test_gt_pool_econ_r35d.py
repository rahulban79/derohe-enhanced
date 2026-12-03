#!/usr/bin/env python3
"""test_gt_pool_econ_r35d.py — KAT: R35 GT-B140 / GT-B141 / GT-B146 (child rft D-GT-86): the pool economics re-derived
from the records (harness/gametheory/pool_econ.py), the payout side of a proof (playbooks/gtlib.pool_claims /
marginal_claim / prover_refund / proof_payout_ok / epoch_payout_ok) and the gt_pool v5 design on the econsim
(harness/gametheory/econsim.r35_pool_epochs / r35_pool_v5_check). Offline: the committed records and temp fakes only.

  E1 K6 over the committed v4 records (R36: + the 2026-11-28 epochs): fees 469,439, proof + anchor 429,962, claims 83,339,
     refunds 92,000, 60 credits, member net -257,941, negative in 9 of 10 epochs, 4 epochs cap-bound, 0 self-proved
  E2 K7 over the committed gt_status / supply_lock: inflow 1,005,000 = burned + pots + outP + outC, unclaimed 628,661, pots of
     three generations 908,341, parked 1,734,852 with the retired pool's 54,780 'stranded'; every identity holds
  E3 a planted epoch record: per-credit figures, member_net counts the refund, operator- vs self-proved
  E4 GT-B146 lock plan: 17,146 at S 500,000 on the 2,000 tier weighs v4 100 (boost 0) and v5 10,085; v4 needs 20,000
  E5 the payout rules: v4 solo claim 30 %, v5 100 %, v5 pair 50 % each; a credit after the v4 cap gains 0; refunds per
     proof (v4) / per step <= wmax (v5) inside pcap; payout_ok member-positive / refused / subsidised / claim_weight 0;
     epoch_payout_ok refuses the planted epoch 19,855 shape (fee per credit > claim + refund per credit)
  E6 the econsim table (seed 35, 30 epochs) passes r35_pool_v5_check; a doctored table (one v5 'safe' member negative,
     one v4 solo stranded 0) fails it
  E7 the v5 contract is marked NOT INSTALLED, Initialize(S, PF), ver 5, Sunset, and the econsim PF covers one chunk step +
     one Anchor at the measured median (k6 proof_fee_median.chunk)
Planted defects: the v5 cap rule dropped; v5 steps refunded as one; the pcap room ignored; claim_weight ignored; a
  subsidy flag that always passes; the epoch rule disabled; the refund left out of member_net; the retired pool's pots
  counted as conditional; the v4 lock weight on the v5 base; econsim 'safe' counting the claim.
  python3 -I harness/kat/test_gt_pool_econ_r35d.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, json, os, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
TMP = Path(tempfile.mkdtemp(prefix='kat_poolecon_'))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), DERO_RECORD_OUTBOX=str(TMP / 'box'))
SRC = {'gtlib': ROOT / 'playbooks/gtlib.py', 'econsim': ROOT / 'harness/gametheory/econsim.py',
       'pool_econ': ROOT / 'harness/gametheory/pool_econ.py'}
for sub in ('playbooks', 'harness/gametheory', 'harness/kit'):
    if str(ROOT / sub) not in sys.path:
        sys.path.insert(0, str(ROOT / sub))


def _mod(name, text):
    spec = importlib.util.spec_from_file_location(f'{name}_{uuid.uuid4().hex[:6]}', SRC[name])
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC[name])
    sys.modules[name] = m                 # the next module's `import name` gets this (possibly mutated) one
    exec(compile(text, str(SRC[name]), 'exec'), m.__dict__)
    return m


def load(mut=None):
    """(gtlib, econsim, pool_econ) from source, one of them mutated: mut = (name, text)."""
    out = {}
    for n in ('gtlib', 'econsim', 'pool_econ'):
        out[n] = _mod(n, mut[1] if mut and mut[0] == n else SRC[n].read_text())
    return out['gtlib'], out['econsim'], out['pool_econ']


def kats(g, e, pe):
    out = []
    recs = pe.load('gt_pool_mainnet_*.json')
    t = pe.k6(recs)['totals']
    got1 = (t['fees_total'], t['proof_anchor'], t['claims'], t['refund_Fp'], t['credits'], t['member_net'],
            t['epochs_net_negative'], t['epochs'], t['epochs_cap_bound'], t['self_proved_epochs'])
    out.append(('E1', got1 == (551205, 501596, 118682, 142000, 90, -245180, 9, 12, 5, 0), got1))   # R36 2026-11-29: v4 retired, its 12 epoch records final (90 credits)
    rd = lambda n: json.loads((ROOT / 'harness/runtime' / n).read_text())      # noqa: E731
    k7 = pe.k7(rd('gt_status_mainnet.json'), rd('gt_supply_lock_mainnet.json'))
    res = {'k6': {'totals': t}, 'k7': k7}
    ids = pe.identities(res)
    got2 = (k7['live_pool']['inflow'], k7['live_pool']['unclaimed_pots'], k7['pool_pots_all_generations'], k7['parked_total'],
            k7['parked_by_exit'].get('stranded'), k7['live_pool'].get('identity'), all(i['ok'] for i in ids),
            [i['id'][:6] for i in ids if i.get('applies') is False])
    # R36 2026-11-29: v5 live (inflow 15,000 = burned 3,000 + pots 12,000), v4 retired: its 703,318 pots join the stranded
    out.append(('E2', got2 == (15000, 12000, 994998, 2022649, 758098, True, True, ['claims', 'refund']), got2))
    # E2b: with a v4 live pool the claims / refunds identities apply again and catch a mismatch
    v4 = json.loads(json.dumps(res))
    v4['k7']['live_pool'].update(version=4, outC=t['claims'] + 1, outP=t['refund_Fp'])
    i4 = {i['id']: (i['ok'], i.get('applies', True)) for i in pe.identities(v4)}
    out.append(('E2b', i4['claims == provenance outC'] == (False, True) and i4['refunds == provenance outP'] == (True, True), i4))
    fake = {'_file': 'fake.json', 'epoch': 7, 'pool_version': 4, 'network': 'mainnet', 'fees_total_atomic': 9000,
            'calls': [{'entry': 'ProveBlockC', 'fee': 1400}, {'entry': 'ProveParentC', 'fee': 1400}, {'entry': 'Anchor', 'fee': 200},
                      {'entry': 'Claim', 'fee': 237}, {'entry': 'Fund', 'fee': 600}],
            'proofs': [{'who': 'm2'}, {'who': 'm2'}], 'claims': {'m1': 3000},
            'audit': {'credits': {'aa': 2}, 'P0': 10000, 'provenance': {'Fp': 2000}}}
    r = pe.epoch_row(fake)
    self_ = pe.epoch_row(dict(fake, proofs=[{'who': 'm1'}]))
    got3 = (r['member_cost'], r['member_net'], r['proof_anchor_per_credit'], r['claim_per_credit'], r['refund_per_credit'],
            r['proved_by'], self_['proved_by'], r['cap_bound'])
    out.append(('E3', got3 == (3237, 1763, 1500, 1500, 1000, 'operator-proved', 'self-proved', True), got3))
    lp, lp2 = pe.lock_plan(17146, 500000), pe.lock_plan(20000, 500000)
    got4 = (lp['v4_weight'], lp['v5_weight'], lp['v4_min_amount_for_any_boost'], lp['lock_dero_blocks'], lp2['v4_weight'],
            lp['parameter_defect'] is not None, lp2['parameter_defect'] is None)
    out.append(('E4', got4 == (100, 10085, 20000, 34292000, 101, True, True), got4))
    c5 = [g.pool_claims(54460, {'a': 700}, 30, 4), g.pool_claims(54460, {'a': 700}, 30, 5),
          g.pool_claims(10000, {'a': 2, 'b': 2}, 30, 5), g.marginal_claim(54460, {'a': 100}, {'a': 600}, {'a'}, 30, 4),
          g.marginal_claim(54460, {}, {'a': 100}, {'a'}, 30, 5),
          g.prover_refund(3, 2000, 68460, 0, 50, 54460), g.prover_refund(1, 1700, 100000, 0, 50, 99999, steps=12, wmax=8),
          g.prover_refund(1, 1700, 10100, 0, 50, 99999, steps=4, wmax=8), g.prover_refund(0, 1700, 100000, 0, 50, 99999, steps=4)]
    w5 = [g.proof_payout_ok(9000, 0, 2000)[0], g.proof_payout_ok(9000, 7000, 2000)[1], g.proof_payout_ok(9000, 0, 2000, subsidised=True)[1],
          g.proof_payout_ok(9000, 9000, 2000, claim_weight=0.0)[0], g.proof_payout_ok(5000, 9000, 5100, claim_weight=0.0)[1]]
    ep = [g.epoch_payout_ok(39508 + 237, 16338, 14000, 7)[0], g.epoch_payout_ok(19746 + 237, 12689, 8000, 4)[0],
          g.epoch_payout_ok(229, 0, 0, 0)[0]]
    want5 = ([{'a': 16338}, {'a': 54460}, {'a': 5000, 'b': 5000}, 0, 54460, 6000, 13600, 3400, 0],
             [False, 'member-positive', 'operator-subsidised', False, 'member-positive'], [False, True, False])
    out.append(('E5', (c5, w5, ep) == want5, (c5, w5, ep)))
    tab = e.r35_pool_v5(seed=35, epochs=30)
    ok6, why6 = e.r35_pool_v5_check(tab)
    bad = json.loads(json.dumps(tab))
    for row in bad['rows']:
        if row['version'] == 5 and row['policy'] == 'safe' and row['scenario'].startswith('S4'):
            next(iter(row['members'].values()))['mean_net_per_epoch'] = -1.0
    bad2 = json.loads(json.dumps(tab))
    for row in bad2['rows']:
        if row['version'] == 4 and row['scenario'].startswith('S1'):
            row['stranded_fraction_mean'] = 0.0
    got6 = (ok6, e.r35_pool_v5_check(bad)[0], e.r35_pool_v5_check(bad2)[0], len(tab['rows']))
    out.append(('E6', got6 == (True, False, False, 48), (got6, why6[:2])))
    bas = (ROOT / 'gametheory/contracts/r35/gt_pool_v5.bas').read_text()
    chunk = pe.k6(recs)['totals']['proof_fee_median']['chunk']
    got7 = ('NOT INSTALLED' in bas.splitlines()[0], 'Function Initialize(S Uint64, PF Uint64) Uint64' in bas,
            '190 STORE("ver", 5)' in bas, 'Function Sunset(e Uint64) Uint64' in bas,
            abs(chunk - e.R35_PROOF_FEE_CHUNK) <= 0.005 * e.R35_PROOF_FEE_CHUNK,   # R36: 65 -> 107 fees moved the median 1,425 -> 1,427
            e.R35_V5_PF >= chunk + e.R35_ANCHOR_FEE)
    out.append(('E7', all(got7), (got7, chunk)))
    return out


MUTANTS = [
    ('gtlib', '        cap_pct = max(cap_pct, 100 // len(w))\n', '        cap_pct = cap_pct\n', 'the v5 cap rule max(cap, 100 / n) dropped'),
    ('gtlib', '    units = max(0, n) if steps is None else (min(int(steps), int(wmax) * max(0, n)) if n > 0 else 0)\n',
     '    units = max(0, n)\n', 'v5 walk steps refunded as one proof'),
    ('gtlib', '        if pfee <= 0 or paid + pfee > room or paid + pfee > pot:\n', '        if pfee <= 0 or paid + pfee > pot:\n',
     'the pcap room ignored'),
    ('gtlib', '    net = int(cw * gain_claim) + gain_refund - walk_fee\n', '    net = gain_claim + gain_refund - walk_fee\n',
     'claim_weight ignored (safe counts the claim)'),
    ('gtlib', "    if subsidised:\n        return True, 'operator-subsidised', net\n",
     "    if True:\n        return True, 'operator-subsidised', net\n", 'every refused walk passes as subsidised'),
    ('gtlib', '    if fpc > cpc:\n', '    if fpc > cpc + 10 ** 9:\n', 'the epoch payout rule disabled'),
    ('pool_econ', "    if lp.get('version') is not None and int(lp['version']) != K6_VERSION:\n", "    if False:\n",
     'the v4-only identities applied to the v5 live pool'),
    ('pool_econ', "            i.update(ok=True, applies=False,", "            i.update(ok=True, applies=True,", 'a not-applicable row reported as applying'),
    ('pool_econ', "    if lp.get('version') is not None and int(lp['version']) != K6_VERSION:\n", "    if True:\n",
     'the identities skipped for a v4 live pool too'),
    ('pool_econ', "           'member_net': claims + refund - member_cost,\n", "           'member_net': claims - member_cost,\n",
     'the refund left out of member_net (the ledger finding\'s figure)'),
    ('pool_econ', "        cls = 'stranded: retired generation, no prover runs for it' if (kind == 'pool' and c.get('status') == 'retired') \\\n",
     "        cls = 'stranded: retired generation, no prover runs for it' if (kind == 'pool' and c.get('status') == 'gone') \\\n",
     "the retired pool's pots counted as conditional"),
    ('pool_econ', '    v4 = V4_BASE + min(V4_BASE * s // int(S), V4_BASE) * 25 // 100\n',
     '    v4 = V4_BASE + min(V5_BASE * s // int(S), V5_BASE) * 25 // 100\n', 'the v4 lock weight computed on the v5 scale'),
    ('econsim', "                                                                     claim_weight=0.0 if policy == 'safe' else 1.0)[0]\n",
     "                                                                     claim_weight=1.0)[0]\n", "econsim 'safe' counts the claim"),
]


def main():
    res = kats(*load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:220]}")
    caught = 0
    for name, a, b, why in MUTANTS:
        src = SRC[name].read_text()
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(*load((name, src.replace(a, b)))))
        except Exception as ex:
            dead = True
            print(f'  (raised {type(ex).__name__}: {str(ex)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r35d pool economics KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
