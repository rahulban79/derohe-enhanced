#!/usr/bin/env python3
"""test_gt_miner_value_r34.py — KATs for R34 WS2 (value to outside miners): harness/gametheory/miner_value.py (OMV
ledger, claim gate, detectability, H6), the GT-B60 rule (gt_external.b60_rule), playbooks/gt_watch.py (the challenge
watcher), harness/gametheory/sizing.py r8_plan (one budget), playbooks/gt_sponsor.py (tips, escrow, preflight) and the
gt_contracts.py join-card lines. Offline: synthetic headers, synthetic records, a fake chain; no node, no wallet.

  MV1 the consensus split: every slot fee // n, the integrator (last slot) also the leftover; OMV = the outside part;
      a block of ours + outside + an external label splits exactly (planted: an outside -> ours swap)
  MV2 bh at read time: a txid-prefix-only call is found in the tx_hashes of the blocks around its event time and gets
      its block from GetTransaction valid_block (planted: a missing-bh call left unresolved)
  MV3 OMV_payout: a claim bond paid back is not value, a won prize above the deposit is; ours never appear (planted: an
      internal prize / a refund counted as OMV)
  MV4 GT-B60 rule + watcher (R34c: settled, normal miniblocks only): ok / unresolved / final-band (v3, grandfathered) /
      over-claim; only an over-claim of an open claim inside the window is challenged; on v4 (ver 4) the final band is an
      over-claim and is challenged; coverage = checked / outside claims (planted: an over-claim the watcher misses; a
      v3 final-band claim challenged)
  MV5 the claim gate, FAIL CLOSED (verifier fix B1): 'hashrate +0.4 % measured' is refused (no windows, or below
      2 CV / sqrt(n)); a measured gain above the OMV bound is refused; the verifier's evasions are refused ('went up 4 %',
      'gained 0.4 %', 'rose 0.4 % (could be noise)', '% before hashrate', 'at most 50 %' above fee_bound_max, '1500
      windows' above the record's windows, an unqualified 'the games add 4 % hashrate'); a bound within the fee bound,
      a fee share, a 51 % attack threshold and a '+1 % needs' requirement are allowed; scan_text splits HTML cells
      (planted: the threshold dropped, the fallback allowing, the window cap dropped, the fee bound unchecked, a hedge
      cancelling a measured verb, the figure read only after the word hashrate)
  MV6 R8 one budget: a plan that starves the fee reserve, the split or the bounties is refused; locks come only from the
      remainder; the D-GT-15 floor beats 3 calls' fees net of efee_r; a planned_calls below the calls the plan's own
      amounts imply (verifier fix B2: plan_zero 0 calls for 10 tips, the R34 plan stating 1) is refused (planted: a
      budget that starves the fee reserve; the min-calls check dropped)
  MV7 detectability n = (2 CV / delta)^2, delta_min, the exact Poisson ratio test and the smallest detectable ratio;
      the record check refuses a 64/66-hex value, an address, a path, a claim_gate other than claim_gate_of of the
      record's own rounds/detect (the stale committed rule text); the committed gt_omv_mainnet.json (if present)
      passes, its v3 recurring share is 0.97..0.995, the pool calls carry bh 100 %, OMV_payout = 0
  MV8 gt_sponsor: T / R <= 0.1, tips = n x T, one per block, values fit 512 bytes and carry the label; the prize 'mat'
      precondition; planned_calls covers run_calls + the audit sponsor calls (planted: the cover check dropped); the
      committed preflight record (if present) passes
  MV9 gt_watch drill verdict: an upheld challenge is required, a false challenge fails; the committed drill record
      (if present) passes; the watcher record check refuses a challenge on an ambiguous claim
  MV10 gt_contracts: the attest card carries the GT-B60 rule; the sponsor-only prize EV lines follow econsim m3_entry_ev
      and the v3 paid cap MIN(prize, rbond, maxn x fee)
  MV11 harness/kit/omvgate.py (the KIT gate): PASS on consistent records; FAIL on a measured claim below the
      threshold, a drill without an upheld challenge, a starved R8 plan, a missing OMV record (planted: the scan skipped)
Each planted defect is one mutation (katmut classify: a mutation is 'proved' only when a KAT that owns its defect
fails; a crashing mutant is INVALID, never caught).

  python3 -I harness/kat/test_gt_miner_value_r34.py      exit 0 all pass · 3 a KAT failed · 4 a mutation not proved
"""
import contextlib, hashlib, importlib.util, io, json, shutil, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
REAL = ROOT
COPY = ('harness/gametheory', 'playbooks', 'harness/kit')
B32 = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'


def mods(root):
    """fresh modules from a tree (the real one or a mutant copy)."""
    root = Path(root)
    for p in (root / 'harness/gametheory', root / 'playbooks'):
        sys.path.insert(0, str(p))
    for n in ('gt_external', 'miner_value', 'sizing', 'econsim', 'gt_contracts', 'gt_watch', 'gt_sponsor', 'cycle_audit'):
        sys.modules.pop(n, None)
    out = {}
    for n, rel in (('gx', 'harness/gametheory/gt_external.py'), ('mv', 'harness/gametheory/miner_value.py'),
                   ('sz', 'harness/gametheory/sizing.py'), ('gc', 'harness/gametheory/gt_contracts.py'),
                   ('gw', 'playbooks/gt_watch.py'), ('gs', 'playbooks/gt_sponsor.py')):
        name = Path(rel).stem
        spec = importlib.util.spec_from_file_location(name, root / rel)
        m = importlib.util.module_from_spec(spec)
        sys.modules[name] = m
        spec.loader.exec_module(m)
        out[n] = m
    out['root'] = root
    return out


def key(n):
    return (bytes([0x03]) + hashlib.sha256(f'mv-kat-{n}'.encode()).digest()).hex()


def addr(keyhex):
    data = [1] + list(bytes.fromhex(keyhex))
    acc, bits, five = 0, 0, []
    for b in data:
        acc, bits = (acc << 8) | b, bits + 8
        while bits >= 5:
            bits -= 5
            five.append((acc >> bits) & 31)
    if bits:
        five.append((acc << (5 - bits)) & 31)
    g = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]

    def pm(vals):
        c = 1
        for v in vals:
            t = c >> 25
            c = (c & 0x1ffffff) << 5 ^ v
            for i in range(5):
                c ^= g[i] if (t >> i) & 1 else 0
        return c
    exp = [ord(x) >> 5 for x in 'dero'] + [0] + [ord(x) & 31 for x in 'dero']
    p = pm(exp + five + [0] * 6) ^ 1
    return 'dero1' + ''.join(B32[c] for c in five + [(p >> 5 * (5 - i)) & 31 for i in range(6)])


OURS_K, OUT_K, EXT_K = key(1), key(2), key(3)


def mv1(M):
    mv, gx = M['mv'], M['gx']
    ours, labels = {gx.kid(OURS_K)}, {gx.kid(EXT_K): 'external #1'}
    slots = [gx.kid(OURS_K)] * 2 + [gx.kid(OUT_K)] * 6 + [gx.kid(EXT_K)] + [gx.kid(OUT_K)]      # integrator = outside
    sides = [mv.side_of(s, ours, labels) for s in slots]
    sp = mv.fee_split(1003, sides)                 # share 100, leftover 3 to the integrator
    sp2 = mv.fee_split(1003, sides[:-1] + ['ours'])  # the integrator is ours: the leftover stays ours
    agg = mv.aggregate([{'fee': 1003, 'split': sp, 'install': False}, {'fee': 1003, 'split': sp2, 'install': True}])
    ok = (sides[:3] == ['ours', 'ours', 'outside'] and sides[8] == 'external #1' and sp == {'ours': 200, 'outside': 703, 'external #1': 100}
          and mv.outside_part(sp) == 803 and sp2 == {'ours': 303, 'outside': 600, 'external #1': 100} and sum(sp.values()) == 1003
          and agg['omv_fee'] == 803 + 700 and agg['omv_fee_recurring'] == 803 and mv.side_of('unknown', ours, labels) == 'unknown')
    return ok, sp, sp2


FB = 7900000


class FakeChain:
    """heights B+100..B+140 (above the pruned height), one tx per block (hash = sha256 of the height), 18 s apart."""

    def __init__(self):
        self.b = {h: {'hash': f'{h:064x}', 'ts': 1000.0 + 18 * h, 'tx': [hashlib.sha256(str(h).encode()).hexdigest()],
                      'slots': ['aa' * 6] * 10, 'side': False} for h in range(FB + 100, FB + 141)}
        self.by_tx = {v['tx'][0]: h for h, v in self.b.items()}

    def block(self, h):
        return self.b.get(h) or {'hash': f'{h:064x}', 'ts': 1000.0 + 18 * h, 'tx': [], 'slots': [], 'side': False}

    def block_hash(self, hsh):
        return next(v for v in self.b.values() if v['hash'] == hsh)

    def txs(self, full):
        return {t: ({'block_height': self.by_tx[t], 'valid_block': self.b[self.by_tx[t]]['hash']} if t in self.by_tx else None) for t in full}

    def height_at(self, ts, tip):
        return min(h for h in self.b if self.b[h]['ts'] >= ts)


def mv2(M):
    mv = M['mv']
    ch = FakeChain()
    full120, full125 = ch.b[FB + 120]['tx'][0], ch.b[FB + 125]['tx'][0]
    calls = [{'run': 'r', 'prefix': full120[:12], 'fee': 600, 'install': False},          # full txid in the events
             {'run': 'r', 'prefix': full125[:12], 'fee': 700, 'install': False}]          # prefix only (a proof)
    priv = {('r', full120[:12]): (full120, ch.b[FB + 120]['ts'] + 30, None), ('r', full125[:12]): (None, ch.b[FB + 125]['ts'] + 40, FB + 125)}
    mv.resolve(ch, calls, priv, FB + 140)
    mv.attribute(ch, calls, set(), {})
    ok = (calls[0]['bh'] == FB + 120 and calls[0]['how'] == 'event txid' and calls[1].get('bh') == FB + 125 and calls[1].get('how') == 'block scan'
          and calls[1].get('split') == {'outside': 700})
    return ok, [(c.get('bh'), c.get('how')) for c in calls]


def mv3(M):
    mv = M['mv']
    ext = {'externals': [{'label': 'external #1', 'actions': [
        {'role': 'claim', 'settled': True, 'dero_in': 12300, 'dero_out': 12300, 'mat': 2000},       # bond back: no value
        {'role': 'claim', 'settled': False, 'dero_in': 7380, 'dero_out': None, 'mat': 0},           # open
        {'role': 'prize entry', 'settled': True, 'dero_in': 13000, 'dero_out': 13000 + 11000, 'mat': 0}]}]}   # won 11,000
    p = mv.payout_omv(ext)['external #1']
    none = mv.payout_omv({'externals': []})
    ok = p == {'dero_beyond_deposits': 11000, 'settled_actions': 2, 'open_actions': 1, 'mat': 2000, 'mat_by_scid': {'?': 2000}, 'mat_dero_value': 0} and none == {}
    return ok, p


def mv4(M):
    gx, gw = M['gx'], M['gw']
    cc = {'normal': 18, 'final': 2, 'unknown': 1, 'blocks': 967}
    dec = {k: gx.b60_rule(k, cc)['decision'] for k in (18, 19, 21, 22)}
    ch = {k: gx.b60_rule(k, cc)['challenge'] for k in (18, 19, 21, 22)}
    sv = {'nc': '4', 'window': '200'}
    for i, (kk, s) in enumerate(((20, 2), (22, 0), (22, 0), (30, 0))):
        sv.update({f'c{i}m': EXT_K, f'c{i}k': str(kk), f'c{i}f': '100', f'c{i}u': '199', f'c{i}h': str(300 if i != 2 else 50),
                   f'c{i}s': str(s), f'c{i}nx': '0', f'c{i}cb': str(kk * 615)})
    sv['c3m'] = OURS_K                                          # our own claim: not an outside claim
    claims = gw.outside_claims(sv, {OURS_K})
    checks = {0: cc, 1: dict(cc, unknown=0), 2: dict(cc, unknown=0)}
    rows = gw.plan(claims, checks, 450, 200, sv, {OURS_K})
    acts = {r['i']: (r['decision'], r['action']) for r in rows}
    want = {0: ('final-band', 'none'), 1: ('over-claim', 'challenge'), 2: ('over-claim', 'too late')}
    rows4 = gw.plan(claims, checks, 450, 200, dict(sv, ver='4'), {OURS_K})       # v4: the stated rule, no grandfathering
    acts4 = {r['i']: (r['decision'], r['action']) for r in rows4}
    rec = {'rows': [gw.public_row(r, {}) for r in rows], 'every': 50}
    rec['coverage'] = gw.coverage(rows)
    ok = (dec == {18: 'ok', 19: 'unresolved', 21: 'final-band', 22: 'over-claim'} and ch == {18: False, 19: False, 21: False, 22: True}
          and len(claims) == 3 and acts == want and acts4[0] == ('over-claim', 'settled') and gw.coverage(rows) == 1.0 and not gw.check(rec)
          and gw.coverage(gw.plan(claims, {0: cc}, 450, 200)) == round(1 / 3, 4))
    return ok, dec, acts


def mv5(M):
    mv = M['mv']
    rec = {'claim_gate': {'cv': 0.085, 'omv_bound': 0.0054, 'fee_bound_max': 0.0055, 'windows': 19, 'ar1': 0.0}}   # R36: + ar1
    a = mv.claim_ok('hashrate +0.4 % measured', rec)
    b = mv.claim_ok('hashrate +0.4 % measured over 3 windows', rec)
    c = mv.claim_ok('the games bound the hashrate a free-entry market would add at about 0.3-0.5 % while they run', rec)
    d = mv.claim_ok('the hashrate would rise at most 2.0 % if outside miners respond', rec)
    e = mv.claim_ok({'delta': 0.004, 'measured': True, 'windows': 2000}, rec)        # above threshold but beyond the OMV bound? no: within
    f = mv.claim_ok({'delta': 0.2, 'measured': True, 'windows': 400}, rec)           # above the threshold but above the OMV bound
    g = mv.claim_ok(0.004, rec)
    sc = mv.scan_text('Fees route value. We measured hashrate +0.4 % over 3 windows. The hashrate bound is at most 0.5 %.', rec)
    # B1: the verifier's evasions (each was allowed by the old gate) and the gate's fail-closed fallback
    evade = {'hashrate went up 4 % after the games': 'windows', 'hashrate gained 0.4 %': 'windows',
             'hashrate rose 0.4 % (could be noise)': 'windows', 'we measured a 4 % hashrate gain': 'windows',
             'the games raise hashrate by at most 50 %': 'fee bound', 'hashrate increased 0.5 % over 1500 windows': 'only 19',
             'the games add 4 % hashrate': 'fails closed', 'hashrate +0.4 %': 'fails closed',
             'a 9 % gain in hashrate was observed over 9 windows': 'OMV bound'}   # R36 GT-B147: above the two-sample threshold
    ev = {s: mv.claim_ok(s, rec) for s in evade}
    allowed = ['the hashrate effect is bounded by measured fees (0.3–0.5 % of the block reward while games run)',
               'hashrate a free-entry market would add at about 0.3–0.5 % while the games run, and only if outside miners respond',
               'Hashrate: game fees were 0.27–0.59 % of the block reward.', '+1 % hashrate needs ≈ 308 atomic of real value per block',
               'More independent miners raise the hashrate an attacker needs for a 51 % or selfish-mining attack.']
    al = [mv.claim_ok(s, rec) for s in allowed]
    nofb = mv.claim_ok('The hashrate bound is at most 0.5 %.', {'claim_gate': {'cv': 0.085, 'omv_bound': 0.0054}})
    big_ok = mv.claim_ok({'delta': 0.004, 'measured': True, 'windows': 9}, dict(rec, claim_gate=dict(rec['claim_gate'], cv=0.001)))   # R36: a baseline left
    cells = mv.scan_text('<td>hashrate</td><td>3 wallets: 0.59 %</td><p>We saw hashrate rise 4 %.</p>', rec)
    ok = (not a[0] and not b[0] and 'detection threshold' in b[1] and c[0] and not d[0] and 'fee bound' in d[1] and e[0] is False
          and 'only 19' in e[1] and not f[0] and not g[0] and [x[1] for x in sc] == [False, True]
          and all(not v[0] and evade[s] in v[1] for s, v in ev.items()) and all(x[0] for x in al) and not nofb[0]
          and big_ok[0] and [x[1] for x in cells] == [False])
    return ok, a, b, c, d, e, f, {s[:24]: v for s, v in ev.items() if v[0] or evade[s] not in v[1]}, [x for x in al if not x[0]]


def mv6(M):
    sz = M['sz']
    split = {'tips': 30000, 'pool_fund': 100000, 'prize_fund': 11000}
    good = sz.r8_plan(200000, 16, 675, split, 1, 4, None, 50000)
    starve_fee = sz.r8_plan(20000, 16, 675, split, 1, 4)
    starve_split = sz.r8_plan(60000, 16, 675, split, 1, 4)
    starve_bounty = sz.r8_plan(21600 + 141000 + 100, 16, 675, split, 1, 4)
    undeclared = sz.r8_plan(10 ** 7, 16, 675, {'tips': 30000}, 1, 4)
    fl = sz.audit_bounty_floor(4, 675)
    floor_ok = fl // 4 - sz.audit_efee_r(fl) >= 3 * 675 and (fl - 1) // 4 - sz.audit_efee_r(fl - 1) < 3 * 675
    ok = (good['ok'] and good['tiers']['1_fee_reserve'] == 21600 and good['tiers']['4_operator_locks'] == min(50000, 200000 - 21600 - 141000 - fl)
          and good['burned'] == 20000 and good['locked']['prize_principal'] == 11000
          and not starve_fee['ok'] and '1_fee_reserve' in starve_fee['refused'] and not starve_split['ok'] and '2_sponsor_split' in starve_split['refused']
          and not starve_bounty['ok'] and '3_audit_bounties' in starve_bounty['refused'] and not undeclared['ok'] and floor_ok
          and sz.r8_plan(200000, 16, 675, split, 1, 4, per_task_floor=40000)['tiers']['3_audit_bounties'] == 40000)
    # B2: a planned_calls the plan's own amounts contradict is refused (it would size tier 1 from a stated number)
    sp = {'tip_T': 3000, 'tip_blocks': 10, 'pool_epochs': 2}
    zero = sz.r8_plan(30000, 0, 675, {'tips': 30000, 'pool_fund': 0, 'prize_fund': 0}, 0, 4, sponsor={'tip_T': 3000, 'tip_blocks': 10, 'pool_epochs': 0})
    zero_ns = sz.r8_plan(30000, 0, 675, {'tips': 30000, 'pool_fund': 0, 'prize_fund': 0}, 0, 4)
    one = sz.r8_plan(200000, 1, 675, split, 1, 4, sponsor=sp)
    r34 = sz.r8_plan(200000, 19, 675, split, 1, 4, sponsor=sp)
    mn = sz.r8_min_calls(split, sp, 1)
    ok = (ok and not zero['ok'] and 'understates the 11 calls' in zero['refused'] and not zero_ns['ok'] and not one['ok']
          and 'understates the 17' in one['refused'] and r34['ok'] and r34['tiers']['1_fee_reserve'] == 19 * 675 * 2
          and mn == (17, {'escrow_publish': 1, 'pool_fund': 2, 'prize_fund': 1, 'tip_publish': 10, 'audit_sponsor': 3})
          and not sz.r8_plan(200000, 16, 675, split, 1, 4, sponsor=sp)['ok'])
    return ok, good['tiers'], starve_fee['refused'], zero.get('refused'), one.get('refused')


def mv7(M):
    mv = M['mv']
    n = mv.detect_n(0.085, 0.0054)
    dm = mv.delta_min(0.085, 1000)
    p_same = mv.poisson_ratio_test(19, 10000, 19, 10000)
    p_big = mv.poisson_ratio_test(5, 10000, 40, 10000)
    mdr = mv.min_detectable_ratio(19, 10000, 10000)
    wins = mv.nw_windows([{'window_height_last': h, 'difficulty_mean': d, 'block_time_mean_s': 18.0, 'window_blocks': 3000}
                          for h, d in ((1000, 100.0), (2000, 999.0), (4000, 110.0), (7000, 90.0))])
    r = mv.response('external #1', 500, {'blocks': 1000, 'k': 19, 'all': 10000}, {'blocks': 1000, 'k': 14, 'all': 10000})
    bad = [mv.check({'x': v}) for v in ('ab' * 32, OURS_K, addr(OURS_K), '/Users/x')]
    good = {'total': {'fees': 10, 'omv_fee': 7, 'split': {'ours': 3, 'outside': 7}}, 'runs': [], 'payout': {'mat_dero_value': 0, 'by_label': {}},
            'claim_gate': {'cv': 0.1, 'omv_bound': 0.001}, 'b60': []}
    ok = (abs(n - (2 * 0.085 / 0.0054) ** 2) < 1e-6 and abs(dm - 2 * 0.085 / 1000 ** 0.5) < 1e-12 and p_same > 0.99 and p_big < 0.001
          and mdr is not None and 1.5 < mdr < 2.5 and [w[0] for w in wins] == [1000, 4000, 7000] and not r['significant']
          and 'not detectable' in r['power_note'] and all(bad) and not mv.check(good)
          and mv.check(dict(good, total={'fees': 10, 'omv_fee': 10, 'split': {'ours': 3, 'outside': 7}})))
    # B1: the record's claim_gate must be claim_gate_of(rounds, detect) — the old stale rule text is refused
    rounds = {'R34': {'fees': 295382, 'blocks': 1738, 'per_day': {'bound_dH_over_H': 0.0054}}}
    detect = {'cv': 0.08547, 'windows': 19}
    derived = dict(good, rounds=rounds, detect=detect, claim_gate=mv.claim_gate_of(rounds, detect))
    stale = dict(derived, claim_gate=dict(derived['claim_gate'], rule='claim_ok(figure): a bound is allowed up to the stated fee bound; '
                                          'a measured gain needs delta >= 2 CV / sqrt(windows) and delta <= the OMV bound'))
    nowin = dict(derived, claim_gate={k: v for k, v in derived['claim_gate'].items() if k != 'windows'})
    ok = (ok and not mv.check(derived) and derived['claim_gate']['fee_bound_max'] == 0.005527 and derived['claim_gate']['windows'] == 19
          and any('claim_gate_of' in x for x in mv.check(stale)) and any('claim_gate_of' in x for x in mv.check(nowin)))
    rec = REAL / 'harness/runtime/gt_omv_mainnet.json'
    det = 'no committed record'
    if rec.exists():
        R = json.loads(rec.read_text())
        v3 = R.get('v3_cycle') or {}
        ok = ok and not mv.check(R) and 0.97 <= (v3.get('omv_share_recurring') or 0) <= 0.995 and R['pool_bh']['pct_after'] == 100.0 \
            and R['payout']['omv_payout_total'] == 0 and R['total']['unresolved'] == 0
        det = (v3.get('omv_share_recurring'), R['pool_bh']['pct_after'], R['payout']['omv_payout_total'])
    return ok, n, mdr, det


def mv8(M):
    gs = M['gs']
    plan = {'split': {'tips': 30000, 'pool_fund': 100000, 'prize_fund': 11000}, 'sponsor': {'tip_T': 3000, 'tip_blocks': 10, 'pool_epochs': 2},
            'planned_calls': 19, 'audit': {'rounds': 1, 'auditors': 4}}
    c, sch, vals, esc = gs.checks(plan, {'ok': True})
    # B2: planned_calls must cover what cmd_run sends (14) + the audit sponsor calls (3), even when R8 said ok
    under = [gs.checks(dict(plan, planned_calls=k), {'ok': True})[0]['calls_cover_run'] for k in (0, 1, 16, 17)]
    hot = dict(plan, sponsor={'tip_T': 3100, 'tip_blocks': 10, 'pool_epochs': 2}, split=dict(plan['split'], tips=31000))
    c2, _, _, _ = gs.checks(hot, {'ok': True})
    far = dict(plan, sponsor=dict(plan['sponsor'], pool_epochs=12))
    c3, _, _, _ = gs.checks(far, {'ok': True})
    v = gs.tip_value(30, 30, 3000, 7930000, [f'{i:08x}' for i in range(40)])
    sc = 'cd' * 32
    rec = REAL / 'harness/runtime/gt_sponsor_preflight_sim.json'
    rok = (not rec.exists()) or not gs.preflight_check(json.loads(rec.read_text()))
    ok = (all(x for k, x in c.items() if k != 'tip_ratio') and c['tip_ratio'] == 0.0976 and not c2['tip_ratio_ok']
          and not c3['escrow_fits'] and len(v.encode()) <= 512 and 'label sponsor' in v and gs.mat_ok({'mat': sc}, sc)
          and not gs.mat_ok({'mat': 'ef' * 32}, sc) and not gs.mat_ok({}, sc) and [x['amount'] for x in esc['pool']] == [50000, 50000]
          and rok and gs.preflight_check({'checks': dict(c, tip_ratio_ok=False), 'dvm': {'ok': True}, 'ok': True})
          and gs.run_calls(plan) == 14 and under == [False, False, False, True])
    return ok, c, c2.get('tip_ratio_ok'), rok, under


def mv9(M):
    gw = M['gw']
    scn = gw.drill_scenario()
    res = {'claims': [{'name': 'honest', 'status': 2, 'minted_delta': 1800}, {'name': 'final-band', 'status': 2, 'minted_delta': 2000},
                      {'name': 'over-claim', 'status': 3, 'minted_delta': 0}]}
    v = gw.drill_verdict(scn, res)
    bad = gw.drill_verdict(scn, {'claims': res['claims'][:2] + [{'name': 'over-claim', 'status': 2, 'minted_delta': 2300}]})
    noch = gw.drill_verdict([x for x in scn if not x['challenge']], res)       # a drill that never challenges proves nothing
    rec = REAL / 'harness/runtime/gt_watch_drill_sim.json'
    dok = (not rec.exists()) or json.loads(rec.read_text()).get('ok') is True
    wrong = {'rows': [{'claim': 'c3', 'decision': 'final-band', 'action': 'challenge'}], 'coverage': 1.0, 'every': 50}
    scn4 = gw.drill_scenario(ver=4)                                             # R34c v4: the final band is challenged
    rec4 = REAL / 'harness/runtime/gt_watch_drill_v4_sim.json'
    dok = dok and ((not rec4.exists()) or json.loads(rec4.read_text()).get('ok') is True)
    ok = ([x['decision'] for x in scn] == ['ok', 'final-band', 'over-claim'] and [x['challenge'] for x in scn] == [False, False, True]
          and [x['challenge'] for x in scn4] == [False, True, True]
          and v['ok'] and v['upheld_challenge'] and not bad['ok'] and not noch['ok'] and dok and gw.check(wrong))
    return ok, v['ok'], bad['ok'], noch['ok']


def mv10(M):
    gc = M['gc']
    p = {'rbond': 11000, 'fee': 1000, 'minp': 1000, 'maxn': 32, 'boost': 100}
    lines = gc.prize_ev_lines(p, 50000)                    # funded above the cap: paid = rbond
    zero = gc.prize_ev_lines(p, 0)
    ok = (lines[0]['paid'] == 11000 and lines[0]['ev_atomic'] == 11000 / 2 - 1000 and lines[1]['ev_atomic'] == 11000 / 5 - 1000
          and all(x['ev_atomic'] == -1000 for x in zero) and any('normal + final' in r for r in gc.CLAIM_RULE)
          and any('does not count' in r.lower() for r in gc.CLAIM_RULE) and any('final-band' in r for r in gc.CLAIM_RULE))
    return ok, [x['ev_atomic'] for x in lines]


def mv11(M):
    """harness/kit/omvgate.py: PASS on consistent synthetic records; FAIL on a measured hashrate claim below the
    threshold in a text, a drill without an upheld challenge, a starved R8 plan and a missing OMV record."""
    spec = importlib.util.spec_from_file_location('omvgate_kat', M['root'] / 'harness/kit/omvgate.py')
    g = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(g)
    mods = {'mv': M['mv'], 'gw': M['gw'], 'gs': M['gs']}
    omv = {'total': {'fees': 10, 'omv_fee': 7, 'split': {'ours': 3, 'outside': 7}, 'unresolved': 0}, 'runs': [],
           'payout': {'mat_dero_value': 0, 'by_label': {}}, 'claim_gate': {'cv': 0.085, 'omv_bound': 0.0054, 'fee_bound_max': 0.0055, 'windows': 19}, 'b60': []}
    watch = {'rows': [{'claim': 'c3', 'decision': 'final-band', 'action': 'none'}], 'coverage': 1.0, 'every': 50}
    drill = {'ok': True, 'upheld_challenge': True, 'false_challenges': 0}
    pf = {'checks': {'r8_ok': True, 'tip_ratio': 0.0976, 'tip_ratio_ok': True}, 'dvm': {'ok': True}, 'ok': True}
    sz = {'r8': {'ok': True, 'tiers': {'1_fee_reserve': 21600}, 'planned_calls': 16, 'min_calls': 16}}
    recs = {'omv': omv, 'watch': watch, 'drill': drill, 'preflight': pf, 'sizing': sz}
    good = g.gate(recs, {'rft': 'The hashrate bound is at most 0.5 %.'}, mods)
    bad_text = g.gate(recs, {'rft': 'We measured hashrate +0.4 % over 3 windows.'}, mods)
    bad_drill = g.gate(dict(recs, drill=dict(drill, upheld_challenge=False)), {}, mods)
    bad_r8 = g.gate(dict(recs, sizing={'r8': {'ok': False, 'refused': 'tier 1_fee_reserve starves'}}), {}, mods)
    no_omv = g.gate(dict(recs, omv=None), {}, mods)
    under = g.gate(dict(recs, sizing={'r8': dict(sz['r8'], planned_calls=0, min_calls=11)}), {}, mods)
    f = lambda r: [i for i, ok, _ in r if not ok]
    ok = f(good) == [] and f(bad_text) == ['OMV6'] and f(bad_drill) == ['OMV3'] and f(bad_r8) == ['OMV5'] and 'OMV1' in f(no_omv) and f(under) == ['OMV5']
    return ok, f(good), f(bad_text), f(bad_drill), f(bad_r8)


# R36 B372 (katmut.by_design): the couplings of this file, measured 2026-11-28, each with why it is by design
COUPLED_BY_DESIGN = [
    {'kats': ['MV4', 'MV9'], 'reason': 'MV9 judges the gt_watch drill with the same GT-B60 watcher rule MV4 pins, so a watcher mutant fails the drill verdict as well'},
    {'kats': ['MV5', 'MV11'], 'reason': 'MV11 runs the KIT gate omvgate, which embeds the claim gate MV5 pins, so a claim-gate mutant fails the KIT gate as well'},
]
KATS = [('MV1', mv1), ('MV2', mv2), ('MV3', mv3), ('MV4', mv4), ('MV5', mv5), ('MV6', mv6), ('MV7', mv7), ('MV8', mv8), ('MV9', mv9),
        ('MV10', mv10), ('MV11', mv11)]
PATHS = {'mv': 'harness/gametheory/miner_value.py', 'gx': 'harness/gametheory/gt_external.py', 'sz': 'harness/gametheory/sizing.py',
         'gw': 'playbooks/gt_watch.py', 'gs': 'playbooks/gt_sponsor.py', 'gc': 'harness/gametheory/gt_contracts.py',
         'og': 'harness/kit/omvgate.py'}
MUTATIONS = [
    ('mv', "    if slot_id in ours:\n        return 'ours'", "    if slot_id in ours:\n        return 'outside'", 'B-swap: an outside -> ours swap (our miniblocks counted as outside)'),
    ('mv', "    out[sides[-1]] = out[sides[-1]] + fee - share * n", "    out[sides[0]] = out[sides[0]] + fee - share * n", 'B-swap: the leftover paid to the first slot, not the integrator'),
    ('mv', "        if found:\n            x = chain.txs([found])[found] or {}", "        if False:\n            x = chain.txs([found])[found] or {}", 'B-bh: a missing-bh call left unresolved'),
    ('mv', "max(0, int(a.get('dero_out') or 0) - int(a.get('dero_in') or 0))", "int(a.get('dero_out') or 0)", 'B-payout: an internal prize / refund counted as OMV'),
    ('gx', "    elif k <= n + u:\n        d = 'unresolved'", "    elif k <= n + f + u + 5:\n        d = 'unresolved'", 'B-miss: an over-claim the watcher misses'),
    ('gx', "    elif not stated and k <= n + f + u:\n        d = 'final-band'", "    elif not stated and k <= n + u:\n        d = 'final-band'",
     'B-miss: a v3 final-band claim challenged'),
    ('gw', "        elif height > (c['h'] or 0) + window:", "        elif height > (c['h'] or 0) + window + 1000:", 'B-miss: a challenge sent after the window'),
    ('mv', "    if min(figs) < dmin:", "    if min(figs) < dmin and False:", "B-claim: a planted 'hashrate +0.4 % measured' allowed"),
    ('mv', "        return False, ('hashrate % sentence refused:", "        return True, ('hashrate % sentence refused:", 'B-claim: the gate fails open (an unrecognised hashrate % sentence allowed)'),
    ('mv', "    if f['windows'] >= have:", "    if False:", 'B-claim: stated windows above the record windows accepted (1500 of 19)'),
    ('mv', "        if max(figs) > fb + 1e-12:", "        if False:", "B-claim: a bound above fee_bound_max allowed ('at most 50 %')"),
    ('mv', "    if measured and gain:", "    if measured and gain and not BOUND_WORDS.search(s):", "B-claim: a hedge word cancels a measured verb ('rose 0.4 % (could be noise)')"),
    ('mv', "    figs = _figures(s)\n", "    figs = _figures(s[HASH_RX.search(s).end():])\n", "B-claim: a % before the word hashrate is not read ('a 4 % hashrate gain')"),
    ('mv', "        if diff:\n            bad.append(f'claim_gate is not", "        if False:\n            bad.append(f'claim_gate is not", 'B-detect: a record whose claim_gate the code would not write passes check'),
    ('sz', "    for name, amt in (('1_fee_reserve', reserve),", "    for name, amt in (('1_fee_reserve', 0),", 'B-starve: a budget that starves the fee reserve'),
    ('sz', "    if int(planned_calls) < nmin:", "    if False:", 'B-starve: planned_calls 0 for 10 tips accepted (tier 1 starved by an understated call count)'),
    ('gs', "         'calls_cover_run': pc >= run_calls(plan)", "         'calls_cover_run': True or pc >= run_calls(plan)", 'B-cover: a plan whose planned_calls do not cover the run passes the plan checks'),
    ('mv', "    return (2.0 * cv / delta) ** 2", "    return (2.0 * cv / delta)", 'B-detect: n without the square'),
    ('gs', "    return T > 0 and T / R <= TIP_RATIO_MAX", "    return T > 0", 'B-tip: a tip above T/R 0.1 accepted'),
    ('gw', "    return {'ok': ok and upheld and false_ch == 0,", "    return {'ok': ok and false_ch == 0,", 'B-drill: a drill without an upheld challenge passes'),
    ('gc', "    paid = max(0, min(int(prize or 0), min(rb, maxn * fee) - int(cap_less or 0)))", "    paid = int(prize or 0)",
     'B-ev: the join-card EV ignores the v3 paid cap'),
    ('og', "            if not ok:\n                refused.append(", "            if False:\n                refused.append(", 'B-gate: the KIT gate skips the hashrate claim scan'),
    ('og', "    res.append(('OMV3', d.get('ok') is True and d.get('upheld_challenge') is True", "    res.append(('OMV3', d.get('ok') is True",
     'B-gate: the KIT gate accepts a drill without an upheld challenge'),
    ('og', "and int(r8.get('planned_calls') or 0) >= r8['min_calls']", "or True", 'B-gate: the KIT gate accepts an R8 record whose planned_calls are below min_calls'),
]
OWNERS = {'B-swap': ['MV1'], 'B-bh': ['MV2'], 'B-payout': ['MV3'], 'B-miss': ['MV4'], 'B-claim': ['MV5'], 'B-starve': ['MV6'],
          'B-detect': ['MV7'], 'B-tip': ['MV8'], 'B-cover': ['MV8'], 'B-drill': ['MV9'], 'B-ev': ['MV10'], 'B-gate': ['MV11']}


def run_kats(root):
    with contextlib.redirect_stdout(io.StringIO()):
        M = mods(root)
    res = []
    for name, fn in KATS:
        crash = False
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                ok, *det = fn(M)
        except (Exception, SystemExit) as e:                      # noqa: BLE001 — a crash is a failure, never a catch
            ok, det, crash = False, [f'{type(e).__name__}: {e}'], True
        res.append((name, bool(ok), str(det), crash))
    return res


def defect(why):
    return why.split(':', 1)[0]


def main(argv):
    if {'-h', '--help'} & set(argv):
        print(__doc__)
        return 0
    if argv[:1] == ['--kats-json']:
        r = run_kats(argv[1])
        print(json.dumps({'failed': [n for n, ok, _, _ in r if not ok], 'crash': [n for n, _, _, c in r if c]}))
        return 0
    res = run_kats(ROOT)
    for name, ok, det, _ in res:
        print(f"{'ok  ' if ok else 'FAIL'} {name} {det[:500]}")
    if not all(ok for _, ok, _, _ in res):
        print(f'\nr34 WS2 miner-value KATs: {sum(o for _, o, _, _ in res)}/{len(KATS)} ok · mutations not run (a KAT failed)')
        return 3
    spec = importlib.util.spec_from_file_location('katmut_ws2', ROOT / 'harness/kit/katmut.py')
    K = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(K)
    missed = coupled = designed = 0
    for k, find, repl, why in MUTATIONS:
        text = (ROOT / PATHS[k]).read_text(encoding='utf-8')
        if text.count(find) != 1:
            print(f'  ??        {why}: find text occurs {text.count(find)} times')
            missed += 1
            continue
        with tempfile.TemporaryDirectory(prefix='ws2-mut-') as d:
            for rel in COPY:
                shutil.copytree(ROOT / rel, Path(d) / rel, ignore=shutil.ignore_patterns('__pycache__', 'r33'))
            (Path(d) / PATHS[k]).write_text(text.replace(find, repl, 1), encoding='utf-8')
            try:
                p = subprocess.run([sys.executable, '-I', '-B', __file__, '--kats-json', d], capture_output=True, text=True, timeout=300)
                out = json.loads(p.stdout.strip().splitlines()[-1])
                failed, crashed = out['failed'], set(out['crash'])
            except (ValueError, IndexError, subprocess.TimeoutExpired):
                failed, crashed = [n for n, _ in KATS], {n for n, _ in KATS}
        owners = OWNERS.get(defect(why), [])
        verdict, cpl = K.classify(failed, owners)
        if verdict == 'proved' and not (set(owners) & set(failed)) - crashed:
            verdict = 'INVALID'                      # every owning KAT that failed CRASHED: a crash proves nothing
        print(f'  {verdict:<9} {why}' + (f'  [{",".join(failed)}]' if failed else ''))
        missed += verdict != 'proved'
        coupled += bool(cpl)
        designed += K.by_design(cpl, COUPLED_BY_DESIGN)   # R36 B372: a named coupling
    print('\n' + K.summary('r34 WS2 miner-value KATs', len(KATS), len(MUTATIONS), missed, coupled, designed))
    return 4 if missed else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
