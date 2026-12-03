#!/usr/bin/env python3
"""sizing.py — r32 (artifacts/dero-game-theory-rft.md D-GT-7, amending D-GT-6): how many mainnet wallets, and what
balance per role, from the harness's own evidence. LLM-free and reproducible: inputs in, one JSON decision out.

Inputs (each named in the record with its file):
  measured earn   ~/derohe-persist/gt-sim/runs/r32-mainnet-earn/events.jsonl (or --earn FILE): earn_tick / earn_balances
                  -> measured DERO/day (chain-credited); absent = no measured mainnet mining yet
  estimate        harness/runtime/gt_time_to_coins.json (the live-difficulty estimate; reported, never decides alone)
  gas             harness/runtime/gt_gas_census_v3.json (r34 close GT-B58: the versioned DVM census of the current
                  sources, load_gas / census_for; the R33 gt_gas_census.json only when no versioned census exists)
  mechanisms      gametheory/mechanisms.json + playbooks/params_r32.json 'mainnet' (deposits, bonds, stakes)
  fees            config FEE_PER_KB = 20 atomic per KB (config/config.go:49), storage gas cap 20,000 per tx
                  (MAX_STORAGE_GAS_ATOMIC_UNITS, config/config.go:46); a tx's fee must cover its storage gas
Rules (D-GT-7):
  R1 the default is D-GT-6: 2 wallets (m1 deployer + player, m2 player) x 4.00000 DERO.
  R2 the cost of the first cycle per role = its deposits + its calls x fee_per_call (+ the deploys for m1), times the
     safety margin 2; a role whose cost exceeds its target raises the target to that cost (rounded up to 0.1 DERO).
  R3 only MEASURED mining may change the wallet count: a third wallet (a juror, so an M1 dispute can settle) is added
     when the measured DERO/day earns every target, the third's included, within MAX_HOURS of mining.
  R4 the success criterion (one full measured mainnet cycle, G36) needs a settled game: N >= 2 always.
  R5 (r34h GT-B21, the R33 residuals A05 / A06 made refusals): the M3 prize the cycle funds (--prize, default the
     params' derived prize_cap_atomic) must satisfy A05 rbond >= prize (a withheld reveal forfeits at least the prize
     it can swing, econsim.m3_withholding) and A06 maxn x fee >= prize (filling every entry slot with Sybils costs at
     least the prize, the entry fee being spent, R33 GT-A06); a plan that breaks either is refused (exit 4), nothing
     written.
  python3 -I harness/gametheory/sizing.py [--earn FILE] [--write] [--live] [--prize N]
                                                       exit 0 · 2 an input unreadable · 4 refused (R5 A05 / A06)
  --live sizes from the r34/ generations installed by D-GT-59 step 1 (LIVE_FILES) instead of the cycle's default files.
  python3 -I harness/gametheory/sizing.py --r8 PLAN.json [--write]     R34 WS2 R8 one budget; exit 3 = the plan starves
                                                                       the fee reserve, the sponsor split or the bounties
"""
import argparse, datetime, json, math, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
DERO = 100000
DEFAULT_N, DEFAULT_TARGET = 2, 4 * DERO          # D-GT-6 (the user's start)
MARGIN = 2.0
MAX_HOURS = 24.0
FEE_PER_KB = 20                                  # config/config.go:49
STORAGE_CAP = 20000                              # config/config.go:46
TX_KB = 3                                        # an SC call tx is a few KB at ring size 2 (size floor, rounded up)
DEFAULT_EARN = Path.home() / 'derohe-persist/gt-sim/runs/r32-mainnet-earn/events.jsonl'


def _earn_counter():
    """gtlib.EARN_COUNTER, the fee-inclusive chain counter the earn job's ticks name since r34 (imported on use)."""
    sys.path.insert(0, str(ROOT / 'playbooks'))
    import gtlib  # noqa: E402
    return gtlib.EARN_COUNTER


def _cycle_audit():
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import cycle_audit  # noqa: E402
    return cycle_audit


def rate_source(rows, counter=None):
    """which earn ticks feed measured_rate: the chain counter's name, or 'no fee-inclusive ticks' (r34 CRIT-06). Pure."""
    want = counter or _earn_counter()
    return want if any(r.get('kind') == 'earn_tick' and r.get('counter') == want for r in rows) else 'no fee-inclusive ticks'


def measured_rate(rows, counter=None):
    """DERO/day from the earn log (None when it cannot be measured; hours = the measured span).
    r34 CRIT-06: only earn_tick rows of the CHAIN-derived, fee-inclusive counter (gtlib.EARN_COUNTER; each tick names
    its counter and launch) are used, through cycle_audit.chain_rate (summed per launch, each launch counts from 0).
    The old reward // 10 ticks (no counter field) never feed sizing: with none of the new ticks the rate is None
    (rate_source says 'no fee-inclusive ticks'). None also when < 2 ticks or < 30 min."""
    want = counter or _earn_counter()
    if rate_source(rows, want) != want:
        return None, 0.0
    cr = _cycle_audit().chain_rate(rows, counter=want)
    if not cr:
        return None, 0.0
    hours = cr['hours']
    if hours < 0.5:
        return None, hours
    rate = sum(cr['atomic'].values()) / DERO / hours * 24
    return (rate if rate > 0 else None), hours


# r34 close GT-B58: the versioned DVM census (dvm/r34_gas_census_v3_test.go TestR34GasCensusVersioned via the
# gt_pipeline debug stage, GT_GAS_CENSUS_V3_OUT) replaces the frozen-R33, max-merged gt_gas_census.json as sizing's
# input. Keys are file#sha12:entry; only the generation each file has NOW counts (a stale census is refused, never
# read as current), and only the contracts the cycle installs and plays (CYCLE_FILES) size its fees.
CENSUS_V3 = 'harness/runtime/gt_gas_census_v3.json'
CYCLE_FILES = ('gt_attest.bas', 'gt_service.bas', 'gt_prize.bas', 'gt_audit.bas')
# r34h GT-B58: the generations D-GT-59 step 1 installed on mainnet (gt_cycle --attest-version 4 --audit-version 3.4
# --prize-version v3.2 --service-version v3.1); the versioned census measures them since r34h (gcLive).
LIVE_FILES = ('r34/gt_attest_v4.bas', 'r34/gt_service_v31.bas', 'r34/gt_prize_v32.bas', 'r34/gt_audit_v34.bas')


def census_for(doc, root=None, files=CYCLE_FILES):
    """({'<file>:<entry>': [compute, storage]}, problems) from a versioned census for the CURRENT generation of
    `files` (sha12 of gametheory/contracts/<file> now). A file whose census generation differs from its bytes now,
    or that the census lacks, is a problem (the census is stale for it) and contributes nothing. Pure apart from the
    reads of the contract files."""
    import hashlib
    root = Path(root or ROOT)
    out, probs = {}, []
    vers = (doc or {}).get('versions') or {}
    gas = (doc or {}).get('gas') or {}
    for f in files:
        now = hashlib.sha256((root / 'gametheory/contracts' / f).read_bytes()).hexdigest()[:12]
        if vers.get(f) != now:
            probs.append(f'{f}: census generation {vers.get(f)} != the file now {now} (re-run the debug stage)')
            continue
        pre = f'{f}#{now}:'
        for k, v in gas.items():
            if k.startswith(pre):
                out[f + ':' + k[len(pre):]] = [int(v[0]), int(v[1])]
    return out, probs


def load_gas(root=None, files=CYCLE_FILES):
    """(gas map, source, problems): the versioned census for the current generations of `files` (default the cycle's
    files; LIVE_FILES for the r34/ generations); the old census only when no versioned one exists (named as such in
    the source, so a reader sees which; it has no r34/ keys, so files other than CYCLE_FILES are a problem there).
    Pure apart from the reads."""
    root = Path(root or ROOT)
    v3 = root / CENSUS_V3
    if v3.exists():
        g, probs = census_for(json.loads(v3.read_text()), root, files)
        return g, CENSUS_V3, probs
    if tuple(files) != CYCLE_FILES:
        return {}, CENSUS_V3, [f'{CENSUS_V3} absent: the R33 census has no key for {list(files)}']
    return json.loads((root / 'harness/runtime/gt_gas_census.json').read_text()), 'harness/runtime/gt_gas_census.json (R33, unversioned)', []


def fee_per_call(gas):
    """the fee of the costliest CALL (r34 close: installs are deploy_fee's; the versioned census measures them at the
    real cap, ~19,000 storage gas for gt_attest, which is not a call's fee). Pure."""
    st = max((v[1] for k, v in gas.items() if not k.endswith(':Initialize')), default=0)
    return min(STORAGE_CAP, st) + TX_KB * FEE_PER_KB


def deploy_fee(gas):
    return sum(min(STORAGE_CAP, v[1]) + 10 * FEE_PER_KB for k, v in gas.items() if k.endswith(':Initialize'))


def prize_bound_refusals(z, prize):
    """R5 (GT-B21): the A05 / A06 refusals of an M3 plan, [] when both hold. z = the prize params {rbond, maxn, fee};
    prize = the prize per round (atomic). A missing input is a refusal (a bound that cannot be checked is not held).
    Pure."""
    out = []
    if not isinstance(prize, int) or isinstance(prize, bool) or prize <= 0:
        return [f'R5: no prize per round stated ({prize!r}): A05 / A06 cannot be checked']
    rb, mx, fee = z.get('rbond'), z.get('maxn'), z.get('fee')
    if not isinstance(rb, int) or isinstance(rb, bool):
        out.append(f'R5 A05: rbond {rb!r} is not stated')
    elif rb < prize:
        out.append(f'R5 A05: rbond {rb} < prize {prize}: a withheld reveal forfeits less than the prize it can swing')
    if not all(isinstance(v, int) and not isinstance(v, bool) for v in (mx, fee)):
        out.append(f'R5 A06: maxn {mx!r} or fee {fee!r} is not stated')
    elif mx * fee < prize:
        out.append(f'R5 A06: maxn x fee = {mx} x {fee} = {mx * fee} < prize {prize}: Sybils filling every slot pay less than the prize')
    return out


def decide(params, gas, rate, est_rate, rows_src, prize=None):
    fpc = fee_per_call(gas)
    a, z, s = params['attest'], params['prize'], params['service']
    if prize is None:
        prize = (params.get('derived') or {}).get('prize_cap_atomic')
    refusals = prize_bound_refusals(z, prize)
    # the first cycle: m1 deploys 3 contracts + 7 setup calls (R33: + prize SetFees), plays M3 (enter, reveal, withdraw), M2 (2 notarize + claim)
    # and claims M1 (k = 10 miniblocks, unchallenged); m2 plays M3 and M2. Principal stays the user's default 1 DERO.
    principal = 1 * DERO
    zfee = z.get('fee', 1000)      # R33 GT-A06: the gt_prize entry fee is spent, not returned
    cost = {
        'm1': deploy_fee(gas) + 7 * fpc + (principal + z['rbond'] + zfee + 3 * fpc) + (2 * s['fee'] + 3 * fpc) + (10 * a['bond'] + 2 * fpc),
        'm2': (principal + z['rbond'] + zfee + 3 * fpc) + (2 * s['fee'] + 3 * fpc),
    }
    reasons = [f'R1 default: {DEFAULT_N} wallets x {DEFAULT_TARGET / DERO:.5f} DERO (D-GT-6)',
               f'R2 fee per call {fpc} atomic (max call storage gas {max((v[1] for k, v in gas.items() if not k.endswith(':Initialize')), default=0)} + {TX_KB} KB x {FEE_PER_KB}); deploy fees {deploy_fee(gas)}']
    roles = {'m1': DEFAULT_TARGET, 'm2': DEFAULT_TARGET}
    for r, c in cost.items():
        need = math.ceil(c * MARGIN / (DERO // 10)) * (DERO // 10)
        if need > roles[r]:
            reasons.append(f'R2 {r}: first-cycle cost {c} x {MARGIN} = {need} > target -> raised')
            roles[r] = need
        else:
            reasons.append(f'R2 {r}: first-cycle cost {c} x {MARGIN} fits the {roles[r] / DERO:.5f} DERO target')
    if rate is None:
        reasons.append('R3 no measured mainnet mining yet: the wallet count stays at the default (an estimate never decides)')
    else:
        juror = math.ceil((a['minstake'] + 3 * fpc) * MARGIN / (DERO // 10)) * (DERO // 10)
        hours = (sum(roles.values()) + juror) / DERO / rate * 24
        if hours <= MAX_HOURS:
            roles['j1'] = juror
            reasons.append(f'R3 measured {rate:.3f} DERO/day earns {len(roles)} targets in {hours:.1f} h <= {MAX_HOURS} h: add juror j1 (an M1 dispute can settle)')
        else:
            reasons.append(f'R3 measured {rate:.3f} DERO/day needs {hours:.1f} h for a third wallet > {MAX_HOURS} h: stay at {len(roles)}')
    reasons.append(f'R4 the success criterion needs a settled game: N = {len(roles)} >= 2')
    reasons += refusals or [f'R5 A05 rbond {z["rbond"]} >= prize {prize}; A06 maxn x fee {z["maxn"] * z["fee"]} >= prize {prize}']
    return {'n_wallets': len(roles), 'targets_atomic': roles, 'targets_dero': {k: f'{v / DERO:.5f}' for k, v in roles.items()},
            'first_cycle_cost_atomic': cost, 'fee_per_call_atomic': fpc, 'measured_dero_per_day': rate,
            'estimated_dero_per_day': est_rate, 'reasons': reasons, 'earn_source': rows_src,
            'prize_atomic': prize, 'refusals': refusals}


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--earn', default=str(DEFAULT_EARN))
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--r8', default=None, help='R34 WS2: an R8 budget plan JSON (fee reserve -> sponsor split -> bounties -> locks)')
    ap.add_argument('--live', action='store_true', help='r34h: size from the D-GT-59 live generations (LIVE_FILES)')
    ap.add_argument('--prize', type=int, default=None, help='r34h R5: the M3 prize per round, atomic (default the params '
                    "derived prize_cap_atomic)")
    a = ap.parse_args(argv)
    try:
        gas, gas_src, gas_probs = load_gas(files=LIVE_FILES if a.live else CYCLE_FILES)
        if gas_probs:
            print(f'sizing: the versioned gas census is stale: {gas_probs}')
            return 2
        params = json.loads((ROOT / 'playbooks/params_r32.json').read_text())['params']['mainnet']
    except (OSError, ValueError, KeyError) as e:
        print(f'sizing: input unreadable ({type(e).__name__}: {e})')
        return 2
    if a.r8:
        d = r8_from_file(a.r8, gas)
        print(json.dumps(d, indent=1))
        if a.write and d['ok']:
            print(f'written {r8_write(d).name} (r8)')
        return 0 if d['ok'] else 3
    try:
        est = json.loads((ROOT / 'harness/runtime/gt_time_to_coins.json').read_text()).get('dero_per_day')
    except (OSError, ValueError):
        est = None
    rows = []
    ep = Path(a.earn)
    if ep.exists():
        rows = [json.loads(l) for l in ep.read_text().splitlines() if l.strip()]
    rate, hours = measured_rate(rows)
    src = rate_source(rows) if rows else None
    d = decide(params, gas, rate, est, (f'measured earn log ({src})' if rows else 'none (no mainnet mining yet)'), prize=a.prize)
    if d['refusals']:
        print(json.dumps({'refused': d['refusals'], 'prize_atomic': d['prize_atomic']}, indent=1))
        return 4
    d.update({'decided_at': datetime.datetime.now().astimezone().isoformat(timespec='seconds'), 'measured_hours': round(hours, 2),
              'gas_source': gas_src,
              'inputs': [gas_src.split(' ')[0], 'playbooks/params_r32.json', 'harness/runtime/gt_time_to_coins.json',
                         'the mainnet earn log (private run dir)']})
    print(json.dumps({k: d[k] for k in ('n_wallets', 'targets_dero', 'measured_dero_per_day', 'estimated_dero_per_day', 'reasons')}, indent=1))
    if a.write:
        f = ROOT / 'harness/runtime/gt_sizing_last.json'
        keep = (json.loads(f.read_text()) if f.exists() else {}).get('r8')          # R34 WS2: the R8 decision stays
        f.write_text(sizing_text(json.loads(json.dumps(d, sort_keys=True)), keep))
    return 0



# ---------------------------------------------------------------- D-GT-8: the two-wallet mainnet game, viability gate
# The user (2026-11-15): start the m1-m2 game at 1 DERO each; stakes may be fractions of a DERO; the game must be
# economically viable. In a CLOSED two-wallet game the payoffs sum to -fees (every transfer is between the two players
# and the contracts pay out only what they hold, D-GT-3), so both players cannot gain at once. The gate therefore
# evaluates roles: each PARTICIPANT must expect a non-negative net (its share of the sponsor-funded prize minus its own
# recurring fees); the SPONSOR (m1) buys activity with a budget, recorded as the price of the activity (DERO per call),
# the R32 lever (econsim hashrate_gain: real value routed to miners per block).
FEE_FRACTION_MAX = 0.10   # (a) recurring fees per round <= 10 % of the participant's stake: a no-loss pool must return
#                           at least 90 % of principal to a player who never wins (the design bound; stated, not measured)
SAFETY = 0.25             # (e) keep 25 % of each wallet's balance unspent for fee variance and a second attempt


def viability(plan, fee_call, fee_install, budget_each, ponzi_shaped=False):
    """the five D-GT-8 checks for one plan {'principal', 'rbond', 'sponsor', 'rounds', 'boost', 'bond', 'k'} -> dict."""
    p, rb, S, R, boost = plan['principal'], plan['rbond'], plan['sponsor'], plan['rounds'], plan['boost']
    setup_calls = 8 + 2                                   # SetParams x3, SetMAT x2, Freeze x3, Claim + Finalize
    setup = 3 * fee_install + setup_calls * fee_call
    per_round = {'m1': 5 * fee_call, 'm2': 3 * fee_call}  # m1: Fund, Enter, Reveal, Draw, Withdraw · m2: Enter, Reveal, Withdraw
    w1 = p * (100 + boost) // 100                        # m1 mined to its address and claimed MAT: boosted
    w2 = p                                               # m2 unboosted in the base case (it may claim too: then equal)
    W = w1 + w2
    ev = {'m1': S * w1 / W - per_round['m1'], 'm2': S * w2 / W - per_round['m2']}
    ev_boost_gain = S * (w1 / W - p / (p + w2))          # (c) what the MAT boost adds for the same stake
    fee_frac = max(per_round[r] + (setup / R if r == 'm1' else 0) for r in per_round) / p
    spend = {'m1': setup + R * (per_round['m1'] + S) + plan['k'] * plan['bond'] + p + rb,
             'm2': R * per_round['m2'] + p + rb}
    checks = {
        'a_fees_bounded': fee_frac <= FEE_FRACTION_MAX,
        'b_participants_gain': ev['m2'] >= 0 and S * w1 / W - per_round['m1'] >= 0,
        'c_same_address_incentive': ev_boost_gain > 0,
        'd_no_ponzi': not ponzi_shaped,
        'e_budget': all(spend[r] <= budget_each * (1 - SAFETY) for r in spend),
    }
    return {'ok': all(checks.values()), 'checks': checks, 'fee_fraction': round(fee_frac, 4), 'setup_atomic': setup,
            'per_round_fees': per_round, 'ev_atomic': {k: round(v, 1) for k, v in ev.items()},
            'boost_gain_atomic': round(ev_boost_gain, 1), 'spend_atomic': spend,
            'sponsor_price_per_call_atomic': round(S / (per_round['m1'] / fee_call + per_round['m2'] / fee_call), 1)}


def plan_two_wallet(fee_call, fee_install, budget_each, rounds=None, rbond=1000, boost=100, bond=615, k=10):
    """the cheapest viable plan on a grid (rounds 1-5, principal, sponsor) for the budget, or the refusal with the
    smallest budget at which one passes. More rounds amortise the one-off setup fees (deploy + parameters). Deterministic."""
    grid_p = [int(x * 1000) for x in (5, 10, 20, 30, 40, 50, 75, 100, 150, 200, 300, 500)]
    best = None
    for R in ([rounds] if rounds else range(1, 6)):
        for p in grid_p:
            for S in range(1000, p + 1, 1000):
                plan = {'principal': p, 'rbond': rbond, 'sponsor': S, 'rounds': R, 'boost': boost, 'bond': bond, 'k': k}
                v = viability(plan, fee_call, fee_install, budget_each)
                if v['ok']:
                    cost = v['spend_atomic']['m1'] + v['spend_atomic']['m2'] - 2 * p - 2 * rbond   # money not returned
                    if best is None or (cost / R, cost) < (best[0] / best[1]['rounds'], best[0]):
                        best = (cost, plan, v)
                    break
    if best:
        return {'viable': True, 'plan': best[1], 'viability': best[2]}
    for b in range(budget_each, 50 * budget_each + 1, budget_each // 4 or 1):
        r = plan_two_wallet(fee_call, fee_install, b, rounds, rbond, boost, bond, k) if b != budget_each else None   # noqa: E501
        if r and r['viable']:
            return {'viable': False, 'reason': f'no plan passes at {budget_each} atomic each', 'min_budget_each_atomic': b}
    return {'viable': False, 'reason': 'no plan passes up to 50x the budget', 'min_budget_each_atomic': None}


# ---------------------------------------------------------------- R32a: the N-wallet ladder (3 -> 5 wallets)
# The user (2026-11-15): "run the second mainnet cycle with a third wallet - and increment this game until it reaches 5
# wallets". Roles: names[0] sponsor + claimer (mined, MAT-boosted), names[1] finalizer, every wallet a prize player, every
# wallet but the sponsor an auditor in the gt_audit bounty rounds. One deployment serves the whole ladder (maxn >= 5), so
# the install fees are paid once (ladder_setup) and each step pays only its rounds.
# (f) research (scratchpad r32a/research_web.md §Q2, RANDAO last-revealer): a player who sees it would lose can withhold
#     its reveal and change the draw; it forfeits its reveal bond, so the bond must be at least the prize it can swing.
# (g) research §Q3 (Truebit verifier's dilemma, Chainlink alert bounty): an audit bounty must pay an honest auditor more
#     than its own fees, or rational auditors stop auditing.
AUDIT_CALLS_SPONSOR = 3      # Post, RevealSponsor, Settle
AUDIT_CALLS_AUDITOR = 3      # Enter, Reveal, Withdraw
# r34r3 port (gt_audit v3.2 D-GT-41): every Enter also pays the round's non-refundable entry fee
# efee_r = max(efee, ceil(bounty / maxn)) (burned); efee and maxn are the cycle's (playbooks/gtlib.PARAMS audit).
AUDIT_EFEE = 1
AUDIT_MAXN = 8
# R34 GT-B13 (D-GT-75, the B13 close check over the two full mainnet game cycles): viability_n left out two gt_prize rules.
# (1) every Enter pays the entry fee, which the contract burns (gt_prize_v32.bas Enter:265 STORE("burned", burned + fee));
# (2) gt_prize v3.2 caps the paid prize at MIN(prize, MIN(rbond, maxn * fee) - 1) (Draw:300): a plan with rbond <= S pays
# rbond - 1 a round, not S (20261121T010441: S 4,000, rbond 1,000 -> paid 999 a round; the participants' prize net -4,001
# against the old model's +3,333 and the corrected -4,167.5). gt_prize v3 (r34-mainnet-v3) has no cap (paid 11,000 a round).
PRIZE_FEE = 1000                 # gt_prize STORE("fee", 1000), the deployed default (SetFees can change it: plan 'pfee')
PRIZE_MAXN = 32                  # gt_prize STORE("maxn", 32)
PRIZE_VER_CAP = 32               # the paid-prize cap exists from gt_prize v3.2
PRIZE_VER_LIVE = 32              # the live generation (r34e-mainnet-v4: gt_prize v3.2)
AUDIT_VER_LIVE = 35              # R36 GT-B162: v3.5 live since 2026-11-27 (r36-mainnet-v35). R35 GT-B147: the live gt_audit generation (r34e-mainnet-v4: gt_audit v3.4, efee_r =
                                 # floor(b / maxn) + efee); r8_plan sizes the live budget's bounties with it


def prize_paid(S, rbond, pfee=PRIZE_FEE, pmaxn=PRIZE_MAXN, pver=PRIZE_VER_LIVE):
    """R34 GT-B13: what gt_prize pays the winner of a round funded with S (v3.2: MIN(S, MIN(rbond, maxn * fee) - 1);
    v3: S). Pure."""
    return min(S, min(rbond, pmaxn * pfee) - 1) if int(pver) >= PRIZE_VER_CAP else S


def audit_efee_r(bounty, maxn=AUDIT_MAXN, efee=AUDIT_EFEE, ver=33):
    """gt_audit v3.2 a<n>_efee = max(efee, ceil(bounty / maxn)); v3.4 (ver >= 34, R34 closure GT-B41 / RA1-03):
    floor(bounty / maxn) + efee. Pure."""
    if int(ver) >= 34:
        return int(bounty) // int(maxn) + int(efee)
    return max(int(efee), (int(bounty) + int(maxn) - 1) // int(maxn))


def ladder_setup(fee_call, fee_install, contracts=4, finalize=True):
    """the one-off cost of the ladder: installs + SetParams/SetMAT/Freeze + one claim and finalize. Pure.
    R36 GT-B113: finalize=False when the attest Finalize is booked on its finalizer (viability_n with plan 'attest')."""
    calls = (contracts) + 2 + contracts + (2 if finalize else 1)   # SetParams, SetMAT x2, Freeze per contract, Claim (+Finalize)
    return contracts * fee_install + calls * fee_call


# R36 GT-B113 (D-GT-79): viability_n modelled the prize and audit games only, while a cycle's participants also play the
# service game (Commit / Notarize / ClaimRebate: the fee less its rho rebate, three calls) and the attest game (the
# finalizer's Finalize). 20261121T010441's participants were -1,419..-2,656 off the corrected model; with these two terms
# the rest is the prize lottery and the per-call fee noise (KAT test_gt_viability_r36.py). The terms are OPT-IN plan keys
# (an older plan without them is unchanged):
#   plan['service'] = {'fee', 'rho', 'commits': int or {wallet: n}, 'subsidy_share' (default 0), 'sponsored' (bool)}
#   plan['attest']  = {'finalizes': {wallet: n}}  (default {names[1]: 1}: the finalizer role)
def _per_wallet(v, names, default=0):
    if isinstance(v, dict):
        return {w: int(v.get(w, default) or 0) for w in names}
    return {w: int(v if v is not None else default) for w in names}


def game_terms(plan, names, fee_call):
    """{'service': {w: net}, 'attest': {w: net}, 'calls': {w: modelled calls}} of the optional service / attest games
    (econsim.m2_participant_net, econsim.m1_finalizer_net); sponsor names[0] also pays Sponsor + RefundSponsor when the
    epoch is sponsored. Pure."""
    import econsim as _E
    out = {'service': {w: 0.0 for w in names}, 'attest': {w: 0.0 for w in names}, 'calls': {w: 0 for w in names}}
    sv = plan.get('service')
    if sv:
        com = _per_wallet(sv.get('commits', 1), names, 0)
        for w in names:
            out['service'][w] = _E.m2_participant_net(sv['fee'], sv['rho'], fee_call, com[w], sv.get('subsidy_share', 0))
            out['calls'][w] += com[w] * _E.M2_CALLS_PER_COMMIT
        if sv.get('sponsored') and names:
            out['service'][names[0]] -= _E.M2_CALLS_SPONSOR * fee_call
            out['calls'][names[0]] += _E.M2_CALLS_SPONSOR
    at = plan.get('attest')
    if at:
        fin = _per_wallet(at.get('finalizes', {names[1]: 1} if len(names) > 1 else {}), names, 0)
        for w in names:
            out['attest'][w] = _E.m1_finalizer_net(fee_call, fin[w])
            out['calls'][w] += fin[w]
    return out


def viability_n(plan, n, fee_call, fee_install, budgets, ponzi_shaped=False, amortise_steps=3, deployed=False):
    """the seven R32a checks for an n-wallet step. plan: principal, rbond, sponsor, rounds, boost, bond, k, bounty,
    abond, audits. budgets: {wallet: atomic}. The setup is amortised over the ladder's steps. Pure."""
    p, rb, S, R, boost = plan['principal'], plan['rbond'], plan['sponsor'], plan['rounds'], plan['boost']
    B, ab, A = plan['bounty'], plan['abond'], plan['audits']
    er = audit_efee_r(B, plan.get('amaxn', AUDIT_MAXN), plan.get('aefee', AUDIT_EFEE), plan.get('aver', 33))  # entry fee, burned
    names = sorted(budgets, key=lambda w: int(w[1:]) if w[1:].isdigit() else w)[:n]
    fin_on_finalizer = bool(plan.get('attest'))              # R36 GT-B113: the Finalize is the finalizer's call
    setup = ladder_setup(fee_call, fee_install, finalize=not fin_on_finalizer) / amortise_steps
    fees = {w: R * (5 if i == 0 else 3) * fee_call + A * (AUDIT_CALLS_SPONSOR if i == 0 else AUDIT_CALLS_AUDITOR) * fee_call
            for i, w in enumerate(names)}
    fees[names[0]] += setup
    wts = {w: (p * (100 + boost) // 100 if i == 0 else p) for i, w in enumerate(names)}
    W = sum(wts.values())
    pfee = plan.get('pfee', PRIZE_FEE)
    paid = prize_paid(S, rb, pfee, plan.get('pmaxn', PRIZE_MAXN), plan.get('pver', PRIZE_VER_LIVE))
    prize_ev = {w: R * paid * wts[w] / W for w in names}
    for w in names:                                 # R34 GT-B13: the entry fee of every Enter is burned
        fees[w] += R * pfee
    audit_ev = {w: (0 if i == 0 else A * (B // (n - 1) - er)) for i, w in enumerate(names)}      # v3: floor share - efee_r
    gt = game_terms(plan, names, fee_call)                  # R36 GT-B113: service + attest (0 when the plan has neither)
    games = {w: gt['service'][w] + gt['attest'][w] for w in names}
    net = {w: prize_ev[w] + audit_ev[w] + games[w] - fees[w] - (R * S + A * B if i == 0 else 0) for i, w in enumerate(names)}
    stake = {w: p + rb + (0 if i == 0 else ab) for i, w in enumerate(names)}
    # the budget check pays the WHOLE one-off setup in the step that deploys (deployed=False); the EV amortises it
    extra = 0 if deployed else ladder_setup(fee_call, fee_install, finalize=not fin_on_finalizer) - setup
    spend = {w: fees[w] + stake[w] + max(0.0, -games[w]) + (R * S + A * B + plan['k'] * plan['bond'] + extra if i == 0 else A * er)
             for i, w in enumerate(names)}
    per_round_frac = max((fees[w] - (setup if i == 0 else 0)) / max(1, R) / stake[w] for i, w in enumerate(names))
    boost_gain = S * (wts[names[0]] / W - p / (p * n))
    checks = {
        'a_fees_bounded': per_round_frac <= FEE_FRACTION_MAX,
        'b_participants_gain': all(net[w] >= 0 for w in names[1:]),
        'c_same_address_incentive': boost_gain > 0,
        'd_no_ponzi': not ponzi_shaped,
        'e_budget': all(spend[w] <= budgets[w] * (1 - SAFETY) for w in names),
        'f_withhold_deterred': rb >= S,     # econsim.m3_withholding single-withhold bound (R34 W34-3; v3 also caps paid on chain)
        'g_audit_pays': n < 2 or B // (n - 1) - er >= AUDIT_CALLS_AUDITOR * fee_call,      # v3.2: net of efee_r
    }
    return {'ok': all(checks.values()), 'checks': checks, 'wallets': names, 'fee_fraction_per_round': round(per_round_frac, 4),
            'setup_amortised_atomic': round(setup), 'fees_atomic': {w: round(v) for w, v in fees.items()},
            'net_atomic': {w: round(v, 1) for w, v in net.items()}, 'spend_atomic': {w: round(v) for w, v in spend.items()},
            'boost_gain_atomic': round(boost_gain, 1),
            'game_terms_atomic': {k: {w: round(v, 1) for w, v in gt[k].items()} for k in ('service', 'attest')},
            'sponsor_price_per_call_atomic': round((R * S + A * B) / max(1, sum(fees.values()) / fee_call), 1)}


def plan_n_wallet(n, fee_call, fee_install, budgets, rounds=5, audits=2, boost=100, bond=615, k=10, amortise_steps=3,
                  deployed=False):
    """the cheapest viable plan for an n-wallet step on a grid, or the refusal naming the binding checks. rbond is set to
    max(1000, sponsor) so (f) holds by construction; the auditor bond is the smallest that makes a lazy wrong answer cost
    more than one Enter fee. Deterministic."""
    grid_p = [int(x * 1000) for x in (5, 10, 20, 30, 40, 50, 75, 100)]
    abond = 2 * fee_call
    best, last = None, None
    for p in grid_p:
        for S in range(1000, p + 1, 1000):
            for B in range(1000, 20001, 1000):
                plan = {'principal': p, 'rbond': max(1000, S), 'sponsor': S, 'rounds': rounds, 'boost': boost, 'bond': bond,
                        'k': k, 'bounty': B, 'abond': abond, 'audits': audits}
                v = viability_n(plan, n, fee_call, fee_install, budgets, amortise_steps=amortise_steps, deployed=deployed)
                last = v
                if v['ok']:
                    cost = sum(v['fees_atomic'].values()) + rounds * S + audits * B
                    if best is None or cost < best[0]:
                        best = (cost, plan, v)
                    break
    if best:
        return {'viable': True, 'n': n, 'plan': best[1], 'viability': best[2]}
    failing = sorted(k2 for k2, ok in (last or {}).get('checks', {}).items() if not ok)
    out = {'viable': False, 'n': n, 'reason': f'no plan on the grid passes for {n} wallets', 'failing_last': failing}
    if budgets and min(budgets.values()) < 10 ** 9:
        big = plan_n_wallet(n, fee_call, fee_install, {w: 10 ** 9 for w in budgets}, rounds, audits, boost, bond, k, amortise_steps,
                            deployed)
        if big['viable']:      # D-GT-7: the balance each wallet must reach for the cheapest plan (the earn targets)
            out['needs_atomic'] = {w: int(-(-v // (1 - SAFETY))) for w, v in big['viability']['spend_atomic'].items()}
    return out


# ---------------------------------------------------------------- R34 WS2 R8: ONE declared budget (the user 2026-11-20)
# Concern 1 (hashrate) is answered only by real value reaching OUTSIDE miners (miner_value.py OMV). Every outside-value
# channel and every lock comes out of one declared budget, in this order (a later tier never starves an earlier one):
#   (1) the fee reserve for EVERY planned call (planned calls x fee per call x MARGIN): a call that cannot pay its fee
#       reverts and keeps it (or is never sent), so nothing below may eat into it;
#   (2) the declared SPONSOR split, stated per round: tips (gt_beacon Publish with fees = storage fee + T; 0 burned, the
#       whole tip goes to whoever mines the block), pool Fund (escrowed epochs; beta % burned, gt_pool.bas Initialize),
#       prize Fund (a sponsor-only round; the principal stays locked in the contract until drawn, capped per round);
#   (3) audit bounties at the D-GT-15 floor (an honest auditor's share beats its own fees and the v3.2 entry fee), or the
#       per-task floor of the audit record (WS3) when it is higher;
#   (4) operator locks (the lock-up objective) from the REMAINDER only.
# A plan that starves (1)-(3) is refused; the split is written to gt_sizing_last.json ('r8') so OMV and burned / locked
# are reported side by side.
R8_POOL_BETA = 20            # gt_pool.bas Initialize STORE("beta", 20): % of every inflow burned
R8_FLOOR_RECORD = ROOT / 'harness/runtime/gt_audit_tasks_mainnet.json'   # WS3's audit record: 'per_task_floor_atomic'


def audit_bounty_floor(auditors, fee_call, maxn=AUDIT_MAXN, efee=AUDIT_EFEE, ver=33):
    """D-GT-15 (check g, v3.2): the smallest bounty B with B // auditors - efee_r(B) >= AUDIT_CALLS_AUDITOR x fee_call.
    Pure."""
    n = max(1, int(auditors))
    need = AUDIT_CALLS_AUDITOR * int(fee_call)
    lo, hi = 1, 10 ** 12
    while lo < hi:
        mid = (lo + hi) // 2
        if mid // n - audit_efee_r(mid, maxn, efee, ver) >= need:
            hi = mid
        else:
            lo = mid + 1
    return lo


R8_TIP_MAX = 3075            # gt_sponsor TIP_RATIO_MAX x BLOCK_REWARD: the largest tip one call may carry (T / R <= 0.1)


def r8_min_calls(split, sponsor=None, audit_rounds=0):
    """the fewest sponsor-side calls the plan's own amounts imply (verifier fix B2: the fee reserve is never sized from
    a call count the plan merely states). With a 'sponsor' block it is exactly what gt_sponsor.cmd_run sends: 1 escrow
    Publish + pool_epochs pool Fund + 1 prize Fund (if any) + tip_blocks tip Publish; without one: 1 announce Publish when
    anything is funded, >= 1 pool Fund, 1 prize Fund, ceil(tips / R8_TIP_MAX) tip calls. Plus AUDIT_CALLS_SPONSOR (Post,
    RevealSponsor, Settle) per audit round. Returns (n, {part: calls}). Pure."""
    s = {k: int((split or {}).get(k) or 0) for k in ('tips', 'pool_fund', 'prize_fund')}
    sp = sponsor or {}
    parts = {}
    if sponsor is not None:
        parts['escrow_publish'] = 1
        parts['pool_fund'] = int(sp.get('pool_epochs') or 0)          # cmd_run sends one Fund per epoch, even of 0
        parts['prize_fund'] = 1 if s['prize_fund'] > 0 else 0
        parts['tip_publish'] = int(sp.get('tip_blocks') or 0)
    else:
        parts['escrow_publish'] = 1 if any(s.values()) else 0
        parts['pool_fund'] = 1 if s['pool_fund'] > 0 else 0
        parts['prize_fund'] = 1 if s['prize_fund'] > 0 else 0
        parts['tip_publish'] = -(-s['tips'] // R8_TIP_MAX)
    if s['pool_fund'] > 0:
        parts['pool_fund'] = max(1, parts['pool_fund'])
    if s['tips'] > 0:
        parts['tip_publish'] = max(parts['tip_publish'], -(-s['tips'] // R8_TIP_MAX))
    parts['audit_sponsor'] = AUDIT_CALLS_SPONSOR * max(0, int(audit_rounds or 0))
    return sum(parts.values()), parts


def r8_plan(budget, planned_calls, fee_call, split, audit_rounds=0, auditors=4, per_task_floor=None, locks=0,
            margin=MARGIN, beta=R8_POOL_BETA, maxn=AUDIT_MAXN, efee=AUDIT_EFEE, sponsor=None, aver=AUDIT_VER_LIVE):
    """the R8 order over one declared budget (atomic). split = {'tips', 'pool_fund', 'prize_fund'} (atomic, declared;
    every key required, each >= 0). sponsor = the plan's {'tip_T', 'tip_blocks', 'pool_epochs'} when it has one. A
    planned_calls below r8_min_calls (the calls the plan's own amounts imply) is refused: tier 1 would be understated.
    Returns {'ok', 'refused', 'tiers', 'burned', 'locked', 'to_miners', ...}. Pure."""
    tiers, refused = {}, None
    need = {'tips', 'pool_fund', 'prize_fund'}
    if not isinstance(split, dict) or set(split) != need or any(int(split[k]) < 0 for k in need):
        return {'ok': False, 'refused': f'the sponsor split must declare exactly {sorted(need)} (atomic, >= 0)', 'tiers': {}}
    if int(fee_call) <= 0:
        return {'ok': False, 'refused': f'fee per call {fee_call} <= 0: the fee reserve cannot be sized', 'tiers': {}}
    nmin, parts = r8_min_calls(split, sponsor, audit_rounds)
    if int(planned_calls) < nmin:
        return {'ok': False, 'tiers': {}, 'planned_calls': int(planned_calls), 'min_calls': nmin, 'min_calls_parts': parts,
                'refused': (f'planned_calls {int(planned_calls)} understates the {nmin} calls the plan itself implies '
                            f'({", ".join(f"{k} {v}" for k, v in parts.items() if v)}): tier 1_fee_reserve would be starved')}
    reserve = math.ceil(int(planned_calls) * int(fee_call) * margin)
    sponsor = sum(int(split[k]) for k in need)
    floor = audit_bounty_floor(auditors, fee_call, maxn, efee, aver)       # R35 GT-B147: the live v3.4 entry fee
    if per_task_floor is not None:
        floor = max(floor, int(per_task_floor))
    bounties = int(audit_rounds) * floor
    left = int(budget)
    for name, amt in (('1_fee_reserve', reserve), ('2_sponsor_split', sponsor), ('3_audit_bounties', bounties)):
        tiers[name] = amt
        if amt > left and refused is None:
            refused = f'tier {name} needs {amt} atomic but only {left} remain of the budget {budget}: the plan starves it'
        left -= amt
    lock = min(int(locks), max(0, left)) if refused is None else 0
    tiers['4_operator_locks'] = lock
    rem = left - lock if refused is None else None
    burned = int(split['pool_fund']) * beta // 100
    # r34 integration (WS5 R4 gate, pool_v4.sizing_surplus): the most operator locks may take = what tiers 1-3 left
    surplus = (lock + rem) if refused is None else 0
    return {'ok': refused is None, 'refused': refused, 'budget': int(budget), 'tiers': tiers, 'remainder': rem,
            'surplus_atomic': surplus,
            'locks_requested': int(locks), 'locks_cut': int(locks) - lock if refused is None else None,
            'split': {k: int(split[k]) for k in sorted(need)}, 'fee_per_call': int(fee_call), 'planned_calls': int(planned_calls),
            'min_calls': nmin, 'min_calls_parts': parts,
            'audit': {'rounds': int(audit_rounds), 'auditors': int(auditors), 'floor_per_round': floor,
                      'floor_source': 'max(D-GT-15 check g, the audit record per-task floor)' if per_task_floor is not None else 'D-GT-15 check g'},
            'burned': burned, 'locked': {'prize_principal': int(split['prize_fund']), 'pool_escrow': int(split['pool_fund']) - burned,
                                         'operator_locks': lock},
            'to_miners_at_most': int(split['tips']) + reserve,      # every fee (tips included) is paid to the block's miners
            'note': 'tips are fees: they reach whoever mines the block (OMV by miner_value.py); pool Fund burns beta %; the '
                    'prize principal is locked until drawn; locks come from the remainder only'}


def r8_from_file(path, gas):
    """r8_plan of a plan file {budget_atomic, planned_calls, [fee_per_call_atomic], split, [audit {rounds, auditors,
    per_task_floor_atomic}], [locks_atomic]}; the per-task floor is read from WS3's audit record when the plan names none."""
    p = json.loads(Path(path).read_text())
    au = p.get('audit') or {}
    floor = au.get('per_task_floor_atomic')
    if floor is None and R8_FLOOR_RECORD.exists():
        try:
            floor = json.loads(R8_FLOOR_RECORD.read_text()).get('per_task_floor_atomic')
        except ValueError:
            floor = None
    return r8_plan(p['budget_atomic'], p['planned_calls'], p.get('fee_per_call_atomic') or fee_per_call(gas), p.get('split'),
                   au.get('rounds', 0), au.get('auditors', 4), floor, p.get('locks_atomic', 0), sponsor=p.get('sponsor'))


def r8_write(d, path=None):
    """merge the R8 decision into gt_sizing_last.json under 'r8' (the D-GT-7 keys stay)."""
    f = Path(path) if path else ROOT / 'harness/runtime/gt_sizing_last.json'
    cur = json.loads(f.read_text()) if f.exists() else {}
    cur.pop('r8', None)
    f.write_text(sizing_text(cur, dict(d, decided_at=datetime.datetime.now().astimezone().isoformat(timespec='seconds'))))
    return f


def sizing_text(d7, r8=None):
    """gt_sizing_last.json text: the D-GT-7 keys sorted as before, then 'r8' LAST (the page cites the D-GT-7 keys by
    line, so an R8 decision must not shift them). Pure."""
    out = dict(sorted(d7.items()))
    if r8 is not None:
        out['r8'] = json.loads(json.dumps(r8, sort_keys=True))
    return json.dumps(out, indent=1) + '\n'


if __name__ == '__main__':        # at the end: main() reaches the R8 functions defined above (R34 WS2)
    sys.exit(main(sys.argv[1:]))
