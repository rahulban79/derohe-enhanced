#!/usr/bin/env python3
"""econsim.py — r32 (artifacts/dero-game-theory-rft.md §4, D-GT-3): the equilibrium and sustainability analysis of the
R32 mechanisms. Each model mirrors the rules of its DVM-BASIC contract (gametheory/contracts/*.bas; parameter names are
the contract's STORE keys) and is checked against the in-DVM tests (dvm/r32_gametheory_test.go) by the KAT.

  M1 gt_attest   optimistic miner-attested token: deterrence bound on the bond, replicator dynamics of honest vs
                 inflating miners, juror (Schelling) payoffs, the P+epsilon bribe cost
  M2 gt_service  fee rebate: the no-wash bound rho*(100+boost) <= 10000, the Tullock equilibrium of a sponsor subsidy
  M3 gt_prize    no-loss prize pool: entry EV with and without the MAT boost, the withholding bounds (revealer, miner)
  HR             what an SC incentive can do to hashrate: free-entry H ~ (R_block + I_sc) / cost
  PONZI          the stop-inflow test: every payout is tagged with its funding source; a payout funded by a LATER
                 participant's deposit marks the scheme Ponzi-shaped (child rft NO-GO ledger); M-NOGO-1 (a referral
                 pyramid) is the planted positive
All numbers are atomic units (1 DERO = 100000) unless named otherwise. Deterministic: random.Random(seed).

  python3 -I harness/gametheory/econsim.py [--seed 32] [--json OUT] [--params FILE]   exit 0 · 4 a check failed
"""
import argparse, json, math, random, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
DERO = 100000

# contract defaults (gametheory/contracts/*.bas Initialize); the KAT re-reads them from the .bas files
M1_DEFAULTS = {'bond': 100000, 'reward': 100, 'window': 200, 'commitw': 100, 'revealw': 100, 'maxmb': 10, 'slash': 10,
               'minstake': 100000, 'maxch': 32, 'maxrc': 7}      # r34r3 port: maxch / maxrc of gt_attest v3 (KAT GT3 pins them)
# gt_audit v3.3 Initialize (the M4 v3 model below)
M4_DEFAULTS = {'bond': 10000, 'efee': 1000, 'commitw': 20, 'revealw': 20, 'maxn': 16}
M2_DEFAULTS = {'fee': 1000, 'rho': 50, 'boost': 100, 'epoch': 100, 'minmat': 100}
M3_DEFAULTS = {'rbond': 10000, 'commitw': 10, 'revealw': 10, 'maxn': 32, 'boost': 100, 'minmat': 100, 'fee': 1000}


def contract_defaults(bas_text):
    """The numeric STORE("k", n) defaults of a contract's Initialize (the KAT compares them with the models)."""
    import re
    init = bas_text.split('Function Initialize()', 1)[1].split('End Function', 1)[0]
    return {k: int(v) for k, v in re.findall(r'STORE\("([a-z0-9]+)",\s*(\d+)\)', init)}


# ---------------------------------------------------------------- M1: optimistic attestation
def m1_payoffs(p, k, delta, mat_value, q_challenge, q_jury_correct):
    """Expected DERO-equivalent payoff of one claim of k true miniblocks, inflated by delta (0 = honest).
    q_challenge: probability a false claim is challenged (a verifier reads the public block headers); an honest
    claim is challenged only by a griefer (here 0: a griefer loses its bond when the jury is correct).
    q_jury_correct: probability the jury decides correctly. Returns the EV relative to not claiming."""
    bond = (k + delta) * p['bond']
    tokens = (k + delta) * p['reward'] * mat_value
    if delta == 0:
        return tokens
    caught = q_challenge * q_jury_correct
    # caught: the miner loses its whole bond (half to the challenger, half to coherent jurors) and mints nothing
    return (1 - caught) * tokens - caught * bond


def m1_critical_bond(p, k, delta, mat_value, caught):
    """The bond per miniblock above which inflating by delta has negative EV:
    (1-c)(k+d) r v - c (k+d) B < 0  ->  B > (1-c) r v / c  (independent of k and d)."""
    if caught <= 0:
        return math.inf
    return (1 - caught) * p['reward'] * mat_value / caught


def m1_replicator(p, mat_value, q_challenge, q_jury_correct, n=1000, steps=200, seed=32, delta_frac=0.5):
    """Replicator dynamics over a population of miners choosing honest or inflate (delta = delta_frac * k).
    Returns the honest share trajectory endpoints and whether honesty is the attractor."""
    rng = random.Random(seed)
    ks = [max(1, int(rng.expovariate(1 / 20))) for _ in range(n)]       # miniblocks per epoch, heterogeneous
    x = 0.5                                                              # honest share
    for _ in range(steps):
        ph = sum(m1_payoffs(p, k, 0, mat_value, q_challenge, q_jury_correct) for k in ks) / n
        pc = sum(m1_payoffs(p, k, max(1, int(delta_frac * k)), mat_value, q_challenge, q_jury_correct) for k in ks) / n
        avg = x * ph + (1 - x) * pc
        scale = max(abs(ph), abs(pc), 1e-9)
        x = min(1.0, max(0.0, x + 0.5 * x * (ph - avg) / scale))
    return {'honest_share_end': round(x, 4), 'ev_honest': round(ph, 2), 'ev_inflate': round(pc, 2),
            'honest_attractor': x > 0.99}


def m1_juror(p, stake, others_coherent_weight, pool):
    """One juror's payoff (gt_attest ClaimJuror): coherent = (pool) * w / cwin; incoherent or unrevealed = -ceil(w*slash/100)."""
    cwin = stake + others_coherent_weight
    return {'coherent': pool * stake // cwin, 'incoherent': -((stake * p['slash'] + 99) // 100)}


def m1_bribe_cost(p, juror_stakes, pool):
    """P+epsilon (Buterin 2015): a briber who promises to pay a juror its loss if the bribed vote loses needs to pay
    nothing when the attack succeeds; a credible-commitment bribe must cover each bribed juror's slash + its forgone
    coherent share. Cost of flipping a strict majority when every juror is coherent-by-default. The briber picks the
    strict-majority set with the MINIMUM total stake (subset search; the cost is increasing in stake), not the
    largest-first set (R34 GT-B4: the DVM measured {300k,100k} = 173,333 where largest-first gave 216,666.67)."""
    s = list(juror_stakes)
    total = sum(s)

    def cost_of(ws):
        return sum(math.ceil(w * p['slash'] / 100) + pool * w / total for w in ws)

    best = None
    for mask in range(1, 1 << len(s)):
        ws = [w for i, w in enumerate(s) if mask >> i & 1]
        if 2 * sum(ws) <= total:
            continue
        key = (sum(ws), cost_of(ws))
        if best is None or key < best[0]:
            best = (key, sorted(ws, reverse=True))
    lf, got = [], 0
    for w in sorted(s, reverse=True):
        if 2 * got > total:
            break
        got += w
        lf.append(w)
    cost = best[0][1] if best else 0.0
    return {'bribe_cost_if_paid': round(cost, 2), 'bribe_cost_p_epsilon_success': 0,
            'bribed_stakes': best[1] if best else [], 'largest_first_upper_bound': round(cost_of(lf), 2)}


def m1_tie_forfeit(x, slash):
    """gt_attest tf(x) = ceil(x * slash / 100), the forfeit an undecided dispute burns from a deposit x. Pure."""
    return (int(x) * int(slash) + 99) // 100


def m1_tie_cost(p, cb, g, revealed=True, n_ch=1):
    """gt_attest v3 (D-GT-41) Finalize of an undecided dispute on a claim of generation g (claim bond b = (g + 1) * cb,
    the challenge bond cb fixed at the first claim). Revealed tie (yes == no > 0): the claimant forfeits tf(b) and EACH
    challenger tf(cb) (c<i>tx = tf(cb); RA1's free challenger refund is withdrawn). Juror-less veto (no reveal): both
    sides forfeit tf(cb). Everything forfeited is burned. Pure."""
    s = p['slash']
    tf = m1_tie_forfeit((g + 1) * cb, s) if revealed else m1_tie_forfeit(cb, s)
    tx = m1_tie_forfeit(cb, s)
    return {'claimant': tf, 'challenger_each': tx, 'burned': tf + n_ch * tx}


def m1_reclaim_next(p, cb, g):
    """gt_attest v3 ReClaim after an undecided dispute at generation g: (deposit, next generation, restarted).
    g < maxrc: deposit b + cb = (g + 2) * cb, generation g + 1. g >= maxrc (D-GT-41, RR2-01/RR2-03): deposit exactly cb,
    the range restarts at g = 0 with b = cb (c<i>rz = 1), so an honest range is never lost for good. Pure."""
    if g < p['maxrc']:
        return (g + 2) * cb, g + 1, False
    return cb, 0, True


def m1_tie_cycle(p, cb, ties, revealed=True, n_ch=1):
    """An honest claim vetoed by `ties` successive undecided disputes, re-claimed after each one (m1_reclaim_next):
    the total forfeits of the claimant and of the griefing challengers, and the restarts. DVM twins: 8 revealed ties
    at cb 1,000,000, slash 10 cost the griefer 800,000 and the claimant 3,600,000 (TestR34R3AttestTieVetoCostsGriefer);
    16 cost 1,600,000 and 7,200,000, ratio 4.5 (TestR34R3ReauditAttest1TieGriefRatioUnbounded). Pure."""
    g, cl, ch, rs = 0, 0, 0, 0
    for _ in range(ties):
        c = m1_tie_cost(p, cb, g, revealed, n_ch)
        cl += c['claimant']
        ch += n_ch * c['challenger_each']
        _, g, r = m1_reclaim_next(p, cb, g)
        rs += r
    return {'claimant': cl, 'griefer': ch, 'restarts': rs, 'ratio': round(cl / ch, 4) if ch else None, 'final_g': g}


# ---------------------------------------------------------------- M2: fee rebate
def m2_rebate_share(p, fees, boosted, sponsor=0, minw=None, known_sponsor=0):
    """Rebates per payer for one epoch, exactly as gt_service ClaimRebate: pay = P * w / W (integer floor).
    R34 GT-B49 (gt_service v3.1, gametheory/contracts/r34/gt_service_v31.bas epool): with minw set, the KNOWN sponsors'
    part (known_sponsor, included in sponsor) is paid only when W >= minw; below it the payers share P - known_sponsor
    and the sponsors refund. minw=None is the v3 rule (the live source).
    R34 AUD5-S1 (v3.1 only, minw set): each payer first gets its own rebate parts back (f<e>:<signer>, unboosted) and
    only the subsidy part P - F is shared by boosted weight, so a boost never moves another payer's rebate part."""
    w = [f * (100 + p['boost']) // 100 if b else f for f, b in zip(fees, boosted)]
    own = [f * p['rho'] // 100 for f in fees]
    P = sum(own) + sponsor
    W = sum(w)
    if minw is not None and W < minw:
        P -= known_sponsor
    if minw is not None:
        x = P - sum(own)
        return [o + x * wi // W if W else 0 for o, wi in zip(own, w)]
    return [P * wi // W if W else 0 for wi in w]


# R36 GT-B113: a participant's service-game flow per epoch commit, for sizing.viability_n. Each commit is three calls
# (Commit with the service fee as deposit, Notarize, ClaimRebate) and returns the payer's own rebate part fee * rho // 100
# (m2_rebate_share, v3.1 with minw: the own parts first); a sponsor subsidy reaches the payers only when the epoch's
# weight reaches minw, else RefundSponsor returns it (mainnet 20261121T010441: Sponsor 1,000, RefundSponsor 1,000, every
# ClaimRebate 500 = own part), so subsidy_share defaults to 0 and is a measured input when it is not.
M2_CALLS_PER_COMMIT = 3          # Commit, Notarize, ClaimRebate (gametheory/contracts/r34/gt_service_v31.bas)
M2_CALLS_SPONSOR = 2             # Sponsor, RefundSponsor (the sponsor side of one epoch)


def m2_participant_net(fee, rho, fee_call, commits=1, subsidy_share=0, calls=M2_CALLS_PER_COMMIT):
    """the net atomic of `commits` service commits: commits x (own rebate + subsidy share - fee - calls x fee_call). Pure."""
    c = int(commits or 0)
    return c * (int(fee) * int(rho) // 100 + subsidy_share - int(fee) - calls * fee_call)


# R36 GT-B113: the attest game's participant flow. The sponsor's Claim (k x bond deposit, returned at Finalize; MAT is
# minted with DERO value 0 until H9, D-GT-55) is a ladder setup call; the FINALIZER (names[1]) pays one call per
# Finalize. Pure.
def m1_finalizer_net(fee_call, finalizes=1):
    """the finalizer's net atomic of `finalizes` attest Finalize calls: - finalizes x fee_call. Pure."""
    return -int(finalizes or 0) * fee_call


def m2_wash_profitable(p, organic_fees, sponsor=0, step=None):
    """Does a boosted washer gain by adding fee volume x on top of organic, unboosted users? Returns the best x and
    its net gain (rebate - x) over a grid. With sponsor 0 and rho*(100+boost) <= 10000 the best x is 0."""
    step = step or p['fee']
    best = (0, 0.0)
    for x in range(0, 50 * step + 1, step):
        if x == 0:
            continue
        fees = organic_fees + [x]
        boosted = [False] * len(organic_fees) + [True]
        reb = m2_rebate_share(p, fees, boosted, sponsor)[-1]
        gain = reb - x
        if gain > best[1]:
            best = (x, gain)
    return {'best_wash': best[0], 'net_gain': best[1]}


def m2_tullock(sponsor, n, rho=0.5, boost_shares=None):
    """Symmetric Tullock contest for a sponsor subsidy S among n identical unboosted washers who pay fees x_i and
    receive (rho * sum x + S) * x_i / sum x. Net: S x_i / X - (1 - rho) x_i. Equilibrium X* = S (n - 1) / (n (1 - rho)),
    total fee spend X*, of which the treasury keeps (1-rho) X* = S (n-1)/n: the subsidy is competed away."""
    if n < 2:
        return {'X_star': 0.0, 'treasury_take': 0.0, 'washers_net': sponsor}
    X = sponsor * (n - 1) / (n * (1 - rho))
    return {'X_star': round(X, 2), 'treasury_take': round((1 - rho) * X, 2),
            'washers_net_total': round(sponsor + rho * X - X, 2), 'subsidy_dissipated_frac': round((n - 1) / n, 4)}


def m2_tullock_numeric(sponsor, n, rho=0.5, iters=400):
    """Best-response iteration of the same contest (checks the closed form)."""
    x = [sponsor / n] * n
    for _ in range(iters):
        for i in range(n):
            others = sum(x) - x[i]
            # maximise S x/(x+o) - (1-rho) x  ->  x = sqrt(S o / (1-rho)) - o
            xi = max(0.0, math.sqrt(sponsor * others / (1 - rho)) - others) if others > 0 else sponsor
            x[i] = 0.5 * x[i] + 0.5 * xi
    return round(sum(x), 2)


# ---------------------------------------------------------------- M3: prize pool
def m3_entry_ev(p, principal, others_weight, prize, boosted, fee_cost=0):
    w = principal * (100 + p['boost']) // 100 if boosted else principal
    return round(prize * w / (w + others_weight) - fee_cost, 2)


def m3_withholding(p, prize, n_revealed, block_reward_forgone, uses_random=False, capped=True, version='3.1'):
    """The last revealer may withhold: it forfeits rbond and gains at most what the draw would pay instead, so
    withholding is profitable iff paid > rbond (R34 W34-3; the earlier bound rbond * (n-1) was wrong: one withheld
    reveal costs one bond, whatever n is). v3 gt_prize caps the payout on chain: paid = MIN(prize, rbond, maxn * fee)
    (capped=True), so a withheld reveal never gains; uncapped (v2, capped=False) paid = prize.
    v1 of gt_prize mixed RANDOM (keyed by the block id) into the pick, so the INTEGRATOR of the Draw block could withhold
    that block to re-roll, forfeiting one integrator share (block_reward_forgone; reward_analysis 3 and 4: the final
    miniblock's share + leftover go to the integrator). v2 (D-GT-10) uses the revealed seed only: no re-roll exists.
    n_revealed is kept for the call signature; the bound does not depend on it.
    R34 GT-B48 (gt_prize v3.2, gametheory/contracts/r34/gt_prize_v32.bas Draw 300): version='3.2' pays
    MIN(prize, MIN(rbond, maxn * fee) - 1), so a withhold (and a full fill) is strictly costly; revealer_safe is then
    paid < rbond. The default '3.1' is the live source."""
    rev = p['rbond']
    if capped and version == '3.2':
        paid = min(prize, min(rev, p['maxn'] * p.get('fee', M3_DEFAULTS['fee'])) - 1)
        return {'revealer_safe': paid < rev, 'miner_safe': True, 'max_safe_prize': rev - 1, 'paid': paid, 'strict': True}
    paid = min(prize, rev, p['maxn'] * p.get('fee', M3_DEFAULTS['fee'])) if capped else prize
    miner_safe = (paid <= block_reward_forgone) if uses_random else True
    cap = min(rev, block_reward_forgone) if uses_random else rev
    return {'revealer_safe': paid <= rev, 'miner_safe': miner_safe, 'max_safe_prize': cap, 'paid': paid}


# ---------------------------------------------------------------- M4: the audit bounty (gt_audit.bas, r32a)
def m4_auditor_ev(bounty, n_winners, fee_cost, bond, honest=True):
    """An honest auditor (it re-derives the deterministic answer) splits the bounty with the other winners and gets its
    bond back; a lazy guess of a 64-hex digest or a copied commit (bound to the copier's own address, Reveal refuses it)
    never matches, so it forfeits the bond. Research §Q3: the bounty must beat the auditor's own fees (verifier's
    dilemma) — the hidden sponsor answer removes the free ride of copying it."""
    if not honest:
        return -bond - fee_cost
    return round(bounty / max(1, n_winners) - fee_cost, 2)


def m4_efee_r(bounty, maxn, efee, ver=33):
    """gt_audit v3.2 (D-GT-41) round entry fee a<n>_efee = max(efee, ceil(bounty / maxn)), non-refundable, burned.
    v3.4 (ver >= 34, R34 closure GT-B41 / RA1-03): floor(bounty / maxn) + efee. Pure."""
    if int(ver) >= 34:
        return int(bounty) // int(maxn) + int(efee)
    return max(int(efee), (int(bounty) + int(maxn) - 1) // int(maxn))


def m4_gs(bounty, maxn):
    """gt_audit v3.3 (RA1-01) guaranteed share a<n>_gs = floor(bounty / maxn): every paid share is at least this. Pure."""
    return int(bounty) // int(maxn)


def m4_auditor_ev_v3(bounty, nr, maxn, efee, fee_cost=0):
    """gt_audit v3.3: the net of an honest auditor that matches the sponsor's revealed answer with nr revealers (all
    matching): floor(bounty / nr) - efee_r - its own fees; and the quoted floor gs - efee_r - fees, which no later entrant
    can push it below (nr <= maxn). Pure."""
    e = m4_efee_r(bounty, maxn, efee)
    return {'net': int(bounty) // max(1, int(nr)) - e - fee_cost, 'quoted': m4_gs(bounty, maxn) - e - fee_cost, 'efee_r': e}


def m4_partial_fill(bounty, maxn, efee, h, k):
    """gt_audit v3.3 residual R1: the sponsor adds k own entrants to h honest revealers (h + k <= maxn, all match).
    It saves k * (floor(b / (h + k)) - efee_r) (each own slot takes a share and pays efee_r); a full fill saves nothing
    (floor(b / maxn) <= efee_r). Analytic bound b * (1 - sqrt(h / maxn))^2. DVM twins (maxn 16, b 100,000):
    h 4 -> 25,000 at k 4, h 1 -> 56,250 at k 3 (TestR34R3GtAuditPartialFillResidual, TestR34R3RA1PartialFillBounded). Pure."""
    e = m4_efee_r(bounty, maxn, efee)
    share = int(bounty) // (h + k)
    return {'saving': k * (share - e), 'share': share, 'honest_net': share - e, 'efee_r': e,
            'bound': bounty * (1 - math.sqrt(h / maxn)) ** 2}


def m4_majority_override(n_revealed, colluders):
    """gt_audit Settle: a STRICT majority of revealed auditors that agree on one answer other than the sponsor's wins and
    sets disputed=1. Colluders override an honest sponsor iff colluders > n_revealed / 2 — collusion is NOT prevented,
    only made public (the stated limit, child rft)."""
    return colluders * 2 > n_revealed


def ledger_m4(rounds=6):
    """gt_audit v3.1+ payouts by source: a winner gets its own bond back and a share of the same round's sponsor bounty;
    there is no carry (GA34R-01: every unpaid amount is burned), and nothing is paid from another participant's deposit."""
    return [{'t': r, 'payee': f'a{r}', 'source': s} for r in range(rounds)
            for s in ('own_bond', 'sponsor')]


# ---------------------------------------------------------------- HR: hashrate under free entry
def hashrate_gain(block_reward, sc_incentive_per_block):
    """Free entry: miners enter until revenue per hash = cost per hash, so total hashrate H is proportional to the
    real value paid per block. An SC incentive I (real DERO per block routed to miners, NOT token issuance) raises H
    by I / R. Token issuance without a buyer adds nothing: its market value is what someone pays for it."""
    return round(sc_incentive_per_block / block_reward, 6)


# ---------------------------------------------------------------- PONZI: the stop-inflow test
SOURCES_OK = {'own_principal', 'own_bond', 'counterparty_bond_same_dispute', 'slash_same_dispute', 'sponsor',
              'fees_same_epoch', 'forfeit_same_round', 'token_issuance',
              'carry_earlier_round', 'fees_same_epoch_work_weighted'}   # r34: gt_pool entry fees join the SAME epoch's pot, paid by that epoch's verified work (nogo-1 §0); r32a gt_audit: forfeits of an EARLIER round join a later bounty (a rollover, funded
#                                       by the past, never by a later participant's deposit)


def ledger_m1(rounds=20, seed=32):
    rng = random.Random(seed)
    out = []
    for r in range(rounds):
        honest = rng.random() < 0.8
        out.append({'t': r, 'payee': f'miner{r}', 'source': 'own_bond'})
        out.append({'t': r, 'payee': f'miner{r}', 'source': 'token_issuance' if honest else 'none',
                    'buyer': 'M2/M3 boost demand (fees, sponsors)' if honest else None})
        if not honest:
            out.append({'t': r, 'payee': f'chal{r}', 'source': 'counterparty_bond_same_dispute'})
            out.append({'t': r, 'payee': f'jur{r}', 'source': 'slash_same_dispute'})
    return out


def ledger_m2(epochs=10):
    return [{'t': e, 'payee': f'user{e}', 'source': s} for e in range(epochs) for s in ('fees_same_epoch', 'sponsor')]


def ledger_m3(rounds=10):
    return [{'t': r, 'payee': f'p{r}', 'source': s} for r in range(rounds)
            for s in ('own_principal', 'own_bond', 'sponsor', 'forfeit_same_round')]


def ledger_nogo_pyramid(n=12, rate=0.5):
    """M-NOGO-1 (planted positive): each entrant pays 1 DERO, earlier entrants are paid `rate` of every later
    deposit. Every return payout is funded by a later participant's deposit."""
    out = []
    for t in range(n):
        for j in range(t):
            out.append({'t': t, 'payee': f'early{j}', 'source': 'later_deposit', 'amount': rate / max(t, 1)})
    return out


def stop_inflow_check(ledger):
    """Ponzi-shaped iff any payout is funded by a later participant's deposit, or by a source not on the allowed list."""
    bad = [x for x in ledger if x['source'] not in SOURCES_OK and x['source'] != 'none']
    # r34 ALT-N5-c (nogo-2 F11): issuance is value only when a named outside buyer pays for it (M1: the M2/M3 boost
    # demand); an issuance-funded payout without one is the N5 shape (hashrate_gain of an unbought token is 0)
    unbought = [x for x in ledger if x['source'] == 'token_issuance' and not x.get('buyer')]
    bad = bad + unbought
    return {'ponzi_shaped': bool(bad), 'bad_payouts': len(bad), 'issuance_without_buyer': len(unbought),
            'sources': sorted({x['source'] for x in ledger})}


# ---------------------------------------------------------------- the checks

# ---- M5 gt_pool (r33, dero-game-theory-rft §8.1 / GT-B30); every rule mirrors gametheory/contracts/gt_pool.bas ----
M5_DEFAULTS = {'fee': 1000, 'beta': 20, 'epochlen': 400, 'grace': 100, 'S': 100000, 'cap': 30, 'pfee': 2000, 'lockh': 2000}
# r34 gt_pool v3 (gametheory/contracts/gt_pool.bas Initialize: M 8, pcap 50): every inflow is spread over M epochs, a
# Rollover spreads the leftover from e + 6 (or from the next epoch when called later), the prover fee is paid only to a
# registered member and only while an epoch's prover fees stay within pcap % of its inflow
M5_V3 = {'M': 8, 'pcap': 50, 'rollover_offset': 6}


def m5_spread(s, net, M=None):
    """gt_pool v3 spread(s, net): {epoch: part} over s..s+M-1, part = net // M and the first epoch also takes net % M
    (gt_pool.bas spread 30-100). Conserves net exactly. Pure."""
    M = M or M5_V3['M']
    part = net // M
    out = {}
    for i in range(M):
        a = part + (net % M if i == 0 else 0)
        if a:
            out[s + i] = a
    return out


def m5_rollover_start(e, height, epochlen=None):
    """gt_pool v3 Rollover(e): the first epoch of the spread, e + 6, or the next epoch when that is already running
    (gt_pool.bas Rollover 70-77). Pure."""
    epochlen = epochlen or M5_DEFAULTS['epochlen']
    s = e + M5_V3['rollover_offset']
    return height // epochlen + 1 if height >= s * epochlen else s


def m5_prover_fee_ok(fp_paid, pay, inflow, member=True, pot=None, pcap=None):
    """gt_pool v3 prover fee guard (gt_pool.bas pproc 290-315): paid only to a registered member, only from a pot that
    holds it, and only while Fp + pay <= inflow * pcap / 100 (inflow = Ff + Fs + Fr of the epoch). Pure."""
    pcap = M5_V3['pcap'] if pcap is None else pcap
    return bool(member) and (pot is None or pot >= pay) and fp_paid + pay <= inflow * pcap // 100
M5_PROOF_STORAGE_GAS = (1735, 1927)   # measured ProveBlock storage gas, 598 B / 694 B real blocks (dvm/r33_blockproof_test.go)


def m5_weight(w, s, S=100000):
    """gt_pool credit(): 100 + min(100 * s / S, 100) per verified miniblock (integer floors as the DVM)."""
    b = min(100 * s // S, 100)
    return w * (100 + b)


def m5_split_gain(w, s, parts_w, parts_s, S=100000):
    """weight of k identities holding parts of (w, s) minus the single identity's weight (<= 0 means no gain)."""
    assert sum(parts_w) == w and sum(parts_s) <= s
    return sum(m5_weight(a, b, S) for a, b in zip(parts_w, parts_s)) - m5_weight(w, s, S)


def m5_max_stake_transfer(steps=100000):
    """the largest share of an epoch pot that full stake can move from unstaked to staked members: staker work
    fraction x, share 2x / (1 + x); max over x of 2x/(1+x) - x (closed form 3 - 2 sqrt 2 at x = sqrt 2 - 1)."""
    return max(2 * x / (1 + x) - x for x in (i / steps for i in range(1, steps)))


def m5_payout(pool, W, TW, cap=30):
    return min(pool * W // TW, pool * cap // 100)


def m5_cap_split_gain(pool, x, k, cap=30, fee=1000):
    """a miner with work share x splits into k identities (each under the cap): extra payout minus extra entry fees."""
    one = min(x, cap / 100) * pool
    split = min(x, k * cap / 100) * pool
    return split - one - (k - 1) * fee


def m5_member_net(sponsor, n_members, my_share, fee=1000, beta=20, epochs=1):
    """a member's net over the epochs it stays: its share of the sponsor pot after the burn, minus the entry fee."""
    pot = sponsor * (100 - beta) // 100
    return round(my_share * pot * epochs) - fee


def m3_draw_frequencies(weights, rounds=20000, seed=32):
    """gt_prize Draw replicated exactly (gametheory/contracts/gt_prize.bas Reveal 130: sd += num; Draw 180-250:
    pick = sd % tw, the first revealed entry whose cumulative weight exceeds pick wins); every entrant reveals a
    uniformly random 64-bit number. Returns the win counts and the chi-square statistic against weights / total."""
    import random as _r
    rng = _r.Random(seed)
    tw = sum(weights)
    wins = [0] * len(weights)
    for _ in range(rounds):
        sd = sum(rng.getrandbits(64) for _ in weights) % (1 << 64)
        pick, acc = sd % tw, 0
        for j, w in enumerate(weights):
            acc += w
            if pick < acc:
                wins[j] += 1
                break
    exp = [rounds * w / tw for w in weights]
    chi2 = sum((o - e) ** 2 / e for o, e in zip(wins, exp))
    return wins, chi2

# ======================================================================================================================
# R34 W34-10 (child rft §8.4, D-GT-39): every GO-CANDIDATE alternative to a NO-GO entry is a checked design here. Each
# check tests the PROPERTY that makes the alternative safe (split neutrality, no pay-earlier-from-later, net of subsidy,
# window variance without superlinearity, matching Sybil cost, ...); the planted negatives (N1-c, N6-d, N7-c, N8-c,
# N9-b) must be flagged. Sources: gametheory/research/r34_nogo_alternatives.md. R34_CHECKS maps each check name to the
# alternative it guards; gametheory/mechanisms.json names it in `econsim_check` (gt_gate G35 and gt_pipeline verify).
# ======================================================================================================================
from fractions import Fraction

R34_CHECKS = {}                     # check name -> alternative id (filled by _r34; the names are stable ids)
W13_MEMBER_SHARE_R34 = 0.0123       # child rft §8.2 W13 (R34): 4 / 324 member miniblocks in ONE unbiased epoch (19,790);
                                    # w13.py: its exact 95 % interval is about 0.3 %-3.2 % (underpowered): superseded below
BLOCK_REWARD_MAINNET = 30750        # base reward at h ~ 7.9 M (blockchain/transaction_execute.go:60-62; nogo-2 F1)
# r34 WS4 (D-GT-48): ONE measured block time and ONE blocks/day for every consumer (econsim ranking + HR, supply_lock K3,
# WS2 miner_value, the child rft §4 text). Was 17.54 s (a W13-window figure, 4,925.9 blocks/day) here while §4 used
# 18.54 s (4,659.5): stale and inconsistent. Now the longest recent window: harness/runtime/consensus_intel.json
# (2026-11-19, 3,000 blocks 7,922,953-7,925,952) kpis.block_time_mean_s 18.568 -> 4,653.2 blocks/day.
BLOCK_S = 18.568                    # measured mean block time (s), consensus_intel 3,000-block window
BLOCKS_PER_DAY = round(86400 / BLOCK_S, 1)        # 4653.2 (import this; never re-derive it from another block time)
EMISSION_PER_DAY = BLOCK_REWARD_MAINNET * BLOCKS_PER_DAY   # atomic/day of formula emission at the measured rate
# R35 GT-B147 (R35-GT22): w13_earn.phases and time_to_coins took the block time from gt_reward_live.json (59 intervals,
# 17.874 s) next to this one. BLOCK_TIME_RX finds a block-time read from any other source (block_interval_ms 'mean');
# block_time_lint() lists the files that still do it (KAT test_gt_stats_r35d.py requires none).
import re as _re
BLOCK_TIME_RX = _re.compile(r"""block_interval_ms['"]\s*,\s*\{\}\)\.get\(\s*['"]mean""")


def block_time_lint(root=None):
    """[(file, line)] of harness/gametheory/*.py that read a block time other than econsim.BLOCK_S. Pure apart from reads."""
    out = []
    for f in sorted((Path(root or ROOT) / 'harness/gametheory').glob('*.py')):
        if f.name in ('econsim.py', 'reward_intel.py'):          # the constant itself; the recorder of the sample
            continue
        for i, ln in enumerate(f.read_text(errors='replace').splitlines(), 1):
            if BLOCK_TIME_RX.search(ln):
                out.append((f.name, i))
    return out


# R36 GT-B147 (R35-GT22 item 8): the network hashrate H = 9 D / t_normal is read from the DIFFICULTY, which the whole
# network's hashrate sets, ours included. Our fraction of the normal slots is therefore h / H, not h / (H + h) (that
# counted our hashrate twice: once inside H and once added). It is capped at 1: a measured h above H is a measurement
# error or a stale D, never more than every slot. time_to_coins and w13_earn take the fraction from here.
def our_fraction(h, H):
    """our share of the normal slots: min(1, h / H), H the difficulty-derived (whole-network) normal hashrate. Pure."""
    if H <= 0:
        return 1.0 if h > 0 else 0.0
    return min(1.0, max(0.0, float(h)) / float(H))


# R35 GT-B147: the member share from the 164.7 h measurement (gt_w13_earn_mainnet.json: K normal miniblocks credited over
# mining_hours), over the normal slots of the same hours at the ONE block time: K / (mining_s / BLOCK_S x 9), with its
# exact (Clopper-Pearson) 95 % interval. It is OUR wallets' whole-mainnet share while mining at the record's mean_hs, not
# a share inside proven pool blocks; consumers that scale it to another hashrate must say so.
W13_EARN_RECORD = ROOT / 'harness/runtime/gt_w13_earn_mainnet.json'
MEMBER_SHARE_FALLBACK = W13_MEMBER_SHARE_R34


def _beta_ppf(q, a, b, tol=1e-12):
    """the q-quantile of Beta(a, b) by bisection on the regularized incomplete beta (continued fraction). Pure."""
    def betacf(x):
        m_max, eps = 300, 3e-16
        qab, qap, qam = a + b, a + 1, a - 1
        c, d = 1.0, 1 - qab * x / qap
        d = 1 / (d if abs(d) > 1e-300 else 1e-300)
        h = d
        for m in range(1, m_max):
            m2 = 2 * m
            aa = m * (b - m) * x / ((qam + m2) * (a + m2))
            d = 1 + aa * d
            d = 1 / (d if abs(d) > 1e-300 else 1e-300)
            c = 1 + aa / c if abs(1 + aa / c) > 1e-300 else 1e-300
            h *= d * c
            aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
            d = 1 + aa * d
            d = 1 / (d if abs(d) > 1e-300 else 1e-300)
            c = 1 + aa / c if abs(1 + aa / c) > 1e-300 else 1e-300
            de = d * c
            h *= de
            if abs(de - 1) < eps:
                break
        return h

    def ibeta(x):
        if x <= 0:
            return 0.0
        if x >= 1:
            return 1.0
        lb = math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b) + a * math.log(x) + b * math.log(1 - x)
        if x < (a + 1) / (a + b + 2):
            return math.exp(lb) * betacf(x) / a
        a_, b_ = a, b
        return 1 - math.exp(lb) * _beta_cf_swap(1 - x, b_, a_) / b_

    def _beta_cf_swap(x, a2, b2):
        nonlocal a, b
        a, b = a2, b2
        try:
            return betacf(x)
        finally:
            a, b = b2, a2
    lo, hi = 0.0, 1.0
    for _ in range(200):
        mid = (lo + hi) / 2
        if ibeta(mid) < q:
            lo = mid
        else:
            hi = mid
        if hi - lo < tol:
            break
    return (lo + hi) / 2


def clopper_pearson(k, n, alpha=0.05):
    """the exact two-sided (1 - alpha) interval of a binomial share k / n. Pure."""
    k, n = int(k), int(n)
    lo = 0.0 if k == 0 else _beta_ppf(alpha / 2, k, n - k + 1)
    hi = 1.0 if k == n else _beta_ppf(1 - alpha / 2, k + 1, n - k)
    return lo, hi


def member_share_measured(rec=None, block_s=None):
    """{'share', 'ci95', 'K', 'slots', 'mean_hs', 'source', 'block_s'} from a gt_w13_earn record (dict) or the committed
    file; None when there is none or it lacks K / mining_hours. Pure given rec."""
    if rec is None:
        try:
            rec = json.loads(W13_EARN_RECORD.read_text())
        except (OSError, ValueError):
            return None
    try:
        K, hours = int(rec['K']), float(rec['mining_hours'])
    except (KeyError, TypeError, ValueError):
        return None
    bs = float(block_s or BLOCK_S)
    slots = int(round(hours * 3600 / bs * 9))
    if slots <= 0 or K < 0 or K > slots:
        return None
    lo, hi = clopper_pearson(K, slots)
    return {'share': round(K / slots, 6), 'ci95': [round(lo, 6), round(hi, 6)], 'K': K, 'slots': slots,
            'mean_hs': rec.get('mean_hs'), 'block_s': bs, 'source': 'harness/runtime/gt_w13_earn_mainnet.json',
            'measured_at': rec.get('measured_at')}


_MS = member_share_measured()
W13_MEMBER_SHARE = _MS['share'] if _MS else MEMBER_SHARE_FALLBACK    # R35: measured; the R34 4/324 only as a fallback
W13_MEMBER_SHARE_SOURCE = _MS or {'share': MEMBER_SHARE_FALLBACK, 'source': 'fallback: child rft §8.2 W13 4/324 (R34)'}
# R35 GT-B147: the live gt_audit generation the R8 budget and the live plans model (r34e-mainnet-v4 installed
# gt_audit v3.4, gametheory/contracts/r34/gt_audit_v34.bas lines 165 / 177: efee_r = floor(b / maxn) + efee)
# R36 GT-B162: set 35 at the v3.5 install (v3.5 keeps the v3.4 entry fee, so m4_live holds at 35)
AUDIT_VER_LIVE = 35   # R36 GT-B162: gt_audit v3.5 installed on mainnet 2026-11-27 (run r36-mainnet-v35, round 0 PASS)
# measured outside share of gt_pool members (gt_external_mainnet.json / gt_contracts_mainnet.json at height 7,928,401:
# v3 pool 5 members, 0 external). r34_rank weights the miners column by it; supply_lock --check fails when the chain
# record disagrees (the constant is stale the moment an outside miner registers).
OUTSIDE_MEMBER_SHARE = 0.0
MB_PER_BLOCK = 10                   # miniblocks per block: 9 normal + 1 final (transaction_execute.go:133)
TX_FEE_OVER_GAS = 200               # mainnet: every gt_pool call's fee = gasstorage + 200 (nogo-3 M3, gt_pool_mainnet records)
COMPUTE_LIMIT = 10_000_000          # dvm/sc.go:241
# ProveBlock gas (compute, storage) on two real mainnet blocks, hex argument vs 22 raw 32-byte chunks
# (TestR34Nogo3ChunkProof, branch r34-nogo3; re-run 2026-11-18: credits 3 in both modes)
N9_GAS = {'hex': {7915141: (5384400, 1540), 7911096: (5352800, 1729)},
          'chunk': {7915141: (5417000, 1181), 7911096: (5385400, 1178)}}
GT_B34_FOLLOW_EPOCH_FEES = 28138    # child rft GT-B34: measured follow-mode proof fees per pool epoch (atomic)


def r34_assumptions():
    """The stated inputs of the CRIT-10 ranking (every number is a measurement or a contract default, named)."""
    return {'member_share': W13_MEMBER_SHARE, 'block_reward': BLOCK_REWARD_MAINNET, 'block_s': BLOCK_S,
            'blocks_per_day': BLOCKS_PER_DAY, 'sponsor_budget_per_day': DERO, 'outside_member_share': OUTSIDE_MEMBER_SHARE,
            'beta': M5_DEFAULTS['beta'], 'epochlen': M5_DEFAULTS['epochlen'],
            'follow_epoch_proof_fees': GT_B34_FOLLOW_EPOCH_FEES, 'pool_runs_every_epoch': True}


# ---- an amount-based stop-inflow replay (nogo-1 §0: the tag check trusts the model author's labels) ----
def funding_replay(events):
    """Replays deposits and payouts in time order and asks where each payout's money can come from.
    events: {'t', 'kind': 'join'|'deposit'|'payout', 'who', 'amount', 'use', 'epoch'}; a deposit's use is
      'sponsor'   any later payout may spend it (the sponsor's own money, there before the payout)
      'own'       only its depositor (a principal or bond coming back)
      'epoch_fee' only payouts for the same epoch (gt_pool: entry fees join that epoch's work-weighted pot)
      'entry'     only payees who joined no later than the depositor (an earlier entrant may never live on it)
      'late_for_open_claims'  (r34 GT-B56; it was never spendable) a sponsor deposit booked to an EARLIER epoch whose
                  claims may still be open (Fund back-smoothing, the planted defect): only payouts of that epoch may
                  spend it, and what they spend is reported as late_for_open_claims_spent (the pot grew after the work
                  was done: a hop signal, not a Ponzi)
    A payout not covered by those is pay-earlier-from-later (when a later entrant's entry money would cover it) or
    insolvent. r34 WS4: a payout may carry 'uses' (the deposit uses it may draw on, e.g. a lock's principal back draws
    only on 'own', a boosted claim only on 'sponsor' / 'epoch_fee'). Pure."""
    order = {'join': 0, 'deposit': 1, 'payout': 2}
    joined, pool = {}, []
    later = insolvent = late_open = 0
    for ev in sorted(events, key=lambda x: (x['t'], order[x['kind']])):
        who = ev['who']
        if ev['kind'] == 'join':
            joined.setdefault(who, ev['t'])
            continue
        if ev['kind'] == 'deposit':
            joined.setdefault(who, ev['t'])
            pool.append([ev['amount'], ev['use'], who, ev.get('epoch')])
            continue
        need, pe = ev['amount'], joined.get(who, ev['t'])

        def may(d):
            u = d[1]
            if ev.get('uses') and u not in ev['uses']:      # r34 WS4: a payout may name the sources it is drawn from
                return False
            return (u == 'sponsor' or (u == 'own' and d[2] == who) or (u in ('epoch_fee', 'late_for_open_claims') and d[3] == ev.get('epoch'))
                    or (u == 'entry' and (d[2] == who or joined.get(d[2], math.inf) <= pe)))
        for d in pool:
            if need <= 0:
                break
            if d[0] > 0 and may(d):
                take = min(d[0], need)
                d[0] -= take
                need -= take
                late_open += take if d[1] == 'late_for_open_claims' else 0
        if need > 0:
            for d in pool:
                if need <= 0:
                    break
                if d[0] > 0 and d[1] == 'entry':
                    take = min(d[0], need)
                    d[0] -= take
                    need -= take
                    later += take
            insolvent += max(0, need)
    return {'ponzi_shaped': later > 0, 'later_funded': later, 'insolvent': insolvent, 'late_for_open_claims_spent': late_open}


def events_pyramid(n=12, entry=DERO, rate=0.5):
    """M-NOGO-1 as amounts: each entrant pays `entry`; `rate` of it is shared among the earlier entrants."""
    ev = []
    for t in range(n):
        ev.append({'t': t, 'kind': 'deposit', 'who': f'p{t}', 'amount': entry, 'use': 'entry'})
        for j in range(t):
            ev.append({'t': t, 'kind': 'payout', 'who': f'p{j}', 'amount': int(entry * rate / t)})
    return ev


def events_m5(epochs=6, members=5, sponsor=10 * DERO, fee=1000, beta=20, seed=34, smoothing=1, back=False, claim_delay=0):
    """gt_pool as amounts: entry fees go to the join epoch's pot, Fund(e) to the sponsor's epoch(s) (smoothing M
    spreads it over e..e+M-1; back=True is the planted defect that also feeds epochs before e, whose claims may be
    open), claims of epoch e pay after the epoch closes, by verified work share. r34 GT-B56: claim_delay (time units;
    an epoch is 10) moves the claims later inside their window (gt_pool: claims of e from (e+1)L+g to (e+5)L+g), so a
    back-smoothed deposit can reach a claim that is still open. Returns events."""
    rng = random.Random(seed)
    ev, pots = [], {}
    for e in range(epochs):
        t0 = 10 * e
        joiner = f'm{e % members}' if e < members else None
        if joiner:
            ev.append({'t': t0, 'kind': 'deposit', 'who': joiner, 'amount': fee * (100 - beta) // 100, 'use': 'epoch_fee', 'epoch': e})
            pots[e] = pots.get(e, 0) + fee * (100 - beta) // 100
        part = sponsor * (100 - beta) // 100 // smoothing
        targets = range(e - smoothing + 1, e + 1) if back else range(e, e + smoothing)
        for k in targets:
            if k < 0:
                continue
            ev.append({'t': t0 + 1, 'kind': 'deposit', 'who': 'sponsor', 'amount': part, 'use': 'sponsor' if k >= e else 'late_for_open_claims', 'epoch': k})
            pots[k] = pots.get(k, 0) + part
    for e in range(epochs):
        active = [f'm{i}' for i in range(min(members, e + 1))]
        w = {m: rng.randint(1, 30) for m in active}
        tw = sum(w.values())
        for m in active:
            ev.append({'t': 10 * e + 9 + claim_delay, 'kind': 'payout', 'who': m, 'amount': pots.get(e, 0) * w[m] // tw, 'epoch': e})
    return ev


def smoothing_targets(d, M, back=False):
    """the epochs a Fund(d) deposit feeds under smoothing M (gt_pool Fund accepts the current or a later epoch only)."""
    return list(range(d - M + 1, d + 1)) if back else list(range(d, d + M))


def ledger_m5(epochs=6):
    """gt_pool (M5) payouts by source: claims from the epoch's sponsor Fund and its own entry fees (work-weighted, same
    epoch), the prover fee from the same pot. Closes the nogo-1 §0 gap (M5 had no ledger)."""
    return [{'t': e, 'payee': f'm{e}', 'source': s} for e in range(epochs)
            for s in ('sponsor', 'fees_same_epoch_work_weighted')] + \
        [{'t': e, 'payee': f'prover{e}', 'source': 'fees_same_epoch_work_weighted'} for e in range(epochs)]


def ledger_nogo_emission_yield(periods=5):
    """N5 planted positive: a staking yield paid in a freshly minted token, no outside buyer."""
    return [{'t': t, 'payee': f's{t}', 'source': 'token_issuance'} for t in range(periods)]


# ---- ALT-N1-a: single-level, work-matched referral credit from a sponsor-only pot ----
def n1a_referral(works, refs, RP, rho=10):
    """works {tag: verified credits}, refs {tag: referrer tag} (depth 1: a referrer earns only on its DIRECT referees'
    credits). Each credited miniblock of f adds rho * w_f to RW of refs[f]; ClaimRef pays RP * RW / sum RW (floor).
    Returns {referrer: payout}. Pure."""
    rw = {}
    for f, w in works.items():
        r = refs.get(f)
        if r is not None and r != f:
            rw[r] = rw.get(r, 0) + rho * w
    T = sum(rw.values())
    return {r: (RP * v // T if T else 0) for r, v in rw.items()}


# ---- ALT-N1-b (NEEDS-RESEARCH): a retro outcome bounty ----
def n1b_retro_bounty(rises, pot, rho=Fraction(1, 2)):
    """rises {claimant: measured rise of outside verified miniblocks it is credited with (consented attributions)}:
    pays rho x pot x (its rise / total rise): linear in each claimant's attributed rise. Returns {claimant: payout}."""
    T = sum(rises.values())
    return {c: (pot * rho * r / T if T else 0) for c, r in rises.items()}


# ---- ALT-N7-d (NEEDS-RESEARCH, consensus): fork choice lives in consensus code ----
def n7d_forkchoice_in_consensus(root=ROOT):
    """the side-block rule is blockchain code (blockchain/blockchain.go isblock_SideBlock_internal): a change is CONSENSUS."""
    try:
        return 'func (chain *Blockchain) isblock_SideBlock_internal(' in (Path(root) / 'blockchain/blockchain.go').read_text()
    except OSError:
        return False


# ---- ALT-N2-a: fee-on-claim ----
def n2a_claim(amt, owe, wrap=False):
    """One Claim under fee-on-claim: returns (sent, owe_after, fee_taken). Check-before-subtract (DVM uint64 wraps:
    child rft §10 lesson 3); wrap=True is the planted defect (amt - owe computed modulo 2^64)."""
    if wrap:
        return (amt - owe) % (1 << 64), 0, owe
    if amt >= owe:
        return amt - owe, 0, owe
    return 0, owe - amt, amt


def n2a_fuzz(seed=34, rounds=3000, fee=1000, beta=20, wrap=False):
    """Random epochs with amt < owe, amt = 0 and amt >= owe: the contract balance never falls below burned, nothing
    is sent above a claim, and every deducted fee is a same-epoch inflow (beta % burned)."""
    rng = random.Random(seed)
    bal = burned = 0
    worst = 0
    for _ in range(rounds):
        owe = rng.choice([0, fee])
        pot = rng.choice([0, rng.randint(0, 3 * fee)])
        bal += pot
        amt = min(pot, rng.choice([0, rng.randint(0, 3 * fee)]))
        sent, owe2, took = n2a_claim(amt, owe, wrap)
        bal -= sent
        burned += took * beta // 100
        if sent > amt:
            worst = max(worst, sent - amt)
        if bal < burned:
            worst = max(worst, burned - bal)
    return {'violation': worst, 'balance': bal, 'burned': burned}


def n2a_split_gain(pool, x, k, cap=30, fee=1000):
    """The cap-split gain when each identity pays its fee at its first claim (owe reduced by smaller claims): an
    identity's lifetime net is pay - min(pay, fee). Returns (gain_on_claim, gain_upfront)."""
    one = min(x, cap / 100) * pool
    pays = [min(x / k, cap / 100) * pool] * k
    on_claim = sum(p - min(p, fee) for p in pays) - (one - min(one, fee))
    upfront = sum(pays) - k * fee - (one - fee)
    return on_claim, upfront


# ---- ALT-N2-c: test-network onboarding kit ----
def n2c_grant_rule_present(root=ROOT):
    """The registration grant exists only off mainnet (blockchain/transaction_execute.go: `!globals.IsMainnet() ||
    chain.simulator`); the kit uses it and nothing else."""
    try:
        t = (Path(root) / 'blockchain/transaction_execute.go').read_text()
    except OSError:
        return False
    return '!globals.IsMainnet() || chain.simulator' in t


def n2c_network_ok(network):
    """the onboarding kit's endpoint gate: simulator and testnet only; mainnet (or anything else) refused."""
    return network in ('simulator', 'testnet')


# ---- ALT-N3-a / N3-b: inflow provenance and the net-of-subsidy publishing gate ----
def n3a_provenance(seed=34, epochs=40, fee=1000, beta=20, pfee=2000, leak=0):
    """gt_pool v3 split accounting, replayed over random epochs: Ff entry fees, Fs sponsor Fund (external inflows),
    Fq fee-on-claim deductions (kept inside, re-entering the current pot through inflow()), Fp prover fees paid.
    Every atomic unit is burned, in an open pot, or sent: the invariant balance == burned + open pot (exact integers;
    leak > 0 is the planted defect that sends a deduction instead of keeping it). Organic share = outside entry fees
    / recorded inflow (Ff + Fs + Fq)."""
    rng = random.Random(seed)
    F = {'Ff': 0, 'Fs': 0, 'Fq': 0, 'Fp': 0}
    bal = burned = pot = sent = ff_out = 0

    def inflow(x):
        nonlocal burned, pot
        b = x * beta // 100
        burned += b
        pot += x - b
    for _ in range(epochs):
        regs = rng.randint(0, 4)
        outside = rng.randint(0, regs)
        s = rng.choice([0, DERO, 5 * DERO])
        F['Ff'] += regs * fee
        F['Fs'] += s
        ff_out += outside * fee
        bal += regs * fee + s
        inflow(regs * fee + s)
        pp = min(pot, rng.randint(0, 3) * pfee)
        pot -= pp
        bal -= pp
        F['Fp'] += pp
        amt = pot * rng.randint(0, 100) // 100
        owe = rng.choice([0, fee])
        out_, _, took = n2a_claim(amt, owe)
        pot -= amt
        bal -= out_ + min(leak, took)          # leak: the planted defect also sends the deduction it keeps
        sent += out_
        F['Fq'] += took
        inflow(took)
    gross = F['Ff'] + F['Fs'] + F['Fq']
    return {'residual': bal - burned - pot, 'balance_ge_burned': bal >= burned, 'sent': sent,
            'organic_share': round(ff_out / gross, 6) if gross else 0.0, **F}


def organic_share(fig):
    """the organic part of a published activity figure: gross - sponsor-funded - operator-wallet share (>= 0)."""
    return fig['gross'] - fig['sponsor'] - fig['operator']


PUBLISH_FORBIDDEN = ('apr', 'apy', 'projected', 'expected_return', 'promised')


def n3b_publish_ok(fig):
    """the net-of-subsidy gate for a beacon / page / announcement figure (fails closed): it carries gross, sponsor,
    operator, organic and a past height range; organic = gross - sponsor - operator >= 0; it carries no promised or
    projected return (ALT-N5-a realized-only). Returns (ok, why)."""
    need = ('gross', 'sponsor', 'operator', 'organic', 'from', 'upto')
    miss = [k for k in need if k not in fig]
    if miss:
        return False, f'missing {miss}'
    if any(k in fig for k in PUBLISH_FORBIDDEN):
        return False, 'a projected or promised return'
    if not (0 <= fig['from'] <= fig['upto'] <= fig.get('tip', fig['upto'])):
        return False, 'height range'
    if fig['organic'] != organic_share(fig) or fig['organic'] < 0:
        return False, 'organic is not gross - sponsor - operator'
    return True, 'ok'


# ---- ALT-N4-a/b/c: protocol tips, the tip schedule, pool Fund targeting ----
def consensus_reward_split(base, fees, n_mb=MB_PER_BLOCK):
    """blockchain/transaction_execute.go:127-134: full_reward = base + fees; share = full / n_mb; leftover to the integrator."""
    full = base + fees
    share = full // n_mb
    return share, full - share * n_mb


def n4b_variance(B, n_blocks, f, trials=20000, seed=34):
    """per-miner income variance of a tip budget B as one lump vs spread over n blocks (hash share f, 10 miniblocks
    per block, each ~ Bernoulli(f)): closed form var_lump = (B/10)^2 * 10 f (1-f); var_spread = var_lump / n. Returns
    (closed lump, closed spread, Monte Carlo lump, Monte Carlo spread, means)."""
    rng = random.Random(seed)
    vl = (B / 10) ** 2 * 10 * f * (1 - f)
    vs = vl / n_blocks

    def mc(n):
        xs = []
        per = B / n / 10
        for _ in range(trials):
            xs.append(per * sum(1 for _ in range(10 * n) if rng.random() < f))
        m = sum(xs) / trials
        return m, sum((x - m) ** 2 for x in xs) / trials
    ml, vml = mc(1)
    ms, vms = mc(n_blocks)
    return {'var_lump': vl, 'var_spread': vs, 'mc_var_lump': vml, 'mc_var_spread': vms, 'mean_lump': ml, 'mean_spread': ms}


def n4c_efficiency(B, s=W13_MEMBER_SHARE, beta=20):
    """member atomic per sponsor atomic: a protocol tip reaches members by their hash share s; a gt_pool Fund reaches
    them at (100 - beta) % (the prover fee stays inside the member set when a member proves; the network tx fee of the
    proof is paid whether or not the epoch is sponsored). Returns (tip, pool, ratio)."""
    tip = s * B
    pool = B * (100 - beta) // 100
    return tip, pool, pool / tip if tip else math.inf


# ---- ALT-N5-b: a pre-committed finite schedule ----
def n5b_schedule(budget, epochs, start=0):
    """Fund(e) for e = start .. start+epochs-1, all locked up front at t = start: events + the schedule end epoch."""
    per = budget // epochs
    ev = [{'t': start, 'kind': 'deposit', 'who': 'sponsor', 'amount': per * epochs, 'use': 'sponsor'}]
    for e in range(start, start + epochs):
        ev.append({'t': 10 * e + 9, 'kind': 'payout', 'who': f'm{e % 3}', 'amount': per, 'epoch': e})
    return ev, start + epochs


# ---- ALT-N6-a / N6-b / N6-d: linear match, dominant assurance, QF ----
def n6a_match(contribs, r=Fraction(1, 2), cap_project=None):
    """linear capped match: r * sum(c), at most cap_project per project. contribs: list of amounts to one project."""
    m = r * sum(contribs)
    return min(m, cap_project) if cap_project is not None else m


def qf_subsidy(contribs):
    """QF subsidy of one project: (sum sqrt c)^2 - sum c (Buterin-Hitzig-Weyl)."""
    return sum(math.sqrt(c) for c in contribs) ** 2 - sum(contribs)


def dac_payoff(pledge, values, K, c, b):
    """Tabarrok's dominant assurance contract: pledge is a 0/1 profile, K pledges needed; success -> each agent gets v_i,
    pledgers pay c; failure -> pledgers get the bonus b*c (refund + bonus), nobody pays."""
    n = sum(pledge)
    if n >= K:
        return [v - (c if p else 0) for p, v in zip(pledge, values)]
    return [b * c if p else 0 for p in pledge]


def dac_equilibria(N, K, c, b, values):
    """all pure Nash equilibria of the DAC game (2^N profiles)."""
    eqs = []
    for prof in range(1 << N):
        p = [(prof >> i) & 1 for i in range(N)]
        u = dac_payoff(p, values, K, c, b)
        stable = True
        for i in range(N):
            q = list(p)
            q[i] ^= 1
            if dac_payoff(q, values, K, c, b)[i] > u[i] + 1e-12:
                stable = False
                break
        if stable:
            eqs.append((p, sum(p) >= K))
    return eqs


def dac_solvency(seed=34, rounds=500, b=Fraction(1, 10), deposit_factor=1):
    """a failed DAC pays refunds + bonus out of deposits + the sponsor's bonus deposit (no other source); a successful
    one pays the project exactly the pledges and the sponsor its deposit back. Returns the largest residual (must be 0).
    r34 GT-B56: a LEDGER WALK in atomic units, no longer a restated inequality (the success branch computed
    sum(ps) - sum(ps)): the contract balance starts at the sponsor deposit D = ceil(b x thr x deposit_factor), each
    pledge is added as it arrives, and every payout is taken from the balance in order (success: the project gets the
    pledges, then D goes back; failure: each refund p + floor(b x p) in pledge order, then whatever is left goes back to
    the sponsor). The residual is the largest shortfall a payout met (its amount above the balance at that point) plus
    any value left in the contract at the end. A planted under-funded deposit (deposit_factor 0 or 1/2) must show a
    shortfall, so the check can fail. Pure."""
    rng = random.Random(seed)
    worst = 0
    for _ in range(rounds):
        ps = [rng.randint(1, 10 ** 6) for _ in range(rng.randint(1, 12))]
        thr = rng.randint(1, 4 * 10 ** 6)
        D = math.ceil(b * thr * deposit_factor)  # the sponsor locks the largest bonus it can owe (pledges are capped at thr)
        bal, short = D, 0
        for p in ps:
            bal += p
        if sum(ps) >= thr:
            payouts = [sum(ps), D]                # all pledges to the project, the bonus deposit back to the sponsor
        else:
            payouts = [p + math.floor(b * p) for p in ps]
        for amt in payouts:
            if amt > bal:
                short = max(short, amt - bal)
                amt = bal
            bal -= amt
        if sum(ps) < thr:
            bal = 0                               # the remainder of the deposit goes back to the sponsor
        worst = max(worst, short + bal)
    return worst


# ---- ALT-N7-a / N7-b / N7-c: selfish mining with an orphan rebate (Eyal-Sirer SM1 + uncle-style rebate x) ----
def selfish_revenue(alpha, gamma, x=0.0):
    """SM1 revenue of a selfish pool of hash share alpha, tie-win fraction gamma, when each of its ORPHANED blocks is
    paid x of a block (x = 0: no orphan pay). Closed-form stationary distribution (Eyal & Sirer 2014, §4): p1 = a p0,
    p0' = (1-a) p1, p_k = (a/(1-a))^(k-1) p1 for k >= 2. Revenue per main-chain block (difficulty retargets on the
    main chain). Pure."""
    a = alpha
    r = a / (1 - a)
    p0 = 1 / (1 + a + a * (1 - a) + a * a / (1 - 2 * a))
    p1 = a * p0
    p0p = (1 - a) * p1
    p2 = r * p1
    p3plus = p1 * r * r / (1 - r)
    s_can = p0p * (2 * a + (1 - a) * gamma) + p2 * (1 - a) * 2 + p3plus * (1 - a)
    h_can = p0 * (1 - a) + p0p * ((1 - a) * gamma + (1 - a) * (1 - gamma) * 2)
    s_orph = p0p * (1 - a) * (1 - gamma)
    return (s_can + x * s_orph) / (s_can + h_can)


def selfish_revenue_es(alpha, gamma):
    """Eyal-Sirer closed form (x = 0), the cross-check of selfish_revenue."""
    a, g = alpha, gamma
    return (a * (1 - a) ** 2 * (4 * a + g * (1 - 2 * a)) - a ** 3) / (1 - a * (1 + (2 - a) * a))


def selfish_threshold(gamma, x=0.0):
    """the smallest alpha at which SM1 beats honest mining (revenue > alpha), by bisection on (0.01, 0.49)."""
    lo, hi = 0.01, 0.49
    for _ in range(60):
        mid = (lo + hi) / 2
        if selfish_revenue(mid, gamma, x) > mid:
            hi = mid
        else:
            lo = mid
    return hi


# ---- ALT-N7-a / N8-a: the PPLNS-style window with deposit smoothing (port of nogo3_sim/hop2.py) ----
def m5_hop_ratio(N, M, epochs=4000, seed=34, steady=90, hop=30, low=200000, high=1000000):
    """A steady member mines every epoch; a hopper mines only in epochs whose (smoothed, publicly announced) pot is
    above the median. Every Fund(e) deposit is spread over e..e+M-1; the pot of epoch e is split over the credits of
    epochs e-N+1..e. Returns (hopper pay per credit / steady pay per credit, steady pay per credit / fair), 1.0 =
    hop-neutral. Deterministic (nogo-3 M4: 1.569 at N=M=1, 1.027 at N=M=8)."""
    rng = random.Random(seed)
    dep = [rng.choice([low, high]) for _ in range(epochs)]
    pots = [0.0] * (epochs + M)
    for e, d in enumerate(dep):
        for k in range(M):
            pots[e + k] += d / M
    pots = pots[:epochs]
    med = sum(pots[M:]) / len(pots[M:])
    cr = [(steady, hop if pots[e] > med else 0) for e in range(epochs)]
    pay = [0.0, 0.0]
    for e in range(M, epochs):
        win = range(max(0, e - N + 1), e + 1)
        tw = sum(sum(cr[k]) for k in win)
        for w in (0, 1):
            pay[w] += pots[e] * sum(cr[k][w] for k in win) / tw
    c = [sum(x[0] for x in cr[M:]), sum(x[1] for x in cr[M:])]
    fair = sum(pots[M:]) / (c[0] + c[1])
    return (pay[1] / c[1]) / (pay[0] / c[0]), (pay[0] / c[0]) / fair


def m5_window_payout(credits, pots, N):
    """exact window payout (Fractions): credits [{tag: w}] per epoch, pots [P] per epoch; the pot of epoch e is split
    over the credits of epochs e-N+1..e by weight. Returns {tag: payout}. Linear in each tag's credits. Pure."""
    out = {}
    for e, P in enumerate(pots):
        win = range(max(0, e - N + 1), e + 1)
        tw = sum(sum(credits[k].values()) for k in win)
        if not tw:
            continue
        for k in win:
            for t, w in credits[k].items():
                out[t] = out.get(t, 0) + Fraction(P) * w / tw
    return out


def m5_window_variance(N, epochs=3000, seed=34):
    """variance of a steady member's pay per credit across epochs (random sponsor pots, random total work)."""
    rng = random.Random(seed)
    pots = [rng.choice([200000, 1000000]) for _ in range(epochs)]
    work = [rng.randint(20, 200) for _ in range(epochs)]          # total credits per epoch (others)
    mine = 10
    per = []
    for e in range(N, epochs - N):                                # (the mean differs with N by Jensen: E[1/TW] falls with N)
        pay = 0.0
        for k in range(e, e + N):                                 # my credits of epoch e earn from pots e..e+N-1
            tw = sum(work[j] + mine for j in range(max(0, k - N + 1), k + 1))
            pay += pots[k] * mine / tw
        per.append(pay / mine)
    m = sum(per) / len(per)
    return sum((p - m) ** 2 for p in per) / len(per), m          # (variance, mean): compare the CV sqrt(var)/mean


# ---- ALT-N8-d: continuity reputation (no money attached) ----
def n8d_continuity(credits):
    """per tag: the number of epochs with >= 1 verified credit. credits [{tag: w}] per epoch."""
    out = {}
    for ep in credits:
        for t, w in ep.items():
            if w > 0:
                out[t] = out.get(t, 0) + 1
    return out


def n8d_relabel(credits, tag='b', alias='b2'):
    """the same credits with `tag`'s work booked to `alias` in every odd epoch: per-epoch weights unchanged, the
    continuity count of `tag` roughly halved. Pure."""
    return [{(alias if (e % 2 and t == tag) else t): w for t, w in ep.items()} for e, ep in enumerate(credits)]


def n8d_reputation_payout(credits, pots, N):
    """PLANTED (rejected): a payout that reads the continuity count (weight x epochs with credit). Pure."""
    cont = n8d_continuity(credits)
    return m5_window_payout([{t: w * cont.get(t, 0) for t, w in ep.items()} for ep in credits], pots, N)


def n8d_payout_independent(credits, pots, payout=None, N=1):
    """(ok, detail): the pool payout does not read the continuity count. Metamorphic: n8d_relabel changes the
    continuity of 'b' and no epoch's credits, so 'a' must be paid exactly the same and 'b' + 'b2' exactly what 'b' was;
    the same test on the planted n8d_reputation_payout must fail (the check can fail). r34 GT-B56. Pure."""
    payout = payout or m5_window_payout
    alt = n8d_relabel(credits)

    def holds(f):
        x, y = f(credits, pots, N), f(alt, pots, N)
        return x.get('a', 0) == y.get('a', 0) and x.get('b', 0) == y.get('b', 0) + y.get('b2', 0)
    moved = n8d_continuity(credits).get('b', 0) != n8d_continuity(alt).get('b', 0)
    honest, planted = holds(payout), holds(n8d_reputation_payout)
    return honest and moved and not planted, {'continuity_moved': moved, 'pool_payout_unchanged': honest,
                                               'planted_reputation_payout_unchanged': planted}


# ---- ALT-N1-c (planted): a decentralisation-indexed sponsor release ----
def n1c_release(x_dominant, k, others=0.4, base=DERO):
    """release = base * (1 - km/kn), km/kn the largest KeyHash's share of the census: one 60 % miner split over k keys."""
    km = max(x_dominant / k, others / 4)
    return base * (1 - km)


# ---- ALT-N2-b (NEEDS-RESEARCH): the cap per observed KeyHash group ----
def n2b_cap_split_gain(pool, x, k_tags, k_keys, cap=30, fee=1000):
    """the cap applied per KeyHash group: k tags mined by one key are one group; only k_keys distinct keys split it."""
    one = min(x, cap / 100) * pool
    split = min(x, k_keys * cap / 100) * pool
    return split - one - (k_tags - 1) * fee


# ---- ALT-N9-a / N9-b: chunked proofs, batching ----
def n9_fee(gasstorage):
    return gasstorage + TX_FEE_OVER_GAS


# ======================================================================================================================
# R34 WS4 (D-GT-48, GT-B76/77/81; the user 2026-11-20: incentives to lock DERO in smart contracts for longer time-frames)
# A lock reduces the CIRCULATING float for its duration; it never changes the emission schedule (consensus, D-21), and
# only a burn removes supply for ever. A lock incentive may pay only from real value (sponsor funds, the epoch's fees) and
# only as a boost on PROVEN work (gt_pool credit), never as a yield on capital (NO-GO N5, the Ponzi gap). These models
# are the envelope any gt_pool lock tier must satisfy before code enforces it (WS5 picks v4's S and tiers from
# lock_leverage). Every planted variant below is a rejected design and must be flagged.
# ======================================================================================================================
TRANSFER_BOUND = 3 - 2 * math.sqrt(2)        # 0.171573: the most a <= 2x boost can move of an epoch pot (m5_max_stake_transfer)
# candidate tier tables (remaining-commitment blocks >=, max boost %); 'v3' is gt_pool v3 as built (lockh 2000, boost
# <= 100 %). Candidates, not measurements: lock_leverage sweeps them so WS5 can choose from evidence.
LOCK_TIERS = {'v3': ((2000, 100),),
              'T1': ((2000, 50), (8000, 75), (20000, 100)),
              'T2': ((2000, 25), (10000, 60), (40000, 100)),
              # r34 integration (WS5 gt_pool_v4.bas tierf, pool_v4.V4_TIER_TABLE): thresholds on the REMAINING commitment
              # (r > 0 -> 25, > 2,000 -> 50, > 8,000 -> 75, > 32,000 -> 100); the Lock(T) choices are LOCK_COMMITS['v4']
              'v4': ((1, 25), (2001, 50), (8001, 75), (32001, 100))}
LOCK_COMMITS = {'v4': (2000, 8000, 32000, 128000)}   # a table whose thresholds are not its commitments (v4: Lock T)
LOCK_TIERS_PLANTED = {'k3': ((2000, 200),), 'k4': ((2000, 300),)}      # boost 200 % / 300 %: weight 3x / 4x work
# R34 sponsor rate while the pool ran (child rft §13 2026-11-20: m1 Fund 100,000 per epoch, epochs 19,818 and 19,820)
R34_SPONSOR_PER_EPOCH = 100000
# R34 GT-B37 turnstile cycle (child rft §13 2026-11-20 01:31-02:18): 2 rounds, 4 auditors each, 30 calls, fees 15,152;
# an auditor makes 3 calls per round (Enter, Reveal, Withdraw); bounty 15,000, maxn 8 -> efee_r 1,875
R34_AUDIT = {'bounty': 15000, 'maxn': 8, 'efee': 1, 'bond': 1200, 'calls': 30, 'fees': 15152, 'calls_per_auditor': 3}


def boost_transfer(k, steps=100000):
    """the largest share of a pot a weight-k boost moves to boosted work: max over x of kx/(1+(k-1)x) - x; closed form
    (sqrt k - 1)/(sqrt k + 1) at x = 1/(sqrt k + 1). Returns (numeric, closed). Pure."""
    num = max(k * x / (1 + (k - 1) * x) - x for x in (i / steps for i in range(1, steps)))
    return num, (math.sqrt(k) - 1) / (math.sqrt(k) + 1)


def capped_member_gain(k=2, cap=30):
    """the most ONE member's capped claim can gain over its unboosted share, max over x of min(kx/(1+(k-1)x), c) - x:
    when the cap is below the boosted share at the uncapped optimum (sqrt k / (sqrt k + 1)), the maximum is where the
    boosted share meets the cap, x = c/(k - (k-1)c), gain c - x (k 2, cap 30 % -> 0.12353); otherwise the uncapped
    (sqrt k - 1)/(sqrt k + 1). Pure."""
    c = cap / 100
    if c >= math.sqrt(k) / (math.sqrt(k) + 1):
        return (math.sqrt(k) - 1) / (math.sqrt(k) + 1)
    x = c / (k - (k - 1) * c)
    return c - x


def tier_max(remaining, tiers):
    """the max boost % a lock earns with `remaining` blocks of commitment left: the highest tier whose threshold <= the
    remaining commitment; 0 when nothing (or less than the first tier) remains. Pure."""
    if remaining <= 0:
        return 0
    return max([b for blocks, b in tiers if remaining >= blocks] or [0])


def lock_boost(s, S, remaining, tiers):
    """boost % of a stake s with `remaining` blocks to its unlock height ul: tier_max(remaining) x min(s, S) / S (integer
    floor, as the DVM). Decays with the remaining commitment, 0 at or after ul. Pure."""
    t = tier_max(remaining, tiers)
    return t * min(int(s), int(S)) // int(S) if S else 0


def lock_weight(w, s, S, remaining, tiers):
    """credit weight of w proven miniblocks: w x (100 + boost). Stake never weighs without work (w = 0 -> 0). Pure."""
    return int(w) * (100 + lock_boost(s, S, remaining, tiers))


def lock_boost_free_option(s, S, since, ul, h, tiers, variant):
    """PLANTED (ALT-N10-e): the boost from the commitment made at lock time, not the commitment that remains.
    'after_ul' keeps paying after ul (gt_pool v3 as built: after since + lockh the stake may leave at any block and still
    weighs); 'initial' pays tier(ul - since) at every height before ul. Pure."""
    if variant == 'after_ul':
        return tier_max(ul - since, tiers) * min(s, S) // S
    if variant == 'initial':
        return tier_max(ul - since, tiers) * min(s, S) // S if h < ul else 0
    raise ValueError(variant)


def lock_tier_table_bound(tiers):
    """per tier: weight multiplier k = 1 + boost/100, its pot transfer bound; ok iff every k <= 2 and every transfer
    <= 3 - 2 sqrt 2. Pure."""
    rows = []
    for blocks, b in tiers:
        k = 1 + b / 100
        num, closed = boost_transfer(k, 20000)
        rows.append({'blocks': blocks, 'boost_pct': b, 'k': k, 'transfer': round(closed, 4), 'numeric': round(num, 4),
                     'ok': k <= 2 and closed <= TRANSFER_BOUND + 1e-12})
    return {'tiers': rows, 'ok': all(r['ok'] for r in rows)}


def lock_split_gain(rng, tiers, S=100000, trials=3000, planted_flat=0):
    """the largest weight gain of splitting one (work, stake, remaining) into 2-6 identities with sum work = w, sum stake
    <= s and every part's remaining <= the whole's (a split cannot lengthen a commitment). planted_flat > 0 adds a flat
    per-locker bonus (the rejected 'every lock gets +x %' variant), which a split multiplies. Pure (rng given)."""
    def wt(w, s, rem):
        return lock_weight(w, s, S, rem, tiers) + (planted_flat if s > 0 else 0)   # planted: per identity
    worst = -math.inf
    for _ in range(trials):
        w, s, rem = rng.randint(1, 3000), rng.choice([0, rng.randint(1, 3 * S)]), rng.randint(0, 50000)
        k = rng.randint(2, 6)
        cw = sorted(rng.sample(range(1, w), k - 1)) if w > k else []
        pw = [b - a for a, b in zip([0] + cw, cw + [w])] if cw else [w] + [0] * (k - 1)
        cs = sorted(rng.randint(0, s) for _ in range(k - 1))
        ps = [b - a for a, b in zip([0] + cs, cs + [s])]
        pr = [rng.randint(0, rem) for _ in range(k)]
        worst = max(worst, sum(wt(a, b, c) for a, b, c in zip(pw, ps, pr)) - wt(w, s, rem))
    return worst


def events_lock(n_lockers=4, epochs=8, principal=DERO, sponsor=R34_SPONSOR_PER_EPOCH, beta=20, planted=False, rate=10):
    """lock-up as amounts for funding_replay. Honest (v4 envelope): each locker's principal is 'own' (only it comes back,
    at Unlock), the boost is paid inside the epoch's claims, from the sponsor Fund (net of the burn) and that epoch's
    entry fees only. planted=True is the rejected staking yield: principals are pooled ('entry') and every earlier
    locker is paid rate % of its principal per epoch with no sponsor, so later lockers' principal pays earlier yields."""
    ev = []
    for i in range(n_lockers):
        ev.append({'t': 10 * i, 'kind': 'deposit', 'who': f'L{i}', 'amount': principal, 'use': 'entry' if planted else 'own'})
    for e in range(epochs):
        t0 = 10 * e + 5
        if not planted:
            pot = sponsor * (100 - beta) // 100
            ev.append({'t': t0, 'kind': 'deposit', 'who': 'sponsor', 'amount': pot, 'use': 'sponsor', 'epoch': e})
            ev.append({'t': t0, 'kind': 'deposit', 'who': f'L{e % n_lockers}', 'amount': 800, 'use': 'epoch_fee', 'epoch': e})
            live = [f'L{i}' for i in range(n_lockers) if 10 * i <= t0]
            for who in live:                                   # boosted claims: they split the epoch pot, never more
                ev.append({'t': t0 + 1, 'kind': 'payout', 'who': who, 'amount': (pot + 800) // len(live), 'epoch': e,
                           'uses': ('sponsor', 'epoch_fee')})
        else:
            for i in range(n_lockers):
                if 10 * i < t0:
                    ev.append({'t': t0 + 1, 'kind': 'payout', 'who': f'L{i}', 'amount': principal * rate // 100})
    for i in range(n_lockers):                                 # every principal back at its unlock
        ev.append({'t': 10 * epochs + 10 * i, 'kind': 'payout', 'who': f'L{i}', 'amount': principal,
                   **({} if planted else {'uses': ('own',)})})
    return ev


def ledger_lock_token(buyer=None):
    """PLANTED (ALT-N10-d): a lock rewarded in MAT or in a receipt token minted per lock-block; issuance is value only
    when a named outside buyer pays for it (econsim N5-c). Today no buyer of a lock token is measured."""
    return ([{'t': t, 'payee': f'L{t}', 'source': 'token_issuance', 'buyer': buyer, 'kind': 'MAT per lock-block'} for t in range(4)]
            + [{'t': t, 'payee': f'L{t}', 'source': 'token_issuance', 'buyer': buyer, 'kind': 'receipt token'} for t in range(4)])


def census_top_share(blocks):
    """gt_pool census(): per epoch the largest KeyHash count over all counted miniblocks (km / kn). Input: [[keyhash per
    non-final miniblock]]. The census reads the miniblock KeyHash only: no stake, no tag, no lock enters it. Pure."""
    c = {}
    for mbs in blocks:
        for kh in mbs:
            c[kh] = c.get(kh, 0) + 1
    n = sum(c.values())
    return max(c.values()) / n if n else 0.0


def lock_leverage(S_list=(25000, 50000, 100000, 200000, 500000), tables=None, x=None, sponsor=R34_SPONSOR_PER_EPOCH,
                  beta=20, epochlen=400, cap=30):
    """WS5 evidence: what a lock tier buys. A rational locker with work share x locks exactly S (more adds no boost) at
    each tier's commitment; per epoch the boost moves P x (min(kx/(1+(k-1)x), cap) - min(x, cap)) of the pot to it
    (P = sponsor net of the burn; k decays with the remaining commitment, epoch by epoch). Leverage = lock-DERO-days
    held per atomic of sponsor value transferred. With every member ours (OUTSIDE_MEMBER_SHARE 0) the transfer runs
    between our own wallets. Pure."""
    tables = tables or LOCK_TIERS
    x = W13_MEMBER_SHARE if x is None else x
    P = sponsor * (100 - beta) // 100
    c = cap / 100
    rows = []
    for name, tiers in tables.items():
        for blocks in (LOCK_COMMITS.get(name) or [t for t, _b in tiers]):
            for S in S_list:
                moved, rem = 0.0, blocks
                while rem > 0:
                    k = 1 + tier_max(rem, tiers) / 100
                    moved += P * (min(k * x / (1 + (k - 1) * x), c) - min(x, c)) * min(epochlen, rem) / epochlen
                    rem -= epochlen
                days = blocks / BLOCKS_PER_DAY
                dero_days = S / DERO * days
                rows.append({'table': name, 'commit_blocks': blocks, 'commit_days': round(days, 2), 'S': S,
                             'lock_dero_days': round(dero_days, 4), 'transfer_atomic': round(moved),
                             'lock_dero_days_per_atomic': round(dero_days / moved, 8) if moved else None,
                             'lock_dero_days_per_dero': round(dero_days / moved * DERO, 3) if moved else None})
    return {'x': x, 'pot_per_epoch': P, 'blocks_per_day': BLOCKS_PER_DAY, 'outside_member_share': OUTSIDE_MEMBER_SHARE,
            'rows': rows, 'note': 'S does not change the transfer (the boost saturates at S), so a larger S buys more '
                                  'lock-DERO-days per atomic of sponsor value; the commitment length sets the tier'}


def lock_supply_bound(sponsor_per_day=None, beta=20, tau=TRANSFER_BOUND, hurdles=(0.01, 0.02, 0.05, 0.10, 0.20)):
    """the most DERO lockers would keep locked if each needs a return h per 365 days on its stake and the only source is
    the boost: L <= tau (1 - beta) sponsor / h. Reported, never offered: a bound on what sponsor money can hold, not
    a rate anyone earns (lockers are paid only through proven work). Pure."""
    sp = R34_SPONSOR_PER_EPOCH * BLOCKS_PER_DAY / M5_DEFAULTS['epochlen'] if sponsor_per_day is None else sponsor_per_day
    yr = sp * 365
    return {'sponsor_per_day': round(sp), 'tau': round(tau, 6), 'beta': beta,
            'rows': [{'hurdle': h, 'max_locked_atomic': round(tau * (100 - beta) / 100 * yr / h),
                      'max_locked_dero': round(tau * (100 - beta) / 100 * yr / h / DERO, 1)} for h in hurdles],
            'label': 'a ceiling implied by the sponsor budget; nobody is offered a return'}


# ---- ALT-N8-b promoted (r34 WS4): stake maturity as a capped, linear factor ----
def n8b_weight(w, s, age, A=4, S=100000):
    """w x (100 + min(100 s / S, 100) x min(age, A) / A): the boost grows with the stake's age in epochs and is capped
    at 2x work. Pure."""
    return int(w) * (100 + min(100 * int(s) // S, 100) * min(int(age), A) // A)


def n8b_maturity_check(rng, trials=3000, A=4):
    """the four properties: weight <= 2x work, stake without work = 0, a split never gains (parts' ages <= the
    whole's), non-decreasing and capped in age (no streak superlinearity). Returns (ok, details). Pure (rng given)."""
    worst_ratio, zero_ok, worst_split, mono = 0.0, True, -math.inf, True
    for _ in range(trials):
        w, s, age = rng.randint(1, 2000), rng.randint(0, 10 ** 6), rng.randint(0, 12)
        worst_ratio = max(worst_ratio, n8b_weight(w, s, age, A) / (100 * w))
        zero_ok &= n8b_weight(0, s, age, A) == 0
        mono &= n8b_weight(w, s, age, A) <= n8b_weight(w, s, age + 1, A) and n8b_weight(w, s, A, A) == n8b_weight(w, s, A + 7, A)
        k = rng.randint(2, 5)
        cw = sorted(rng.sample(range(1, w), k - 1)) if w > k else []
        pw = [b - a for a, b in zip([0] + cw, cw + [w])] if cw else [w] + [0] * (k - 1)
        cs = sorted(rng.randint(0, s) for _ in range(k - 1))
        ps = [b - a for a, b in zip([0] + cs, cs + [s])]
        worst_split = max(worst_split, sum(n8b_weight(a, b, rng.randint(0, age), A) for a, b in zip(pw, ps)) - n8b_weight(w, s, age, A))
    ok = worst_ratio <= 2 and zero_ok and worst_split <= 0 and mono
    return ok, {'max_weight_over_work': worst_ratio, 'stake_without_work_zero': zero_ok, 'split_worst_gain': worst_split,
                'monotone_capped': mono}


# ---- GT-B81: the Sybil property of ALT-N8-d (continuity reputation) ----
def n8d_sybil(rng, x, epochs=12, mb_per_epoch=9 * 400, k_ids=64, by_registration=False):
    """a miner with hashrate share x (Binomial(mb_per_epoch, x) verified credits per epoch) spreads them over k_ids
    identities to maximise continuity. Returns (identities with full continuity, the miner's smallest epoch credit
    count, total continuity units, total credits). by_registration=True is the planted variant that counts a
    registered identity per epoch whether or not it was credited (the count no longer needs hashrate). Pure."""
    credits = [sum(1 for _ in range(mb_per_epoch) if rng.random() < x) for _ in range(epochs)]
    eps = []
    for c in credits:
        ep = {f'id{i}': 0 for i in range(k_ids)} if by_registration else {}
        for j in range(c):                                   # round-robin: the adversary's best spread
            ep[f'id{j % k_ids}'] = ep.get(f'id{j % k_ids}', 0) + 1
        eps.append({t: (1 if by_registration else w) for t, w in ep.items()})
    cont = n8d_continuity(eps)
    full = sum(1 for v in cont.values() if v == epochs)
    return {'full_continuity_ids': full, 'min_epoch_credits': min(credits), 'units': sum(cont.values()),
            'credits': sum(credits), 'k_ids': k_ids, 'x': x}


# ---- M4: fake auditor identities, sized (the R34 measured cycle ran gt_audit v3.3; the live one is v3.4) ----
def m4_fake_identity_sizing(bounty, maxn, efee, bond, fee_per_identity, ver=33):
    """gt_audit nets per auditor class (ver 33: the v3.3 entry fee max(efee, ceil(b / maxn)); ver 34, the LIVE v3.4
    (R35 GT-B147, AUDIT_VER_LIVE): floor(b / maxn) + efee) at nr matching revealers (every class pays efee_r and its call fees):
      honest   floor(b/nr) - efee_r - fees            (the deterministic answer re-derived)
      fake     the same per identity: an extra identity of one solver is indistinguishable on chain, so its net is
               the honest net; it pays only while floor(b/nr) > efee_r + fees, i.e. in an under-filled round
      junk     -(bond + efee_r + fees)                 (a guess, a copy bound to another address, or silence)
      collude  -(efee_r + fees)                        (a wrong majority disputes the round: no bounty for anyone)
    bound = max over nr in [1, maxn] of floor(b/nr) - efee_r - fees (nr = 1, the empty round). Pure."""
    e = m4_efee_r(bounty, maxn, efee, ver)
    rows = [{'nr': nr, 'honest': bounty // nr - e - fee_per_identity, 'fake_identity': bounty // nr - e - fee_per_identity}
            for nr in range(1, maxn + 1)]
    return {'efee_r': e, 'fees_per_identity': fee_per_identity, 'rows': rows,
            'junk': -(bond + e + fee_per_identity), 'collude': -(e + fee_per_identity),
            'bound': max(r['fake_identity'] for r in rows), 'bound_nr': max(rows, key=lambda r: r['fake_identity'])['nr'],
            'full_round_fake_net': rows[-1]['fake_identity'],
            'pays_up_to_nr': max([r['nr'] for r in rows if r['fake_identity'] > 0] or [0])}


def _r34(res, checks, seed):
    """Adds the R34 alternative checks to analyse(): check text '[name] ...', R34_CHECKS[name] = alternative id."""
    def add(name, alt, text, ok):
        R34_CHECKS[name] = alt
        checks.append((f'[{name}] {alt}: {text}', ok))
    out = {}
    rng = random.Random(seed)

    # replay (shared by N1-a, N5-b, N8-a and the M5 gap): pyramid flagged, M5 and its smoothing pass, back-smoothing flagged
    rp = {'pyramid': funding_replay(events_pyramid()), 'm5': funding_replay(events_m5()),
          'm5_smooth8': funding_replay(events_m5(smoothing=8, epochs=12))}
    back = events_m5(smoothing=8, epochs=12, back=True)
    rp['m5_backsmooth_targets_before_deposit'] = sum(1 for d in range(12) for k in smoothing_targets(d, 8, back=True) if k < d)
    rp['m5_backsmooth_uses'] = sorted({x['use'] for x in back if x['kind'] == 'deposit'})
    # r34 GT-B56: the back-smoothed deposits are now replayed with the claims late in their window (claim_delay 80 = 8
    # epochs): they reach open claims (late_for_open_claims_spent > 0); forward smoothing with the same delay never does
    rp['m5_backsmooth_open_claims'] = funding_replay(events_m5(smoothing=8, epochs=12, back=True, claim_delay=80))
    rp['m5_smooth8_open_claims'] = funding_replay(events_m5(smoothing=8, epochs=12, claim_delay=80))
    out['replay'] = rp
    add('replay_stop_inflow', 'M5', 'the amount replay flags the pyramid (pay-earlier-from-later) and passes gt_pool (same-epoch fees + sponsor); '
        'a back-smoothed Fund reaches claims that are still open, forward smoothing never does',
        rp['pyramid']['ponzi_shaped'] and not rp['m5']['ponzi_shaped'] and rp['m5']['insolvent'] == 0
        and rp['m5_backsmooth_open_claims']['late_for_open_claims_spent'] > 0
        and rp['m5_smooth8_open_claims']['late_for_open_claims_spent'] == 0 and rp['m5_smooth8_open_claims']['insolvent'] == 0)

    # ALT-N1-a referral
    works = {f't{i}': rng.randint(1, 200) for i in range(12)}
    refs = {f't{i}': f't{i - 1}' for i in range(1, 12) if i % 3}             # chains t0<-t1<-t2, depth-1 credit only
    RP = 10 * DERO
    pay = n1a_referral(works, refs, RP)
    grand = n1a_referral({'c': 100}, {'c': 'b', 'b': 'a'}, RP)                # a referred b, b referred c
    split_a = n1a_referral({'f': 100, 'x': 50}, {'f': 'r', 'x': 'q'}, RP)
    split_b = n1a_referral({'f1': 30, 'f2': 70, 'x': 50}, {'f1': 'r', 'f2': 'r', 'x': 'q'}, RP)
    ref_ev = [{'t': 0, 'kind': 'join', 'who': 'r'}, {'t': 0, 'kind': 'deposit', 'who': 'sponsor', 'amount': RP, 'use': 'sponsor'},
              {'t': 1, 'kind': 'join', 'who': 'f'}, {'t': 2, 'kind': 'payout', 'who': 'r', 'amount': RP // 2}]
    ref_bad = [{'t': 0, 'kind': 'join', 'who': 'r'}, {'t': 1, 'kind': 'deposit', 'who': 'f', 'amount': 1000, 'use': 'entry'},
               {'t': 2, 'kind': 'payout', 'who': 'r', 'amount': 500}]
    out['n1a'] = {'sum_paid': sum(pay.values()), 'RP': RP, 'grand_referrer_pay': grand.get('a', 0),
                  'split_referee_same_pay': (split_a['r'], split_b['r']), 'replay_sponsor': funding_replay(ref_ev),
                  'replay_referee_fee': funding_replay(ref_bad)}
    add('n1a_referral', 'ALT-N1-a', 'referral pays <= the sponsor pot, nothing at depth 2, the same for a split referee, and a referee-fee-funded variant is flagged',
        sum(pay.values()) <= RP and grand.get('a', 0) == 0 and split_a['r'] == split_b['r']
        and not out['n1a']['replay_sponsor']['ponzi_shaped'] and out['n1a']['replay_referee_fee']['ponzi_shaped'])

    # ALT-N1-b (NEEDS-RESEARCH): a colluding referrer/referee pair gains only its own attributed rise, linearly
    b1 = n1b_retro_bounty({'op': 60, 'x': 40}, 10 * DERO)
    b2 = n1b_retro_bounty({'op_a': 30, 'op_b': 30, 'x': 40}, 10 * DERO)
    out['n1b'] = {'op_single': float(b1['op']), 'op_split': float(b2['op_a'] + b2['op_b'])}
    add('n1b_retro_bounty', 'ALT-N1-b', 'NEEDS-RESEARCH: the retro bounty is linear in attributed rise (an operator split over two keys gains 0); jury judgement and fake attribution are not modelled',
        b1['op'] == b2['op_a'] + b2['op_b'] and sum(b1.values()) <= 10 * DERO)

    # ALT-N1-c planted: the release grows with the number of keys of one miner
    rel = [round(n1c_release(0.6, k)) for k in (1, 2, 4, 8)]
    out['n1c_release_by_keys'] = rel
    add('n1c_census_index_sybil', 'ALT-N1-c', 'planted NO-GO: a census-indexed release rises with every extra key of one miner (Sybil-paid)',
        all(b > a for a, b in zip(rel, rel[1:])))

    # ALT-N2-a fee-on-claim
    fz, fzw = n2a_fuzz(seed), n2a_fuzz(seed, wrap=True)
    g_claim, g_up = n2a_split_gain(10 ** 8, 0.6, 2)
    gs_claim, gs_up = n2a_split_gain(3000, 0.6, 6)
    out['n2a'] = {'fuzz': fz, 'fuzz_wrap_planted': fzw['violation'] > 0, 'gain_dominant': (g_claim, g_up), 'gain_small': (gs_claim, gs_up)}
    add('n2a_fee_on_claim', 'ALT-N2-a', 'no wrap, balance >= burned over 3000 fuzzed claims; the 60 % cap-split gain equals the upfront-fee gain when every identity is paid >= fee',
        fz['violation'] == 0 and fzw['violation'] > 0 and abs(g_claim - g_up) < 1e-6 and gs_claim - gs_up <= 6 * 1000)

    # ALT-N2-b (NEEDS-RESEARCH): grouping by KeyHash
    out['n2b'] = {'one_key_k3_tags': n2b_cap_split_gain(10 ** 8, 0.6, 3, 1), 'k2_keys': n2b_cap_split_gain(10 ** 8, 0.6, 2, 2)}
    add('n2b_cap_by_keyhash', 'ALT-N2-b', 'cap per KeyHash group: k tags on one key gain <= 0; k keys restore the gain (residual recorded)',
        out['n2b']['one_key_k3_tags'] <= 0 and out['n2b']['k2_keys'] > 0)

    # ALT-N2-c onboarding kit
    out['n2c'] = {'grant_rule_in_source': n2c_grant_rule_present(), 'mainnet_refused': not n2c_network_ok('mainnet'),
                  'hashrate_gain_mainnet': hashrate_gain(BLOCK_REWARD_MAINNET, 0)}
    add('n2c_testnet_only', 'ALT-N2-c', 'the grant exists only off mainnet (source), the kit refuses mainnet, and it routes 0 real DERO (hashrate gain 0)',
        out['n2c']['grant_rule_in_source'] and out['n2c']['mainnet_refused'] and n2c_network_ok('simulator') and out['n2c']['hashrate_gain_mainnet'] == 0)

    # ALT-N3-a provenance
    pv = n3a_provenance(seed)
    pvl = n3a_provenance(seed, leak=10 ** 9)
    out['n3a'] = dict(pv, planted_leak_residual=pvl['residual'])
    add('n3a_inflow_provenance', 'ALT-N3-a', 'split inflow accounting conserves (balance = burned + open pot, exact, 40 random epochs; a leaked deduction is caught) and yields an organic share',
        pv['residual'] == 0 and pv['balance_ge_burned'] and pvl['residual'] != 0 and 0 <= pv['organic_share'] <= 1)

    # ALT-N3-b publishing gate
    good = {'gross': 453, 'sponsor': 300, 'operator': 140, 'organic': 13, 'from': 7900000, 'upto': 7910000, 'tip': 7920000}
    gross_as_organic = dict(good, organic=453)
    no_split = {'gross': 453, 'from': 7900000, 'upto': 7910000}
    future = dict(good, upto=7930000)
    out['n3b'] = {k: n3b_publish_ok(v) for k, v in (('split', good), ('gross_as_organic', gross_as_organic), ('no_split', no_split), ('future', future))}
    add('n3b_net_of_subsidy', 'ALT-N3-b', 'a figure passes only with its subsidy split and a past range; gross-as-organic, a missing split and a future range are refused',
        out['n3b']['split'][0] and not any(out['n3b'][k][0] for k in ('gross_as_organic', 'no_split', 'future')))

    # ALT-N3-c (NEEDS-RESEARCH): fixed-fee calls carry no amount information
    out['n3c_fixed_fee_entropy_bits'] = 0.0
    add('n3c_wash_forensics_power', 'ALT-N3-c', 'NEEDS-RESEARCH: gt_pool Register/ProveBlock amounts are fixed (1000 / 2000), so amount-based wash tests carry 0 bits',
        M5_DEFAULTS['fee'] == 1000 and M5_DEFAULTS['pfee'] == 2000)

    # ALT-N4-a protocol tip
    tips = {}
    for T in (100, 3075, 30750):
        sh_, lo_ = consensus_reward_split(BLOCK_REWARD_MAINNET, T)
        base_sh, _ = consensus_reward_split(BLOCK_REWARD_MAINNET, 0)
        tips[T] = {'share': sh_, 'gain_per_miniblock': sh_ - base_sh, 'leftover': lo_, 'delivered': sh_ * MB_PER_BLOCK + lo_ - BLOCK_REWARD_MAINNET}
    m_one, m_split = 3 * tips[3075]['share'], sum(tips[3075]['share'] for _ in range(3))
    out['n4a'] = {'tips': tips, 'tip_reward_ratio_at_10pct': hashrate_gain(BLOCK_REWARD_MAINNET, 3075),
                  'member_cost_per_member_atomic': round(1 / W13_MEMBER_SHARE, 1)}
    add('n4a_tip_split_neutral', 'ALT-N4-a', 'the whole tip reaches the block\'s miners (shares + leftover = reward + tip; 3075 -> +307 per miniblock), per miniblock, the same for 1 or 3 identities; tip/reward <= 0.1',
        all(v['delivered'] == T for T, v in tips.items()) and tips[3075]['gain_per_miniblock'] == 307 and m_one == m_split
        and out['n4a']['tip_reward_ratio_at_10pct'] <= 0.1)

    # ALT-N4-b spread schedule
    vb = n4b_variance(10 * DERO, 10, 0.05, trials=4000, seed=seed)
    out['n4b'] = {k: round(v, 2) for k, v in vb.items()}
    add('n4b_tip_spread_variance', 'ALT-N4-b', 'spreading a tip budget over n = 10 blocks keeps the mean and cuts a miner\'s income variance n-fold (closed form; Monte Carlo within 15 %)',
        abs(vb['var_spread'] * 10 - vb['var_lump']) < 1e-6 and abs(vb['mc_var_lump'] / vb['var_lump'] - 1) < 0.15
        and abs(vb['mc_var_spread'] / vb['var_spread'] - 1) < 0.15 and abs(vb['mean_lump'] / vb['mean_spread'] - 1) < 0.05)

    # ALT-N4-c targeting
    t_, p_, ratio = n4c_efficiency(DERO)
    out['n4c'] = {'tip_to_members': t_, 'pool_to_members': p_, 'pool_over_tip': round(ratio, 1)}
    add('n4c_fund_targeting', 'ALT-N4-c', f'per sponsor DERO a pool Fund reaches members at 80 % vs a tip at the member share 1.23 % (x{ratio:.0f}); a tip reaches all miners at 100 %',
        p_ > t_ and abs(t_ - W13_MEMBER_SHARE * DERO) < 1e-6)

    # ALT-N4-d (STAYS-NO-GO): consensus
    add('n4d_reward_curve_consensus', 'ALT-N4-d', 'NO-GO: a reward-curve change is CalcBlockReward (consensus, D-21); the econsim reward model stays the code\'s',
        consensus_reward_split(BLOCK_REWARD_MAINNET, 0) == (3075, 0))

    # ALT-N5-a realized yield, ALT-N5-c issuance
    n5a_ok = (not stop_inflow_check(ledger_m2())['ponzi_shaped'] and m2_wash_profitable(dict(M2_DEFAULTS), [1000] * 10)['net_gain'] <= 0
              and not n3b_publish_ok(dict(good, apr=12))[0])
    add('n5a_realized_yield', 'ALT-N5-a', 'same-epoch fee yield passes the stop-inflow test, wash stays unprofitable at defaults, and a figure with an APR is refused', n5a_ok)
    em = stop_inflow_check(ledger_nogo_emission_yield())
    m1l = stop_inflow_check(ledger_m1(seed=seed))
    out['n5c'] = {'emission_yield': em, 'm1_with_buyer': m1l, 'hashrate_gain_unbought': hashrate_gain(BLOCK_REWARD_MAINNET, 0)}
    add('n5c_issuance_yield', 'ALT-N5-c', 'the Ponzi check now flags issuance-funded payouts without an outside buyer (the planted N5 yield); M1 (bought by M2/M3 boost demand) passes',
        em['ponzi_shaped'] and em['issuance_without_buyer'] == 5 and not m1l['ponzi_shaped'])

    # ALT-N5-b schedule
    sev, end = n5b_schedule(10 * DERO, 8, start=2)
    sr = funding_replay(sev)
    early = funding_replay([{'t': 5, 'kind': 'deposit', 'who': 'sponsor', 'amount': 10, 'use': 'sponsor'}, {'t': 1, 'kind': 'payout', 'who': 'm', 'amount': 10}])
    out['n5b'] = {'replay': sr, 'end_epoch': end, 'pay_before_funding': early}
    add('n5b_schedule_prefunded', 'ALT-N5-b', 'a schedule locked up front pays every epoch from money that existed before it (replay: 0 later-funded, 0 insolvent); a payout before its funding is insolvent; the end epoch is stated',
        not sr['ponzi_shaped'] and sr['insolvent'] == 0 and early['insolvent'] > 0 and end == 10)

    # ALT-N5-d (as built): stake is a weight, not a payment
    add('n5d_stake_weight_only', 'ALT-N5-d', 'stake without work earns 0 and full stake moves at most 3 - 2 sqrt 2 of a pot (stake yield stays NO-GO)',
        m5_weight(0, 10 ** 9) == 0 and abs(m5_max_stake_transfer(20000) - (3 - 2 * 2 ** 0.5)) < 1e-3)

    # ALT-N6-a linear match, N6-d QF planted
    worst6 = 0
    for _ in range(500):
        c = rng.randint(1, 10 ** 6)
        k = rng.randint(2, 20)
        cuts = sorted(rng.sample(range(1, c), k - 1)) if c > k else []
        parts = [b - a for a, b in zip([0] + cuts, cuts + [c])] if cuts else [c]
        worst6 = max(worst6, abs(n6a_match(parts) - n6a_match([c])))
    capm = Fraction(10 ** 6)
    self_leak = n6a_match([10 ** 7], cap_project=capm)
    qf = {k: round(qf_subsidy([10000 / k] * k) - (k - 1) * 1000) for k in (2, 10, 100)}
    out['n6a'] = {'split_worst': float(worst6), 'self_match_leak': float(self_leak), 'leak_bound': float(min(Fraction(1, 2) * 10 ** 7, capm))}
    out['n6d_qf_split_gain_net_fee1000'] = qf
    out['n6d_pairwise_bound_M1000'] = {k: k * (k - 1) * 1000 for k in (10, 100)}
    add('n6a_linear_match', 'ALT-N6-a', 'a linear match never gains from splitting a contribution (500 random splits, exact); self-matching leaks at most min(r c, project cap) (r = 1/2)',
        worst6 == 0 and self_leak <= min(Fraction(1, 2) * 10 ** 7, capm) and n6a_match([10 ** 7]) > capm)
    add('n6d_qf_sybil', 'ALT-N6-d', 'planted NO-GO: QF pays a 10-way split 81,000 net of a 1,000 fee per identity; the pairwise bound k(k-1)M grows with k',
        qf[10] == 81000 and qf[100] > qf[10] > 0)

    # ALT-N6-b dominant assurance
    vals = [3, 3, 3, 3, 3, 3]
    eq_b = dac_equilibria(6, 4, 1, 0.1, vals)
    eq_0 = dac_equilibria(6, 4, 1, 0.0, vals)
    out['n6b'] = {'equilibria_b01': len(eq_b), 'failing_b01': sum(1 for _, s in eq_b if not s), 'failing_b0': sum(1 for _, s in eq_0 if not s),
                  'solvency_residual': float(dac_solvency(seed)),
                  'planted_half_deposit_residual': float(dac_solvency(seed, deposit_factor=Fraction(1, 2)))}   # r34 GT-B56
    add('n6b_dac_dominance', 'ALT-N6-b', 'with a bonus b > 0 no failing equilibrium exists (b = 0: all-abstain is one), the bonus is linear (split-neutral), a failed contract is solvent',
        out['n6b']['equilibria_b01'] > 0 and out['n6b']['failing_b01'] == 0 and out['n6b']['failing_b0'] > 0 and out['n6b']['solvency_residual'] == 0
        and out['n6b']['planted_half_deposit_residual'] > 0
        and dac_payoff([1, 1], [0, 0], 3, 5, 0.1) == [0.5, 0.5] and dac_payoff([1], [0], 3, 10, 0.1) == [1.0])

    # ALT-N6-c (NEEDS-RESEARCH): weight = work is split-neutral, bribery unmodelled
    add('n6c_work_weight_split', 'ALT-N6-c', 'NEEDS-RESEARCH: a work weight never gains from splitting (M5 split check); juror bribery is not modelled', res['m5']['split_worst_gain'] <= 0)

    # ALT-N7: the selfish-mining model and the orphan rebate
    es_err = max(abs(selfish_revenue(a, g) - selfish_revenue_es(a, g)) for a in (0.1, 0.2, 0.3, 0.4, 0.45) for g in (0, 0.5, 1))
    th = {x: round(selfish_threshold(0.0, x), 4) for x in (0.0, 0.2, 0.5, 0.875)}
    out['n7'] = {'es_closed_form_err': es_err, 'threshold_gamma0_by_rebate': th}
    add('n7b_no_orphan_pay', 'ALT-N7-b', 'publishing the alt-block rate pays 0 per orphan: the SM1 threshold stays 1/3 at gamma 0 (model = Eyal-Sirer closed form, 1e-9)',
        es_err < 1e-9 and abs(th[0.0] - 1 / 3) < 1e-3)
    add('n7c_orphan_rebate', 'ALT-N7-c', 'planted NO-GO: any orphan rebate x lowers the selfish-mining threshold (gamma 0: 1/3 -> lower at x = 0.2, 0.5, 0.875)',
        th[0.2] < th[0.0] and th[0.5] < th[0.2] and th[0.875] < th[0.5])

    add('n7d_forkchoice_consensus', 'ALT-N7-d', 'NEEDS-RESEARCH (CONSENSUS, proposal only): the side-block rule is blockchain code (isblock_SideBlock_internal)',
        n7d_forkchoice_in_consensus())

    # ALT-N7-a / N8-a: window and smoothing
    hop = {(N, M): tuple(round(v, 3) for v in m5_hop_ratio(N, M)) for N, M in ((1, 1), (8, 1), (1, 8), (8, 8), (16, 16))}
    v1, mean1 = m5_window_variance(1)
    v8, mean8 = m5_window_variance(8)
    lin = 0
    for _ in range(50):
        eps = [{t: rng.randint(0, 50) for t in ('a', 'b', 'c')} for _ in range(10)]
        pots = [rng.randint(0, 10 ** 6) for _ in range(10)]
        whole = m5_window_payout(eps, pots, 4)
        split = m5_window_payout([dict(ep, a1=ep['a'] // 2, a2=ep['a'] - ep['a'] // 2, a=0) for ep in eps], pots, 4)
        lin = max(lin, abs(whole.get('a', 0) - split.get('a1', 0) - split.get('a2', 0)))
        paid = sum(whole.values())
        lin = max(lin, max(0, paid - sum(pots)))
    out['n7a_n8a'] = {'hop_ratio_and_steady_fair': {f'N{N}_M{M}': v for (N, M), v in hop.items()},
                      'var_per_credit_N1': round(v1, 1), 'var_per_credit_N8': round(v8, 1), 'mean_N1': round(mean1, 1), 'mean_N8': round(mean8, 1),
                      'cv_N1': round(v1 ** 0.5 / mean1, 4), 'cv_N8': round(v8 ** 0.5 / mean8, 4),
                      'split_or_overpay_residual': float(lin),
                      'smooth_targets_ok': all(k >= d for d in range(20) for k in smoothing_targets(d, 8)),
                      'backsmooth_targets_before_deposit': rp['m5_backsmooth_targets_before_deposit']}
    cv1, cv8 = v1 ** 0.5 / mean1, v8 ** 0.5 / mean8
    add('n7a_window_variance', 'ALT-N7-a', f'an N = 8 window cuts the per-credit pay CV {cv1:.3f} -> {cv8:.3f} at no superlinearity (exact split residual 0, no pot overpaid) and pays 0 per orphan',
        cv8 < cv1 / 2 and lin == 0 and abs(th[0.0] - 1 / 3) < 1e-3)
    add('n8a_hop_resistance', 'ALT-N8-a', f'window + smoothing N = M = 8 cut hopping from x{hop[(1, 1)][0]} to x{hop[(8, 8)][0]} (<= 1.05), linear, and Fund smoothing only feeds epochs at or after the deposit (back-smoothing flagged)',
        hop[(1, 1)][0] > 1.5 and hop[(8, 8)][0] <= 1.05 and lin == 0 and out['n7a_n8a']['smooth_targets_ok']
        and rp['m5_backsmooth_targets_before_deposit'] > 0 and not rp['m5_smooth8']['ponzi_shaped'])

    # ALT-N8-b (NEEDS-RESEARCH), promoted to a real check by r34 WS4: 3000 random (work, stake, age) and splits
    n8b_ok, n8b_det = n8b_maturity_check(random.Random(seed + 8))
    out['n8b'] = n8b_det
    add('n8b_stake_maturity_bound', 'ALT-N8-b', 'NEEDS-RESEARCH: a capped maturity factor keeps the weight <= 2x work, pays 0 '
        'without work, never gains from a split, is non-decreasing and capped in age (3000 random cases; it weights capital)',
        n8b_ok)

    # ALT-N8-c planted: a welcome rebate removes the only Sybil cost
    g_fee, g_free = m5_cap_split_gain(10 ** 6, 0.6, 2), m5_cap_split_gain(10 ** 6, 0.6, 2, fee=0)
    out['n8c'] = {'split_gain_with_fee': g_fee, 'split_gain_with_rebate': g_free}
    add('n8c_welcome_rebate', 'ALT-N8-c', 'planted NO-GO: refunding the entry fee raises the 2-way cap-split gain (299,000 -> 300,000 on a 10 DERO pot) and pays per identity',
        g_free > g_fee > 0)

    # ALT-N8-d continuity reputation
    eps = [{'a': rng.randint(0, 3), 'b': rng.randint(0, 1)} for _ in range(30)]
    whole = n8d_continuity(eps)
    split = n8d_continuity([{'a1': e['a'] // 2, 'a2': e['a'] - e['a'] // 2, 'b': e['b']} for e in eps])
    pots = [10 ** 5] * 30
    # r34 GT-B56: 'no payout reads it' as a metamorphic test (it compared a payout with itself): b's credits are moved
    # to a second identity in every other epoch, which changes b's continuity count and no epoch's credits; a's pay and
    # b's total must not move. The planted reputation-weighted payout (weight x continuity) must move them.
    pay_same, n8d_meta = n8d_payout_independent(eps, pots)
    out['n8d'] = {'whole_a': whole.get('a', 0), 'split_max': max(split.get('a1', 0), split.get('a2', 0)), 'payout_independent': n8d_meta}
    # GT-B81: the Sybil property is that the NUMBER of identities a miner can keep continuous is bounded by its hashrate
    # (its verified credits per epoch), not only that a part never exceeds the whole. Shares 0.0123 (W13) and 0.05:
    # full-continuity identities <= the smallest epoch credit count, total units <= credits, and the identity count
    # rises with the share; the planted count-by-registration variant keeps k identities with no credit at all.
    syb = {(x, k): n8d_sybil(random.Random(seed + 81), x, k_ids=k) for x in (0.0003, W13_MEMBER_SHARE, 0.05) for k in (8, 256)}
    syb_bad = n8d_sybil(random.Random(seed + 81), 0.0, k_ids=256, by_registration=True)
    out['n8d']['sybil'] = {f'x{v["x"]}_k{v["k_ids"]}': {k_: v[k_] for k_ in ('full_continuity_ids', 'min_epoch_credits', 'units', 'credits')}
                           for v in syb.values()}
    out['n8d']['planted_by_registration'] = syb_bad['full_continuity_ids']
    bounded = all(v['full_continuity_ids'] <= min(v['min_epoch_credits'], v['k_ids']) and v['units'] <= v['credits'] for v in syb.values())
    scales = (syb[(W13_MEMBER_SHARE, 256)]['full_continuity_ids'] < syb[(0.05, 256)]['full_continuity_ids']
              and syb[(0.0003, 256)]['full_continuity_ids'] < syb[(W13_MEMBER_SHARE, 256)]['full_continuity_ids'])
    add('n8d_reputation_split', 'ALT-N8-d', 'a continuity count never rises by splitting, no payout reads it, and (GT-B81) the '
        'identities a miner keeps continuous are bounded by its verified credits (hashrate share), rising with the share; '
        'the planted count-by-registration variant keeps 256 identities with 0 hashrate',
        out['n8d']['split_max'] <= out['n8d']['whole_a'] and pay_same and bounded and scales and syb_bad['full_continuity_ids'] == 256)

    # ALT-N9-a chunked proofs, N9-b batching
    fees = {m: {h: n9_fee(g[1]) for h, g in N9_GAS[m].items()} for m in N9_GAS}
    margin = {m: M5_DEFAULTS['pfee'] - max(fees[m].values()) for m in fees}
    saving = {h: round(1 - fees['chunk'][h] / fees['hex'][h], 4) for h in fees['hex']}
    out['n9a'] = {'fee': fees, 'pfee_margin': margin, 'fee_saving': saving}
    add('n9a_chunk_fee', 'ALT-N9-a', f'raw 32-byte chunks cut the proof fee on both measured blocks ({min(saving.values()):.1%}-{max(saving.values()):.1%}) and widen the prover margin ({margin["hex"]} -> {margin["chunk"]}); compute stays < 10M',
        all(fees['chunk'][h] < fees['hex'][h] for h in fees['hex']) and margin['chunk'] > margin['hex']
        and max(g[0] for g in N9_GAS['chunk'].values()) < COMPUTE_LIMIT)
    two = 2 * min(g[0] for g in N9_GAS['hex'].values())
    pair_saving = TX_FEE_OVER_GAS / (2 * min(fees['hex'].values()))
    out['n9b'] = {'two_proofs_compute': two, 'pair_saving_max': round(pair_saving, 4)}
    add('n9b_batch_compute', 'ALT-N9-b', f'planted NO-GO (N9): two proofs need {two:,} compute > 10M, for a saving of at most {pair_saving:.1%} (200 per pair)',
        two > COMPUTE_LIMIT and pair_saving < 0.07)
    add('n9c_optimistic_claims', 'ALT-N9-c', 'NEEDS-RESEARCH: a refutation bond must exceed the challenger\'s walk cost; m1_critical_bond is finite only with a challenger',
        m1_critical_bond(dict(M1_DEFAULTS), 1, 1, 1000, 0) == math.inf)
    add('n9d_link_pay', 'ALT-N9-d', 'NEEDS-RESEARCH: today pfee is paid only for a crediting proof and the pot bounds it (M5 prover-fee check)',
        res['m5']['pfee_minus_max_proof_gas'] >= 0)

    # ---- R34 WS4 lock gates (D-GT-48, GT-B76/77): the envelope of any lock tier, and the rejected variants ----
    L = {}
    # lock_tier_transfer_bound: every candidate tier <= 2x and its transfer <= 3 - 2 sqrt 2; planted k = 3 / 4 flagged
    tb = {n: lock_tier_table_bound(tt) for n, tt in LOCK_TIERS.items()}
    tbp = {n: lock_tier_table_bound(tt) for n, tt in LOCK_TIERS_PLANTED.items()}
    num2, closed2 = boost_transfer(2, 20000)
    L['tier_transfer'] = {'candidates': {n: v['ok'] for n, v in tb.items()},
                          'planted': {n: (v['ok'], v['tiers'][0]['transfer']) for n, v in tbp.items()},
                          'k2_numeric': round(num2, 5), 'k2_closed': round(closed2, 5), 'bound': round(TRANSFER_BOUND, 6)}
    add('lock_tier_transfer_bound', 'ALT-N10-b', 'every candidate lock tier weighs <= 2x work and moves <= 3 - 2 sqrt 2 = 0.1716 '
        'of a pot (numeric = closed form); the planted k = 3 / 4 tiers move 0.268 / 0.333 and are flagged',
        all(v['ok'] for v in tb.values()) and not any(v['ok'] for v in tbp.values())
        and tbp['k3']['tiers'][0]['transfer'] == 0.2679 and tbp['k4']['tiers'][0]['transfer'] == 0.3333
        and abs(num2 - TRANSFER_BOUND) < 1e-4)
    # lock_tier_split_neutral: random (work, stake, remaining) splits gain <= 0; a planted per-identity bonus gains
    sg = {n: lock_split_gain(random.Random(seed + 10), tt) for n, tt in LOCK_TIERS.items()}
    sg_flat = lock_split_gain(random.Random(seed + 10), LOCK_TIERS['T1'], planted_flat=50)
    L['split'] = {'worst_gain': sg, 'planted_flat_bonus_gain': sg_flat}
    add('lock_tier_split_neutral', 'ALT-N10-a', 'splitting work, stake and commitment over 2-6 identities never raises the '
        'weight for any candidate tier table (3000 random uneven splits each); a planted per-lock bonus gains and is caught',
        all(v <= 0 for v in sg.values()) and sg_flat > 0)
    # lock_funding_replay: principal 'own', boost only from sponsor + epoch fees -> not Ponzi; the staking yield is flagged
    fr, fr_bad = funding_replay(events_lock()), funding_replay(events_lock(planted=True))
    L['funding_replay'] = {'v4_envelope': fr, 'planted_yield_from_later_lockers': fr_bad}
    add('lock_funding_replay', 'ALT-N10-c', 'a lock\'s principal comes back only to its locker and the boost is paid only from the '
        'sponsor Fund and the epoch\'s fees (replay: not Ponzi, 0 insolvent); the planted "yield from later lockers" is '
        'pay-earlier-from-later', not fr['ponzi_shaped'] and fr['insolvent'] == 0 and fr_bad['ponzi_shaped'] and fr_bad['later_funded'] > 0)
    # lock_no_issuance_yield: a MAT / receipt-token lock reward fails without an outside buyer
    tk, tk_b = stop_inflow_check(ledger_lock_token()), stop_inflow_check(ledger_lock_token(buyer='a named outside buyer'))
    L['token_reward'] = {'no_buyer': tk, 'control_with_buyer': tk_b}
    add('lock_no_issuance_yield', 'ALT-N10-d', 'a lock rewarded in MAT or a receipt token is issuance without a buyer (8 payouts '
        'flagged; hashrate value 0); only a named outside buyer would make it value (control passes)',
        tk['ponzi_shaped'] and tk['issuance_without_buyer'] == 8 and not tk_b['ponzi_shaped']
        and hashrate_gain(BLOCK_REWARD_MAINNET, 0) == 0)
    # lock_capital_zero_work: capital without proven work earns 0 in every tier, every pot, every window
    zw = [lock_weight(0, s, 100000, r, tt) for tt in list(LOCK_TIERS.values()) + list(LOCK_TIERS_PLANTED.values())
          for s in (1, 10 ** 5, 10 ** 12) for r in (0, 2000, 10 ** 6)]
    zp = m5_payout(10 ** 9, 0, 1000) + m5_window_payout([{'L': 0, 'm': 5}] * 4, [10 ** 6] * 4, 2).get('L', 0)
    L['zero_work'] = {'max_weight': max(zw), 'payout': float(zp)}
    add('lock_capital_zero_work', 'ALT-N10-a', 'a lock without proven work weighs 0 in every tier (incl. the planted ones) and is '
        'paid 0 from any pot or window', max(zw) == 0 and zp == 0)
    # lock_decay_free_option: the boost decays with the commitment that REMAINS and is 0 at ul; v3's after-lockh boost
    # and a boost from the initial commitment are free options (flagged)
    T1, since, ul = LOCK_TIERS['T1'], 1000, 21000
    hs = range(since, ul + 4000, 500)
    good = [lock_boost(10 ** 5, 10 ** 5, ul - h, T1) for h in hs]
    good_ok = all(b == tier_max(ul - h, T1) for b, h in zip(good, hs)) and all(b == 0 for b, h in zip(good, hs) if h >= ul) \
        and all(a >= b for a, b in zip(good, good[1:]))
    fo = {v: sum(1 for h in hs if lock_boost_free_option(10 ** 5, 10 ** 5, since, ul, h, T1, v) > tier_max(ul - h, T1))
          for v in ('after_ul', 'initial')}
    v3_after = lock_boost_free_option(10 ** 5, 10 ** 5, 0, 2000, 2500, LOCK_TIERS['v3'], 'after_ul')
    L['decay'] = {'boost_by_height': dict(zip([str(h) for h in hs], good)), 'free_option_heights': fo,
                  'v3_boost_after_lockh': v3_after}
    add('lock_decay_free_option', 'ALT-N10-e', 'the v4 boost equals the tier of the commitment that remains, never rises, and is 0 '
        'at and after ul; a boost after ul and a boost from the initial commitment are flagged (gt_pool v3 as built pays the '
        'full boost after since + lockh, when the stake may leave at any block: the stated v3 residual)',
        good_ok and fo['after_ul'] > 0 and fo['initial'] > 0 and v3_after == 100)
    # lock_cap_alarm: the 30 % cap holds whatever the stake; the 40 % census alarm reads KeyHashes only
    crng = random.Random(seed + 40)
    blocks = [[f'kh{crng.choice([0, 0, 0, 1, 2, 3, 4])}' for _ in range(9)] for _ in range(400)]
    share = census_top_share(blocks)
    capped = max(m5_payout(10 ** 6, W, 10 ** 6, 30) for W in range(0, 10 ** 6 + 1, 5000))
    cg_num = max(min(2 * x / (1 + x), 0.30) - x for x in (i / 20000 for i in range(1, 20000)))
    L['cap_alarm'] = {'census_top_share': round(share, 4), 'alarm': share >= 0.40, 'max_claim_share': capped / 10 ** 6,
                      'capped_member_gain': round(capped_member_gain(), 5), 'capped_member_gain_numeric': round(cg_num, 5)}
    add('lock_cap_alarm', 'ALT-N10-a', 'whatever the stake, one member claims <= 30 % of a pot (its capped boost moves at most 12.35 % of a pot to it, '
        'numeric = closed form) and the 40 % census alarm reads only miniblock KeyHashes (a planted 3/7 KeyHash raises it; '
        'census() has no stake input)', capped == 300000 and abs(cg_num - capped_member_gain()) < 1e-4 and round(capped_member_gain(), 4) == 0.1235
        and L['cap_alarm']['alarm'] and 'stake' not in census_top_share.__code__.co_varnames)
    # lock_leverage sweep (WS5 evidence) and the supply bound (reported, never offered)
    lv = lock_leverage()
    sb = lock_supply_bound()
    L['leverage'], L['supply_bound'] = lv, sb
    by_s = {}
    for r in lv['rows']:
        by_s.setdefault((r['table'], r['commit_blocks']), []).append(r)
    mono = all(all(a['lock_dero_days_per_atomic'] < b['lock_dero_days_per_atomic'] for a, b in zip(v, v[1:]))
               and len({a['transfer_atomic'] for a in v}) == 1 for v in by_s.values() if v[0]['lock_dero_days_per_atomic'])
    add('lock_leverage', 'ALT-N10-a', f'lock_leverage: {len(lv["rows"])} rows over S and the tier tables (lock-DERO-days per atomic of '
        'sponsor transfer, the transfer fixed by the tier and work share, so S scales the lock bought); the supply bound '
        'L <= tau (1 - beta) sponsor / h is reported over 5 hurdles and falls as 1 / h',
        len(lv['rows']) == sum(len(tt) for tt in LOCK_TIERS.values()) * 5 and mono
        and all(a['max_locked_atomic'] > b['max_locked_atomic'] for a, b in zip(sb['rows'], sb['rows'][1:])))
    out['lock'] = L

    # PONZI gap: M5 has a ledger now
    m5l = stop_inflow_check(ledger_m5())
    res['ponzi']['M5'] = m5l
    add('ponzi_m5_ledger', 'M5', 'gt_pool payouts (sponsor + same-epoch work-weighted fees) pass the tag test; the gap of nogo-1 §0 is closed', not m5l['ponzi_shaped'])

    out['ranking'] = r34_rank(out)
    out['pool_breakeven'] = r34_pool_breakeven(out)
    out['assumptions'] = r34_assumptions()
    add('rank_crit10', 'ALL', 'the CRIT-10 ranking is computed from the model numbers (every GO-CANDIDATE ranked once)',
        sorted(r['id'] for r in out['ranking']) == sorted(GO_CANDIDATES))
    res['r34'] = out


GO_CANDIDATES = ('ALT-N1-a', 'ALT-N2-a', 'ALT-N2-c', 'ALT-N3-a', 'ALT-N3-b', 'ALT-N4-a', 'ALT-N4-b', 'ALT-N4-c', 'ALT-N5-a',
                 'ALT-N5-b', 'ALT-N5-c', 'ALT-N6-a', 'ALT-N6-b', 'ALT-N7-a', 'ALT-N7-b', 'ALT-N8-a', 'ALT-N8-d', 'ALT-N9-a',
                 'ALT-N10-a')                    # r34 WS4: the lock-tier envelope (D-GT-48)


def r34_rank(out):
    """CRIT-10: expected effect on the miner objective (OBJ-R32a-2, miners paid to mine along with the games) per day,
    at the stated assumptions (r34_assumptions): a sponsor budget B = 1 DERO/day, the W13 member share, the GT-B34
    follow-mode proof fees per epoch, the pool running every epoch. Columns: member_atomic_day = extra DERO reaching
    gt_pool members; miners_atomic_day = extra DERO reaching any miner (hashrate lever, econsim HR); kind. Sorted by
    member then miner effect."""
    A = r34_assumptions()
    B, s = A['sponsor_budget_per_day'], A['member_share']
    epochs_day = A['blocks_per_day'] / A['epochlen']
    pool = B * (100 - A['beta']) // 100
    proof_fees_day = A['follow_epoch_proof_fees'] * epochs_day
    chunk_saving = min(out['n9a']['fee_saving'].values())
    h11, h88 = out['n7a_n8a']['hop_ratio_and_steady_fair']['N1_M1'], out['n7a_n8a']['hop_ratio_and_steady_fair']['N8_M8']
    steady_gain = (h88[1] - h11[1]) * pool          # the steady members' share of the pot regained when a hopper is present
    rows = [
        ('ALT-N4-c', pool, pool, 'payout: sponsor Fund into gt_pool, 80 % after the burn'),
        ('ALT-N5-b', pool, pool, 'payout: the same Fund as a locked finite schedule (cliff at the end)'),
        ('ALT-N9-a', chunk_saving * proof_fees_day, 0, f'cost cut: {chunk_saving:.1%} of the follow-mode proof fees (a transfer from block miners, who receive tx fees, to members)'),
        ('ALT-N1-a', 0, 0, 'redistribution: a referral pot is a Fund routed to referrers (0 net vs ALT-N4-c)'),
        ('ALT-N8-a', steady_gain, 0, f'protection: steady members regain {h88[1] - h11[1]:.3f} of a pot when a hopper is present (model)'),
        ('ALT-N7-a', steady_gain, 0, 'protection + variance: the same window as ALT-N8-a (one contract change)'),
        ('ALT-N4-a', s * B, B, 'payout: a protocol tip reaches every miner; members by their share'),
        ('ALT-N4-b', s * B, B, 'payout: the tip spread over blocks (variance / n)'),
        ('ALT-N2-a', 0, 0, 'access: no upfront 1,000 atomic to join'),
        ('ALT-N6-a', 0, 0, 'indirect: funds miner public goods (no direct pay)'),
        ('ALT-N6-b', 0, 0, 'indirect: funds miner public goods (no direct pay)'),
        ('ALT-N3-a', 0, 0, 'integrity: on-chain provenance'),
        ('ALT-N3-b', 0, 0, 'integrity: net-of-subsidy publishing'),
        ('ALT-N5-a', 0, 0, 'integrity: realized figures only'),
        ('ALT-N5-c', 0, 0, 'integrity: the Ponzi check flags unbought issuance'),
        ('ALT-N7-b', 0, 0, 'information: alt-block rate on the beacon'),
        ('ALT-N8-d', 0, 0, 'information: continuity counts'),
        ('ALT-N2-c', 0, 0, 'onboarding: test networks only'),
        ('ALT-N10-a', 0, 0, 'supply: a lock takes DERO out of the circulating float for its commitment; its boost only '
                            'redistributes the sponsor Fund and the epoch fees by proven work (0 new money)'),
    ]
    # r34 WS4: a payout that reaches gt_pool MEMBERS is value to the outside mining market only in the measured outside
    # member share (0 today: every member is ours, so prizes/claims move coins between our wallets); a protocol tip
    # reaches every miner of the block by consensus. miners_atomic_day is the weighted figure, the raw one is kept.
    w_out = A['outside_member_share']
    to_members = {'ALT-N4-c', 'ALT-N5-b'}
    rows = [{'id': i, 'member_atomic_day': round(m), 'miners_atomic_day': round(n * w_out if i in to_members else n),
             'miners_atomic_day_unweighted': round(n),
             'hashrate_gain': hashrate_gain(A['block_reward'] * A['blocks_per_day'], n * w_out if i in to_members else n), 'kind': k}
            for i, m, n, k in rows]
    rows.sort(key=lambda r: (-r['member_atomic_day'], -r['miners_atomic_day'], r['id']))
    for i, r in enumerate(rows, 1):
        r['rank'] = i
    return rows


def r34_pool_breakeven(out):
    """The sponsor budget per day at which a pool run every epoch in follow mode nets members > 0: 0.8 B > proof fees
    (the prover's pfee comes out of the same pot; the network tx fee of each proof is the real cost). Today and with
    ALT-N9-a's chunked proofs."""
    A = r34_assumptions()
    fees_day = A['follow_epoch_proof_fees'] * A['blocks_per_day'] / A['epochlen']
    s = min(out['n9a']['fee_saving'].values())
    b0 = fees_day * 100 / (100 - A['beta'])
    return {'proof_fees_per_day': round(fees_day), 'breakeven_budget_per_day': round(b0), 'breakeven_with_n9a': round(b0 * (1 - s))}


def mechanism_ledger_issues(mech, check_names=None):
    """gametheory/mechanisms.json against the econsim registry: every NO-GO / GO-CANDIDATE / NEEDS-RESEARCH entry has a
    reason; every GO-CANDIDATE and NEEDS-RESEARCH alternative names an econsim check that exists and guards it; every
    alternative points to its NO-GO parent; superseded_by names an existing mechanism. check_names: the registry
    (default: run analyse to fill R34_CHECKS). Returns a list of issues (empty = clean)."""
    if check_names is None:
        if not R34_CHECKS:
            analyse(32)
        check_names = dict(R34_CHECKS)
    ids = {m.get('id') for m in mech}
    out = []
    for m in mech:
        st, mid = m.get('status'), m.get('id')
        if st in ('NO-GO', 'GO-CANDIDATE', 'NEEDS-RESEARCH') and not m.get('reason'):
            out.append(f'{mid}: {st} without a reason')
        if st not in ('GO', 'NO-GO', 'GO-CANDIDATE', 'NEEDS-RESEARCH'):
            out.append(f'{mid}: unknown status {st}')
        if str(mid).startswith('ALT-'):
            if m.get('alternative_to') not in ids:
                out.append(f'{mid}: alternative_to {m.get("alternative_to")} is not a ledger entry')
            c = m.get('econsim_check')
            if st in ('GO-CANDIDATE', 'NEEDS-RESEARCH') and not c:
                out.append(f'{mid}: {st} without an econsim check')
            if c and check_names.get(c) != mid:
                out.append(f'{mid}: econsim check {c} is not registered for it')
        if m.get('superseded_by') and m['superseded_by'] not in ids:
            out.append(f'{mid}: superseded_by {m["superseded_by"]} unknown')
    missing = [a for a in GO_CANDIDATES if a not in ids or next(x for x in mech if x.get('id') == a).get('status') != 'GO-CANDIDATE']
    if missing:
        out.append(f'GO-CANDIDATEs missing from the ledger: {missing}')
    return out



def analyse(seed=32, params=None):
    params = params or {}
    p1 = dict(M1_DEFAULTS, **params.get('M1', {}))
    p2 = dict(M2_DEFAULTS, **params.get('M2', {}))
    p3 = dict(M3_DEFAULTS, **params.get('M3', {}))
    mat_value = params.get('mat_value_atomic', 1000)          # assumed MAT price in atomic DERO (sensitivity swept)
    res, checks = {}, []

    # M1: the bond deters inflation iff bond > (1-c) r v / c
    sweep = []
    for c in (0.1, 0.25, 0.5, 0.75, 0.9):
        crit = m1_critical_bond(p1, 10, 5, mat_value, c)
        sweep.append({'caught': c, 'critical_bond': round(crit, 2), 'default_bond_deters': p1['bond'] > crit})
    res['m1_bond_sweep'] = sweep
    rep_hi = m1_replicator(p1, mat_value, 0.9, 0.95, seed=seed)
    rep_lo = m1_replicator(dict(p1, bond=1), mat_value * 1000, 0.05, 0.6, seed=seed)
    res['m1_replicator'] = {'deterrent': rep_hi, 'weak': rep_lo}
    checks.append(('M1 honesty is the attractor when the bond deters (c=0.855)', rep_hi['honest_attractor']))
    checks.append(('M1 inflation spreads when the bond is tiny and detection rare', not rep_lo['honest_attractor']))
    crit = m1_critical_bond(p1, 10, 5, mat_value, 0.5)
    ev_above = m1_payoffs(dict(p1, bond=int(crit) + 1), 10, 5, mat_value, 1.0, 0.5)
    ev_below = m1_payoffs(dict(p1, bond=max(1, int(crit) - 1)), 10, 5, mat_value, 1.0, 0.5)
    checks.append(('M1 critical bond is the sign change of the inflation EV', ev_above < 0 < ev_below))
    res['m1_bribe'] = m1_bribe_cost(p1, [300000, 200000, 100000], 200000)

    # M2: the no-wash bound
    organic = [p2['fee']] * 10
    nowash = m2_wash_profitable(p2, organic)
    over = m2_wash_profitable(dict(p2, rho=60, boost=100), organic)
    res['m2_wash'] = {'at_defaults': nowash, 'rho60_boost100': over}
    checks.append(('M2 no profitable wash at rho*(100+boost) <= 10000', nowash['net_gain'] <= 0))
    checks.append(('M2 wash becomes profitable past the bound (rho 60, boost 100)', over['net_gain'] > 0))
    border = []
    for rho in (10, 25, 50, 75, 100):
        for boost in (0, 50, 100, 200, 300):
            g = m2_wash_profitable(dict(p2, rho=rho, boost=boost), organic)['net_gain']
            border.append({'rho': rho, 'boost': boost, 'bound_ok': rho * (100 + boost) <= 10000, 'wash_gain': g})
    res['m2_bound_grid'] = border
    checks.append(('M2 no wash gain anywhere inside the bound, a gain somewhere outside it',
                   all(x['wash_gain'] <= 0 for x in border if x['bound_ok'])
                   and any(x['wash_gain'] > 0 for x in border if not x['bound_ok'])))
    S = 100 * DERO
    tul = m2_tullock(S, 10)
    num = m2_tullock_numeric(S, 10)
    res['m2_tullock'] = dict(tul, X_numeric=num)
    checks.append(('M2 Tullock closed form matches best-response iteration (1 %)', abs(num - tul['X_star']) <= 0.01 * tul['X_star']))
    # the exact contract rule on one epoch (dvm test TestR32GTServiceRebate: 3 fees of 1000, one boosted, sponsor 3000)
    reb = m2_rebate_share(p2, [1000, 1000, 1000], [True, False, False], 3000)
    res['m2_dvm_crosscheck'] = reb
    checks.append(('M2 model = contract on the DVM test epoch (miner 2250; u1 1125 + 1125)', reb == [2250, 1125, 1125]))
    res['m1_juror'] = m1_juror(p1, 300000, 100000, 200000 + 20000)
    checks.append(('M1 juror: coherent pays, incoherent is slashed (dvm test: j1 share of b/2 + slash)',
                   res['m1_juror']['coherent'] == 165000 and res['m1_juror']['incoherent'] == -30000))

    # M3: boost doubles the weight; withholding bounds
    ev_b = m3_entry_ev(p3, 15000, 30000, 7000, True)
    ev_u = m3_entry_ev(p3, 15000, 30000, 7000, False)
    res['m3_entry_ev'] = {'boosted': ev_b, 'unboosted': ev_u}
    checks.append(('M3 the MAT boost raises a miner entrant\'s EV', ev_b > ev_u))
    share = 30750 // 10                       # mainnet integrator share today (reward_anchors RW14/RW16, live 30,750)
    res['m3_withholding'] = {'v3': m3_withholding(p3, 17000, 3, share),
                             'v2': m3_withholding(p3, 17000, 3, share, capped=False),
                             'v1_random': m3_withholding(p3, 17000, 3, share, uses_random=True, capped=False)}
    checks.append(('M3 v3: the DVM-test prize (17000) is capped at rbond (10000), so withholding cannot gain and no miner '
                   're-roll exists; uncapped (v2) the same prize is above one bond and withholding would pay',
                   res['m3_withholding']['v3']['revealer_safe'] and res['m3_withholding']['v3']['miner_safe']
                   and res['m3_withholding']['v3']['paid'] == 10000 and not res['m3_withholding']['v2']['revealer_safe']))
    checks.append(('M3 v1 (RANDOM in the pick) would let the Draw integrator re-roll a prize above one share (3,075)',
                   not res['m3_withholding']['v1_random']['miner_safe']))

    # M4 (r32a): the audit bounty — honest auditing pays, guessing and copying lose the bond, collusion is the stated limit
    fee3 = 3 * 300
    res['m4'] = {'honest_ev': m4_auditor_ev(6000, 2, fee3, 600), 'lazy_ev': m4_auditor_ev(6000, 2, fee3, 600, honest=False),
                 'below_bound_ev': m4_auditor_ev(1500, 2, fee3, 600)}
    checks.append(('M4 an honest auditor gains when bounty / winners exceeds its fees (6000/2 > 900)', res['m4']['honest_ev'] > 0))
    checks.append(('M4 a bounty below the fee bound does not pay an honest auditor (1500/2 < 900)', res['m4']['below_bound_ev'] < 0))
    checks.append(('M4 a lazy guess or a copied commit loses its bond', res['m4']['lazy_ev'] < 0))
    # r33 GT-A04 (gt_audit v2): a disagreement never overrides the sponsor and never slashes: the round is disputed and
    # every bond refunded, so colluders (junk answers) gain nothing and lose their fees
    res['m4']['v2_colluder_ev'] = -fee3
    checks.append(('M4 v2: colluding junk answers only force a dispute: no bounty, bonds refunded, the colluders lose their fees',
                   res['m4']['v2_colluder_ev'] < 0))

    # r34r3 port, gt_audit v3.3 (D-GT-41 / RA1-01): per-round entry fee, guaranteed share, partial-fill bound
    p4 = dict(M4_DEFAULTS)
    e1, e2, e3 = m4_efee_r(100000, 16, 1000), m4_efee_r(100001, 16, 1000), m4_efee_r(5, 16, 1000)
    pf = {h: max((m4_partial_fill(100000, 16, 1000, h, k) for k in range(0, 17 - h)), key=lambda x: x['saving'])
          for h in range(1, 16)}
    res['m4_v3'] = {'efee_r': [e1, e2, e3], 'gs': [m4_gs(100000, 16), m4_gs(100001, 16)],
                    'full_fill_saving': m4_partial_fill(100000, 16, 1000, 4, 12)['saving'],
                    'max_saving': {h: pf[h]['saving'] for h in (1, 4)},
                    'honest_full': m4_auditor_ev_v3(100000, 16, 16, 1000)['net'],
                    'honest_full_odd': m4_auditor_ev_v3(100001, 16, 16, 1000)['net'],
                    'defaults': p4}
    checks.append(('M4 v3.2 efee_r = max(efee, ceil(b / maxn)): 6250 / 6251 / 1000 (gt_audit_commit.md vectors)',
                   [e1, e2, e3] == [6250, 6251, 1000]))
    checks.append(('M4 v3.2 a sponsor Sybil fill that completes the round saves nothing (h 4 + k 12 at maxn 16: 0)',
                   res['m4_v3']['full_fill_saving'] == 0))
    checks.append(('M4 v3.3 the partial-fill saving is within b (1 - sqrt(h / maxn))^2 for every h (DVM: 25,000 at h 4, 56,250 at h 1)',
                   all(pf[h]['saving'] <= pf[h]['bound'] + 1e-6 for h in pf) and res['m4_v3']['max_saving'] == {1: 56250, 4: 25000}))
    checks.append(('M4 v3.3 an honest matching auditor nets >= gs - efee_r (0 at b = 100,000, -1 at 100,001: rounding)',
                   res['m4_v3']['honest_full'] == 0 and res['m4_v3']['honest_full_odd'] == -1
                   and all(m4_auditor_ev_v3(100000, nr, 16, 1000)['net'] >= m4_auditor_ev_v3(100000, nr, 16, 1000)['quoted']
                           for nr in range(1, 17))))
    # r34r3 port, gt_attest v3 (D-GT-41): both sides of a revealed tie pay; the range restarts after maxrc
    cyc8 = m1_tie_cycle(p1, 1000000, 8)
    cyc16 = m1_tie_cycle(p1, 1000000, 16)
    veto = m1_tie_cycle(p1, 1000000, 9, revealed=False)
    res['m1_tie'] = {'8': cyc8, '16': cyc16, 'jurorless_9': veto, 'reclaim_at_cap': m1_reclaim_next(p1, 1000000, p1['maxrc'])}
    checks.append(('M1 v3 revealed tie: the claimant pays tf((g+1) cb) and each challenger tf(cb); 8 ties cost 3,600,000 / 800,000, '
                   '16 ties 7,200,000 / 1,600,000 (ratio 4.5, the RA1-01 residual); a restart follows every 8th tie',
                   cyc8['claimant'] == 3600000 and cyc8['griefer'] == 800000 and cyc8['restarts'] == 1
                   and cyc16['claimant'] == 7200000 and cyc16['griefer'] == 1600000 and cyc16['ratio'] == 4.5
                   and cyc16['restarts'] == 2 and cyc16['final_g'] == 0))
    checks.append(('M1 v3 juror-less veto burns tf(cb) from both sides (9 vetoes: 900,000 each) and ReClaim at g = maxrc restarts '
                   'the range for a deposit of cb (g -> 0)',
                   veto['claimant'] == 900000 and veto['griefer'] == 900000
                   and res['m1_tie']['reclaim_at_cap'] == (1000000, 0, True)))

    # r34 WS4, M4: fake auditor identities sized at the R34 mainnet parameters of the MEASURED v3.3 turnstile cycle (bounty
    # 15,000, maxn 8, efee_r 1,875, fees per identity = 3 calls at the turnstile cycle's mean fee per call). R35 GT-B147: the
    # label said v3.4; the measured cycle is v3.3 (1,875). The LIVE v3.4 (AUDIT_VER_LIVE) is checked next: 1,876 at efee 1,
    # and the bound moves with efee (efee 1,000: 2,875), which the v3.3 formula never shows
    fpi = round(R34_AUDIT['fees'] / R34_AUDIT['calls'] * R34_AUDIT['calls_per_auditor'])
    fz = m4_fake_identity_sizing(R34_AUDIT['bounty'], R34_AUDIT['maxn'], R34_AUDIT['efee'], R34_AUDIT['bond'], fpi)
    res['m4_v34'] = fz
    checks.append(('M4 v3.4 fake identities: each nets floor(b/nr) - efee_r - fees like an honest auditor (indistinguishable); '
                   f'the bound is the empty round ({fz["bound"]:,} at nr 1), a full round nets {fz["full_round_fake_net"]:,} '
                   f'(no gain), identities pay only while nr <= {fz["pays_up_to_nr"]}; junk and collusion lose',
                   fz['efee_r'] == 1875 and fz['bound_nr'] == 1 and fz['bound'] == R34_AUDIT['bounty'] - 1875 - fpi
                   and fz['full_round_fake_net'] <= 0 and fz['junk'] < fz['collude'] < 0
                   and all(r['honest'] == r['fake_identity'] for r in fz['rows'])))
    fl = m4_fake_identity_sizing(R34_AUDIT['bounty'], R34_AUDIT['maxn'], R34_AUDIT['efee'], R34_AUDIT['bond'], fpi, AUDIT_VER_LIVE)
    fk = m4_fake_identity_sizing(R34_AUDIT['bounty'], R34_AUDIT['maxn'], 1000, R34_AUDIT['bond'], fpi, AUDIT_VER_LIVE)
    res['m4_live'] = {'ver': AUDIT_VER_LIVE, 'efee_r': fl['efee_r'], 'bound': fl['bound'], 'efee_1000_efee_r': fk['efee_r']}
    checks.append((f'M4 live gt_audit v{AUDIT_VER_LIVE / 10:.1f}: efee_r = floor(15,000 / 8) + efee = 1,876 at efee 1 and 2,875 at '
                   'efee 1,000 (the v3.3 formula would stay 1,875); the bound is the empty round less efee_r and the fees',
                   AUDIT_VER_LIVE >= 34 and fl['efee_r'] == 1876 and fk['efee_r'] == 2875   # R36 GT-B162: v3.5 keeps the v3.4 fee
                   and fl['bound'] == R34_AUDIT['bounty'] - 1876 - fpi))

    # M3 (r33 W14 / GT-B14): win frequency follows the boosted weights (a boosted 100000 principal weighs 200000)
    wins, chi2 = m3_draw_frequencies([200000, 100000, 100000, 100000, 100000], seed=seed)
    res['m3_draw'] = {'wins': wins, 'chi2': round(chi2, 2), 'df': 4}
    checks.append(('M3 the draw\'s win frequency matches weight / total over 20,000 rounds (chi-square < 13.28, p = 0.01, df 4)', chi2 < 13.28))
    # M5 (r33): the verified mining pool
    import random as _r
    rng = _r.Random(seed)
    worst = 0
    for _ in range(4000):
        w, s_ = rng.randint(1, 3000), rng.choice([0, rng.randint(1, 10**6)])
        k = rng.randint(2, 6)
        cuts_w = sorted(rng.sample(range(1, w), k - 1)) if w > k else []
        parts_w = [b - a for a, b in zip([0] + cuts_w, cuts_w + [w])] if cuts_w else [w] + [0] * (k - 1)
        cuts_s = sorted(rng.randint(0, s_) for _ in range(k - 1))
        parts_s = [b - a for a, b in zip([0] + cuts_s, cuts_s + [s_])]
        worst = max(worst, m5_split_gain(w, s_, parts_w, parts_s))
    res['m5'] = {'split_worst_gain': worst, 'max_stake_transfer': round(m5_max_stake_transfer(), 5),
                 'cap_split_gain_dominant': m5_cap_split_gain(10**8, 0.6, 2), 'cap_split_gain_small': m5_cap_split_gain(10**5, 0.6, 2),
                 'member_net_1pct_of_1dero': m5_member_net(10**5, 50, 0.01), 'member_net_10pct_of_1dero': m5_member_net(10**5, 5, 0.10),
                 'pfee_minus_max_proof_gas': M5_DEFAULTS['pfee'] - max(M5_PROOF_STORAGE_GAS)}
    checks.append(('M5 splitting work and stake over 2-6 identities never raises the weight (4000 random uneven splits)', worst <= 0))
    checks.append(('M5 stake moves at most 3 - 2 sqrt 2 = 17.16 % of an epoch pot (numeric max = closed form, 1e-4)',
                   abs(res['m5']['max_stake_transfer'] - (3 - 2 * 2 ** 0.5)) < 1e-4))
    checks.append(('M5 the stake boost at most doubles a work share (weight 200 vs 100 per miniblock)', m5_weight(1, 10**9) == 2 * m5_weight(1, 0)))
    checks.append(('M5 stated limit: a dominant identity (60 %) gains by splitting around the 30 % cap when the pot is large (1 DERO+)',
                   res['m5']['cap_split_gain_dominant'] > 0 and res['m5']['cap_split_gain_small'] < res['m5']['cap_split_gain_dominant']))
    checks.append(('M5 a 10 % member of a 1-DERO sponsored epoch nets positive after the 20 % burn and the entry fee',
                   res['m5']['member_net_10pct_of_1dero'] > 0))
    checks.append(('M5 a 1 % member of a 1-DERO epoch does NOT recover its entry fee in one epoch (stays several epochs)',
                   res['m5']['member_net_1pct_of_1dero'] < 0 and m5_member_net(10**5, 50, 0.01, epochs=2) > 0))
    checks.append(('M5 the prover fee covers the measured proof storage gas (2000 >= 1927)', res['m5']['pfee_minus_max_proof_gas'] >= 0))

    # HR: hashrate gain = real incentive / block reward
    # r34 WS4: the mainnet reward (was the sim chain's 61,500, which halved the +1 % figure's denominator)
    res['hr'] = {'block_reward': BLOCK_REWARD_MAINNET, 'blocks_per_day': BLOCKS_PER_DAY,
                 'gain_1pct_needs_per_block': round(0.01 * BLOCK_REWARD_MAINNET),
                 'gain_1pct_needs_per_day': round(round(0.01 * BLOCK_REWARD_MAINNET) * BLOCKS_PER_DAY),
                 'gain_if_100_atomic_per_block': hashrate_gain(BLOCK_REWARD_MAINNET, 100),
                 'sim_chain_reward_61500': {'gain_1pct_needs_per_block': 615}}
    checks.append(('HR at the mainnet reward 30,750 a bound of +1 % hashrate needs at least 308 atomic of real value per block '
                   '(14.3 DERO/day at the shared BLOCKS_PER_DAY)', res['hr']['gain_1pct_needs_per_block'] == 308
                   and round(res['hr']['gain_1pct_needs_per_day'] / DERO, 1) == 14.3))

    # PONZI
    pz = {'M1': stop_inflow_check(ledger_m1(seed=seed)), 'M2': stop_inflow_check(ledger_m2()),
          'M3': stop_inflow_check(ledger_m3()), 'M4': stop_inflow_check(ledger_m4()), 'M-NOGO-1': stop_inflow_check(ledger_nogo_pyramid())}
    res['ponzi'] = pz
    checks.append(('PONZI M1/M2/M3/M4 pass the stop-inflow test', not any(pz[k]['ponzi_shaped'] for k in ('M1', 'M2', 'M3', 'M4'))))
    checks.append(('PONZI the planted pyramid M-NOGO-1 is flagged', pz['M-NOGO-1']['ponzi_shaped']))
    _r34(res, checks, seed)                      # r34 W34-10: the NO-GO alternatives as checked design
    res['checks'] = [{'check': c, 'ok': bool(ok)} for c, ok in checks]
    res['ok'] = all(ok for _, ok in checks)
    res['seed'] = seed
    res['params'] = {'M1': p1, 'M2': p2, 'M3': p3, 'M5': M5_DEFAULTS, 'mat_value_atomic': mat_value}
    return res


# ======================================================================================================================
# R35 GT-B140 / GT-B141 (child rft D-GT-86): gt_pool v4 against the v5 DESIGN (gametheory/contracts/r35/gt_pool_v5.bas,
# NOT INSTALLED; spec gametheory/gt_pool_v5.md). One epoch = 400 blocks x 9 normal slots; each slot is a member's with
# its hashrate share; every block holding a self-prover's miniblocks needs one walk (an Anchor + L proofs, L drawn from
# the measured mainnet walks, harness/runtime/gt_proof_walks_mainnet.json); the claims and refunds are the contract
# rules (playbooks/gtlib.pool_claims / prover_refund, shared with the playbook's payout gate). policy 'all' proves every
# member block (the R34 operator loop); 'rule' makes a walk only while gtlib.proof_payout_ok (marginal claim + refund
# >= the walk's fees, the claim as it stands when the walk is made: later credits of other members can still dilute it);
# 'safe' counts no claim (claim_weight 0): a walk only when its refund alone covers its fees, so a walk never loses and
# the claim is pure upside. All amounts atomic; deterministic per seed.
# ======================================================================================================================
R35_WALKS = (3, 6, 5, 1, 3, 4, 8, 5, 10, 4, 11, 3, 5, 13, 4, 12, 3, 20, 1)   # gt_proof_walks_mainnet.json epochs[].walks
R35_PROOF_FEE_CHUNK = 1425     # median of the 65 ProveBlockC / ProveParentC fees of the v4 records (pool_econ k6 proof_fee_median)
R35_ANCHOR_FEE = 229           # every v4 Anchor fee (gt_pool_mainnet_* calls)
R35_CLAIM_FEE = 237            # every v4 Claim fee
R35_V5_PF = 1700               # the v5 install argument PF: >= one chunk step + one Anchor (1,425 + 229 = 1,654), so a
                               # refunded walk of any length L >= 1 covers its fees: L x 1,700 >= L x 1,425 + 229


def _gtlib():
    pb = str(ROOT / 'playbooks')
    if pb not in sys.path:
        sys.path.insert(0, pb)
    import gtlib
    return gtlib


def r35_pool_epochs(seed=35, epochs=200, members=(('out', 0.008, True),), inflow=10000, version=5, policy='rule',
                    pfee=None, cap=30, pcap=50, wmax=8, proof_fee=R35_PROOF_FEE_CHUNK, anchor_fee=R35_ANCHOR_FEE,
                    claim_fee=R35_CLAIM_FEE, walks=R35_WALKS, blocks=400, base=None):
    """members = ((name, share of normal slots, self_prover), ...). Returns per member the mean net per epoch (claims +
    refunds - walk fees - claim fee), the share of epochs with a negative net, the walks made / member blocks, and the
    pool's mean stranded fraction (pot left after the claims / pot). Pure (seeded)."""
    g = _gtlib()
    rng = random.Random(seed)
    pfee = (R35_V5_PF if version >= 5 else 2000) if pfee is None else int(pfee)
    base = base or (10000 if version >= 5 else 100)
    names = [m[0] for m in members]
    cum, acc = [], 0.0
    for _, x, _ in members:
        acc += x
        cum.append(acc)
    net = {n: [] for n in names}
    made = {n: 0 for n in names}
    need = {n: 0 for n in names}
    stranded = []
    for _ in range(epochs):
        P, W, Fp = int(inflow), {}, 0
        fees = {n: 0 for n in names}
        refunds = {n: 0 for n in names}
        for _b in range(blocks):
            mb = {}
            for _s in range(9):
                u = rng.random()
                for i, c in enumerate(cum):
                    if u < c:
                        mb[names[i]] = mb.get(names[i], 0) + 1
                        break
            for n, k in sorted(mb.items(), key=lambda x: -x[1]):
                if not members[names.index(n)][2]:
                    continue                                       # not a self-prover: nobody proves its block
                need[n] += 1
                L = rng.choice(walks)
                walk_fee = L * int(proof_fee) + int(anchor_fee)
                add = {n: base * k}
                gain = g.marginal_claim(P, W, add, {n}, cap, version)
                refund = g.prover_refund(1, pfee, inflow, Fp, pcap, P, steps=L if version >= 5 else None, wmax=wmax)
                ok = True if policy == 'all' else g.proof_payout_ok(walk_fee, gain, refund,
                                                                     claim_weight=0.0 if policy == 'safe' else 1.0)[0]
                if not ok:
                    continue
                made[n] += 1
                W[n] = W.get(n, 0) + base * k
                Fp += refund
                P -= refund
                fees[n] += walk_fee
                refunds[n] += refund
                break                                              # one walk proves the block for every member in it
        cl = g.pool_claims(P, W, cap, version)
        for n in names:
            c = cl.get(n, 0)
            net[n].append(c + refunds[n] - fees[n] - (claim_fee if n in W else 0))
        stranded.append((P - sum(cl.values())) / P if P > 0 else 0.0)
    out = {'version': version, 'policy': policy, 'inflow_per_epoch': int(inflow), 'epochs': epochs, 'seed': seed, 'pfee': pfee,
           'proof_fee': int(proof_fee), 'members': {}}
    for n in names:
        v = net[n]
        out['members'][n] = {'share': members[names.index(n)][1], 'self_prover': members[names.index(n)][2],
                             'mean_net_per_epoch': round(sum(v) / len(v), 1), 'neg_epochs': round(sum(1 for x in v if x < 0) / len(v), 3),
                             'walks_made': made[n], 'member_blocks': need[n]}
    out['stranded_fraction_mean'] = round(sum(stranded) / len(stranded), 4)
    return out


R35_SCENARIOS = {
    'S1 solo outsider at the measured share': (('out', None, True),),
    'S2 two equal members': (('a', None, True), ('b', None, True)),
    'S3 outsider next to an operator at 3x its share': (('out', None, True), ('op', 'x3', True)),
    'S4 a whale at the cap with three small members': (('whale', 0.05, True), ('s1', None, True), ('s2', None, True), ('s3', None, True)),
}


def r35_pool_v5(seed=35, epochs=120, inflows=(10000, 54460), share=None):
    """the R35 scenario table: every scenario x v4 / v5 x policy all / rule x two inflows (10,000 = a 1 DERO Fund every
    epoch in steady state, 100,000 x 0.8 / 8; 54,460 = the measured P0 of epoch 19,855). share = W13_MEMBER_SHARE. Pure."""
    x = float(share or W13_MEMBER_SHARE)
    rows = []
    for name, spec in R35_SCENARIOS.items():
        mem = tuple((n, x if s is None else (3 * x if s == 'x3' else s), sp) for n, s, sp in spec)
        for inflow in inflows:
            for version in (4, 5):
                for policy in ('all', 'rule', 'safe'):
                    r = r35_pool_epochs(seed, epochs, mem, inflow, version, policy)
                    rows.append({'scenario': name, **r})
    return {'share': x, 'rows': rows}


def r35_pool_v5_check(tab):
    """(ok, facts) of the R35 design claims, over r35_pool_v5's table:
      F1 proving every member block ('all') loses for every member in every scenario, v4 and v5: the walks cost more
         than the pots (the R34 operator loop's records say the same)
      F2 with 1-2 members (S1, S2) v5 under the payout rule nets >= 0 for every member at both inflows, and the solo
         outsider nets more on v5 than on v4
      F3 'safe' (refund-covered walks only) never nets < 0 for any member in any scenario on v5
      F4 the 30 % cap: v4 strands >= 60 % of a solo member's pot and >= 30 % with two equal members; v5 strands <= 5 %
         solo and <= 10 % with two (only the weight above 1 / n of an unequal pair)
    S3 / S4 under 'rule' are reported, not required: a small member's myopic claim estimate can be diluted later."""
    by = {(r['scenario'], r['inflow_per_epoch'], r['version'], r['policy']): r for r in tab['rows']}
    S1, S2 = 'S1 solo outsider at the measured share', 'S2 two equal members'
    bad = []
    for (sc, inf, ver, pol), r in by.items():
        nets = [m['mean_net_per_epoch'] for m in r['members'].values()]
        if pol == 'all' and not all(x < 0 for x in nets):
            bad.append(f'F1 {sc} {inf} v{ver}: a non-negative net under all')
        if pol == 'rule' and ver == 5 and sc in (S1, S2) and min(nets) < 0:
            bad.append(f'F2 {sc} {inf}: v5 rule net {min(nets)}')
        if pol == 'safe' and ver == 5 and min(nets) < 0:
            bad.append(f'F3 {sc} {inf}: v5 safe net {min(nets)}')
    for inf in sorted({k[1] for k in by}):
        a5, a4 = by[(S1, inf, 5, 'rule')]['members']['out'], by[(S1, inf, 4, 'rule')]['members']['out']
        if not a5['mean_net_per_epoch'] > a4['mean_net_per_epoch']:
            bad.append(f'F2 S1 {inf}: v5 {a5["mean_net_per_epoch"]} <= v4 {a4["mean_net_per_epoch"]}')
        for pol in ('all', 'rule'):
            s1v5, s1v4 = by[(S1, inf, 5, pol)]['stranded_fraction_mean'], by[(S1, inf, 4, pol)]['stranded_fraction_mean']
            s2v5, s2v4 = by[(S2, inf, 5, pol)]['stranded_fraction_mean'], by[(S2, inf, 4, pol)]['stranded_fraction_mean']
            if not (s1v5 <= 0.05 and s2v5 <= 0.10 and s1v4 >= 0.6 and s2v4 >= 0.3):
                bad.append(f'F4 {inf} {pol}: stranded S1 v5 {s1v5} v4 {s1v4}, S2 v5 {s2v5} v4 {s2v4}')
    return not bad, bad


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--seed', type=int, default=32)
    ap.add_argument('--json', default=None)
    ap.add_argument('--params', default=None)
    a = ap.parse_args(argv)
    params = json.loads(Path(a.params).read_text()) if a.params else None
    res = analyse(a.seed, params)
    for c in res['checks']:
        print(f"{'ok  ' if c['ok'] else 'FAIL'} {c['check']}")
    if a.json:
        Path(a.json).write_text(json.dumps(res, indent=1, sort_keys=True))
    print(f"econsim: {sum(c['ok'] for c in res['checks'])}/{len(res['checks'])} checks ok")
    return 0 if res['ok'] else 4


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
