#!/usr/bin/env python3
"""call_plan.py — r34 close GT-B3 (artifacts/dero-game-theory-rft.md §7 GT-B3): the mainnet never_called entrypoints of
every CURRENT contract version (gas_census.versions_report) turned into an explicit, executable call plan,
harness/runtime/gt_call_plan_r34.json, that playbooks/gt_call_plan.py runs. Nothing is fetched or sent here.

Each never-called entrypoint becomes exactly one step or one exclusion:
  step       {scenario, order, key, version, entry, who, deposit, args, pre, post, wait, dvm_gas, est_fee_atomic}: the
             scenario is a sequence the executor runs in order (later steps rely on the state earlier ones make); `pre`
             names a storage predicate the executor evaluates on fresh GetSC storage before it sends (a false
             predicate skips the step with its reason: nothing is sent that would revert and keep its fee); `post`
             names the storage effect it confirms after; dvm_gas is [compute, storage] from the versioned DVM census
             (harness/runtime/gt_gas_census_v3.json) and est_fee = storage gas + 200 (the measured mainnet margin)
  exclusion  {key, version, entry, reason}: an entrypoint the plan deliberately does not call on mainnet, with the
             reason (refused by design at mainnet heights, state the plan cannot create without moving value to an
             outsider); r34c integrate: for a version NOT yet on mainnet, {cycle: true, evidence, command} marks an
             entrypoint the version-flagged install cycle calls, proven by a private-chain record of that exact
             generation (check refuses the claim without that record); the rest are NEW_SCENARIOS steps
check(plan, versions) fails when a never-called entrypoint is neither a step nor an exclusion, a step names an
unknown predicate, a step's entry is not exported by its version, or a 64-hex id / address is in the plan.

  python3 -I harness/gametheory/gas_census.py --plan        (writes the plan from the current census)
"""
import json, re, sys
from pathlib import Path
_KIT = str(Path(__file__).resolve().parents[1] / 'kit')
if _KIT not in sys.path:
    sys.path.append(_KIT)
import privkit  # noqa: E402  (R35 B375 FX-GT-11: the shared privacy recogniser)

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
OUT = ROOT / 'harness/runtime/gt_call_plan_r34.json'
CENSUS_V3 = ROOT / 'harness/runtime/gt_gas_census_v3.json'
MARGIN = 200
HEX64 = re.compile(r'\b[0-9a-f]{64}\b')
ADDR_RX = privkit.ADDR_RX

# predicates the executor implements (playbooks/gt_call_plan.PRED); the plan may name only these
PREDICATES = ('frozen', 'mined_k', 'claim_open', 'has_stake', 'commit_open', 'reveal_open', 'finalize_open',
              'juror_unclaimed', 'juror_late', 'stake_free', 'treasury_pos', 'asset_held', 'owner_is', 'pending_is',
              'subscribed', 'not_subscribed', 'audit_path0', 'sb_pos', 'mat_held', 'mat_staked', 'refund_due',
              'sweep_due', 'r4_lock', 'unlock_due', 'always',
              # r34c integrate: the new generations' entrypoints
              'challenger_open', 'challenger_late', 'audit_accept_open', 'prize_commit_open', 'fund_refundable', 'delegated',
              'prize_drawable', 'mat_unlocked')

# (key, entry) -> step template; scenario order follows the list order inside each scenario
SPECS = [
    # gt_attest: one honest claim of m1, challenged by m2, three staked jurors (m3..m5) vote, reveal, finalize, claim
    ('attest-juror', 'attest', 'Stake', {'who': 'm3,m4,m5', 'deposit': 'minstake', 'pre': 'frozen', 'post': 'has_stake'}),
    ('attest-juror', 'attest', 'Claim', {'who': 'm1', 'deposit': 'k*bond', 'args': {'from': 'tip-60', 'upto': 'tip-3', 'k': 'mined'},
                                         'pre': 'mined_k', 'post': 'claim_open', 'plumbing': True}),
    ('attest-juror', 'attest', 'Challenge', {'who': 'm2', 'deposit': 'claim_b', 'args': {'i': 'claim'}, 'pre': 'claim_open'}),
    ('attest-juror', 'attest', 'CommitVote', {'who': 'm3,m4,m5', 'args': {'i': 'claim', 'h': 'commit_vote(1)'}, 'pre': 'commit_open'}),
    ('attest-juror', 'attest', 'RevealVote', {'who': 'm3,m4,m5', 'args': {'i': 'claim', 'vote': '1', 'salt': 'vote_salt'},
                                              'pre': 'reveal_open', 'wait': 'claim_h+window+commitw+1'}),
    ('attest-juror', 'attest', 'Finalize', {'who': 'm1', 'args': {'i': 'claim'}, 'pre': 'finalize_open',
                                            'wait': 'claim_h+window+commitw+revealw+1', 'plumbing': True}),
    ('attest-juror', 'attest', 'ClaimJuror', {'who': 'm3,m4', 'args': {'i': 'claim'}, 'pre': 'juror_unclaimed'}),
    ('attest-juror', 'attest', 'ClaimJurorFor', {'who': 'm1', 'args': {'i': 'claim', 'k': 'juror_slot(m5)'}, 'pre': 'juror_late',
                                                 'wait': 'claim_h+window+commitw+11*revealw+1'}),
    ('attest-juror', 'attest', 'Unstake', {'who': 'm3', 'args': {'amount': 'minstake'}, 'pre': 'stake_free'}),
    ('attest-juror', 'attest', 'WithdrawTreasury', {'who': 'owner', 'args': {'amount': 'treasury'}, 'pre': 'treasury_pos'}),
    # gt_audit: a round nobody enters and the sponsor does not reveal settles on path 0: the sponsor Reclaims the bounty
    ('audit-reclaim', 'audit', 'Post', {'who': 'm1', 'deposit': 'bounty', 'args': {'task': '1', 'from': 'tip-40', 'upto': 'tip-11',
                                                                                  'commit': 'sponsor_commit'}, 'pre': 'frozen', 'plumbing': True}),
    ('audit-reclaim', 'audit', 'Settle', {'who': 'm1', 'args': {'a': 'round'}, 'wait': 'round_start+commitw+2*revealw+1',
                                          'pre': 'always', 'plumbing': True}),
    ('audit-reclaim', 'audit', 'Reclaim', {'who': 'm1', 'args': {'a': 'round'}, 'pre': 'sb_pos'}),
    # gt_beacon: owner header, a subscription, an ownership hand-over and back (m1 stays the owner)
    ('beacon-owner', 'beacon', 'SetHdr', {'who': 'owner', 'args': {'d': 'hdr_descr', 'i': 'hdr_icon'}, 'pre': 'owner_is'}),
    ('beacon-owner', 'beacon', 'Subscribe', {'who': 'm2', 'pre': 'not_subscribed'}),
    ('beacon-owner', 'beacon', 'Unsubscribe', {'who': 'm2', 'pre': 'subscribed'}),
    ('beacon-owner', 'beacon', 'Transfer', {'who': 'owner', 'args': {'a': 'address(m2)'}, 'pre': 'owner_is'}),
    ('beacon-owner', 'beacon', 'Accept', {'who': 'm2', 'pre': 'pending_is', 'then': 'transfer_back'}),
    # gt_prize / gt_service: MAT stake and unstake (m1 holds MAT from its finalized claims), the service's epoch paths
    ('prize-mat', 'prize', 'StakeMAT', {'who': 'm1', 'asset': 'mat:minmat', 'pre': 'mat_held'}),
    ('prize-mat', 'prize', 'UnstakeMAT', {'who': 'm1', 'args': {'amount': 'mat_staked'}, 'pre': 'mat_staked'}),
    ('service-epoch', 'service', 'StakeMAT', {'who': 'm1', 'asset': 'mat:minmat', 'pre': 'mat_held'}),
    ('service-epoch', 'service', 'UnstakeMAT', {'who': 'm1', 'args': {'amount': 'mat_staked'}, 'pre': 'mat_staked'}),
    ('service-epoch', 'service', 'RefundSponsor', {'who': 'm1', 'args': {'e': 'refund_epoch'}, 'pre': 'refund_due'}),
    ('service-epoch', 'service', 'Sweep', {'who': 'm1', 'args': {'e': 'sweep_epoch'}, 'pre': 'sweep_due'}),
    ('service-epoch', 'service', 'WithdrawTreasury', {'who': 'owner', 'args': {'amount': 'treasury'}, 'pre': 'treasury_pos'}),
    # gt_pool v3 (live): a member Lock under the R4 gate, its Unlock after lockh; the chunk proofs and Late / Rollover
    # are made by gt_pool_cycle (--chunks / follow mode) whenever their state exists
    # (delegated: the R4 operator-lock gate and the lock exercise live in gt_pool_cycle, D-GT-54; the executor runs
    # nothing for these steps and prints the command)
    ('pool-lock', 'pool', 'Lock', {'who': 'm2', 'pre': 'r4_lock', 'delegate':
        'python3 -I playbooks/gt_pool_cycle.py --network mainnet --mainnet-confirm --wallets m1,m2,m3,m4,m5 '
        '--run-id r34-pool-mainnet-1 --follow --chunks --lock-exercise m2 --lock-periods 1 --epochs 1'}),
    ('pool-lock', 'pool', 'Unlock', {'who': 'm2', 'pre': 'unlock_due', 'delegate':
        'python3 -I playbooks/gt_pool_close.py --network mainnet --mainnet-confirm --wallets m1,m2,m3,m4,m5 '
        '--scid <the v3 pool SCID from run r34-pool-mainnet-1> (after since + lockh: it Unlocks every matured stake)'}),
]
SWEEP = {'who': 'owner', 'args': {'asset': 'held_asset', 'amt': 'held_amount'}, 'pre': 'asset_held'}

# entrypoints deliberately not planned on mainnet, with the reason (evidence in the source or the decision log)
EXCLUDE = {
    ('pool', 'SetMcount'): 'refused by design at mainnet heights (gt_pool v3 PA-04 fix, dvm TestR34PoolV3FixSetMcount)',
    ('attest', 'ReClaim'): 'needs a tied dispute: a planted tie on mainnet burns both bonds (the sim drill covers it, '
                           'dvm TestR34V3AttestReClaimCap); not a value-neutral mainnet call',
    ('pool', 'ProveBlockC'): 'made by playbooks/gt_pool_cycle.py --chunks on the next follow epoch (blocks <= 704 bytes)',
    ('pool', 'ProveParentC'): 'made by playbooks/gt_pool_cycle.py --chunks on the next follow epoch (blocks <= 704 bytes)',
    ('pool', 'Late'): 'state-gated: only a member credited as a non-member (u<h>) can call it; gt_pool_cycle.late() calls it when the state exists',
    ('pool', 'Rollover'): 'state-gated: gt_pool_cycle.rollover_due() calls it once a pot is past (e + 5) L + g',
    ('pool', 'Register'): 'every gt wallet is a member of the live v3 pool (Register refuses a second registration)',
}


# r34c integrate: the NEW generations (not yet on mainnet). Each exported entrypoint of such a version is planned as
# (a) a 'cycle' exclusion when a private-chain record of that exact generation (file + sha12 in its code_versions) shows
#     the version-flagged install cycle calling it: the mainnet install cycle (CYCLE_CMD) makes the same call;
# (b) a step of a scripted scenario below (steps of entries the cycle already calls are plumbing for the state);
# (c) a reasoned exclusion (EXCLUDE_NEW);
# never a blanket "not installed yet". The scenarios run on the mainnet SCID of the new version after its install.
CYCLE_CMD = {
    'attest': 'python3 -I playbooks/gt_cycle.py --network mainnet --mainnet-confirm --attest-version 4 ...',
    'audit': 'python3 -I playbooks/gt_cycle.py --network mainnet --mainnet-confirm --audit-version 3.4 --audit-v33-run r34-mainnet-v3 ...',
    'prize': 'python3 -I playbooks/gt_cycle.py --network mainnet --mainnet-confirm --prize-version v3.2 ...',
    'service': 'python3 -I playbooks/gt_cycle.py --network mainnet --mainnet-confirm --service-version v3.1 --with-m2 ...',
    'pool': 'python3 -I playbooks/gt_pool_cycle.py --network mainnet --mainnet-confirm --pool-version 4 ...',
    'beacon': 'python3 -I playbooks/gt_pool_cycle.py --network mainnet --mainnet-confirm --beacon-version 3 ...',
}
AUDIT_WORK_CMD = ('python3 -I playbooks/gt_cycle.py --network mainnet --mainnet-confirm --wallets m1,m2,m3,m4,m5 --contracts audit '
                  '--audit-version 3.4 --audit-v33-run r34-mainnet-v3 --audit-pw 9 --audit-work-depth 0 --run-id <the v3.4 run> '
                  '(SetWork, then Anchor / Work / WorkParent over the tagged miner\'s blocks before the gated Enter)')
NEW_SCENARIOS = {
    'r34/gt_attest_v4.bas': [
        # an honest claim of m1 challenged by m2 and m5 (both lose to the juror m3); m2 pulls its due
        # (ClaimChallenger, a due of 0 still settles the slot), m1 settles m5's after the timeout (ClaimChallengerFor).
        # r34d AUD-ATT4-R3-01: v4 burns the loser bonds and pays coherent jurors only from forfeited escrow, so m4
        # stakes minstake + 1 and commits without revealing: its cut ceil(10 %) is m3's pot (floor) plus 1 atomic for
        # the treasury, which WithdrawTreasury then takes (with every juror coherent the treasury would stay 0)
        ('attest4-juror', [
            ('Stake', {'who': 'm3', 'deposit': 'minstake', 'pre': 'frozen', 'post': 'has_stake'}),
            ('Stake', {'who': 'm4', 'deposit': 'minstake+1', 'pre': 'frozen', 'post': 'has_stake'}),
            ('Claim', {'who': 'm1', 'deposit': 'k*bond', 'args': {'from': 'tip-60', 'upto': 'tip-3', 'k': 'mined'}, 'pre': 'mined_k'}),
            ('Challenge', {'who': 'm2,m5', 'deposit': 'claim_b', 'args': {'i': 'claim'}, 'pre': 'claim_open'}),
            ('CommitVote', {'who': 'm3,m4', 'args': {'i': 'claim', 'h': 'commit_vote(1)'}, 'pre': 'commit_open'}),
            ('RevealVote', {'who': 'm3', 'args': {'i': 'claim', 'vote': '1', 'salt': 'vote_salt'}, 'pre': 'reveal_open',
                            'wait': 'claim_h+window+commitw+1'}),
            ('Finalize', {'who': 'm1', 'args': {'i': 'claim'}, 'pre': 'finalize_open', 'wait': 'claim_h+window+commitw+revealw+1'}),
            ('ClaimChallenger', {'who': 'm2', 'args': {'i': 'claim'}, 'pre': 'challenger_open'}),
            ('ClaimJuror', {'who': 'm3', 'args': {'i': 'claim'}, 'pre': 'juror_unclaimed'}),
            ('ClaimChallengerFor', {'who': 'm1', 'args': {'i': 'claim', 'n': 'challenger_slot(m5)'}, 'pre': 'challenger_late',
                                    'wait': 'claim_h+window+commitw+11*revealw+1'}),
            ('ClaimJurorFor', {'who': 'm1', 'args': {'i': 'claim', 'k': 'juror_slot(m4)'}, 'pre': 'juror_late'}),
            ('Unstake', {'who': 'm3', 'args': {'amount': 'minstake'}, 'pre': 'stake_free'}),
            ('WithdrawTreasury', {'who': 'owner', 'args': {'amount': 'treasury'}, 'pre': 'treasury_pos'})])],
    'r34/gt_audit_v34.bas': [
        ('audit34-reclaim', [
            ('Post', {'who': 'm1', 'deposit': 'bounty', 'args': {'task': '1', 'from': 'tip-40', 'upto': 'tip-11', 'commit': 'sponsor_commit'},
                      'pre': 'frozen'}),
            ('Settle', {'who': 'm1', 'args': {'a': 'round'}, 'wait': 'round_start+commitw+2*revealw+1', 'pre': 'always'}),
            ('Reclaim', {'who': 'm1', 'args': {'a': 'round'}, 'pre': 'sb_pos'})]),
        # owner rotation m1 -> m2 -> m1 (Accept refuses while the newest round is open, AUD2-01)
        ('audit34-owner', [
            ('Transfer', {'who': 'm1', 'args': {'a': 'address(m2)'}, 'pre': 'owner_is'}),
            ('Accept', {'who': 'm2', 'pre': 'audit_accept_open'}),
            ('Transfer#back', {'who': 'm2', 'args': {'a': 'address(m1)'}, 'pre': 'owner_is'}),
            ('Accept#back', {'who': 'm1', 'pre': 'audit_accept_open'})]),
        ('audit34-work', [(e, {'who': 'm1', 'pre': 'delegated', 'delegate': AUDIT_WORK_CMD}) for e in ('SetWork', 'Anchor', 'Work', 'WorkParent')])],
    'r34/gt_prize_v32.bas': [
        # a round nobody enters: the known funder takes its Fund back after the Draw (AUD1-P1 RefundFund)
        # (sim run 3 2026-11-20: a Fund in a closed commit phase was skipped, so a round past its windows is drawn first)
        ('prize32-refund', [
            ('Draw#open', {'who': 'm1', 'pre': 'prize_drawable'}),
            ('Fund', {'who': 'm1', 'deposit': 'fund_min', 'pre': 'prize_commit_open'}),
            ('Draw', {'who': 'm1', 'wait': 'rs+commitw+revealw+1', 'pre': 'prize_drawable'}),
            ('RefundFund', {'who': 'm1', 'args': {'r': 'fund_round'}, 'pre': 'fund_refundable'})]),
        # r34d AUD3-S2: v3.2 StakeMAT no longer locks (only a boosted Enter does, until the next Draw); the Draw step stays
        # so the sequence also holds after a boosted Enter by m1 (sim run 3 on the old source: UnstakeMAT refused)
        ('prize32-mat', [
            ('StakeMAT', {'who': 'm1', 'asset': 'mat:minmat', 'pre': 'mat_held'}),
            ('Draw#unlock', {'who': 'm1', 'wait': 'rs+commitw+revealw+1', 'pre': 'prize_drawable'}),
            ('UnstakeMAT', {'who': 'm1', 'args': {'amount': 'mat_staked'}, 'pre': 'mat_unlocked'})])],
    'r34/gt_service_v31.bas': [
        ('service31-epoch', [
            ('StakeMAT', {'who': 'm1', 'asset': 'mat:minmat', 'pre': 'mat_held'}),
            ('UnstakeMAT', {'who': 'm1', 'args': {'amount': 'mat_staked'}, 'pre': 'mat_staked'}),
            ('RefundSponsor', {'who': 'm1', 'args': {'e': 'refund_epoch'}, 'pre': 'refund_due'}),
            ('Sweep', {'who': 'm1', 'args': {'e': 'sweep_epoch'}, 'pre': 'sweep_due'}),
            ('WithdrawTreasury', {'who': 'owner', 'args': {'amount': 'treasury'}, 'pre': 'treasury_pos'})])],
    'r34/gt_beacon_v3.bas': [
        ('beacon3-owner', [
            ('SetHdr', {'who': 'm1', 'args': {'d': 'hdr_descr', 'i': 'hdr_icon'}, 'pre': 'owner_is'}),
            ('Subscribe', {'who': 'm2', 'pre': 'not_subscribed'}),
            ('Unsubscribe', {'who': 'm2', 'pre': 'subscribed'}),
            ('Transfer', {'who': 'm1', 'args': {'a': 'address(m2)'}, 'pre': 'owner_is'}),
            ('Cancel', {'who': 'm1', 'pre': 'owner_is'}),
            ('Transfer#again', {'who': 'm1', 'args': {'a': 'address(m2)'}, 'pre': 'owner_is'}),
            ('Accept', {'who': 'm2', 'pre': 'pending_is'}),
            ('Transfer#back', {'who': 'm2', 'args': {'a': 'address(m1)'}, 'pre': 'owner_is'}),
            ('Accept#back', {'who': 'm1', 'pre': 'pending_is'})])],
    'r34/gt_pool_v4.bas': [
        ('pool4-lock', [
            ('Lock', {'who': 'm2', 'pre': 'r4_lock', 'delegate':
                'python3 -I playbooks/gt_pool_cycle.py --network mainnet --mainnet-confirm --wallets m1,m2,m3,m4,m5 --pool-version 4 '
                '--run-id <the v4 run> --follow --lock-exercise m2 --lock-periods 1 --epochs 1 (the R4 gate decides)'}),
            ('Unlock', {'who': 'm2', 'pre': 'unlock_due', 'delegate':
                'python3 -I playbooks/gt_pool_close.py --network mainnet --mainnet-confirm --wallets m1,m2,m3,m4,m5 '
                '--scid <the v4 pool SCID> (after the declared lock height)'})]),
        ('pool4-makewhole', [
            ('MakeWhole', {'who': 'm1', 'pre': 'delegated', 'delegate':
                'python3 -I playbooks/gt_pool_cycle.py --network mainnet --mainnet-confirm --pool-version 4 --run-id <the v4 run> ... '
                '(makewhole(): deposit_precheck, then MakeWhole(e, tag) for an owed credited tag)'}),
            ('ClaimMW', {'who': 'm2', 'pre': 'delegated', 'delegate':
                'the tag owner pulls its escrow: gt_pool_cycle makewhole() claims ClaimMW(e) for each paid tag of ours'})])],
}
EXCLUDE_NEW = {
    ('r34/gt_attest_v4.bas', 'ReClaim'): 'needs a tied dispute: a tie costs both sides tf(cb) (GT-B42 1:1; dvm TestR34CAttestV4TieOneToOne, '
                                         'TestR34CAttestV4R1TieWarBounded); not a value-neutral mainnet call',
    ('r34/gt_audit_v34.bas', 'SetMcount'): 'refused by design at mainnet heights (BLOCK_HEIGHT() >= 1,000,000, SetMcount line 30)',
    ('r34/gt_pool_v4.bas', 'SetMcount'): 'refused by design at mainnet heights (BLOCK_HEIGHT() >= 1,000,000, SetMcount line 15)',
    ('r34/gt_pool_v4.bas', 'Late'): 'state-gated: only a member credited as a non-member (u<h>) can call it; gt_pool_cycle.late() calls it when the state exists',
    ('r34/gt_pool_v4.bas', 'Rollover'): 'state-gated: gt_pool_cycle.rollover_due() calls it once a pot is past its rollover height',
    ('r34/gt_pool_v4.bas', 'ProveBlockC'): 'made by playbooks/gt_pool_cycle.py --chunks on a follow epoch (blocks <= 704 bytes)',
    ('r34/gt_pool_v4.bas', 'ProveParentC'): 'made by playbooks/gt_pool_cycle.py --chunks on a follow epoch (blocks <= 704 bytes)',
    ('r34/gt_pool_v4.bas', 'Stage'): 'state-gated: gt_pool_cycle.prove_call stages only a block above HEX_MAX_TX = 280 txs (and at most the '
                                     'AP3-01 worst-case bound); none has carried member work so far',
    ('r34/gt_pool_v4.bas', 'ProveS'): 'state-gated with Stage (a block above 280 txs)',
    ('r34/gt_pool_v4.bas', 'DropStage'): 'state-gated: gt_pool_cycle.stage_leftovers drops own parts of a proven or closed height only',
    ('r34/gt_service_v31.bas', 'SetMinW'): 'owner, before Freeze only (SetMinW line 20): the install cycle calls it when the plan names '
                                           'minw; it can never be called on a frozen deployment',
    ('r34/gt_prize_v32.bas', 'SetDelay'): 'owner, before Freeze only (SetDelay line 20): the install cycle calls it when the plan names dly',
}


def _base_entry(name):
    return name.split('#', 1)[0]


def cycle_evidence(runtime=None):
    """{(rel, sha12): {entry: record rel}} from the private-chain cycle records (gt_cycle_sim_* / gt_pool_sim_*) whose
    code_versions name that exact generation and whose calls / proofs called the entrypoint on it. Pure apart from
    the reads."""
    d = Path(runtime or ROOT / 'harness/runtime')
    out = {}
    for p in sorted(list(d.glob('gt_cycle_sim_*.json')) + list(d.glob('gt_pool_sim_*.json'))):
        try:
            r = json.loads(p.read_text())
        except (OSError, ValueError):
            continue
        cv = r.get('code_versions') or {}
        for lst in ('calls', 'proofs', 'setup_calls'):
            for c in r.get(lst) or []:
                if not isinstance(c, dict) or not c.get('entry') or c.get('entry') in ('install', 'Initialize'):
                    continue
                v = cv.get(c.get('sc'))
                if isinstance(v, dict) and v.get('file') and v.get('sha12'):
                    out.setdefault((v['file'], v['sha12']), {}).setdefault(c['entry'], f'harness/runtime/{p.name}')
    return out


def _census():
    try:
        return json.loads(CENSUS_V3.read_text())
    except (OSError, ValueError):
        return {}


def build(versions, runtime=None, census=None):
    """the plan from gas_census.versions_report output (pure apart from reading the versioned DVM census)."""
    cen = census if census is not None else _census()
    gas = cen.get('gas') or {}
    evidence = cycle_evidence(runtime)
    steps, excl = [], []
    order = {}
    for ver, v in sorted(versions.items()):
        key = v['key']
        rel = ver.split('#', 1)[0]
        never = list(v.get('never_called_mainnet') or [])
        if not v.get('deployed_mainnet') or rel in NEW_SCENARIOS:
            # R34 step 1/2: a new generation keeps ITS scenarios after its mainnet install (the v3 SPECS of the same
            # key are a different contract: deployed, the v4 attest got ClaimChallenger 'NO SPEC' and v3 steps)
            steps += _new_generation(ver, v, key, rel, never, excl, gas, evidence)
            continue
        for e in never:
            if (key, e) in EXCLUDE:
                excl.append({'key': key, 'version': ver, 'entry': e, 'reason': EXCLUDE[(key, e)]})
                continue
            spec = None
            for sc, k, en, t in SPECS:
                if k == key and en == e:
                    spec = (sc, t)
                    break
            if e == 'SweepAsset':
                spec = (f'{key}-sweep', SWEEP)
            if spec is None:
                excl.append({'key': key, 'version': ver, 'entry': e, 'reason': 'NO SPEC (check fails)', 'unplanned': True})
                continue
            sc, t = spec
            g = gas.get(f'{ver}:{e}')
            st = dict(t, scenario=sc, key=key, version=ver, entry=e, dvm_gas=g[:2] if g else None,
                      est_fee_atomic=(int(g[1]) + MARGIN) if g else None)
            steps.append(st)
    # plumbing steps (already called on mainnet, but a scenario needs them for its state) are added in their order
    for sc, k, en, t in SPECS:
        if t.get('plumbing') and any(s['scenario'] == sc for s in steps) and not any(
                s['scenario'] == sc and s['entry'] == en for s in steps):
            ver = next((s['version'] for s in steps if s['scenario'] == sc), None)
            g = gas.get(f'{ver}:{en}')
            steps.append(dict(t, scenario=sc, key=k, version=ver, entry=en, dvm_gas=g[:2] if g else None,
                              est_fee_atomic=(int(g[1]) + MARGIN) if g else None))
    pos = {(sc, en): i for i, (sc, k, en, t) in enumerate(SPECS)}
    steps.sort(key=lambda s: (s['scenario'], s.get('seq', pos.get((s['scenario'], s['entry']), 999))))
    for i, s in enumerate(steps):
        s['order'] = i
        order[s['scenario']] = order.get(s['scenario'], 0) + 1
    calls = sum(len(str(s.get('who', '')).split(',')) for s in steps)
    fee = sum((s.get('est_fee_atomic') or 0) * len(str(s.get('who', '')).split(',')) for s in steps)
    return {'record': 'r34 GT-B3 mainnet call plan (harness/gametheory/call_plan.py)', 'steps': steps, 'exclusions': excl,
            'scenarios': order, 'calls': calls, 'est_fees_atomic': fee,
            'executor': 'python3 -I playbooks/gt_call_plan.py --network mainnet --plan harness/runtime/gt_call_plan_r34.json '
                        '[--scenario S] --mainnet-confirm',
            'census': {'dvm': 'harness/runtime/gt_gas_census_v3.json', 'versions': cen.get('versions')}}


def _new_generation(ver, v, key, rel, never, excl, gas, evidence):
    """r34c integrate: the steps and exclusions of a version not yet on mainnet (see NEW_SCENARIOS). Appends the
    exclusions to excl, returns the steps."""
    sha = ver.split('#', 1)[1]
    cov = evidence.get((rel, sha), {})
    need, steps = set(), []
    for e in never:
        if e in cov:            # evidence first: a setup-only entry the sim cycle called is a cycle call, not a gap
            excl.append({'key': key, 'version': ver, 'entry': e, 'cycle': True, 'evidence': cov[e], 'command': CYCLE_CMD.get(key),
                         'reason': f'called by the version-flagged install cycle on a private chain ({cov[e].rsplit("/", 1)[1]}); '
                                   'the mainnet install cycle makes the same call'})
        elif (rel, e) in EXCLUDE_NEW:
            excl.append({'key': key, 'version': ver, 'entry': e, 'reason': EXCLUDE_NEW[(rel, e)]})
        elif e == 'SweepAsset':
            g = gas.get(f'{ver}:{e}')
            steps.append(dict(SWEEP, scenario=f'{key}-sweep@{Path(rel).stem}', key=key, version=ver, entry=e, seq=0,
                              dvm_gas=g[:2] if g else None, est_fee_atomic=(int(g[1]) + MARGIN) if g else None))
        else:
            sc = next((sc for sc, st in NEW_SCENARIOS.get(rel, []) if any(_base_entry(n) == e for n, _ in st)), None)
            if sc is None:
                excl.append({'key': key, 'version': ver, 'entry': e, 'reason': 'NO SPEC (check fails)', 'unplanned': True})
            else:
                need.add(sc)
    exported = set(never) | set(v.get('called_mainnet') or [])
    for sc, st in NEW_SCENARIOS.get(rel, []):
        if sc not in need:
            continue
        for i, (n, t) in enumerate(st):
            e = _base_entry(n)
            if e not in exported:               # a step only for an entrypoint this version exports
                continue
            g = gas.get(f'{ver}:{e}')
            steps.append(dict(t, scenario=sc, key=key, version=ver, entry=e, seq=i, plumbing=e in cov or None,
                              dvm_gas=g[:2] if g else None, est_fee_atomic=(int(g[1]) + MARGIN) if g else None))
    return steps


def check(plan, versions, root=None):
    """[problems] of a plan against the census's versions (pure apart from reading the cycle evidence)."""
    root = Path(root or ROOT)
    out = []
    for x in plan.get('exclusions', []):
        if x.get('cycle'):
            ev = x.get('evidence')
            if not ev or not (Path(root) / ev).is_file():
                out.append(f"{x['version']}:{x['entry']} claims a cycle call without its private-chain record")
                continue
            rel, sha = x['version'].split('#', 1)
            if x['entry'] not in cycle_evidence(Path(root) / 'harness/runtime').get((rel, sha), {}):
                out.append(f"{x['version']}:{x['entry']}: {ev} does not show that call on that generation")
    text = json.dumps(plan, sort_keys=True)
    if HEX64.search(text) or ADDR_RX.search(text):
        out.append('a 64-hex id or an address is in the plan')
    covered = {(s['version'], s['entry']) for s in plan.get('steps', [])} | \
              {(x['version'], x['entry']) for x in plan.get('exclusions', []) if not x.get('unplanned')}
    for ver, v in versions.items():
        for e in v.get('never_called_mainnet') or []:
            if (ver, e) not in covered:
                out.append(f'{ver}:{e} is never called and neither planned nor excluded')
    for s in plan.get('steps', []):
        if s.get('pre') not in PREDICATES:
            out.append(f"{s['version']}:{s['entry']} names an unknown predicate {s.get('pre')}")
        fns = versions.get(s['version'], {})
        known = set(fns.get('called_mainnet') or []) | set(fns.get('never_called_mainnet') or [])
        if s['entry'] not in known:
            out.append(f"{s['version']}:{s['entry']} is not an exported entrypoint of that version")
    return out
