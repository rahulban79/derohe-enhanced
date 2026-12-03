#!/usr/bin/env python3
"""gt_r36_steps.py — R36 lane L8: the five approved mainnet steps (child D-GT-95, parent D-58), one command each.

The user approved GT-B86, GT-B83, GT-B141, GT-B112 and B361 and raised the R36 budget to 400,000 atomic
(harness/runtime/gt_round_budget_r36.json). Every step below ran first on the local sim chain; its record is named in
SIM. This runner only strings together the playbooks' own commands (each keeps its own gates: budget, ban guard,
R4, audit manifest, journals) and stops at the first non-zero exit.

  python3 -I playbooks/gt_r36_steps.py list
  python3 -I playbooks/gt_r36_steps.py GT-B86:lock --dry-run          # read-only / offline plans, nothing sent
  python3 -I playbooks/gt_r36_steps.py GT-B86:lock --mainnet-confirm  # the step itself (coordinator)
Order: GT-B86:lock -> GT-B86:close (after ul + the claim windows) -> GT-B83 -> GT-B141:keeper -> GT-B141:retire-v4 ->
GT-B141:v5 -> GT-B112 -> B361 -> GT-B141:follow (the follower holds m1..m5 while earn runs, so it is last). Exit: the failing command's exit code, 0 when every command passed.
"""
import json, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PY = ['nice', '-n', '15', 'python3', '-I']
W5 = 'm1,m2,m3,m4,m5'
RS = str(Path.home() / 'derohe-persist' / 'round_state' / 'r36_L8')
sys.path.insert(0, str(ROOT / 'playbooks'))
import gtlib  # noqa: E402
SIZING = str(Path(gtlib._recordfence().outbox()) / 'harness/runtime/gt_lock_sizing_r36.json')   # lock_sizing --write's outbox copy
POOL_V4 = ['--run-id', 'r34e-pool-mainnet-v4', '--wallets', W5, '--pool-version', '4', '--beacon-version', '3', '--S', '500000',
           '--S-source', 'harness/runtime/gt_pool_v4_S_20261120.json']
FOLLOW = ['--follow', '--chunks', '--anchor-source', 'miner-log', '--max-proofs', '40']

# step -> {'dry': [argv...], 'run': [argv...], 'cost': text, 'sim': [records]}; 'run' commands get --mainnet-confirm
STEPS = {
    'GT-B86:lock': {
        'dry': [PY + ['harness/gametheory/lock_sizing.py', '--write'],
                PY + ['playbooks/gt_pool_cycle.py', '--network', 'mainnet', '--lock-plan', '--lock-exercise', 'm1',
                      '--lock-amount', '20000', '--sizing-record', SIZING]],
        'run': [PY + ['harness/gametheory/lock_sizing.py', '--write'],
                PY + ['playbooks/gt_pool_cycle.py', '--network', 'mainnet'] + POOL_V4 +
                ['--lock-exercise', 'm1', '--lock-amount', '20000', '--lock-periods', '1', '--sizing-record', SIZING] + FOLLOW + ['--epochs', '2']],
        'cost': '20,000 deposit (returned by the close) + ~1,500 fees (Lock ~235, proofs per the follow budget, Claims)',
        'sim': ['gt_pool_lockex_sim_20261128T102335.json (boost weight 29 / 11 in epochs 3 / 5, r4 ok)', 'gt_pool_sim_20261128T102335.json']},
    'GT-B86:close': {
        'dry': [PY + ['playbooks/gt_pool_close.py', '--network', 'mainnet', '--dry-run', '--wallets', W5]],
        'run': [PY + ['playbooks/gt_pool_close.py', '--network', 'mainnet', '--run-id', 'r36-b86-close-mainnet', '--wallets', W5,
                      '--cycle-run', 'r34e-pool-mainnet-v4']],
        'cost': 'Unlock ~229 + a Rollover ~600 per expired pot + the rollover make-whole Fund (a few atomic grossed up)',
        'sim': ['gt_pool_close_sim_20261128T104046.json (Unlock 20,000 + 6 Rollovers, rollover_makewhole [] owed 0 with all-operator credits, ok)']},
    'GT-B83': {
        'dry': [PY + ['playbooks/gt_cycle.py', '--network', 'mainnet', '--run-id', 'r36-mainnet-v35', '--wallets', W5,
                      '--plan', f'{RS}/b83_plan_mainnet.json', '--contracts', 'audit', '--audit-version', '3.5', '--audit-v33-run',
                      'r34-mainnet-v3', '--audit-tasks', '1', '--audit-pw', '1', '--audit-work-follow', '--audit-work-depth', '8',
                      '--audit-follow-s', '7200', '--auditor-daemon', 'm3=127.0.0.1:20102,m5=127.0.0.1:20102',
                      '--verifier-daemon', '127.0.0.1:20102,127.0.0.1:50102', '--dry-run']],
        'run': [PY + ['playbooks/gt_cycle.py', '--network', 'mainnet', '--run-id', 'r36-mainnet-v35', '--wallets', W5,
                      '--plan', f'{RS}/b83_plan_mainnet.json', '--contracts', 'audit', '--audit-version', '3.5', '--audit-v33-run',
                      'r34-mainnet-v3', '--audit-tasks', '1', '--audit-pw', '1', '--audit-work-follow', '--audit-work-depth', '8',
                      '--audit-follow-s', '7200', '--auditor-daemon', 'm3=127.0.0.1:20102,m5=127.0.0.1:20102',
                      '--verifier-daemon', '127.0.0.1:20102,127.0.0.1:50102']],
        'cost': '~8,000-15,000: Anchor 229 + Work / WorkParent ~1,450 each (depth <= 8) + Post bounty 1,000 (paid to our auditors) '
                '+ entry fees (efee burned) + bond (returned) + commit / reveal / settle / withdraw fees',
        'sim': ['gt_cycle_sim_20261128T023833.json (pw 1, credits proven before Post, 2/2 auditors entered, C1 VERIFIED)']},
    'GT-B141:keeper': {
        'dry': [PY + ['playbooks/gt_pool_close.py', '--network', 'mainnet', '--mode', 'keeper', '--dry-run', '--wallets', W5]],
        'run': [PY + ['playbooks/gt_pool_close.py', '--network', 'mainnet', '--mode', 'keeper', '--run-id', 'r36-keeper-mainnet-v4',
                      '--wallets', W5, '--cycle-run', 'r34e-pool-mainnet-v4']],
        'cost': '~600 per Rollover (epochs 19,910..19,918 open from 7,966,100) + ~237 per Claim of ours',
        'sim': ['gt_pool_close_sim_20261128T114717.json (mode keeper: Rollover sent, the open Unlock NOT sent, ok)']},
    'GT-B141:retire-v4': {
        'dry': [PY + ['playbooks/gt_pool_close.py', '--network', 'mainnet', '--mode', 'retire', '--dry-run', '--wallets', W5]],
        'run': [PY + ['playbooks/gt_pool_close.py', '--network', 'mainnet', '--mode', 'retire', '--run-id', 'r36-retire-mainnet-v4',
                      '--wallets', W5, '--cycle-run', 'r34e-pool-mainnet-v4']],
        'cost': 'fees only (Claims / Unlock / Rollovers); exit 3 until install_ok (no stake, no duty, no open claim of ours)',
        'sim': ['gt_pool_close_sim_20261128T115113.json (mode retire: Unlock + Rollover, install_ok True, 7,200 stranded listed)']},
    'GT-B141:v5': {
        'dry': [PY + ['playbooks/gt_pool_cycle.py', '--network', 'mainnet', '--run-id', 'r36-pool-mainnet-v5', '--wallets', W5,
                      '--pool-version', '5', '--beacon-version', '3', '--S', '500000', '--S-source',
                      'harness/runtime/gt_pool_v4_S_20261120.json', '--PF', '1700', '--sponsor', '10000', '--dry-run']],
        'run': [PY + ['playbooks/gt_pool_cycle.py', '--network', 'mainnet', '--run-id', 'r36-pool-mainnet-v5', '--wallets', W5,
                      '--pool-version', '5', '--beacon-version', '3', '--S', '500000', '--S-source',
                      'harness/runtime/gt_pool_v4_S_20261120.json', '--PF', '1700', '--sponsor', '10000',
                      '--payout-claim-weight', '0'] + FOLLOW + ['--epochs', '1']],
        'cost': '~65,000: v5 install 28,330 + beacon v3 install 5,686 (the sim install fees, same fee rule) + Register 5 x (1,000 + 600) + Fund 10,000 + 600 + one epoch of proofs (13-19k on the sim)',
        'sim': ['gt_pool_sim_20261128T103456.json', 'gt_pool_sim_20261128T104421.json (pool v5 029e9fba65d3 installed, 2 epochs, pool_audit PASS on the 10,000 base)']},
    'GT-B141:follow': {
        'dry': [PY + ['harness/gametheory/follower.py', 'plan', '--network', 'mainnet', '--run-id', 'r36-pool-mainnet-v5',
                      '--pool-version', '5']],
        'run': [PY + ['harness/gametheory/follower.py', 'watch', '--network', 'mainnet', '--run-id', 'r36-pool-mainnet-v5',
                      '--pool-version', '5']],
        'cost': 'proof fees inside the payout gate (safe rule: a walk only when its v5 refund covers it); runs while earn runs',
        'sim': ['gt_follower_sim_20261128T114800.json (start / keep / stop with the earn stand-in, 0 orphans)']},
    'GT-B112': {
        'dry': [PY + ['harness/gametheory/b112_campaign.py', '--network', 'mainnet', '--cycles', '2', '--dry-run']],
        'run': [PY + ['harness/gametheory/b112_campaign.py', '--network', 'mainnet', '--cycles', '2']],
        'cost': '~160,000 (2 full cycles on the installed generation, ~4.1 h each; fees + the sponsor prize residual)',
        'sim': ['gt_cycle_sim_20261128T032326.json', 'gt_cycle_sim_20261128T033912.json', 'gt_payoff_spread_sim.json (2 full cycles counted, verdict NOT-DECIDABLE < 4)']},
    'B361': {
        'dry': [PY + ['harness/gametheory/payment_proof_rt.py', '--network', 'mainnet', '--run-id', 'r36-b361-mainnet', '--verify-daemon',
                      '127.0.0.1:20102', '--preflight', 'harness/runtime/payment_proof_rt_sim_20261128T100425.json', '--dry-run']],
        'run': [PY + ['harness/gametheory/payment_proof_rt.py', '--network', 'mainnet', '--run-id', 'r36-b361-mainnet', '--verify-daemon',
                      '127.0.0.1:20102', '--preflight', 'harness/runtime/payment_proof_rt_sim_20261128T100425.json']],
        'cost': '1 atomic (stays with our receiver) + one transfer fee (~300)',
        'sim': ['payment_proof_rt_sim_20261128T100425.json (authenticated 1 of 1, wrong amount refused no_match)']},
}
# R36 GT-B112 (2026-11-29): the follower holds m1..m5 for as long as earn runs, so it starts LAST (after every step
# that serves those wallets); it ran before GT-B112 once and the two jobs served the same wallet files
ORDER = ['GT-B86:lock', 'GT-B86:close', 'GT-B83', 'GT-B141:keeper', 'GT-B141:retire-v4', 'GT-B141:v5',
         'GT-B112', 'B361', 'GT-B141:follow']
MAINNET_BINS = ['gt-wallet', 'gt-dero-miner']   # every gt binary a mainnet playbook starts (gt-simulator is sim-only)
CONFIRM_FREE = ('lock_sizing.py',)        # offline tools that take no --mainnet-confirm


def commands(step, dry, confirm):
    """the argv list of one step. 'run' commands carry --mainnet-confirm when confirmed (offline tools never). Pure."""
    s = STEPS[step]
    if dry:
        return [list(c) for c in s['dry']]
    return [list(c) + (['--mainnet-confirm'] if confirm and not any(x.endswith(CONFIRM_FREE) for x in c) else []) for c in s['run']]


def main(argv):
    if not argv or argv[0] in ('-h', '--help'):
        print(__doc__)
        return 0
    if argv[0] == 'list':
        print(json.dumps([{'step': k, 'cost': STEPS[k]['cost'], 'sim': STEPS[k]['sim'],
                           'dry': [' '.join(c) for c in commands(k, True, False)],
                           'run': [' '.join(c) for c in commands(k, False, True)]} for k in ORDER], indent=1))
        return 0
    step, flags = argv[0], set(argv[1:])
    if step not in STEPS or not flags <= {'--dry-run', '--mainnet-confirm'} or len(flags) != 1:
        print(f'usage: gt_r36_steps.py <{"|".join(ORDER)}> --dry-run | --mainnet-confirm')
        return 2
    # R36 GT-B86:close (2026-11-29): the close dry-run passed while its confirmed run refused at once on a stale
    # gt-wallet (config/version.go changed after the build), and GT-B141:v5 then on a stale gt-dero-miner. Both modes now
    # check every mainnet binary first, so a dry-run predicts the refusal.
    st = gtlib.stale_bins(names=MAINNET_BINS)
    if st:
        print(f'{step}: stale gt binaries {[b for b, _ in st]} (newest source {[x for _, x in st]}): rebuild before this step')
        return 3
    for c in commands(step, '--dry-run' in flags, '--mainnet-confirm' in flags):
        print('+ ' + ' '.join(c), flush=True)
        rc = subprocess.run(c, cwd=str(ROOT)).returncode
        if rc != 0:
            print(f'{step}: exit {rc} from {c[5] if len(c) > 5 else c}; stopped')
            return rc
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
