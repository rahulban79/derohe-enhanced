#!/usr/bin/env python3
"""b112_campaign.py — R36 GT-B112: the measurement campaign of the prize-game payoff spread.

GT-B112: telling the corrected expectation (sizing.viability_n) from the realized game payoffs at 2 sigma needs >= 4
full game cycles; R34 has 2 (gt_payoff_spread_mainnet.json). This tool runs N more full cycles on the INSTALLED
contracts (no install: the run id whose state holds the SCIDs), audits each against the chain (cycle_audit --write,
mainnet --pin: single-source), and recomputes the spread with its 2-sigma verdict (payoff_spread.verdict) over every
eligible cycle of the network, written as gt_payoff_spread_<network>.json (through the record outbox).

  python3 -I harness/gametheory/b112_campaign.py --network sim --run-id R --wallets W --plan P --cycles 2 [--cycle-arg ...]
  python3 -I harness/gametheory/b112_campaign.py --network mainnet --dry-run           # the exact commands, nothing run
  python3 -I harness/gametheory/b112_campaign.py --network mainnet --mainnet-confirm   # coordinator: ~4.1 h per cycle
Each cycle is one gt_cycle process (its own exit code; a failed cycle stops the campaign, no retry). The verdict is
NOT-DECIDABLE below --cycles-required full cycles. Exit 0 every cycle and the verdict ran · 3 a cycle or an audit failed ·
5 mainnet without --mainnet-confirm.
"""
import argparse, json, shlex, shutil, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / 'playbooks'))

# the R34 cycle-2 generation (gt_cycle_mainnet_20261121T010441: attest v4, audit v3.4, prize v3.2, service v3.1), whose
# SCIDs the run r34e-mainnet-v4 holds; the same flags replay it with nothing installed (deploy reuses every SCID)
MAINNET = {'run': 'r34e-mainnet-v4', 'wallets': 'm1,m2,m3,m4,m5', 'plan': str(Path.home() / 'derohe-persist/round_state/r36_L8/b112_plan_mainnet.json'),   # gt_plan_mainnet + 1 audit round
           'args': ['--attest-version', '4', '--attest-minfrom', '7927756', '--attest-v3-run', 'r34-mainnet-v3',
                    '--audit-version', '3.4', '--audit-v33-run', 'r34-mainnet-v3', '--prize-version', 'v3.2',
                    '--service-version', 'v3.1', '--with-m2', '--auditor-daemon', 'm3=127.0.0.1:20102,m5=127.0.0.1:20102',
                    '--verifier-daemon', '127.0.0.1:20102']}
COST_PER_CYCLE = 80000        # atomic: the R34 cycle 2 fees without installs (gt_cycle_mainnet_20261121T010441 127,392
                              # incl. 4 installs ~47k) plus the sponsor's prize residual; the plan's ~160k for 2 cycles


def cycle_cmd(network, run, wallets, plan, extra, confirm):
    """the gt_cycle command of one full cycle (a list). Pure."""
    c = ['nice', '-n', '15', 'python3', '-I', str(ROOT / 'playbooks/gt_cycle.py'), '--network', network, '--run-id', run,
         '--wallets', wallets, '--plan', plan] + list(extra)
    return c + (['--mainnet-confirm'] if network == 'mainnet' and confirm else [])


def audit_cmd(network, record):
    """cycle_audit of one record, written (mainnet pinned to node 1: a single-source audit). Pure."""
    return ['nice', '-n', '15', 'python3', '-I', str(ROOT / 'harness/gametheory/cycle_audit.py'), '--record', str(record),
            '--write', '--no-metrics'] + (['--pin'] if network == 'mainnet' else [])


def new_records(before, after):
    """the cycle records that appeared during one cycle (names in `after` not in `before`). Pure."""
    return sorted(set(after) - set(before))


FIRST_WINDOW = 290            # gt_cycle m1_claim: the first wallet claims its normal miniblocks of the last ~300 heights


def first_mined(miners_by_h, address):
    """normal miniblocks (gtlib.m1_slots: the final integrator slot excluded) of `address` over the scanned headers
    {h: [miner addresses]}. Pure."""
    import gtlib
    return sum(sum(1 for x in gtlib.m1_slots(ms) if x == address) for ms in miners_by_h.values())


def wait_first_mined(network, first, timeout_s, poll_s=60):
    """R36 GT-B112: a cycle counts for the spread only when every plan contract is played (payoff_spread: cycle_audit
    not_played empty); gt_cycle's M1 claim is played only when the FIRST wallet mined normal miniblocks in the last
    ~300 heights. Read-only: the first wallet's address (cycle_audit.wallet_addresses) and DERO.GetBlock headers.
    Returns (count, address-known); waits up to timeout_s for count > 0."""
    import time
    import gtlib
    sys.path.insert(0, str(ROOT / 'harness/gametheory'))
    import cycle_audit
    addr = cycle_audit.wallet_addresses([first], network).get(first)
    if not addr:
        return 0, False
    d = gtlib.NETWORKS[network]['daemon']
    t_end = time.time() + timeout_s
    while True:
        h = int(gtlib.rpc_call(d, 'DERO.GetInfo')['height'])
        mb = {x: gtlib.rpc_call(d, 'DERO.GetBlock', {'height': x})['block_header'].get('miners', [])
              for x in range(max(2, h - FIRST_WINDOW), h - 2)}
        k = first_mined(mb, addr)
        if k > 0 or time.time() > t_end:
            return k, True
        time.sleep(poll_s)


def records(network):
    import gtlib
    return {p.name: p for p in gtlib.runtime_records(f'gt_cycle_{network}_2*.json')}


def spread(network, model_runs, required):
    """payoff_spread over the union of the tree's and the outbox's cycle + audit records (a temp runtime dir)."""
    import gtlib
    tmp = Path(tempfile.mkdtemp(prefix='b112_'))
    for pat in (f'gt_cycle_{network}_2*.json', f'gt_cycle_audit_{network}_2*.json'):
        for p in gtlib.runtime_records(pat):
            shutil.copy(p, tmp / p.name)
    argv = ['--runtime', str(tmp), '--network', network, '--cycles-required', str(required), '--out', str(tmp / 'out.json')]
    for r, (av, pv) in model_runs.items():
        argv += ['--model-run', f'{r}={av}:{pv}']
    sys.path.insert(0, str(ROOT / 'harness/gametheory'))
    import payoff_spread
    rc = payoff_spread.main(argv)
    out = json.loads((tmp / 'out.json').read_text()) if (tmp / 'out.json').exists() else None
    shutil.rmtree(tmp, ignore_errors=True)
    return rc, out


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--network', choices=['sim', 'testnet', 'mainnet'], default='sim')
    ap.add_argument('--run-id', default=None)
    ap.add_argument('--wallets', default=None)
    ap.add_argument('--plan', default=None)
    ap.add_argument('--cycles', type=int, default=2)
    ap.add_argument('--cycles-required', type=int, default=4)
    ap.add_argument('--cycle-arg', action='append', default=[], help='an extra gt_cycle argument string (shell-split)')
    ap.add_argument('--model', default='34:32', help='AVER:PVER of the run for viability_n (default the R34 v4 generation)')
    ap.add_argument('--first-mined-wait-s', type=int, default=7200, help='before each cycle: wait this long for the first '
                    'wallet to have normal miniblocks in the last ~300 heights (else its M1 claim is skipped and the cycle '
                    'is not a full game); 0 = do not check')
    ap.add_argument('--verdict-only', action='store_true', help='no cycle: recompute the spread and its verdict')
    ap.add_argument('--dry-run', action='store_true')
    ap.add_argument('--mainnet-confirm', action='store_true')
    a = ap.parse_args(argv)
    mn = a.network == 'mainnet'
    run = a.run_id or (MAINNET['run'] if mn else 'r36-b112-sim')
    wallets = a.wallets or (MAINNET['wallets'] if mn else 'm1,m2,m3')
    plan = a.plan or (MAINNET['plan'] if mn else None)
    extra = [x for s in a.cycle_arg for x in shlex.split(s)] or (MAINNET['args'] if mn else [])
    av, pv = (int(x) for x in a.model.split(':'))
    models = {run: (av, pv)}
    if plan is None and not a.verdict_only:
        print('--plan is required off mainnet; nothing done')
        return 2
    cmds = [cycle_cmd(a.network, run, wallets, plan, extra, a.mainnet_confirm) for _ in range(a.cycles)]
    if a.dry_run:
        print(json.dumps({'row': 'GT-B112', 'network': a.network, 'cycles': a.cycles, 'cycle_cmd': ' '.join(cmds[0]) if cmds else None,
                          'audit_cmd': ' '.join(audit_cmd(a.network, '<the new gt_cycle record>')),
                          'verdict': f'payoff_spread --network {a.network} --model-run {run}={av}:{pv} --cycles-required {a.cycles_required}',
                          'expected_cost_atomic': COST_PER_CYCLE * a.cycles if mn else 0}, indent=1))
        return 0
    if mn and not a.mainnet_confirm:
        print('mainnet needs --mainnet-confirm (each cycle spends fees and the sponsor prize; D-GT-4); nothing done')
        return 5
    rc_all = 0
    if not a.verdict_only:
        for k, c in enumerate(cmds):
            if a.first_mined_wait_s:
                first = wallets.split(',')[0]
                mined, known = wait_first_mined(a.network, first, a.first_mined_wait_s)
                print(json.dumps({'cycle': k + 1, 'first_wallet': first, 'first_mined_300': mined, 'address_known': known}), flush=True)
                if not mined:
                    print(f'{first} mined no normal miniblock in the last ~300 heights: its M1 claim would be skipped and the '
                          f'cycle would not count (point the earn miner at {first}); stopped before the cycle')
                    return 4
            before = records(a.network)
            rc = subprocess.run(c, cwd=str(ROOT)).returncode
            new = new_records(before, records(a.network))
            print(json.dumps({'cycle': k + 1, 'rc': rc, 'records': new}), flush=True)
            if rc != 0 or not new:
                return 3
            after = records(a.network)
            for n in new:
                arc = subprocess.run(audit_cmd(a.network, after[n]), cwd=str(ROOT), stdout=subprocess.DEVNULL).returncode
                print(json.dumps({'audit': n, 'rc': arc}), flush=True)
                if arc != 0:
                    return 3
    rc, out = spread(a.network, models, a.cycles_required)
    if out is None:
        return 3
    import gtlib
    f = gtlib.write_record(f'harness/runtime/gt_payoff_spread_{a.network}.json', json.dumps(out, indent=1, sort_keys=True) + '\n')
    print(json.dumps({'file': f.name, 'cycles': len(out['cycles']), 'verdict': out['verdict']}, indent=1))
    return rc_all if rc in (0, 2) else 3


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
