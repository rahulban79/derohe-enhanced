#!/usr/bin/env python3
"""follower.py — R36 GT-B141 (R35-GT16): the supervised proof follower coupled to the earn job.

The earn job tag-mines for the pool, but its miniblocks earn nothing until someone proves them (gt_pool_cycle
--follow). In R35 the pool sat idle for 25 epochs while the tagged miner ran. This tool keeps exactly one follower
running WHILE the earn job runs, under harness/kit/stallwatch.py (liveness = the follower's events.jsonl grows; a stall
is diagnosed, stopped and relaunched), and stops it when the earn job stops. gt_status --check --proofs-gate is the
gate on the result: last_epoch_with_proofs >= current_epoch - 1 while earn runs.

  plan     print the follower command, the stallwatch command and the coupling files (nothing started)
  watch    the coupling loop: every --every s read the earn job's liveness (its events.jsonl: an earn_tick younger
           than --earn-max-age-s, the gt_status rule); earn alive and no follower -> start stallwatch (which starts the
           follower); earn gone -> write the STOP marker (stallwatch exits, never relaunches) and stop the follower.
           R36 GT-B182: one watch per network (an flock on <state>/watch.lock: a second watch exits 2), and a watch
           exits 0 once it is 'held' (a STOP marker) with no follower left: the earn job stopped for good or a human
           ended it. Before GT-B182 a held watch looped for days and two copies ran on one run id (2026-12-05 stop).
  stop     write the STOP marker and stop the follower and its stallwatch (own processes only: the command line must
           carry this follower's run id)

  python3 -I harness/gametheory/follower.py plan  --network mainnet
  python3 -I harness/gametheory/follower.py watch --network mainnet --mainnet-confirm      # coordinator (fees)
  python3 -I harness/gametheory/follower.py watch --network sim --earn-events <sim stand-in events.jsonl> --max-loops 20
The follower's proof economics are gt_pool_cycle's (payout gate, proof budget, --payout-claim-weight 0 = the safe rule
recommended for v5 by gametheory/gt_pool_v5.md §3). Exit 0 ok · 2 refused · 5 mainnet without --mainnet-confirm.
"""
import argparse, fcntl, json, os, shlex, signal, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
HOME = Path.home()
STATE = Path(os.environ.get('GT_ROUND_STATE') or HOME / 'derohe-persist' / 'round_state')
GT_HOME = Path(os.environ.get('GT_HOME') or HOME / 'derohe-persist' / 'gt-sim')
EARN_MAX_AGE_S = 600          # gt_status: earn_job_running = the last earn_tick is younger than 600 s
STALL_S = 3600                # a follower epoch waits up to ~1 epoch for member work: one hour without events is a stall
DEFAULTS = {
    'mainnet': {'run': 'r34e-pool-mainnet-v4', 'wallets': 'm1,m2,m3,m4,m5', 'pool_version': 4, 'beacon_version': 3,
                'earn_run': 'r32-mainnet-earn'},
    'sim': {'run': 'r36-follower-sim', 'wallets': 'm1,m2,m3', 'pool_version': 4, 'beacon_version': 3, 'earn_run': None},
    'testnet': {'run': 'r36-follower-testnet', 'wallets': 'm1,m2,m3', 'pool_version': 4, 'beacon_version': 3, 'earn_run': None},
}


S_DEFAULT, S_SOURCE = 500000, 'harness/runtime/gt_pool_v4_S_20261120.json'     # the installed v4 S and its WS4 record


def follower_cmd(network, run, wallets, pool_version, beacon_version, root=ROOT, extra=(), confirm=False):
    """the gt_pool_cycle --follow command line (a list): continuous epochs (--epochs 0), proofs anchored on our miner's
    found-miniblock log, the safe payout rule. Pure."""
    c = ['nice', '-n', '15', 'python3', '-I', str(Path(root) / 'playbooks/gt_pool_cycle.py'), '--network', network,
         '--run-id', run, '--wallets', wallets, '--pool-version', str(pool_version), '--beacon-version', str(beacon_version),
         '--follow', '--chunks', '--anchor-source', 'miner-log', '--max-proofs', '40', '--epochs', '0',
         '--payout-claim-weight', '0']
    if int(pool_version) >= 4:      # gt_pool_cycle validates the install arguments even when the run reuses its pool
        c += ['--S', str(S_DEFAULT), '--S-source', S_SOURCE]
    if network == 'mainnet' and confirm:
        c.append('--mainnet-confirm')
    return c + list(extra)


def files(label):
    d = STATE / label
    return {'dir': d, 'cmd': d / 'follow.cmd', 'done': d / 'follow.DONE', 'stop': d / 'follow.STOP', 'log': d / 'stallwatch.log',
            'out': d / 'follow.out'}


def stallwatch_cmd(match, f, work, root=ROOT):
    """the stallwatch command supervising the follower (relaunch on DEAD / STALLED, exit on DONE / STOP). Pure."""
    return ['python3', '-I', str(Path(root) / 'harness/kit/stallwatch.py'), '--match', match, '--cmd-file', str(f['cmd']),
            '--work', str(work), '--done', str(f['done']), '--stop', str(f['stop']), '--stall-s', str(STALL_S),
            '--group', '--log', str(f['log'])]


def earn_alive(lines, now, max_age=EARN_MAX_AGE_S):
    """True when the newest earn_tick of an earn events.jsonl (lines) is younger than max_age seconds at `now` (epoch
    seconds). A line that does not parse is skipped; no tick -> False. Pure."""
    last = None
    for ln in lines:
        try:
            e = json.loads(ln)
        except ValueError:
            continue
        if e.get('kind') == 'earn_tick' and e.get('ts'):
            last = e['ts']
    if last is None:
        return False
    t = time.mktime(time.strptime(last[:19], '%Y-%m-%dT%H:%M:%S'))
    return 0 <= now - t < max_age


def decide(earn, follower, stopped):
    """the coupling decision: 'start' (earn alive, no follower, no STOP), 'stop' (earn gone, a follower runs), 'keep'
    (both alive), 'idle' (neither), 'held' (a STOP marker: a human ended it; never restarted by the loop). Pure."""
    if stopped:
        return 'held' if not (follower and not earn) else 'stop'
    if earn and not follower:
        return 'start'
    if follower and not earn:
        return 'stop'
    return 'keep' if earn else 'idle'


def own_pids(token):
    """pids of this user's processes whose command line carries `token` (the follower's run id) and is a gt_pool_cycle
    or stallwatch command: never a foreign process."""
    try:
        out = subprocess.run(['ps', '-U', str(os.getuid()), '-o', 'pid=,command='], capture_output=True, text=True,
                             timeout=20).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    pids = []
    for ln in out.splitlines():
        ln = ln.strip()
        if not ln or token not in ln or ('gt_pool_cycle.py' not in ln and 'stallwatch.py' not in ln):
            continue
        pid = int(ln.split(None, 1)[0])
        if pid != os.getpid():
            pids.append(pid)
    return pids


def watch_lock(path):
    """R36 GT-B182: take an exclusive non-blocking flock on `path` (created) and return the open file (keep it open
    for the watch's life; the lock ends with the process), or None when another watch holds it."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fh = open(path, 'a+')
    try:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        fh.close()
        return None
    fh.seek(0)
    fh.truncate()
    fh.write(f'{os.getpid()}\n')
    fh.flush()
    return fh


def stop_pids(pids, cmdline=None):
    """stop the follower and its stallwatch with SIGTERM: gt_pool_cycle turns it into SystemExit so its finally stops
    the wallets and miners it started (before R36 a TERM orphaned them; SIGINT is ignored by a job sh starts in the
    background, measured on the sim). cmdline is kept for the caller's logging."""
    for pid in pids:
        try:
            c = cmdline(pid) if cmdline else subprocess.run(['ps', '-o', 'command=', '-p', str(pid)], capture_output=True,
                                                            text=True, timeout=20).stdout
            os.kill(pid, signal.SIGTERM)   # gt_pool_cycle turns SIGTERM into SystemExit (its finally runs)
        except (OSError, subprocess.SubprocessError):
            pass


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('cmd', choices=['plan', 'watch', 'stop'])
    ap.add_argument('--network', choices=list(DEFAULTS), default='sim')
    ap.add_argument('--run-id', default=None, help='the gt_pool_cycle run (the pool it follows)')
    ap.add_argument('--wallets', default=None)
    ap.add_argument('--pool-version', type=int, default=None)
    ap.add_argument('--earn-events', default=None, help='the earn job events.jsonl (mainnet default: GT_HOME/runs/<earn run>)')
    ap.add_argument('--every', type=int, default=60)
    ap.add_argument('--max-loops', type=int, default=0, help='watch: stop after N loops (0 = until held with no follower left: the earn job stopped for good, GT-B182)')
    ap.add_argument('--extra', default='', help='extra gt_pool_cycle arguments (sim: --miner-spec ...)')
    ap.add_argument('--mainnet-confirm', action='store_true')
    a = ap.parse_args(argv)
    d = DEFAULTS[a.network]
    run = a.run_id or d['run']
    label = f'r36_follower_{a.network}'
    f = files(label)
    cmd = follower_cmd(a.network, run, a.wallets or d['wallets'], a.pool_version or d['pool_version'], d['beacon_version'],
                       extra=shlex.split(a.extra), confirm=a.mainnet_confirm)
    match = f'gt_pool_cycle.py --network {a.network} --run-id {run}'
    work = GT_HOME / 'runs' / run / 'events.jsonl'
    ev = Path(a.earn_events) if a.earn_events else (GT_HOME / 'runs' / d['earn_run'] / 'events.jsonl' if d['earn_run'] else None)
    plan = {'row': 'GT-B141', 'network': a.network, 'follower': ' '.join(cmd), 'match': match,
            'stallwatch': ' '.join(stallwatch_cmd(match, f, work)), 'earn_events': str(ev) if ev else None,
            'files': {k: str(v) for k, v in f.items()}, 'gate': 'gt_status.py --check --proofs-gate'}
    if a.cmd == 'plan':
        print(json.dumps(plan, indent=1))
        return 0
    if a.network == 'mainnet' and not a.mainnet_confirm:
        print('mainnet needs --mainnet-confirm (the follower pays proof fees; D-GT-4); nothing done. Use plan.')
        return 5
    f['dir'].mkdir(parents=True, exist_ok=True)
    if a.cmd == 'stop':
        f['stop'].write_text('stopped by follower.py stop\n')
        stop_pids(own_pids(run))
        print('stopped')
        return 0
    if ev is None:
        print('watch needs --earn-events (the earn job events.jsonl) off mainnet; nothing done')
        return 2
    lock = watch_lock(f['dir'] / 'watch.lock')          # R36 GT-B182: one watch per network
    if lock is None:
        print(f"another follower watch holds {f['dir'] / 'watch.lock'}; nothing done (GT-B182: one watch per network)")
        return 2
    f['cmd'].write_text(f'cd {shlex.quote(str(ROOT))} && exec {" ".join(shlex.quote(x) for x in cmd)} >> {shlex.quote(str(f["out"]))} 2>&1\n')
    if f['stop'].exists():
        f['stop'].unlink()                         # a new watch is a new decision: the earlier STOP was the last one's
    loops = 0
    while True:
        try:
            lines = ev.read_text().splitlines()[-200:]
        except OSError:
            lines = []
        earn = earn_alive(lines, time.time())
        pids = own_pids(run)
        act = decide(earn, bool(pids), f['stop'].exists())
        print(json.dumps({'ts': time.strftime('%Y-%m-%dT%H:%M:%S'), 'earn': earn, 'follower_pids': len(pids), 'action': act}),
              flush=True)
        if act == 'start':
            with open(f['log'], 'a') as lg:
                subprocess.Popen(stallwatch_cmd(match, f, work), stdout=lg, stderr=lg, stdin=subprocess.DEVNULL,
                                 start_new_session=True, cwd=str(ROOT))
        elif act == 'stop':
            f['stop'].write_text('earn job stopped: the follower stops with it\n')
            stop_pids(pids)
        elif act == 'held' and not pids:                 # R36 GT-B182: ended for good, nothing left to stop
            print(json.dumps({'ts': time.strftime('%Y-%m-%dT%H:%M:%S'), 'action': 'exit', 'why': 'held by a STOP marker, no follower left'}),
                  flush=True)
            return 0
        loops += 1
        if a.max_loops and loops >= a.max_loops:
            return 0
        time.sleep(a.every)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
