#!/usr/bin/env python3
"""gt_earn.py — r32 (artifacts/dero-game-theory-rft.md D-GT-4): earn the first coins of a NEW gt wallet by mining.

The user (2026-11-15): "first some coins needs to be earned for those new wallets through automated mining through
pipelines of round 32". On the sim chain this is part of gt_playbook.py (`all`). On mainnet it is this script, and every
mainnet action runs ONLY with --mainnet-confirm, which the user passes (this session's permission system refused the
mainnet registration and the removal of that gate; both stay the user's, rft §0.4 D-GT-4).

  python3 -I playbooks/gt_earn.py --wallet m1 --plan                       # read-only: the plan + time-to-coins estimate
  python3 -I playbooks/gt_earn.py --wallet m1 --mainnet-confirm [--threads 8] [--cpu-max 80] [--target-dero 1.0]
      1. the wallet ~/dero-wallets/gt/mainnet/<name>.db (created if missing; seed never printed; banguard-checked)
      2. registration: the txid ground to 3 zero bytes (gt-wallet register --pow-threads), sent to the local derod RPC
      3. a pipeline-owned miner (gt-dero-miner, nice 15, capped threads) mining to that wallet via 127.0.0.1:10100
      4. every 60 s: the wallet balance (gt-wallet balance) and the miniblocks the chain credits to the wallet since the
         start height (DERO.GetBlock miners, compared in memory, never written) -> earn.jsonl; stops at the target
Watched run (the recipe; DONE only on success, so a crash is relaunched; the PoW counter is a work file):
  echo "cd ~/derohe-Release151 && python3 -I playbooks/gt_earn.py --wallet m1,m2 --mainnet-confirm --rebuild ... >> earn.log 2>&1 && touch earn.DONE" > earn.cmd
  python3 -I harness/kit/stallwatch.py --match 'gt_earn.py --wallet m1,m2' --cmd-file earn.cmd --work <run>/events.jsonl \
      --work <run>/pow_m1.json --work <run>/pow_m2.json --done earn.DONE --stall-s 3600 --log earn.watch.log
Never: the user's own address (banguard), derod start/stop/renice, the user's launchd miner or bin/, ~/dero-data,
P2P 11011. Exit 0 target reached / plan printed · 5 --mainnet-confirm missing · 6 banned address · 1 error.
"""
import argparse, json, os, signal, subprocess, sys, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gtlib  # noqa: E402
from gtlib import banguard, rpc_call  # noqa: E402

ROOT = gtlib.ROOT


# r32 earn-run bug 2 (main session 2026-11-15 03:51): a stallwatch relaunch killed gt_earn but not its gt-wallet
# register child, which still sent m2's registration; the relaunch then ground 33.1M tries again and was refused with
# -32098 'address already registered'. Now (1) the register child dies with gt_earn (SIGTERM handler, own session
# group), (2) 'already registered' counts as success, (3) the PoW counter is mirrored into events.jsonl (pow_tick every
# 30 s), so the default work file shows the grind's progress.
CHILD = {'p': None}
# r32a (main session 2026-11-15 14:28): a SIGTERM to gt_earn raised SystemExit past rotate(), whose miner (a detached
# nohup child recorded in state.json) kept mining; a relaunch would keep it (start_proc is idempotent per NAME) and start
# a second miner for another wallet. Now the handler and rotate() stop every recorded miner (stop_miners).
RUN = {'run': None}


def stop_miners(run, keep=None):
    """stop every recorded mainnet-miner-* process of this run except `keep`; returns the names stopped"""
    out = []
    for name in sorted((run.state.get('procs') or {})):
        if name.startswith('mainnet-miner-') and name != keep and gtlib.stop_proc(run, name):
            out.append(name)
    return out


def _term(signum, frame):
    if RUN['run'] is not None:
        stop_miners(RUN['run'])
    p = CHILD['p']
    if p is not None and p.poll() is None:
        try:
            os.killpg(p.pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            p.terminate()
    raise SystemExit(128 + signum)


def register_outcome(rc, stdout, stderr):
    """('sent', record) · ('already', None) · ('error', text) for one gt-wallet register exit. Pure."""
    if rc == 0:
        try:
            rec = json.loads(stdout.strip().splitlines()[-1])
            return ('already', None) if rec.get('already_registered') else ('sent', rec)
        except (ValueError, IndexError):
            return 'error', 'unreadable register output'
    if 'already registered' in (stderr or '') or '-32098' in (stderr or ''):
        return 'already', None
    return 'error', (stderr or '').strip()[-300:]


def register_wallet(run, name, argv, env, progress, tick_s=30):
    """run gt-wallet register in its own process group, mirror its PoW counter into events.jsonl, classify the exit."""
    p = subprocess.Popen(['nice', '-n', '15'] + argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
                         start_new_session=True)
    CHILD['p'] = p
    last = time.time()
    while p.poll() is None:
        time.sleep(1)
        if time.time() - last >= tick_s:
            last = time.time()
            try:
                tries = json.loads(Path(progress).read_text()).get('tries')
            except (OSError, ValueError):
                tries = None
            run.event('pow_tick', wallet=name, tries=tries)
    out, err = p.communicate()
    CHILD['p'] = None
    kind, rec = register_outcome(p.returncode, out, err)
    if kind == 'sent':
        run.event('registered_sent', wallet=name, txid=rec['txid'][:16], pow_tries=rec.get('pow_tries'),
                  pow_seconds=round(rec.get('pow_seconds', 0), 1))
    elif kind == 'already':
        run.event('already_registered', wallet=name, note='the node says registered (an earlier send landed): success')
    return {'outcome': kind, 'detail': rec}


def pick_next(names, bals, target, i, targets=None):
    """r32 run-7 lesson: the next slice goes to the wallet furthest below target (the last measured balances); a wallet
    already at target never gets a slice (round-robin wasted a 20-min slice on m1 at 1.199 while m2 sat at 0.95).
    With no balance known yet it is plain round-robin. r32a (2026-11-16 05:05): `targets` = the next ladder step's need
    per wallet (gt_ladder writes earn_targets.json); the wallet furthest below ITS need goes first (step 5 waited on the
    sponsor m1 while the poorest-first rotation mined m5, already above its need); when every wallet meets its need the
    global target applies again (poorest first)."""
    unknown = [n for n in names if bals.get(n) is None]
    for tier in ((targets or {}), {}):
        t = {n: int(tier.get(n, target)) for n in names}
        below = [n for n in names if bals.get(n) is not None and bals[n] < t[n]]
        if tier and not below:
            continue
        if below and not unknown:
            return max(below, key=lambda n: (t[n] - bals[n], -names.index(n)))
        break
    pool = unknown or names
    return pool[i % len(pool)]


LADDER_STATE = ('runs', 'r32a-mainnet-ladder-driver', 'state.json')


def targets_live(doc, done):
    """r34 GT-B12: the targets of a ladder step still to play, or {} for a step the ladder already finished (the R32a
    ladder ended with step 5 done and left earn_targets.json behind; the rotation kept ordering by step 5's needs).
    Pure."""
    if not isinstance(doc, dict):
        return {}
    step = doc.get('step')
    if step is not None and int(step) in {int(x) for x in done or []}:
        return {}
    return {k: int(v) for k, v in (doc.get('targets_atomic') or {}).items()}


def read_targets():
    """{wallet: atomic} from <GT_HOME>/mainnet/earn_targets.json (written by gt_ladder), or {} (also when the step it
    names is in the ladder's done list)."""
    p = gtlib.GT_HOME / 'mainnet' / 'earn_targets.json'
    try:
        doc = json.loads(p.read_text())
    except (OSError, ValueError):
        return {}
    try:
        done = json.loads(gtlib.GT_HOME.joinpath(*LADDER_STATE).read_text()).get('ladder', {}).get('done', [])
    except (OSError, ValueError, AttributeError):
        done = []
    try:
        return targets_live(doc, done)
    except (TypeError, ValueError, AttributeError):
        return {}


def chain_credits(rpc_fn, lo, hi, addrs):
    """{wallet: atomic} the chain credits to each wallet over the settled heights [lo, hi], by the consensus split the
    chain audit uses (cycle_audit.chain_mined: each normal miniblock gets (base reward + the block's tx fees) //
    len(miniblocks); the final share of a 10-miniblock block is the integrator's). r33 GT-B17: the counter used
    reward // 10 and missed the fee share (lesson 32). r34 CRIT-06: NOT display only. The earn_tick sums feed
    sizing.measured_rate (gt_earn_mainnet.json measured_dero_per_day), so every tick names this counter
    (gtlib.EARN_COUNTER) and its launch, and a consumer counts only those ticks. Pure apart from rpc_fn (read-only
    DERO.GetBlock / DERO.GetBlockHeadersRange)."""
    if hi < lo or not addrs:
        return {w: 0 for w in addrs}
    import cycle_audit
    return cycle_audit.chain_mined(rpc_fn, lo, hi, addrs)


def lifetime_end(t0, max_hours):
    """r34 GT-B12: the earn job's end time; max_hours <= 0 means no lifetime (continuous mode: the job runs until it is
    stopped, the miner is stopped by the SIGTERM handler). Pure."""
    return float('inf') if max_hours is None or max_hours <= 0 else t0 + max_hours * 3600


def tick_fields(launch, from_height):
    """r34 CRIT-06: the fields every earn_tick carries so a consumer can tell the fee-inclusive counter and each launch
    apart (counter, launch id, the first height this launch counts). Pure."""
    return {'counter': gtlib.EARN_COUNTER, 'launch': launch, 'from_height': int(from_height)}


def wallet_mature(rc, stdout):
    """R35 GT-B154 (R35-GT29): the mature balance of one `gt-wallet balance` run, or None when it is not known: a
    non-zero exit (since R35 gt-wallet exits 1 when the daemon never connected, the wallet is not registered or the
    sync failed), no JSON line, a JSON null, or an answer that says connected/synced false. Never 0 for unknown. Pure."""
    if rc != 0:
        return None
    try:
        d = json.loads((stdout or '').strip().splitlines()[-1])
    except (IndexError, ValueError):
        return None
    if not isinstance(d, dict) or d.get('connected') is False or d.get('synced') is False:
        return None
    v = d.get('mature')
    return v if isinstance(v, int) and not isinstance(v, bool) else None


WALLET_IN_USE = 3   # R36g GT-B185: gt-wallet's exit status for a wallet another program holds (cmd/gt-wallet lock_unix.go)


def wallet_address(nm, wdir, gw, env, runner=subprocess.run, sleep=time.sleep, event=None, wait_s=1800, every_s=15):
    """R36g GT-B185 follow-up (2026-12-12 12:50: the relaunch died 4 times on `gt-wallet create: wallet file in use` while
    the user had m4 open, and the watch went STUCK). The address of a wallet file never changes, so every successful
    open refreshes <nm>.addr (0600, the private wallet dir); a held wallet (exit WALLET_IN_USE) uses that cache, and
    without a cache the start waits (every_s, at most wait_s) instead of dying. Any other failure still raises."""
    cache = Path(wdir) / f'{nm}.addr'
    fn = ['--file', str(Path(wdir) / f'{nm}.db'), '--mainnet-confirm']
    t0, told = time.time(), False
    while True:
        r = runner(['nice', '-n', '15'] + gw + ['create', '--if-missing'] + fn, capture_output=True, text=True, env=env,
                   timeout=600)
        if r.returncode == 0:
            addr = json.loads(r.stdout.strip().splitlines()[-1])['address']
            if not cache.exists() or cache.read_text().strip() != addr:
                cache.write_text(addr)
                os.chmod(cache, 0o600)
            return addr
        if r.returncode != WALLET_IN_USE:
            raise RuntimeError(r.stderr.strip()[-300:])
        if cache.exists() and cache.read_text().strip():
            if event:
                event('earn_wallet_in_use_cached', wallet=nm)
            return cache.read_text().strip()
        if not told and event:
            event('earn_wallet_in_use_wait', wallet=nm, wait_s=wait_s)
            told = True
        if time.time() - t0 > wait_s:
            raise RuntimeError(f'{nm}: wallet file in use for {wait_s} s and no cached address')
        sleep(every_s)


def read_balances(names, wdir, gw, daemon, prev, runner=subprocess.run, event=None):
    """the mature balance of each wallet (gt-wallet balance; R35 GT-B154: unreadable = None, never 0). R36g GT-B185: a
    wallet whose one-opener lock is held (exit WALLET_IN_USE: a backup, the follower or the user's wallet session has
    it open) keeps its last measured balance from `prev`, so the poorest-first order holds. runner/event: injectable."""
    bals = {}
    for nn in names:
        envn = dict(os.environ, GT_WALLET_PASSWORD=(Path(wdir) / f'{nn}.pass').read_text().strip())
        r = runner(['nice', '-n', '15'] + gw + ['balance', '--daemon', daemon, '--file', str(Path(wdir) / f'{nn}.db'), '--mainnet-confirm'],
                   capture_output=True, text=True, env=envn, timeout=600)
        if r.returncode == WALLET_IN_USE:
            bals[nn] = (prev or {}).get(nn)
            if event:
                event('earn_balance_wallet_in_use', wallet=nn, kept=bals[nn])
        else:
            bals[nn] = wallet_mature(r.returncode, r.stdout)
    return bals


def slice_change(prev, nxt):
    """r34 INF-P16: True when the next slice mines another wallet (the miner is restarted only then). Pure."""
    return prev != nxt


def rotate(a, run, names, addrs, wdir, gw):
    """D-GT-5: one pipeline-owned miner rotates among the miner wallets (slice_min each) so every one earns; every
    minute the chain-credited miniblocks per wallet are recorded; it ends when each wallet holds target_dero.
    r34 INF-P16: the next wallet is picked first and the miner is restarted only when it changes (the balance reads
    between slices run while the same miner keeps mining)."""
    daemon = gtlib.NETWORKS['mainnet']['daemon']
    credited = {n: 0 for n in names}
    seen = int(rpc_call(daemon, 'DERO.GetInfo')['height'])
    launch = gtlib.earn_launch_id()
    tf = tick_fields(launch, seen + 1)
    run.event('earn_launch', wallets=list(names), **tf)
    t_end = lifetime_end(time.time(), a.max_hours)
    i = 0
    bals = {}
    cur = None
    while time.time() < t_end:
        n = pick_next(names, bals, int(a.target_dero * 100000), i, read_targets())
        i += 1
        if not slice_change(cur, n):
            run.event('miner_kept', wallet=n, note='the same wallet again: no restart')
        stop_miners(run, keep=f'mainnet-miner-{n}')    # one pipeline-owned miner at a time
        cur = n
        gtlib.start_proc(run, f'mainnet-miner-{n}', miner_argv(a, addrs[n]), env=miner_env(a))   # r33 GT-B29; R36 GT-B181 GPU
        run.event('mainnet_miner_started', wallet=n, tag=gtlib.pool_tag(addrs[n]), height=seen, threads=a.threads, cpu_max=a.cpu_max,
                  gpu=getattr(a, 'gpu', '') or None, gpu_mode=a.gpu_mode if getattr(a, 'gpu', '') else None, launch=launch)
        t_slice = time.time() + a.slice_min * 60
        while time.time() < min(t_slice, t_end):
            time.sleep(60)
            h = int(rpc_call(daemon, 'DERO.GetInfo')['height'])
            if h - 2 > seen:                          # settled heights only (seen+1 .. h-2)
                try:
                    got = chain_credits(lambda m, p: rpc_call(daemon, m, p), seen + 1, h - 2,
                                        {nn: ad for nn, ad in addrs.items() if nn in credited})
                except ValueError as e:               # r34 INF-P19: a block fee unknown: count these heights next tick
                    run.event('earn_fee_unknown', lo=seen + 1, hi=h - 2, error=str(e)[:160])
                    got = None
                if got is not None:
                    for nn, v in got.items():
                        credited[nn] += v
                    seen = h - 2
            run.event('earn_tick', mining=n, height=h, chain_credited={k: v for k, v in credited.items()}, **tf)
        bals = read_balances(names, wdir, gw, daemon, bals, event=run.event)   # R35 GT-B154; R36g GT-B185
        run.event('earn_balances', wallet_balance=bals, chain_credited=credited, **tf)
        if a.max_hours > 0 and all((b or 0) >= int(a.target_dero * 100000) for b in bals.values()):
            break                                       # continuous mode (--max-hours 0) keeps mining past the target
    stop_miners(run)
    return 0


def miner_argv(a, addr):
    """R36 GT-B181: the gt-dero-miner argv of one earn slice: CPU threads + cap, the wallet's game tag (gt_pool credit),
    and with --gpu the GPU flags (the miner keeps the tag on GPU-found miniblocks since GT-B181). Pure."""
    argv = [str(gtlib.BIN / 'gt-dero-miner'), f'--wallet-address={addr}', f"--daemon-rpc-address={gtlib.NETWORKS['mainnet']['getwork']}",
            f'--mining-threads={a.threads}', f'--cpu-max={a.cpu_max}', '--node-rpc-address=off', f'--game-tag={gtlib.pool_tag(addr)}']
    if getattr(a, 'gpu', ''):
        argv += [f'--gpu={a.gpu}', f'--gpu-mode={a.gpu_mode}', f'--gpu-max={a.gpu_max}']
    return argv


def miner_env(a):
    """R36 GT-B181: the miner's environment: DERO_GSPLIT only with --gpu and --gsplit (None = inherit). Pure."""
    if getattr(a, 'gpu', '') and getattr(a, 'gsplit', ''):
        return dict(os.environ, DERO_GSPLIT=a.gsplit)
    return None


def wallet_env(wdir, name):
    """R36h GT-B200: (env, gt-wallet file args) for ONE wallet <name>; its <name>.pass is created 0600 when missing.
    A comma list ('m1,m2,m3') is refused before anything is written: main() built '<list>.pass' from the raw --wallet
    value and wrote a random password nobody uses (three such files, all of 2026-11-15)."""
    if not name or ',' in name or '/' in name:
        raise ValueError(f'one wallet name expected, got {name!r}')
    pf = Path(wdir) / f'{name}.pass'
    if not pf.exists():
        pf.write_text(gtlib.new_password())
        os.chmod(pf, 0o600)
    env = dict(os.environ, GT_WALLET_PASSWORD=pf.read_text().strip())
    return env, ['--file', str(Path(wdir) / f'{name}.db'), '--mainnet-confirm']


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--wallet', default='m1', help='one miner wallet, or a comma list m1,m2,m3: the miner rotates among them')
    ap.add_argument('--slice-min', type=float, default=20.0, help='minutes per wallet in the rotation (D-GT-5: every miner wallet earns)')
    ap.add_argument('--register-roles', default='', help='also create + register these role wallets (e.g. sponsor,chal,j1,j2,j3,u1,u2)')
    ap.add_argument('--run-id', default='r32-mainnet-earn')
    ap.add_argument('--threads', type=int, default=8)
    ap.add_argument('--cpu-max', type=int, default=80)
    ap.add_argument('--gpu', default='', help='R36 GT-B181: also mine on the Apple GPU with this hash-server binary (absolute path, e.g. '
                    '<repo>/gpu-miner-poc/gpu_hash_sais); the game tag is kept on GPU-found miniblocks (gt-dero-miner GT-B181)')
    ap.add_argument('--gpu-mode', default='split', choices=['full', 'split'], help='R36 GT-B181: the miner\'s --gpu-mode (with --gpu)')
    ap.add_argument('--gpu-max', type=int, default=100, help='R36 GT-B181: the miner\'s --gpu-max percent (with --gpu)')
    ap.add_argument('--gsplit', default='', help='R36 GT-B181: DERO_GSPLIT for split mode (batch,depth,inflight, e.g. 8192,3,2)')
    ap.add_argument('--target-dero', type=float, default=1.0)
    ap.add_argument('--plan', action='store_true')
    ap.add_argument('--mainnet-confirm', action='store_true', help='USER ONLY: register, mine and spend on mainnet')
    ap.add_argument('--max-hours', type=float, default=6.0, help='lifetime; 0 = none (r34 GT-B12 continuous mode)')
    ap.add_argument('--rebuild', action='store_true', help='rebuild a gt-* binary older than its Go sources (else refuse)')
    a = ap.parse_args(argv)
    est = subprocess.run([sys.executable, '-I', str(ROOT / 'harness/gametheory/time_to_coins.py'), '--threads', str(a.threads),
                          '--cpu-max', str(a.cpu_max), '--target-dero', str(a.target_dero)], capture_output=True, text=True)
    plan = json.loads(est.stdout) if est.returncode == 0 else {'error': est.stderr[-200:]}
    run = gtlib.Run(a.run_id, 'mainnet', dry_run=a.plan or not a.mainnet_confirm, mainnet_confirm=a.mainnet_confirm)
    run.event('earn_plan', wallet=a.wallet, threads=a.threads, cpu_max=a.cpu_max, target_dero=a.target_dero,
              expected_hours=plan.get('expected_hours_to_target'), first_miniblock_s=plan.get('expected_first_miniblock_s'),
              dero_per_day=plan.get('dero_per_day'))
    if a.plan or not a.mainnet_confirm:
        print(json.dumps(plan, indent=1))
        if not a.mainnet_confirm and not a.plan:
            run.event('user_action_required', what='mainnet registration + mining of a new gt wallet',
                      cmd=f'python3 -I playbooks/gt_earn.py --wallet {a.wallet} --mainnet-confirm')
            return 5
        return 0
    gtlib.ensure_bins(run, ['gt-wallet', 'gt-dero-miner'], rebuild=a.rebuild)
    wdir = gtlib.WALLETS / 'mainnet'
    wdir.mkdir(parents=True, exist_ok=True)
    os.chmod(gtlib.WALLETS, 0o700)
    os.chmod(wdir, 0o700)
    gw = [str(gtlib.BIN / 'gt-wallet')]

    RUN['run'] = run
    signal.signal(signal.SIGTERM, _term)
    signal.signal(signal.SIGINT, _term)
    names = [x for x in a.wallet.split(',') if x]
    roles = [x for x in a.register_roles.split(',') if x]
    try:
        addrs = {}
        for nm in names + roles:
            pfn = wdir / f'{nm}.pass'
            if not pfn.exists():
                pfn.write_text(gtlib.new_password())
                os.chmod(pfn, 0o600)
            envn = dict(os.environ, GT_WALLET_PASSWORD=pfn.read_text().strip())
            fn = ['--file', str(wdir / f'{nm}.db'), '--mainnet-confirm']
            addrs[nm] = wallet_address(nm, wdir, gw, envn, event=run.event)   # R36g: a held wallet never kills the start
            banguard.assert_allowed(addrs[nm], f'wallet {nm}')
            try:
                rpc_call(gtlib.NETWORKS['mainnet']['daemon'], 'DERO.GetEncryptedBalance', {'address': addrs[nm], 'topoheight': -1})
            except RuntimeError:
                out = register_wallet(run, nm, gw + ['register', '--daemon', gtlib.NETWORKS['mainnet']['daemon'],
                                                     '--pow-threads', str(max(1, a.threads)), '--progress',
                                                     str(run.dir / f'pow_{nm}.json')] + fn, envn, run.dir / f'pow_{nm}.json')
                if out['outcome'] == 'error':
                    raise RuntimeError(out['detail'])
        t0 = time.time()                               # every wallet registered before any miner connects
        while True:
            pending = []
            for nm, ad in addrs.items():
                try:
                    rpc_call(gtlib.NETWORKS['mainnet']['daemon'], 'DERO.GetEncryptedBalance', {'address': ad, 'topoheight': -1})
                except RuntimeError:
                    pending.append(nm)
            if not pending:
                break
            if time.time() - t0 > 3600:
                raise RuntimeError(f'registrations not mined in 1 h: {pending}')
            time.sleep(20)
        run.event('registered', wallets=sorted(addrs))
        if len(names) > 1:
            return rotate(a, run, names, addrs, wdir, gw)
        addr = addrs[names[0]]
        a.wallet = names[0]
        env, f = wallet_env(wdir, a.wallet)          # R36h GT-B200: one wallet's own pass, after the list is split
        banguard.assert_allowed(addr, f'wallet {a.wallet}')
        daemon = gtlib.NETWORKS['mainnet']['daemon']
        h0 = int(rpc_call(daemon, 'DERO.GetInfo')['height'])
        gtlib.start_proc(run, f'mainnet-miner-{a.wallet}', miner_argv(a, addr), env=miner_env(a))   # r33 GT-B29; R36 GT-B181
        run.event('mainnet_miner_started', wallet=a.wallet, tag=gtlib.pool_tag(addr), height=h0, threads=a.threads, cpu_max=a.cpu_max)
        credited, seen, t0 = 0, h0, time.time()
        tf = tick_fields(gtlib.earn_launch_id(), h0 + 1)       # r34 CRIT-06
        run.event('earn_launch', wallets=[a.wallet], **tf)
        target = int(a.target_dero * 100000)
        while time.time() < lifetime_end(t0, a.max_hours):
            time.sleep(60)
            h = int(rpc_call(daemon, 'DERO.GetInfo')['height'])
            if h - 2 > seen:                          # settled heights only (seen+1 .. h-2)
                try:
                    credited += chain_credits(lambda m, p: rpc_call(daemon, m, p), seen + 1, h - 2, {a.wallet: addr})[a.wallet]
                    seen = h - 2
                except ValueError as e:               # r34 INF-P19: a block fee unknown: count these heights next tick
                    run.event('earn_fee_unknown', lo=seen + 1, hi=h - 2, error=str(e)[:160])
            # R35 GT-B154: a balance gt-wallet could not read (not connected / sync failed: exit non-zero) is recorded
            # as None, never 0, and the job keeps mining (gtw raised and ended the job before)
            r = subprocess.run(['nice', '-n', '15'] + gw + ['balance', '--daemon', daemon] + f, capture_output=True, text=True,
                               env=env, timeout=7200)
            mature = wallet_mature(r.returncode, r.stdout)
            run.event('earn_tick', wallet=a.wallet, height=h, wallet_balance=mature, chain_credited=credited,
                      minutes=round((time.time() - t0) / 60, 1), **tf)
            if mature is not None and mature >= target:
                break
        gtlib.stop_proc(run, f'mainnet-miner-{a.wallet}')
        run.event('mainnet_miner_stopped', wallet=a.wallet, chain_credited=credited, minutes=round((time.time() - t0) / 60, 1))
        return 0
    except banguard.BannedAddress as e:
        run.event('banned', error=str(e))
        return 6
    except Exception as e:  # noqa: BLE001
        run.event('error', error=f'{type(e).__name__}: {e}'[:300])
        # r34 INF-P6: in rotation a.wallet is the comma list, so stop_proc(mainnet-miner-m1,m2,...) found nothing and the
        # slice's miner kept mining after the job died; stop every recorded miner of this run
        stop_miners(run)
        return 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
