#!/usr/bin/env python3
"""test_infra_playbooks_r34.py — r34 INF-P KATs for the game-theory playbooks (no network, no wallet, no chain).

  IP1 per-tx inclusion height: parallel sends record their own block height (no shared last_bh)
  IP2 gas estimates: a state-dependent entrypoint is estimated at every call; others once per cycle
  IP3 GT-B37: the task-3 turnstile SCID list = own + explicit (list or @FILE), canonical, malformed refused
  IP4 contract_deployed: every played contract has an SCID (was len == 3)
  IP5 GT-B12: earn lifetime 0 = none; a finished ladder removes earn_targets.json
  IP6 the ladder retries a failed step instead of moving on to step n + 1
  IP7 the earn job's error path stops every recorded miner (the pool half: the pool workstream's KAT)
  IP8 --network testnet never starts the simulator under the testnet label: with no node answering at the testnet
      daemon it refuses (SystemExit); R35 GT-B134: a node answering testnet=true is adopted, still with no process started

  python3 -I harness/kat/test_infra_playbooks_r34.py [--root DIR]   (--root: the tree whose playbooks are tested)
Exit 0 all ok · 1 a KAT failed.
"""
import importlib, json, os, random, sys, tempfile, threading, time, types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if '--root' in sys.argv:
    ROOT = Path(sys.argv[sys.argv.index('--root') + 1]).resolve()
TMP = Path(tempfile.mkdtemp(prefix='kat_infra_'))
BAN = TMP / 'ban.json'
BAN.write_text(json.dumps({'banned_sha256': ['0' * 64]}))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), GT_BANNED_FILE=str(BAN))
sys.path.insert(0, str(ROOT / 'playbooks'))
sys.path.insert(0, str(ROOT / 'harness' / 'gametheory'))
R = []


def kat(name):
    def deco(fn):
        try:
            ok, detail = fn()
        except Exception as e:  # noqa: BLE001
            ok, detail = False, f'{type(e).__name__}: {e}'
        R.append((name, ok, detail))
        print(f"{'ok  ' if ok else 'FAIL'} {name}: {detail}")
        return fn
    return deco


gc = importlib.import_module('gt_cycle')


@kat('IP1')
def _ip1():
    c = object.__new__(gc.Cycle)
    c.bh_of, c.a = {}, types.SimpleNamespace(network='sim')
    c.ev = lambda *a, **k: None
    c.wallet = lambda n, m, p: {'txid': p['tx']}

    def wait_tx(txid):
        time.sleep(random.random() * 0.05)
        return {'block_height': int(txid)}
    c.wait_tx = wait_tx
    got = {}

    def job(i):
        t = c.send('m', {'tx': str(1000 + i)}, 'x')
        got[t] = (getattr(c, 'bh_of', {}) or {}).get(t)
    ths = [threading.Thread(target=job, args=(i,)) for i in range(12)]
    [t.start() for t in ths]
    [t.join() for t in ths]
    src = (ROOT / 'playbooks/gt_cycle.py').read_text()
    ok = all(v == int(k) for k, v in got.items()) and len(got) == 12 and "'bh': self.bh_of.get(txid)" in src
    return ok, f'{sum(v == int(k) for k, v in got.items())}/12 heights per tx; record reads bh_of: {"bh_of.get(txid)" in src}'


@kat('IP2')
def _ip2():
    n = {'c': 0}

    def fetch():
        n['c'] += 1
        return {'gasstorage': 200 + n['c']}
    cache = {}
    ek = getattr(gc, 'estimate_key', lambda k, e, a=(): (k, e))
    for _ in range(3):
        gc.cached_estimate(cache, ek('audit', 'Settle', ()), fetch)
    settle = n['c']
    for _ in range(3):
        gc.cached_estimate(cache, ek('audit', 'Withdraw', ()), fetch)
    return settle == 3 and n['c'] == 4, f'Settle estimated {settle}x of 3, Withdraw {n["c"] - settle}x of 3'


@kat('IP3')
def _ip3():
    f = getattr(gc, 'turnstile_scids', None)
    if f is None:
        return False, 'no turnstile_scids (GT-B37 open)'
    a, b, c = 'a' * 64, 'B' * 64, 'c' * 64
    p = TMP / 'scids.txt'
    p.write_text(f'{c}  # retired R32\n\n{a}\n')
    r1 = f([a], f'{b},{a}')
    r2 = f([a], f'@{p}')
    try:
        f([a], 'xyz')
        bad = False
    except ValueError:
        bad = True
    ok = r1 == sorted([a, b.lower()]) and r2 == sorted([a, c]) and bad and f([a]) == [a]
    return ok, f'list {len(r1)}, file {len(r2)}, malformed refused {bad}'


@kat('IP4')
def _ip4():
    f = getattr(gc, 'deployed_all', None)
    if f is None:
        return False, 'contract_deployed still len(scids) == 3'
    four = {'attest': 1, 'service': 1, 'prize': 1, 'audit': 1}
    ok = f(four, gc.CONTRACTS) and not f({'attest': 1, 'service': 1, 'prize': 1}, gc.CONTRACTS) and f({'audit': 1}, {'audit': 'x'})
    return ok, 'all four / three of four / audit-only'


@kat('IP5')
def _ip5():
    ge = importlib.import_module('gt_earn')
    gl = importlib.import_module('gt_ladder')
    le = getattr(ge, 'lifetime_end', None)
    ct = getattr(gl, 'clear_targets', None)
    if le is None or ct is None:
        return False, 'no lifetime_end / clear_targets'
    d = TMP / 'mdir'
    d.mkdir()
    (d / 'earn_targets.json').write_text('{}')
    ok = le(0, 0) == float('inf') and le(10, 2) == 10 + 7200 and ct(d) and not (d / 'earn_targets.json').exists() and not ct(d) \
        and '--max-hours 0 ' in gl.earn_cmd(['m1'], d, 0) and '--max-hours 48 ' in gl.earn_cmd(['m1'], d)
    return ok, 'lifetime 0 = inf, 2 h; targets removed once; earn_cmd carries the lifetime'


@kat('IP6')
def _ip6():
    gl = importlib.import_module('gt_ladder')
    calls, rcs = [], iter([1, 0, 0])
    gl.earn_wallets_running = lambda: ['m1', 'm2', 'm3', 'm4', 'm5']
    gl.settled = lambda names: ({n: 10 ** 9 for n in names}, (600, 15000, 'k'))
    gl.step_plan = lambda n, bal, fees, deployed=False: {'viable': True, 'needs_atomic': {w: 0 for w in bal}, 'plan': {}}

    def run(argv, **kw):
        if 'gt_cycle.py' in ' '.join(map(str, argv)):
            calls.append(argv[argv.index('--wallets') + 1])
            return types.SimpleNamespace(returncode=next(rcs), stdout='', stderr='')
        return types.SimpleNamespace(returncode=0, stdout='{}', stderr='')
    gl.subprocess = types.SimpleNamespace(run=run, Popen=None)
    rc = gl.main(['--mainnet-confirm', '--from', '3', '--to', '4', '--poll', '0'])
    ok = rc == 0 and calls == ['m1,m2,m3', 'm1,m2,m3', 'm1,m2,m3,m4']
    return ok, f'rc {rc}, cycles {calls}'


@kat('IP7')
def _ip7():
    # r34i-playbooks: the gt_pool_cycle half of IP7 (the pool record resolves its fees, INF-P9) moved to the pool
    # workstream, which owns playbooks/gt_pool_cycle.py; this KAT keeps the earn half
    se = (ROOT / 'playbooks/gt_earn.py').read_text()
    tail = se[se.index("run.event('error'"):]
    a = 'stop_miners(run)' in tail[:400]
    return a, f'earn error path stops every miner {a}'


@kat('IP8')
def _ip8():
    gp = importlib.import_module('gt_playbook')
    started = []
    gp.gtlib.start_proc = lambda run, name, argv, **k: started.append(argv[0]) or 1
    a = types.SimpleNamespace(run_id='kat-ip8', network='testnet', dry_run=False, mainnet_confirm=False, keep=False,
                              mine_seconds=0, cmd='chain', sub=None)
    pb = gp.Playbook(a)
    pb.height = lambda: (_ for _ in ()).throw(RuntimeError('no chain in a KAT'))   # never wait on a real RPC
    saved = gp.gtlib.rpc_call

    def down(hp, m, p=None, **k):            # R35: no real RPC in a KAT (a live testnet on 47502 was adopted)
        raise RuntimeError('connection refused')
    gp.gtlib.rpc_call = down
    try:
        pb.chain_start()
        refused = False
    except SystemExit:
        refused = True
    except Exception:  # noqa: BLE001 — the old path fails later, after start_proc
        refused = False
    finally:
        gp.gtlib.rpc_call = saved
    return refused and not started, f'refused {refused}, processes started {len(started)}'


bad = [n for n, ok, _ in R if not ok]
print(f'\nr34 infra-playbooks KATs: {len(R) - len(bad)}/{len(R)} ok' + (f' · failed {bad}' if bad else ''))
sys.exit(1 if bad else 0)
