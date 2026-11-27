#!/usr/bin/env python3
"""test_gt_testnet_network_r35a.py — KAT: every playbook runs on the isolated testnet (R35 GT-B134 / R35-GT9, TN-03;
GT-B2 reopened). Before R35, gt_playbook raised SystemExit on --network testnet and every other playbook offered only
['sim', 'mainnet'], so the multi-node testnet could not host one playbook step. Offline: the node is a fake RPC.

  T1 every playbook / auditor CLI accepts --network testnet (argparse; no 'invalid choice')
  T2 gt_playbook chain_start on testnet adopts a node that answers testnet=true: no SystemExit, no process started,
     genesis = the deto1 form of block 0's miner key
  T3 ... and refuses (SystemExit, nothing started) a node that answers mainnet, or no node at all
  T4 gtlib.testnet_genesis_address: the bech32 deto1 re-encoding of the 33-byte genesis key; a short key raises
  T5 the testnet's second node is gt-testnet node1 (127.0.0.1:47512) in gtlib, gt_pool_cycle.verify_daemon,
     gt_watch.daemons_of and sentinel_respond.second_daemon_of; mainnet keeps node 2, the sim has none
  T6 gt_cycle: wait_tx's no-growth limit is 600 s on testnet (120 s on the sim) and the cycle record is named
     gt_cycle_testnet_<ts>.json (was gt_cycle_sim_<ts>.json for every non-mainnet network)
  T7 the testnet miners are low intensity: --cpu-max <= 25 each (the sim keeps 90/50/20)
  T8 testnet registrations grind the PoW (gt-wallet --pow-threads 1; measured 'TX doesn't solve Pow' without), the sim not,
     with a progress counter and a 6 h limit (the 300 s limit killed the first testnet registration, measured)
Planted defects: the testnet SystemExit back; chain_start skips the network check; the genesis address not set;
  second_daemon None on testnet; verify_daemon ignores testnet; gt_watch reads one node on testnet; sentinel second
  node None on testnet; the testnet still limit back to 120; the record named sim; the testnet CPU cap gone; gt_cycle
  --network choices without testnet; the genesis key length check gone; the testnet registration PoW flag gone; its 300 s limit back.
  python3 -I harness/kat/test_gt_testnet_network_r35a.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, json, os, subprocess, sys, tempfile, types, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
TMP = Path(tempfile.mkdtemp(prefix='kat_gt_testnet_'))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), DERO_RECORD_OUTBOX=str(TMP / 'box'))
for sub in ('playbooks', 'harness/gametheory'):
    if str(ROOT / sub) not in sys.path:
        sys.path.insert(0, str(ROOT / sub))

FILES = {'gtlib': 'playbooks/gtlib.py', 'pb': 'playbooks/gt_playbook.py', 'cy': 'playbooks/gt_cycle.py',
         'pool': 'playbooks/gt_pool_cycle.py', 'watch': 'playbooks/gt_watch.py', 'sent': 'playbooks/sentinel_respond.py'}
CLIS = ['playbooks/gt_playbook.py', 'playbooks/gt_cycle.py', 'playbooks/gt_pool_cycle.py', 'playbooks/gt_pool_close.py',
        'playbooks/gt_sponsor.py', 'playbooks/gt_call_plan.py', 'playbooks/gt_watch.py', 'playbooks/sentinel_respond.py',
        'harness/gametheory/audit_verify.py', 'harness/gametheory/audit_cluster.py',
        'harness/gametheory/auditor_identity.py', 'harness/gametheory/cycle_audit.py']
KEY = bytes([2]) + bytes(range(1, 33))           # a synthetic 33-byte compressed key (not a real wallet)


def load(name, src):
    spec = importlib.util.spec_from_file_location(name if name == 'gtlib' else f'kgtn_{name}_{uuid.uuid4().hex[:6]}',
                                                  ROOT / FILES[name])
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(ROOT / FILES[name])
    if name == 'gtlib':
        sys.modules['gtlib'] = m                 # the playbooks `import gtlib`: they get THIS (maybe mutated) copy
    exec(compile(src, str(ROOT / FILES[name]), 'exec'), m.__dict__)
    return m


def fake_rpc(testnet=True, height=7, up=True):
    def rpc(hp, method, params=None, **kw):
        if not up:
            raise RuntimeError('connection refused')
        if method == 'DERO.GetInfo':
            return {'testnet': testnet, 'network': '', 'height': height, 'topoheight': height}
        if method == 'DERO.GetBlock':
            return {'json': json.dumps({'miner_tx': {'miner_address': list(KEY)}})}
        raise RuntimeError(f'unexpected {method}')
    return rpc


def chain_start(M, rpc):
    """run Playbook.chain_start on testnet with rpc as the node; returns (outcome, run state, procs started)."""
    gl, pb = M['gtlib'], M['pb']
    gl.rpc_call = rpc
    started = []
    gl.start_proc = lambda *a, **k: started.append(a[1])
    a = types.SimpleNamespace(run_id=f'kat-tn-{uuid.uuid4().hex[:6]}', network='testnet', dry_run=False, mainnet_confirm=False)
    p = pb.Playbook(a)
    try:
        p.chain_start()
        out = 'ok'
    except SystemExit as e:
        out = f'exit: {str(e)[:80]}'
    return out, p.run.state, started


def kats(srcs):
    M = {}
    M['gtlib'] = load('gtlib', srcs['gtlib'])
    for k in ('pb', 'cy', 'pool', 'watch', 'sent'):
        M[k] = load(k, srcs[k])
    gl = M['gtlib']
    want_g = gl.network_form(gl.banguard.plain_mainnet(KEY), 'deto')
    out = []
    # T1 (the real CLIs read their source from disk: run only on the unmutated pass, see main)
    if srcs.get('_cli', True):
        bad = []
        for f in CLIS:
            r = subprocess.run([sys.executable, '-I', str(ROOT / f), '--network', 'testnet', '--kat-no-such-flag'],
                               capture_output=True, text=True, timeout=120, env=dict(os.environ))
            if "invalid choice: 'testnet'" in (r.stderr + r.stdout):
                bad.append(f)
        out.append(('T1', not bad, bad or f'{len(CLIS)} CLIs accept --network testnet'))
    # T2
    res, st, started = chain_start(M, fake_rpc(testnet=True))
    out.append(('T2', res == 'ok' and st.get('genesis') == want_g and not started
                and (st.get('steps') or {}).get('chain') is not None, (res, st.get('genesis'), started)))
    # T3
    r_main, _, s1 = chain_start(M, fake_rpc(testnet=False))
    r_down, _, s2 = chain_start(M, fake_rpc(up=False))
    out.append(('T3', r_main.startswith('exit') and r_down.startswith('exit') and not s1 and not s2, (r_main, r_down)))
    # T4
    try:
        gl.testnet_genesis_address('x', rpc=lambda hp, m, p=None: {'json': json.dumps({'miner_tx': {'miner_address': list(KEY[:20])}})})
        short = 'accepted'
    except ValueError:
        short = 'raised'
    g = gl.testnet_genesis_address('x', rpc=fake_rpc())
    out.append(('T4', g == want_g and g.startswith('deto1') and short == 'raised', (g[:10], short)))
    # T5
    w = M['watch'].daemons_of(types.SimpleNamespace(network='testnet', daemon=None), gl.NETWORKS)
    sec = M['sent'].second_daemon_of(None, 'testnet')
    vd = M['pool'].verify_daemon(types.SimpleNamespace(network='testnet', verify_daemon=None))
    t5 = (gl.second_daemon('testnet') == '127.0.0.1:47512' and gl.second_daemon('sim') is None
          and gl.second_daemon('mainnet') == gl.NODE2_DAEMON and '127.0.0.1:47512' in w and len(w) == 2
          and sec == '127.0.0.1:47512' and vd == '127.0.0.1:47512'
          and M['pool'].verify_daemon(types.SimpleNamespace(network='sim', verify_daemon=None)) is None)
    out.append(('T5', t5, (w, sec, vd)))
    # T6
    cy = M['cy']
    t6 = (cy.still_s('testnet') == 600 and cy.still_s('sim') == 120
          and cy.cycle_record_rel('testnet', 'T') == 'harness/runtime/gt_cycle_testnet_T.json'
          and cy.cycle_record_rel('sim', 'T') == 'harness/runtime/gt_cycle_sim_T.json')
    out.append(('T6', t6, (cy.still_s('testnet'), cy.cycle_record_rel('testnet', 'T'))))
    # T6b: gt_cycle's own parser accepts testnet (in-process, so a mutated source is seen)
    try:
        rc = cy.main(['--network', 'testnet', '--drill', 'D-NODE', '--audit-pw', '1'])   # refused later, after the parse
        t6b = rc == 2
    except SystemExit as e:
        t6b = False if e.code == 2 else e.code
    out.append(('T6b', t6b is True, t6b))
    # T7
    pb = M['pb']
    t7 = all(pb.cpu_max('testnet', n) <= 25 for n in pb.MINERS) and [pb.cpu_max('sim', n) for n in pb.MINERS] == [90, 50, 20]
    out.append(('T7', t7, [pb.cpu_max('testnet', n) for n in pb.MINERS]))
    # T8
    t8 = (pb.register_pow_args('testnet') == ['--pow-threads', '1'] and pb.register_pow_args('sim', '/x') == []
          and pb.register_pow_args('testnet', '/p')[-2:] == ['--progress', '/p']
          and pb.gtw_timeout('testnet', 'register') >= 3 * 3600 and pb.gtw_timeout('sim', 'register') == 300
          and pb.gtw_timeout('testnet', 'create') == 300)
    out.append(('T8', t8, (pb.register_pow_args('testnet', '/p'), pb.gtw_timeout('testnet', 'register'))))
    return out


MUTANTS = [
    ('pb', "            info = gtlib.require_network(self.net['daemon'], 'testnet')\n",
     "            raise SystemExit('--network testnet: the playbook does not start the isolated testnet itself')\n",
     'the R34 testnet SystemExit back'),
    ('pb', "            info = gtlib.require_network(self.net['daemon'], 'testnet')\n",
     "            info = {'height': 0}\n", 'chain_start adopts any node (no network check)'),
    ('pb', "            self.run.state['genesis'] = g\n            self.run.mark('chain', height=int(info.get('height', 0)), adopted='gt-testnet')",
     "            self.run.mark('chain', height=int(info.get('height', 0)), adopted='gt-testnet')", 'the genesis address not set'),
    ('gtlib', "SECOND_DAEMON = {'mainnet': NODE2_DAEMON, 'testnet': '127.0.0.1:47512', 'sim': None}",
     "SECOND_DAEMON = {'mainnet': NODE2_DAEMON, 'testnet': None, 'sim': None}", 'no second node on testnet'),
    ('gtlib', "    if len(raw) != 33:\n        raise ValueError('genesis miner_address is not a 33-byte key')\n", "",
     'the genesis key length check gone'),
    ('pool', "else gtlib.second_daemon(net) if net == 'testnet' else None", "else None", 'verify_daemon ignores testnet'),
    ('watch', "        second = {'mainnet': NODE2_DAEMON, 'testnet': TESTNET_NODE1_DAEMON}.get(a.network)",
     "        second = {'mainnet': NODE2_DAEMON}.get(a.network)", 'gt_watch reads one node on testnet'),
    ('sent', "        if network == 'testnet':                    # R35 GT-B134: the testnet's second node (gt-testnet node1)\n            return '127.0.0.1:47512'\n",
     "", 'sentinel second node None on testnet'),
    ('cy', "    return STILL_S_TESTNET if network == 'testnet' else STILL_S", "    return STILL_S", 'the testnet still limit back to 120 s'),
    ('cy', "    return f'harness/runtime/gt_cycle_{network}_{ts}.json'", "    return f'harness/runtime/gt_cycle_sim_{ts}.json'",
     'the testnet record named sim'),
    ('cy', "    ap.add_argument('--network', choices=list(gtlib.NETWORKS), default='mainnet')   # R35 GT-B134: + testnet\n    ap.add_argument('--run-id', default='r32-mainnet-cycle')",
     "    ap.add_argument('--network', choices=['sim', 'mainnet'], default='mainnet')\n    ap.add_argument('--run-id', default='r32-mainnet-cycle')",
     'gt_cycle --network without testnet'),
    ('pb', "    return (CPU_MAX_TESTNET if network == 'testnet' else CPU_MAX)[n]", "    return CPU_MAX[n]", 'the testnet CPU cap gone'),
    ('pb', "    return ['--pow-threads', '1'] + (['--progress', str(progress)] if progress else [])", "    return []",
     'the testnet registration PoW flag gone'),
    ('pb', "    return REGISTER_TIMEOUT_TESTNET_S if network == 'testnet' and cmd == 'register' else 300", "    return 300",
     'the testnet registration limit back to 300 s'),
]


def main():
    base = {k: (ROOT / f).read_text() for k, f in FILES.items()}
    res = kats(base)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200]}")
    caught = 0
    for key, a, b, why in MUTANTS:
        if base[key].count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        srcs = dict(base, _cli=False)
        srcs[key] = base[key].replace(a, b)
        try:
            dead = not all(ok for _, ok, _ in kats(srcs))
        except Exception as e:  # noqa: BLE001 — a mutant that crashes the KAT is caught
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r35a testnet-network KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
