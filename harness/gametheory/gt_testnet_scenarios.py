#!/usr/bin/env python3
"""gt_testnet_scenarios.py — R35 GT-B139 / GT-B134 (R35-GT14, R35-GT9; TN-05): multi-node scenarios on the ISOLATED
testnet of testnet/gt-testnet, which the single-node simulator (P2P disabled, cmd/simulator) cannot produce.
No LLM; python3 -I; stdlib only. Every node it talks to is read from <dir>/nodes.json and must answer
DERO.GetInfo testnet=true first (gtlib.require_network); it starts and stops ONLY gt-testnet's own nodes and
producers, through the gt-testnet binary (node-stop / node-start / produce), never any other process.

  overlap   --dir D                     each node's peers (GetPeerInfo where the node has it; the stock upstream node
                                        has no GetPeerInfo: its in/out counts from GetInfo), and the pairwise
                                        overlap (node2_check.independence by host, and by peer id)
  partition --dir D --gt-testnet BIN --miner BIN [--blocks N] [--tx-wallet host:port]
            the star's hub is stopped (a firewall-free partition: the leaves peer only through it), each leaf mines its
            own side (heavy leaf --cpu-heavy, light leaf --cpu-light), optionally a self-transfer is sent from a wallet
            served on the LIGHT leaf's daemon, then the hub is restarted (heal) and mines again. Recorded: the common
            ancestor, each side's blocks past it, which side the healed chain kept, the reorg depth of the other side,
            and each tx's state on every node: landed / tx_lost (mined only on the dropped side and in no pool) /
            tx_landed_late (dropped with its side, then mined again within --follow seconds of the heal) / pending; the
            light wallet's balance before the send and after the follow window.
Records (record outbox, gtlib.write_record): harness/runtime/gt_peer_overlap_testnet_<ts>.json,
harness/runtime/gt_partition_testnet_<ts>.json. Exit 0 the scenario ran and its record was written (healed or not:
the record says); 2 refused before any action; 3 the scenario could not run to its end (the record says where).
"""
import argparse, datetime, json, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
for _p in (ROOT / 'playbooks', ROOT / 'harness' / 'gametheory'):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))
try:                                   # R35 TK1: --help works in a harness-only copy (no playbooks/)
    import gtlib  # noqa: E402
except ModuleNotFoundError:
    gtlib = None
import node2_check  # noqa: E402

CONFIRM_DEPTH = 3          # playbooks/gt_cycle.py: blocks below the tip before a tx counts as final


def load_nodes(d):
    recs = json.loads((Path(d) / 'nodes.json').read_text())
    if not isinstance(recs, list) or not recs:
        raise SystemExit(f'{d}/nodes.json names no node')
    return recs


def rpc(hp, method, params=None):
    return gtlib.rpc_call(hp, method, params, timeout=10, retries=2)


def view(hp, rpcf=rpc):
    """the node's tip as numbers (GetInfo), or {'ok': False, 'error': ...}. Never raises."""
    try:
        i = rpcf(hp, 'DERO.GetInfo')
    except (RuntimeError, OSError) as e:
        return {'ok': False, 'error': str(e)[:120]}
    return {'ok': True, 'testnet': i.get('testnet'), 'height': int(i.get('height', 0)), 'topoheight': int(i.get('topoheight', 0)),
            'stableheight': int(i.get('stableheight', 0) or 0), 'top': i.get('top_block_hash'), 'version': i.get('version'),
            'in': int(i.get('incoming_connections_count', 0)), 'out': int(i.get('outgoing_connections_count', 0)),
            'alt_blocks': int(i.get('alt_blocks_count', 0) or 0), 'tx_pool_size': int(i.get('tx_pool_size', 0) or 0)}


def hashes(hp, lo, hi, rpcf=rpc):
    """{topoheight: block hash} of node hp over [lo, hi] (a missing topoheight is left out)."""
    out = {}
    for t in range(max(0, lo), hi + 1):
        try:
            out[t] = rpcf(hp, 'DERO.GetBlockHeaderByTopoHeight', {'topoheight': t})['block_header']['hash']
        except (RuntimeError, OSError, KeyError, TypeError):
            pass
    return out


def common_ancestor(ha, hb):
    """the highest topoheight both maps hold with the same hash, or None. Pure."""
    same = [t for t in ha if t in hb and ha[t] == hb[t]]
    return max(same) if same else None


def side_kept(pre, post):
    """how many of a side's pre-heal blocks (topo -> hash) the healed chain `post` still holds at the same topoheight.
    Pure."""
    return sum(1 for t, h in pre.items() if post.get(t) == h)


def tx_class(mined_on_light, light_dropped, after):
    """the R35 GT-B139 class of one tx from facts. mined_on_light: it was in a block on the light side before the heal;
    light_dropped: the light side's blocks are not in the healed chain; after: {node: {'in_pool', 'block_height',
    'in_main'}} read after the heal. Pure."""
    mined_now = any(a.get('in_main') and int(a.get('block_height') or 0) > 0 for a in after.values())
    pooled = any(a.get('in_pool') for a in after.values())
    if mined_on_light and light_dropped:
        if mined_now:
            return 'tx_landed_late'
        return 'tx_lost' if not pooled else 'pending'
    if mined_now:
        return 'landed'
    return 'pending' if pooled else 'tx_lost'


def tx_wallet_refusal(addr, to):
    """why the --tx-wallet send may not run ('' when it may): the partition sends one transfer from that wallet, so both
    the wallet's own address and the destination must be testnet (deto1) keys; a mainnet (dero1/deroi1) wallet RPC passed
    by mistake would otherwise make a mainnet send. Pure."""
    for what, v in (('--tx-wallet address', addr), ('--tx-to', to)):
        if not isinstance(v, str) or not v.startswith('deto1'):
            return f'{what} is not a testnet (deto1) address; no mainnet send from a testnet scenario'
    return ''


def peers_of(hp, rpcf=rpc):
    """(hosts, peer_ids) from GetPeerInfo, or None when the node has no such method (the stock upstream node)."""
    try:
        r = rpcf(hp, 'DERO.GetPeerInfo')
    except (RuntimeError, OSError):
        return None
    ps = (r or {}).get('peers') or []
    return [p.get('address') for p in ps], [p.get('peer_id') for p in ps]


def overlap(recs, rpcf=rpc):
    """the peer-overlap read of every node pair. Pure on rpcf."""
    per = {}
    for r in recs:
        v, p = view(r['rpc'], rpcf), peers_of(r['rpc'], rpcf)
        per[r['name']] = {'view': v, 'peerinfo': p is not None, 'hosts': p[0] if p else None, 'peer_ids': p[1] if p else None,
                          'stock': bool(r.get('stock'))}
    pairs = []
    names = [r['name'] for r in recs]
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            pa, pb = per[a], per[b]
            if pa['peerinfo'] and pb['peerinfo']:
                ind = node2_check.independence(pa['hosts'], pb['hosts'], 0)
                ids = len(set(pa['peer_ids']) & set(pb['peer_ids']))
                pairs.append({'a': a, 'b': b, 'host_overlap': ind['overlap'], 'peer_id_overlap': ids,
                              'local_peers_b': ind['n2_local_peers'], 'independent': ind['overlap'] == 0 and ids == 0})
            else:
                pairs.append({'a': a, 'b': b, 'host_overlap': None, 'peer_id_overlap': None, 'independent': None,
                              'why': 'a stock upstream node has no DERO.GetPeerInfo'})
    return per, pairs


def tb(cmd, timeout=180):
    """one gt-testnet call (argv list), (rc, output)."""
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return r.returncode, (r.stdout + r.stderr).strip()[-600:]


def ts():
    return datetime.datetime.now().strftime('%Y%m%dT%H%M%S')


def wait_until(pred, timeout, step=3.0):
    t0 = time.time()
    while time.time() - t0 < timeout:
        v = pred()
        if v:
            return v
        time.sleep(step)
    return None


def tx_state(hp, txid, rpcf=rpc):
    try:
        t = (rpcf(hp, 'DERO.GetTransaction', {'txs_hashes': [txid]}).get('txs') or [{}])[0]
    except (RuntimeError, OSError):
        return {'error': True}
    vb = t.get('valid_block') or ''
    return {'in_pool': bool(t.get('in_pool')), 'block_height': int(t.get('block_height', 0) or 0),
            'valid_block': vb[:16], 'invalid_blocks': len(t.get('invalid_block') or [])}


def in_main(hp, st, rpcf=rpc):
    """True when the tx's valid block is the main-chain block at its topoheight on node hp."""
    if not st.get('valid_block') or not st.get('block_height'):
        return False
    try:
        h = rpcf(hp, 'DERO.GetBlockHeaderByTopoHeight', {'topoheight': st['block_height']})['block_header']['hash']
    except (RuntimeError, OSError, KeyError, TypeError):
        return False
    return h.startswith(st['valid_block'])


def cmd_overlap(a):
    recs = load_nodes(a.dir)
    for r in recs:
        gtlib.require_network(r['rpc'], 'testnet')
    per, pairs = overlap(recs)
    rec = {'kind': 'gt_peer_overlap', 'network': 'testnet', 'measured_at': gtlib.now(), 'topology': 'star' if recs[0].get('peers') else 'mesh',
           'nodes': {n: {k: v for k, v in x.items() if k not in ('hosts', 'peer_ids')} | {'peers': len(x['hosts']) if x['hosts'] is not None else None}
                     for n, x in per.items()},
           'pairs': pairs,
           'note': 'loopback testnet: every peer host is 127.0.0.1 or ::1, so host overlap is structural; peer_id overlap '
                   'is the independence signal (the star: both leaves peer only the hub)'}
    out = gtlib.write_record(f'harness/runtime/gt_peer_overlap_testnet_{ts()}.json', json.dumps(rec, indent=1, sort_keys=True) + '\n')
    print(json.dumps({'file': str(out.name), 'pairs': pairs}, indent=1))
    return 0


def cmd_partition(a):
    recs = load_nodes(a.dir)
    by = {r['name']: r for r in recs}
    if not recs[0].get('peers') or len(recs) != 3:
        print('partition needs the 3-node star (gt-testnet up --topology star --nodes 3); nothing done')
        return 2
    hub, heavy, light = by['node0'], by['node1'], by['node2']
    for r in recs:
        gtlib.require_network(r['rpc'], 'testnet')
    genesis = gtlib.testnet_genesis_address(hub['rpc'])        # the producers mine the genesis-registered key
    G = [a.gt_testnet]
    rec = {'kind': 'gt_partition', 'network': 'testnet', 'measured_at': gtlib.now(), 'blocks': a.blocks,
           'topology': 'star', 'hub': 'node0', 'heavy': 'node1', 'light': 'node2 (stock upstream)' if light.get('stock') else 'node2',
           'cpu': {'heavy': a.cpu_heavy, 'light': a.cpu_light}, 'steps': [], 'txs': []}

    def step(name, **kw):
        rec['steps'].append(dict(step=name, at=gtlib.now(), **kw))
        print(f'[{gtlib.now()}] {name} {json.dumps(kw)[:300]}', flush=True)

    def finish(code):
        rec['wall_s'] = round(time.time() - t0, 1)
        out = gtlib.write_record(f'harness/runtime/gt_partition_testnet_{ts()}.json', json.dumps(rec, indent=1, sort_keys=True) + '\n')
        print(json.dumps({'file': str(out.name), 'healed': rec.get('healed'), 'reorg_depth': rec.get('reorg_depth'),
                          'tx_lost': rec.get('tx_lost'), 'tx_landed_late': rec.get('tx_landed_late')}, indent=1))
        return code

    t0 = time.time()
    v0 = {n: view(r['rpc']) for n, r in by.items()}
    step('pre', views=v0)
    tops = {v['top'] for v in v0.values() if v.get('ok')}
    if len(tops) != 1:
        step('refused', why='the nodes do not agree before the partition')
        return finish(2)
    tx_from = tx_to = None
    if a.tx_wallet:                            # verifier fix: the send is refused off testnet BEFORE the partition
        try:
            tx_from = gtlib.rpc_call(a.tx_wallet, 'GetAddress', None, timeout=30, retries=2)['address']
        except (RuntimeError, OSError, KeyError) as e:
            step('refused', why=f'--tx-wallet GetAddress failed: {str(e)[:120]}')
            return finish(2)
        tx_to = a.tx_to or tx_from
        why = tx_wallet_refusal(tx_from, tx_to)
        if why:
            step('refused', why=why)
            return finish(2)
    # 1 partition: stop every producer, then the hub
    step('producers_stop', rc=tb(G + ['produce', '--dir', a.dir, '--stop', '--wait', '60'])[0])
    rc, o = tb(G + ['node-stop', '--dir', a.dir, '--name', 'node0', '--wait', '90'], timeout=200)
    step('hub_stop', rc=rc)
    if rc != 0:
        return finish(3)
    base = {n: view(by[n]['rpc']) for n in ('node1', 'node2')}
    step('partitioned', views=base)
    for n, cpu in (('node1', a.cpu_heavy), ('node2', a.cpu_light)):
        rc, o = tb(G + ['produce', '--dir', a.dir, '--miner', a.miner, '--wallet', genesis, '--node', n[-1], '--cpu-max', str(cpu)])
        step('produce', node=n, rc=rc)
        if rc != 0:
            tb(G + ['produce', '--dir', a.dir, '--stop', '--wait', '60'])
            tb(G + ['node-start', '--dir', a.dir, '--name', 'node0'])
            return finish(3)
    # 2 optional tx on the light side (a wallet served against the light leaf's daemon)
    txids, wallet_before = [], None
    if a.tx_wallet:
        try:
            wallet_before = int(gtlib.rpc_call(a.tx_wallet, 'GetBalance', None, timeout=30, retries=2).get('balance', 0))
            txid = gtlib.rpc_call(a.tx_wallet, 'transfer', {'transfers': [{'destination': tx_to, 'amount': 1}], 'ringsize': 2},
                                  timeout=180, retries=1)['txid']
            txids.append(txid)
            step('tx_sent_light', txid=txid[:16])
        except (RuntimeError, OSError, KeyError) as e:
            step('tx_send_failed', error=str(e)[:200])
    # 3 both sides grow past the partition point
    goal = {n: base[n].get('height', 0) + a.blocks for n in base}
    grown = wait_until(lambda: all(view(by[n]['rpc']).get('height', 0) >= goal[n] for n in goal), a.timeout)
    step('sides_grown', ok=bool(grown), goal=goal, views={n: view(by[n]['rpc']) for n in goal})
    light_mined = {}
    for txid in txids:
        st = tx_state(light['rpc'], txid)
        light_mined[txid] = bool(st.get('block_height')) and not st.get('in_pool')
        step('tx_on_light_before_heal', txid=txid[:16], state=st)
    step('producers_stop', rc=tb(G + ['produce', '--dir', a.dir, '--stop', '--wait', '60'])[0])
    pre = {n: view(by[n]['rpc']) for n in ('node1', 'node2')}
    lo = min(base[n].get('topoheight', 0) for n in base) - 3
    pre_h = {n: hashes(by[n]['rpc'], lo, pre[n]['topoheight']) for n in pre}
    anc = common_ancestor(pre_h['node1'], pre_h['node2'])
    rec.update(ancestor_topo=anc, pre_heal=pre,
               side_blocks={n: sum(1 for t in pre_h[n] if anc is None or t > anc) for n in pre_h})
    step('pre_heal', ancestor=anc, side_blocks=rec['side_blocks'])
    # 4 heal: the hub comes back, then mines
    rc, o = tb(G + ['node-start', '--dir', a.dir, '--name', 'node0'])
    step('hub_start', rc=rc)
    if rc != 0:
        return finish(3)
    if not wait_until(lambda: view(hub['rpc']).get('ok'), 120, 2):
        step('hub_no_rpc')
        return finish(3)
    rc, o = tb(G + ['produce', '--dir', a.dir, '--miner', a.miner, '--wallet', genesis, '--node', '0', '--cpu-max', str(a.cpu_heavy)])
    step('hub_produce', rc=rc)

    def agreed():
        vs = {n: view(r['rpc']) for n, r in by.items()}
        if not all(v.get('ok') for v in vs.values()):
            return None
        t = min(v['topoheight'] for v in vs.values()) - 2
        if t <= (anc or 0):
            return None
        hs = {n: hashes(r['rpc'], t, t).get(t) for n, r in by.items()}
        return vs if len(set(hs.values())) == 1 and None not in hs.values() else None
    healed = wait_until(agreed, a.heal_timeout, 5)
    rec['healed'] = bool(healed)
    post = {n: view(r['rpc']) for n, r in by.items()}
    step('post', healed=rec['healed'], views=post)
    post_h = hashes(hub['rpc'], lo, max(pre[n]['topoheight'] for n in pre))
    kept = {n: side_kept({t: h for t, h in pre_h[n].items() if anc is None or t > anc}, post_h) for n in pre_h}
    rec['kept'] = kept
    winner = max(kept, key=lambda n: kept[n]) if any(kept.values()) else None
    loser = ({'node1', 'node2'} - {winner}).pop() if winner else None
    rec.update(winner=winner, loser=loser,
               reorg_depth=(rec['side_blocks'][loser] - kept[loser]) if loser else None,
               deeper_than_confirm=bool(loser and rec['side_blocks'][loser] - kept[loser] > CONFIRM_DEPTH),
               alt_blocks={n: post[n].get('alt_blocks') for n in post})
    light_dropped = loser == 'node2'
    lost, late = [], []

    def states(txid):
        after = {}
        for n, r in by.items():
            st = tx_state(r['rpc'], txid)
            st['in_main'] = in_main(r['rpc'], st)
            after[n] = st
        return after
    for txid in txids:
        after, t_heal = states(txid), time.time()
        c, polls = tx_class(light_mined.get(txid, False), light_dropped, after), 0
        # R35 GT-B139: a dropped tx is watched for --follow seconds after the heal: tx_landed_late if any node mines it
        # again (a rebroadcast or a re-admission), else it stays tx_lost / pending
        while c in ('tx_lost', 'pending') and time.time() - t_heal < a.follow:
            time.sleep(20)
            after, polls = states(txid), polls + 1
            c = tx_class(light_mined.get(txid, False), light_dropped, after)
        rec['txs'].append({'txid': txid[:16], 'mined_on_light_before_heal': light_mined.get(txid), 'class': c, 'after': after,
                           'followed_s': round(time.time() - t_heal, 1), 'follow_polls': polls})
        (lost if c == 'tx_lost' else late if c == 'tx_landed_late' else []).append(txid[:16])
    if a.tx_wallet:
        try:
            rec['light_wallet_after'] = {'balance': int(gtlib.rpc_call(a.tx_wallet, 'GetBalance', None, timeout=30, retries=2).get('balance', 0)),
                                         'before': wallet_before}
        except (RuntimeError, OSError) as e:
            rec['light_wallet_after'] = {'error': str(e)[:120]}
    rec.update(tx_lost=lost, tx_landed_late=late, txs_sent=len(txids), follow_s=a.follow)
    # 5 leave the testnet as it was: the hub producer only
    return finish(0 if rec['healed'] else 3)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('cmd', choices=['overlap', 'partition'])
    ap.add_argument('--dir', required=True, help='the gt-testnet directory (nodes.json)')
    _bin = gtlib.BIN if gtlib is not None else Path('<GT_HOME>') / 'bin'   # R35 TK1: --help without playbooks/ (main then exits 2)
    ap.add_argument('--gt-testnet', default=str(_bin / 'gt-testnet'))
    ap.add_argument('--miner', default=str(_bin / 'gt-dero-miner-sim'))
    ap.add_argument('--blocks', type=int, default=6, help=f'blocks each side mines past the partition (> CONFIRM_DEPTH {CONFIRM_DEPTH})')
    ap.add_argument('--cpu-heavy', type=int, default=25)
    ap.add_argument('--cpu-light', type=int, default=10)
    ap.add_argument('--timeout', type=int, default=1800, help='seconds for both sides to grow')
    ap.add_argument('--heal-timeout', type=int, default=900)
    ap.add_argument('--tx-wallet', default=None, help='host:port of a wallet RPC served on the LIGHT leaf daemon (optional)')
    ap.add_argument('--follow', type=int, default=300, help='seconds a dropped tx is watched after the heal (tx_landed_late)')
    ap.add_argument('--tx-to', default=None, help='the registered testnet address the tx pays 1 atomic to (default the wallet itself)')
    a = ap.parse_args(argv)
    if gtlib is None:
        print('gt_testnet_scenarios: playbooks/gtlib.py not found next to harness/', file=sys.stderr)
        return 2
    d = Path(a.dir).resolve()
    if 'dero-data' in d.parts or '.dero' in d.parts or (d.parent.name == 'node2' and d.name == 'data'):
        print(f'{a.dir}: a mainnet or node-2 data directory, not a gt-testnet directory; nothing done')
        return 2
    return cmd_overlap(a) if a.cmd == 'overlap' else cmd_partition(a)


if __name__ == '__main__':
    sys.exit(main())
