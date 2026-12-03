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
  reveal_reorg --dir D ... --tx-wallet host:port [--deadline-margin K]                          (R36 GT-B139)
            the partition, with the light side's tx as a 'reveal' whose deadline is K blocks past the light tip it was
            sent at: the record's 'reveal' says where it landed (reveal_class) and whether the measured reorg depth
            predicts that (reveal_expected: in time only with a margin > reorg depth + 1)
  evict_mine_other --dir D ... --tx-wallet host:port                                           (R36 GT-B139)
            the B12 shape: a tx sent through the light leaf reaches the hub's pool, the leaf restarts (its in-memory
            mempool is gone), the hub mines it, the leaf sees it in the main chain (evict_class; landed_rule = what
            gt_cycle.Cycle.landed reads on the leaf, so the playbook does not resend)
  readmit_reorg --dir D ... --tx-wallet host:port --blocks 2                                  (R36 M3 GT-B139)
            the partition; after the heal the light leaf is restarted and the light tx resent to it; the record's
            'readmit' says whether the leaf re-admitted it (readmit_class) and whether it then landed
Records (record outbox, gtlib.write_record): harness/runtime/gt_peer_overlap_testnet_<ts>.json,
harness/runtime/gt_partition_testnet_<ts>.json, gt_reveal_reorg_testnet_<ts>.json, gt_evict_testnet_<ts>.json. Exit 0 the scenario ran and its record was written (healed or not:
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


def cmd_partition(a, kind='gt_partition', post_hook=None, heal_hook=None):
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
    rec = {'kind': kind, 'network': 'testnet', 'measured_at': gtlib.now(), 'blocks': a.blocks,
           'topology': 'star', 'hub': 'node0', 'heavy': 'node1', 'light': 'node2 (stock upstream)' if light.get('stock') else 'node2',
           'cpu': {'heavy': a.cpu_heavy, 'light': a.cpu_light}, 'steps': [], 'txs': []}

    def step(name, **kw):
        rec['steps'].append(dict(step=name, at=gtlib.now(), **kw))
        print(f'[{gtlib.now()}] {name} {json.dumps(kw)[:300]}', flush=True)

    def finish(code):
        rec['wall_s'] = round(time.time() - t0, 1)
        if post_hook is not None:              # R36 GT-B139: a scenario built on the partition adds its own verdict
            post_hook(rec)
        out = gtlib.write_record(f'harness/runtime/{kind}_testnet_{ts()}.json', json.dumps(rec, indent=1, sort_keys=True) + '\n')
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
            rec['tx_sent_h'] = view(light['rpc']).get('height')      # R36 GT-B139: the light tip the tx was sent at
            step('tx_sent_light', txid=txid[:16], sent_h=rec['tx_sent_h'])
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
    if heal_hook is not None:                  # R36 M3 GT-B139: readmit_reorg restarts the light leaf and resends here
        heal_hook(rec, txids, by, step)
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
        landed_h = None
        if after.get('node0', {}).get('in_main') and after['node0'].get('block_height'):
            try:                               # R36 GT-B139: the HEIGHT of the main-chain block that holds it
                landed_h = int(rpc(hub['rpc'], 'DERO.GetBlockHeaderByTopoHeight', {'topoheight': after['node0']['block_height']})['block_header']['height'])
            except (RuntimeError, OSError, KeyError, TypeError, ValueError):
                landed_h = None
        rec['txs'].append({'txid': txid[:16], 'mined_on_light_before_heal': light_mined.get(txid), 'class': c, 'after': after,
                           'landed_h': landed_h,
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


# ---------------------------------------------------------------- R36 GT-B139: eviction-and-mine, reveal straddling a reorg
def evict_class(pooled_before, after_restart, final):
    """the R36 GT-B139 'evict_mine_other' class from facts (the B12 shape: our node lost the tx, another node mined it).
    pooled_before: the evicting node held the tx in its pool before its restart; after_restart: that node's tx_state
    right after the restart; final: {node: tx_state + in_main} after the hub mined. Pure.
      evicted_mined_other  held, gone from the restarted node (no pool copy, no block), then in the main chain everywhere
      not_evicted          the restarted node still (or again) pooled it or had it mined before the read
      lost                 never mined in the main chain
      partial              mined in the main chain on some nodes only (a node had not synced)"""
    mined = [bool(st.get('in_main')) for st in final.values()]
    if not any(mined):
        return 'lost'
    if not all(mined):
        return 'partial'
    gone = not after_restart.get('in_pool') and not int(after_restart.get('block_height') or 0)
    return 'evicted_mined_other' if pooled_before and gone else 'not_evicted'


def reveal_expected(sent_h, deadline, reorg_depth):
    """what a reveal sent at tip sent_h with deadline `deadline` (the contract refuses BLOCK_HEIGHT >= deadline) must
    do when the side it was sent on is dropped by a reorg of reorg_depth blocks: 'in_time' only when the margin
    deadline - sent_h exceeds the reorg depth + 1 (the dropped copy is mined again after the heal, at the earliest one
    block past the kept side's tip), else 'missed'. The rule a playbook follows (gt_pool_cycle.before_deadline,
    gt_cycle.reveal_after) keeps that margin; the scenario measures a send inside it. Pure."""
    if sent_h is None or reorg_depth is None:
        return None
    return 'in_time' if int(deadline) - int(sent_h) > int(reorg_depth) + 1 else 'missed'


def reveal_class(landed_h, deadline):
    """the measured outcome: 'in_time' when the tx landed in the main chain below the deadline, 'missed' when it landed
    at or past it or never landed. Pure."""
    return 'in_time' if landed_h is not None and int(landed_h) < int(deadline) else 'missed'


def reveal_post(margin):
    """the post hook of reveal_reorg: deadline = the light tip at the send + margin; the measured class of the light
    tx, the expectation from the measured reorg depth, and whether they agree"""
    def post(rec):
        sh = rec.get('tx_sent_h')
        txs = rec.get('txs') or []
        dl = int(sh) + int(margin) if sh is not None else None
        got = reveal_class(txs[0].get('landed_h'), dl) if txs and dl is not None else None
        exp = reveal_expected(sh, dl, rec.get('reorg_depth')) if dl is not None else None
        rec['reveal'] = {'sent_h': sh, 'margin': int(margin), 'deadline': dl, 'landed_h': txs[0].get('landed_h') if txs else None,
                         'class': got, 'expected': exp, 'light_dropped': rec.get('loser') == 'node2',
                         'matches': got is not None and got == exp}
    return post


def cmd_reveal_reorg(a):
    """R36 GT-B139: the partition with a 'reveal' (the light side's tx) whose deadline is --deadline-margin blocks past
    the light tip it was sent at; the record says whether it landed before the deadline and whether that is what the
    measured reorg depth predicts (reveal_expected)."""
    if not a.tx_wallet:
        print('reveal_reorg needs --tx-wallet (a wallet served on the light leaf); nothing done')
        return 2
    return cmd_partition(a, kind='gt_reveal_reorg', post_hook=reveal_post(a.deadline_margin))


def readmit_class(resend, tx_cls):
    """R36 M3 GT-B139: what the light leaf did with a resent tx that only its dropped side had mined. resend: the
    hook's entry ({'stored', 'pool_after_restart', 'accepted', 'answer', ...}); tx_cls: the tx's tx_class after the
    follow window. Pure.
      readmitted_landed    accepted (the side-block re-admission) and mined again in the main chain (tx_landed_late)
      readmitted_pending   accepted but not mined within the follow window
      refused_mined        refused with Add_TX_To_Pool's 'Already mined' (the node without a Readmitter)
      refused_other        refused for another reason (the answer says which)
      not_applicable       the node did not hold the tx in its store, or still pooled it after the restart (no refusal
                           path to exercise)"""
    if not resend or not resend.get('stored') or resend.get('pool_after_restart'):
        return 'not_applicable'
    if resend.get('accepted'):
        return 'readmitted_landed' if tx_cls == 'tx_landed_late' else 'readmitted_pending'
    return 'refused_mined' if 'Already mined' in str(resend.get('answer') or '') else 'refused_other'


def readmit_heal(a):
    """the heal hook of readmit_reorg: read each tx's bytes from the light leaf's store, restart the light leaf (its
    in-memory mempool is gone, the dropped block's copy stays in its store), wait until it has the hub's height, then
    resend the bytes to it (DERO.SendRawTransaction) and record its answer"""
    G = [a.gt_testnet]

    def hook(rec, txids, by, step):
        light, hub = by['node2'], by['node0']
        raw = {}
        for txid in txids:
            try:
                raw[txid] = (rpc(light['rpc'], 'DERO.GetTransaction', {'txs_hashes': [txid]}).get('txs_as_hex') or [None])[0]
            except (RuntimeError, OSError):
                raw[txid] = None
        # the hub's producer pauses while the leaf restarts: a re-admission is only possible while the stable height is
        # below the tx's reference height (Readmit's rule, the mempool purge's), a few blocks after a shallow reorg
        step('producers_pause', rc=tb(G + ['produce', '--dir', a.dir, '--stop', '--wait', '60'])[0])
        rc, _ = tb(G + ['node-stop', '--dir', a.dir, '--name', 'node2', '--wait', '90'], timeout=200)
        step('light_restart_stop', rc=rc)
        rc, _ = tb(G + ['node-start', '--dir', a.dir, '--name', 'node2'])
        step('light_restart_start', rc=rc)
        wait_until(lambda: view(light['rpc']).get('ok'), 120, 2)
        wait_until(lambda: view(light['rpc']).get('height', 0) >= view(hub['rpc']).get('height', 1 << 62), 180, 3)
        # a resend before the restarted leaf has a peer is admitted but never relayed (measured R36 M3 run 2: re-admitted,
        # then purged from the leaf's pool unmined): wait for a connection first (the producers are paused meanwhile)
        peered = wait_until(lambda: (lambda v: v.get('in', 0) + v.get('out', 0) >= 1)(view(light['rpc'])), 180, 3)
        step('light_peered', ok=bool(peered), view=view(light['rpc']))
        out = []
        for txid in txids:
            st, v = tx_state(light['rpc'], txid), view(light['rpc'])
            ok, ans = False, None
            if raw[txid]:
                try:
                    r = rpc(light['rpc'], 'DERO.SendRawTransaction', {'tx_as_hex': raw[txid]})
                    ans = (r or {}).get('status')
                    ok = ans == 'OK'
                except (RuntimeError, OSError) as e:
                    ans = str(e)[:500]
            out.append({'txid': txid[:16], 'stored': bool(raw[txid]), 'pool_after_restart': bool(st.get('in_pool')),
                        'accepted': ok, 'answer': ans, 'height': v.get('height'), 'stableheight': v.get('stableheight'),
                        'light_version': v.get('version')})
            step('resend_light', **out[-1])
        rec['resend'] = out
        rc, _ = tb(G + ['produce', '--dir', a.dir, '--miner', a.miner, '--wallet', gtlib.testnet_genesis_address(hub['rpc']),
                        '--node', '0', '--cpu-max', str(a.cpu_heavy)])
        step('hub_produce_resume', rc=rc)
    return hook


def readmit_post(rec):
    """the post hook of readmit_reorg: each resent tx's readmit_class from its resend entry and its final class"""
    cls = {t.get('txid'): t.get('class') for t in rec.get('txs') or []}
    rec['readmit'] = [dict(txid=r.get('txid'), cls=readmit_class(r, cls.get(r.get('txid')))) for r in rec.get('resend') or []]


def cmd_readmit_reorg(a):
    """R36 M3 GT-B139: the partition with the light side's tx, then (after the heal) the light leaf restarted and the tx
    resent to it: a light leaf with the side-block Readmitter (cmd/derod/readmit_r36.go) takes it again
    (readmitted_landed once the hub mines it); one without refuses it 'Already mined' (refused_mined). Needs a shallow
    reorg (--blocks 2): a tx older than the stable height is past re-admission and soon past TX_VALIDITY_HEIGHT."""
    if not a.tx_wallet:
        print('readmit_reorg needs --tx-wallet (a wallet served on the light leaf); nothing done')
        return 2
    return cmd_partition(a, kind='gt_readmit_reorg', post_hook=readmit_post, heal_hook=readmit_heal(a))


def cmd_evict(a):
    """R36 GT-B139 'evict_mine_other' (the B12 shape, mainnet epoch 19,844): a tx sent through the light leaf reaches
    the hub's pool, the leaf restarts (its in-memory mempool is gone: the tx is 'lost' from its view), the hub mines it,
    and the leaf then sees it in the main chain. Recorded: each step's tx state per node, the class (evict_class) and
    whether gt_cycle.landed's rule (a tx in a valid block at height > 0) finds it on the leaf, i.e. no resend."""
    recs = load_nodes(a.dir)
    by = {r['name']: r for r in recs}
    if not recs[0].get('peers') or len(recs) != 3:
        print('evict_mine_other needs the 3-node star; nothing done')
        return 2
    if not a.tx_wallet:
        print('evict_mine_other needs --tx-wallet (a wallet served on the light leaf); nothing done')
        return 2
    for r in recs:
        gtlib.require_network(r['rpc'], 'testnet')
    hub, leaf = by['node0'], by['node2']
    G = [a.gt_testnet]
    rec = {'kind': 'gt_evict', 'network': 'testnet', 'measured_at': gtlib.now(), 'evict_node': 'node2', 'steps': []}
    t0 = time.time()

    def step(name, **kw):
        rec['steps'].append(dict(step=name, at=gtlib.now(), **kw))
        print(f'[{gtlib.now()}] {name} {json.dumps(kw)[:300]}', flush=True)

    def finish(code):
        rec['wall_s'] = round(time.time() - t0, 1)
        out = gtlib.write_record(f'harness/runtime/gt_evict_testnet_{ts()}.json', json.dumps(rec, indent=1, sort_keys=True) + '\n')
        print(json.dumps({'file': str(out.name), 'class': rec.get('class'), 'landed_rule': rec.get('landed_rule')}, indent=1))
        return code
    try:
        src = gtlib.rpc_call(a.tx_wallet, 'GetAddress', None, timeout=30, retries=2)['address']
    except (RuntimeError, OSError, KeyError) as e:
        step('refused', why=f'--tx-wallet GetAddress failed: {str(e)[:120]}')
        return finish(2)
    bad = tx_wallet_refusal(src, a.tx_to or src)
    if bad:
        step('refused', why=bad)
        return finish(2)
    step('producers_stop', rc=tb(G + ['produce', '--dir', a.dir, '--stop', '--wait', '60'])[0])
    h0 = view(hub['rpc']).get('height', 0)
    time.sleep(a.quiet_s)
    if view(hub['rpc']).get('height', 0) != h0:
        step('refused', why=f'the chain still grows with every gt-testnet producer stopped (another miner): {h0} -> '
                            f"{view(hub['rpc']).get('height')}")
        return finish(2)
    try:
        txid = gtlib.rpc_call(a.tx_wallet, 'transfer', {'transfers': [{'destination': a.tx_to or src, 'amount': 1}], 'ringsize': 2},
                              timeout=180, retries=1)['txid']
    except (RuntimeError, OSError, KeyError) as e:
        step('tx_send_failed', error=str(e)[:200])
        return finish(3)
    step('tx_sent', txid=txid[:16])
    seen = wait_until(lambda: tx_state(hub['rpc'], txid).get('in_pool') and tx_state(leaf['rpc'], txid).get('in_pool'), 120, 2)
    rec['pooled_before'] = bool(seen)
    step('pooled', hub=tx_state(hub['rpc'], txid), leaf=tx_state(leaf['rpc'], txid))
    rc, _ = tb(G + ['node-stop', '--dir', a.dir, '--name', 'node2', '--wait', '90'], timeout=200)
    step('leaf_stop', rc=rc)
    rc, _ = tb(G + ['node-start', '--dir', a.dir, '--name', 'node2'])
    step('leaf_start', rc=rc)
    if rc != 0 or not wait_until(lambda: view(leaf['rpc']).get('ok'), 120, 2):
        step('leaf_no_rpc')
        return finish(3)
    rec['after_restart'] = tx_state(leaf['rpc'], txid)
    step('after_restart', leaf=rec['after_restart'])
    rc, _ = tb(G + ['produce', '--dir', a.dir, '--miner', a.miner, '--wallet', gtlib.testnet_genesis_address(hub['rpc']),
                    '--node', '0', '--cpu-max', str(a.cpu_heavy)])
    step('hub_produce', rc=rc)

    def mined_everywhere():
        out = {}
        for n, r in by.items():
            st = tx_state(r['rpc'], txid)
            st['in_main'] = in_main(r['rpc'], st)
            out[n] = st
        return out if all(x['in_main'] for x in out.values()) and \
            all(view(r['rpc']).get('topoheight', 0) - x['block_height'] >= CONFIRM_DEPTH for (n, x), r in zip(out.items(), by.values())) else None
    fin = wait_until(mined_everywhere, a.timeout, 5)
    final = fin or {n: dict(tx_state(r['rpc'], txid), in_main=in_main(r['rpc'], tx_state(r['rpc'], txid))) for n, r in by.items()}
    rec['final'] = final
    rec['class'] = evict_class(rec['pooled_before'], rec['after_restart'], final)
    lf = final.get('node2') or {}
    rec['landed_rule'] = bool(lf.get('valid_block')) and int(lf.get('block_height') or 0) > 0     # gt_cycle.Cycle.landed
    step('final', cls=rec['class'], landed_rule=rec['landed_rule'])
    return finish(0 if rec['class'] in ('evicted_mined_other', 'not_evicted') else 3)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('cmd', choices=['overlap', 'partition', 'reveal_reorg', 'evict_mine_other', 'readmit_reorg'])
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
    ap.add_argument('--deadline-margin', type=int, default=3, help='reveal_reorg: the deadline, blocks past the light tip at the send')
    ap.add_argument('--quiet-s', type=int, default=60, help='evict_mine_other: seconds the chain must not grow with the producers stopped')
    ap.add_argument('--tx-to', default=None, help='the registered testnet address the tx pays 1 atomic to (default the wallet itself)')
    a = ap.parse_args(argv)
    if gtlib is None:
        print('gt_testnet_scenarios: playbooks/gtlib.py not found next to harness/', file=sys.stderr)
        return 2
    d = Path(a.dir).resolve()
    if 'dero-data' in d.parts or '.dero' in d.parts or (d.parent.name == 'node2' and d.name == 'data'):
        print(f'{a.dir}: a mainnet or node-2 data directory, not a gt-testnet directory; nothing done')
        return 2
    return {'overlap': cmd_overlap, 'partition': cmd_partition, 'reveal_reorg': cmd_reveal_reorg,
            'evict_mine_other': cmd_evict, 'readmit_reorg': cmd_readmit_reorg}[a.cmd](a)


if __name__ == '__main__':
    sys.exit(main())
