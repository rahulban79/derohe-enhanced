#!/usr/bin/env python3
"""test_gt_testnet_scenarios_r35b.py — KAT: the testnet partition / peer-overlap scenarios classify what they measure
right (R35 GT-B139 / R35-GT14, TN-05: reorg, lost-tx and late-landing paths had happened only on mainnet).
Offline: the nodes are fake RPCs; nothing is started.

  S1 common_ancestor: the highest topoheight with the same hash on both sides; None when nothing is shared
  S2 side_kept: how many of a side's pre-heal blocks the healed chain still holds
  S3 tx_class: mined only on the dropped side and in no pool = tx_lost; dropped then mined again = tx_landed_late;
     dropped and pooled = pending; mined on the kept side = landed; never mined and not pooled = tx_lost
  S4 overlap: a node without DERO.GetPeerInfo (the stock upstream build) yields None, never a fake 0; two fork nodes
     sharing a peer id are not independent
  S5 main refuses a mainnet (dero-data) or node-2 (node2/data) directory before reading anything
  S6 tx_wallet_refusal: the --tx-wallet send runs only from and to a testnet (deto1) address
  S7 partition with a mainnet --tx-wallet is refused before any gt-testnet call (no hub stop, no producer)
Planted defects: the ancestor takes the lowest shared topo; side_kept counts every block; a dropped-then-mined tx
  called landed; a dropped pooled tx called lost; the stock node's missing GetPeerInfo read as 0 overlap; peer-id
  overlap ignored; the dero-data refusal gone.
  python3 -I harness/kat/test_gt_testnet_scenarios_r35b.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import contextlib, importlib.util, io, os, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/gametheory/gt_testnet_scenarios.py'
TMP = Path(tempfile.mkdtemp(prefix='kat_gt_tnscen_'))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), DERO_RECORD_OUTBOX=str(TMP / 'box'))


def load(src):
    for sub in ('playbooks', 'harness/gametheory'):
        if str(ROOT / sub) not in sys.path:
            sys.path.insert(0, str(ROOT / sub))
    spec = importlib.util.spec_from_file_location(f'kgts_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src, str(SRC), 'exec'), m.__dict__)
    return m


def fake(peers):
    """rpc for nodes {hp: [(host, id), ...] or None (no GetPeerInfo)}"""
    def rpc(hp, method, params=None):
        if method == 'DERO.GetInfo':
            return {'testnet': True, 'height': 5, 'topoheight': 5, 'top_block_hash': 'aa'}
        if method == 'DERO.GetPeerInfo':
            if peers[hp] is None:
                raise RuntimeError('no such method')
            return {'peers': [{'address': h, 'peer_id': i} for h, i in peers[hp]]}
        raise RuntimeError(method)
    return rpc


def kats(m):
    out = []
    a = {1: 'g', 2: 'x', 3: 'y', 4: 'p'}
    b = {1: 'g', 2: 'x', 3: 'z', 4: 'q'}
    out.append(('S1', m.common_ancestor(a, b) == 2 and m.common_ancestor({1: 'a'}, {1: 'b'}) is None, m.common_ancestor(a, b)))
    out.append(('S2', m.side_kept({3: 'y', 4: 'p'}, {3: 'y', 4: 'q'}) == 1 and m.side_kept({3: 'z'}, {3: 'y'}) == 0,
                m.side_kept({3: 'y', 4: 'p'}, {3: 'y', 4: 'q'})))
    mined = {'n0': {'in_main': True, 'block_height': 9, 'in_pool': False}}
    pooled = {'n0': {'in_main': False, 'block_height': 0, 'in_pool': True}}
    gone = {'n0': {'in_main': False, 'block_height': 0, 'in_pool': False}}
    c = [m.tx_class(True, True, gone), m.tx_class(True, True, mined), m.tx_class(True, True, pooled),
         m.tx_class(True, False, mined), m.tx_class(False, False, gone)]
    out.append(('S3', c == ['tx_lost', 'tx_landed_late', 'pending', 'landed', 'tx_lost'], c))
    recs = [{'name': 'node0', 'rpc': 'h0'}, {'name': 'node1', 'rpc': 'h1'}, {'name': 'node2', 'rpc': 'h2', 'stock': True}]
    per, pairs = m.overlap(recs, fake({'h0': [('127.0.0.1', 'p1'), ('::1', 'p2')], 'h1': [('127.0.0.1', 'p0')], 'h2': None}))
    pr = {(p['a'], p['b']): p for p in pairs}
    s4a = pr[('node0', 'node2')]['independent'] is None and pr[('node0', 'node2')]['host_overlap'] is None
    per2, pairs2 = m.overlap(recs[:2], fake({'h0': [('::1', 'same')], 'h1': [('192.0.2.1', 'same')]}))
    s4b = pairs2[0]['peer_id_overlap'] == 1 and pairs2[0]['independent'] is False
    out.append(('S4', s4a and s4b and per['node2']['peerinfo'] is False, (pr[('node0', 'node2')], pairs2[0])))
    refused = []
    for d in ('/srv/dero-data/x', str(TMP / 'node2' / 'data')):
        with contextlib.redirect_stdout(io.StringIO()):
            try:
                rc = m.main(['overlap', '--dir', d])
            except (SystemExit, OSError, ValueError) as e:
                rc = f'raised {type(e).__name__}'
        refused.append(rc)
    out.append(('S5', refused == [2, 2], refused))
    w = 'deto1qysynthetic'
    s6 = [m.tx_wallet_refusal(w, w), m.tx_wallet_refusal('dero1qysynthetic', w), m.tx_wallet_refusal(w, 'deroi1qysynthetic'),
          m.tx_wallet_refusal(None, w)]
    out.append(('S6', s6[0] == '' and all(s6[1:]), s6))
    out.append(('S7', *_s7(m)))
    return out


def _s7(m):
    """cmd_partition with a mainnet --tx-wallet: refused (2) before any gt-testnet call (no hub stop, no producer)."""
    calls, g = [], m.gtlib
    saved = (m.load_nodes, m.view, m.tb, g.require_network, g.testnet_genesis_address, g.rpc_call)
    star = [{'name': 'node0', 'rpc': 'h0', 'peers': ['x']}, {'name': 'node1', 'rpc': 'h1'}, {'name': 'node2', 'rpc': 'h2'}]
    m.load_nodes = lambda d: star
    m.view = lambda hp, rpcf=None: {'ok': True, 'top': 'aa', 'height': 5, 'topoheight': 5}
    m.tb = lambda cmd, timeout=180: calls.append(cmd) or (0, '')
    g.require_network = lambda hp, want, rpc=None: {'testnet': True}
    g.testnet_genesis_address = lambda hp, rpc=None: 'deto1qysynthetic'
    g.rpc_call = lambda hp, method, params=None, **k: {'address': 'dero1qysynthetic'} if method == 'GetAddress' else {}
    try:
        a = m.argparse.Namespace(dir=str(TMP / 'tn'), gt_testnet='gt-testnet', miner='m', blocks=1, cpu_heavy=1, cpu_light=1,
                                 timeout=1, heal_timeout=1, tx_wallet='127.0.0.1:1', follow=0, tx_to=None)
        with contextlib.redirect_stdout(io.StringIO()):
            rc = m.cmd_partition(a)
    finally:
        m.load_nodes, m.view, m.tb, g.require_network, g.testnet_genesis_address, g.rpc_call = saved
    return rc == 2 and not calls, (rc, len(calls))


MUTANTS = [
    ("    return max(same) if same else None", "    return min(same) if same else None", 'the ancestor is the lowest shared topo'),
    ("    return sum(1 for t, h in pre.items() if post.get(t) == h)", "    return len(pre)", 'side_kept counts every block'),
    ("        if mined_now:\n            return 'tx_landed_late'\n", "", 'a dropped-then-mined tx is not landed late'),
    ("        return 'tx_lost' if not pooled else 'pending'", "        return 'tx_lost'", 'a dropped pooled tx called lost'),
    ("                pairs.append({'a': a, 'b': b, 'host_overlap': None, 'peer_id_overlap': None, 'independent': None,",
     "                pairs.append({'a': a, 'b': b, 'host_overlap': 0, 'peer_id_overlap': 0, 'independent': True,",
     "the stock node's missing GetPeerInfo read as no overlap"),
    ("'independent': ind['overlap'] == 0 and ids == 0}", "'independent': ind['overlap'] == 0}", 'peer-id overlap ignored'),
    ("    if 'dero-data' in d.parts or '.dero' in d.parts or (d.parent.name == 'node2' and d.name == 'data'):",
     "    if False:", 'the mainnet / node-2 directory refusal gone'),
    ("        if not isinstance(v, str) or not v.startswith('deto1'):", "        if not isinstance(v, str):",
     'a mainnet --tx-wallet / --tx-to accepted'),
    ("        why = tx_wallet_refusal(tx_from, tx_to)\n        if why:", "        why = tx_wallet_refusal(tx_from, tx_to)\n        if False:",
     'the partition ignores the tx-wallet refusal'),
]


def main():
    src = SRC.read_text()
    res = kats(load(src))
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200]}")
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(load(src.replace(a, b))))
        except Exception as e:  # noqa: BLE001 — a mutant that crashes the KAT is caught
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r35b testnet-scenario KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
