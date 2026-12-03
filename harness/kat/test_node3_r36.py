#!/usr/bin/env python3
"""test_node3_r36.py — KAT: node 3, the stock-upstream third node on this Mac (R36 GT-B105 (b)/(c), the user's
2026-11-28 decision), is checkable by node2_check / twonode_round without breaking node 2.

  T1 exclusive_hosts: the hosts of a plist's --add-exclusive-node=<host:port> arguments (sorted, ports dropped)
  T2 independence_stock: overlap = node 1's live peer hosts against node 3's exclusive list; n2_peers = what the node
     reports connected (GetInfo in + out), capped by the list; LAN entries counted; counts only (no address)
  T3 live(role='node3') over fake nodes where node 3 serves no DERO.GetPeerInfo (stock): the record names role node3,
     nodes ['node1', 'node3'], independence.source = the stock source, A5 / A8 / A9 PASS and the record holds no
     address; an exclusive list that node 1 also holds FAILS A5 (and only through the overlap)
  T4 build_kind: '3.6.0-153.DEROHE.STARGATE+21082026' stock, '+22102026.r35' fork, no metadata unknown; the diversity
     build axis of fork vs stock is diverse with stock_upstream true; fork vs the same fork is not diverse
  T5 gates: a stock node-3 record whose live window is not applicable drops ONLY that gate and passes on the rest
     (provenance ['node1', 'node3']); the same record with a fork build keeps the gate (and fails it); a node-3 record
     labelled node2 fails provenance
  T6 round_record(role='node3') over fake nodes (stock node 3): consensus_compare is the header agreement (agree),
     gates_na == ['live_window_agree'], diversity.build diverse + stock_upstream, peers from the exclusive list, ok;
     the record text passes twonode_round.leaks (no address, no home path)
  T7 CLI wiring: node2_check --role node3 without --n2 reads 50102 (with --n2 the given port), and node 3's records
     are not node 2's (G39 reads node 2's series); twonode_round --role node3 writes gt_node3_round_<ts>.json
Planted defects (MUTANTS, each must be caught): overlap never counted; the stock fallback never taken; stock read as
fork; stock_upstream dropped; the not-applicable gate drop without the stock condition; --role ignored for the port;
node 3 writing node 2's record; the exclusive-node regex broken; the twonode role series ignored.
  python3 -I harness/kat/test_node3_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import contextlib, copy, importlib.util, io, json, re, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
N2C = ROOT / 'harness/gametheory/node2_check.py'
TNR = ROOT / 'harness/gametheory/twonode_round.py'
STOCK_V = '3.6.0-153.DEROHE.STARGATE+21082026'
FORK_V = '3.6.0-153.DEROHE.STARGATE+22102026.r35'
IP_RX = re.compile(r'\b\d{1,3}(\.\d{1,3}){3}\b')


def _mod(path, name, src=None):
    spec = importlib.util.spec_from_file_location(f'{name}_{uuid.uuid4().hex[:6]}', path)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(path)
    exec(compile(src if src is not None else Path(path).read_text(), str(path), 'exec'), m.__dict__)
    return m


R34 = _mod(ROOT / 'harness/kat/test_gt_node2_r34.py', 'r34kat')


class Node1(R34.FakeNode):
    def __call__(self, method, params=None):
        r = super().__call__(method, params)
        if method == 'DERO.GetInfo':
            r = dict(r, version=FORK_V)
        return r


class StockNode(R34.FakeNode):
    """a stock derod: no GetPeerInfo (rpc() returns None for an error answer), a stock version, connection counts"""
    def __call__(self, method, params=None):
        if method == 'DERO.GetPeerInfo':
            return None
        r = super().__call__(method, params)
        if method == 'DERO.GetInfo':
            r = dict(r, version=STOCK_V, incoming_connections_count=0, outgoing_connections_count=2)
        return r


PLIST = ('<array><string>/x/derod</string><string>--rpc-bind=127.0.0.1:50102</string>'
         '<string>--add-exclusive-node=198.51.100.7:10101</string><string>--add-exclusive-node=203.0.113.50:18089</string>'
         '<string>--add-exclusive-node=198.51.100.7:10101</string></array>')


def run_live3(m, excl, nb=12):
    top = 7930500
    nodes = {'n1': Node1(0, top, started=1000), 'n3': StockNode(7930057, top, started=5000, pruned=7930057)}
    m.rpc = lambda hp, method, params=None, timeout=30: nodes[hp](method, params)
    m.time.sleep = lambda s: None
    AT = m._audit_tasks()

    class _R:
        def __init__(self, url):
            self.n = nodes[url.split('//')[1].split('/')[0]]

        def __call__(self, method, params=None):
            return self.n(method, params)
    AT.RI.Rpc = _R
    m._audit_tasks = lambda: AT
    return m.live('n1', 'n3', ['ab' * 32, 'cd' * 32], sample=50, now=2000000, role='node3',
                  stock_view=lambda: (list(excl), nb)), nodes


def node_kats(m):
    out = []
    ex = m.exclusive_hosts(PLIST)
    out.append(('T1', ex == ['198.51.100.7', '203.0.113.50'] and m.exclusive_hosts('') == [], ex))
    i = m.independence_stock(['203.0.113.9:1', '198.51.100.7:2'], ['198.51.100.7', '192.168.1.4', '203.0.113.50'],
                             {'incoming_connections_count': 1, 'outgoing_connections_count': 9}, 12)
    i0 = m.independence_stock([], ['198.51.100.7'], {}, 0)
    out.append(('T2', i['overlap'] == 1 and i['n2_peers'] == 3 and i['n2_local_peers'] == 1 and i['n2_bans'] == 12
                and i['source'] == m.STOCK_SOURCE and i0['n2_peers'] == 0 and not IP_RX.search(json.dumps(i)), (i, i0)))
    rec, _ = run_live3(m, ['198.51.100.7'])
    txt = json.dumps({k: v for k, v in rec.items() if k != 'checks'})
    c = rec['checks']
    bad, _ = run_live3(m, ['198.51.100.7', '203.0.113.9'])           # 203.0.113.9 is node 1's own peer
    fails = sorted(k for k, v in bad['checks'].items() if not v)
    out.append(('T3', rec.get('role') == 'node3' and [n['role'] for n in rec['nodes']] == ['node1', 'node3']
                and rec['independence'].get('source') == m.STOCK_SOURCE and c.get('A5_independent') is True
                and c.get('A8_handover') is True and c.get('A9_own_port') is True and not IP_RX.search(txt)
                and fails == ['A5_independent'] and bad['independence']['overlap'] == 1,
                ({k: v for k, v in c.items() if not v}, rec['independence'], fails)))
    return out


def tn_kats(T, N):
    out = []
    k = [T.build_kind(STOCK_V), T.build_kind(FORK_V), T.build_kind('3.6.0-153.DEROHE.STARGATE'), T.build_kind(None)]
    nodes = [{'version': FORK_V, 'started_at': 0}, {'version': STOCK_V, 'started_at': 10 ** 5}]
    boots = [{'prunedheight': 1}, {'prunedheight': 2}]
    d = T.diversity(nodes, {'overlap': 0, 'n2': 2}, boots)
    same = T.diversity([nodes[0], dict(nodes[0])], {'overlap': 0, 'n2': 2}, boots)
    out.append(('T4', k == ['stock', 'fork', 'unknown', 'unknown'] and d['build']['diverse'] is True
                and d['build']['stock_upstream'] is True and same['build']['diverse'] is False
                and same['build']['stock_upstream'] is False, (k, d['build'], same['build'])))
    rec = {'role': 'node3', 'nodes': [{'role': 'node1'}, {'role': 'node3'}], 'peers': {'overlap': 0, 'n2': 2},
           'consensus_compare': {'agree': True}, 'live_window_compare': {'not_applicable': True, 'agree': None},
           'bootstrap': [{'tree_agree': True}, {'tree_agree': True}], 'diversity': d}
    g, ok = T.gates(rec)
    fork = copy.deepcopy(rec)
    fork['diversity']['build']['kind_n2'] = 'fork'
    gf, okf = T.gates(fork)
    lab = dict(rec, role='node2')
    gl, okl = T.gates(lab)
    out.append(('T5', ok and 'live_window_agree' not in g and g.get('provenance') is True and not okf
                and gf.get('live_window_agree') is False and not okl and gl.get('provenance') is False, (g, gf, gl)))
    # T6 round_record over fakes (node 3 stock)
    top = 7930500
    nodes_ = {'n1': Node1(0, top, started=1000), 'n3': StockNode(7930057, top, started=5000, pruned=7930057)}
    N.rpc = lambda hp, method, params=None, timeout=30: nodes_[hp](method, params)
    N.time.sleep = lambda s: None
    N.stock_peer_view = lambda role, home=None: (['198.51.100.7'], 12)
    T._n2c = lambda: N

    class _NoNet:                             # the fork-only compares must not run for a stock node (and never dial)
        def __getattr__(self, k):
            def refuse(*a, **kw):
                raise RuntimeError(f'fork-only compare called: {k}')
            return refuse
    real_load = T._load
    T._load = lambda rel, name: real_load(rel, name) if rel.endswith('privkit.py') else _NoNet()
    r = T.round_record('n1', 'n3', window=40, now=2000000, role='node3')
    text = json.dumps(r, indent=1, sort_keys=True)
    cc = r['consensus_compare']
    out.append(('T6', r['ok'] and r['gates_na'] == ['live_window_agree'] and cc.get('agree') is True
                and int(cc.get('match') or 0) >= 1 and r['diversity']['build']['diverse'] is True
                and r['diversity']['build']['stock_upstream'] is True and r['peers'].get('source') == N.STOCK_SOURCE
                and r['peers']['n2'] == 1 and [n['role'] for n in r['nodes']] == ['node1', 'node3']
                and not T.leaks(text), (r.get('gates'), r.get('gates_na'), {k: cc.get(k) for k in ('agree', 'match', 'range')})))
    return out


def cli_kats(nsrc, tsrc):
    """T7: the --role wiring of both CLIs (live / round_record / writers stubbed)"""
    seen = []
    m = _mod(N2C, 'n2cli', nsrc)

    def live(main, n2, scids, sample=300, now=None, health_of=None, **kw):
        seen.append((n2, m.ROLE[0]))
        return {'ok': True, 'checks': {}, 'measured_at': '2026-11-28T10:00:00+0000', 'handover': {}}
    m.live = live
    m.read_scids = lambda p: ['ab' * 32]
    m.read_banlist = lambda p: None
    m.handover_ok = lambda h: (True, None)
    wrote = []
    gl = type(sys)('gtlib')
    gl.write_record = lambda rel, text: wrote.append(rel) or rel
    sys.modules['gtlib'] = gl
    with contextlib.redirect_stdout(io.StringIO()):
        m.main(['--scids', 'x', '--role', 'node3', '--write'])
        m.main(['--scids', 'x', '--role', 'node3', '--n2', '127.0.0.1:59999'])
        m.main(['--scids', 'x'])
    sys.modules.pop('gtlib', None)
    t = _mod(TNR, 'tncli', tsrc)
    tw = []
    t.round_record = lambda main, n2, window, now=None, role='node2': tw.append((n2, role)) or {
        'gates': {}, 'ok': True, 'peers': {}, 'diversity': {}, 'bootstrap': [], 'measured_at': '2026-11-28T10:00:00+0000'}
    t.write = lambda rel, rec: tw.append(rel) or rel
    with contextlib.redirect_stdout(io.StringIO()):
        t.main(['round', '--role', 'node3'])
        t.main(['round'])
    ok = (seen == [('127.0.0.1:50102', 'node3'), ('127.0.0.1:59999', 'node3'), ('127.0.0.1:20102', 'node2')]
          and wrote == ['harness/runtime/gt_node3_mainnet_20261128T100000.json', 'harness/runtime/gt_node3_mainnet.json']
          and tw == [('127.0.0.1:50102', 'node3'), 'harness/runtime/gt_node3_round_20261128T100000.json',
                     ('127.0.0.1:20102', 'node2'), 'harness/runtime/gt_twonode_round_20261128T100000.json'])
    return [('T7', ok, (seen, wrote, tw))]


def kats(nsrc, tsrc):
    m = _mod(N2C, 'n2c', nsrc)
    N = _mod(N2C, 'n2t', nsrc)
    T = _mod(TNR, 'tnr', tsrc)
    return node_kats(m) + tn_kats(T, N) + cli_kats(nsrc, tsrc)


MUTANTS = [
    ('n', "    return {'n2_peers': min(conn, len(ex)), 'main_peers': len(h1), 'overlap': len(h1 & ex),\n",
     "    return {'n2_peers': min(conn, len(ex)), 'main_peers': len(h1), 'overlap': 0,\n", 'overlap never counted'),
    ('n', "    if isinstance(pi2, dict):\n        peers2 = [x.get('address') for x in pi2.get('peers') or []]\n",
     "    if True:\n        peers2 = [x.get('address') for x in pi2.get('peers') or []]\n", 'the stock fallback never taken'),
    ('t', "    if re.fullmatch(r'\\d{8}', meta):\n        return 'stock'\n",
     "    if re.fullmatch(r'\\d{9}', meta):\n        return 'stock'\n", 'stock read as unknown'),
    ('t', "                   'stock_upstream': 'stock' in (k1, k2) and k1 != k2,",
     "                   'stock_upstream': False,", 'stock_upstream dropped'),
    ('t', "    if (lw.get('not_applicable') is True and ((rec.get('diversity') or {}).get('build') or {}).get('kind_n2') == 'stock'):\n",
     "    if lw.get('not_applicable') is True:\n", 'the not-applicable gate drop without the stock condition'),
    ('n', "        a.n2 = ROLES[a.role]['rpc']\n", "        pass\n", '--role ignored for the port'),
    ('n', "        print('wrote', gtlib.write_record(r['rec'], text))", "        print('wrote', gtlib.write_record(REC, text))",
     "node 3 writing node 2's latest record"),
    ('n', "re.findall(r'--add-exclusive-node=([^<\\s\"]+)', str(plist_text or ''))",
     "re.findall(r'--add-exclusive-node=([^<\\s\"]+):\\d+:', str(plist_text or ''))", 'the exclusive-node regex broken'),
    ('t', "        print('wrote', write(ROLE_SERIES[a.role].format(ts=ts_of(rec)), rec))",
     "        print('wrote', write(SERIES.format(ts=ts_of(rec)), rec))", 'the twonode role series ignored'),
]


def main():
    nsrc, tsrc = N2C.read_text(), TNR.read_text()
    res = kats(nsrc, tsrc)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:300]}")
    caught = 0
    for where, a, b, why in MUTANTS:
        txt = nsrc if where == 'n' else tsrc
        if txt.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({txt.count(a)}x): {why}')
            continue
        try:
            r = kats(nsrc.replace(a, b), tsrc) if where == 'n' else kats(nsrc, tsrc.replace(a, b))
            dead = not all(ok for _, ok, _ in r)
        except Exception as e:                                       # noqa: BLE001 — a crash is a caught mutant
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 node 3 KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
