#!/usr/bin/env python3
"""test_gt_twonode_r35a.py — KAT: two-node evidence integrity of the game-theory harness (R35 GT-B126, GT-B127,
GT-B128; findings N2-01, N2-02, N2-03, N2-06, N2-13). Offline: two fake nodes (synthetic peers from the TEST-NETs),
fake contract storage; every module is loaded from a temp copy of the tree, nothing is read from a node and nothing is
written to the tree.

  K1 audit_verify.main on two fake nodes with DISJOINT GetPeerInfo: one seal over both -> peer_set labels differ,
     verifier_nodes_distinct 2 (and a reader re-deriving it from the record's sealed fingerprints gets 2), the tree
     hash at upto read on both (chain_agree True), the contract read on BOTH nodes at ONE pinned topoheight, round
     VERIFIED, rc 0, no key/address in the record
  K2 node 2 fails: (a) node 2 cannot compute the truth -> UNVERIFIABLE 'one verifier node' (never VERIFIED); (b) node 2
     does not serve the contract -> UNVERIFIABLE (one-node storage); (c) a single --rpc on mainnet -> UNVERIFIABLE
  K3 altered contract storage on one node (a round key, then a global key) -> NODES-DISAGREE 'contract storage
     differs', rc 4 (an alarm)
  K4 chain_agree: one fingerprint without treehash_at_upto -> None (not agreement) and detection_entry not capable;
     require_tree with none reported -> None; equal -> True; a different hash -> False
  K5 audit_security_gate mainnet: V1 FAILS on verifier_nodes_distinct 1 and on verifier_chain_agree False / None; V5 = min(cycle_audit, audit_verify): 2/2 PASS,
     2/1 FAIL, 3/2 FAIL (the counts differ), a round chain_agree None FAIL
  K6 node2_check: verdict on an R35 record: node 1's stale tip fails A1, a pinned tree hash a node did not report fails
     A3, node 1 unhealthy fails A7, no hand-over ban held fails A8, a ban < 48 h passes with a WARN; live() over two
     fake nodes writes main_tip_age_s, 3 pinned tree hashes, health on both nodes and the hand-over counts
  K7 gt_gate G39: a fresh passing record PASS; older than the round start FAIL; no health_main FAIL; a record whose own
     ok disagrees with the re-derived verdict FAIL; a < 48 h ban PASS with WARN; no record FAIL
  K8 audit_verify._records without --record reads the tree + outbox cycle records (it raised TypeError: list | set);
     audit_runs names the runs that installed the SCID (the default records are that deployment's only)
Planted defects (exact source replacements; each must be CAUGHT; a crash is INVALID): the per-node seal restored; the
min-nodes rule dropped; the storage compare dropped; the storage read unpinned; the tree-hash key dropped; a missing
tree hash read as agreement; V1 distinct check dropped; V5 count-equality dropped; A1 node-1 tip dropped; A3 None read
as equal; A8 dropped; node 1 health dropped; G39 freshness dropped; G39 health_main presence dropped; the record
glob list | set back; any run with an audit SCID taken as the deployment.
  python3 -I harness/kat/test_gt_twonode_r35a.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import contextlib, datetime, importlib.util, io, json, os, re, shutil, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
TMP = Path(tempfile.mkdtemp(prefix='kat_twonode_r35a_'))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), DERO_RECORD_OUTBOX=str(TMP / 'box'))
SUBS = ('harness/gametheory', 'harness/kit', 'playbooks')
NAMES = ('audit_tasks', 'reward_intel', 'gtlib', 'sentinel_tasks', 'sc_node_read', 'banguard', 'recordfence')

TIP = 7940100
LO, HI = 7940000, 7940009
SCID = 'ab' * 32
KEY = 'fake-registered-miner-key'


def hexs(t):
    return t.encode().hex()


def fake_block(h):
    return {'height': h, 'topoheight': h, 'hash': f'{h:064x}', 'miners': ['unknown', KEY], 'reward': 61000,
            'timestamp': (2_000_000 - 10) * 1000 if h == TIP else h}


class Node:
    """a fake derod JSON-RPC: chain, peers, contract storage, tree hash. Every call is logged."""

    def __init__(self, pruned, peers, storage, uptime=500000, down=(), started=None):
        self.pruned, self.peers, self.storage, self.uptime, self.down = pruned, list(peers), storage, uptime, set(down)
        self.log = []

    def __call__(self, method, params=None):
        p = dict(params or {})
        self.log.append((method, p))
        if '*' in self.down or method in self.down:
            raise OSError('node down')
        if method == 'DERO.GetInfo':
            return {'height': TIP, 'topoheight': TIP, 'prunedheight': self.pruned, 'version': 'r34', 'treehash': 'c' * 64,
                    'uptime': self.uptime, 'network': '', 'white_peerlist_size': 3, 'grey_peerlist_size': 9}
        if method == 'DERO.GetBlock':
            h = int(p['height'])
            if 'range' in self.down and LO <= h <= HI:
                raise OSError('range not served')
            return {'block_header': fake_block(h)}
        if method == 'DERO.GetBlockHeaderByTopoHeight':
            return {'block_header': fake_block(int(p['topoheight']))}
        if method == 'DERO.GetSC':
            return json.loads(json.dumps(self.storage))
        if method == 'DERO.GetPeerInfo':
            return {'peers': [{'address': a} for a in self.peers]}
        if method == 'DERO.GetEncryptedBalance':
            if p.get('address') != KEY:
                raise RuntimeError('unregistered')
            return {'treehash': f"{int(p['topoheight']):064x}"}
        raise KeyError(method)


def storage(AT, tweak=None, gtweak=None):
    truth = AT.headers_answer([dict(fake_block(h)) for h in range(LO, HI + 1)])
    sk = {'a0_task': 1, 'a0_from': LO, 'a0_upto': HI, 'a0_st': 1, 'a0_mode': 0, 'a0_sa': hexs(truth), 'a0_win': hexs(truth),
          'a0_n': 2, 'a0_nr': 2, 'a0_nd': 0, 'a0_nw': 2, 'a0_disp': 0, 'a0_share': 50, 'a0_efee': 1, 'a0_bounty': 100,
          'a0_0_v': 1, 'a0_0_ans': hexs(truth), 'a0_1_v': 1, 'a0_1_ans': hexs(truth), 'na': 1, 'ver': 33, 'maxn': 8,
          'efee': 1, 'bond': 5}
    if tweak:
        sk[tweak] = hexs('f' * 64) if tweak.endswith('_ans') else 9
    if gtweak:
        sk[gtweak] = 77
    return {'stringkeys': sk, 'uint64keys': {}, 'balance': 0}, truth


P1 = ('203.0.113.1:18089', '203.0.113.2:18089', '203.0.113.3:18089')
P2 = ('198.51.100.1:18089', '198.51.100.2:18089')


def make_root(over=None):
    """a temp copy of the tree's game-theory code; over = (rel, anchor, replacement) applied to the copy."""
    r = TMP / f'root_{uuid.uuid4().hex[:6]}'
    for sub in SUBS:
        shutil.copytree(ROOT / sub, r / sub, ignore=shutil.ignore_patterns('__pycache__', 'r33', 'runtime', 'loop'))
    (r / 'harness/runtime').mkdir(parents=True, exist_ok=True)
    shutil.copy(ROOT / 'harness/round.json', r / 'harness/round.json')
    if over:
        f = r / over[0]
        f.write_text(f.read_text().replace(over[1], over[2]))
    return r


def mod(root, rel):
    for n in NAMES:
        sys.modules.pop(n, None)
    for sub in SUBS:
        p = str(Path(root) / sub)
        while p in sys.path:
            sys.path.remove(p)
        sys.path.insert(0, p)
    spec = importlib.util.spec_from_file_location(f'k35a_{uuid.uuid4().hex[:6]}', Path(root) / rel)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def run_av(root, n1, n2=None, urls=None):
    """audit_verify.main over the fake nodes; -> (rc, doc or None, stdout)."""
    AV = mod(root, 'harness/gametheory/audit_verify.py')
    nodes = {'node1': n1, 'node2': n2}

    class R:
        def __init__(self, url=None):
            self.url = url
            self.n = nodes[url.split('//')[1].split('/')[0]]

        def __call__(self, method, params=None):
            return self.n(method, params)
    AV.AT.RI.Rpc = R
    out = TMP / f'av_{uuid.uuid4().hex[:6]}.json'
    rec = TMP / 'empty_record.json'
    rec.write_text('{}')
    argv = ['--network', 'mainnet', '--scid', SCID, '--record', str(rec), '--out', str(out)]
    for u in urls or (['http://node1/json_rpc', 'http://node2/json_rpc'] if n2 is not None else ['http://node1/json_rpc']):
        argv += ['--rpc', u]
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = AV.main(argv)
    doc = json.loads(out.read_text()) if out.exists() else None
    return rc, doc, buf.getvalue(), AV


def r0(doc):
    return (doc or {}).get('rounds', [{}])[0]


def kats(root):
    out = []

    def run(name, fn):
        try:
            ok, d = fn()
        except Exception as e:  # noqa: BLE001 — a KAT that raises fails (it is not a catch for a mutant: see main)
            ok, d = False, f'raised {type(e).__name__}: {e}'
        out.append((name, bool(ok), d))

    AT = mod(root, 'harness/gametheory/audit_tasks.py')
    st, truth = storage(AT)

    def k1():
        n1, n2 = Node(7498540, P1, st), Node(7930057, P2, st)
        rc, doc, txt, AV = run_av(root, n1, n2)
        vn = doc['verifier_nodes']
        labels = [x['fingerprint']['ident'].get('peer_set') for x in vn]
        rederived = AV.AT.nodes_distinct([x['fingerprint'] for x in vn])
        sc_t = {k: [p.get('topoheight') for m, p in n.log if m == 'DERO.GetSC'] for k, n in (('n1', n1), ('n2', n2))}
        pin = doc['storage']['pinned_topoheight']
        text = json.dumps(doc)
        ok = (rc == 0 and r0(doc)['verdict'] == 'VERIFIED' and doc['verifier_nodes_distinct'] == 2 and rederived == 2
              and labels[0] != labels[1] and doc['verifier_chain_agree'] is True
              and all(x['fingerprint']['chain']['treehash_at_upto'] for x in vn)
              and doc['verifier_peer_overlap'] == {'node1~node2': 0}
              and pin == TIP - AV.AT.SETTLE and sc_t == {'n1': [pin], 'n2': [pin]}
              and doc['storage']['nodes_read'] == ['node1', 'node2'] and KEY not in text and not AV.check(doc)
              and not re.search(r'\b\d{1,3}(\.\d{1,3}){3}\b', text))
        return ok, {'rc': rc, 'v': r0(doc).get('verdict'), 'distinct': doc['verifier_nodes_distinct'], 'rederived': rederived,
                    'labels': labels, 'agree': doc['verifier_chain_agree'], 'sc_t': sc_t, 'pin': pin}
    run('K1', k1)

    def k2():
        rc_a, da, _, _ = run_av(root, Node(7498540, P1, st), Node(7930057, P2, st, down=('range',)))
        rc_b, db, _, _ = run_av(root, Node(7498540, P1, st), Node(7930057, P2, st, down=('DERO.GetSC',)))
        rc_c, dc, _, _ = run_av(root, Node(7498540, P1, st))
        a, b, c = r0(da), r0(db), r0(dc)
        ok = (a.get('verdict') == 'UNVERIFIABLE' and 'one verifier node' in a['facts'].get('why', '')
              and b.get('verdict') == 'UNVERIFIABLE' and 'storage' in b['facts'].get('why', '')
              and c.get('verdict') == 'UNVERIFIABLE' and rc_a == rc_b == rc_c == 0)
        return ok, {k: (x.get('verdict'), x.get('facts', {}).get('why')) for k, x in (('a', a), ('b', b), ('c', c))}
    run('K2', k2)

    def k3():
        alt, _ = storage(AT, tweak='a0_1_ans')
        galt, _ = storage(AT, gtweak='bond')
        rc1, d1, _, _ = run_av(root, Node(7498540, P1, st), Node(7930057, P2, alt))
        rc2, d2, _, _ = run_av(root, Node(7498540, P1, st), Node(7930057, P2, galt))
        a, b = r0(d1), r0(d2)
        ok = (a.get('verdict') == b.get('verdict') == 'NODES-DISAGREE' and a['facts'].get('why') == 'contract storage differs'
              and b['facts'].get('why') == 'contract storage differs' and rc1 == rc2 == 4 and d1['alarms_not_drill'] == [0])
        return ok, {'round': (a.get('verdict'), a.get('facts', {}).get('why'), rc1), 'global': (b.get('verdict'), rc2)}
    run('K3', k3)

    def k4():
        f = lambda th, h='aa': {'chain': {'hash_at_upto': h, 'treehash_at_upto': th}, 'ident': {'started_at': 1, 'prunedheight': 1}}  # noqa: E731
        g = lambda th, h='aa': {'chain': {'hash_at_upto': h, 'treehash_at_upto': th}, 'ident': {'started_at': 9000, 'prunedheight': 2}}  # noqa: E731
        mixed = AT.chain_agree([f('11'), g(None)])
        det = AT.detection_entry({'a': f('11'), 'b': g(None)})
        none_req = AT.chain_agree([f(None), g(None)], require_tree=True)
        none_sim = AT.chain_agree([f(None), g(None)])
        same, diff, hdiff = AT.chain_agree([f('11'), g('11')]), AT.chain_agree([f('11'), g('22')]), AT.chain_agree([f('11'), g('11', 'bb')])
        ok = (mixed is None and det['detection_capable'] is False and det['nodes_distinct'] == 2 and none_req is None
              and none_sim is True and same is True and diff is False and hdiff is False)
        return ok, {'mixed': mixed, 'cap': det['detection_capable'], 'none_req': none_req, 'same': same, 'diff': diff}
    run('K4', k4)

    def k5():
        g = mod(root, 'harness/kit/audit_security_gate.py')
        g.ROOT = Path(root)
        box = TMP / f'box_{uuid.uuid4().hex[:6]}'
        rt = box / 'harness/runtime'
        rt.mkdir(parents=True)
        vdoc = {'schema': 'gt_audit_verify/1 (r34 WS3)', 'rounds': [{'round': 0, 'verdict': 'VERIFIED', 'drill': None,
                                                                    'drill_failed': None, 'facts': {}}],
                'summary': {'VERIFIED': 1}, 'alarms_not_drill': [], 'drill_failures': [], 'measured_at': '2026-11-25T00:00:00+00:00',
                'verifier_chain_agree': True}

        def gate(vnd, nd, agree=True, vca=True):
            for f in rt.glob('*'):
                f.unlink()
            (rt / 'gt_audit_verify_mainnet.json').write_text(json.dumps(dict(vdoc, verifier_nodes_distinct=vnd, verifier_chain_agree=vca)))
            (rt / 'gt_cycle_audit_mainnet_20261125T000000.json').write_text(json.dumps(
                {'nodes_distinct': nd, 'detection': [{'nodes_distinct': nd, 'chain_agree': agree}]}))
            c = {x['id']: x['ok'] for x in g.gate('mainnet', box)['checks']}
            return c['V1'], c['V5']
        r = {'22': gate(2, 2), '12': gate(1, 2), '21v': gate(2, 1), '23': gate(2, 3), 'none': gate(2, 2, None),
             'vfork': gate(2, 2, vca=False), 'vnone': gate(2, 2, vca=None)}
        ok = (r['22'] == (True, True) and r['12'][0] is False and r['12'][1] is False and r['21v'][1] is False
              and r['23'][1] is False and r['none'][1] is False and r['vfork'][0] is False and r['vnone'][0] is False)
        return ok, r
    run('K5', k5)

    N2 = mod(root, 'harness/gametheory/node2_check.py')
    same = AT.same_node

    def good_rec():
        fp1 = {'ident': {'started_at': 1000, 'prunedheight': 7498540, 'network': ''}, 'chain': {'hash_at_upto': 'aa'}}
        fp2 = {'ident': {'started_at': 5000, 'prunedheight': 7930057, 'network': ''}, 'chain': {'hash_at_upto': 'aa'}}
        hl = {'healthy': True, 'problems': []}
        rec = {'measured_at': '2026-11-25T12:00:00+0000', 'tool': 'node2_check',
               'tip': {'main_height': 100, 'n2_height': 100, 'n2_tip_age_s': 10, 'main_tip_age_s': 12},
               'headers': {'checked': 120, 'match': 120, 'mismatch': 0, 'absent': 0},
               'tree': {'pinned': [{'topoheight': t, 'main': 'ab' * 6, 'n2': 'ab' * 6} for t in (100, 50, 0)]},
               'sc': {'n': 22, 'same': 22, 'diff': 0},
               'independence': {'n2_peers': 6, 'main_peers': 28, 'overlap': 0, 'n2_local_peers': 0, 'n2_bans': 4},
               'handover': {'n2_peers': 6, 'held': 6, 'min_remaining_s': 30 * 86400},
               'fingerprints': {'main': fp1, 'n2': fp2}, 'health': dict(hl), 'health_main': dict(hl),
               # R36 B365 A9 (G39 requires it since r36)
               'own_port': {'nodes': [{'role': r_, 'rpc_port': p_, 'answered': True, 'network_ok': True, 'endpoint': 'own'}
                                      for r_, p_ in (('node1', 10102), ('node2', 20102))], 'distinct': True, 'ok': True}}
        rec['ok'], rec['checks'] = N2.verdict(rec, same)
        return rec

    def k6():
        import copy
        fails = lambda r: [k for k, v in N2.verdict(r, same)[1].items() if not v]  # noqa: E731
        g = good_rec()
        a1 = copy.deepcopy(g); a1['tip']['main_tip_age_s'] = 91
        a3 = copy.deepcopy(g); a3['tree']['pinned'][1]['n2'] = None
        a3b = copy.deepcopy(g); a3b['tree']['pinned'][1]['main'] = None; a3b['tree']['pinned'][1]['n2'] = None
        a7 = copy.deepcopy(g); a7['health_main'] = {'healthy': False, 'problems': ['tip block is 400 s old']}
        a8 = copy.deepcopy(g); a8['handover'] = {'n2_peers': 6, 'held': 0, 'min_remaining_s': None}
        w = copy.deepcopy(g); w['handover']['min_remaining_s'] = 3600
        r = {'good': fails(g), 'a1': fails(a1), 'a3': fails(a3), 'a3b': fails(a3b), 'a7': fails(a7), 'a8': fails(a8), 'w': fails(w)}
        warn = N2.handover_ok(w['handover'])
        # live() over two fake nodes (the r34 node2 KAT's fakes)
        spec = importlib.util.spec_from_file_location(f'k35a_n2kat_{uuid.uuid4().hex[:6]}', ROOT / 'harness/kat/test_gt_node2_r34.py')
        K = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(K)
        m = mod(root, 'harness/gametheory/node2_check.py')
        lv = K.run_live(m, K.FakeNode(0, 7930500, started=1000),
                        K.FakeNode(7930057, 7930500, peers=('198.51.100.7:18089',), started=5000, pruned=7930057))
        pins = lv['tree']['pinned']
        live_ok = (lv['ok'] and lv['tip'].get('main_tip_age_s') == 10 and len(pins) == 3
                   and all(x['main'] and x['main'] == x['n2'] for x in pins) and lv['handover']['held'] == 1
                   and 'supply' not in lv and lv['checks'].get('A8_handover') is True)
        ok = (r == {'good': [], 'a1': ['A1_at_tip'], 'a3': ['A3_supply'], 'a3b': ['A3_supply'], 'a7': ['A7_health'],
                    'a8': ['A8_handover'], 'w': []} and warn[0] is True and 'WARN' in (warn[1] or '') and live_ok)
        return ok, {'fails': r, 'warn': warn, 'live': (lv['checks'], lv['tip'].get('main_tip_age_s'), pins)}
    run('K6', k6)

    def k7():
        GG = mod(root, 'harness/gametheory/gt_gate.py')
        start = datetime.datetime(2026, 11, 25, 0, 0, tzinfo=datetime.timezone.utc)
        g = good_rec()
        old = dict(g, measured_at='2026-11-24T23:00:00+0000')
        noh = {k: v for k, v in g.items() if k != 'health_main'}
        noh['ok'], noh['checks'] = N2.verdict(noh, same)
        lie = json.loads(json.dumps(g)); lie['tree']['pinned'][0]['n2'] = 'cd' * 6        # own ok stays True
        w = json.loads(json.dumps(g)); w['handover']['min_remaining_s'] = 7200
        nm = 'gt_node2_mainnet_20261125T120000.json'
        r = {k: GG.g39(root, start=start, records=[(nm, d)]) for k, d in
             (('good', g), ('old', old), ('noh', noh), ('lie', lie), ('warn', w))}
        none = GG.g39(root, start=start, records=[])
        ok = (r['good'][0] is True and not r['good'][1].startswith('WARN') and r['old'][0] is False and r['noh'][0] is False
              and r['lie'][0] is False and r['warn'][0] is True and r['warn'][1].startswith('WARN') and none[0] is False)
        return ok, {k: (v[0], v[1][:90]) for k, v in r.items()}
    run('K7', k7)

    def k8():                     # the CLI's default record glob (no --record) ran list | set: TypeError on every run
        AV = mod(root, 'harness/gametheory/audit_verify.py')
        rt = TMP / 'box/harness/runtime'
        rt.mkdir(parents=True, exist_ok=True)
        (rt / 'gt_cycle_mainnet_20261125T000000.json').write_text(json.dumps({'results': {'audits': []}}))
        try:
            got = AV._records([], 'mainnet')
        except TypeError as e:            # the defect itself: asserted, not a crash of the KAT
            return False, f'_records failed: {e}'
        runs = Path(os.environ['GT_HOME']) / 'runs'
        for name, sc in (('kat-v3', 'cd' * 32), ('kat-v4', SCID)):
            (runs / name).mkdir(parents=True, exist_ok=True)
            (runs / name / 'state.json').write_text(json.dumps({'network': 'mainnet', 'run_id': name, 'scids': {'audit': sc}}))
        run_ok = AV.audit_runs('mainnet', SCID) == {'kat-v4'} and AV.audit_runs('mainnet', 'ef' * 32) == set()
        return isinstance(got, list) and {'results': {'audits': []}} in got and run_ok, (len(got), run_ok)
    run('K8', k8)
    return out


MUTANTS = [
    ('harness/gametheory/audit_verify.py', "    sealed, over = AT.seal(raw)\n",
     "    sealed, over = {k: AT.seal({k: f})[0][k] for k, f in raw.items()}, {}\n", 'the per-node seal restored'),
    ('harness/gametheory/audit_verify.py', "    if got and len(got) < int(min_nodes) and len({t['answer'] for t in got}) == 1:\n",
     "    if False:\n", 'the min-nodes rule dropped (node 2 down -> a one-node verdict)'),
    ('harness/gametheory/audit_verify.py', "    if split['global'] or split['rounds'].get(int(a)):\n", "    if False:\n",
     'the storage compare dropped'),
    ('harness/gametheory/audit_verify.py', "{'scid': scid, 'code': False, 'variables': True, 'topoheight': int(pin)}",
     "{'scid': scid, 'code': False, 'variables': True}", 'the storage read unpinned'),
    ('harness/gametheory/audit_verify.py', "            raw[label] = AT.node_fingerprint(r_, up, key=key)\n",
     "            raw[label] = AT.node_fingerprint(r_, up)\n", 'the tree-hash key dropped'),
    ('harness/gametheory/audit_tasks.py', "    if None in tv and (th or require_tree):\n", "    if False:\n",
     'a missing tree hash read as agreement'),
    ('harness/kit/audit_security_gate.py', "        if network == 'mainnet' and not (isinstance(vnd, int) and vnd >= 2):      # R35 GT-B126\n",
     "        if False:\n", 'V1 verifier_nodes_distinct check dropped'),
    ('harness/kit/audit_security_gate.py', "nd_eff >= 2 and vnd == nd and agree and not mixed)", "nd_eff >= 2 and agree and not mixed)",
     'V5 count equality dropped'),
    ('harness/kit/audit_security_gate.py', "        if network == 'mainnet' and vca is not True:",
     "        if network == 'mainnet' and vca is False:", 'V1 verifier_chain_agree None read as agreement'),
    ('harness/kit/audit_security_gate.py', "        if network == 'mainnet' and vca is not True:",
     "        if False:", 'V1 verifier_chain_agree check dropped'),
    ('harness/gametheory/node2_check.py', "                      and ('main_tip_age_s' not in t or (t['main_tip_age_s'] is not None\n",
     "                      and (True or (t['main_tip_age_s'] is not None\n", 'A1 node-1 tip age dropped'),
    ('harness/gametheory/node2_check.py', "    return (len(pts) >= PINNED_N and all(x.get('main') and x.get('n2') for x in pts)\n",
     "    return (len(pts) >= PINNED_N\n", 'A3 a missing tree hash read as equal'),
    ('harness/gametheory/node2_check.py', "        c['A8_handover'] = handover_ok(rec.get('handover'))[0]\n",
     "        c['A8_handover'] = True\n", 'A8 dropped'),
    ('harness/gametheory/node2_check.py', "            c['A7_health'] = c['A7_health'] and hm.get('healthy') is True and not hm.get('problems')\n",
     "            pass\n", 'node 1 health dropped'),
    ('harness/gametheory/gt_gate.py', "    if mt is None or mt <= start:\n", "    if mt is None:\n", 'G39 freshness dropped'),
    ('harness/gametheory/gt_gate.py', "('health_main', 'health_main' in rec)", "('health_main', True)",
     'G39 health_main presence dropped'),
    ('harness/gametheory/audit_verify.py', "        fs = sorted(set(glob.glob(str(ROOT / f'harness/runtime/gt_cycle_{network}_2*.json')))\n"
     "                    | set(glob.glob(str(box / f'harness/runtime/gt_cycle_{network}_2*.json'))))",
     "        fs = sorted(set(glob.glob(str(ROOT / f'harness/runtime/gt_cycle_{network}_2*.json'))\n"
     "                    | set(glob.glob(str(box / f'harness/runtime/gt_cycle_{network}_2*.json')))))", 'the record glob list | set back'),
    ('harness/gametheory/audit_verify.py', "        if d.get('network') == network and (d.get('scids') or {}).get('audit') == scid:\n",
     "        if d.get('network') == network and (d.get('scids') or {}).get('audit'):\n", 'any run with an audit SCID taken as the deployment'),
]


def main():
    res = kats(make_root())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:300]}")
    caught = 0
    for rel, a, b, why in MUTANTS:
        src = (ROOT / rel).read_text()
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        try:
            r = kats(make_root((rel, a, b)))
        except Exception as e:  # noqa: BLE001 — a crash is INVALID, not CAUGHT
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        crashed = [k for k, ok, d in r if not ok and str(d).startswith('raised')]
        dead = [k for k, ok, d in r if not ok and not str(d).startswith('raised')]
        if dead:
            caught += 1
            print(f'  caught   {why} (by {", ".join(dead)})')
        elif crashed:
            print(f'  INVALID  {why}: only crashes ({crashed})')
        else:
            print(f'  SURVIVED {why}')
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    shutil.rmtree(TMP, ignore_errors=True)
    print(f'r35a two-node evidence KATs: {sum(ok for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
