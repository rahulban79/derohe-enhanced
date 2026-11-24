#!/usr/bin/env python3
"""test_gt_c1_nodes_r34h.py — KAT: the C1 verifier recomputes the truth on EVERY distinct auditor node (R34 GT-B100,
D-GT-75, 2026-11-22: verify_round recomputed on ONE node, the sponsor's unless --verifier-daemon was given, and never
fingerprinted it; with a lying node 1 and no verifier daemon C1 read VERIFIED).

  C1 audit_verify.classify_nodes: agreeing truths -> the plain verdict; different truths -> NODES-DISAGREE with the
     per-node verdicts (never one truth picked); exclude_sponsor with the sponsor's node only -> UNVERIFIABLE (what it
     would read kept as single_node_verdict); NODES-DISAGREE is in VERDICTS and ALARM; a record with it passes --check
     only when it is listed in alarms_not_drill; sentinel_respond triggers C1 on it
  C2 the fake node pair (in-process sim cycle, gt_cycle.audit_round, task 3): node 1 adds 1 to every GetSC balance it
     serves; m1 (sponsor) and m2 sit on node 1, m3 on node 2 -> contract disp 1, nd 1, C1 NODES-DISAGREE; node 1's own
     reading would be VERIFIED (node_verdicts)
  C3 mainnet never defaults to the sponsor's node: an honest round with every wallet on node 1, re-verified with
     network mainnet, reads UNVERIFIABLE (single_node_verdict VERIFIED); the same on the sim reads VERIFIED
  C4 the verifier node is fingerprinted: verify.verifier_nodes holds a fingerprint per node (chain + ident, no host),
     sponsor_node flags, 12-hex truth prefixes only; verifier_nodes_distinct 2 in C2
  C6 (R34, the honest two-node mainnet round 6, 2026-11-22): m3 on node B and --verifier-daemon also node B, through
     DIFFERENT Rpc objects of one URL, every node serving a peer list: node B is ONE verifier group (not two),
     verifier1 is not the sponsor's node, verifier_nodes_distinct 2 (A and B), and the recorded verifier fingerprints
     carry peer_set labels of one seal (A and B differ)
  C5 standalone audit_verify.verify over a node list [lying node 1, honest node 2] reads NODES-DISAGREE on the C2 storage
Planted defects: the verifier falls back to the sponsor's node (C2 reads VERIFIED); classify_nodes picks the first
truth; the mainnet sponsor exclusion is dropped; the verifier fingerprint is dropped; NODES-DISAGREE is no alarm.
All nodes are in-process fakes (harness/kat/test_gt_audit_security_r34.py sim kit); nothing is sent, nothing written
outside temporary directories.
  python3 -I harness/kat/test_gt_c1_nodes_r34h.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, json, re, shutil, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
COPY_DIRS = ('harness/gametheory', 'playbooks', 'harness/kit')
COPY_FILES = ('harness/kat/test_gt_r34r3.py',)
_AS = {}


def kit():
    """the r34 WS3 sim kit (FakeAudit, FakeNode, _sim, _mod), loaded once from the real tree, read-only."""
    if 'm' not in _AS:
        spec = importlib.util.spec_from_file_location('gt_as34_kit_c1', ROOT / 'harness/kat/test_gt_audit_security_r34.py')
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        _AS['m'] = m
    return _AS['m']


def make_root(rel, text):
    d = Path(tempfile.mkdtemp(prefix='kat_c1n_r34h_'))
    for r in COPY_DIRS:
        shutil.copytree(ROOT / r, d / r, ignore=shutil.ignore_patterns('__pycache__', 'r33'))
    for r in COPY_FILES:
        (d / r).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / r, d / r)
    (d / rel).write_text(text)
    return d


def lying_cls(K):
    class Lying(K.FakeNode):
        """node 1 lies: every GetSC balance it serves is 1 atomic more"""
        def __call__(self, meth, p=None):
            r = super().__call__(meth, p)
            if meth == 'DERO.GetSC':
                r = dict(r, balance=int(r.get('balance') or 0) + 1)
            return r
    return Lying


def pair(K, lie=True):
    R, c = K.real_rules_consts()
    txs, sc_bal, cps = K._flows_fixture(c)
    ch = K._chain(R, c, 800)
    a = (lying_cls(K) if lie else K.FakeNode)(ch, 1000, txs, sc_bal, cps)
    b = K.FakeNode(ch, 9000, txs, sc_bal, cps)
    return {'http://nodeA:1/json_rpc': a, 'http://nodeB:2/json_rpc': b}


def sim(K, root, nodes, daemons):
    gc, cy, sc = K._sim(root, nodes, names=('m1', 'm2', 'm3'), daemons=daemons)
    cy.daemon = lambda meth, p=None: nodes['http://nodeA:1/json_rpc'](meth, p)
    return gc, cy, sc


HEX_LONG = re.compile(r'[0-9a-f]{13,}')


def kats(root):
    K = kit()
    out = []

    def run(name, fn):
        try:
            ok, det = fn()
            out.append((name, bool(ok), det, False))
        except Exception as e:  # noqa: BLE001 — a crash is INVALID, never a catch
            out.append((name, False, f'CRASH {type(e).__name__}: {e}', True))

    def c1():
        av = K._mod(root, 'verify')
        sr = K._mod(root, 'respond')
        T, W = K._sha('truth'), K._sha('wrong')
        r = av.read_round(K._round_vars(0, T, T, [T, T, W]), 0)
        agree = av.classify_nodes(r, [{'node': 'a', 'answer': T}, {'node': 'b', 'answer': T}])
        split = av.classify_nodes(r, [{'node': 'a', 'answer': T}, {'node': 'b', 'answer': W}])
        only_sp = av.classify_nodes(r, [{'node': 'a', 'answer': T, 'sponsor_node': True}], exclude_sponsor=True)
        doc = {'schema': av.SCHEMA, 'rounds': [{'round': 0, 'verdict': 'NODES-DISAGREE', 'drill': None}],
               'alarms_not_drill': [0], 'drill_failures': []}
        unlisted = dict(doc, alarms_not_drill=[])
        trig = sr.triggers({'rounds': [{'round': 0, 'task': 1, 'from': 1, 'upto': 2, 'verdict': 'NODES-DISAGREE'}]})
        ok = (agree[0] == 'VERIFIED' and split[0] == 'NODES-DISAGREE'
              and split[1].get('node_verdicts') == {'a': 'VERIFIED', 'b': 'DISPUTE-CORRECT'}
              and only_sp[0] == 'UNVERIFIABLE' and only_sp[1].get('single_node_verdict') == 'VERIFIED'
              and 'NODES-DISAGREE' in av.VERDICTS and 'NODES-DISAGREE' in av.ALARM
              and av.check(doc) == [] and av.check(unlisted) != [] and [t['source'] for t in trig] == ['C1'])
        return ok, {'agree': agree[0], 'split': split[0], 'only_sponsor': only_sp[0], 'trig': trig}

    st = {}

    def c2():
        nodes = pair(K)
        gc, cy, sc = sim(K, root, nodes, {'m3': 'nodeB:2'})
        o = cy.audit_round(3, 15000)
        st.update(o=o, sc=sc, nodes=nodes)
        v = o['verify'] or {}
        ok = (int(o['verdict']['disp']) == 1 and int(o['verdict']['nd']) == 1 and v.get('verdict') == 'NODES-DISAGREE'
              and (v.get('facts') or {}).get('node_verdicts', {}).get('node of m2') == 'VERIFIED')
        return ok, {'disp': o['verdict']['disp'], 'verify': v.get('verdict'), 'facts': v.get('facts')}

    def c3():
        nodes = pair(K, lie=False)
        gc, cy, sc = sim(K, root, nodes, {})
        o = cy.audit_round(1, 15000)
        v_sim = (o['verify'] or {}).get('verdict')
        cy.a.network = 'mainnet'                          # the same settled round, re-verified as on mainnet (floor 0)
        AT = K._mod(root, 'at')
        AT.RI.Rpc = lambda url=None, **k: nodes[url]
        node_rpc = {n: nodes['http://nodeA:1/json_rpc'] for n in cy.names}
        vm = cy.verify_round(sc.vars(), o['audit_round'], 1, o['from'], o['upto'], {}, AT, node_rpc, 0, None)
        ok = (v_sim == 'VERIFIED' and vm['verdict'] == 'UNVERIFIABLE' and vm['facts'].get('single_node_verdict') == 'VERIFIED'
              and all(x['sponsor_node'] for x in vm.get('verifier_nodes') or [{}]))
        return ok, {'sim': v_sim, 'mainnet': vm['verdict'], 'facts': vm['facts']}

    def c4():
        v = (st.get('o') or {}).get('verify') or {}
        vn = v.get('verifier_nodes') or []
        text = json.dumps(vn)
        ok = (len(vn) == 2 and all((x.get('fingerprint') or {}).get('chain') and (x.get('fingerprint') or {}).get('ident') for x in vn)
              and [x['sponsor_node'] for x in vn] == [True, False] and v.get('verifier_nodes_distinct') == 2
              and not HEX_LONG.search(text) and 'nodeA' not in text and 'nodeB' not in text and '_peers' not in text)
        return ok, {'verifier_nodes': vn, 'distinct': v.get('verifier_nodes_distinct')}

    def c5():
        av = K._mod(root, 'verify')
        n = st['nodes']
        av.AT.RI.Rpc = lambda url=None, **k: n[url]
        rec = {'results': {'audits': [{'audit_round': st['o']['audit_round'], 'task': 3,
                                       'turnstile': st['o'].get('turnstile')}]}}
        scids = ['f' * 64]
        doc = av.verify(st['sc'].vars(), [st['o']['audit_round']],
                        [('node1', n['http://nodeA:1/json_rpc']), ('node2', n['http://nodeB:2/json_rpc'])], [rec],
                        scids=scids, floor=0)
        row = doc['rounds'][0]
        ok = row['verdict'] == 'NODES-DISAGREE' and doc['alarms_not_drill'] == [row['round']] and av.check(doc) == []
        return ok, {'verdict': row['verdict'], 'facts': row['facts']}

    def c6():
        import sys as _s
        base = pair(K, lie=False)
        peers = {'http://nodeA:1/json_rpc': ['peer-a1', 'peer-a2', 'peer-a3'], 'http://nodeB:2/json_rpc': ['peer-b1', 'peer-b2', 'peer-b3']}

        class W:
            def __init__(self, url):
                self.url, self.n = url, base[url]

            def __call__(self, m, p=None):
                if m == 'DERO.GetPeerInfo':
                    return {'peers': [{'address': f'{h}:18089'} for h in peers[self.url]]}
                return self.n(m, p)
        gc, cy, sc = sim(K, root, base, {'m3': 'nodeB:2'})
        _s.modules['reward_intel'].Rpc = lambda url=None, **k: W(url)       # a NEW object per call, as on mainnet
        cy.a.verifier_daemon = 'nodeB:2'
        o = cy.audit_round(3, 15000)
        v = o['verify'] or {}
        vn = v.get('verifier_nodes') or []
        labels = {x['node']: ((x.get('fingerprint') or {}).get('ident') or {}).get('peer_set') for x in vn}
        ok = (sorted(x['node'] for x in vn) == ['node of m2', 'verifier1']
              and {x['node']: x['sponsor_node'] for x in vn} == {'verifier1': False, 'node of m2': True}
              and v.get('verifier_nodes_distinct') == 2 and labels['verifier1'] != labels['node of m2'])
        return ok, {'vn': [(x['node'], x['sponsor_node']) for x in vn], 'distinct': v.get('verifier_nodes_distinct'), 'labels': labels}

    for name, fn in (('C1', c1), ('C2', c2), ('C3', c3), ('C4', c4), ('C5', c5), ('C6', c6)):
        run(name, fn)
    return out


MUTANTS = [
    ('playbooks/gt_cycle.py', "            if not groups:                  # nobody to verify on",
     "            groups = []\n            if not groups:                  # nobody to verify on", "the verifier falls back to the sponsor's node"),
    ('harness/gametheory/audit_verify.py', "    if len({t['answer'] for t in got}) > 1:", "    if False:", 'classify_nodes picks the first truth'),
    ('playbooks/gt_cycle.py', "exclude_sponsor=self.a.network == 'mainnet')", "exclude_sponsor=False)", 'the mainnet sponsor exclusion is dropped'),
    ('playbooks/gt_cycle.py', "                vn.append({'node': label, 'sponsor_node': spn, 'fingerprint': sealed_v.get(label),",
     "                vn.append({'node': label, 'sponsor_node': spn, 'fingerprint': None,", 'the verifier fingerprint is dropped'),
    ('playbooks/gt_cycle.py', "            fps = ctx.get('fp_raw') or ctx.get('fp') or {}", "            fps = ctx.get('fp') or {}",
     'the verifier compares sealed labels of different seals'),
    ('harness/gametheory/audit_verify.py', "ALARM = ('COLLUDED-WRONG', 'DISPUTE-CORRECT', 'SPONSOR-WRONG', 'NODES-DISAGREE')",
     "ALARM = ('COLLUDED-WRONG', 'DISPUTE-CORRECT', 'SPONSOR-WRONG')", 'NODES-DISAGREE is no alarm'),
]


def main():
    res = kats(ROOT)
    for k, ok, d, _c in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:400] if not ok else ''}")
    caught = 0
    for rel, a, b, why in MUTANTS:
        src = (ROOT / rel).read_text()
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        d = make_root(rel, src.replace(a, b))
        try:
            r = kats(d)
        finally:
            shutil.rmtree(d, ignore_errors=True)
        dead = any(not ok and not crash for _, ok, _, crash in r)
        if not dead and any(crash for *_, crash in r):
            print(f'  INVALID  {why}: only crashes')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}  [{','.join(k for k, ok, _, _ in r if not ok)}]")
    good = all(ok for _, ok, _, _ in res) and caught == len(MUTANTS)
    print(f'r34h C1 nodes KATs: {sum(bool(ok) for _, ok, _, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
