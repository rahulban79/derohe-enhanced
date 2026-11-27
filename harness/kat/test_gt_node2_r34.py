#!/usr/bin/env python3
"""test_gt_node2_r34.py — KATs for harness/gametheory/node2_check.py (r34 GT-B74, D-GT-58 revised: two independent
nodes on one Mac and one public IP).

  N1 header_agree: equal headers match; one changed field (tips, miners, reward ...) is a mismatch; a header one node
     cannot serve is absent, never a match
  N2 sc_agree: equal contracts are same; a changed variable or a missing contract is diff
  N3 independence: host_of handles host:port, [v6]:port and bare hosts; loopback / LAN / link-local peers count as
     local; a peer both nodes hold is overlap; counts only (no address in the output)
  N4 verdict: a good record passes A1..A6; each planted defect fails exactly its check: a stale tip, a height 3 behind,
     one header mismatch, 99 headers, a supply or tree-hash difference, a contract difference, a shared peer, a LAN
     peer, no bans, two names of one node (same start time, pruned height, network)
  N5 live() over two fake nodes (fake RPC, the tree's audit_tasks): two agreeing nodes PASS; a fork on node 2 (every
     hash from the fork point on differs) fails A2; node 2 sharing node 1's peer fails A5; the record holds no IPv4/IPv6 address text
Planted defects (each must be caught by an assertion; a crash is INVALID, never a catch): one per check A1..A6 and
the absent-is-a-match defect.

  python3 -I harness/kat/test_gt_node2_r34.py      exit 0 all pass · 1 a KAT failed or a planted defect survived
"""
import copy, importlib.util, json, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/gametheory/node2_check.py'


def load(src_text=None):
    spec = importlib.util.spec_from_file_location('node2_check_kat', SRC)
    m = importlib.util.module_from_spec(spec)
    if src_text is None:
        spec.loader.exec_module(m)
    else:
        m.__file__ = str(SRC)
        exec(compile(src_text, str(SRC), 'exec'), m.__dict__)
    return m


def hdr(t, **kw):
    h = {'hash': f'{t:064x}', 'height': t, 'topoheight': t, 'reward': 61000, 'difficulty': '1000', 'timestamp': t * 18000,
         'tips': [f'{t - 1:064x}'], 'miners': ['a', 'b']}
    h.update(kw)
    return h


FP1 = {'ident': {'started_at': 1000, 'prunedheight': 7498540, 'network': 'mainnet'}, 'chain': {'hash_at_upto': 'aa'}}
FP2 = {'ident': {'started_at': 5000, 'prunedheight': 7930057, 'network': 'mainnet'}, 'chain': {'hash_at_upto': 'aa'}}


def good():
    return {'tip': {'main_height': 100, 'n2_height': 100, 'n2_tip_age_s': 10},
            'headers': {'checked': 120, 'match': 120, 'mismatch': 0, 'absent': 0},
            'supply': {'supply_same': True, 'treehash_same': True}, 'sc': {'n': 16, 'same': 16, 'diff': 0},
            'independence': {'n2_peers': 6, 'main_peers': 31, 'overlap': 0, 'n2_local_peers': 0, 'n2_bans': 4},
            'fingerprints': {'main': FP1, 'n2': FP2}}


def planted(path, val):
    r = copy.deepcopy(good())
    d = r
    for k in path[:-1]:
        d = d[k]
    d[path[-1]] = val
    return r


class FakeNode:
    def __init__(self, first, top, fork=None, peers=('203.0.113.9:18089',), bans=4, started=1000, pruned=7498540):
        self.first, self.top, self.fork, self.peers, self.bans = first, top, fork, list(peers), bans
        self.started, self.pruned = started, pruned

    def __call__(self, method, params=None):
        p = params or {}
        if method == 'DERO.GetInfo':
            return {'height': self.top, 'topoheight': self.top, 'stableheight': self.top - 8, 'total_supply': 16875077,
                    'treehash': 'T' * 64, 'version': 'r34', 'uptime': 2000000 - self.started, 'prunedheight': self.pruned,
                    'network': 'mainnet', 'white_peerlist_size': 3, 'grey_peerlist_size': 9}
        if method == 'DERO.GetBlockHeaderByTopoHeight':
            t = int(p['topoheight'])
            if not self.first <= t <= self.top:
                return {}
            return {'block_header': hdr(t, hash='f' * 60 + f'{t % 65536:04x}') if self.fork is not None and t >= self.fork else hdr(t, timestamp=1999990000 if t == self.top else t * 18000)}
        if method == 'DERO.GetBlock':
            return {'block_header': hdr(int(p.get('height', 0)))}
        if method == 'DERO.GetSC':
            return {'code': 'Function X', 'balance': 5, 'balances': {}, 'stringkeys': {'k': p['scid'][:4]}, 'uint64keys': {}}
        if method == 'DERO.GetPeerInfo':     # R35 GT-B128 A8: node 1's hand-over bans hold node 2's fake peers
            return {'peers': [{'address': a} for a in self.peers], 'ban_count': self.bans,
                    'bans': [{'address': h, 'remaining_seconds': 10 ** 6} for h in ('198.51.100.7', '203.0.113.9', 'peer-b.example')]}
        if method == 'DERO.GetEncryptedBalance':   # R35 GT-B128 A3: the tree hash at a pinned topoheight
            return {'treehash': f"{int(p['topoheight']):064x}"}
        raise KeyError(method)


def run_live(m, n1, n2):
    nodes = {'n1': n1, 'n2': n2}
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
    return m.live('n1', 'n2', ['ab' * 32, 'cd' * 32], sample=50, now=2000000)


def kats(m):
    out = []
    a = m.header_agree([(hdr(1), hdr(1)), (hdr(2), hdr(2, tips=['x'])), (hdr(3), hdr(3, miners=['c'])),
                        (hdr(4), hdr(4, reward=1)), (hdr(5), None), (None, None)])
    out.append(('N1', a == {'checked': 6, 'match': 1, 'mismatch': 3, 'absent': 2}, a))
    s1 = {'code': 'c', 'balance': 1, 'balances': {}, 'stringkeys': {'a': 1}, 'uint64keys': {}}
    b = m.sc_agree([(s1, dict(s1)), (s1, dict(s1, stringkeys={'a': 2})), (s1, None)])
    out.append(('N2', b == {'n': 3, 'same': 1, 'diff': 2}, b))
    hs = [m.host_of('203.0.113.5:18089'), m.host_of('[2001:db8::1]:18089'), m.host_of('203.0.113.6'), m.host_of('2001:db8::2')]
    loc = [m.is_local(x) for x in ('127.0.0.1', '192.168.1.4', '10.0.0.2', '169.254.1.1', '::1', '203.0.113.5', 'junk')]
    ind = m.independence(['203.0.113.5:1', '198.51.100.1:1'], ['198.51.100.1:2', '192.168.1.9:3', '203.0.113.77:4'], 4)
    n3 = (hs == ['203.0.113.5', '2001:db8::1', '203.0.113.6', '2001:db8::2'] and loc == [True] * 5 + [False, False]
          and ind == {'n2_peers': 3, 'main_peers': 2, 'overlap': 1, 'n2_local_peers': 1, 'n2_bans': 4}
          and not re.search(r'\d+\.\d+\.\d+\.\d+', json.dumps(ind)))
    out.append(('N3', n3, (hs, loc, ind)))
    AT = m._audit_tasks()
    ok, c = m.verdict(good(), AT.same_node)
    cases = [(('tip', 'n2_tip_age_s'), 91, 'A1_at_tip'), (('tip', 'n2_height'), 97, 'A1_at_tip'),
             (('headers', 'mismatch'), 1, 'A2_headers'), (('headers', 'match'), 99, 'A2_headers'),
             (('headers', 'absent'), 1, 'A2_headers'),
             (('supply', 'supply_same'), False, 'A3_supply'), (('supply', 'treehash_same'), None, 'A3_supply'),
             (('sc', 'diff'), 1, 'A4_sc_state'), (('sc', 'n'), 0, 'A4_sc_state'),
             (('independence', 'overlap'), 1, 'A5_independent'), (('independence', 'n2_local_peers'), 1, 'A5_independent'),
             (('independence', 'n2_bans'), 0, 'A5_independent'), (('independence', 'n2_peers'), 0, 'A5_independent'),
             (('fingerprints', 'n2'), dict(FP1, chain={'hash_at_upto': 'bb'}), 'A6_distinct')]
    bad = []
    for path, val, want in cases:
        okp, cp = m.verdict(planted(path, val), AT.same_node)
        if okp or [k for k, v in cp.items() if not v] != [want]:
            bad.append((path, val, cp))
    no_same = m.verdict(good(), None)[0]
    out.append(('N4', ok and all(c.values()) and not bad and not no_same, (c, bad)))
    top = 7930500
    r_ok = run_live(load(SRC.read_text()) if m is None else m, FakeNode(0, top, started=1000),
                    FakeNode(7930057, top, peers=('198.51.100.7:18089',), started=5000, pruned=7930057))
    r_fork = run_live(m, FakeNode(0, top), FakeNode(7930057, top, fork=7930300, peers=('198.51.100.7:1',),
                                                    started=5000, pruned=7930057))
    r_share = run_live(m, FakeNode(0, top), FakeNode(7930057, top, started=5000, pruned=7930057))
    fails = lambda r: [k for k, v in r['checks'].items() if not v]
    txt = json.dumps(r_ok)
    n5 = (r_ok['ok'] and fails(r_fork) == ['A2_headers'] and fails(r_share) == ['A5_independent']
          and r_ok['headers']['n2_first_topo'] == 7930057
          and not re.search(r'\b\d{1,3}(\.\d{1,3}){3}\b|[0-9a-f]{1,4}::', txt))
    out.append(('N5', n5, (r_ok['checks'], fails(r_fork), fails(r_share))))
    return out


MUTANTS = [
    ("t['n2_tip_age_s'] <= TIP_AGE_MAX", "t['n2_tip_age_s'] <= 10 ** 9", 'A1 stale tip accepted'),
    ("h.get('mismatch') == 0 and h.get('absent') == 0", "h.get('absent') == 0", 'A2 a mismatch accepted'),
    ("bool(s.get('supply_same')) and bool(s.get('treehash_same'))", "bool(s.get('supply_same'))", 'A3 tree hash ignored'),
    ("int(sc.get('n', 0)) >= 1 and sc.get('diff') == 0", "int(sc.get('n', 0)) >= 1", 'A4 contract diff accepted'),
    ("and ind.get('overlap') == 0\n", "\n", 'A5 shared peer accepted'),
    ("and not same_node(fp['main'], fp['n2'])", "", 'A6 one node counted as two'),
    ("        if a is None or b is None:\n            out['absent'] += 1\n        elif",
     "        if False:\n            pass\n        elif a is None or b is None or", 'absent counted as a mismatch only'),
]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:300]}")
    src = SRC.read_text()
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            r = kats(load(src.replace(a, b)))
            dead = not all(ok for _, ok, _ in r)
        except Exception as e:                 # a crash is INVALID, not CAUGHT (R22 lesson)
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good_ = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34 node2 KATs: {sum(ok for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good_ else 1


if __name__ == '__main__':
    sys.exit(main())
