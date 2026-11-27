#!/usr/bin/env python3
"""test_gt_node_ident_r34h.py — KAT: node identity (R34 GT-B103, D-GT-75, 2026-11-22: same_node compared started_at,
prunedheight and `network`, which is "" on both live nodes; distinctness rested on prunedheight alone, so a local relay
that rewrites uptime / prunedheight would count as a second node; chain_agree compared only hash_at_upto).

  I1 a proxy (relay) of node 1 with rewritten uptime AND prunedheight but the same peer set counts as ONE node
     (fingerprints read through audit_tasks.node_fingerprint from fake RPCs; the peer digest decides)
  I2 two nodes with disjoint peer sets (node2_check A5: overlap 0) count as two, weak_distinct False
  I3 without peer evidence: same start time, other prunedheight -> 2 and weak_distinct True; same start time and
     prunedheight but another `network` string -> ONE node (network is no longer compared)
  I4 seal(): no in-memory peer digest (`_peers`) survives, the result is JSON, holds no host, no 64-hex value; the
     proxy pair shares one peer_set label; the overlap is a count {'a~b': n}; nodes_distinct on the sealed
     fingerprints equals the raw count
  I5 chain_agree: same hash at upto but another treehash at upto -> False; a node that read no treehash is not a
     disagreement; treehash_at asks GetEncryptedBalance at upto's topoheight and keeps 12 hex
Planted defects: the peer digest is ignored; the pruned height no longer separates (identity by start time only);
`network` is compared again (it stays in the fingerprint for readers such as node2_check); the weak flag is dropped;
chain_agree ignores the treehash; seal keeps the peer digest.
  python3 -I harness/kat/test_gt_node_ident_r34h.py      exit 0 all pass · 1 a KAT failed or a defect survived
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
        spec = importlib.util.spec_from_file_location('gt_as34_kit_ni', ROOT / 'harness/kat/test_gt_audit_security_r34.py')
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        _AS['m'] = m
    return _AS['m']


def make_root(rel, text):
    d = Path(tempfile.mkdtemp(prefix='kat_nident_r34h_'))
    for r in COPY_DIRS:
        shutil.copytree(ROOT / r, d / r, ignore=shutil.ignore_patterns('__pycache__', 'r33'))
    for r in COPY_FILES:
        (d / r).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / r, d / r)
    (d / rel).write_text(text)
    return d



PEERS_1 = [{'address': f'peer{i}.node-one.invalid:18089'} for i in range(1, 9)]      # test-only names, no address
PEERS_2 = [{'address': f'peer{i}.node-two.invalid:18089'} for i in range(1, 7)]


def fake(uptime, pruned, peers, net='', th='ab' * 32, hash_up='cd' * 32, seen=None):
    def rpc(m, p=None):
        if seen is not None:
            seen.append((m, p))
        if m == 'DERO.GetInfo':
            return {'topoheight': 1000, 'height': 1000, 'version': 'v', 'uptime': uptime, 'prunedheight': pruned,
                    'treehash': 'ee' * 32, 'network': net, 'white_peerlist_size': 5, 'grey_peerlist_size': 1}
        if m == 'DERO.GetBlockHeaderByTopoHeight':
            return {'block_header': {'timestamp': 1_000_000 * 1000}}
        if m == 'DERO.GetBlock':
            return {'block_header': {'hash': hash_up, 'topoheight': 905, 'height': p['height']}}
        if m == 'DERO.GetPeerInfo':
            if peers is None:
                raise RuntimeError('not served')
            return {'peers': peers}
        if m == 'DERO.GetEncryptedBalance':
            return {'treehash': th}
        raise RuntimeError(m)
    return rpc


def kats(root):
    K = kit()
    out = []

    def run(name, fn):
        try:
            ok, det = fn()
            out.append((name, bool(ok), det, False))
        except Exception as e:  # noqa: BLE001 — a crash is INVALID, never a catch
            out.append((name, False, f'CRASH {type(e).__name__}: {e}', True))
    AT = K._mod(root, 'at')
    now = 1_000_100
    st = {}

    def i1():
        real = AT.node_fingerprint(fake(1000, 7498540, PEERS_1), 900, now=now)
        proxy = AT.node_fingerprint(fake(50000, 7930057, PEERS_1[:7]), 900, now=now)   # one peer churned
        st.update(real=real, proxy=proxy)
        n = AT.nodes_distinct([real, proxy])
        return n == 1, {'n': n}

    def i2():
        a = AT.node_fingerprint(fake(1000, 7498540, PEERS_1), 900, now=now)
        b = AT.node_fingerprint(fake(1000, 7498540, PEERS_2), 900, now=now)
        st['two'] = {'a': a, 'b': b}
        return AT.nodes_distinct([a, b]) == 2 and AT.weak_distinct([a, b]) is False, None

    def i3():
        a = AT.node_fingerprint(fake(1000, 7498540, None), 900, now=now)
        b = AT.node_fingerprint(fake(1000, 7930057, None), 900, now=now)
        c = AT.node_fingerprint(fake(1000, 7498540, None, net='x'), 900, now=now)
        d = AT.node_fingerprint(fake(1000, 7498540, None, net='y'), 900, now=now)
        ok = (AT.nodes_distinct([a, b]) == 2 and AT.weak_distinct([a, b]) is True and AT.nodes_distinct([c, d]) == 1
              and c['ident'].get('network') == 'x' and '_peers' not in a['ident'])
        return ok, {'ab': AT.nodes_distinct([a, b]), 'weak': AT.weak_distinct([a, b]), 'cd': AT.nodes_distinct([c, d])}

    def i4():
        raw = {'m2': st['real'], 'm3': st['proxy'], 'm4': st['two']['b']}
        sealed, over = AT.seal(raw)
        try:
            text = json.dumps(sealed)
        except TypeError as e:
            return False, f'not JSON: {e}'
        ok = ('_peers' not in text and '.invalid' not in text
              and not re.search(r'[0-9a-f]{64}', text) and sealed['m2']['ident']['peer_set'] == sealed['m3']['ident']['peer_set']
              != sealed['m4']['ident']['peer_set'] and over == {'m2~m3': 7, 'm2~m4': 0, 'm3~m4': 0}
              and AT.nodes_distinct(list(sealed.values())) == AT.nodes_distinct(list(raw.values())) == 2
              and '_peers' in st['real']['ident'])
        return ok, {'over': over, 'labels': {k: v['ident'].get('peer_set') for k, v in sealed.items()}}

    def i5():
        seen = []
        a = AT.node_fingerprint(fake(1000, 1, PEERS_1, th='11' * 32, seen=seen), 900, now=now, key='KEY')
        b = AT.node_fingerprint(fake(9000, 2, PEERS_2, th='22' * 32), 900, now=now, key='KEY')
        c = AT.node_fingerprint(fake(9000, 2, PEERS_2), 900, now=now)                    # no key: no treehash read
        q = [p for m, p in seen if m == 'DERO.GetEncryptedBalance']
        # R35 GT-B127: a tree hash one node did not report is not compared: None (unknown), never agreement
        ok = (AT.chain_agree([a, b]) is False and AT.chain_agree([a, c]) is None and a['chain']['treehash_at_upto'] == '11' * 6
              and c['chain']['treehash_at_upto'] is None and q == [{'address': 'KEY', 'topoheight': 905}])
        return ok, {'ab': AT.chain_agree([a, b]), 'ac': AT.chain_agree([a, c]), 'q': q}

    for name, fn in (('I1', i1), ('I2', i2), ('I3', i3), ('I4', i4), ('I5', i5)):
        run(name, fn)
    return out


MUTANTS = [
    ('harness/gametheory/audit_tasks.py', "    sh = _peer_share(ia, ib)\n", "    sh = None\n", 'the peer digest is ignored'),
    ('harness/gametheory/audit_tasks.py', "    if not ds and not dp:\n", "    if not ds:\n", 'the pruned height no longer separates'),
    ('harness/gametheory/audit_tasks.py', "    dp = ia.get('prunedheight') != ib.get('prunedheight')\n",
     "    dp = ia.get('prunedheight') != ib.get('prunedheight') or ia.get('network') != ib.get('network')\n", 'network compared again'),
    ('harness/gametheory/audit_tasks.py', "separation(x, y)[1] in ('pruned-only', 'start-only')", "separation(x, y)[1] in ()", 'the weak flag is dropped'),
    ('harness/gametheory/audit_tasks.py', "    if len(hs) > 1 or len(th) > 1:", "    if len(hs) > 1:", 'chain_agree ignores the treehash'),   # R35 re-anchored
    ('harness/gametheory/audit_tasks.py', "if not k.startswith('_')}", "if True}", 'seal keeps the peer digest'),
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
            print(f'  INVALID  {why}: only crashes {[d for _, _, d, c in r if c]}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}  [{','.join(k for k, ok, _, _ in r if not ok)}]")
    good = all(ok for _, ok, _, _ in res) and caught == len(MUTANTS)
    print(f'r34h node identity KATs: {sum(bool(ok) for _, ok, _, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
