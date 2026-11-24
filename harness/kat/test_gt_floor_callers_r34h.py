#!/usr/bin/env python3
"""test_gt_floor_callers_r34h.py — KAT: the audit read paths use the node-aware floor (R34 GT-B88, D-GT-75, 2026-11-22:
node 2 is pruned to 7,930,057; the static 7,498,540 floors of audit_tasks / audit_verify / gt_cycle / sentinel_respond
would ask node 2 for state it no longer holds). The floor itself is gtlib.node_floor / floor_check
(harness/kat/test_gt_node_floor_r34h.py); this KAT checks its callers.

  F1 audit_tasks.compute(task 1) of a range at 7,929,000 on a node-2 fake (prunedheight 7,930,057) is refused naming
     7930057 and reads no block; the same range on a node-1 fake (prunedheight 7,498,540) is computed
  F2 floor 0 (the private sim chain) stays 0 and asks the node nothing
  F3 audit_verify.verify over [node 1, node 2] for that range: node 2's truth is refused by its floor (nodes_failed),
     node 1's decides (VERIFIED), never NODES-DISAGREE from a refusal
  F4 sentinel_respond.compute_on on mainnet: a trigger below the node's floor returns None and never opens the node's
     audit RPC (gtlib.floor_check refuses first); one above the floor is computed
  F5 no static 7498540 literal is left in audit_tasks.py, audit_verify.py, gt_cycle.py, sentinel_respond.py
Planted defects: node_floor returns the static floor; compute skips the node floor; sentinel_respond drops floor_check;
the sim floor 0 is floored anyway.
  python3 -I harness/kat/test_gt_floor_callers_r34h.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import hashlib, importlib.util, json, re, shutil, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
COPY_DIRS = ('harness/gametheory', 'playbooks', 'harness/kit')
COPY_FILES = ('harness/kat/test_gt_r34r3.py',)
_AS = {}


def kit():
    """the r34 WS3 sim kit (FakeAudit, FakeNode, _sim, _mod), loaded once from the real tree, read-only."""
    if 'm' not in _AS:
        spec = importlib.util.spec_from_file_location('gt_as34_kit_fl', ROOT / 'harness/kat/test_gt_audit_security_r34.py')
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        _AS['m'] = m
    return _AS['m']


def make_root(rel, text):
    d = Path(tempfile.mkdtemp(prefix='kat_floor_r34h_'))
    for r in COPY_DIRS:
        shutil.copytree(ROOT / r, d / r, ignore=shutil.ignore_patterns('__pycache__', 'r33'))
    for r in COPY_FILES:
        (d / r).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / r, d / r)
    (d / rel).write_text(text)
    return d



LO, HI, TIP = 7929000, 7929029, 7940000


def chain_node(pruned, seen=None):
    def rpc(m, p=None):
        if seen is not None:
            seen.append(m)
        if m == 'DERO.GetInfo':
            return {'height': TIP, 'topoheight': TIP, 'prunedheight': pruned}
        if m == 'DERO.GetBlock':
            h = int(p['height'])
            if h < pruned:
                raise RuntimeError(f'height {h} is pruned on this node')
            return {'block_header': {'height': h, 'hash': hashlib.sha256(f'b{h}'.encode()).hexdigest(), 'topoheight': h,
                                     'miners': [f'k{h}'], 'reward': 1}}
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
    G = AT._gtlib()

    def f1():
        s2, s1 = [], []
        o2, w2 = AT.compute(1, LO, HI, rpc=chain_node(7930057, s2), floor=G.PRUNED_FLOOR)
        o1, w1 = AT.compute(1, LO, HI, rpc=chain_node(7498540, s1), floor=G.PRUNED_FLOOR)
        ok = (o2 is None and '7930057' in str(w2) and 'DERO.GetBlock' not in s2 and w1 is None and o1 and len(o1['answer']) == 64
              and s1.count('DERO.GetBlock') == HI - LO + 1)
        return ok, {'w2': w2, 'w1': w1}

    def f2():
        seen = []
        f = AT.node_floor(chain_node(7930057, seen), 0)
        return f == 0 and seen == [], {'floor': f, 'seen': seen}

    def f3():
        av = K._mod(root, 'verify')
        truth = AT.compute(1, LO, HI, rpc=chain_node(7498540), floor=G.PRUNED_FLOOR)[0]['answer']
        v = {'a0_task': 1, 'a0_from': LO, 'a0_upto': HI, 'a0_st': 1, 'a0_mode': 1, 'a0_n': 1, 'a0_nr': 1, 'a0_nw': 1,
             'a0_nd': 0, 'a0_0_v': 1, 'a0_0_ans': truth.encode().hex(), 'a0_sa': truth.encode().hex(), 'a0_bounty': 10, 'a0_efee': 1}
        doc = av.verify(v, [0], [('node1', chain_node(7498540)), ('node2', chain_node(7930057))], floor=G.PRUNED_FLOOR)
        row = doc['rounds'][0]
        ok = row['verdict'] == 'VERIFIED' and '7930057' in str(row['facts'].get('nodes_failed', {}).get('node2'))
        return ok, {'verdict': row['verdict'], 'facts': row['facts']}

    def f4():
        sr = K._mod(root, 'respond')
        import audit_tasks as ATs                        # the module compute_on imports (root's copy, cached)
        Gs = ATs._gtlib()
        opened = []
        node = chain_node(7930057)
        keep = (Gs.rpc_call, ATs.RI.Rpc)
        Gs.rpc_call = lambda hp, m, p=None, **k: node(m, p)
        ATs.RI.Rpc = lambda url=None, **k: (opened.append(url), node)[1]
        try:
            below = sr.compute_on('n2:1', {'task': 1, 'from': LO, 'upto': HI}, 'mainnet')
            n_below = len(opened)
            above = sr.compute_on('n2:1', {'task': 1, 'from': 7931000, 'upto': 7931029}, 'mainnet')
        finally:
            Gs.rpc_call, ATs.RI.Rpc = keep
        want = AT.compute(1, 7931000, 7931029, rpc=node, floor=G.PRUNED_FLOOR)[0]['answer']
        ok = below is None and n_below == 0 and above == want
        return ok, {'below': below, 'opened_below': n_below, 'above': (above or '')[:12]}

    def f5():
        hits = {}
        for rel in ('harness/gametheory/audit_tasks.py', 'harness/gametheory/audit_verify.py', 'playbooks/gt_cycle.py',
                    'playbooks/sentinel_respond.py'):
            n = len(re.findall(r'(?<![0-9])7_?498_?540(?![0-9])', (Path(root) / rel).read_text()))
            if n:
                hits[rel] = n
        return not hits, hits

    for name, fn in (('F1', f1), ('F2', f2), ('F3', f3), ('F4', f4), ('F5', f5)):
        run(name, fn)
    return out


MUTANTS = [
    ('harness/gametheory/audit_tasks.py',
     "    return max(int(floor), int(_gtlib().node_floor('node', lambda hp, m, p=None: rpc(m) if p is None else rpc(m, p))))",
     "    return int(floor)", 'node_floor returns the static floor'),
    ('harness/gametheory/audit_tasks.py', "    floor = node_floor(rpc, floor)\n", "", 'compute skips the node floor'),
    ('playbooks/sentinel_respond.py', "            floor = G.floor_check(hostport, int(trig['from']))", "            floor = G.PRUNED_FLOOR",
     'sentinel_respond drops floor_check'),
    ('harness/gametheory/audit_tasks.py', "    if not floor:\n        return 0\n", "", 'the sim floor 0 is floored anyway'),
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
    print(f'r34h floor callers KATs: {sum(bool(ok) for _, ok, _, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
