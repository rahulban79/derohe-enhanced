#!/usr/bin/env python3
"""test_gt_pool_2node_r34h.py — KAT: the pool epoch audited on node 1 AND node 2 at ONE pinned topoheight (R34 GT-B87,
D-GT-75, 2026-11-22; harness/gametheory/pool_audit.py shared_read_at / field_diff / audit_pair / --second-rpc and its
call in playbooks/gt_pool_cycle.py after the pool_audit event). Offline: two fake nodes over the committed at-proof
vector (harness/kat/data/r34e_pool_atproof.json, epoch 19,792: blocks at 7,916,8xx), topoheight = height.

  P1 two agreeing nodes: both audits PASS, match, empty diff, verdict PASS, every GetSC on BOTH nodes at the pinned T
     (= min(tips) - 8), two fingerprints (rpc, prunedheight, floor, 12-hex block at T)
  P2 node 2's storage differs (burned + 1, balance + 1): match false, the diff names burned and balance, verdict
     MISMATCH, ok false; the CLI (--second-rpc) exits 3
  P3 node 2 pruned to 7,930,057, tips above it, the epoch's blocks below it: refused (gtlib.BelowFloor), no GetBlock on
     either node; the CLI exits 2. P3b: a pinned T under the floor is refused before any header at T is read
  P4 the nodes name different blocks at T: NodeMismatch, no GetSC read
  P5 node 2's tip is 3 blocks behind: T = node 2's tip - 8 on both nodes (never node 1's own tip)
  P6 gt_pool_cycle: verify_daemon = node 2 (127.0.0.1:20102) on mainnet, None on sim, off with 'none'; second_audit
     emits pool_audit_2node with both verdicts and the read point, a refusal is a pool_audit_2node_refused event (the
     loop goes on); main calls it right after the pool_audit event and the epoch record carries audit_2node
Planted defects: T from the higher tip; the floor is the lower one; the epoch floor check dropped; the T pre-check
dropped; the block-at-T comparison dropped; the diff sees nothing; a mismatch keeps node 1's verdict; the audits read
their own tips; no mainnet default second daemon; the cycle never calls the second audit.
  python3 -I harness/kat/test_gt_pool_2node_r34h.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import contextlib, copy, importlib.util, io, json, os, sys, tempfile, types, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
PA_SRC = ROOT / 'harness/gametheory/pool_audit.py'
PC_SRC = ROOT / 'playbooks/gt_pool_cycle.py'
VEC = ROOT / 'harness/kat/data/r34e_pool_atproof.json'
TMP = Path(tempfile.mkdtemp(prefix='kat_pool2n_'))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), DERO_RECORD_OUTBOX=str(TMP / 'box'))
TAG = 'a5a5a5a5a5a5a5e1'
N1, N2 = 'http://n1/json_rpc', 'http://n2/json_rpc'


def load(path, src=None, name=None):
    for sub in ('playbooks', 'harness/gametheory'):
        if str(ROOT / sub) not in sys.path:
            sys.path.insert(0, str(ROOT / sub))
    spec = importlib.util.spec_from_file_location(name or f'k2n_{path.stem}_{uuid.uuid4().hex[:6]}', path)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(path)
    exec(compile(src if src is not None else path.read_text(), str(path), 'exec'), m.__dict__)
    return m


def vector():
    return {c['name']: c for c in json.loads(VEC.read_text())['cases']}['outsider_double_topup']


class Node:
    """a read-only node over the vector: tip `tip` (topoheight = height), pruned at `pruned`; block ids 'b' * 64 unless
    fork; GetSC at a topoheight returns the before/after/final state of the at-proof record (as test_gt_pool_r34e)"""

    def __init__(self, c, tip, pruned=7498540, fork=False):
        self.c, self.h = copy.deepcopy(c), int(next(iter(c['blocks'])))
        self.rec = c['at_proof'][str(self.h)]
        self.H = int(self.rec['H'])
        self.tip, self.pruned, self.fork, self.log = tip, pruned, fork, []

    def state_at(self, x):
        if x < self.H:
            base = {k: v for k, v in self.c['storage'].items() if k != f'pr{self.h}'}
            base.update(self.rec['before'])
            return base
        if x == self.H:
            base = dict(self.c['storage'])
            base.update(self.rec['after'])
            return base
        return self.c['storage']

    def __call__(self, m, p):
        p = p or {}
        self.log.append((m, p.get('topoheight')))
        if m == 'DERO.GetInfo':
            return {'topoheight': self.tip, 'height': self.tip, 'prunedheight': self.pruned, 'version': 'fake'}
        if m == 'DERO.GetBlock':
            bl = self.c['blocks'][str(int(p['height']))]
            return {'blob': bl['blob'], 'block_header': {'txcount': bl['txcount'], 'topoheight': int(p['height'])}}
        if m == 'DERO.GetBlockHeaderByTopoHeight':
            t = int(p['topoheight'])
            if t > self.tip:
                return {}
            return {'block_header': {'height': t, 'topoheight': t, 'hash': ('c' if self.fork else 'b') * 64}}
        if m == 'DERO.GetSC':
            if p.get('variables'):
                return {'stringkeys': self.c['storage'], 'balance': int(self.c['balance']), 'installed': True}
            s = self.state_at(int(p.get('topoheight') or self.tip))
            return {'valuesstring': [str(s[k]) if k in s else 'NOT AVAILABLE err: leaf not found' for k in p.get('keysstring') or []],
                    'installed': True}
        raise RuntimeError(m)


def wire(PA, n1, n2):
    nodes = {N1: n1, N2: n2}
    PA.rpc = lambda url, m, p: nodes[url](m, p)


def guard(fn):
    try:
        return fn()
    except Exception as ex:  # noqa: BLE001 — an unexpected exception is a crash (INVALID for a mutant)
        return False, f'CRASH {type(ex).__name__}: {ex}'


def kats(PA, PC, pc_text=None):
    out = []
    c = vector()
    E = int(c['epoch'])
    base_top = Node(c, 0).H + 50
    gl = PA._gtl()

    def p1():
        n1, n2 = Node(c, base_top + 8), Node(c, base_top + 8, pruned=7900000)
        wire(PA, n1, n2)
        r = PA.audit_pair(N1, N2, 'f' * 64, E)
        sc_topos = {t for n in (n1, n2) for m, t in n.log if m == 'DERO.GetSC' and t is not None and m}
        var_topos = {t for n in (n1, n2) for m, t in n.log if m == 'DERO.GetSC'}
        fp = r['nodes']
        ok = (r['match'] and not r['diff'] and r['verdict'] == 'PASS' and set(r['verdicts'].values()) == {'PASS'}
              and r['read_at']['topoheight'] == base_top and min(var_topos - {None}) >= Node(c, 0).H - 1
              and all(any(m == 'DERO.GetSC' and t == base_top for m, t in n.log) for n in (n1, n2))
              and len(fp) == 2 and fp[1]['prunedheight'] == 7900000 and fp[0]['block12_at_read_at'] == 'b' * 12)
        return ok, (r['verdict'], r['verdicts'], r['read_at'], sorted(sc_topos)[:3])
    out.append(('P1',) + tuple(guard(p1)))

    def p2():
        c2 = copy.deepcopy(c)
        c2['storage']['burned'] = int(c2['storage'].get('burned', 0)) + 1
        c2['balance'] = int(c2['balance']) + 1
        n1, n2 = Node(c, base_top + 8), Node(c2, base_top + 8, pruned=7900000)
        wire(PA, n1, n2)
        r = PA.audit_pair(N1, N2, 'f' * 64, E)
        fields = {d['field'] for d in r['diff']}
        with contextlib.redirect_stdout(io.StringIO()):
            rc = PA.main(['--scid', 'f' * 64, '--epoch', str(E), '--rpc', 'n1', '--second-rpc', 'n2'])
        ok = (not r['match'] and {'burned', 'balance'} <= fields and r['verdict'] == 'MISMATCH' and r['ok'] is False
              and rc == 3)
        return ok, (sorted(fields)[:6], r['verdict'], rc)
    out.append(('P2',) + tuple(guard(p2)))

    def p3():
        n1, n2 = Node(c, 7940008), Node(c, 7940008, pruned=7930057)
        wire(PA, n1, n2)
        try:
            PA.audit_pair(N1, N2, 'f' * 64, E)
            refused = False
        except gl.BelowFloor:
            refused = True
        blocks = sum(1 for n in (n1, n2) for m, _ in n.log if m == 'DERO.GetBlock')
        n1b, n2b = Node(c, 7940008), Node(c, 7940008, pruned=7930057)
        wire(PA, n1b, n2b)
        with contextlib.redirect_stdout(io.StringIO()):
            rc = PA.main(['--scid', 'f' * 64, '--epoch', str(E), '--rpc', 'n1', '--second-rpc', 'n2'])
        return refused and blocks == 0 and rc == 2, (refused, blocks, rc)
    out.append(('P3',) + tuple(guard(p3)))

    def p3b():
        n1, n2 = Node(c, 7930060), Node(c, 7930060, pruned=7930057)     # T = 7,930,052 < 7,930,057
        try:
            PA.shared_read_at(['a', 'b'], lambda n, m, p: (n1 if n == 'a' else n2)(m, p))
            refused = False
        except gl.BelowFloor:
            refused = True
        hdr = sum(1 for n in (n1, n2) for m, _ in n.log if m == 'DERO.GetBlockHeaderByTopoHeight')
        return refused and hdr == 0, (refused, hdr)
    out.append(('P3b',) + tuple(guard(p3b)))

    def p4():
        n1, n2 = Node(c, base_top + 8), Node(c, base_top + 8, pruned=7900000, fork=True)
        wire(PA, n1, n2)
        try:
            PA.audit_pair(N1, N2, 'f' * 64, E)
            got = 'no refusal'
        except PA.NodeMismatch:
            got = 'NodeMismatch'
        sc = sum(1 for n in (n1, n2) for m, _ in n.log if m == 'DERO.GetSC')
        return got == 'NodeMismatch' and sc == 0, (got, sc)
    out.append(('P4',) + tuple(guard(p4)))

    def p5():
        n1, n2 = Node(c, base_top + 11), Node(c, base_top + 8, pruned=7900000)
        wire(PA, n1, n2)
        try:
            r = PA.audit_pair(N1, N2, 'f' * 64, E)
        except PA.NodeMismatch as ex:
            return False, f'refused {ex}'
        first_sc = [next(t for m, t in n.log if m == 'DERO.GetSC') for n in (n1, n2)]
        return r['read_at']['topoheight'] == base_top and first_sc == [base_top, base_top] and r['match'], \
            (r['read_at'], first_sc)
    out.append(('P5',) + tuple(guard(p5)))

    def p6():
        A = lambda **k: types.SimpleNamespace(**k)
        vd = (PC.verify_daemon(A(network='mainnet')), PC.verify_daemon(A(network='sim')),
              PC.verify_daemon(A(network='mainnet', verify_daemon='none')), PC.verify_daemon(A(network='sim', verify_daemon='127.0.0.1:47103')))
        evs = []
        cyc = types.SimpleNamespace(net={'daemon': '127.0.0.1:10102'}, run=types.SimpleNamespace(state={'scids': {'pool': 'f' * 64}}),
                                    ev=lambda kind, **kw: evs.append((kind, kw)))
        seen = []

        class FPA:
            @staticmethod
            def audit_pair(u1, u2, scid, e):
                seen.append((u1, u2, e))
                return {'read_at': {'topoheight': 1, 'height': 1, 'floor': 7930057, 'block12': 'b' * 12}, 'nodes': [{}, {}],
                        'verdicts': {'n1': 'PASS', 'n2': 'PASS'}, 'match': True, 'diff_n': 0, 'diff': [], 'verdict': 'PASS'}

        class BadPA:
            @staticmethod
            def audit_pair(*a):
                raise gl.BelowFloor('below the node floor')
        s_ok = PC.second_audit(cyc, A(network='mainnet'), E, PA=FPA)
        s_bad = PC.second_audit(cyc, A(network='mainnet'), E, PA=BadPA)
        s_off = PC.second_audit(cyc, A(network='sim'), E, PA=FPA)
        src = pc_text if pc_text is not None else PC_SRC.read_text()
        i_ev = src.find("c.ev('pool_audit', ok=au['ok']")
        i_call = src.find('au2 = second_audit(c, a, e)')
        order = 0 <= i_ev < i_call < src.find("'audit_2node': au2", i_call) and src.count('au2 = second_audit(c, a, e)') == 1
        ok = (vd == ('127.0.0.1:20102', None, None, '127.0.0.1:47103')
              and seen == [('http://127.0.0.1:10102/json_rpc', 'http://127.0.0.1:20102/json_rpc', E)]
              and s_ok['match'] is True and s_ok['verdicts'] == {'n1': 'PASS', 'n2': 'PASS'} and s_off is None
              and s_bad['match'] is None and 'BelowFloor' in s_bad['refused']
              and [k for k, _ in evs] == ['pool_audit_2node', 'pool_audit_2node_refused'] and order)
        return ok, (vd, [k for k, _ in evs], order)
    out.append(('P6',) + tuple(guard(p6)))
    return out


MUTANTS = [  # (file, old, new, why)
    (PA_SRC, "    T = min(int(i['topoheight']) for i in infos.values()) - int(settle)\n",
     "    T = max(int(i['topoheight']) for i in infos.values()) - int(settle)\n", 'T from the higher tip'),
    (PA_SRC, "    floor = max(fl) if fl else None\n", "    floor = min(fl) if fl else None\n", 'the floor is the lower one'),
    (PA_SRC, "        gl.floor_check(url if read_at is None else 'both nodes (the shared floor)', int(e) * int(v.get('epochlen', 400)), floor=floor)\n", "        pass\n",
     'the epoch floor check dropped'),
    (PA_SRC, "        gl.floor_check(' + '.join(nodes), T, floor=floor)\n", "        pass\n", 'the T pre-check dropped'),
    (PA_SRC, "    if len(set(hs.values())) != 1 or None in {x[1] for x in hs.values()}:\n",
     "    if None in {x[1] for x in hs.values()}:\n", 'the block-at-T comparison dropped'),
    (PA_SRC, "            for k in sorted(set(fa) | set(fb)) if fa.get(k) != fb.get(k) or (k in fa) != (k in fb)]\n",
     "            for k in sorted(set(fa) | set(fb)) if False]\n", 'the diff sees nothing'),
    (PA_SRC, "            'verdict': rs[0].get('verdict') if not d else 'MISMATCH',",
     "            'verdict': rs[0].get('verdict'),", "a mismatch keeps node 1's verdict"),
    (PA_SRC, "    rs = [audit(u, scid, e, tags, strict=strict, read_at=at, floor=at['floor']) for u in (url1, url2)]\n",
     "    rs = [audit(u, scid, e, tags, strict=strict) for u in (url1, url2)]\n", 'the audits read their own tips'),
    (PC_SRC, "        return VERIFY_DAEMON_MAINNET if net == 'mainnet' else gtlib.second_daemon(net) if net == 'testnet' else None\n",
     "        return None\n", 'no mainnet default second daemon'),
    (PC_SRC, "            au2 = second_audit(c, a, e)          # R34 GT-B87: node 2 at the same pinned topoheight\n",
     "            au2 = None\n", 'the cycle never calls the second audit'),
]


def main():
    res = kats(load(PA_SRC), load(PC_SRC))
    for k, ok, d in res:
        print(f"{'ok  ' if ok is True else 'FAIL'} {k} {str(d)[:240] if d else ''}")
    caught = 0
    for f, a, b, why in MUTANTS:
        src = f.read_text()
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        mut = src.replace(a, b)
        try:
            if f == PC_SRC:
                r = kats(load(PA_SRC), load(PC_SRC, mut), pc_text=mut)
            else:
                r = kats(load(PA_SRC, mut), load(PC_SRC))
        except Exception as e:  # noqa: BLE001 — a crash is INVALID, not CAUGHT
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        crashed = [k for k, ok, d in r if ok is not True and str(d).startswith('CRASH')]
        dead = any(ok is not True for _, ok, _ in r)
        if crashed and all(ok is True or str(d).startswith('CRASH') for _, ok, d in r):
            print(f'  INVALID  {why}: crash in {crashed}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok is True for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34h two-node pool audit KATs: {sum(ok is True for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
