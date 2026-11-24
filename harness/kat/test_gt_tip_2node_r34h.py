#!/usr/bin/env python3
"""test_gt_tip_2node_r34h.py — KAT: the tip cross-checks on node 1 and node 2 at ONE pinned topoheight (R34 GT-B90,
D-GT-75, 2026-11-22): pool_census.read_two, supply_lock.live_two, gt_status.build_two (all on
pool_audit.shared_read_at / field_diff, KAT test_gt_pool_2node_r34h). Offline: fake nodes, a temp root for gt_status's
records; nothing is written to the tree.

  T1 pool_census: two agreeing nodes -> one record with both values, match, every GetSC at T = min(tips) - 8 on both;
     the CLI exits with the census state (4: ALARM, top share 0.6). Node 2 one miniblock short -> match false, the diff names miniblocks, state MISMATCH, CLI exit 6
  T2 supply_lock.live_two: agreeing nodes -> match, each node's record passes check() although the tip is 8 blocks
     above T (GetInfo total_supply is the tip's: None at the pinned height, supply.pinned says so), every GetSC at T;
     node 2's contract burned + 1 -> match false, the diff names the burned field
  T3 gt_status.build_two: agreeing nodes -> match over height / contracts / pending_actions, every GetSC at T; node 2's
     pool balance differs -> match false, the diff names the balance
Planted defects: census values read at the tips; a census mismatch keeps its state; the census CLI exits 0 on a
mismatch; supply_lock reads the tip; supply_lock keeps the tip's total_supply at a pinned height; supply_lock reports
match always; gt_status's GetSC unpinned; gt_status compares the height only.
  python3 -I harness/kat/test_gt_tip_2node_r34h.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import argparse, contextlib, importlib.util, io, json, os, sys, tempfile, types, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
TMP = Path(tempfile.mkdtemp(prefix='kat_tip2n_'))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), DERO_RECORD_OUTBOX=str(TMP / 'box'))
F = {'pc': ROOT / 'harness/gametheory/pool_census.py', 'sl': ROOT / 'harness/gametheory/supply_lock.py',
     'st': ROOT / 'harness/gametheory/gt_status.py'}
TIP = 7940008
T = TIP - 8
P_SC, A_SC = 'b2' * 32, 'a1' * 32


def load(key, src=None):
    for sub in ('playbooks', 'harness/gametheory', 'harness/intel'):
        if str(ROOT / sub) not in sys.path:
            sys.path.insert(0, str(ROOT / sub))
    p = F[key]
    spec = importlib.util.spec_from_file_location(f'kt2_{key}_{uuid.uuid4().hex[:6]}', p)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(p)
    exec(compile(src if src is not None else p.read_text(), str(p), 'exec'), m.__dict__)
    return m


def calc():
    sys.path.insert(0, str(ROOT / 'harness/intel'))
    import disclosure_track
    return disclosure_track.supply_formula(ROOT)[0]


class Node:
    def __init__(self, sc, tip=TIP, pruned=7930057, basis=None):
        self.sc, self.tip, self.pruned, self.basis, self.log = sc, tip, pruned, basis, []

    def __call__(self, hp, method, params=None):
        p = params or {}
        self.log.append((method, p.get('topoheight')))
        if method == 'DERO.GetInfo':
            return {'height': self.tip, 'topoheight': self.tip, 'prunedheight': self.pruned, 'version': 'fake',
                    'total_supply': calc()(self.tip) // 100000, 'total_supply_basis': self.basis, 'difficulty': 1}
        if method == 'DERO.GetBlockHeaderByTopoHeight':
            return {'block_header': {'height': int(p['topoheight']), 'hash': 'd' * 64}}
        if method == 'DERO.GetSC':
            sv, bal = self.sc.get(p['scid'], ({}, 0))
            keys = {k: v for k, v in sv.items() if not p.get('keysprefix') or k.startswith(p['keysprefix'])}
            return {'stringkeys': keys, 'balance': bal, 'installed': True}
        raise RuntimeError(method)

    def sc_topos(self):
        return {t for m, t in self.log if m == 'DERO.GetSC'}


def guard(fn):
    try:
        return fn()
    except Exception as ex:  # noqa: BLE001
        return False, f'CRASH {type(ex).__name__}: {ex}'


def census_sc(extra=0):
    sv = {f'k19850_{"ab" * 16}': 300 + extra, f'k19850_{"cd" * 16}': 200, 'kn19850': 500 + extra, 'ver': 3, 'inF': 1, 'inS': 2,
          'outP': 0, 'outC': 0, 'burned': 3, 'Ff19850': 1, 'Fs19850': 2}
    return {P_SC: (sv, 3)}


def kats(M):
    out = []

    def t1():
        pc = M['pc']
        n1, n2 = Node(census_sc()), Node(census_sc())
        nodes = {'n1': n1, 'n2': n2}
        pc.node_rpc = lambda hp, m, p: nodes[hp](hp, m, p)
        r = pc.read_two('n1', 'n2', P_SC)
        with contextlib.redirect_stdout(io.StringIO()):
            rc = pc.main(['--scid', P_SC, '--rpc', 'n1', '--second-rpc', 'n2'])
        nodes['n2'] = n2b = Node(census_sc(-1))
        rb = pc.read_two('n1', 'n2', P_SC)
        with contextlib.redirect_stdout(io.StringIO()):
            rcb = pc.main(['--scid', P_SC, '--rpc', 'n1', '--second-rpc', 'n2'])
        fields = {d['field'] for d in rb['diff']}
        ok = (r['match'] and r['values'][0] == r['values'][1] and r['read_at']['topoheight'] == T and rc == 4 and r['state'] == 'ALARM'
              and n1.sc_topos() == {T} and n2.sc_topos() == {T} and n2b.sc_topos() == {T}
              and not rb['match'] and 'miniblocks' in fields and rb['state'] == 'MISMATCH' and rcb == 6)
        return ok, (r['match'], rc, sorted(fields)[:4], rb['state'], rcb, n1.sc_topos())
    out.append(('T1',) + tuple(guard(t1)))

    def world(burned=500):
        return {A_SC: ({'owner': 'x', 'burned': burned, 'treasury': 0, 'bond': 615}, 7880)}

    def t2():
        sl = M['sl']
        fake_gx = types.SimpleNamespace(record_dirs=lambda h: [], inventory=lambda h, d: ([{'name': 'attest', 'scid': A_SC, 'run': 'r34-mainnet-v3'}], {}),
                                        our_tags=lambda d, h: {}, generation=lambda r: 'v3 (R34)')
        old = sys.modules.get('gt_external')
        sys.modules['gt_external'] = fake_gx
        try:
            basis = sl.supply_basis_text(ROOT)
            n1, n2 = Node(world(), basis=basis), Node(world(), basis=basis)
            nodes = {'u1': n1, 'u2': n2}
            call = lambda u, m, p=None: nodes[u](u, m, p)
            r, _ = sl.live_two('u1', 'u2', str(TMP / 'home'), call=call)
            nodes['u2'] = Node(world(501), basis=basis)
            rb, _ = sl.live_two('u1', 'u2', str(TMP / 'home'), call=call)
        finally:
            if old is not None:
                sys.modules['gt_external'] = old
            else:
                sys.modules.pop('gt_external', None)
        fields = [d['field'] for d in rb['diff']]
        sp = r['values'][0]['supply']
        ok = (r['match'] and r['checks'] == [[], []] and r['values'][0]['height'] == T and sp.get('total_supply_whole') is None
              and (sp.get('pinned') or {}).get('tip_height') == TIP and n1.sc_topos() == {T} and n2.sc_topos() == {T}
              and not rb['match'] and any('burned' in f for f in fields))
        return ok, (r['match'], r['checks'], sp.get('total_supply_whole'), n1.sc_topos(), fields[:4])
    out.append(('T2',) + tuple(guard(t2)))

    def t3():
        st = M['st']
        troot = TMP / f'root_{uuid.uuid4().hex[:6]}'
        (troot / 'harness/gametheory').mkdir(parents=True)
        (troot / 'harness/runtime').mkdir(parents=True)
        (troot / 'harness/gametheory/pool_ids.py').write_text(
            "def resolve(rec, network, home=None, records=()):\n"
            f"    return {{'_unresolved': [], 'scids': {{'pool': '{P_SC}'}}, 'tags': {{}}}}\n")
        (troot / 'harness/runtime/gt_pool_mainnet_20261122T000000.json').write_text(json.dumps({'scids': {'pool': P_SC[:12]}}))
        st.ROOT, st.RT = troot, troot / 'harness/runtime'
        pool = lambda bal: {P_SC: ({'epochlen': 400, 'grace': 100, 'ver': 4, 'burned': 10, 'P19850': bal - 10}, bal)}
        n1, n2 = Node(pool(100)), Node(pool(100))
        nodes = {'u1': n1, 'u2': n2}
        call = lambda u, m, p=None: nodes[u](u, m, p)
        a = argparse.Namespace(rpc='u1', second_rpc='u2', gt_home=str(TMP / 'home'), earn_run='x')
        r = st.build_two(a, call=call)
        nodes['u2'] = Node(pool(101))
        rb = st.build_two(a, call=call)
        fields = [d['field'] for d in rb['diff']]
        ok = (r['match'] and r['values'][0]['height'] == T and n1.sc_topos() == {T} and n2.sc_topos() == {T}
              and r['status']['pinned']['tip_height'] == TIP and not rb['match'] and any('balance' in f for f in fields))
        return ok, (r['match'], n1.sc_topos(), fields[:4])
    out.append(('T3',) + tuple(guard(t3)))
    return out


MUTANTS = [
    ('pc', "    vs = [read_census(lambda m, p, n=n: call(n, m, p), scid, at['topoheight']) for n in (n1, n2)]\n",
     "    vs = [read_census(lambda m, p, n=n: call(n, m, p), scid, None) for n in (n1, n2)]\n", 'census values read at the tips'),
    ('pc', "            'state': vs[0]['state'] if not d else 'MISMATCH'}", "            'state': vs[0]['state']}",
     'a census mismatch keeps its state'),
    ('pc', "                return 6\n", "                pass\n", 'the census CLI exits 0 on a mismatch'),
    ('sl', "        h, topo = pinned['height'], pinned['topoheight']\n", "        pass\n", 'supply_lock reads the tip'),
    ('sl', "        if h != pinned['height']:\n            info = dict(info, total_supply=None)\n", "",
     "supply_lock keeps the tip's total_supply at a pinned height"),
    ('sl', "            'nodes': at['nodes'], 'values': vs, 'match': not d, 'diff_n': len(d), 'diff': d[:200],\n            'checks'",
     "            'nodes': at['nodes'], 'values': vs, 'match': True, 'diff_n': len(d), 'diff': d[:200],\n            'checks'",
     'supply_lock reports match always'),
    ('st', "        if topo is not None:\n            q['topoheight'] = topo\n", "", "gt_status's GetSC unpinned"),
    ('st', "TWO_NODE_FIELDS = ('height', 'contracts', 'pending_actions')", "TWO_NODE_FIELDS = ('height',)",
     'gt_status compares the height only'),
]


def mods(over=None):
    return {k: load(k, (over or {}).get(k)) for k in F}


def main():
    res = kats(mods())
    for k, ok, d in res:
        print(f"{'ok  ' if ok is True else 'FAIL'} {k} {str(d)[:240] if d else ''}")
    caught = 0
    for key, a, b, why in MUTANTS:
        src = F[key].read_text()
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            r = kats(mods({key: src.replace(a, b)}))
        except Exception as e:  # noqa: BLE001 — a crash is INVALID, not CAUGHT
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        bad = [(k, d) for k, ok, d in r if ok is not True]
        if bad and all(str(d).startswith('CRASH') for _, d in bad):
            print(f'  INVALID  {why}: crash {bad[0][1][:120]}')
            continue
        caught += bool(bad)
        print(f"  {'caught  ' if bad else 'SURVIVED'} {why}")
    good = all(ok is True for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34h two-node tip checks KATs: {sum(ok is True for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
