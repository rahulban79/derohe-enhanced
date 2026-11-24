#!/usr/bin/env python3
"""test_gt_floors_r34h.py — KAT: the node-aware pruned floor in every game read path that had a static 7,498,540 or no
floor (R34 GT-B88, D-GT-75, 2026-11-22). Node 2 is pruned to 7,930,057; a static 7,498,540 pointed at it asked for
state it no longer holds. Each path now takes gtlib.node_floor (max(PRUNED_FLOOR, the node's GetInfo prunedheight))
and refuses below it BEFORE the read. Offline: fake nodes, a temp dir; nothing is written to the tree.

  F1 proof_walks.rpc_miners: 7,929,000 on a node-2 fake is refused (gtlib.BelowFloor), no GetBlock; 7,930,057 is read;
     the same 7,929,000 on a node-1 fake is read
  F2 w13_earn.rpc_difficulty: a sample list reaching 7,929,000 on node 2 is refused before any header; node 1 reads it
  F3 gt_status.build: a node whose tip (7,929,000) is under its own floor is refused before any GetSC (the static
     7,498,540 let it through)
  F4 gt_external: build refuses the same tip; an outside claim range from 7,929,000 on node 2 is not read (no GetBlock,
     chain_refused names the floor) while node 1 reads it; outsider_windows clamps at the floor given, PRUNED_FLOOR
     by default
  F5 pool_audit.audit: an epoch whose blocks start under node 2's floor is refused after GetSC, before any GetBlock
  F6 pool_census.read_one: a tip under the node floor is refused before any GetSC; a tip above it is read at its
     topoheight
  F7 supply_lock.live: a tip under the node floor is refused before any GetSC
  F8 cycle_audit: chain_mined refuses a window from 7,929,000 under floor 7,930,057 (no GetBlock); chain_floor is the
     node floor on mainnet and None on sim
Planted defects: each path's floor check dropped, or its floor taken as the static PRUNED_FLOOR.
  python3 -I harness/kat/test_gt_floors_r34h.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import argparse, importlib.util, json, os, sys, tempfile, types, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
TMP = Path(tempfile.mkdtemp(prefix='kat_floors_'))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), DERO_RECORD_OUTBOX=str(TMP / 'box'))
F = {'pw': ROOT / 'harness/gametheory/proof_walks.py', 'w13': ROOT / 'harness/gametheory/w13_earn.py',
     'st': ROOT / 'harness/gametheory/gt_status.py', 'gx': ROOT / 'harness/gametheory/gt_external.py',
     'pa': ROOT / 'harness/gametheory/pool_audit.py', 'pc': ROOT / 'harness/gametheory/pool_census.py',
     'sl': ROOT / 'harness/gametheory/supply_lock.py', 'ca': ROOT / 'harness/gametheory/cycle_audit.py'}
N2_PRUNED, N1_PRUNED = 7930057, 7498540


def load(key, src=None):
    for sub in ('playbooks', 'harness/gametheory', 'harness/intel'):
        if str(ROOT / sub) not in sys.path:
            sys.path.insert(0, str(ROOT / sub))
    p = F[key]
    spec = importlib.util.spec_from_file_location(f'kfl_{key}_{uuid.uuid4().hex[:6]}', p)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(p)
    exec(compile(src if src is not None else p.read_text(), str(p), 'exec'), m.__dict__)
    return m


class Node:
    def __init__(self, tip, pruned, sc=None):
        self.tip, self.pruned, self.sc, self.log = tip, pruned, sc or {}, []

    def __call__(self, hp, method, params=None):
        self.log.append(method)
        p = params or {}
        if method == 'DERO.GetInfo':
            return {'height': self.tip, 'topoheight': self.tip, 'prunedheight': self.pruned, 'total_supply': 1}
        if method == 'DERO.GetBlock':
            return {'blob': '00', 'block_header': {'height': int(p['height']), 'topoheight': int(p['height']), 'miners': ['x'] * 10,
                                                   'txcount': 0}}
        if method == 'DERO.GetBlockHeadersRange':
            return {'headers': [{'topoheight': t, 'fees': 0} for t in range(int(p['start_topoheight']), int(p['end_topoheight']) + 1)]}
        if method == 'DERO.GetBlockHeaderByTopoHeight':
            return {'block_header': {'height': int(p['topoheight']), 'difficulty': 1000}}
        if method == 'DERO.GetSC':
            return {'stringkeys': dict(self.sc), 'balance': 0, 'installed': True}
        raise RuntimeError(method)

    def n(self, m):
        return self.log.count(m)


def gl():
    sys.path.insert(0, str(ROOT / 'playbooks'))
    import gtlib
    return gtlib


def refused(fn):
    try:
        fn()
        return False
    except gl().BelowFloor:
        return True


def guard(fn):
    try:
        return fn()
    except Exception as ex:  # noqa: BLE001
        return False, f'CRASH {type(ex).__name__}: {ex}'


def kats(M):
    out = []

    def f1():
        pw = M['pw']
        pw._FLOORS.clear()
        n2 = Node(7940000, N2_PRUNED)
        r1 = refused(lambda: pw.rpc_miners('n2', 7929000, rpc=n2))
        ok_read = pw.rpc_miners('n2', 7930057, rpc=n2) == ['x'] * 10
        n1 = Node(7940000, N1_PRUNED)
        ok_n1 = pw.rpc_miners('n1', 7929000, rpc=n1) == ['x'] * 10
        return r1 and ok_read and ok_n1 and n2.n('DERO.GetBlock') == 1, (r1, ok_read, ok_n1, n2.log)
    out.append(('F1',) + tuple(guard(f1)))

    def f2():
        w = M['w13']
        n2, n1 = Node(7940000, N2_PRUNED), Node(7940000, N1_PRUNED)
        r = refused(lambda: w.rpc_difficulty('n2', [7931000, 7929000], call=n2))
        d1 = w.rpc_difficulty('n1', [7931000, 7929000], call=n1)
        return r and n2.n('DERO.GetBlockHeaderByTopoHeight') == 0 and d1 == {7931000: 1000, 7929000: 1000}, (r, n2.log, d1)
    out.append(('F2',) + tuple(guard(f2)))

    def f3():
        st = M['st']
        n2 = Node(7929000, N2_PRUNED)
        a = argparse.Namespace(rpc='n2', gt_home=str(TMP / 'home'), earn_run='x')
        try:
            st.build(a, get=lambda m, p=None: n2('n2', m, p))
            got = 'built'
        except RuntimeError as ex:
            got = str(ex)
        return 'below the node floor 7930057' in got and n2.n('DERO.GetSC') == 0, (got[:120], n2.log)
    out.append(('F3',) + tuple(guard(f3)))

    def f4():
        gx = M['gx']
        n2 = Node(7929000, N2_PRUNED)
        a = argparse.Namespace(rpc='n2', gt_home=str(TMP / 'home'), opset_salts=None)
        try:
            gx.build(a, None, get=lambda m, p=None: n2('n2', m, p))
            tip = 'built'
        except RuntimeError as ex:
            tip = str(ex)
        res = {}
        for name, pr in (('n2', N2_PRUNED), ('n1', N1_PRUNED)):
            node = Node(7940000, pr)
            ext = [{'id': 'aaaaaaaaaaaa', '_key': '02' + '11' * 32, 'actions': [
                {'role': 'claim', 'scid': 'ab' * 6, 'claim': 1, 'from_h': 7929000, 'upto_h': 7929002, 'k': 1, 'ver': 4}]}]
            gx.record_dirs = lambda h: []
            gx.inventory = lambda h, d: ([{'name': 'attest', 'scid': 'ab' * 32, 'run': 'r'}], {})
            gx.our_tags = lambda d, h: {}
            gx.classify = lambda cs, ours, labels, ext=ext: ([{}], ext, {})
            gx.operator_set = lambda cs, ours: set()
            gx.opset_salts = lambda p, ops: {}
            gx.opset_root = lambda ops, salts: b'\0' * 32
            gx.recorded_calls = lambda d, r: {}
            gx.outside = lambda *x: {}
            gx.summary = lambda c, e: {}
            gx.chain_counts = lambda gm, key, lo, hi: (gm(lo), {'normal': 1, 'final': 0, 'unknown': 0, 'blocks': hi - lo + 1})[1]
            rec = gx.build(argparse.Namespace(rpc=name, gt_home=str(TMP / 'home'), opset_salts=None), None,
                           get=lambda m, p=None, node=node: node(name, m, p))
            res[name] = (node.n('DERO.GetBlock'), ext[0]['actions'][0].get('chain_refused'), len(rec['chain_checks']))
        wb, _ = gx.outsider_windows(7930500, 7940000, 1000, floor=N2_PRUNED)
        wd, _ = gx.outsider_windows(7498600, 7940000, 1000)
        ok = ('below the node floor 7930057' in tip and n2.n('DERO.GetSC') == 0
              and res['n2'][0] == 0 and '7930057' in str(res['n2'][1]) and res['n2'][2] == 0
              and res['n1'][0] == 1 and res['n1'][1] is None and res['n1'][2] == 1
              and wb == (N2_PRUNED, 7930499) and wd == (N1_PRUNED, 7498599))
        return ok, (tip[:80], res, wb, wd)
    out.append(('F4',) + tuple(guard(f4)))

    def f5():
        pa = M['pa']
        n2 = Node(7940000, N2_PRUNED, sc={'epochlen': 400, 'ver': 4, 'pr7916900': 1})
        pa.rpc = lambda url, m, p: n2(url, m, p)
        pa.audit_state = lambda *x, **k: {'ok': True}        # the floor refusal comes first; the audit itself is not under test
        r = refused(lambda: pa.audit('http://n2/json_rpc', 'f' * 64, 19792))
        return r and n2.n('DERO.GetBlock') == 0 and n2.n('DERO.GetSC') >= 1, (r, n2.log)
    out.append(('F5',) + tuple(guard(f5)))

    def f6():
        pc = M['pc']
        low, high = Node(7929000, N2_PRUNED), Node(7940000, N2_PRUNED, sc={'k19800_' + 'ab' * 16: 5})
        r = refused(lambda: pc.read_one('n2', 'f' * 64, call=low))
        v = pc.read_one('n2', 'f' * 64, call=high)
        return r and low.n('DERO.GetSC') == 0 and v['miniblocks'] == 5 and v['read_at']['floor'] == N2_PRUNED, (r, low.log, v.get('read_at'))
    out.append(('F6',) + tuple(guard(f6)))

    def f7():
        sl = M['sl']
        fake_gx = types.SimpleNamespace(record_dirs=lambda h: [], inventory=lambda h, d: ([{'name': 'attest', 'scid': 'ab' * 32, 'run': 'r34'}], {}),
                                        our_tags=lambda d, h: {}, generation=lambda r: 'v3 (R34)')
        old = sys.modules.get('gt_external')
        sys.modules['gt_external'] = fake_gx
        try:
            n2 = Node(7929000, N2_PRUNED)
            r = refused(lambda: sl.live('n2', str(TMP / 'home'), get=lambda m, p=None: n2('n2', m, p)))
        finally:
            if old is not None:
                sys.modules['gt_external'] = old
            else:
                sys.modules.pop('gt_external', None)
        return r and n2.n('DERO.GetSC') == 0, (r, n2.log)
    out.append(('F7',) + tuple(guard(f7)))

    def f8():
        ca = M['ca']
        n2 = Node(7940000, N2_PRUNED)
        call = lambda m, p: n2('n2', m, p)
        fl = ca.chain_floor(call, 'mainnet', 'n2')
        r = refused(lambda: ca.chain_mined(call, 7929000, 7929005, {'m1': 'x'}, floor=fl))
        sim = ca.chain_floor(call, 'sim', 'n2')
        return fl == N2_PRUNED and r and n2.n('DERO.GetBlock') == 0 and sim is None, (fl, r, n2.log, sim)
    out.append(('F8',) + tuple(guard(f8)))
    return out


MUTANTS = [  # (file key, old, new, why)
    ('pw', "    gtlib.floor_check(hostport, h, floor=_FLOORS[hostport])\n", "    pass\n", 'proof_walks: the floor check dropped'),
    ('pw', "        _FLOORS[hostport] = gtlib.node_floor(hostport, rpc)\n", "        _FLOORS[hostport] = gtlib.PRUNED_FLOOR\n",
     'proof_walks: the static floor'),
    ('w13', "        gtlib.floor_check(rpc, min(hs), floor=fl)\n", "        pass\n", 'w13_earn: the floor check dropped'),
    ('w13', "        fl = gtlib.node_floor(rpc, call)\n", "        fl = gtlib.PRUNED_FLOOR\n", 'w13_earn: the static floor'),
    ('st', "        topo, floor = None, PA.node_floor_of(info, a.rpc)\n", "        topo, floor = None, PA._gtl().PRUNED_FLOOR\n",
     'gt_status: the static floor'),
    ('gx', "    floor = node_floor_of(info, a.rpc)\n", "    floor = _gtl().PRUNED_FLOOR\n", 'gt_external: the static floor'),
    ('gx', "                if floor is not None and int(x['from_h']) < floor:\n", "                if False:\n",
     'gt_external: a claim range under the floor is read'),
    ('gx', "    floor = _gtl().PRUNED_FLOOR if floor is None else int(floor)\n", "    floor = _gtl().PRUNED_FLOOR\n",
     'gt_external: outsider_windows ignores the node floor'),
    ('pa', "    return _gtl().node_floor(node, rpc=lambda hp, m, p=None: info)\n", "    return _gtl().PRUNED_FLOOR\n",
     'pool_audit: the static floor'),
    ('pc', "        PA._gtl().floor_check(hostport, int(info['height']), floor=fl)\n", "        pass\n",
     'pool_census: the floor check dropped'),
    ('sl', "        _pa()._gtl().floor_check(url, h, floor=floor)\n", "        pass\n", 'supply_lock: the floor check dropped'),
    ('ca', "        _lib()[1].floor_check('the audited node', lo, floor=floor)\n", "        pass\n",
     'cycle_audit: the window floor check dropped'),
    ('ca', "    return _lib()[1].node_floor(daemon, rpc=lambda hp, m, p=None: rpc_fn(m, p))\n", "    return _lib()[1].PRUNED_FLOOR\n",
     'cycle_audit: the static floor'),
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
    print(f'r34h node-aware floor KATs: {sum(ok is True for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
