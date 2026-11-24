#!/usr/bin/env python3
"""test_gt_floor_rest_r34i.py — KAT: the last static pruned floors of the game read paths are node-aware (R34 GT-B88,
D-GT-75, 2026-11-22: harness/gametheory/miner_value.py read blocks from gx.PRUNED = 7,498,540 whatever node it was
pointed at, and playbooks/gt_sponsor.py's dry run compared the tip against the static PRUNED only). Node 2 is pruned
to 7,930,057. Offline: fake nodes; nothing is written to the tree.

  M1 miner_value Chain on a node-2 fake (floor 7,930,057): block(7,929,000) is refused (gtlib.BelowFloor) with no
     GetBlock sent; block(7,930,100) is read; a cached block under the floor is still served from the cache
  M2 Chain.height_at: the binary search starts at the node floor; no height under it is asked
  M3 resolve(): a prefix-only call whose estimate falls under the floor is scanned from the floor up, never below
  M4 node_floor_of = max(PRUNED_FLOOR, GetInfo prunedheight)
  M5 gt_sponsor: dryrun_checks height_ok fails for a height under the node's floor (7,929,000 on node 2) and passes
     on node 1; live_params on a node-2 fake whose tip is under its floor raises before any GetSC
Planted defects: the block floor check dropped; height_at from the static floor; the resolve scan from the static
floor; node_floor_of ignores the node; gt_sponsor height_ok without the node floor; live_params without the floor.
  python3 -I harness/kat/test_gt_floor_rest_r34i.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import argparse, importlib.util, json, os, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
TMP = Path(tempfile.mkdtemp(prefix='kat_floorrest_'))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), DERO_RECORD_OUTBOX=str(TMP / 'box'))
sys.path.insert(0, str(ROOT / 'playbooks'))
sys.path.insert(0, str(ROOT / 'harness/gametheory'))
import gtlib  # noqa: E402

F = {'mv': ROOT / 'harness/gametheory/miner_value.py', 'sp': ROOT / 'playbooks/gt_sponsor.py'}
FLOOR2, TIP = 7930057, 7930500


def load(key, src):
    p = F[key]
    spec = importlib.util.spec_from_file_location(f'kfr_{key}_{uuid.uuid4().hex[:6]}', p)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(p)
    exec(compile(src, str(p), 'exec'), m.__dict__)
    return m


def block_fake(asked):
    def rpc(url, method, params=None):
        asked.append((method, (params or {}).get('height')))
        if method == 'DERO.GetBlock':
            h = int(params['height'])
            return {'block_header': {'hash': f'{h:064x}', 'height': h, 'timestamp': h * 1000, 'miners': []}, 'json': '{}'}
        if method == 'DERO.GetTransaction':
            return {'txs': []}
        raise KeyError(method)
    return rpc


def kats(src):
    out = []
    mv = load('mv', src['mv'])
    # M1
    asked = []
    mv.rpc = block_fake(asked)
    ch = mv.Chain('node2', None, floor=FLOOR2)
    try:
        ch.block(7929000)
        r1 = 'read'
    except gtlib.BelowFloor:
        r1 = 'refused'
    n_below = len(asked)
    b = ch.block(7930100)
    ch.c['blocks']['7920000'] = 'cc' * 32
    ch.c['by_hash']['cc' * 32] = {'hash': 'cc' * 32, 'height': 7920000, 'ts': 1.0, 'slots': [], 'tx': [], 'side': False}
    cached = ch.block(7920000)['height']
    out.append(('M1', r1 == 'refused' and n_below == 0 and b['height'] == 7930100 and cached == 7920000, (r1, n_below, asked[:2])))
    # M2
    asked.clear()
    try:
        h = mv.Chain('node2', None, floor=FLOOR2).height_at(5.0, TIP)
    except Exception as e:  # noqa: BLE001
        h = f'{type(e).__name__}'
    lows = [x for _, x in asked if x is not None and x < FLOOR2]
    out.append(('M2', h == FLOOR2 and not lows, (h, lows[:3])))
    # M3
    asked.clear()
    calls = [{'run': 'r', 'prefix': 'abcd', 'src': 'x', 'round': 'R34', 'kind': 'cycle'}]
    try:
        mv.resolve(mv.Chain('node2', None, floor=FLOOR2), calls, {('r', 'abcd'): (None, 5.0, None)}, TIP)
        hs = [x for m, x in asked if m == 'DERO.GetBlock']
        r3 = (min(hs) if hs else None, len(hs))
    except Exception as e:  # noqa: BLE001
        r3 = (f'{type(e).__name__}', 0)
    out.append(('M3', r3[0] == FLOOR2 and r3[1] > 0, r3))
    # M4
    f2 = mv.node_floor_of({'prunedheight': FLOOR2})
    f1 = mv.node_floor_of({'prunedheight': 7498540})
    f0 = mv.node_floor_of({})
    out.append(('M4', (f2, f1, f0) == (FLOOR2, gtlib.PRUNED_FLOOR, gtlib.PRUNED_FLOOR), (f2, f1, f0)))
    # M5 gt_sponsor
    sp = load('sp', src['sp'])
    plan = {'sponsor': {'tip_T': 3000, 'tip_blocks': 10, 'pool_epochs': 2}, 'split': {'pool_fund': 1000, 'prize_fund': 0},
            'budget_atomic': 1}
    lv = {'height': 7929000, 'R': sp.BLOCK_REWARD, 'pool': {'epochlen': '400', 'K': '8'}, 'prize': {}, 'beacon': {},
          'owner_key': '', 'wallet_balance': 10}
    ok2 = sp.dryrun_checks(plan, {'ok': True}, dict(lv, floor=FLOOR2))[0]['height_ok']
    ok1 = sp.dryrun_checks(plan, {'ok': True}, dict(lv, floor=7498540))[0]['height_ok']
    sc = []

    def call(url, m, p=None):
        sc.append(m)
        if m == 'DERO.GetInfo':
            return {'height': 7929000, 'topoheight': 7929000, 'prunedheight': FLOOR2}
        raise KeyError(m)
    try:
        sp.live_params(argparse.Namespace(rpc='n2', wallets='m1'), TMP, call=call)
        r5 = 'read'
    except RuntimeError as e:
        r5 = 'refused' if 'floor' in str(e) else f'RuntimeError {e}'
    except Exception as e:  # noqa: BLE001
        r5 = f'{type(e).__name__}'
    out.append(('M5', ok2 is False and ok1 is True and r5 == 'refused' and sc == ['DERO.GetInfo'], (ok2, ok1, r5, sc)))
    return out


MUTANTS = [
    ('mv', "        gx._gtl().floor_check(self.url, height, floor=self.lo())     # R34 GT-B88: refused before the read\n", "",
     'the Chain block floor check dropped'),
    ('mv', "        lo, hi = self.lo(), tip\n", "        lo, hi = gx.PRUNED, tip\n", 'height_at from the static floor'),
    ('mv', "        for h in range(max(floor_of(chain), est - SCAN_BACK), min(tip, est + SCAN_FWD) + 1):",
     "        for h in range(max(gx.PRUNED, est - SCAN_BACK), min(tip, est + SCAN_FWD) + 1):", 'the resolve scan from the static floor'),
    ('mv', "    return gx._gtl().node_floor(url, rpc=lambda hp, m, p=None: info)\n", "    return gx.PRUNED\n",
     'node_floor_of ignores the node'),
    ('sp', "    c = {'height_ok': int(live['height']) >= max(PRUNED, int(live.get('floor') or 0)),",
     "    c = {'height_ok': int(live['height']) >= PRUNED,", 'gt_sponsor height_ok without the node floor'),
    ('sp', "    floor = max(PRUNED, int(info.get('prunedheight') or 0))\n", "    floor = PRUNED\n",
     'gt_sponsor live_params without the node floor'),
]


def main():
    srcs = {k: p.read_text() for k, p in F.items()}
    res = kats(srcs)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200] if d is not None else ''}")
    caught = 0
    for which, a, b, why in MUTANTS:
        if srcs[which].count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(dict(srcs, **{which: srcs[which].replace(a, b)})))
        except Exception as e:                 # a crash is INVALID, not CAUGHT
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34i remaining node-aware floors KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
