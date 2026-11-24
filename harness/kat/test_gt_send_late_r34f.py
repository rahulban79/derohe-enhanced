#!/usr/bin/env python3
"""test_gt_send_late_r34f.py — KAT: a tx reported lost but mined later counts as sent (R34f, 2026-11-22, GT-B12 run
r34e-pool-mainnet-v4, epoch 19,844: m1's ProveBlock attempt 1 left the pool, was reported lost after LOST_S 60 s at
00:57:00 and was mined in block 7,937,798; attempt 2 was dropped (lost 00:59:57); attempt 3 was refused by the
wallet preflight ("Discarded knowingly", ProveBlock line 900: pr<h> already set), so prove_follow raised and the rest
of the epoch's proof walk was skipped although the proof was on chain).

  L1 attempt 1 lost, mined while attempt 2 waits, attempt 2 lost -> attempt 1's txid, no third transfer (B12 timeline)
  L1b attempt 1 lost, mined before the resend, the resend refused by the preflight -> attempt 1's txid
  L2 attempt 1 lost, already mined when the loss is reported -> no resend (one transfer), attempt 1's txid
  L3 every attempt really lost -> TxLost after SEND_TRIES transfers (unchanged)
  L4 the plain path: one transfer, final, returned
  L5 landed() counts only a tx in a valid block with a height (in the pool / no block is not landed)
Planted defects: the refusal path does not re-check; the tx_lost path does not re-check; landed() takes a pool tx.
  python3 -I harness/kat/test_gt_send_late_r34f.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, sys, types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
CY = ROOT / 'playbooks/gt_cycle.py'


def load(src=None):
    sys.path.insert(0, str(CY.parent))
    spec = importlib.util.spec_from_file_location('cy_late_kat', CY)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(CY)
    exec(compile(src if src is not None else CY.read_text(), str(CY), 'exec'), m.__dict__)
    m.time = types.SimpleNamespace(time=lambda: 0.0, sleep=lambda s: None)
    return m


def fake(m, script):
    """script: per transfer call, ('ok', txid) or ('refuse',); chain: txid -> state dict for GetTransaction;
    lost: txids whose wait raises TxLost; mined_after_lost: txids that are in a valid block once reported lost."""
    c = object.__new__(m.Cycle)
    c.a = types.SimpleNamespace(run_id='k', network='mainnet')
    c.t0, c.bh_of, c.events, c.transfers = 0, {}, [], 0
    st = {'chain': {}, 'script': list(script)}
    c.ev = lambda name, **kw: c.events.append((name, kw))

    def wallet(n, meth, q=None):
        step = st['script'][0]
        if step[0] == 'refuse':
            raise RuntimeError("preflight: the SC call fails in the daemon's simulator [-32098] Discarded knowingly")
        st['script'].pop(0)
        c.transfers += 1
        return {'txid': step[1]}
    c.wallet = wallet

    def wait_tx(txid, timeout=1800):
        if txid in c.lost:
            if txid in c.mined_after_lost:
                st['chain'][txid] = {'in_pool': False, 'valid_block': 'ab' * 32, 'block_height': 7937798}
                c.lost.discard(txid)
            raise m.TxLost(f'tx {txid[:12]} lost')
        return {'block_height': 7937798}
    c.wait_tx = wait_tx
    c.daemon = lambda meth, p=None: {'txs': [st['chain'].get(p['txs_hashes'][0], {'in_pool': False, 'valid_block': '', 'block_height': 0})]}
    c.chain_set = lambda txid: st['chain'].__setitem__(txid, {'in_pool': False, 'valid_block': 'ab' * 32, 'block_height': 7937798})
    return c


def kats(m):
    out = []
    t1, t2, t3 = 'a1' * 32, 'b2' * 32, 'c3' * 32

    def mine(c, txid):
        c.lost.discard(txid)
        c.chain_set(txid)

    # L1 (the B12 timeline): attempt 1 lost; it is mined while attempt 2 waits; attempt 2 is reported lost; the
    # re-check after that loss finds attempt 1 -> no third transfer
    c = fake(m, [('ok', t1), ('ok', t2), ('refuse',)])
    c.lost, c.mined_after_lost = {t1, t2}, set()
    w0 = c.wait_tx

    def wait_l1(txid, timeout=1800, _w=w0, _c=c):
        if txid == t2:
            mine(_c, t1)
        return _w(txid, timeout)
    c.wait_tx = wait_l1
    try:
        r = c.send('m1', {}, 'pool.ProveBlock')
        ok = r == t1 and c.transfers == 2 and [e for e, _ in c.events].count('tx_landed_late') == 1
    except Exception as e:
        r, ok = f'{type(e).__name__}: {e}', False
    out.append(('L1', ok, (r[:12], c.transfers, [e for e, _ in c.events])))
    # L1b: attempt 1 lost; it is mined between the loss check and the resend, so the resend is refused (preflight:
    # already proven) -> the refusal path finds attempt 1
    c = fake(m, [('ok', t1), ('refuse',)])
    c.lost, c.mined_after_lost = {t1}, set()
    wal = c.wallet

    def wallet_l1b(n, meth, q=None, _w=wal, _c=c):
        if _c.transfers == 1:
            mine(_c, t1)
        return _w(n, meth, q)
    c.wallet = wallet_l1b
    try:
        r = c.send('m1', {}, 'pool.ProveBlock')
        ok = r == t1 and c.transfers == 1 and ('tx_landed_late', 'resend refused') in [(e, k.get('seen_at')) for e, k in c.events]
    except Exception as e:
        r, ok = f'{type(e).__name__}: {e}', False
    out.append(('L1b', ok, (r[:12], c.transfers, [e for e, _ in c.events])))
    # L2: attempt 1 lost but already mined when the loss is reported
    c = fake(m, [('ok', t1), ('ok', t2)])
    c.lost, c.mined_after_lost = {t1}, {t1}
    try:
        r = c.send('m1', {}, 'pool.ProveBlock')
        ok = r == t1 and c.transfers == 1
    except Exception as e:
        r, ok = f'{type(e).__name__}: {e}', False
    out.append(('L2', ok, (r[:12], c.transfers, [e for e, _ in c.events])))
    # L3: every attempt really lost
    c = fake(m, [('ok', t1), ('ok', t2), ('ok', t3)])
    c.lost, c.mined_after_lost = {t1, t2, t3}, set()
    try:
        c.send('m1', {}, 'pool.ProveBlock')
        ok, r = False, 'returned'
    except m.TxLost as e:
        ok, r = c.transfers == m.SEND_TRIES, str(e)
    out.append(('L3', ok, (r[:60], c.transfers)))
    # L4: plain path
    c = fake(m, [('ok', t1)])
    c.lost, c.mined_after_lost = set(), set()
    r = c.send('m1', {}, 'pool.Anchor')
    out.append(('L4', r == t1 and c.transfers == 1 and not c.events, (r[:12], c.transfers)))
    # L5: landed() semantics
    c = fake(m, [])
    st = {t1: {'in_pool': True}, t2: {'in_pool': False, 'valid_block': '', 'block_height': 0},
          t3: {'in_pool': False, 'valid_block': 'cd' * 32, 'block_height': 9}}
    c.daemon = lambda meth, p=None: {'txs': [st[p['txs_hashes'][0]]]}
    out.append(('L5', c.landed([t1, t2]) is None and c.landed([t1, t2, t3]) == t3, None))
    return out


MUTANTS = [
    ("                        t = late('resend refused')\n", "                        t = None\n",
     'the refusal path does not re-check'),
    ("                t = late('after tx_lost')\n", "                t = None\n", 'the tx_lost path does not re-check'),
    ("            if tx.get('valid_block') and int(tx.get('block_height', 0) or 0) > 0:\n",
     "            if tx.get('valid_block') or tx.get('in_pool'):\n", 'landed() takes a pool tx'),
]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200] if d else ''}")
    src = CY.read_text()
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(load(src.replace(a, b))))
        except Exception as e:                 # a crash is INVALID, not CAUGHT
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34f send late-landing KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
