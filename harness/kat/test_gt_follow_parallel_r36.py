#!/usr/bin/env python3
"""test_gt_follow_parallel_r36.py — KAT: the event follow of gt_pool_cycle walks independent events at once, on one
prover wallet each, with the fast confirm, and never sends an Anchor whose walk cannot fit before the epoch cutoff
(R36 GT-B114, child rft D-GT-80; mainnet epoch 19,855: a 9-proof walk held the follow ~20 min, 7 Anchors of 229 atomic
were queued and never walked, 7 of ~24 finds after the start were credited).

An OFFLINE A/B on a fake chain in real time (one block every BT seconds; an Anchor holds its wallet ANCHOR_BLOCKS
blocks, a proof proof_blocks(fast) blocks, as gt_cycle.send / call wait on the chain); member finds every GAP blocks.
The A/B is deterministic up to thread scheduling: the bounds below hold with a wide margin.
  F1 A/B: the parallel follow (3 provers, fast confirm) credits at least 1.5 x the finds of the serial follow
     (--parallel-provers 1) on the same chain and events, and strictly more than the serial follow
  F2 no wallet ever has two txs in flight (Anchor and proofs of every worker included); provers are members
  F3 no height is proven twice; every walk proves a contiguous run H .. down; a walk never crosses a height another
     running walk claimed (a backlog of two events seen at once)
  F4 the cutoff: an event found too late for its walk gets NO Anchor (anchor_refused_cutoff), on both followers;
     anchor_fits is exact on its bound (end == cutoff fits, end == cutoff + 1 does not; a proven height stops the count)
  F5 the fast confirm is on in every parallel proof (the worker's thread-local flag) and off in the serial follow;
     PoolCycle.wait_tx returns a fast step after PROOF_FAST_DEPTH blocks and a normal one only after CONFIRM_DEPTH
  F6 walk_final_check: a fast-confirmed proof whose tx left the valid chain is un-proven (proof_reorged); a kept one stays
  F7 follow_workers: anchor wallet = a non-member if any, else the last member; fewer than 2 provers -> [] (serial)
Planted defects (MUTANTS): the serial fallback always taken; the cutoff rule off; the anchor wallet also a prover; the
claimed-height check dropped; the fast flag never set; a reorged proof kept as proven; the fast wait at full depth.
  python3 -I harness/kat/test_gt_follow_parallel_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, sys, threading, time, types, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
PC = ROOT / 'playbooks/gt_pool_cycle.py'
BT = 0.012                 # seconds per fake block
EPOCHLEN, E = 200, 5       # epoch 5: heights 1000..1199; the follow's cutoff is 1197
GAP = 9                    # a member find every GAP blocks


def load(src=None):
    sys.path.insert(0, str(PC.parent))
    spec = importlib.util.spec_from_file_location(f'pc_par_{uuid.uuid4().hex[:6]}', PC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(PC)
    exec(compile(src if src is not None else PC.read_text(), str(PC), 'exec'), m.__dict__)
    return m


def run(m, events, parallel, fast=True, start=1002, queue=None):
    """events: {height m: the height at which the miner logs it}. -> dict of what happened."""
    c = object.__new__(m.PoolCycle)
    t0 = time.time()
    h0 = start
    st = {'log': [], 'busy': {}, 'clash': [], 'proofs_by': [], 'fast_seen': [], 'anchors': []}
    lk = threading.Lock()
    c.a = types.SimpleNamespace(poll_s=BT / 2, network='sim', parallel_provers=0 if parallel else 1, fast_confirm=fast)
    c.names = ['m1', 'm2', 'm3', 'm4']
    c.members = list(c.names)
    c.proofs, c.proven, c.stage_abandoned, c.reverted_copies = [], set(), [], []
    c.ev = lambda kind, **kw: st['log'].append((kind, kw))
    c.height = lambda: h0 + int((time.time() - t0) / BT)

    def hold(n, blocks):
        with lk:
            if st['busy'].get(n):
                st['clash'].append(n)
            st['busy'][n] = True
        time.sleep(blocks * BT)
        with lk:
            st['busy'][n] = False
    c.found_heights = lambda lo, hi: sorted(h for h, at in events.items() if at <= c.height() and lo <= h <= hi)

    def call(n, sc, entry, args=()):
        sent_at = c.height()
        hold(n, m.ANCHOR_BLOCKS)
        st['anchors'].append((n, sent_at))
        return sent_at + 1                          # the txid stands for the landing height
    c.call = call
    c.anchor_h = lambda txid: txid
    c.vars = lambda sc: ({f'b{h}': 1 for h in range(EPOCHLEN * E, EPOCHLEN * (E + 1))}, 0)
    c.drop_stale_parts = lambda: None
    c.contract_proven = lambda e, L: set()
    c.walk_ids = lambda H, lo: {}
    c.member_mb = lambda h: 1 if h in events else 0
    c.proof_cap = lambda: 10 ** 9
    c.proof_price_of = lambda h, per: 1
    c.payout_gate = lambda e, todo, mb, fee: (True, 'ok', 0, {})
    c.prover = lambda i: c.members[i % 3]

    def prove_call(n, entry, h):
        f = bool(getattr(m.PoolCycle._tl(c), 'fast', False))
        st['fast_seen'].append(f)
        hold(n, m.proof_blocks(f))
        tl = m.PoolCycle._tl(c)
        if f:
            tl.fast_txids = getattr(tl, 'fast_txids', []) + [f'tx{h:064d}'[-64:]]
        with lk:
            c.proofs.append({'entry': entry, 'h': h, 'fee': 1})
            st['proofs_by'].append((n, entry, h))
            c.proven.add(h)
    c.prove_call = prove_call
    c.daemon = lambda method, p=None: {'txs': [{'valid_block': 'ab', 'block_height': 5}]}
    m.gt_cycle.Cycle.wait_tx = lambda self, txid, timeout=1800: {}
    m.gtlib.fee_per_proof_measured = lambda recs: 1
    m.gtlib.proof_budget_ok = lambda spent, credits, cost, mb, cap: (True, 'ok')
    if queue is None:
        c.prove_follow_events(E, EPOCHLEN, budget=10 ** 6)
    else:                                       # two anchored walks already queued (every prover was busy)
        c.epoch_credits = 0
        m.PoolCycle.follow_parallel(c, E, EPOCHLEN, 10 ** 6, list(queue), lambda: None, ['m1', 'm2'], BT / 2, fast, set())
    hs = [p['h'] for p in c.proofs]
    return {'credited': sorted(h for h in events if h in c.proven), 'dups': len(hs) - len(set(hs)), 'clash': st['clash'],
            'log': st['log'], 'proofs_by': st['proofs_by'], 'fast_seen': st['fast_seen'], 'anchors': st['anchors'],
            'refused': [kw for k, kw in st['log'] if k == 'anchor_refused_cutoff']}


def evs():
    return {h: h for h in range(1004, 1190, GAP)}


def contiguous_walks(r):
    """every walk of r: its proofs form one run ProveBlock(H), ProveParent(H-1) .. on one wallet"""
    walks, cur = {}, {}
    for n, entry, h in r['proofs_by']:
        if entry == 'ProveBlock':
            cur[n] = [h]
            walks.setdefault(n, []).append(cur[n])
        elif n in cur and cur[n] and cur[n][-1] == h + 1:
            cur[n].append(h)
        else:
            return False
    return True


def kats(m):
    out = []
    ser = run(m, evs(), parallel=False)
    par = run(m, evs(), parallel=True)
    ns, np_ = len(ser['credited']), len(par['credited'])
    out.append(('F1', np_ >= 1.5 * ns and np_ > ns, {'serial': ns, 'parallel': np_, 'events': len(evs())}))
    provers = {n for n, _, _ in par['proofs_by']}
    anchor_w = {n for n, _ in par['anchors']}
    out.append(('F2', not par['clash'] and not ser['clash'] and provers <= {'m1', 'm2', 'm3'} and anchor_w == {'m4'}
                and len(provers) >= 2, {'clash': par['clash'][:3], 'provers': sorted(provers), 'anchor': sorted(anchor_w)}))
    # F3: a backlog of two events seen at once (1020 and 1040 logged at 1060): the newer is anchored first and walks
    # 1061..1040 (~22 proofs); the older one's walk (anchored 6 blocks later, higher H) starts while the first runs and
    # must stop above the heights the first claimed
    bl = run(m, {1020: 1060, 1040: 1060}, parallel=True, start=1058)
    # F3b: two walks queued at once, the older event's (1035, H 1070) spans the newer's (1040, H 1061): the newest H is
    # dispatched first and claims 1070..1035, so the other walk proves nothing twice (it stops at the claimed 1061)
    qd = run(m, {1035: 0, 1040: 0}, parallel=True, start=1072, queue=[(1040, 1061), (1035, 1070)])
    out.append(('F3', par['dups'] == 0 and ser['dups'] == 0 and bl['dups'] == 0 and qd['dups'] == 0 and contiguous_walks(par)
                and contiguous_walks(bl) and 1035 in qd['credited'], {'dups': (par['dups'], ser['dups'], bl['dups'], qd['dups'])}))
    # F4: an event found at 1192 (cutoff 1197): its walk cannot fit -> no Anchor, refused, on both followers
    late = {1100: 1100, 1192: 1192}
    lp, ls = run(m, late, parallel=True, start=1090), run(m, late, parallel=False, start=1090)
    sent_late = [s for _, s in lp['anchors'] + ls['anchors'] if s >= 1190]
    ok_fit = m.anchor_fits(1000, 999, 1000 + m.ANCHOR_BLOCKS + 3 * 4, 4)[0] and not m.anchor_fits(1000, 999, 1000 + m.ANCHOR_BLOCKS + 3 * 4 - 1, 4)[0]
    ok_prv = m.anchor_fits(1000, 990, 1000, 4, proven={1000})[1]['proofs'] == 1
    out.append(('F4', not sent_late and any(r['event_h'] == 1192 for r in lp['refused']) and any(r['event_h'] == 1192 for r in ls['refused'])
                and 1100 in lp['credited'] and ok_fit and ok_prv, {'sent_late': sent_late, 'refused': [r['event_h'] for r in lp['refused']],
                                                                   'fit': ok_fit, 'proven_stop': ok_prv}))
    out.append(('F5', bool(par['fast_seen']) and all(par['fast_seen']) and not any(ser['fast_seen']) and f5_wait(m), {
        'par_fast': sum(par['fast_seen']), 'n': len(par['fast_seen']), 'ser_fast': sum(ser['fast_seen'])}))
    out.append(('F6',) + f6(m))
    fw = (m.follow_workers(['m1', 'm2', 'm3', 'x'], ['m1', 'm2', 'm3'], 0), m.follow_workers(['m1', 'm2', 'm3'], ['m1', 'm2', 'm3'], 0),
          m.follow_workers(['m1', 'm2'], ['m1', 'm2'], 0), m.follow_workers(['m1', 'm2', 'm3', 'm4', 'm5'], ['m1', 'm2', 'm3', 'm4', 'm5'], 2))
    out.append(('F7', fw == (('x', ['m1', 'm2', 'm3']), ('m3', ['m1', 'm2']), ('m2', []), ('m5', ['m1', 'm2'])), fw))
    return out


def f5_wait(m):
    """the wait_tx override: a tx in a block at topo T returns at tip T + PROOF_FAST_DEPTH when fast, not before
    T + CONFIRM_DEPTH otherwise (the tip moves one block per read)"""
    res = {}
    for fast in (True, False):
        c = object.__new__(m.PoolCycle)
        c.a = types.SimpleNamespace(network='sim')
        tip = {'t': 100}

        def topo():
            tip['t'] += 1
            return tip['t']
        c.topoheight = topo
        c.daemon = lambda method, p=None: {'txs': [{'valid_block': 'ab', 'block_height': 101, 'in_pool': False}]}
        m.PoolCycle._tl(c).fast = fast
        saved = m.time.sleep
        m.time.sleep = lambda s: None
        try:
            if fast:
                m.PoolCycle.wait_tx(c, 'f' * 64)
            else:
                m.gt_cycle.Cycle.wait_tx = ORIG_WAIT[0]
                m.PoolCycle.wait_tx(c, 'f' * 64)
        finally:
            m.time.sleep = saved
        res[fast] = tip['t'] - 101
    return res[True] == m.PROOF_FAST_DEPTH and res[False] >= m.gt_cycle.CONFIRM_DEPTH


ORIG_WAIT = []


def f6(m):
    c = object.__new__(m.PoolCycle)
    c.a = types.SimpleNamespace(network='sim')
    c.proven = {10, 11, 12}
    log = []
    c.ev = lambda k, **kw: log.append((k, kw))
    txs = {'a' * 64: {'valid_block': 'x', 'block_height': 9}, 'b' * 64: {'valid_block': '', 'block_height': 0},
           'c' * 64: {'valid_block': 'y', 'block_height': 9}}
    c.daemon = lambda method, p: {'txs': [txs[p['txs_hashes'][0]]]}
    m.gt_cycle.Cycle.wait_tx = lambda self, txid, timeout=1800: {}
    d = m.PoolCycle.walk_final_check(c, ['a' * 64, 'b' * 64, 'c' * 64], [12, 11, 10])
    ok = d == [11] and c.proven == {10, 12} and [k for k, _ in log] == ['proof_reorged']
    return ok, (d, sorted(c.proven))


MUTANTS = [
    ("        if provers:                                      # R36 GT-B114: independent events walk at once\n",
     "        if False:                                        # R36 GT-B114: independent events walk at once\n", 'the serial fallback is always taken'),
    ("                if not fits:                             # R36 GT-B114: its walk would end past the cutoff: no Anchor\n",
     "                if False:                                # R36 GT-B114: its walk would end past the cutoff: no Anchor\n", 'an Anchor is sent past the cutoff'),
    ("    provers = [n for n in members if n != anchor]\n", "    provers = list(members)\n", 'the anchor wallet is also a prover'),
    ("                        if h in self.proven or h in claimed:\n", "                        if h in self.proven:\n", 'a walk crosses a claimed height'),
    ("        tl.fast, tl.fast_txids, done = fast, [], []\n", "        tl.fast, tl.fast_txids, done = False, [], []\n", 'the fast confirm is never on'),
    ("                self.proven.discard(h)\n", "                pass\n", 'a reorged proof stays proven'),
    ("                st = gt_cycle.tx_state(tx, topo, depth=PROOF_FAST_DEPTH)\n", "                st = gt_cycle.tx_state(tx, topo)\n", 'the fast wait waits full depth'),
]


def main():
    m0 = load()
    ORIG_WAIT.append(m0.gt_cycle.Cycle.wait_tx)
    res = kats(m0)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:240]}")
    src = PC.read_text()
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            mm = load(src.replace(a, b))
            mm.gt_cycle.Cycle.wait_tx = ORIG_WAIT[0]
            dead = not all(ok for _, ok, _ in kats(mm))
        except Exception as e:                 # a crash is INVALID, not CAUGHT
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 parallel follow KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
