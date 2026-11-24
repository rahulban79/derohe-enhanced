#!/usr/bin/env python3
"""test_gt_anchor_eager_r34i.py — KAT: gt_pool_cycle prove_follow_events anchors every member event AT ONCE, also while a
walk runs (R34 GT-B34, D-GT-75, 2026-11-22: in the first chunked mainnet epoch 19,851 two events found during a 12-proof
walk were anchored only after it, lags 12 and 27 blocks, both walks then cost more than the budget cap and 3 member
miniblocks went unproven).

A fake chain: every call (Anchor or proof) takes one block; an event's Anchor lands at the next block.
  A1 an event that appears during a walk gets its Anchor before that walk's last proof (lag 1), not after the walk
  A2 every event is walked (no budget refusal), each walk ends at its event, nothing proven twice
  A3 an event that is already proven is never anchored
  A4 dense events (one per height, as on the sim): an event inside a taken span gets no Anchor of its own
  A5 a backlog visible at once: the newest event is anchored first, one Anchor per step, every event walked
  A6 found_heights on a real log file: finds already in the file when the follow starts do not count (the shared sim
     miner log of r34i-sim-eager2 held earlier chains' finds), finds appended later do, a find of the block being built
     (tip + 1) does (epoch 19,854 lost 7,941,989 to an h <= tip rule), a find above tip + 1 does not
  A8 a size rotation (<log> -> <log>.1, the new file outgrows the old offset before the next read; mainnet epoch
     r34e-pool-mainnet-v4 19:27 missed 7,941,396 and 7,941,402): the old file's unread tail and the new file both count
  A9 a rotation whose old file is gone: a miner_log_gap event, the new file read from 0
  A10 an epoch whose miner log has not moved for MLOG_STALE_S (or is missing) runs the chain-scan follow and records
      miner_log_stale (mainnet epoch 19,853: the earn miner wrote to an unlinked inode); a fresh log runs the event follow
  A7 an Anchor that lands below its event (a stale event) is skipped (anchor_skip), never walked
Planted defects: no Anchor between a walk's proofs; the walk queue is never filled (anchored events are dropped).
  python3 -I harness/kat/test_gt_anchor_eager_r34i.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, sys, types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
PC = ROOT / 'playbooks/gt_pool_cycle.py'


def load(src=None):
    sys.path.insert(0, str(PC.parent))
    spec = importlib.util.spec_from_file_location('pc_eager_kat', PC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(PC)
    exec(compile(src if src is not None else PC.read_text(), str(PC), 'exec'), m.__dict__)
    m.time = types.SimpleNamespace(sleep=lambda s: None, time=lambda: 0.0)
    return m


def run(m, events, proven0=()):
    """events: {height: the block count at which the miner logs it}; returns (log of (kind, h, at_block), proofs)."""
    c = object.__new__(m.PoolCycle)
    st = {'h': 1000, 'log': []}
    epochlen, e = 400, 2                          # epoch 2: heights 800..1199
    c.a = types.SimpleNamespace(poll_s=0, network='sim')
    c.names, c.proofs, c.proven, c.stage_abandoned, c.reverted_copies = ['m1', 'm2'], [], set(proven0), (), ()
    c.ev = lambda kind, **kw: st['log'].append((kind, kw))
    c.height = lambda: st['h']

    def tick():
        st['h'] += 1
    c.found_heights = lambda lo, hi: sorted(h for h, at in events.items() if at <= st['h'] and lo <= h <= hi)

    def call(n, sc, entry):
        tick()
        st['log'].append(('Anchor', {'H': st['h']}))
        return st['h']
    c.call = call
    c.anchor_h = lambda txid: txid
    c.vars = lambda sc: ({f'b{h}': 1 for h in range(800, 1200)}, 0)
    c.drop_stale_parts = lambda: None
    c.contract_proven = lambda e, L: set()
    c.walk_ids = lambda H, lo: {}
    c.member_mb = lambda h: 1 if h in events else 0
    c.proof_cap = lambda: 10 ** 9
    c.proof_price_of = lambda h, per: 1
    c.prover = lambda i: 'm1'

    def prove_call(n, entry, h):
        tick()
        c.proofs.append({'entry': entry, 'h': h, 'fee': 1})
        c.proven.add(h)
        st['log'].append(('proof', {'h': h}))
        if st['h'] > 1150:
            st['h'] = 1197                       # end of the epoch's usable heights
    c.prove_call = prove_call
    st['h'] = 1000
    m.time = types.SimpleNamespace(sleep=lambda s: tick(), time=lambda: 0.0)     # an idle poll lets one block pass
    m.gtlib.fee_per_proof_measured = lambda recs: 1
    m.gtlib.proof_budget_ok = lambda spent, credits, cost, mb, cap: (True, 'ok')
    c.prove_follow_events(e, epochlen, budget=500)
    return st['log'], c.proofs


def kats(m):
    out = []
    # event 990 logged at block 1001; walk 1002..990 is 13 proofs; event 1005 is logged at block 1006, mid-walk
    log, proofs = run(m, {990: 1001, 1005: 1006})
    walks = [kw for k, kw in log if k == 'event_walk']
    anchors = [kw['H'] for k, kw in log if k == 'Anchor']
    first_walk_end = max((i for i, (k, kw) in enumerate(log) if k == 'proof' and kw['h'] == 990), default=-1)
    lag2 = None
    a2_idx = [i for i, (k, kw) in enumerate(log) if k == 'Anchor'][1] if len(anchors) > 1 else 10 ** 9
    lag2 = next((w['lag'] for w in walks if w['event_h'] == 1005), None)
    out.append(('A1', a2_idx < first_walk_end and lag2 is not None and lag2 <= 2, (a2_idx, first_walk_end, lag2, anchors)))
    hs = [p['h'] for p in proofs]
    out.append(('A2', sorted(w['event_h'] for w in walks) == [990, 1005] and len(hs) == len(set(hs)) and 990 in hs and 1005 in hs
                and all(w['ok'] for w in walks), (walks, hs[:6])))
    log3, _ = run(m, {990: 1001}, proven0={990})
    out.append(('A3', not [k for k, _ in log3 if k == 'Anchor'], log3[:3]))
    # A4 (the sim pre-flight r34i-sim-eager): dense events (a member block at every height, as on the sim) need ONE Anchor
    # per walk span, newest first, not one per event oldest first (that gave a 392-proof walk past the epoch window)
    dense = {h: h + 1 for h in range(1001, 1021)}
    log4, proofs4 = run(m, dense)
    anchors4 = [kw['H'] for k, kw in log4 if k == 'Anchor']
    walks4 = [kw for k, kw in log4 if k == 'event_walk']
    out.append(('A4', len(anchors4) <= 8 and bool(walks4) and max((w['proofs'] for w in walks4), default=10 ** 9) <= 25,
                (len(anchors4), [(w['event_h'], w['anchor_h'], w['proofs']) for w in walks4][:6])))
    # A5 a backlog visible at once (events 995 and 999 logged at block 1001): the NEWEST is anchored first, and one Anchor
    # per step (the backlog never stalls a walk); 997 inside 999's span? no: 997 < 999, so it gets its own Anchor later
    log5, _ = run(m, {995: 1001, 999: 1001, 1000: 1001})       # every find at or below the tip (A7)
    an5 = [i for i, (kk, _) in enumerate(log5) if kk == 'Anchor']
    w5 = [kw['event_h'] for kk, kw in log5 if kk == 'event_walk']
    out.append(('A5', w5[:1] == [1000] and len(an5) == 3 and sorted(w5) == [995, 999, 1000], (w5, len(an5))))
    out.append(('A6',) + a6(m))
    ok8, ok9, d89 = a8_check(m)
    out.append(('A10',) + a10(m))
    out.append(('A8', ok8, d89))
    out.append(('A9', ok9, d89))
    # A7: the miner log reports 1100 while the chain is at 1000 (a stale find): its Anchor lands at 1001 < 1100
    log7, proofs7 = run(m, {1100: 1001})
    sk7 = [kw for k, kw in log7 if k == 'anchor_skip']
    out.append(('A7', not proofs7 and not [k for k, _ in log7 if k == 'event_walk'] and sk7[:1]
                and sk7[0]['reason'] == 'anchor below the event', (sk7[:1], len(proofs7))))
    return out


def a6(m):
    import tempfile
    line = lambda h: '{"msg":"Successfully found DERO miniblock (going to submit)","height":%d}\n' % h
    with tempfile.TemporaryDirectory() as d:
        f = Path(d) / 'miner.log'
        f.write_text(line(399) + line(1005))
        c = object.__new__(m.PoolCycle)
        c.a = types.SimpleNamespace(miner_log=str(f))
        tip = {'h': 1010}
        c.height = lambda: tip['h']
        first = c.found_heights(800, 1199)
        with open(f, 'a') as fh:
            fh.write(line(1007) + line(1011) + line(1012) + line(1050))
        second = c.found_heights(800, 1199)
    ok = first == [] and second == [1007, 1011]      # tip 1010: 1011 is the block being built, 1012 and 1050 are not
    return ok, (first, second)


def a8(m, keep_old=True):
    import tempfile
    line = lambda h: '{"msg":"Successfully found DERO miniblock (going to submit)","height":%d}\n' % h
    pad = '{"msg":"noise"}\n' * 50
    with tempfile.TemporaryDirectory() as d:
        f = Path(d) / 'miner.log'
        f.write_text(pad)
        c = object.__new__(m.PoolCycle)
        c.a = types.SimpleNamespace(miner_log=str(f))
        c.height = lambda: 1100
        evs = []
        c.ev = lambda kind, **kw: evs.append(kind)
        first = c.found_heights(800, 1199)
        with open(f, 'a') as fh:
            fh.write(line(1001))                        # logged after the last read, before the rotation
        f.rename(Path(d) / 'miner.log.1')
        if not keep_old:
            (Path(d) / 'miner.log.1').unlink()
        f.write_text(pad + pad + line(1003))            # the new file is already longer than the old offset
        second = c.found_heights(800, 1199)
    return first, second, evs


def a10(m):
    import tempfile, os
    res = {}
    with tempfile.TemporaryDirectory() as d:
        f = Path(d) / 'miner.log'
        f.write_text('x\n')
        for label, age in (('fresh', 5), ('stale', m.MLOG_STALE_S + 60), ('missing', None)):
            if age is None:
                f.unlink()
            else:
                t = m.time.time() - age if hasattr(m.time, 'time') else 0
                import time as _t
                os.utime(f, (_t.time() - age, _t.time() - age))
            calls, evs = [], []
            c = types.SimpleNamespace(prove_follow_events=lambda *x: calls.append('events'), prove_follow=lambda *x: calls.append('scan'),
                                      prove=lambda *x: calls.append('fixed'), ev=lambda k, **kw: evs.append(k))
            a = types.SimpleNamespace(follow=True, anchor_source='miner-log', miner_log=str(f), max_proofs=5)
            m.time = __import__('time')
            try:
                m.measure_epoch(c, a, 2, 400, 10, None)
            except Exception:
                pass                                    # only the dispatch matters here; Late / Claim need a real cycle
            res[label] = (calls[:1], 'miner_log_stale' in evs)
    ok = res['fresh'] == (['events'], False) and res['stale'] == (['scan'], True) and res['missing'] == (['scan'], True)
    return ok, res


def a8_check(m):
    f1, s1, e1 = a8(m)
    f2, s2, e2 = a8(m, keep_old=False)
    ok8 = f1 == [] and s1 == [1001, 1003] and not e1
    ok9 = s2 == [1003] and e2 == ['miner_log_gap']
    return ok8, ok9, (s1, e1, s2, e2)


MUTANTS = [
    ("                anchor_new()                             # R34 GT-B34: an event found during the walk is anchored now\n", "",
     'no Anchor between a walk\'s proofs'),
    ("                queue.append((m, H))\n", "                pass\n", 'the walk queue is never filled'),
    ("                if any(a_m <= m <= a_H for a_m, a_H in spans):\n                    continue                             # the walk of an earlier Anchor proves it\n", "",
     'every event gets its own Anchor'),
    ("                return                                   # ONE Anchor per call: a backlog is anchored newest first, step by step\n", "",
     'a whole backlog is anchored in one call'),
    ("                            reverse=True):\n", "                            reverse=False):\n", 'oldest event first'),
    ("                self._mlog_off[f] = (st.st_ino, st.st_size)\n                continue\n", "                self._mlog_off[f] = (st.st_ino, 0)\n                ino, off = st.st_ino, 0\n",
     'finds logged before the follow started count'),
    ("        return sorted(h for h in out if h <= tip + 1)", "        return sorted(out)", 'a find above the next block counts'),
    ("        return sorted(h for h in out if h <= tip + 1)", "        return sorted(h for h in out if h <= tip)", 'a find of the block being built is dropped'),
    ("H // epochlen != e or H < m:\n", "H // epochlen != e:\n", 'an Anchor below its event is walked'),
    ("            if st.st_ino != ino:\n", "            if False:\n", 'a rotation is detected by size only'),
    ("        if stale:\n", "        if False:\n", 'a dead miner log still drives the event follow'),
    ("        if age > stale_s:\n", "        if False:\n", 'an old log counts as fresh'),
    ("                        fh.seek(off)\n                        data = fh.read()\n", "                        pass\n",
     'the rotated file\'s unread tail is dropped'),
]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:220]}")
    src = PC.read_text()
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
    print(f'r34i eager anchor KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
