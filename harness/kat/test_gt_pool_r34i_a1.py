#!/usr/bin/env python3
"""test_gt_pool_r34i_a1.py — R34i closure round 3 fix 1 (contracts/pool): regression for the independent audit R34i-A1-F1
(gt_pool_close exited 0 while a boosted block of ours was still unproven; a later proof made a make-whole owed that no
tool listed). gt_pool_v4.bas and every deployed contract unchanged. Pure / in-memory only; nothing is sent, no RPC.
Storage shapes are the contract's, measured by dvm TestR34iPoolA1CloseListsUnprovenBoost (epoch 106, Lock at 40005
tier 2,000 -> ul 42405, an anchored unproven block at 42402 with 7 miniblocks of ours and 2 of an outsider, Unlock at
42430: snap() keeps ps_/pul_/psince_ = the locked state, since_ = 42430; the late proof credits W 875 / w 7).
  E1 the auditor's case: gt_pool_close.open_duties at the close end (42430), with the tag scan of that chain (only
     42402 carries our tag), lists boost_unproven [{epoch 106, due_height (e + 1) L + grace + 8 = 42908}] (was {}:
     exit 0); unscanned it lists epochs 105 and 106 (every boosted height of an open window); the same holds at every height of [42430, 42907]
     while the block stays unproven, and from 42908 (proof window closed: pproc 150 refuses it) nothing is listed;
     after the late proof, at every height of [42440, 42920] the epoch is in boost_unproven, rollover_pending or
     makewhole_due (never in neither), and makewhole_due at 42908 holds the 369 the PoC measured
  E2 the tag scan: mined {ours: []} (scanned, no miniblock of ours) lists nothing; mined {ours: [42402]} lists that
     height only; a tag absent from mined is unscanned (every boosted height); a proven height (pr<h>) never counts
  E3 credit_weight_now is the contract's credit(): 125 for the p-state block (100 * S / S = 100, tierf(42405, 42402)
     25), 100 at or after ul_ (tierf 0), 100 before psince_ + L (not matured), 125 at it (ul - h = 2,000), 0 for rh_ > h + grace or an unregistered
     tag; with the stake still locked (no Unlock) the current state is read and a 'future' entry runs to ul_ - 1;
     after the Unlock (s_ 0) no future entry; v3 lists nothing
  E4 Close.boost_scan on a fake read-only node (two blocks at 42402: a stranger's at topo 42402, ours at 42403):
     reads exactly the 405 candidate heights (42000..42404) and every block of each, returns {ours: [42402]}; a node that fails leaves the tag unscanned (both epochs listed); main wires the scan into
     open_duties and the record; v3 None
Planted source mutations follow; each must be CAUGHT by an assertion (a KAT that raises is INVALID, never caught).
  python3 -I harness/kat/test_gt_pool_r34i_a1.py      exit 0 all pass · 1 a KAT failed or a planted defect survived
"""
import importlib.util, json, shutil, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
_sp = importlib.util.spec_from_file_location('k34ia1_a3', ROOT / 'harness/kat/test_gt_pool_r34h_a3.py')
A3 = importlib.util.module_from_spec(_sp)
_sp.loader.exec_module(A3)          # its base sets GT_HOME / GT_WALLETS / DERO_RECORD_OUTBOX under a temp dir
K, mod, O, X = A3.K, A3.mod, A3.O, A3.X
E, L, G, S = 106, 400, 100, 100000
HL, UL, HB, HU = 40005, 42405, 42402, 42430
DUE = (E + 1) * L + G + 8
PATHS = {'pv4': 'harness/gametheory/pool_v4.py', 'close': 'playbooks/gt_pool_close.py'}


def sv_closed(unlocked=True):
    """the pool storage after the close run (dvm TestR34iPoolA1CloseListsUnprovenBoost, per-tag keys)"""
    sv = {'ver': 4, 'epochlen': L, 'grace': G, 'cap': 30, 'M': 8, 'beta': 20, 'K': 8, 'S': S, f'P{E}': 10200,
          'tag_' + O: 'r', 'tag_' + X: 'r', 'rh_' + O: 39605, 'rh_' + X: 40605,
          's_' + X: 0, 'since_' + X: 0, 'ul_' + X: 0, f'b{HB}': 'anchored'}
    if unlocked:
        sv.update({'s_' + O: 0, 'since_' + O: HU, 'ul_' + O: UL, 'ps_' + O: S, 'pul_' + O: UL, 'psince_' + O: HL})
    else:
        sv.update({'s_' + O: S, 'since_' + O: HL, 'ul_' + O: UL, 'ps_' + O: 0, 'pul_' + O: 0, 'psince_' + O: 0})
    return sv


def sv_proved():
    return dict(sv_closed(), **{f'pr{HB}': 1, f'W{E}_{O}': 875, f'w{E}_{O}': 7, f'W{E}_{X}': 200, f'w{E}_{X}': 2,
                                f'TW{E}': 1075})


SCAN = {O: [HB]}          # Close.boost_scan on that chain: only block 42402 carries a miniblock of ours


def listed(GC, PV, sv, h):
    od = GC.open_duties(sv, {O: 'm1'}, h, [], SCAN)
    return od, (E in [x['epoch'] for x in od.get('boost_unproven', [])] or E in [x['epoch'] for x in od.get('rollover_pending', [])]
                or E in [d['epoch'] for d in PV.makewhole_due(sv, [O], h)])


def kat_e1(root):
    GC, PV = mod(root, 'close'), mod(root, 'pv4')
    sv = sv_closed()
    od = GC.open_duties(sv, {O: 'm1'}, HU, [], SCAN)
    od_unscanned = GC.open_duties(sv, {O: 'm1'}, HU, [])
    gaps_unproven = [h for h in range(HU, DUE) if not GC.open_duties(sv, {O: 'm1'}, h, [], SCAN).get('boost_unproven')]
    after_window = [h for h in range(DUE, DUE + 30) if GC.open_duties(sv, {O: 'm1'}, h, [], SCAN)]
    pv = sv_proved()
    neither = [h for h in range(HU + 10, DUE + 13) if not listed(GC, PV, pv, h)[1]]
    mw = PV.makewhole_due(pv, [O], DUE)
    det = {'open_duties_close': od, 'unscanned': od_unscanned, 'gaps_unproven': gaps_unproven[:5], 'after_window': after_window[:5],
           'neither_after_proof': neither[:5], 'makewhole_due_at_due': mw,
           'bu_after_proof': PV.boost_unproven(pv, [O], HU + 10, 8, SCAN)}
    ok = (od.get('boost_unproven') == [{'epoch': E, 'due_height': DUE}] and
          [x['epoch'] for x in od_unscanned.get('boost_unproven', [])] == [E - 1, E] and not gaps_unproven and not after_window and
          not neither and len(mw) == 1 and mw[0]['amount'] == 369 and mw[0]['epoch'] == E and det['bu_after_proof'] == [])
    return ok, det


def kat_e2(root):
    PV = mod(root, 'pv4')
    sv = sv_closed()
    none = PV.boost_unproven(sv, [O], HU, 8, {O: []})
    one = PV.boost_unproven(sv, [O], HU, 8, {O: [HB]})
    other = PV.boost_unproven(sv, [O], HU, 8, {X: [HB]})
    prov = PV.boost_unproven(dict(sv, **{f'pr{HB}': 1}), [O], HU, 8, {O: [HB]})
    det = {'none': none, 'one': one, 'other_tag_only': other, 'proven': prov}
    ok = (none == [] and len(one) == 1 and one[0]['first'] == one[0]['last'] == HB and one[0]['heights'] == 1 and
          one[0]['scanned'] is True and [x['epoch'] for x in other] == [E - 1, E] and other[1]['scanned'] is False and
          other[1]['first'] == E * L and other[1]['last'] == UL - 1 and other[0]['first'] == (E - 1) * L and prov == [])
    return ok, det


def kat_e3(root):
    PV, GC = mod(root, 'pv4'), mod(root, 'close')
    sv = sv_closed()
    cw = {'p_state': PV.credit_weight_now(sv, O, HB), 'at_ul': PV.credit_weight_now(sv, O, UL),
          'unmatured': PV.credit_weight_now(sv, O, HL + L - 1), 'matured': PV.credit_weight_now(sv, O, HL + L),
          'late_reg': PV.credit_weight_now(dict(sv, **{'rh_' + O: HB + G + 1}), O, HB),
          'unregistered': PV.credit_weight_now(sv, 'ee11ee11ee11ee11', HB), 'outsider': PV.credit_weight_now(sv, X, HB)}
    locked = PV.boost_unproven(sv_closed(False), [O], 42390, 8)
    fut = [x for x in locked if x['future']]
    nofut = [x for x in PV.boost_unproven(sv, [O], HU, 8) if x['future']]
    v3 = GC.open_duties(dict(sv, ver=3), {O: 'm1'}, HU, [])
    det = {'credit_weight': cw, 'locked': locked, 'v3': v3}
    ok = (cw == {'p_state': 125, 'at_ul': 100, 'unmatured': 100, 'matured': 125, 'late_reg': 0, 'unregistered': 0,
                 'outsider': 100} and
          len(fut) == 1 and fut[0]['first'] == 42391 and fut[0]['last'] == UL - 1 and fut[0]['due_height'] == DUE and
          not nofut and v3 == {} and any(not x['future'] and x['epoch'] == E - 1 and x['last'] == 42390 for x in locked))
    return ok, det


def kat_e4(root):
    """Close.boost_scan on a fake read-only node (no RPC): the block at 42402 names our tag (header miners, the KAT
    fake path of pool_audit.tag_in_block), every other height none; a node that fails leaves the tag unscanned; main
    passes the scan into open_duties and the record"""
    GC = mod(root, 'close')
    import inspect
    calls = []

    class Fake:
        owners = lambda self: {O: 'm1'}
        boost_scan = GC.Close.boost_scan

        def __init__(self, fail=False):
            self.fail = fail

        def daemon(self, m, p=None):
            # a fake read-only chain: topoheight t holds height t (t <= 42402) or t - 1 (a side block at 42402: topo
            # 42402 is a stranger's block, topo 42403 OURS), hash 'h<t>', header miners as derod lists them
            if self.fail:
                raise RuntimeError('node down')
            hd = lambda t: {'height': t if t <= HB else t - 1, 'hash': f'h{t}', 'topoheight': t,
                            'miners': ['ours' if t == HB + 1 else 'theirs', 'final']}
            if m == 'DERO.GetInfo':
                return {'topoheight': HU + 1}
            if m == 'DERO.GetBlockHeaderByTopoHeight':
                return {'block_header': hd(int(p['topoheight']))}
            if m == 'DERO.GetBlock' and 'height' in p:
                calls.append(int(p['height']))
                return {'block_header': hd(int(p['height']))}
            return {'block_header': hd(int(str(p['hash'])[1:]))}
    pt = GC.gtlib.pool_tag
    GC.gtlib.pool_tag = lambda x: O if x == 'ours' else X
    try:
        sv = sv_closed()
        scan = Fake().boost_scan(sv, HU)
        n_calls = len(calls)
        bad = Fake(True).boost_scan(sv, HU)
        od, od_bad = GC.open_duties(sv, {O: 'm1'}, HU, [], scan), GC.open_duties(sv, {O: 'm1'}, HU, [], bad)
    finally:
        GC.gtlib.pool_tag = pt
    src = inspect.getsource(GC.main)
    wired = ('bscan = c.boost_scan(sv, h1)' in src and 'od = open_duties(sv, c.owners(), h1, rdue, bscan)' in src and
             "boost_unproven(sv, list(c.owners()), h1, gt_cycle.REORG_DEPTH, bscan)" in src)
    det = {'scan': scan, 'reads': n_calls, 'scan_failed': bad, 'od': od, 'od_failed': od_bad, 'main_wired': wired,
           'v3': GC.Close.boost_scan(Fake(), dict(sv, ver=3), HU)}
    ok = (scan == {O: [HB]} and n_calls == 405 and sorted(set(calls[:n_calls])) == list(range((E - 1) * L, UL)) and bad == {} and od.get('boost_unproven') == [{'epoch': E, 'due_height': DUE}]
          and [x['epoch'] for x in od_bad.get('boost_unproven', [])] == [E - 1, E] and wired and det['v3'] is None)
    return ok, det


KATS = [('E1', kat_e1), ('E2', kat_e2), ('E3', kat_e3), ('E4', kat_e4)]


def run_kats(root):
    out = []
    for n, f in KATS:
        try:
            ok, det = f(root)
            out.append((n, bool(ok), det, None))
        except Exception as e:                          # a crash is INVALID, never a catch
            out.append((n, False, None, f'{type(e).__name__}: {e}'))
    return out


MUTANTS = [
    ('close', "    if bu:\n        out['boost_unproven']", "    if False:\n        out['boost_unproven']",
     'E1: open_duties drops the unproven boosted range (close exits 0, R34i-A1-F1)'),
    ('pv4', "    p = '' if iv(sv.get('since_' + f)) < h else 'p'\n", "    p = ''\n",
     'E1/E3: credit_weight_now ignores the Unlock snapshot (the post-Unlock block reads s_ 0, nothing listed)'),
    ('pv4', "            if (e + 1) * L + G + d <= H:\n                continue\n", "            if (e + 1) * L + G <= H:\n                continue\n",
     'E1: the range ignores the reorg depth (an 8-block gap where no list names the epoch)'),
    ('pv4', "                  if f'pr{h}' not in sv and (m is None or h in m) and credit_weight_now(sv, t, h) > 100]\n",
     "                  if (m is None or h in m) and credit_weight_now(sv, t, h) > 100]\n",
     'E1/E2: a proven height still counts (the close never exits 0 after the proof)'),
    ('pv4', "        m = None if mined is None or t not in mined else {int(x) for x in mined[t] or ()}\n",
     "        m = None if mined is None else {int(x) for x in mined.get(t) or ()}\n",
     'E2: a tag the scan did not cover counts as scanned-empty (nothing listed)'),
    ('pv4', "    if 'tag_' + f not in sv or iv(sv.get('rh_' + f)) > h + G:\n        return 0\n",
     "    if 'tag_' + f not in sv:\n        return 0\n", 'E3: the registration window of credit() line 35 is ignored'),
    ('pv4', "        if s > 0 and ul - 1 >= lo and credit_weight_now(sv, t, lo) > 100:\n",
     "        if False:\n", 'E3: a stake still locked at the close end leaves its future boosted blocks unlisted'),
    ('pv4', "        for e in range(max(0, (H - G - d) // L - 1), H // L + 1):\n",
     "        for e in range(H // L, H // L + 1):\n", 'E1: an epoch before the current one whose proof window is open is skipped'),
    ('close', "        od = open_duties(sv, c.owners(), h1, rdue, bscan)    #", "        od = open_duties(sv, c.owners(), h1, rdue)    #",
     'E4: main does not pass the tag scan (every boosted height listed: the close never exits 0 during a lock)'),
    ('close', "                        if any(PA.tag_in_block(x_, t, m, h, tag_of) for x_ in every):\n                            hs.append(h)\n",
     "                        hs.append(h)\n", 'E4: the scan records every candidate height as ours (no block read)'),
    ('close', "                        every = PA.blocks_at_height(lambda m_, p_: self.daemon(m_, p_), h)    # every block of h\n",
     "                        every = [PA.block_at_height(lambda m_, p_: self.daemon(m_, p_), h)]\n",
     'E4: the scan reads only the first block of a height (a side block of ours is missed)'),
    ('close', "            except Exception:  # noqa: BLE001  (unscanned: the conservative list stands)\n                continue\n",
     "            except Exception:  # noqa: BLE001  (unscanned: the conservative list stands)\n                pass\n",
     'E4: a failed read counts as scanned-empty (nothing listed)'),
]


def main():
    res = run_kats(ROOT)
    for n, ok, det, err in res:
        print(f"{'ok  ' if ok else 'FAIL'} {n} {err or json.dumps(det, default=str)[:1500]}")
    caught, invalid = 0, []
    for key, a, b, why in MUTANTS:
        src = (ROOT / PATHS[key]).read_text()
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}): {why}')
            invalid.append(why)
            continue
        mroot = Path(tempfile.mkdtemp(dir=K.TMP))
        for d in K.COPY:
            shutil.copytree(ROOT / d, mroot / d, ignore=shutil.ignore_patterns('__pycache__', '*.html', 'research'))
        for f in K.COPY_FILES:
            (mroot / f).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / f, mroot / f)
        (mroot / PATHS[key]).write_text(src.replace(a, b))
        r = run_kats(mroot)
        failed = [n for n, ok, _, err in r if not ok and err is None]
        errs = [n for n, ok, _, err in r if err is not None]
        if failed:
            caught += 1
            print(f'  caught   {why}  [{",".join(failed)}]')
        else:
            print(f"  {'INVALID ' if errs else 'SURVIVED'} {why}" + (f'  (raised in {errs}: {[e for _, _, _, e in r if e][:1]})' if errs else ''))
            invalid.append(why)
    good = all(ok for _, ok, _, _ in res) and caught == len(MUTANTS)
    print(f'r34i-A1 pool unproven-boost KATs: {sum(ok for _, ok, _, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    shutil.rmtree(K.TMP, ignore_errors=True)
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
