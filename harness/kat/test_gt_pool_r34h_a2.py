#!/usr/bin/env python3
"""test_gt_pool_r34h_a2.py — R34h closure round 3 fix 2 (contracts/pool): regressions for the independent audit
R34h-A2-F1 / F2 on the pool tooling's rollover make-whole (gt_pool_v4.bas and every deployed contract unchanged).
In-memory only (the fake chain of test_gt_pool_r34h.fake_cycle: one block per call, GetSC by topoheight; at a large
topoheight t (= height) Fo<e> is absent before roll[e] and P<e> still holds the leftover); nothing is sent, no RPC.
  C1 (F1) the auditor's C1: a foreign Rollover(e) at (e + 7) L + G - 5 (spread into e + 6 ..), ours included at
     (e + 7) L + G + 3 and reverted (P<e> already 0). gt_pool_cycle.PoolCycle.rollover_call (the main loop's body)
     logs 'rollover_foreign' and notes NO 'rolled' height; the make-whole pass takes the Rollover height from the
     chain (the block that first stored Fo<e>) = the foreign height, so target_epoch e + 6 (the auditor's tool said
     e + 8); the Fund(e + 7) of 3,759 goes to the first reachable pot, the record names pot e + 6 unreachable and
     counts its 377 atomic short (the auditor's run: e + 6 / e + 7 short 753, the record short 0),
     and check_exercise FAILs naming them (the loss stays visible). A Rollover of ours that moved the pot is noted.
  C2 (F2) the auditor's C2: Fo<e> in storage, rolled by someone else, first seen at (e + 7) L + G + 5 with no run-state
     entry: the first pass sends exactly one Fund (chain height (e + 5) L + G -> target e + 6, Fund(e + 7), pot e + 6
     named unreachable), the passes 400 / 800 blocks later send nothing more; a foreign Rollover AFTER the switch
     ((e + 7) L + G + 2) is targeted at cur + 1 = e + 8 with the full amount and short 0
  C3 (F2) gt_pool_close.Close.rollover_makewhole_pass with --cycle-run none and no 'rolled' entry, the Rollover by
     someone else after the switch: the chain height decides (Fund(e + 8) of 3,761, nothing due); with the chain
     unreadable the epoch stays due (never a guessed target)
Planted source mutations follow; each must be CAUGHT by an assertion (a KAT that raises is INVALID, never caught).
  python3 -I harness/kat/test_gt_pool_r34h_a2.py      exit 0 all pass · 1 a KAT failed or a planted defect survived
"""
import importlib.util, json, shutil, sys, tempfile, uuid
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent.parent
_sp = importlib.util.spec_from_file_location('k34h_base_a2', ROOT / 'harness/kat/test_gt_pool_r34h.py')
K = importlib.util.module_from_spec(_sp)
_sp.loader.exec_module(K)          # sets GT_HOME / GT_WALLETS / DERO_RECORD_OUTBOX under its own temp dir
E, L, G, O, X, Y = K.E, K.L, K.G, K.O, K.X, K.Y
PATHS = {'pool': 'playbooks/gt_pool_cycle.py', 'pv4': 'harness/gametheory/pool_v4.py', 'close': 'playbooks/gt_pool_close.py'}
TMP = K.TMP


def mod(root, key):
    for m in ('gtlib', 'banguard', 'gt_cycle', 'gt_pool_cycle', 'gt_pool_close', 'gt_status', 'pool_v4', 'pool_audit', 'sizing',
              'sc_node_read', 'pool_ids', 'recordfence', 'gt_external', 'gt_gate'):
        sys.modules.pop(m, None)
    sys.path[:] = [p for p in sys.path if not (p.endswith('harness/gametheory') or p.endswith('/playbooks') or p.endswith('harness/kit'))]
    for sub in ('playbooks', 'harness/gametheory', 'harness/kit'):
        sys.path.insert(0, str(Path(root) / sub))
    spec = importlib.util.spec_from_file_location(f'pg34ha2_{key}_{uuid.uuid4().hex[:6]}', Path(root) / PATHS[key])
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def record_of(P, PV, c, h):
    rec = {'run': 'kat', 'network': 'sim', 'lock_exercise': dict(c.lockex, held=[{'who': 'm1', 'label': 'ours', 'amount': 100000,
           'tier': None, 'h': 3600, 'unlock_from': 4400, 'source': 'storage'}],
           window={'epochlen': L, 'grace': G, 'checked_h': h, 'depth': P.MW_FINAL_DEPTH, 'epochs': [E]})}
    rec['lock_exercise']['neutrality'] = PV.summarize(rec['lock_exercise']['epochs'])
    return rec


def rolled_storage(PV, at_h):
    """the DVM PoC storage (L_act 12,036) after a Rollover(E) at height at_h: P<E> 0, Fo<E>, the parts in s .. s + 7."""
    sv = K.storage()
    s = PV.rollover_target(E, at_h, L, G)
    for i, a in enumerate(K.parts(12036)):
        sv[f'P{s + i}'] = sv.get(f'P{s + i}', 0) + a
        sv[f'Fr{s + i}'] = sv.get(f'Fr{s + i}', 0) + a
    return sv, s


def names(c):
    c.names = ['m1']
    return c


def c1(root):
    P, PV = mod(root, 'pool'), mod(root, 'pv4')
    foreign_h, our_h = (E + 7) * L + G - 5, (E + 7) * L + G + 3
    sv, s_real = rolled_storage(PV, foreign_h)
    c = names(K.fake_cycle(P, sv, our_h))
    c._roll = {E: (foreign_h, 12036)}
    c.lockex['epochs'] = [PV.exercise_epoch(sv, E, [O], [O], {X: 2006}, {X: 'ef' * 32})]
    real = c.call

    def call(n, key, entry, args=(), dero=0, asset=None):
        tx = real(n, key, entry, args, dero, asset)
        if entry == 'Rollover':
            c.bh_of = {tx: our_h}                         # our (reverted) Rollover's block: topoheight = height our_h
        return tx
    c.call = call
    res = P.PoolCycle.rollover_call(c, E, 12036, our_h // L)
    det = {'call': res, 'rolled_noted': str(E) in (c.run.state.get('rolled') or {}),
           'events': [n for n, _ in c.events if n.startswith('rollover')]}
    h = our_h + P.MW_FINAL_DEPTH + 2
    c._h = h
    P.PoolCycle.rollover_makewhole_pass(c)
    rm = c.lockex['epochs'][0].get('rollover_makewhole') or {}
    det['rm'] = {k: rm.get(k) for k in ('rollover_h', 'target_epoch', 'fund_epoch', 'fund_amount', 'paid', 'lost_pots',
                                        'unreachable_net', 'short_atomic')}
    det['funds'] = [(en, a, d) for _, en, a, d in c.calls if en == 'Fund']
    det['net'] = c.lockex['epochs'][0]['net_external_transfer_atomic']
    det['check'] = [p for p in PV.check_exercise(record_of(P, PV, c, h)) if 'epoch' in p]
    det['chain'] = P.chain_rollover_height(c, E, c._sv)
    # a Rollover of ours that moved the pot is noted (the 'rolled' entry stays informational)
    sv0 = dict(K.storage(), **{f'P{E}': 12036})
    sv0.pop(f'Fo{E}')
    m = names(K.fake_cycle(P, sv0, our_h))
    m._roll = {E: (our_h, 12036)}
    rm_ = m.call

    def call_m(n, key, entry, args=(), dero=0, asset=None):
        tx = rm_(n, key, entry, args, dero, asset)
        if entry == 'Rollover':
            m._sv = rolled_storage(PV, our_h)[0]
            m.bh_of = {tx: our_h}
        return tx
    m.call = call_m
    det['ours'] = (P.PoolCycle.rollover_call(m, E, 12036, our_h // L),
                   ((m.run.state.get('rolled') or {}).get(str(E)) or {}).get('h'))
    ok = (det['call'] == 'foreign' and det['rolled_noted'] is False and det['events'] == ['rollover_foreign']
          and det['chain'] == {'h': foreign_h, 'topo': foreign_h} and s_real == E + 6
          and det['rm'] == {'rollover_h': foreign_h, 'target_epoch': E + 6, 'fund_epoch': E + 7, 'fund_amount': det['rm']['fund_amount'],
                            'paid': det['rm']['fund_amount'], 'lost_pots': [E + 6], 'unreachable_net': 377, 'short_atomic': 377}
          and det['funds'] == [('Fund', [E + 7], 3759)] and det['rm']['fund_amount'] == 3759
          and det['net'] == 377 and any('unreachable' in p and str(E + 6) in p for p in det['check'])
          and det['ours'] == ('rolled', our_h))
    return ok, det


def c2(root):
    P, PV = mod(root, 'pool'), mod(root, 'pv4')
    sv = K.storage()                                  # Fo<E>: rolled by someone at (E + 5) L + G (the fake chain)
    h = (E + 7) * L + G + 5
    c = names(K.fake_cycle(P, sv, h))
    c.lockex['epochs'] = [PV.exercise_epoch(sv, E, [O], [O], {X: 2006}, {X: 'ef' * 32})]
    per = []
    for dh in (0, 400, 800):
        c._h = h + dh
        P.PoolCycle.rollover_makewhole_pass(c)
        per.append(len([1 for _, en, _, _ in c.calls if en == 'Fund']))
    rm = c.lockex['epochs'][0].get('rollover_makewhole') or {}
    det = {'funds_per_pass': per, 'funds': [(en, a, d) for _, en, a, d in c.calls],
           'rm': {k: rm.get(k) for k in ('rollover_h', 'target_epoch', 'fund_epoch', 'paid', 'lost_pots', 'short_atomic')},
           'rolled_state': 'rolled' in c.run.state}
    # a foreign Rollover AFTER the switch: s = cur + 1
    late_h = (E + 7) * L + G + 2
    sv2, s2 = rolled_storage(PV, late_h)
    k = names(K.fake_cycle(P, sv2, late_h + P.MW_FINAL_DEPTH + 10))
    k._roll = {E: (late_h, 12036)}
    k.lockex['epochs'] = [PV.exercise_epoch(sv2, E, [O], [O], {X: 2006}, {X: 'ef' * 32})]
    P.PoolCycle.rollover_makewhole_pass(k)
    rk = k.lockex['epochs'][0].get('rollover_makewhole') or {}
    det['late'] = (s2, [(en, a, d) for _, en, a, d in k.calls], rk.get('target_epoch'), rk.get('short_atomic'))
    ok = (det['funds_per_pass'] == [1, 1, 1] and det['funds'] == [('Fund', [E + 7], 3759)] and det['rolled_state'] is False
          and det['rm'] == {'rollover_h': (E + 5) * L + G, 'target_epoch': E + 6, 'fund_epoch': E + 7, 'paid': 3759,
                            'lost_pots': [E + 6], 'short_atomic': 377}
          and det['late'] == (E + 8, [('Fund', [E + 8], 3761)], E + 8, 0))
    return ok, det


def fake_close(C, P, sv, h, cycle_run=None):
    base = K.fake_cycle(P, sv, h)
    c = C.Close.__new__(C.Close)
    for k in ('run', 'events', 'calls', '_sv', '_h', '_revert', '_hist', '_txtopo', '_txcount', 'vars', 'height', 'ev', 'call',
              'daemon', 'topoheight', 'wallet'):
        setattr(c, k, getattr(base, k))
    c._base = base
    c.a = SimpleNamespace(cycle_run=cycle_run)
    c.owners = lambda: {O: 'm1'}
    c.done_calls, c.refused, c.fee_recs = [], [], []
    c.wait_height = lambda hh, timeout=0: None
    return c


def c3(root):
    C, P, PV = mod(root, 'close'), mod(root, 'pool'), mod(root, 'pv4')
    late_h = (E + 7) * L + G + 2
    sv, s = rolled_storage(PV, late_h)
    h = late_h + P.MW_FINAL_DEPTH + 10
    a = fake_close(C, P, sv, h, 'none')
    a._base._roll = {E: (late_h, 12036)}
    out, due = C.Close.rollover_makewhole_pass(a)
    det = {'s': s, 'calls': [(en, x, d) for _, en, x, d in a._base.calls],
           'out': [(o['target_epoch'], o['fund_epoch'], o['paid'], o['short_atomic']) for o in out], 'due': due}
    b = fake_close(C, P, sv, h, 'none')
    b._base._roll = {E: (late_h, 12036)}
    b._base._chain_unreadable = True
    out_b, due_b = C.Close.rollover_makewhole_pass(b)
    det['unread'] = (len(b._base.calls), [d['epoch'] for d in due_b], [d.get('reason', '')[:40] for d in due_b])
    ok = (det['s'] == E + 8 and det['calls'] == [('Fund', [E + 8], 3761)] and det['out'] == [(E + 8, E + 8, 3761, 0)]
          and det['due'] == [] and det['unread'][:2] == (0, [E]))
    return ok, det


KATS = [('C1', c1), ('C2', c2), ('C3', c3)]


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
    ('pool', "        if not mine:\n", "        if False:\n",
     'C1: a reverted Rollover of ours behind a foreign one is noted as ours (R34h-A2-F1)'),
    ('pool', "    return a0[f'P{e}'] > 0 and a1[f'P{e}'] == 0 and a1[f'Fo{e}'] > 0\n",
     "    return a1[f'P{e}'] == 0 and a1[f'Fo{e}'] > 0\n",
     'C1: "moved by us" read from the state after our block only (the R34h-A2-F1 logic)'),
    ('pool', "        if chain_h is not None:\n            return int(chain_h)\n", "        if False:\n            return int(chain_h)\n",
     'C1/C2: the chain-derived Rollover height is ignored (R34h-A2-F2 pending for ever)'),
    ('pool', "    hd = ((c.daemon('DERO.GetBlockHeaderByTopoHeight', {'topoheight': hi}) or {}).get('block_header') or {})\n",
     "    hd = ((c.daemon('DERO.GetBlockHeaderByTopoHeight', {'topoheight': hi + 9}) or {}).get('block_header') or {})\n",
     'C1/C2: the height of a later block taken as the Rollover block'),
    ('pool', "            hi = mid\n        else:\n            lo = mid\n", "            lo = mid\n        else:\n            hi = mid\n",
     'C1/C2: the binary search runs the wrong way'),
    ('close', "                r = GP.chain_rollover_height(self, e, sv)\n", "                r = None\n",
     'C3: close never asks the chain for the Rollover height'),
    ('close', "                ch = r['h'] if r else None\n            except RuntimeError as ex:\n                self.ev('rollover_height_unread'",
     "                ch = r['h'] if r else None\n            except RuntimeError as ex:\n                ch = int(h)\n                self.ev('rollover_height_unread'",
     'C3: an unreadable chain is replaced by a guessed height (the tip)'),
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
        mroot = Path(tempfile.mkdtemp(dir=TMP))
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
    print(f'r34h-A2 pool rollover height KATs: {sum(ok for _, ok, _, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    shutil.rmtree(TMP, ignore_errors=True)
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
