#!/usr/bin/env python3
"""test_gt_pool_r34h_a3.py — R34i closure round 3 (contracts/pool): regressions for the independent audit round 3
R34h-A3-F1..F3 on the pool tooling's rollover make-whole (gt_pool_v4.bas and every deployed contract unchanged).
Pure / in-memory only; nothing is sent, no RPC.
  D1 (F1) the auditor's F1: a boosted epoch nobody claimed (no P0_<e>, no c keys), rolled (P<e> 0, Fo<e> 100,000):
     pool_v4.epoch_pot0 reads Fo<e>, so the record built BEFORE the Rollover (P0 = P<e>) and the one rebuilt AFTER it
     both state P0 100,000, L_act == L_cf == L_storage == 100,000, required False, and rollover_problems reports
     nothing for either order (before: 'L_act 0 != recomputed 100000' / 'the claimer set is wrong'); the direct
     make-whole (epoch_neutrality) reads the same P0 before and after the Rollover
  D2 (F2) the auditor's F2 storage (stake unlocked, close run at (e + 5) L + grace - 50, the claim window still open):
     gt_pool_close.open_duties (main's exit-3 predicate) lists rollover_pending [{epoch 10, due_height
     (e + 5) L + grace + 8 = 6,108}] (was {}: exit 0 with 3,761 still to fall due); at 6,108 the epoch moves to
     rollover_makewhole_epochs and leaves the pending list (never both, never neither); before any Claim (no c keys,
     our tag unclaimed) the largest-claimer-set bound still lists it; while e's proof window is open (P<e> 0, nothing
     funded yet) it is listed; at due - 4 (claim window closed, not 8 deep) it is pending and not yet in
     rollover_makewhole_epochs; an epoch without our boost IN STORAGE is never listed by rollover_pending (proof
     window open or not; an unproven boosted block of ours is pool_v4.boost_unproven's, R34i-A1-F1, KAT
     test_gt_pool_r34i_a1 E1..E3; nb_open has no lock state, so open_duties lists nothing for it); v3 lists nothing
  D3 (F3, stated limit L15) pool_v4.rollover_overfill on the contract-measured pots of dvm
     TestR34iPoolR3FundOverfillBound (P0 100,303: excess {e + 6: 7}, allowance rise 4, at most 1 more fee; P0
     100,300: exact) and over 4,000 random epochs: at f == s no pot is below its gap, only pot s is above it, by
     exactly L_act % M - L_cf % M when that is > 0 (<= M - 1 = 7), allowance rise <= 4 < pfee; a late Fund(s + 1)
     (R34h-A1-F3) puts its overflow into pot s + 8 (P0 100,300: 376 above a gap of 0, rise 188, at most 1 more fee)
Planted source mutations follow; each must be CAUGHT by an assertion (a KAT that raises is INVALID, never caught).
  python3 -I harness/kat/test_gt_pool_r34h_a3.py      exit 0 all pass · 1 a KAT failed or a planted defect survived
"""
import importlib.util, json, random, shutil, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
_sp = importlib.util.spec_from_file_location('k34h_base_a3', ROOT / 'harness/kat/test_gt_pool_r34h.py')
K = importlib.util.module_from_spec(_sp)
_sp.loader.exec_module(K)          # sets GT_HOME / GT_WALLETS / DERO_RECORD_OUTBOX under its own temp dir
O, X, Y = 'aa11bb22cc33dd44', 'bb22cc33dd44ee55', 'cc33dd44ee55ff66'
E, L, G = 10, 400, 100
PATHS = {'pv4': 'harness/gametheory/pool_v4.py', 'close': 'playbooks/gt_pool_close.py'}
TMP = K.TMP


def mod(root, key):
    for m in ('gtlib', 'banguard', 'gt_cycle', 'gt_pool_cycle', 'gt_pool_close', 'gt_status', 'pool_v4', 'pool_audit', 'sizing',
              'sc_node_read', 'pool_ids', 'recordfence', 'gt_external', 'gt_gate'):
        sys.modules.pop(m, None)
    sys.path[:] = [p for p in sys.path if not (p.endswith('harness/gametheory') or p.endswith('/playbooks') or p.endswith('harness/kit'))]
    for sub in ('playbooks', 'harness/gametheory', 'harness/kit'):
        sys.path.insert(0, str(Path(root) / sub))
    spec = importlib.util.spec_from_file_location(f'pg34ha3_{key}_{uuid.uuid4().hex[:6]}', Path(root) / PATHS[key])
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def sv_f1(rolled):
    sv = {'ver': 4, 'epochlen': L, 'grace': G, 'cap': 30, 'M': 8, 'beta': 20, 'K': 8,
          'tag_' + O: 'r', 'tag_' + X: 'r', f'TW{E}': 1700,
          f'W{E}_{O}': 1000, f'w{E}_{O}': 5, f'W{E}_{X}': 700, f'w{E}_{X}': 7}
    if rolled:
        sv[f'P{E}'] = 0
        sv[f'Fo{E}'] = 100000
    else:
        sv[f'P{E}'] = 100000
    return sv


def kat_d1(root):
    PV = mod(root, 'pv4')
    rh = (E + 5) * L + G + 3
    pre, post = sv_f1(False), sv_f1(True)
    erec = PV.exercise_epoch(pre, E, [O], [O])              # record built before the Rollover
    rm = PV.exercise_rollover(post, E, [O], rollover_h=rh, epochlen=L, grace=G)
    p1, s1 = PV.rollover_problems('e10', erec, rm, L, G)
    erec2 = PV.exercise_epoch(post, E, [O], [O])            # rebuilt after it
    rm2 = PV.exercise_rollover(post, E, [O], rollover_h=rh, epochlen=L, grace=G)
    p2, s2 = PV.rollover_problems('e10', erec2, rm2, L, G)
    n0, n1 = PV.epoch_neutrality(pre, E, [O]), PV.epoch_neutrality(post, E, [O])
    det = {'P0_before': erec['P0'], 'P0_after': erec2['P0'], 'rm': {k: rm[k] for k in ('L_act', 'L_cf', 'L_storage', 'required')},
           'problems_before': p1, 'problems_after': p2, 'owed_before': n0['shortfall_atomic'], 'owed_after': n1['shortfall_atomic'],
           'pot0': [PV.epoch_pot0(pre, E), PV.epoch_pot0(post, E), PV.epoch_pot0(dict(post, **{f'P0_{E}': 99000}), E)]}
    ok = (erec['P0'] == erec2['P0'] == 100000 and rm['L_act'] == rm['L_cf'] == rm['L_storage'] == 100000 and
          rm['required'] is False and rm2['L_act'] == 100000 and not p1 and not p2 and s1 == s2 == 0 and
          n0['P0'] == n1['P0'] == 100000 and n0['shortfall_atomic'] == n1['shortfall_atomic'] and
          det['pot0'] == [100000, 100000, 99000])
    return ok, det


def sv_f2(claims=True):
    sv = {'ver': 4, 'epochlen': L, 'grace': G, 'cap': 30, 'M': 8, 'beta': 20, 'K': 8, f'P0_{E}': 100300, f'TW{E}': 2500,
          f'P{E}': 12036, 's_' + O: 0, f'mw{E}_{X}': 2006, f'mp{E}_{X}': 0}
    for t, W, w, c in ((O, 1000, 5, 30090), (X, 700, 7, 28084), (Y, 800, 8, 30090)):
        sv['tag_' + t] = 'r'
        sv[f'W{E}_{t}'], sv[f'w{E}_{t}'] = W, w
        if claims:
            sv[f'c{E}_{t}'] = c
    if not claims:
        sv.pop(f'P0_{E}')
        sv[f'P{E}'] = 100300
    return sv


def kat_d2(root):
    PV, GC = mod(root, 'pv4'), mod(root, 'close')
    due = (E + 5) * L + G + 8
    sv = sv_f2()
    h_close, h_late = (E + 5) * L + G - 50, due
    od = GC.open_duties(sv, {O: 'm1'}, h_close, [])
    od_late = GC.open_duties(sv, {O: 'm1'}, h_late, [])
    rme_close, rme_late = PV.rollover_makewhole_epochs(sv, [O], h_close, 8), PV.rollover_makewhole_epochs(sv, [O], h_late, 8)
    # before any Claim: our tag unclaimed, its term positive -> the bound lists it
    pre = PV.rollover_pending(sv_f2(False), [O], (E + 1) * L + G + 5, 8)
    # proof window open, nothing funded yet (P<e> 0): listed although the amount is 0 now
    sv_open = sv_f2(False)
    sv_open[f'P{E}'] = 0
    po = PV.rollover_pending(sv_open, [O], (E + 1) * L + 10, 8)
    # no boost of ours (w * 100 == W): never listed
    sv_nb = dict(sv, **{f'W{E}_{O}': 500, f'TW{E}': 2000})
    nb = PV.rollover_pending(sv_nb, [O], h_close, 8)
    nb_open = PV.rollover_pending(dict(sv_open, **{f'W{E}_{O}': 500, f'TW{E}': 2000}), [O], (E + 1) * L + 10, 8)
    # claim window closed, not yet MW_FINAL_DEPTH deep: pending (rollover_makewhole_epochs at depth 8 does not list it)
    mid = due - 4
    pm, rm_mid = PV.rollover_pending(sv, [O], mid, 8), PV.rollover_makewhole_epochs(sv, [O], mid, 8)
    v3 = GC.open_duties(dict(sv, ver=3), {O: 'm1'}, h_close, [])
    det = {'mid': [pm, rm_mid], 'no_boost_open': nb_open, 'open_duties_close': od, 'open_duties_late': od_late, 'rme': [rme_close, rme_late], 'pre_claim': pre,
           'proof_open': po, 'no_boost': nb, 'v3': v3}
    ok = (od.get('rollover_pending') == [{'epoch': E, 'due_height': due}] and 'rollover_pending' not in od_late and
          rme_close == [] and rme_late == [E] and
          len(pre) == 1 and pre[0]['amount_max'] > 0 and pre[0]['amount_now'] == 0 and pre[0]['due_height'] == due and
          len(po) == 1 and po[0]['proof_window_open'] is True and po[0]['amount_max'] == 0 and
          nb == [] and nb_open == [] and v3 == {} and
          GC.open_duties(dict(sv_open, **{f'W{E}_{O}': 500, f'TW{E}': 2000}), {O: 'm1'}, (E + 1) * L + 10, []) == {} and [x['epoch'] for x in pm] == [E] and rm_mid == [])
    return ok, det


def kat_d3(root):
    PV = mod(root, 'pv4')
    W, w = {O: 1000, X: 700, Y: 800}, {O: 5, X: 7, Y: 8}
    s = E + 6
    a = PV.rollover_overfill(PV.rollover_neutrality(W, w, [O], 100303, [O, X, Y]), s)
    b = PV.rollover_overfill(PV.rollover_neutrality(W, w, [O], 100300, [O, X, Y]), s)
    late = PV.rollover_overfill(PV.rollover_neutrality(W, w, [O], 100300, [O, X, Y]), s, s + 1)   # R34h-A1-F3 late Fund
    rng = random.Random(34)
    bad, bit, mx = [], 0, 0
    for _ in range(4000):
        wo, wx, wy = rng.randint(1, 40), rng.randint(1, 40), rng.randint(1, 40)
        Wd = {O: wo * rng.choice((200, 300, 400)), X: 100 * wx, Y: 100 * wy}
        wd = {O: wo, X: wx, Y: wy}
        P0 = rng.randint(1000, 3000000)
        cl = [t for t in (O, X, Y) if rng.random() < 0.8]
        r = PV.rollover_neutrality(Wd, wd, [O], P0, cl)
        if r['D'] <= 0:
            continue
        o = PV.rollover_overfill(r, s)
        gaps = PV.rollover_pot_gaps(r)
        got = [o['net'] // 8 + (o['net'] % 8 if i == 0 else 0) for i in range(8)]
        x = r['L_act'] % 8 - r['L_cf'] % 8
        want = {s: x} if x > 0 else {}
        if any(got[i] < gaps[i] for i in range(8)) or o['excess'] != want or any(v > 4 for v in o['allowance_rise_max'].values()) \
                or o['extra_pfee_max'] > 1:
            bad.append({'P0': P0, 'W': list(Wd.values()), 'excess': o['excess'], 'want': want})
        bit += bool(want)
        mx = max(mx, o['excess_total'])
    det = {'late': late, 'p100303': a, 'p100300': b, 'random_bad': bad[:3], 'random_remainder_cases': bit, 'max_excess': mx}
    ok = (a['excess'] == {s: 7} and a['allowance_rise_max'] == {s: 4} and a['extra_pfee_max'] == 1 and a['net'] == 3016 and
          b['excess'] == {} and b['extra_pfee_max'] == 0 and not bad and bit > 100 and mx <= 7 and
          late['excess'] == {s + 8: 376} and late['allowance_rise_max'] == {s + 8: 188} and late['extra_pfee_max'] == 1)
    return ok, det


KATS = [('D1', kat_d1), ('D2', kat_d2), ('D3', kat_d3)]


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
    ('pv4', "    if f'Fo{e}' in sv:\n        return iv(sv.get(f'Fo{e}'))\n", "",
     'D1: a rolled claim-less epoch reads P<e> 0 (R34h-A3-F1)'),
    ('pv4', "    r = rollover_neutrality(W, w, our_tags, epoch_pot0(sv, e), claimed,\n",
     "    r = rollover_neutrality(W, w, our_tags, iv(sv.get(f'P0_{e}', sv.get(f'P{e}'))), claimed,\n",
     'D1: the rollover part keeps the old P0 rule (record orders disagree)'),
    ('close', "    if pend:\n        out['rollover_pending']", "    if False:\n        out['rollover_pending']",
     'D2: close exits 0 while a rollover make-whole falls due later (R34h-A3-F2)'),
    ('pv4', "        if due <= iv(height):\n            continue\n        r = epoch_rollover_neutrality(sv, e, our_tags)\n",
     "        if due - iv(depth) <= iv(height):\n            continue\n        r = epoch_rollover_neutrality(sv, e, our_tags)\n",
     'D2: pending ignores the reorg depth (a gap of 8 blocks where neither list names the epoch)'),
    ('pv4', "            if one['D'] - r0['D'] > 0:\n                cl.add(t)\n", "            pass\n",
     'D2: pending sees only the claims so far (nothing listed before the first Claim)'),
    ('pv4', "        pw = (e + 1) * L + g > iv(height)\n", "        pw = False\n",
     'D2: an epoch whose proof window is open (pot not funded yet) is not listed'),
    ('pv4', "        if iv(r.get('operator_boost_weight')) <= 0:\n            continue\n        W, w = epoch_credits(sv, e)\n",
     "        W, w = epoch_credits(sv, e)\n", 'D2: an epoch without our boost is listed (close never exits 0)'),
    ('pv4', "        x = got - gaps.get(f + i, 0)\n", "        x = got - gaps.get(s + i, 0)\n",
     'D3: a late Fund\'s overflow pot past s + M - 1 is measured against a gap it never had (bound understated)'),
    ('pv4', "    rise = {p: -(-x * iv(pcap) // 100) for p, x in exc.items()}\n",
     "    rise = {p: x * iv(pcap) // 100 for p, x in exc.items()}\n", 'D3: the allowance rise rounded down (bound not an upper bound)'),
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
    print(f'r34h-A3 pool rollover make-whole KATs: {sum(ok for _, ok, _, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    shutil.rmtree(TMP, ignore_errors=True)
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
