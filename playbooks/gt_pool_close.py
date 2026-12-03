#!/usr/bin/env python3
"""gt_pool_close.py — R34 "close the v2 pool": return every matured stake and roll every expired pot of the R33 gt_pool
v2 contract (frozen source gametheory/contracts/r33/gt_pool.bas), WITHOUT any LLM (python3 -I, stdlib only, JSONL events).

The windows are the contract's own (r33/gt_pool.bas), L = epochlen (400), g = grace (100), lockh (2000):
  Unlock()     the stake owner only (tag_<t> == SIGNER()), s_<t> > 0, no deposit, BLOCK_HEIGHT() >= since_<t> + lockh
  Rollover(e)  anyone, no deposit, BLOCK_HEIGHT() >= (e + 5)·L + g, P<e> > 0, P<cur> + P<e> <= 10^13 (cur = the epoch
               of the block that executes the call); it MOVES P<e> into P<cur>, it pays nobody
  (Claim(e) is open in [(e + 1)·L + g, (e + 5)·L + g): this playbook never claims.)
Every call is pre-checked against freshly read storage before it is sent (a reverted call still pays its fee): the
windows above with one block of margin (the tip height must already be at the bound, so the block that includes the tx
is past it), the owner key, a nonzero amount, the 10^13 cap for the tip's epoch and the next one, and then the node's
own DERO.GetGasEstimate as the signer (an r34 node refuses an estimate that reverts). After each call the playbook waits
for inclusion, re-reads storage and confirms the effect (Unlock: s_<t> = 0 and the contract balance fell by the stake;
Rollover: P<e> = 0 and the pot of the executing block's epoch rose by the amount), and checks the decomposition
balance = stakes + unclaimed pots + burned (harness/gametheory/gt_status.pool_state, every tag of the storage) before
and after. The plan is recomputed from storage before every call.

Wallets, RPC, ban guard and records are the other playbooks' (playbooks/gtlib.py, gt_cycle.Cycle: serve, call, vars).

  sim pre-flight (the private chain: playbooks/gt_playbook.py chain + wallets, then stop its wallet serves):
    python3 -I playbooks/gt_pool_close.py --network sim --run-id R --wallets m1,m2,m3 --sim-setup --lock m2=100000
    python3 -I playbooks/gt_pool_close.py --network sim --run-id R --wallets m1,m2,m3 --wait-height H
  mainnet plan (read-only: GetInfo + GetSC on 127.0.0.1:10102; no wallet is opened, nothing is sent):
    python3 -I playbooks/gt_pool_close.py --network mainnet --dry-run
  mainnet (USER action; the gt wallets m1..m5 only):
    python3 -I playbooks/gt_pool_close.py --network mainnet --mainnet-confirm --wallets m1,m2,m3,m4,m5

The pool SCID: --scid, else the run state (sim), else the newest harness/runtime/gt_pool_mainnet_*.json record (mainnet);
the on-chain code must equal the frozen v2 source, the v3 source (gametheory/contracts/gt_pool.bas = r34/gt_pool_v3.bas)
or the v4 source (r34/gt_pool_v4.bas); the version decides the windows.

R34 WS5 v3 -> v4 migration (D-GT-53): v3 is closed the same way, with its own rules: Unlock from since + lockh (every
matured stake back to its owner), Rollover(e) spreads P<e> over the M = 8 epochs from e + 6 (or from the next epoch when
called later) INSIDE v3; no entrypoint moves a v3 pot to another contract (no owner path, by design), so a rolled v3
pot is earned only by v3 members who keep proving those epochs. The record's `migration` section lists the returned
stakes, the v3 pots that stay in v3 (by epoch) and the v4 steps that follow: Register on v4, then Lock(T) on v4 with
the returned principal only when the R4 operator-neutral gate (harness/gametheory/pool_v4.r4_gate) is ok; sponsor
Funds go to v4 only. v4 Unlock opens at ul_<t> (the committed tier end), never at since + lockh. Record: harness/runtime/gt_pool_close_<network>_<ts>.json through
gtlib.write_record (12-hex SCID / txid prefixes, 8-hex tag prefixes, no address).
Exit 0 ok (or nothing to do) · 3 an effect or the decomposition did not check, or a make-whole (direct, or the
rollover make-whole of R34h-A1-F4: pass --cycle-run) is still owed or may still fall due (R34h-A3-F2 rollover_pending,
R34i-A1-F1 boost_unproven: an unproven boosted block of ours in an open proof window) · 5 mainnet without --mainnet-confirm ·
6 banned address · 7 refused (wallet set, SCID or code) · 1 error.
"""
import argparse, base64, datetime, json, re, sys, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gtlib  # noqa: E402
import gtjournal  # noqa: E402
import gt_cycle  # noqa: E402
from gtlib import arg_u, banguard  # noqa: E402
import gt_status  # noqa: E402  (harness/gametheory is on sys.path through gtlib)

ROOT = gtlib.ROOT
V2_SRC = ROOT / 'gametheory/contracts/r33/gt_pool.bas'
SRC_BY_VERSION = {2: V2_SRC, 3: ROOT / 'gametheory/contracts/r34/gt_pool_v3.bas', 4: ROOT / 'gametheory/contracts/r34/gt_pool_v4.bas',
                  5: ROOT / 'gametheory/contracts/r36/gt_pool_v5.bas'}   # R36 GT-B141: keeper / retire on v5 too
M_SPREAD = 8                    # v3/v4 spread(): an inflow or a rollover is split over M epochs
MAINNET_WALLETS = ('m1', 'm2', 'm3', 'm4', 'm5')
MARGIN = 1                      # blocks: the tip itself must be at the bound (the including block is past it)
POT_CAP = 10000000000000        # Rollover line 65 / Fund line 30


def iv(v, d=0):
    try:
        return int(v)
    except (TypeError, ValueError):
        return d


def version(sv):
    """the pool version from storage (v2 has no "ver"). Pure."""
    return iv(sv.get('ver'), 2) or 2


def params(sv):
    """(L, grace, lockh) from the storage; raises when one is missing (never a default: a wrong window is a lost fee).
    v4 has no lockh (its unlock height is ul_<t>): lockh is returned as 0 and never used for a v4 window."""
    out = []
    for k in ('epochlen', 'grace') + (('lockh',) if version(sv) < 4 else ()):
        if k not in sv:
            raise ValueError(f'pool storage has no {k}')
        out.append(int(sv[k]))
    if out[0] <= 0:
        raise ValueError('epochlen must be > 0')
    if len(out) == 2:
        out.append(0)
    return tuple(out)


def member_tags(sv):
    """every registered tag (tag_<t> keys). Pure."""
    return sorted(k[4:] for k in sv if k.startswith('tag_'))


def stakes(sv):
    """{tag: (stake, since)} for every s_<t> key. Pure."""
    return {k[2:]: (iv(sv[k]), iv(sv.get('since_' + k[2:]))) for k in sv if k.startswith('s_')}


def pots(sv):
    """{e: P<e>} for every P<digits> key, zeros included (P0_<e> is the claim snapshot, not a pot). Pure."""
    return {int(k[1:]): iv(sv[k]) for k in sv if k[:1] == 'P' and k[1:].isdigit()}


def unlock_from(sv, t):
    """the first height whose block may execute Unlock for tag t (Unlock line 90: BLOCK_HEIGHT() < since + lockh fails;
    v4: BLOCK_HEIGHT() < ul_<t> fails)."""
    if version(sv) >= 4:
        return iv(sv.get('ul_' + t))
    _, _, lockh = params(sv)
    since = stakes(sv).get(t, (0, 0))[1]
    return since + lockh


def rollover_from(sv, e):
    """the first height whose block may execute Rollover(e) (Rollover line 40)."""
    L, grace, _ = params(sv)
    return (e + 5) * L + grace


def is_open(height, bound):
    """True when a tx sent at tip `height` executes at or past `bound` with MARGIN blocks to spare. Pure."""
    return height >= bound + MARGIN - 1


def _pool_v4():
    import importlib.util as _iu
    sp = _iu.spec_from_file_location('pool_v4', ROOT / 'harness/gametheory/pool_v4.py')
    PV = _iu.module_from_spec(sp)
    sp.loader.exec_module(PV)
    return PV


def _pool_cycle():
    """R34h-A1-F4: playbooks/gt_pool_cycle.py (the shared rollover make-whole: rollover_fund, rollover_height_of),
    loaded by path from this file's directory"""
    import importlib.util as _iu
    sp = _iu.spec_from_file_location('gt_pool_cycle_for_close', Path(__file__).resolve().parent / 'gt_pool_cycle.py')
    GP = _iu.module_from_spec(sp)
    sp.loader.exec_module(GP)
    return GP


def precheck_unlock(sv, height, t, key_hex, mined=None):
    """None when Unlock by the wallet with compressed key key_hex cannot revert, else the reason. mined (v4, R34e-A4) =
    the heights in pool_v4.l8_window whose header names tag t (anchored or not), read before the Unlock is sent; None =
    no scan, l8_pending falls back to every anchored / tipped height (R34g-A2-F3). Pure."""
    if 'tag_' + t not in sv:
        return 'tag not registered'
    if str(sv['tag_' + t]).lower() != str(key_hex).lower():
        return 'the wallet is not the stake owner (tag_ key differs)'
    s, _ = stakes(sv).get(t, (0, 0))
    if s <= 0:
        return 'no stake'
    b = unlock_from(sv, t)
    if not is_open(height, b):
        return f'locked until height {b}'
    if version(sv) >= 4:      # R34c AP1-01 / L8: a second lock-change block would cost the pending blocks their boost
        pend = _pool_v4().l8_pending(sv, t, height, mined)
        if pend:
            return f'prove heights {pend[:5]} first (gt_pool v4 L8)'
    return None


def rollover_targets(sv, bh, e):
    """{epoch: atomic} Rollover(e) adds when its block is at height bh: v2 the whole pot into the block's epoch; v3
    spread(s, left) over M epochs from s = e + 6, or from the next epoch once epoch e + 6 started (Rollover 70-77); v4
    (R34 GT-B47 RA1-03) from e + 6 for every call before (e + 7) L + grace, else from the next epoch (Rollover 70-77,
    gt_pool_v4.bas). Pure."""
    L, G, _ = params(sv)
    left = pots(sv).get(e, 0)
    if version(sv) < 3:
        return {bh // L: left}
    if version(sv) >= 4:
        s0 = e + 6 if bh < (e + 7) * L + G else bh // L + 1
    else:
        s0 = e + 6 if bh < (e + 6) * L else bh // L + 1
    part = left // M_SPREAD
    out = {}
    for i in range(M_SPREAD):
        a = part + (left % M_SPREAD if i == 0 else 0)
        if a:
            out[s0 + i] = a
    return out


def precheck_rollover(sv, height, e, extra=None):
    """None when Rollover(e) cannot revert, else the reason. extra = {epoch: atomic} already planned into a pot. Pure."""
    L, _, _ = params(sv)
    left = pots(sv).get(e, 0)
    if left == 0:
        return 'P<e> is 0 (nothing to roll; the call would revert)'
    b = rollover_from(sv, e)
    if not is_open(height, b):
        return f'rollover opens at height {b}'
    ps = pots(sv)
    if version(sv) >= 3:                 # every spread target of every block the tx may land in stays under the cap
        for bh in (height + 1, height + 1 + MARGIN):
            for x, a in rollover_targets(sv, bh, e).items():
                if x <= e:
                    return 'a spread target is not after the epoch'
                if ps.get(x, 0) + (extra or {}).get(x, 0) + a > POT_CAP:
                    return f'P{x} + part of P{e} > {POT_CAP}'
        return None
    for cur in sorted({height // L, (height + 1) // L, (height + 1 + MARGIN) // L}):
        if cur == e:
            return 'the target epoch is the epoch itself'
        if ps.get(cur, 0) + (extra or {}).get(cur, 0) + left > POT_CAP:
            return f'P{cur} + P{e} > {POT_CAP}'
    return None


def plan(sv, height, owners, keys=None, roller=None):
    """the calls the windows allow now, from storage alone. owners = {tag: wallet name} of OUR wallets, keys = {tag:
    compressed key hex} (None: a plan without wallets uses the stored key, i.e. checks every rule but the owner),
    roller = the wallet that sends Rollover. -> {'calls': [...], 'skipped': [...]}. Pure."""
    L, _, _ = params(sv)
    calls, skipped = [], []
    for t, (s, since) in sorted(stakes(sv).items()):
        if s <= 0:
            continue
        who = owners.get(t)
        b = unlock_from(sv, t)
        if who is None:
            skipped.append({'entry': 'Unlock', 'tag': t[:8], 'amount': s, 'opens_at': b, 'reason': 'not one of our wallets'})
            continue
        why = precheck_unlock(sv, height, t, (keys or {}).get(t, sv.get('tag_' + t)))
        if why:
            skipped.append({'entry': 'Unlock', 'tag': t[:8], 'who': who, 'amount': s, 'opens_at': b, 'reason': why})
        else:
            calls.append({'entry': 'Unlock', 'tag': t, 'who': who, 'amount': s, 'opens_at': b})
    extra = {}
    for e, left in sorted(pots(sv).items()):
        if left == 0:
            continue
        b = rollover_from(sv, e)
        why = precheck_rollover(sv, height, e, extra) or (None if roller else 'no member wallet to send it')
        if why:
            skipped.append({'entry': 'Rollover', 'epoch': e, 'amount': left, 'opens_at': b, 'reason': why})
            continue
        cur = (height + 1) // L
        for x, a in (rollover_targets(sv, height + 1, e) if version(sv) >= 3 else {cur: left}).items():
            extra[x] = extra.get(x, 0) + a
        calls.append({'entry': 'Rollover', 'epoch': e, 'who': roller, 'amount': left, 'opens_at': b, 'into_epoch_at_least': cur})
    return {'calls': calls, 'skipped': skipped}


def claim_amount(sv, e, t):
    """R36 GT-B141 keeper: what Claim(e) pays tag t now (gt_pool v4 Claim 110-175; v5 caps at max(cap, 100 // nc<e>)):
    P = P0_<e> once snapshotted, else P<e>; amt = min(P * W<e>_<t> // TW<e>, P * cap // 100). None when t has no
    credit in e or already claimed. Pure."""
    k = f'{e}_{t}'
    if f'W{k}' not in sv or f'c{k}' in sv or not iv(sv.get(f'TW{e}')):
        return None
    P = iv(sv.get(f'P0_{e}')) if f'P0_{e}' in sv else iv(sv.get(f'P{e}'))
    cap = iv(sv.get('cap'), 30)
    if version(sv) >= 5 and iv(sv.get(f'nc{e}')) > 0:
        cap = max(cap, 100 // iv(sv.get(f'nc{e}')))
    return min(P * iv(sv[f'W{k}']) // iv(sv[f'TW{e}']), P * cap // 100)


def claim_plan(sv, height, owners):
    """R36 GT-B141 keeper: the Claims our wallets can make now: every epoch e whose claim window [(e + 1) L + g,
    (e + 5) L + g) holds the executing block (MARGIN), every tag of ours credited in e and not yet claimed, with a
    positive amount (a 0 claim only stores c<e>_<t> and burns a fee). owners {tag: wallet}. Pure."""
    L, g, _ = params(sv)
    out = []
    eps = sorted({int(k[2:].split('_', 1)[0]) for k in sv if k.startswith('TW') and k[2:].isdigit()} |
                 {int(k[1:].split('_', 1)[0]) for k in sv if k[:1] == 'W' and '_' in k and k[1:].split('_', 1)[0].isdigit()})
    for e in eps:
        lo, hi = (e + 1) * L + g, (e + 5) * L + g
        if not (is_open(height, lo) and height + 1 + MARGIN < hi):
            continue
        for t, who in sorted(owners.items()):
            amt = claim_amount(sv, e, t)
            if amt:
                out.append({'entry': 'Claim', 'epoch': e, 'tag': t, 'who': who, 'amount': amt, 'opens_at': lo})
    return out


def keeper_calls(p, claims, mode):
    """R36 GT-B141: the calls of one pass by mode: 'close' (Unlock + Rollover, the R34 close), 'keeper' (Claim +
    Rollover: no Unlock, a running generation keeps its stakes), 'retire' (Claim + Unlock + Rollover: the retirement
    of a generation before the next install). Claims first (a Rollover after the window would move a claimable pot's
    unclaimed part only). Pure."""
    calls = [c for c in p['calls'] if not (mode == 'keeper' and c['entry'] == 'Unlock')]
    return (list(claims) if mode in ('keeper', 'retire') else []) + calls


def keeper_fails_on_duty(mode):
    """R36 GT-B141: an open make-whole duty fails close and retire (the R34 rule), not a keeper pass. Pure."""
    return mode != 'keeper'


def retirement(sv, height, owners, duties):
    """R36 GT-B141 the retirement verdict of a generation: install_ok only when none of our stakes is left, no
    make-whole duty is open and no claim of ours is still possible (claim_plan empty); the pots left are STRANDED for
    us (L16: no exit without credited work), listed by epoch. Pure."""
    left_st = {t[:8]: s for t, (s, _) in stakes(sv).items() if s and t in owners}
    open_claims = claim_plan(sv, height, owners)
    pl = {str(e): v for e, v in sorted(pots(sv).items()) if v}
    return {'stakes_left': left_st, 'claims_open': len(open_claims), 'duties_open': bool(duties),
            'pots_left_stranded': pl, 'stranded_atomic': sum(pl.values()),
            'install_ok': not left_st and not open_claims and not duties}


def migration(sv, height, owners, done_unlocks=()):
    """R34 WS5: the v3 -> v4 migration state from v3 storage. Pure. Stakes: returned (Unlock done or none left), still
    locked (with their opening height); pots: every P<e> > 0 stays in v3 (no entrypoint moves a pot to another
    contract); the v4 steps that follow."""
    if version(sv) != 3:
        return None
    st = {t: s for t, (s, _) in stakes(sv).items() if s > 0}
    ours = {t: owners[t] for t in st if t in owners}
    return {'from_version': 3, 'to_version': 4,
            'stakes_still_locked': [{'tag': t[:8], 'who': owners.get(t), 'amount': s, 'opens_at': unlock_from(sv, t)} for t, s in sorted(st.items())],
            'stakes_returned': [{'tag': c['tag'][:8], 'who': c.get('who'), 'amount': c.get('amount')} for c in done_unlocks],
            'v3_pots_stay_in_v3': {str(e): v for e, v in sorted(pots(sv).items()) if v},
            'complete': not ours,
            'v4_steps': ['Register on v4 (the entry fee; a new SCID, installed by gt_pool_cycle --pool-version 4)',
                         'Lock(T) on v4 with the returned principal only when pool_v4.r4_gate is ok (operator-neutral, label ours)',
                         'sponsor Fund to v4 only; v3 pots are earned by v3 members proving their target epochs or stay as v3 pots'],
            'note': 'no v3 entrypoint moves DERO to another contract: a v3 pot cannot migrate; a v3 stake migrates only through its owner (Unlock, then Lock on v4)'}


def decomposition(sv, balance, height):
    """gt_status.pool_state over EVERY tag of the storage (a member outside our wallets still holds a stake)."""
    tm = {f'tag:{t[:8]}': t for t in member_tags(sv)}
    p = gt_status.pool_state(sv, balance, height, tm)
    return {'balance': balance, **p['decomposition'], 'ok': p['decomposition_ok']}


def mainnet_wallets_ok(names):
    """mainnet runs only for the gt wallets m1..m5 (never another wallet). Pure."""
    return bool(names) and all(n in MAINNET_WALLETS for n in names) and len(set(names)) == len(names)


def needs_confirm(network, dry_run):
    """a mainnet run sends real transactions only behind --mainnet-confirm; a --dry-run never needs it. Pure."""
    return network == 'mainnet' and not dry_run


def record_problems(rec):
    """a record must hold no full 64-hex id, no address and no local path. Pure."""
    blob = json.dumps(rec)
    bad = []
    if re.search(r'(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])', blob):
        bad.append('a full 64-hex id')
    if re.search(r'\bde[rt]o1[0-9a-z]{50,}', blob):
        bad.append('an address')
    if '/Users/' in blob or '/private/' in blob:
        bad.append('a local path')
    if banguard.scan_text(blob):
        bad.append('a banned address')
    return bad


def open_duties(sv, owners, height, rollover_due, mined=None):
    """R2-C / R34h-A1-F4: what a close run leaves owed: the direct make-whole deposits storage shows still owed
    (pool_v4.makewhole_due) and the rollover make-whole epochs Close.rollover_makewhole_pass left due. R34h-A3-F2:
    also every boosted epoch whose rollover make-whole falls due only later (pool_v4.rollover_pending at
    gt_cycle.REORG_DEPTH, the MW_FINAL_DEPTH of gt_pool_cycle: its claim window is not final yet), each with the
    height it falls due at: run gt_pool_close (or gt_pool_cycle) again at or after that height. {} when nothing is
    owed (main exits 3 otherwise). R34i-A1-F1: also every epoch whose proof window is still open (at
    gt_cycle.REORG_DEPTH) holding an UNPROVEN block of ours that a later proof would credit with a boost
    (pool_v4.boost_unproven: after Unlock the snapshot keeps the locked state for every block before ul_, and anyone
    may prove it): 'boost_unproven' [{epoch, due_height}]. mined = {tag: heights whose blocks carry our tag}
    (Close.boost_scan); a tag not scanned counts every boosted height. Pure."""
    if version(sv) < 4:
        return {}
    out = {}
    PV = _pool_v4()
    d = PV.makewhole_due(sv, list(owners), height)
    if d:
        out['due'] = len(d)
    if rollover_due:
        out['rollover_due'] = [x['epoch'] for x in rollover_due]
    pend = PV.rollover_pending(sv, list(owners), height, gt_cycle.REORG_DEPTH)
    if pend:
        out['rollover_pending'] = [{'epoch': x['epoch'], 'due_height': x['due_height']} for x in pend]
    bu = PV.boost_unproven(sv, list(owners), height, gt_cycle.REORG_DEPTH, mined)
    if bu:
        out['boost_unproven'] = [{'epoch': x['epoch'], 'due_height': x['due_height']} for x in bu]
    return out


def short(c):
    return {k: (v[:8] if k == 'tag' else v) for k, v in c.items()}


# ---------------------------------------------------------------- chain-facing part
def mainnet_pool_record():
    recs = gtlib.runtime_records('gt_pool_mainnet_2*.json')
    if not recs:
        raise SystemExit('no harness/runtime/gt_pool_mainnet_*.json record: pass --scid')
    # R34g-P3-F4: the record holds a 12-hex SCID prefix and tag labels; the full values resolve from the private run
    # states (pool_ids.resolve); an unresolved value stays the label, and a SCID label is refused below
    pr = gtlib.load_pool_ids().resolve(json.loads(recs[-1].read_text()), 'mainnet', records=[json.loads(f.read_text()) for f in recs])
    if 'scids.pool' in pr['_unresolved']:
        raise SystemExit('the pool SCID of the newest pool record is not in the private run states: pass --scid')
    return pr


def code_version(code):
    """2, 3 or 4 when the code is exactly one of the known pool sources, else None. r34 GT-B9: byte for byte (was
    strip()-equal; every live pool reads back exactly, 2026-11-20). Pure."""
    for v, f in SRC_BY_VERSION.items():
        if isinstance(code, str) and code == f.read_text():
            return v
    return None


def check_code(daemon, scid):
    r = gtlib.rpc_call(daemon, 'DERO.GetSC', {'scid': scid, 'code': True, 'variables': False})
    v = code_version(r.get('code'))
    if v is None:
        raise SystemExit(f'pool {scid[:12]}: on-chain code is not a known gt_pool source (r33/gt_pool.bas, r34/gt_pool_v3.bas, r34/gt_pool_v4.bas): refused')
    return v


def read_pool(daemon, scid):
    r = gtlib.rpc_call(daemon, 'DERO.GetSC', {'scid': scid, 'variables': True, 'code': False})
    return r.get('stringkeys') or {}, int(r.get('balance', 0))


def dry_run(a):
    """the plan from storage, read-only: no wallet, no Run directory, no record, nothing sent."""
    net = gtlib.NETWORKS[a.network]
    tags = {}
    if a.network == 'mainnet':
        pr = mainnet_pool_record()
        scid = a.scid or pr['scids']['pool']
        tags = {w: t for w, t in pr['tags'].items() if w in MAINNET_WALLETS}
    else:
        st = gtlib.GT_HOME / 'runs' / a.run_id / 'state.json'
        s = json.loads(st.read_text()) if st.exists() else {}
        scid = a.scid or (s.get('scids') or {}).get('pool')
        tags = s.get('pool_close_tags') or {}
        if not scid:
            raise SystemExit('sim dry-run: no pool SCID (pass --scid or --run-id of a --sim-setup run)')
    check_code(net['daemon'], scid)
    h = int(gtlib.rpc_call(net['daemon'], 'DERO.GetInfo')['height'])
    sv, bal = read_pool(net['daemon'], scid)
    names = [n for n in a.wallets.split(',') if n in tags]
    owners = {tags[n]: n for n in names}
    roller = next((n for n in names if 'tag_' + tags[n] in sv), None)
    p = plan(sv, h, owners, roller=roller)
    out = {'network': a.network, 'dry_run': True, 'migration': migration(sv, h, owners), 'height': h, 'scid_prefix': scid[:12], 'pool_version': iv(sv.get('ver'), 2),
           'params': dict(zip(('epochlen', 'grace', 'lockh'), params(sv))),
           'decomposition': decomposition(sv, bal, h),
           'mode': getattr(a, 'mode', 'close') or 'close',
           'would_send': [short(c) for c in keeper_calls(p, claim_plan(sv, h, owners), getattr(a, 'mode', 'close') or 'close')],
           'refused_now': p['skipped'],
           'makewhole_due': [{**d, 'x': d['x'][:8], 'payer_tag': (d['payer_tag'] or '')[:8]} for d in _pool_v4().makewhole_due(sv, list(owners), h)]
                            if version(sv) >= 4 else [],
           'rollover_makewhole_epochs': _pool_v4().rollover_makewhole_epochs(sv, list(owners), h) if version(sv) >= 4 else [],
           'rollover_pending': _pool_v4().rollover_pending(sv, list(owners), h, gt_cycle.REORG_DEPTH) if version(sv) >= 4 else [],
           'boost_unproven': [{**x, 'tag': x['tag'][:8]} for x in _pool_v4().boost_unproven(sv, list(owners), h, gt_cycle.REORG_DEPTH)]
                             if version(sv) >= 4 else [],
           'retirement': retirement(sv, h, owners, None) if (getattr(a, 'mode', 'close') or 'close') == 'retire' else None,
           'note': 'Rollover moves a pot into the current epoch (claimable there, or rolled again after e+5 epochs); '
                   'nothing leaves the contract except Unlock (stake to its owner) and Claim'}
    print(json.dumps(out, indent=1))
    return 0


def r4_lock_allowed(network, sv, our_tags):
    """r34 integration (child rft D-GT-54 R4, gt_coherence OC6): the close playbook's only Lock is the sim set-up's, on a
    fresh pool where every registered tag is ours. Allowed only off mainnet and with 0 registered tags that are not
    ours (pool_v4.external_registered); a mainnet operator Lock goes through gt_pool_cycle's r4 gate instead. Pure."""
    if network == 'mainnet':
        return False
    import importlib.util as _iu
    sp = _iu.spec_from_file_location('pool_v4_close', ROOT / 'harness/gametheory/pool_v4.py')
    PV = _iu.module_from_spec(sp)
    sp.loader.exec_module(PV)
    return not PV.external_registered(sv, our_tags)


class Close(gt_cycle.Cycle):
    def __init__(self, a, scid=None):
        super().__init__(a)
        if scid:
            self.run.state['scids']['pool'] = scid
            self.run.save()
        self.done_calls, self.refused, self.fee_recs = [], [], []

    def sim_miner(self):
        if self.a.network != 'sim':
            return
        m = self.names[0]
        argv = [str(gtlib.miner_exe(self.a.network)), f'--wallet-address={self.addr[m]}', f"--daemon-rpc-address={self.net['getwork']}",
                '--mining-threads=1', '--testnet', '--node-rpc-address=off', f'--cpu-max={self.a.sim_cpu}']
        gtlib.start_proc(self.run, 'close-miner', argv)

    def keys(self):
        return {gtlib.pool_tag(self.addr[n]): gtlib.address_key(self.addr[n]).hex() for n in self.names}

    def owners(self):
        return {gtlib.pool_tag(self.addr[n]): n for n in self.names}

    def tag_blocks(self, sv, t, height):
        """R34e-A4 (L8): v4 only, the heights in pool_v4.l8_window where a block of that height carries a non-final
        miniblock whose Flags field is tag t (R34e R2-F3: what the contract credits, whoever mined it), anchored or not
        (every block of the height, pool_audit.blocks_at_height / tag_in_block, read-only)"""
        if version(sv) < 4:
            return ()
        win = _pool_v4().l8_window(sv, t, height)
        if not win:
            return ()
        import importlib.util as _iu
        sp = _iu.spec_from_file_location('pool_audit', ROOT / 'harness/gametheory/pool_audit.py')
        PA = _iu.module_from_spec(sp)
        sp.loader.exec_module(PA)
        def tag_of(x):
            try:
                return gtlib.pool_tag(x)
            except (ValueError, IndexError):
                return None
        m = int(sv.get('mcount', 10) or 10)
        out = []
        for h in range(win[0], win[1] + 1):     # R34e R2-F3: the Flags the contract credits, in every block of height h
            if any(PA.tag_in_block(b, t, m, h, tag_of) for b in PA.blocks_at_height(lambda m_, p_: self.daemon(m_, p_), h)):
                out.append(h)
        return out

    def boost_scan(self, sv, height):
        """R34i-A1-F1: {tag: heights} of OUR tags among pool_v4.boost_unproven's candidate heights (unproven, boost > 0,
        proof window open at gt_cycle.REORG_DEPTH) whose blocks carry a non-final miniblock of the tag (every block of
        the height, pool_audit.blocks_at_height / tag_in_block, read-only). A height that cannot be read leaves the
        tag out (unscanned: open_duties then counts every boosted height of it). v4 only."""
        if version(sv) < 4:
            return None
        PV = _pool_v4()
        import importlib.util as _iu
        sp = _iu.spec_from_file_location('pool_audit', ROOT / 'harness/gametheory/pool_audit.py')
        PA = _iu.module_from_spec(sp)
        sp.loader.exec_module(PA)
        def tag_of(x):
            try:
                return gtlib.pool_tag(x)
            except (ValueError, IndexError):
                return None
        m = int(sv.get('mcount', 10) or 10)
        out = {}
        for t in self.owners():
            hs = []
            try:
                for x in PV.boost_unproven(sv, [t], height, gt_cycle.REORG_DEPTH):
                    if x['future']:
                        continue
                    for h in range(x['first'], x['last'] + 1):
                        if f'pr{h}' in sv or PV.credit_weight_now(sv, t, h) <= 100:
                            continue
                        every = PA.blocks_at_height(lambda m_, p_: self.daemon(m_, p_), h)    # every block of h
                        if any(PA.tag_in_block(x_, t, m, h, tag_of) for x_ in every):
                            hs.append(h)
            except Exception:  # noqa: BLE001  (unscanned: the conservative list stands)
                continue
            out[t] = hs
        return out

    def sim_setup(self):
        """sim only: install the frozen v2 pool, Register every wallet, Lock --lock stakes, Fund --fund-epochs pots."""
        m = self.names[0]
        sim_v = int(getattr(self.a, 'sim_version', 2) or 2)
        if 'pool' not in self.run.state['scids']:
            code = SRC_BY_VERSION[sim_v].read_text()
            extra = {'sc_rpc': [arg_u('S', self.a.sim_S)]} if sim_v >= 4 else {}
            txid = self.send(m, {'sc': base64.b64encode(code.encode()).decode(), 'ringsize': 2, 'transfers': [], **extra}, 'pool.install')
            self.wait_height(self.height() + 2)
            self.run.state['scids']['pool'] = txid
            self.run.save()
            self.ev('installed', contract=str(SRC_BY_VERSION[sim_v].relative_to(ROOT)), scid_prefix=txid[:12], fee=self.fee_of(m, txid))
        check_code(self.net['daemon'], self.run.state['scids']['pool'])
        self.run.state['pool_close_tags'] = {n: gtlib.pool_tag(self.addr[n]) for n in self.names}
        self.run.save()
        sv, _ = self.vars('pool')
        for n in self.names:
            t = gtlib.pool_tag(self.addr[n])
            if 'tag_' + t not in self.vars('pool')[0] and t not in ('0' * 16, 'f' * 16):
                if sim_v >= 4:      # R34d AUD-P7 (L12): never send a Register the contract would revert
                    bad = _pool_v4().deposit_precheck(self.vars('pool')[0], 'Register', self.height(), 0, x=t, amount=int(sv.get('fee', 1000)))
                    if bad:
                        raise RuntimeError(f'Register pre-check: {bad}')
                self.call(n, 'pool', 'Register', dero=int(sv.get('fee', 1000)))
        for item in [x for x in (self.a.lock or '').split(',') if x]:
            n, amt = item.split('=')
            amt, _, tier = amt.partition(':')
            if iv(self.vars('pool')[0].get('s_' + gtlib.pool_tag(self.addr[n]))) == 0:
                if r4_lock_allowed(self.a.network, self.vars('pool')[0], list(self.owners())):   # r34 integration (R4, OC6)
                    if sim_v >= 4:  # R34d AUD-P7 (L12): never send a Lock the contract would revert
                        bad = _pool_v4().deposit_precheck(self.vars('pool')[0], 'Lock', self.height(), 0, x=gtlib.pool_tag(self.addr[n]),
                                                          amount=int(amt), T=int(tier or 2000))
                        if bad:
                            raise RuntimeError(f'Lock pre-check: {bad}')
                    self.call(n, 'pool', 'Lock', [arg_u('T', int(tier or 2000))] if sim_v >= 4 else [], dero=int(amt))
                else:
                    raise RuntimeError('R4 operator-neutral: no operator Lock in the sim set-up (mainnet, or a tag that '
                                       'is not ours is registered in the pool)')
        e0 = self.height() // int(sv['epochlen'])
        for e in range(e0, e0 + self.a.fund_epochs):
            if sim_v >= 4:      # R34c AP2-04 (L12): never send a Fund the contract would revert
                bad = _pool_v4().deposit_precheck(self.vars('pool')[0], 'Fund', self.height(), e, amount=self.a.sponsor)
                if bad:
                    raise RuntimeError(f'Fund({e}) pre-check: {bad}')
            self.call(m, 'pool', 'Fund', [arg_u('e', e)], dero=self.a.sponsor)
        sv, bal = self.vars('pool')
        h = self.height()
        self.ev('sim_setup_done', height=h, epochs=list(range(e0, e0 + self.a.fund_epochs)),
                decomposition=decomposition(sv, bal, h))

    def estimate_ok(self, who, entry, args):
        scid = self.run.state['scids']['pool']
        p = {'scid': scid, 'ringsize': 2, 'sc_rpc': [gtlib.arg_s('entrypoint', entry), *args], 'transfers': []}
        return self.gas_estimate(who, scid, p)

    def one(self, c, sv, bal, h):
        """send one pre-checked call, wait for it, re-read storage and confirm its effect. Returns the call record."""
        L, _, _ = params(sv)
        if c['entry'] == 'Unlock':
            why = precheck_unlock(sv, h, c['tag'], self.keys()[c['tag']], self.tag_blocks(sv, c['tag'], h))
            args = []
        elif c['entry'] == 'Claim':                 # R36 GT-B141 keeper: re-planned from fresh storage
            amt = claim_amount(sv, c['epoch'], c['tag'])
            why = None if amt and any(x['epoch'] == c['epoch'] and x['tag'] == c['tag'] for x in claim_plan(sv, h, self.owners())) \
                else 'not claimable now (window, credit or already claimed)'
            c = dict(c, amount=amt or 0)
            args = [arg_u('e', c['epoch'])]
        else:
            why = precheck_rollover(sv, h, c['epoch'])
            args = [arg_u('e', c['epoch'])]
        est = None if why else self.estimate_ok(c['who'], c['entry'], args)
        if why or est is None:
            r = {**short(c), 'reason': why or 'the node refused the gas estimate (the call would revert)'}
            self.refused.append(r)
            self.ev('call_refused', **r)
            return None
        before = decomposition(sv, bal, h)
        txid = self.call(c['who'], 'pool', c['entry'], args)
        # R34g-A1-F4: bh_of keeps DERO.GetTransaction's block_height, a TOPOHEIGHT; Rollover's spread start (and the
        # v2 target epoch) follow the contract's BLOCK_HEIGHT (gt_pool_v4.bas Rollover 59-77), so the topoheight is
        # converted to the block's height before ce / rollover_targets, and the record's 'bh' is that height
        bt = int(self.bh_of.get(txid) or 0)
        bh = self.height_of_topo(bt)
        sv2, bal2 = self.vars('pool')
        h2 = self.height()
        after = decomposition(sv2, bal2, h2)
        if c['entry'] == 'Unlock':
            ok = iv(sv2.get('s_' + c['tag']), -1) == 0 and bal - bal2 == c['amount']
            effect = {'stake_after': iv(sv2.get('s_' + c['tag']), -1), 'balance_drop': bal - bal2}
        elif c['entry'] == 'Claim':                 # R36 GT-B141: c<e>_<t> = amt, P<e> and the balance fall by it
            k = f"{c['epoch']}_{c['tag']}"
            ok = (iv(sv2.get('c' + k), -1) == c['amount'] and bal - bal2 == c['amount']
                  and iv(sv2.get('outC')) - iv(sv.get('outC')) == c['amount'])
            effect = {'claimed': iv(sv2.get('c' + k), -1), 'balance_drop': bal - bal2, 'pot_after': iv(sv2.get(f"P{c['epoch']}"), -1)}
        elif version(sv) >= 3:                       # v3/v4: spread over M epochs inside the contract
            ce = bh // L
            tg = rollover_targets(sv, bh, c['epoch'])
            ok = (iv(sv2.get(f"P{c['epoch']}"), -1) == 0 and bal2 == bal and sum(tg.values()) == c['amount']
                  and all(pots(sv2).get(x, 0) - pots(sv).get(x, 0) == a for x, a in tg.items()))
            effect = {'pot_after': iv(sv2.get(f"P{c['epoch']}"), -1), 'into_epochs': sorted(tg), 'spread': {str(x): a for x, a in tg.items()},
                      'into_pots_after': {str(x): pots(sv2).get(x, 0) for x in tg}}
        else:
            ce = bh // L
            ok = iv(sv2.get(f"P{c['epoch']}"), -1) == 0 and pots(sv2).get(ce, 0) - pots(sv).get(ce, 0) == c['amount'] and bal2 == bal
            effect = {'pot_after': iv(sv2.get(f"P{c['epoch']}"), -1), 'into_epoch': ce,
                      'into_pot_before': pots(sv).get(ce, 0), 'into_pot_after': pots(sv2).get(ce, 0)}
        if c['entry'] == 'Rollover' and ok:        # R34h-A1-F4: the height the rollover make-whole Fund targets by
            self.run.state.setdefault('rolled', {})[str(c['epoch'])] = {'h': int(bh), 'approx': False, 'txid': txid}
            self.run.save()
        fr = self.fees[-1]
        rec = {**short(c), 'txid_prefix': txid[:12], 'bh': bh, 'topoheight': bt, 'fee': fr.get('fee'), 'fees_set': fr.get('fees_set'),
               'gas_est': est, 'wallet_balance_delta': fr.get('balance_delta'), 'effect': effect, 'effect_ok': ok,
               'decomposition_before': before, 'decomposition_after': after}
        self.done_calls.append(rec)
        self.fee_recs.append(fr)          # resolve_fees() fills a late fee into this dict
        self.ev('close_call', **{k: v for k, v in rec.items() if not k.startswith('decomposition')})
        if not (ok and after['ok']):
            raise RuntimeError(f"{c['entry']} {c.get('epoch', c.get('tag', '')[:8])}: effect {effect} / decomposition {after}")
        return rec

    def height_of_topo(self, topo):
        """R34g-A1-F4 (as gt_pool_cycle.PoolCycle.height_of_topo, R34f-P3-F3): the block HEIGHT of the block at
        topoheight `topo` (DERO.GetBlockHeaderByTopoHeight, read-only); 0 for no topoheight; raises when the header
        has no height (an effect is never checked against a guessed height)."""
        t = int(topo or 0)
        if t <= 0:
            return 0
        hd = ((self.daemon('DERO.GetBlockHeaderByTopoHeight', {'topoheight': t}) or {}).get('block_header') or {})
        if hd.get('height') is None:
            raise RuntimeError(f'topoheight {t}: no block header height')
        return int(hd['height'])

    def makewhole_pass(self):
        """R34d audit round 2 R2-C (v4): before the stakes go back, the make-whole of EVERY epoch of pool storage whose
        proof window has closed and in which our boosted tags were credited next to an external (pool_v4.makewhole_due:
        owed - mw<e>_<x>, from storage alone, so a relaunch or a gt_pool_cycle deposit is never paid twice). Each deposit
        is pre-checked (deposit_precheck: credited, owed, amount == owed, cap) and its effect confirmed (mw grew by the
        amount). -> [call record]."""
        sv, _ = self.vars('pool')
        if version(sv) < 4:
            return []
        PV = _pool_v4()
        owners = self.owners()
        out = []
        for d in PV.makewhole_due(sv, list(owners), self.height()):
            who = owners.get(d['payer_tag']) if d['payer_tag'] else None
            r = {'entry': 'MakeWhole', 'epoch': d['epoch'], 'tag': d['x'][:8], 'amount': d['amount'], 'owed': d['owed'], 'mw_before': d['mw']}
            bad = PV.deposit_precheck(sv, 'MakeWhole', self.height(), d['epoch'], x=d['x'], amount=d['amount'], owed=d['amount'])
            if who is None or bad:
                r['reason'] = bad[:3] if bad else 'no wallet of ours holds the boosted tag'
                self.refused.append(r)
                self.ev('makewhole_refused', **r)
                continue
            # R35 GT-B138 (TN-02): storage alone cannot see a cycle's deposit still in the pool (owed - mw would pay it
            # twice; the contract has no cap against what is owed): a --cycle-run deposit in flight is waited for
            fly = self.makewhole_in_flight(d['epoch'], d['x'])
            if fly:
                r['reason'] = f'a gt_pool_cycle deposit is in flight ({fly})'
                self.refused.append(r)
                self.ev('makewhole_in_flight', **r)
                continue
            txid = self.scall(('mw', int(d['epoch']), d['x']), who, 'pool', 'MakeWhole', [arg_u('e', d['epoch']), gtlib.arg_s('x', d['x'])],
                              dero=d['amount'])
            sv = self.vars('pool')[0]
            r.update(who=who, txid_prefix=txid[:12], mw_after=iv(sv.get(f"mw{d['epoch']}_{d['x']}")))
            r['effect_ok'] = r['mw_after'] - d['mw'] == d['amount']
            out.append(r)
            self.ev('makewhole_paid', **r)
            if not r['effect_ok']:
                raise RuntimeError(f"MakeWhole({d['epoch']}, {d['x'][:8]}): mw {d['mw']} -> {r['mw_after']}, expected + {d['amount']}")
        return out

    def makewhole_in_flight(self, e, x):
        """R35 GT-B138: the state ('pending' / 'unknown') of a MakeWhole(e, x) deposit a --cycle-run recorded in its
        run state 'makewhole_sent' (txid, else the txids its write-ahead journal holds, read only) that may still
        change the escrow; None when there is none (or no --cycle-run names the cycles)."""
        GP = _pool_cycle()
        key = f'{int(e)}_{x}'
        for run in [r for r in (getattr(getattr(self, 'a', None), 'cycle_run', None) or '').split(',') if r and r != 'none']:
            d = gtlib.GT_HOME / 'runs' / run
            f = d / 'state.json'
            if not f.exists():
                continue
            sent = (json.loads(f.read_text()).get('makewhole_sent') or {}).get(key)
            if not isinstance(sent, dict):
                continue
            jr = gtjournal.TxJournal(d, run, readonly=True) if (d / gtjournal.TXJ_NAME).exists() else False
            st = GP.makewhole_state(self, sent, journal=jr)
            if st in ('pending', 'unknown'):
                return st
        return None

    def cycle_states(self):
        """R34h-A1-F4: the run states of --cycle-run (comma list of the gt_pool_cycle run ids on this pool; 'none' = no
        cycle ever ran on it), read only: a rollover make-whole Fund is a pooled inflow storage cannot attribute, so
        only those run states say whether the cycle already paid one. -> [state] ([] for 'none'), None when the flag
        is missing. Raises RuntimeError for a run state that is missing or names another pool."""
        runs = [x for x in (getattr(self.a, 'cycle_run', None) or '').split(',') if x]
        if not runs:
            return None
        if runs == ['none']:
            return []
        out = []
        for run in runs:
            f = gtlib.GT_HOME / 'runs' / run / 'state.json'
            if not f.exists():
                raise RuntimeError(f'--cycle-run {run}: no run state')
            st = json.loads(f.read_text())
            if (st.get('scids') or {}).get('pool') != self.run.state['scids']['pool']:
                raise RuntimeError(f'--cycle-run {run}: its pool is not this pool')
            out.append(st)
        return out

    def rollover_makewhole_pass(self):
        """R34h-A1-F4 (v4): after the Unlocks and Rollovers, the rollover make-whole of every storage epoch whose claim
        window closed (MW_FINAL_DEPTH deep: an epoch just past it is waited for) with our boost and a shrunk leftover
        (pool_v4.rollover_makewhole_epochs), sent by gt_pool_cycle.rollover_fund (the same rule, target and
        once-only state as the cycle; this run's state 'rollover_mw'), unless a --cycle-run state shows it paid.
        -> (call records, due): due lists every epoch still owed (no --cycle-run, a cycle send unconfirmed, the
        Rollover height unknown, a refused or unconfirmed Fund, an unreachable part); main exits 3 while due is
        non-empty."""
        sv, _ = self.vars('pool')
        if version(sv) < 4:
            return [], []
        GP, PV = _pool_cycle(), _pool_v4()
        owners = self.owners()
        ours = list(owners)
        L, g = int(sv.get('epochlen', 400) or 400), int(sv.get('grace', 100) or 100)
        h = self.height()
        soon = [e for e in PV.rollover_makewhole_epochs(sv, ours, h, 0) if (e + 5) * L + g + GP.MW_FINAL_DEPTH > h]
        if soon:                                  # final only MW_FINAL_DEPTH past the Claim deadline: wait, never skip
            self.wait_height(max((e + 5) * L + g + GP.MW_FINAL_DEPTH for e in soon), timeout=3600)
            sv, h = self.vars('pool')[0], self.height()
        own = self.run.state.setdefault('rollover_mw', {})
        cyc = self.cycle_states()
        out, due = [], []
        for e in PV.rollover_makewhole_epochs(sv, ours, h, GP.MW_FINAL_DEPTH):
            k = str(e)
            theirs = [x for x in ((st.get('rollover_mw') or {}).get(k) for st in (cyc or [])) if isinstance(x, dict)]
            if (own.get(k) or {}).get('confirmed') or any(x.get('confirmed') for x in theirs):
                continue
            if cyc is None:
                due.append({'epoch': e, 'reason': 'pass --cycle-run (the gt_pool_cycle runs on this pool, or none): '
                                                  'storage cannot show whether the cycle already sent this Fund'})
                continue
            if theirs:
                due.append({'epoch': e, 'reason': 'a gt_pool_cycle Fund for this epoch is recorded, not confirmed: '
                                                  'run that cycle (it judges its own send)'})
                continue
            ch = None                     # R34h-A2-F2: the chain names the Rollover height, whoever sent it
            try:
                r = GP.chain_rollover_height(self, e, sv)
                ch = r['h'] if r else None
            except RuntimeError as ex:
                self.ev('rollover_height_unread', epoch=e, error=str(ex)[:200])
            rh = GP.rollover_height_of(own.get(k), sv, e, h, ch)
            if rh is None:
                due.append({'epoch': e, 'reason': 'the Rollover height is not known (the Fund target cannot be named)'})
                continue
            n = PV.epoch_neutrality(sv, e, ours)
            payers = [owners[t] for t in sorted(n['boosted']) if t in owners]
            part = GP.rollover_fund(self, e, sv, ours, payers, own, rh)
            r = {'epoch': e, **{x: part.get(x) for x in ('target_epoch', 'fund_epoch', 'fund_amount', 'paid', 'fund_tx',
                                                         'confirm', 'unreachable_net', 'short_atomic')}}
            out.append(r)
            if part.get('short_atomic'):
                due.append({'epoch': e, 'short_atomic': part['short_atomic'], 'unreachable_net': part.get('unreachable_net'),
                            'reason': 'rollover make-whole not (fully) paid'})
            sv = self.vars('pool')[0]
        return out, due

    def close(self):
        seen = set()
        while True:
            sv, bal = self.vars('pool')
            h = self.height()
            names_member = [n for n in self.names if 'tag_' + gtlib.pool_tag(self.addr[n]) in sv]
            p = plan(sv, h, self.owners(), self.keys(), roller=names_member[0] if names_member else None)
            mode = getattr(self.a, 'mode', 'close') or 'close'
            calls = keeper_calls(p, claim_plan(sv, h, self.owners()), mode)
            todo = [c for c in calls if (c['entry'], c.get('tag'), c.get('epoch')) not in seen]
            if not todo:
                return p['skipped']
            c = todo[0]
            seen.add((c['entry'], c.get('tag'), c.get('epoch')))
            self.one(c, sv, bal, h)


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--network', choices=list(gtlib.NETWORKS), default='sim')   # R35 GT-B134: + testnet
    ap.add_argument('--run-id', default=None)
    ap.add_argument('--wallets', default=None, help='default m1,m2,m3 (sim) / m1,m2,m3,m4,m5 (mainnet)')
    ap.add_argument('--scid', default=None)
    ap.add_argument('--dry-run', action='store_true', help='print the plan from storage; open no wallet, send nothing')
    ap.add_argument('--mainnet-confirm', action='store_true', help='USER ONLY')
    ap.add_argument('--sim-setup', action='store_true', help='sim: install the frozen v2 pool, Register, Lock, Fund, then stop')
    ap.add_argument('--lock', default=None, help='sim setup: name=atomic[:tier],... (tier: v4 only)')
    ap.add_argument('--sim-version', type=int, choices=[2, 3, 4], default=2, help='sim setup: the pool version to install (R34 WS5)')
    ap.add_argument('--sim-S', type=int, default=100000, help='sim setup, v4: Initialize(S) (the v3 value; mainnet S comes from WS4)')
    ap.add_argument('--fund-epochs', type=int, default=3, help='sim setup: Fund this many epochs from the current one')
    ap.add_argument('--sponsor', type=int, default=20000, help='sim setup: atomic per funded epoch')
    ap.add_argument('--wait-height', type=int, default=0, help='sim: mine until this height before planning')
    ap.add_argument('--sim-cpu', type=int, default=40)
    ap.add_argument('--rebuild', action='store_true')
    ap.add_argument('--wallet-port-offset', type=int, default=50, help='R36: wallet RPC ports wallet_base + this + i (gt_cycle.Cycle)')
    ap.add_argument('--mode', choices=['close', 'keeper', 'retire'], default='close', help='R36 GT-B141: close = Unlock + '
                    'Rollover (R34); keeper = Claim + Rollover of a running generation (no Unlock); retire = Claim + Unlock + '
                    'Rollover and the retirement verdict (install_ok) before the next generation is installed')
    ap.add_argument('--cycle-run', default=None, help='v4: the gt_pool_cycle run ids on this pool (comma list), or none '
                                                       '(R34h-A1-F4: whether the cycle already paid a rollover make-whole)')
    a = ap.parse_args(argv)
    gt_cycle.term_as_exit()                       # R36: SIGTERM runs the finally (wallets / miners stopped, not orphaned)
    a.wallets = a.wallets or ','.join(MAINNET_WALLETS if a.network == 'mainnet' else ('m1', 'm2', 'm3'))
    a.run_id = a.run_id or f'r34-pool-close-{a.network}'
    a.fast, a.plan = False, None
    names = a.wallets.split(',')
    if a.network == 'mainnet':
        if a.sim_setup or a.wait_height:
            print('--sim-setup / --wait-height are sim only; nothing done')
            return 7
        if not mainnet_wallets_ok(names):
            print(f'mainnet: only the gt wallets {",".join(MAINNET_WALLETS)}; nothing done')
            return 7
    if a.dry_run:
        return dry_run(a)
    if needs_confirm(a.network, a.dry_run) and not a.mainnet_confirm:
        print('mainnet needs --mainnet-confirm (D-GT-4; a user action); nothing done. Use --dry-run for the plan.')
        return 5
    if len(names) < 2:
        print('two wallets at least (ring size 2 needs a second address for a deposit call)')
        return 7
    scid = a.scid
    if a.network == 'mainnet' and not scid:
        scid = mainnet_pool_record()['scids']['pool']
    c = Close(a, scid)
    gtlib.ensure_bins(c.run, ['gt-wallet'] + (['gt-dero-miner'] if a.network == 'sim' else []), rebuild=a.rebuild)
    rc = 1
    t0 = time.time()
    try:
        c.serve()                                     # banguard.assert_allowed on every wallet address
        c.sim_miner()
        if a.sim_setup:
            if a.network != 'sim':
                return 7
            c.sim_setup()
            return 0
        if 'pool' not in c.run.state['scids']:
            print('no pool SCID: pass --scid (or --sim-setup first on sim)')
            return 7
        check_code(c.net['daemon'], c.run.state['scids']['pool'])
        if a.network == 'mainnet':                    # the record's tags must be these wallets' tags
            pr = mainnet_pool_record()
            for n in names:
                lt = str(pr['tags'].get(n) or '')    # R34g-P3-F4: a full tag, or an unresolved label (>= 8 hex)
                if len(lt) < 8 or not gtlib.pool_tag(c.addr[n]).startswith(lt):
                    print(f'{n}: its tag is not the pool record tag; refused')
                    return 7
        if a.wait_height:
            c.wait_height(a.wait_height, timeout=4 * 3600)
        sv, bal = c.vars('pool')
        h0 = c.height()
        before = decomposition(sv, bal, h0)
        p0 = plan(sv, h0, c.owners(), c.keys(), roller=next((n for n in names if 'tag_' + gtlib.pool_tag(c.addr[n]) in sv), None))
        c.ev('close_plan', height=h0, calls=[short(x) for x in p0['calls']], skipped=p0['skipped'], decomposition=before)
        gtlib.preflight_equivalent('pool_close', a.network, extra={'source': str(SRC_BY_VERSION.get(version(sv), V2_SRC).relative_to(ROOT)), 'params': dict(zip(('epochlen', 'grace', 'lockh'), params(sv)))})   # R36 GT-B136
        rc = 0
        mwp, rmw, rdue = [], [], []
        try:
            mwp = c.makewhole_pass()                  # R34d audit round 2 R2-C: every owed epoch, before the stakes go back
            left = c.close()
            rmw, rdue = c.rollover_makewhole_pass()   # R34h-A1-F4: after the Rollovers (their height names the target)
        except (RuntimeError, gt_cycle.TxLost) as ex:
            c.ev('close_failed', error=str(ex)[:300])
            left, rc = None, 3
        sv, bal = c.vars('pool')
        h1 = c.height()
        after = decomposition(sv, bal, h1)
        mig = migration(sv, h1, c.owners(), [x for x in c.done_calls if x.get('entry') == 'Unlock'])
        if hasattr(c, 'resolve_fees'):
            c.resolve_fees()
        for r, f in zip(c.done_calls, c.fee_recs):
            r['fee'], r['fee_source'] = f.get('fee'), f.get('fee_source', 'wallet entry')
        if not (before['ok'] and after['ok']):
            rc = 3
        bscan = c.boost_scan(sv, h1)                  # R34i-A1-F1: unproven boosted blocks of ours, proof window open
        od = open_duties(sv, c.owners(), h1, rdue, bscan)    # R2-C / R34h-A1-F4: an owed make-whole left open
        if od:
            c.ev('makewhole_open', **od)
            # R36 GT-B141: a keeper pass (Claim + Rollover of a RUNNING generation) leaves the lock and its make-whole
            # duty with the cycle that holds it; the duty is reported (record duties_open) and fails close / retire only
            if keeper_fails_on_duty(getattr(a, 'mode', 'close') or 'close'):
                rc = 3
        ts = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S')
        rec = {'run': a.run_id, 'network': a.network, 'pool_version': iv(sv.get('ver'), 2), 'scid_prefix': c.run.state['scids']['pool'][:12],
               'source': str(SRC_BY_VERSION.get(version(sv), V2_SRC).relative_to(ROOT)), 'params': dict(zip(('epochlen', 'grace', 'lockh'), params(sv))),
               'migration': mig,
               'start_height': h0, 'end_height': h1, 'plan': [short(x) for x in p0['calls']], 'refused_at_start': p0['skipped'],
               'calls': c.done_calls, 'makewhole': mwp, 'makewhole_due_after': [{**d, 'x': d['x'][:8], 'payer_tag': (d['payer_tag'] or '')[:8]}
                                                                    for d in _pool_v4().makewhole_due(sv, list(c.owners()), h1)] if version(sv) >= 4 else [],
               'rollover_makewhole': rmw, 'rollover_makewhole_due_after': rdue,
               'rollover_pending': _pool_v4().rollover_pending(sv, list(c.owners()), h1, gt_cycle.REORG_DEPTH)
                                   if version(sv) >= 4 else [],
               'boost_unproven': [{**x, 'tag': x['tag'][:8]} for x in _pool_v4().boost_unproven(sv, list(c.owners()), h1, gt_cycle.REORG_DEPTH, bscan)]
                                 if version(sv) >= 4 else [],
               'refused': c.refused, 'still_closed_at_end': left,
               'fees_total_atomic': sum(int(r.get('fee') or 0) for r in c.done_calls),
               'fees_unresolved': sum(r.get('fee') is None for r in c.done_calls),
               'decomposition_before': before, 'decomposition_after': after,
               'stakes_after': {t[:8]: s for t, (s, _) in stakes(sv).items()},
               'pots_after': {str(e): v for e, v in sorted(pots(sv).items()) if v},
               'ok': rc == 0, 'wall_s': round(time.time() - t0)}
        rec['mode'] = getattr(a, 'mode', 'close') or 'close'        # R36 GT-B141: close / keeper / retire
        rec['duties_open'] = od or None
        if rec['mode'] == 'retire':
            rec['retirement'] = retirement(sv, h1, c.owners(), od)
            rec['retirement']['stakes_left'] = rec['retirement']['stakes_left'] or {}
            if not rec['retirement']['install_ok']:
                rc = 3
                rec['ok'] = False
        bad = record_problems(rec)
        if bad:
            raise RuntimeError('record refused: ' + '; '.join(bad))
        out = gtlib.write_record(f'harness/runtime/gt_pool_close_{a.network}_{ts}.json', json.dumps(rec, indent=1))
        c.ev('close_record', file=out.name, ok=rec['ok'], calls=len(c.done_calls), fees=rec['fees_total_atomic'])
        return rc
    except banguard.BannedAddress as ex:
        c.ev('banned', error=str(ex))
        return 6
    except Exception as ex:  # noqa: BLE001
        c.ev('error', error=f'{type(ex).__name__}: {ex}'[:300])
        return 1
    finally:
        gtlib.stop_proc(c.run, 'close-miner')
        for n in c.names:
            gtlib.stop_proc(c.run, f'cycle-wallet-{n}')


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
