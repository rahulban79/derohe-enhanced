#!/usr/bin/env python3
"""pool_v4.py — R34 WS5 (D-GT-53, GT-B78/79): the gt_pool v4 committed time-tiered lock, as pure rules, and the
record gates the pipeline calls. stdlib only, python3 -I, no node, no wallet, nothing sent.

The rules mirror gametheory/contracts/r34/gt_pool_v4.bas (sidecar gametheory/contracts/gt_pool.md, section v4):
  Lock(T)   T in TIERS; ul' = max(ul, h + T) (extend-only); s' = s + value; since = h (snap, below); stk += value;
            lkb += s' * (ul' - h) - s * max(ul - h, 0)      (committed lock atomic-blocks, cumulative, never wraps)
  Unlock    only from h >= ul; returns s in full to the owner; stk -= s; since = h (snap)
  credit    weight = 100 + min(100 s / S, 100) * f / 100 when since + epochlen <= h (else 100), where
            f = tier_f(ul, h) = 100 / 75 / 50 / 25 while ul - h > 32,000 / 8,000 / 2,000 / 0, and 0 from h >= ul;
            (s, since, ul) = the state after block h - 1: the current one when the last Lock/Unlock block is before h,
            else the snapshot the first Lock/Unlock of that block kept (R34c AP1-01, snap_state; limit L8: a member
            that changed its lock in two blocks between h and the proof is credited 100, never above at_block);
            only a tag registered by h + grace is credited (rh_<tag> <= h + grace, R34c AP2-01 credit line 35, the same
            bound as Late line 85): a later registration is a non-member for h, whenever h is proven (registered_by)
  deposits  (R34c AP2-03 / AP2-04, limits L11 / L12) a make-whole deposit is the named tag's for good and a reverted
            anonymous Fund / MakeWhole destroys its DERO: deposit_precheck refuses a deposit the contract would revert
            or a make-whole that is not exactly what check_exercise owes
A full boost (weight 200) moves at most 3 - 2 sqrt 2 = 0.1716 of a pot from unboosted work (TRANSFER_BOUND).

R4 operator-neutral rule (rft LK-5; verifier B1 fixed 2026-11-20): an operator boost is neutral to outside miners only if
every outside miner gets, from every realized pot, at least what it would have got with the operator UNBOOSTED.
Withholding the operator's Claim does not do that (the outsider's payout is P0 W / TW with the boosted TW whoever claims,
and the withheld share rolls into later pots the still-boosted operator shares again), so the rule is now:
  gate    an operator Lock only while 0 external tags are REGISTERED in the pool (tag_ keys), 0 external accounts were
          seen in our pool contracts (gt_external), on the shortest tier (OPERATOR_MAX_TIER = 2,000 blocks: a v4 lock
          cannot be undone before ul_), and within the WS2 sizing surplus; 'ours'
  make-whole  for every epoch with an external credit and an operator boost weight B > 0: each external x is owed
          min(P0 W_x / (TW - B), cap P0) - min(P0 W_x / TW, cap P0) (the contract's own floors), measured from the pool
          storage (epoch_neutrality), and the playbook pays it from the locking operator wallet to the address the
          contract stores for x (tag_<x>)
  rollover  (R34g-A3-F1, v4) the boost also changes who the 30 % cap binds, so it changes the leftover Rollover spreads
          into e + 6 .. e + 13 (L_act vs the counterfactual L_cf, same claimers: rollover_neutrality); once e's claim
          window closed, when L_cf > L_act and an outsider is credited in e or registered, the playbook restores
          need_net = max(L_cf - L_act, M (L_cf // M - L_act // M)) to the pots Rollover fed by Fund(rollover_target) of
          fund_gross(need_net) (net of the 20 % burn); the epoch record carries it as rollover_makewhole and
          check_exercise recomputes it and counts its short in net_external_transfer_atomic
  escrow  (R34 GT-B86, v4 only) the make-whole is MakeWhole(e, x): DERO held by the pool under mw<e>_<x> until the
          outsider's key takes it with ClaimMW (mp<e>_<x>); the epoch record carries both from storage, and
          check_exercise counts a v4 make-whole as paid only up to the on-chain mw (a v3 make-whole stays a private
          transfer: paid and its txid are the payer's statement)
  window  (R34d audit round 2 R2-C) the make-whole covers EVERY epoch of the lock window (first Lock .. ul_), not only
          the epochs a cycle measures (lock_window, window_due, makewhole_epochs, makewhole_due); a record states its
          window (epochlen, grace, checked_h) and check_exercise requires an epoch record for each closed window epoch
  record  every epoch carries its W/w by 8-hex tag, P0, cap, the operator boost weight, owed and paid per external;
          check_exercise RECOMPUTES all of it and requires net_external_transfer_atomic = sum max(0, owed - paid) = 0.
          r4.operator_stake_with_external is measured (our locked stake while an external is registered), never a literal.
  python3 -I harness/gametheory/pool_v4.py --check-preflight FILE   the DVM sim pre-flight record (dvm/r34_pool_v4_test.go)
  python3 -I harness/gametheory/pool_v4.py --check-exercise FILE    a gt_pool_cycle lock-exercise record (v3 LK-5 or v4)
  python3 -I harness/gametheory/pool_v4.py --check                  newest pre-flight + every mainnet / newest sim exercise (KIT gate)
  python3 -I harness/gametheory/pool_v4.py --choose-S [--econsim F]   the S record from econsim (D-GT-56; r34 integration)
  python3 -I harness/gametheory/pool_v4.py --integration [--econsim F] [--sizing F]   the WS4/WS2 inputs v4 depends on
           (econsim lock gates over the v4 tier table, the lock_leverage S, the WS2 surplus): PASS, or PENDING (exit 2)
exit 0 PASS · 3 a check failed · 2 no record to check · 1 error.
"""
import argparse, glob, json, math, re, sys
from pathlib import Path
_KIT = str(Path(__file__).resolve().parents[1] / 'kit')
if _KIT not in sys.path:
    sys.path.append(_KIT)
import privkit  # noqa: E402  (R35 B375 FX-GT-11: the shared privacy recogniser)

ROOT = Path(__file__).resolve().parent.parent.parent
RT = ROOT / 'harness' / 'runtime'
V4_SRC = ROOT / 'gametheory/contracts/r34/gt_pool_v4.bas'
TIERS = (2000, 8000, 32000, 128000)
TRANSFER_BOUND = 3 - 2 * math.sqrt(2)
OPERATOR_MAX_TIER = 2000      # R4: an operator lock takes the shortest tier (its make-whole duty ends with ul_)
POT_CAP = 10000000000000
S_MIN = 25000           # R34g-A2-F4: gt_pool_v4.bas Initialize line 15 refuses S < 25,000 (= gt_pool_cycle.S_MIN)
U64 = 1 << 64
_IDS = []


def _ids():
    """harness/gametheory/pool_ids.py (R34g-P3-F2 / F4: tag labels and the record label rule), loaded by path"""
    if not _IDS:
        import importlib.util as _iu
        sp = _iu.spec_from_file_location('pool_ids', ROOT / 'harness/gametheory/pool_ids.py')     # ROOT at call time
        m = _iu.module_from_spec(sp)
        sp.loader.exec_module(m)
        _IDS.append(m)
    return _IDS[0]


def iv(v, d=0):
    try:
        return int(v)
    except (TypeError, ValueError):
        return d


def tier_f(ul, h):
    """the tier factor of the REMAINING commitment ul - h at credited height h (0 from h >= ul). Pure."""
    ul, h = int(ul), int(h)
    if ul <= h:
        return 0
    r = ul - h
    if r > 32000:
        return 100
    if r > 8000:
        return 75
    if r > 2000:
        return 50
    return 25


def weight(s, S, since, ul, h, epochlen=400, base=100):
    """weight of one credited miniblock at height h (gt_pool v4 credit(); R36 GT-B141: base 10,000 is gt_pool v5's,
    credit lines 50-110 of gametheory/contracts/r36/gt_pool_v5.bas). Pure."""
    wt = base
    if s and since + epochlen <= h:
        wt += min(base * s // S, base) * tier_f(ul, h) // 100
    return wt


def weight_base(ver):
    """the credit() weight base of a pool version: 10,000 from v5 (R36 GT-B141), else 100. Pure."""
    return 10000 if int(ver or 0) >= 5 else 100


def claim_cap(sv, e):
    """the Claim cap % of epoch e: v5 max(cap, 100 // nc<e>) (gt_pool_v5.bas Claim 155-158), else cap. Pure."""
    cap = iv((sv or {}).get('cap'), 30)
    nc = iv((sv or {}).get(f'nc{e}'), 0)
    if iv((sv or {}).get('ver'), 0) >= 5 and nc > 0:
        cap = max(cap, 100 // nc)
    return cap


def lock_step(s, ul, lkb, h, T, value):
    """one Lock(T) with deposit value at height h -> (s', ul', lkb', increment), or None when the contract refuses
    (no deposit, an invalid tier, a stake above 10^13, or an lkb that would wrap). Pure."""
    if value <= 0 or T not in TIERS or s + value > POT_CAP:
        return None
    u = max(ul, h)
    old = s * (u - h)
    u = max(u, h + T)
    inc = (s + value) * (u - h) - old
    if lkb + inc >= U64:
        return None
    return s + value, u, lkb + inc, inc


def snap_state(seq, h, H):
    """R34c AP1-01: the (s, since, ul) gt_pool v4 credit() reads for block h when the proof executes at height H.
    seq = [(event height, s, since, ul)] after each accepted Lock/Unlock of the member, in execution order (since = the
    event height). The current state when its since is before h, else the state after every event of the blocks
    before since (snap() keeps it at the first Lock/Unlock of a block). Pure."""
    done = [x for x in seq if int(x[0]) <= int(H)]
    cur = tuple(done[-1][1:]) if done else (0, 0, 0)
    if cur[1] < h:
        return cur
    prev = (0, 0, 0)
    for x in done:
        if int(x[0]) >= cur[1]:
            break
        prev = tuple(x[1:])
    return prev


def at_block(seq, h):
    """the (s, since, ul) in force while block h was mined (after every event of the blocks before h). Pure."""
    prev = (0, 0, 0)
    for x in seq:
        if int(x[0]) >= h:
            break
        prev = tuple(x[1:])
    return prev


def l8_window(sv, tag, height):
    """R34e-A4: the heights [lo, hi] a block of tag must be looked for in before a Lock/Unlock of tag sent at `height`:
    hi = since_<tag> (only h <= since_ can lose its boost: a later block's snapshot is the state at it), lo = the first
    block of the oldest epoch whose proof window is open at `height` ((e + 1) L + grace > height, pproc line 150).
    None when no such height exists. Pure."""
    sv = sv or {}
    L, G = iv(sv.get('epochlen'), 400), iv(sv.get('grace'), 100)
    since = iv(sv.get('since_' + tag))
    lo = max(0, (int(height) - G) // L) * L
    if since <= 0 or since < lo:
        return None
    return max(1, lo), since


def l8_pending(sv, tag, height, mined=None):
    """R34c AP1-01 limit L8: the heights a Lock/Unlock of tag sent now would leave credited unboosted. The contract keeps
    one snapshot: block h <= since_<tag> (the member's last Lock/Unlock block) that is still provable (anchored b<h>
    or the tip of a proven h + 1, not proven, height < (h // L + 1) L + grace) would be weighed with a state whose
    maturity starts at or after h. R34e-A4: an UNANCHORED block of the member is provable too (a later Anchor and a
    ProveParent walk reach it, contract ProveParent lines 20-40, pproc line 170), so `mined` = the heights whose header
    names the member (read off-chain over l8_window) are listed as well. sv = the pool's GetSC string keys. -> sorted
    heights (prove them first). R34g-A2-F3: L8 can only cost the member the boost on a block carrying its tag (credit()
    weighs its own miniblocks), and `mined` is the tag scan over EVERY block of every height in l8_window, which is
    exactly the range a pending height can lie in ((h // L + 1) L + G > height <=> h >= l8_window's lo); so when the
    scan was done (mined is a list, possibly empty) only those heights are listed, and a stranger's Anchor (b<h>, no
    signer check, Anchor lines 139-143) or a walked parent (tip<h+1>) whose block holds no miniblock of ours no longer
    refuses the Lock. mined None (no scan available) keeps the conservative fallback: every anchored / tipped height.
    Pure."""
    sv = sv or {}
    L, G = iv(sv.get('epochlen'), 400), iv(sv.get('grace'), 100)
    since = iv(sv.get('since_' + tag))
    if since <= 0:
        return []
    hs = {int(x) for x in mined or ()}
    if mined is None:
        for k in sv:
            if k.startswith('b') and k[1:].isdigit():
                hs.add(int(k[1:]))
            elif k.startswith('tip') and k[3:].isdigit():
                hs.add(int(k[3:]) - 1)
    return sorted(h for h in hs if 0 < h <= since and f'pr{h}' not in sv and int(height) < (h // L + 1) * L + G)


def registered_by(rh, h, grace=100):
    """R34c AP2-01: v4 credit() line 35 (and Late line 85) credit block h only to a tag registered at rh <= h + grace.
    Pure."""
    return iv(rh) <= iv(h) + iv(grace, 100)


FUND_MARGIN = 20      # blocks: a Fund sent this close to an epoch end may be included in the next epoch (e < cur)


def deposit_precheck(sv, entry, height, e, x=None, amount=None, owed=None, ringsize=2, margin=FUND_MARGIN, T=None):
    """R34c AP2-03 / AP2-04 (limits L11 / L12): the problems that make a v4 Fund(e) or MakeWhole(e, x) deposit
    unsafe to send, from the pool's GetSC string keys sv and the current height. A reverted call refunds only an
    identified (ring 2) signer (blockchain/transaction_execute.go: the zero-signer revert keeps nothing), and a
    make-whole deposit can only ever be taken by x's own key (no expiry, no return), so: Fund needs a deposit and
    cur <= e <= cur + K for the whole inclusion margin; MakeWhole needs W<e>_<x>, owed > 0, amount == owed and
    mw + amount <= 10^13. R34d AUD-P7 (L12 covers every deposit entrypoint): Register(x = our 16-hex tag) needs
    amount == the stored fee, x not registered, x not 00..00 / ff..ff; Lock(T, x = our tag) needs T in TIERS, tag_<x>
    registered and s_<x> + amount <= 10^13. ringsize > 2 is reported as the reason a revert would destroy the deposit
    (an anonymous Register or Lock ALWAYS reverts: SIGNER() is zero). -> [problem]. Pure."""
    sv = sv or {}
    L, K = iv(sv.get('epochlen'), 400), iv(sv.get('K'), 8)
    h, e, amt = iv(height), iv(e), iv(amount)
    P = []
    if amt <= 0:
        P.append(f'{entry}: no deposit')
    if entry == 'Fund':
        if e < (h + margin) // L:
            P.append(f'Fund({e}): epoch {e} ends before the inclusion margin (height {h} + {margin}, epochlen {L})')
        if e > h // L + K:
            P.append(f'Fund({e}): more than K = {K} epochs ahead of {h // L}')
        M, beta = iv(sv.get('M'), V4_M), iv(sv.get('beta'), V4_BETA)
        net = amt - amt * beta // 100
        if M > 0 and any(iv(sv.get(f'P{e + i}')) + net // M + (net % M if i == 0 else 0) > POT_CAP for i in range(M)):
            P.append(f'Fund({e}): a pot of e .. e + {M - 1} would pass 10^13 (spread line 90: the call reverts)')
    elif entry == 'MakeWhole':
        if not x or f'W{e}_{x}' not in sv:
            P.append(f'MakeWhole({e}, {str(x)[:8]}): the tag is not credited in epoch {e} (no W key: the call reverts)')
        if owed is None or iv(owed) <= 0:
            P.append(f'MakeWhole({e}, {str(x)[:8]}): nothing owed (check_exercise): the deposit could never be returned (L11)')
        elif amt != iv(owed):
            P.append(f'MakeWhole({e}, {str(x)[:8]}): amount {amt} != owed {owed} (an excess is the tag\'s for good, L11)')
        if amt > POT_CAP - iv(sv.get(f'mw{e}_{x}')):
            P.append(f'MakeWhole({e}, {str(x)[:8]}): mw would pass 10^13 (the call reverts)')
    elif entry == 'Register':
        if amt != iv(sv.get('fee'), 1000):
            P.append(f'Register: deposit {amt} != fee {iv(sv.get("fee"), 1000)} (the call reverts)')
        if not x or len(str(x)) != 16:
            P.append('Register: our 16-hex tag is needed')
        elif f'tag_{x}' in sv:
            P.append(f'Register: tag {str(x)[:8]} already registered (the call reverts)')
        elif str(x) in ('0' * 16, 'f' * 16):
            P.append(f'Register: tag {str(x)[:8]} is refused by the contract')
    elif entry == 'Lock':
        if iv(T) not in TIERS:
            P.append(f'Lock: tier {T} not one of {TIERS} (the call reverts)')
        if not x or f'tag_{x}' not in sv:
            P.append(f'Lock: tag {str(x)[:8]} not registered (the call reverts)')
        elif amt > POT_CAP - iv(sv.get(f's_{x}')):
            P.append(f'Lock: s_ would pass 10^13 (the call reverts)')
    else:
        P.append(f'{entry}: not a pool deposit entrypoint')
    if iv(ringsize, 2) > 2 and entry in ('Register', 'Lock'):
        P.append(f'{entry}: anonymous (ring {ringsize}): SIGNER() is zero, the call always reverts and its deposit is destroyed (L12)')
    elif P and iv(ringsize, 2) > 2:
        P.append(f'{entry}: anonymous (ring {ringsize}): a revert destroys the deposit (L12)')
    return P


def unlock_ok(s, ul, h):
    """Unlock is accepted exactly when there is a stake and the commitment has ended. Pure."""
    return s > 0 and h >= ul


def realized_transfer(W, w, tag):
    """the pot share a member's boost moved: W_tag / TW - w_tag / sum w (pre-cap; 0 for no credits). Pure."""
    TW, N = sum(W.values()), sum(w.values())
    if not TW or not N or tag not in W:
        return 0.0
    return W[tag] / TW - w.get(tag, 0) / N


def epoch_credits(sv, e):
    """({tag: W}, {tag: w}) of epoch e from pool storage keys W<e>_<tag>, w<e>_<tag>. Pure."""
    W, w = {}, {}
    pre = f'{e}_'
    for k, v in (sv or {}).items():
        if k[:1] in ('W', 'w') and k[1:].startswith(pre):
            (W if k[0] == 'W' else w)[k[1 + len(pre):]] = iv(v)
    return W, w


def external_credited(sv, our_tags, epochs):
    """{epoch: [8-hex prefixes of credited tags that are not ours]} over the given epochs. Pure."""
    out = {}
    for e in epochs:
        W, _ = epoch_credits(sv, e)
        ext = sorted(t[:8] for t in W if not is_ours(t, our_tags))
        if ext:
            out[e] = ext
    return out


def external_pool_accounts(ext_record, scid_prefix=None):
    """external signer accounts gt_external saw in our pool contracts (all generations, or the one SCID). Pure."""
    n = 0
    for c in (ext_record or {}).get('contracts', []):
        if c.get('contract') != 'pool':
            continue
        if scid_prefix and not str(scid_prefix).startswith(str(c.get('scid', ''))[:12]):
            continue
        n += iv(((c.get('totals') or {}).get('external') or {}).get('accounts'))
    return n


def sizing_surplus(sz, who):
    """the WS2 sizing surplus (atomic) for wallet `who`, or None when the record has none. Accepts
    surplus_atomic = int (one cap for the operator) or {wallet: int}; else r8.surplus_atomic of an ok R8 decision. Pure."""
    v = (sz or {}).get('surplus_atomic')
    r8 = (sz or {}).get('r8') or {}
    if v is None and r8.get('ok') is True:          # r34 integration: sizing.r8_plan writes it inside its R8 decision
        v = r8.get('surplus_atomic')
    if isinstance(v, dict):
        v = v.get(who)
    return iv(v, None) if v is not None else None


def is_ours(t, our_tags):
    """a tag is ours when it equals one of our tags. R34d AUD-P3: a 16-hex storage tag is compared in FULL (an 8-hex
    prefix is 32 bits: about 2^32 SHA3 evaluations grind an outside key whose tag shares our prefix, which would open
    the R4 gate and count the outsider's boost as ours). Only a written record holds labels (R34g-P3-F2: the 8-hex
    prefix, or the 12-hex prefix of tags whose 8-hex prefixes collide, pool_ids.tag_labels): a label matches a tag or
    label it prefixes, or that prefixes it, over at least 8 hex digits (two 12-hex labels that differ are different
    tags); any other name (a drill's 'o1') only itself. Pure."""
    t = str(t).lower()
    for o in our_tags:
        o = str(o).lower()
        n = min(len(t), len(o))
        if t == o or (n >= 8 and t[:n] == o[:n]):     # equal lengths: equal; else the shorter (>= 8) prefixes the longer
            return True
    return False


def tag_label_map(tags):
    """R34g-P3-F2: {16-hex tag: record label} (pool_ids.tag_labels: 8-hex, 12-hex where 8-hex prefixes collide); a
    value that is not a 16-hex tag maps to itself. Tags sharing 12 hex digits get ranked labels '<12-hex>~<k>'
    (R34g-A1-F2: never raises, so a make-whole already sent is always recorded). Pure."""
    ts = {str(t).lower() for t in tags if re.fullmatch(r'[0-9a-f]{16}', str(t).lower())}
    lab = _ids().tag_labels(ts)
    return lambda t: lab.get(str(t).lower(), str(t))


def label_collisions(labels):
    """R34g-P3-F2: the pairs of distinct record labels one of which prefixes the other (two tags merged or keyed
    ambiguously under one 8-hex prefix). Pure."""
    ls = sorted({str(x).lower() for x in labels})
    return [(a, b) for i, a in enumerate(ls) for b in ls[i + 1:] if b.startswith(a) or a.startswith(b)]


def storage_locks(sv, tags):
    """R34f-P3-F1: the stakes of ours that pool storage holds ({wallet: 16-hex tag}): one entry per tag with s_ > 0,
    h = since_ (the last Lock/Unlock block), unlock_from = ul_, tier None (storage keeps ul_, not T), source 'storage'.
    A relaunch whose stake an earlier process locked rebuilds its lock window and make-whole duty from these. Pure."""
    out = []
    for who, t in sorted((tags or {}).items()):
        s = iv((sv or {}).get(f's_{t}'))
        if s <= 0:
            continue
        since = (sv or {}).get(f'since_{t}')
        out.append({'who': who, 'label': 'ours', 'amount': s, 'tier': None, 'h': iv(since) if since is not None else None,
                    'unlock_from': iv((sv or {}).get(f'ul_{t}')) or None, 'source': 'storage'})
    return out


def external_registered(sv, our_tags):
    """8-hex prefixes of every tag_<t> key of the pool that is not ours (Register comes before any credit). Pure."""
    return sorted(k[4:12] for k in (sv or {}) if k.startswith('tag_') and not is_ours(k[4:], our_tags))


def operator_stake(sv, our_tags):
    """our locked principal in the pool: sum s_<t> over our tags (storage). Pure."""
    return sum(iv(v) for k, v in (sv or {}).items() if k.startswith('s_') and is_ours(k[2:], our_tags))


def neutrality(W, w, ours, P0, cap=30, base=100):
    """the R4 make-whole of one epoch from its credit figures. W / w {tag: weight / credits} (16- or 8-hex tags), ours =
    our tags. The operator boost weight B = sum over our tags of W - 100 w (a v3 or v4 credit weighs 100 + boost); the
    counterfactual total is TW - B (our tags unboosted, every external weight unchanged, the external's own boost kept).
    Each external x is owed max(0, min(P0 W_x // (TW - B), cap P0 // 100) - min(P0 W_x // TW, cap P0 // 100)). Pure."""
    W = {t: iv(v) for t, v in (W or {}).items() if iv(v)}
    w = {t: iv(v) for t, v in (w or {}).items()}
    P0, cap = iv(P0), iv(cap, 30)
    TW = sum(W.values())
    boost = {t: max(0, W[t] - base * w.get(t, 0)) for t in W if is_ours(t, ours)}   # R36: v5 base 10,000
    B = sum(boost.values())
    TWcf = TW - B
    mx = P0 * cap // 100
    owed = {}
    for x in sorted(t for t in W if not is_ours(t, ours)):
        ent = min(P0 * W[x] // TW, mx) if TW else 0
        cf = min(P0 * W[x] // TWcf, mx) if TWcf else 0
        owed[x] = {'entitled': ent, 'counterfactual': cf, 'owed': max(0, cf - ent)}
    return {'P0': P0, 'cap': cap, 'TW': TW, 'TW_counterfactual': TWcf, 'operator_boost_weight': B,
            'boosted': sorted(t for t, v in boost.items() if v), 'externals': sorted(owed), 'owed': owed,
            'shortfall_atomic': sum(v['owed'] for v in owed.values())}


def epoch_neutrality(sv, e, our_tags):
    """neutrality() of epoch e from pool storage: W<e>_/w<e>_ keys, P0 = epoch_pot0 (P0_<e>, the first Claim's
    snapshot, or with no claim P<e> / once rolled Fo<e>), cap. Pure."""
    W, w = epoch_credits(sv, e)
    return neutrality(W, w, our_tags, epoch_pot0(sv, e), claim_cap(sv, e), weight_base((sv or {}).get('ver')))


def epoch_pot0(sv, e):
    """R34h-A3-F1: the pot of epoch e the claims of e are computed from: P0_<e> (the first Claim's snapshot, Claim
    110-115); with no Claim at all, P<e> before the Rollover and Fo<e> after it (Rollover 50-85 moves the whole pot,
    left = P<e>, into Fo<e> and stores P<e> 0; after e's grace nothing else moves P<e>: proof fees stop at the grace
    (pproc 150), Fund cannot target a past epoch (Fund 20), a later spread never reaches pot e once Rollover(e) is
    allowed). Without the Fo<e> case a rolled claim-less epoch read P0 0 and check_exercise FAILed a record that owes
    nothing. Pure."""
    sv = sv or {}
    if sv.get(f'P0_{e}') is not None:
        return iv(sv.get(f'P0_{e}'))
    if f'Fo{e}' in sv:
        return iv(sv.get(f'Fo{e}'))
    return iv(sv.get(f'P{e}'))


V4_M, V4_BETA = 8, 20      # gt_pool_v4.bas Initialize lines 150 (M) and 50 (beta): the Rollover / Fund spread and burn


def fund_gross(need, beta=V4_BETA):
    """R34g-A3-F1: the least Fund deposit F whose net after the inflow burn (F - F beta // 100, gt_pool_v4.bas inflow
    lines 20-40) is >= need. 0 for need <= 0. Pure."""
    need, beta = iv(need), iv(beta, V4_BETA)
    if need <= 0:
        return 0
    F = -(-need * 100 // (100 - beta))
    while F - F * beta // 100 < need:
        F += 1
    while F > 1 and (F - 1) - (F - 1) * beta // 100 >= need:
        F -= 1
    return F


def rollover_neutrality(W, w, ours, P0, claimed, cap=30, M=V4_M, beta=V4_BETA, base=100):
    """R34g-A3-F1: the rollover make-whole of one epoch. The boost changes who the 30 % cap binds, so it also changes
    the leftover Rollover spreads into the M pots s .. s + M - 1 (gt_pool_v4.bas Claim 150-190, Rollover 50-90,
    spread 30-75). With the same claimers (`claimed`, the tags whose c<e>_ key exists) the actual leftover is
    L_act = P0 - sum min(P0 W_t // TW, cap P0 // 100) and the counterfactual (our tags at weight 100 w_t, every external
    weight kept, as neutrality) L_cf = P0 - sum min(P0 W'_t // (TW - B), cap P0 // 100). When L_cf > L_act every pot
    s + i must get back at least its counterfactual part: pot i > 0 gets L // M, pot 0 also L % M, so the net restored
    is need_net = max(D, M (L_cf // M - L_act // M)) with D = L_cf - L_act, and a Fund(s) of fund_gross(need_net) is
    spread over the same M pots net of the burn. -> dict. Pure."""
    W = {t: iv(v) for t, v in (W or {}).items() if iv(v)}
    w = {t: iv(v) for t, v in (w or {}).items()}
    P0, cap, M, beta = iv(P0), iv(cap, 30), iv(M, V4_M), iv(beta, V4_BETA)
    TW = sum(W.values())
    wcf = {t: (W[t] - max(0, W[t] - base * w.get(t, 0))) if is_ours(t, ours) else W[t] for t in W}
    TWcf = sum(wcf.values())
    mx = P0 * cap // 100
    cl = sorted(t for t in W if t in set(claimed or ()))
    act = {t: min(P0 * W[t] // TW, mx) if TW else 0 for t in cl}
    cf = {t: min(P0 * wcf[t] // TWcf, mx) if TWcf else 0 for t in cl}
    La, Lc = P0 - sum(act.values()), P0 - sum(cf.values())
    D = Lc - La
    need = max(D, M * (Lc // M - La // M)) if D > 0 and M > 0 else 0
    return {'P0': P0, 'cap': cap, 'M': M, 'beta': beta, 'TW': TW, 'TW_counterfactual': TWcf, 'claimed': cl,
            'claims_actual': act, 'claims_counterfactual': cf, 'L_act': La, 'L_cf': Lc, 'D': D, 'need_net': need,
            'amount': fund_gross(need, beta)}


def rollover_target(e, rollover_h, epochlen, grace):
    """the first pot Rollover(e) spreads into when its block is at rollover_h: e + 6 before (e + 7) L + grace, else the
    next epoch (gt_pool_v4.bas Rollover 70-77); rollover_h None (not rolled: P<e> 0 makes Rollover revert) -> e + 6.
    Pure."""
    L, g = iv(epochlen, 400), iv(grace, 100)
    if rollover_h is None or iv(rollover_h) < (iv(e) + 7) * L + g:
        return iv(e) + 6
    return iv(rollover_h) // L + 1


def rollover_pot_gaps(r):
    """R34h-A1-F3: the counterfactual gap of each of the M pots Rollover(e) fed, pot s + i: (L_cf // M + (L_cf % M if
    i == 0)) - (L_act // M + (L_act % M if i == 0)) (spread 30-75), never below 0. Pure."""
    M, La, Lc = iv(r.get('M'), V4_M), iv(r.get('L_act')), iv(r.get('L_cf'))
    if M <= 0 or Lc <= La:
        return [0] * max(M, 0)
    return [max(0, (Lc // M + (Lc % M if i == 0 else 0)) - (La // M + (La % M if i == 0 else 0))) for i in range(M)]


def rollover_plan(r, s, f, beta=None):
    """R34h-A1-F3: the make-whole Fund(f) for the M pots s .. s + M - 1 Rollover(e) fed. f <= s: Fund(s) of r['amount']
    (need_net = max(D, M (L_cf // M - L_act // M)), every pot). f > s (the pass first ran after the Fund(s) inclusion
    window: deposit_precheck refuses e < (h + FUND_MARGIN) // L): pots s .. f - 1 can no longer be reached, so their
    gaps are 'unreachable_net' (named in the record, counted in its short); Fund(f) spreads net // M into each of
    f .. f + M - 1 (pot f also net % M), so need_net = M * max gap of the still-open pots f .. s + M - 1 covers every
    one of them (the overflow into f + M - s .. pots goes to later pots, never to an outsider's detriment).
    -> {'fund_epoch', 'need_net', 'amount', 'unreachable_net', 'lost_pots'}. Pure."""
    s, f = iv(s), iv(f)
    beta = iv(r.get('beta'), V4_BETA) if beta is None else iv(beta)
    if f <= s:
        return {'fund_epoch': s, 'need_net': iv(r.get('need_net')), 'amount': iv(r.get('amount')), 'unreachable_net': 0,
                'lost_pots': []}
    q = rollover_pot_gaps(r)
    M, k = len(q), f - s
    lost = [s + i for i in range(min(k, M)) if q[i] > 0]
    need = M * max(q[k:] or [0])
    return {'fund_epoch': f, 'need_net': need, 'amount': fund_gross(need, beta), 'unreachable_net': sum(q[:k]),
            'lost_pots': lost}


V4_PCAP, V4_PFEE = 50, 2000   # gt_pool_v4.bas Initialize lines 160 (pcap) and 100 (pfee): the prover-fee allowance


def rollover_overfill(r, s, f=None, beta=None, pcap=V4_PCAP, pfee=V4_PFEE):
    """R34h-A3-F3 (stated limit L15 in gametheory/contracts/gt_pool.md): what the make-whole Fund(f) of rollover_plan
    puts into each pot ABOVE its counterfactual gap (rollover_pot_gaps; a pot outside s .. s + M - 1 has gap 0), and
    the bound that puts on the prover-fee allowance of that pot (pproc 315: a fee is paid iff Fp + pfee <= (Ff + Fs +
    Fr) pcap // 100). spread gives pot f part + net % M and every other pot part (spread 30-75), so one Fund can
    never give pot s less than pots s + 1 .. s + M - 1: when L_act % M > L_cf % M every pot s + i > 0 needs
    g = L_cf // M - L_act // M and pot s only g - (L_act % M - L_cf % M), and pot s gets that difference (<= M - 1)
    on top. A pot's allowance rises by at most ceil(excess pcap / 100), so at most ceil(rise / pfee) more fees are
    paid from it than in the unboosted run (rise 4 < pfee 2000 at f == s: at most one). -> {'net', 'excess' {pot:
    atomic > 0}, 'excess_total', 'allowance_rise_max' {pot: atomic}, 'extra_pfee_max'}. Pure."""
    s = iv(s)
    f = s if f is None else iv(f)
    M = iv(r.get('M'), V4_M)
    beta = iv(r.get('beta'), V4_BETA) if beta is None else iv(beta)
    pl = rollover_plan(r, s, f, beta)
    F = iv(pl['amount'])
    net = F - F * beta // 100
    gaps = dict(zip(range(s, s + M), rollover_pot_gaps(r)))
    exc = {}
    for i in range(M if net > 0 else 0):
        got = net // M + (net % M if i == 0 else 0)
        x = got - gaps.get(f + i, 0)
        if x > 0:
            exc[f + i] = x
    rise = {p: -(-x * iv(pcap) // 100) for p, x in exc.items()}
    return {'net': net, 'excess': exc, 'excess_total': sum(exc.values()), 'allowance_rise_max': rise,
            'extra_pfee_max': sum(-(-x // iv(pfee)) for x in rise.values()) if iv(pfee) > 0 else None}


def epoch_rollover_neutrality(sv, e, our_tags):
    """rollover_neutrality of epoch e from pool storage (W / w / c keys, P0_<e>, cap, M, beta), plus the leftover the
    storage holds (Fo<e> once rolled, else P<e>) and the external tags registered now. Pure."""
    W, w = epoch_credits(sv, e)
    sv = sv or {}
    claimed = [t for t in W if f'c{e}_{t}' in sv]
    r = rollover_neutrality(W, w, our_tags, epoch_pot0(sv, e), claimed,
                            claim_cap(sv, e), iv(sv.get('M'), V4_M), iv(sv.get('beta'), V4_BETA), weight_base(sv.get('ver')))
    r['base'] = weight_base(sv.get('ver'))
    r['claims_storage'] = {t: iv(sv.get(f'c{e}_{t}')) for t in claimed}
    r['rolled'] = f'Fo{e}' in sv
    r['L_storage'] = iv(sv.get(f'Fo{e}')) if r['rolled'] else iv(sv.get(f'P{e}'))
    r['externals_registered'] = len(external_registered(sv, our_tags))
    n = neutrality(W, w, our_tags, r['P0'], r['cap'], r['base'])
    r['operator_boost_weight'], r['externals'] = n['operator_boost_weight'], n['externals']
    return r


def rollover_required(r):
    """a rollover make-whole is owed whenever our boost shrank the leftover (amount > 0, operator_boost_weight > 0).
    R34h-A1-F1: NOT gated on an outsider being credited in e or registered at pass time: Register has no window
    (gt_pool_v4.bas Register 10-110) and credit line 35 credits any tag with rh_ <= h + grace, so an outsider that
    registers after the Fund(e + 6) window is credited in pots e + 6 .. e + 13 the boost left short; the R4 gate lets
    an operator Lock only while 0 externals are registered, so 'none registered now' is exactly the usual case. With
    no outsider ever, the restored pots go back to our own tags minus the 20 % burn. externals_registered stays in
    the record as information only. Pure."""
    return iv(r.get('amount')) > 0 and iv(r.get('operator_boost_weight')) > 0


def rollover_makewhole_epochs(sv, our_tags, height, depth=0):
    """the storage epochs whose CLAIM window has closed by `height` ((e + 5) L + grace + depth: the claimer set and so
    L_act are final) with our boost weight > 0 and a rollover make-whole owed (rollover_required). Pure."""
    L, g = iv((sv or {}).get('epochlen'), 400), iv((sv or {}).get('grace'), 100)
    out = []
    for e in storage_epochs(sv):
        if (e + 5) * L + g + iv(depth) > iv(height):
            continue
        r = epoch_rollover_neutrality(sv, e, our_tags)
        if rollover_required(r):
            out.append(e)
    return out


def rollover_pending(sv, our_tags, height, depth=0):
    """R34h-A3-F2: the storage epochs whose rollover make-whole may still fall due AFTER `height`: our boost weight > 0
    and the claim window not yet final ((e + 5) L + grace + depth > height, the complement of
    rollover_makewhole_epochs), and either e's proof window still open ((e + 1) L + grace > height: W / TW / P<e> can
    still move, pproc 150, Fund 20) or a make-whole owed on the largest claimer set still possible: the tags that
    claimed plus every credited tag of ours that has not (a claimer's term act - cf is <= 0 for an outsider, whose
    weight is the same in both worlds over a larger TW, so leaving the unclaimed outsiders out bounds D from above;
    an unclaimed tag of ours is counted only when its own term is > 0). -> [{'epoch', 'due_height' (the height
    rollover_makewhole_epochs lists it at), 'amount_now' (on the claims so far), 'amount_max', 'proof_window_open'}].
    gt_pool_close exits 3 while any is listed. Pure."""
    sv = sv or {}
    L, g = iv(sv.get('epochlen'), 400), iv(sv.get('grace'), 100)
    out = []
    for e in storage_epochs(sv):
        due = (e + 5) * L + g + iv(depth)
        if due <= iv(height):
            continue
        r = epoch_rollover_neutrality(sv, e, our_tags)
        if iv(r.get('operator_boost_weight')) <= 0:
            continue
        W, w = epoch_credits(sv, e)
        r0 = rollover_neutrality(W, w, our_tags, r['P0'], [], r['cap'], r['M'], r['beta'], r.get('base', 100))
        cl = set(r['claimed'])
        for t in sorted(W):
            if t in cl or not is_ours(t, our_tags):
                continue
            one = rollover_neutrality(W, w, our_tags, r['P0'], [t], r['cap'], r['M'], r['beta'], r.get('base', 100))
            if one['D'] - r0['D'] > 0:
                cl.add(t)
        rmax = rollover_neutrality(W, w, our_tags, r['P0'], sorted(cl), r['cap'], r['M'], r['beta'], r.get('base', 100))
        pw = (e + 1) * L + g > iv(height)
        if pw or rmax['amount'] > 0:
            out.append({'epoch': e, 'due_height': due, 'amount_now': r['amount'], 'amount_max': rmax['amount'],
                        'proof_window_open': pw})
    return out


def credit_weight_now(sv, f, h):
    """R34i-A1-F1: the weight gt_pool v4 credit() (lines 30-110) gives ONE miniblock of tag f at height h when its proof
    executes against storage sv: 0 when the tag is not credited (no tag_<f>, or rh_<f> > h + grace, line 35), else
    100 + the boost, read from the current state (s_, since_, ul_) when since_ < h, else from the snapshot (ps_,
    psince_, pul_) snap() keeps (lines 52-58, Unlock line 95 / Lock line 79). A missing S counts as the full stake
    (an upper bound on the boost). Pure."""
    sv = sv or {}
    L, G = iv(sv.get('epochlen'), 400), iv(sv.get('grace'), 100)
    h = int(h)
    if 'tag_' + f not in sv or iv(sv.get('rh_' + f)) > h + G:
        return 0
    p = '' if iv(sv.get('since_' + f)) < h else 'p'
    s, c, ul = iv(sv.get(p + 's_' + f)), iv(sv.get(p + 'since_' + f)), iv(sv.get(p + 'ul_' + f))
    S = iv(sv.get('S'))
    return weight(s, S if S > 0 else max(s, 1), c, ul, h, L)


def boost_unproven(sv, our_tags, height, depth=0, mined=None):
    """R34i-A1-F1: the epochs where a block of ours that is NOT proven yet would still be credited WITH a boost by a
    later proof. Proofs have no signer rule and stay open while BLOCK_HEIGHT() < (e + 1) L + grace (pproc line 150);
    after an Unlock (snap at line 95) a block mined before ul_ is weighed with the locked snapshot, so a proof sent
    after gt_pool_close ends can create a direct make-whole that neither makewhole_due (closed proof windows only) nor
    rollover_pending (storage epochs with a boost already credited) lists. For every tag of ours and every height
    h <= height of an epoch whose proof window is open at `height` with depth blocks of margin ((e + 1) L + grace +
    depth > height: at that height makewhole_due, depth 0, already lists a proven one), not proven (no pr<h>) and
    credit_weight_now > 100. mined = {tag: [heights whose blocks carry a miniblock of that tag]} from the tag scan
    (pool_audit.blocks_at_height + tag_in_block); a tag absent from mined (or mined None) is unscanned and every
    boosted height counts (conservative). A current state that still boosts blocks after `height` (s_ > 0, since_ +
    L <= ul_ - 1, ul_ - 1 > height) adds one 'future' entry up to ul_ - 1. -> [{'epoch', 'tag', 'heights', 'first',
    'last', 'scanned', 'due_height', 'future'}]. gt_pool_close exits 3 while any is listed. Pure."""
    sv = sv or {}
    L, G, d, H = iv(sv.get('epochlen'), 400), iv(sv.get('grace'), 100), iv(depth), int(height)
    out = []
    for t in sorted(set(our_tags or ())):
        if 'tag_' + t not in sv:
            continue
        m = None if mined is None or t not in mined else {int(x) for x in mined[t] or ()}
        for e in range(max(0, (H - G - d) // L - 1), H // L + 1):
            if (e + 1) * L + G + d <= H:
                continue
            hs = [h for h in range(max(1, e * L), min((e + 1) * L - 1, H) + 1)
                  if f'pr{h}' not in sv and (m is None or h in m) and credit_weight_now(sv, t, h) > 100]
            if hs:
                out.append({'epoch': e, 'tag': t, 'heights': len(hs), 'first': hs[0], 'last': hs[-1],
                            'scanned': m is not None, 'due_height': (e + 1) * L + G + d, 'future': False})
        s, since, ul = iv(sv.get('s_' + t)), iv(sv.get('since_' + t)), iv(sv.get('ul_' + t))
        lo = max(H + 1, since + L)
        if s > 0 and ul - 1 >= lo and credit_weight_now(sv, t, lo) > 100:
            e1 = (ul - 1) // L
            out.append({'epoch': lo // L, 'tag': t, 'heights': ul - lo, 'first': lo, 'last': ul - 1, 'scanned': False,
                        'due_height': (e1 + 1) * L + G + d, 'future': True})
    return out


def lock_window(locks, epochlen):
    """R34d audit round 2 R2-C: the epochs an operator lock can boost: a stake weighs extra in every block from its
    Lock height + epochlen (credit line 80: matured one epoch) up to ul_ - 1 (tierf 0 from h >= ul_), so the epochs
    (first h + L) // L .. (latest end - 1) // L, the end being unlock_from (= ul_, extend-only) or h + tier. Not only
    the epochs a cycle measures. locks = the lock-exercise record's locks ({h, tier, unlock_from}). -> [epoch]. Pure."""
    L = iv(epochlen)
    ls = [x for x in (locks or []) if isinstance(x, dict) and x.get('h') is not None]
    if not ls or L <= 0:
        return []
    end = max(iv(x.get('unlock_from'), iv(x.get('h')) + iv(x.get('tier'), OPERATOR_MAX_TIER)) for x in ls)
    return list(range((min(iv(x.get('h')) for x in ls) + L) // L, (end - 1) // L + 1))


def window_due(locks, epochlen, grace, height, depth=0):
    """the lock_window epochs whose proof window has closed by `height` ((e + 1) L + grace + depth <= height: no proof
    can change W / TW of e any more, so the make-whole of e is final). R34g-A1-F3: depth = the blocks below the tip the
    deadline block must be before the epoch counts as final (gt_pool_cycle passes gt_cycle.REORG_DEPTH, STABLE_LIMIT
    8: a reorg of the last pre-deadline blocks can still change W / TW); 0 keeps the bare deadline. Pure."""
    L, g = iv(epochlen), iv(grace, 100)
    return [e for e in lock_window(locks, L) if (e + 1) * L + g + iv(depth) <= iv(height)]


def storage_epochs(sv):
    """every epoch with a credit in pool storage (W<e>_<tag> keys). Pure."""
    out = set()
    for k in (sv or {}):
        if k[:1] == 'W' and '_' in k and k[1:].split('_')[0].isdigit():
            out.add(int(k[1:].split('_')[0]))
    return sorted(out)


def makewhole_epochs(sv, our_tags, height, depth=0):
    """R34d audit round 2 R2-C: the epochs of pool storage whose proof window has closed by `height` and in which our
    tags carry a boost weight next to an external credit (epoch_neutrality: B > 0 and an external): a make-whole may
    be owed there, whether or not a cycle measured the epoch (an outsider proving its own blocks also credits our
    boosted miniblocks). Independent of any lock record (a relaunch, gt_pool_close). depth as window_due (R34g-A1-F3).
    Pure."""
    L, g = iv((sv or {}).get('epochlen'), 400), iv((sv or {}).get('grace'), 100)
    out = []
    for e in storage_epochs(sv):
        if (e + 1) * L + g + iv(depth) > iv(height):
            continue
        n = epoch_neutrality(sv, e, our_tags)
        if n['operator_boost_weight'] > 0 and n['externals']:
            out.append(e)
    return out


def makewhole_due(sv, our_tags, height, depth=0):
    """R34d audit round 2 R2-C (v4): the make-whole deposits still owed from storage alone: for every makewhole_epochs
    epoch e and external x, owed - mw<e>_<x> (the escrow already deposited, by anyone) when > 0, with the boosted tag of
    ours that pays it. -> [{'epoch', 'x', 'amount', 'owed', 'mw', 'payer_tag'}]. Pure."""
    out = []
    for e in makewhole_epochs(sv, our_tags, height, depth):
        n = epoch_neutrality(sv, e, our_tags)
        payer = (n['boosted'] or [None])[0]
        for x, v in sorted(n['owed'].items()):
            mw = iv((sv or {}).get(f'mw{e}_{x}'))
            if v['owed'] > mw:
                out.append({'epoch': e, 'x': x, 'amount': v['owed'] - mw, 'owed': v['owed'], 'mw': mw, 'payer_tag': payer})
    return out


def r4_reasons(r4):
    """the gate decision recomputed from the r4 record's own fields (check_exercise: r4.ok must equal it). Pure."""
    out = []
    if r4.get('externals_in_pool_contracts') is None:
        out.append('externals unknown (no gt_external record)')
    elif iv(r4.get('externals_in_pool_contracts')):
        out.append('external accounts in our pool contracts')
    if iv(r4.get('externals_registered'), 1):
        out.append('external tags registered in the pool')
    if iv(r4.get('externals_credited'), 1):
        out.append('external credited tags')
    if iv(r4.get('operator_stake_with_external'), 1):
        out.append('operator stake already locked next to an external')
    if r4.get('tier') is not None and iv(r4.get('tier')) > OPERATOR_MAX_TIER:
        out.append('operator tier above the shortest')
    if r4.get('surplus_cap') is None:
        out.append('no WS2 surplus')
    elif iv(r4.get('amount')) > iv(r4.get('surplus_cap')):
        out.append('amount above the surplus')
    if iv(r4.get('amount')) <= 0:
        out.append('amount must be > 0')
    return out


def r4_gate(amount, who, ext_record, sizing, sv=None, our_tags=(), epochs=(), scid_prefix=None, network='mainnet', tier=None):
    """the R4 operator-neutral decision for one operator Lock of `amount` by wallet `who` (tier: v4 T, None on v3). Pure.
    ok only when: gt_external saw 0 external accounts in our pool contracts, storage shows 0 external tags registered
    and 0 external credited tags in `epochs`, our stake already locked next to an external is 0 (measured), the tier is
    the shortest (v4), and amount <= the WS2 sizing surplus. -> dict (the record's r4 field)."""
    reasons = []
    ext_acc = external_pool_accounts(ext_record, scid_prefix) if ext_record is not None else None
    ext_cr = external_credited(sv or {}, our_tags, epochs)
    ext_reg = external_registered(sv or {}, our_tags)
    op_ext = operator_stake(sv or {}, our_tags) if ext_reg else 0
    cap = sizing_surplus(sizing, who)
    if ext_record is None:
        reasons.append('no gt_external record (harness/runtime/gt_external_mainnet.json): externals unknown')
    elif ext_acc:
        reasons.append(f'gt_external: {ext_acc} external account(s) in our pool contracts')
    if ext_reg:
        reasons.append(f'{len(ext_reg)} external tag(s) registered in the pool: an operator boost would be paid from their work')
    if ext_cr:
        reasons.append(f'external credited tags in epochs {sorted(ext_cr)}')
    if op_ext:
        reasons.append(f'operator stake {op_ext} already locked next to an external: make-whole duty open, no new lock')
    if tier is not None and int(tier) > OPERATOR_MAX_TIER:
        reasons.append(f'operator tier {tier} above {OPERATOR_MAX_TIER}: a v4 lock cannot be undone before ul_')
    if cap is None:
        reasons.append('no WS2 sizing surplus (gt_sizing_last.json surplus_atomic): the lock cap is unknown')
    elif amount > cap:
        reasons.append(f'amount {amount} above the sizing surplus {cap}')
    if amount <= 0:
        reasons.append('amount must be > 0')
    return {'rule': 'R4 operator-neutral (LK-5, B1): operator locks only with 0 external tags registered or credited, on the '
                    'shortest tier, capped by the WS2 surplus; every later epoch with an external credit is made whole',
            'network': network, 'who': who, 'label': 'ours', 'amount': amount, 'tier': tier, 'max_operator_tier': OPERATOR_MAX_TIER,
            'surplus_cap': cap, 'externals_in_pool_contracts': ext_acc, 'externals_registered': len(ext_reg),
            'externals_credited': sum(len(v) for v in ext_cr.values()), 'external_credited_epochs': sorted(ext_cr),
            'operator_stake_with_external': op_ext, 'ok': not reasons, 'reasons': reasons}


def exercise_epoch(sv, e, our_tags, lockers, paid=None, txids=None):
    """one epoch of a lock-exercise record, from pool storage: the credit figures by tag label, P0, cap, the operator
    boost weight, the make-whole owed / paid per external, the realized transfer of each locker tag. paid / txids
    {16-hex tag: atomic / txid}. Every figure is computed by FULL tag; the record keys it by the tag's label (R34g-P3-F2:
    the 8-hex prefix, the 12-hex prefix where two tags of the epoch share 8 hex digits, so an outside tag ground to our
    8-hex prefix never merges with ours). Pure (the record holds labels only)."""
    W, w = epoch_credits(sv, e)
    n = epoch_neutrality(sv, e, our_tags)
    paid, txids = paid or {}, txids or {}
    lb = tag_label_map(set(W) | set(w) | set(n['owed']) | set(lockers or ()) | set(paid) | set(txids))
    owed = {lb(x): v['owed'] for x, v in n['owed'].items()}
    pd = {lb(x): iv(paid.get(x)) for x in n['owed']}
    tr = {lb(t): round(realized_transfer(W, w, t), 6) for t in lockers if t in W}
    esc = None
    if iv((sv or {}).get('ver')) >= 4:        # GT-B86: the on-chain escrow of every external, as storage holds it
        esc = {lb(x): {'mw': iv((sv or {}).get(f'mw{e}_{x}')), 'mp': iv((sv or {}).get(f'mp{e}_{x}'))} for x in n['owed']}
    eff = {x: min(pd[x], esc[x]['mw']) if esc is not None else pd[x] for x in pd}   # v4: paid = what the escrow holds
    return {'escrow': esc, 'epoch': e, 'P0': n['P0'], 'cap': n['cap'], 'TW': n['TW'], 'credits': sum(w.values()),
            'W': {lb(t): v for t, v in sorted(W.items())}, 'w': {lb(t): v for t, v in sorted(w.items())},
            'ours': sorted(lb(t) for t in W if is_ours(t, our_tags)), 'external_credited': sorted(lb(x) for x in n['externals']),
            'operator_boost_weight': n['operator_boost_weight'],
            'operator_stake_boosted': sum(iv((sv or {}).get(f's_{t}')) for t in n['boosted']),
            'owed': owed, 'paid': pd, 'makewhole_tx': {lb(x): str(t)[:12] for x, t in txids.items()},
            'shortfall_atomic': n['shortfall_atomic'], 'makewhole_paid_atomic': sum(min(eff[x], owed[x]) for x in owed),
            'net_external_transfer_atomic': sum(max(0, owed[x] - eff[x]) for x in owed),
            'realized_transfer_by_tag': tr, 'realized_transfer': max(tr.values()) if tr else None}


def exercise_rollover(sv, e, our_tags, rollover_h=None, paid=0, txid=None, epochlen=None, grace=None, fund_epoch=None,
                      fund_h=None, confirm=None):
    """R34g-A3-F1: the 'rollover_makewhole' part of a v4 epoch record, from pool storage: the claimer labels, M, beta,
    L_act / L_cf / need_net / amount (epoch_rollover_neutrality), whether it is required, the Rollover block height
    and the pot Rollover fed (target_epoch, rollover_target), and what was paid with its 12-hex txid. R34h-A1-F3:
    fund_epoch (default target_epoch) is the pot the make-whole Fund goes to; later than target_epoch, rollover_plan
    names the pots no longer reachable (unreachable_net, lost_pots) and the smaller fund_amount for the open ones;
    short_atomic = the unpaid part of fund_amount + unreachable_net. fund_h = the height the Fund was sent at;
    confirm = how the playbook confirmed it (R34h-A1-F5: 'block' = its own block's inS / Fs<f> delta). Pure."""
    sv = sv or {}
    r = epoch_rollover_neutrality(sv, e, our_tags)
    W, w = epoch_credits(sv, e)
    lab = tag_label_map(set(W) | set(w))
    L, g = iv(epochlen if epochlen is not None else sv.get('epochlen'), 400), iv(grace if grace is not None else sv.get('grace'), 100)
    req = rollover_required(r)
    pd = iv(paid)
    s = rollover_target(e, rollover_h, L, g)
    pl = rollover_plan(r, s, s if fund_epoch is None else max(iv(fund_epoch), s))
    if fund_epoch is not None and iv(fund_epoch) < s:
        pl = dict(pl, fund_epoch=iv(fund_epoch))          # a Fund into an earlier pot: check_exercise FAILs it
    return {'claimed': sorted(lab(t) for t in r['claimed']), 'M': r['M'], 'beta': r['beta'], 'L_act': r['L_act'],
            'L_cf': r['L_cf'], 'D': r['D'], 'need_net': r['need_net'], 'amount': r['amount'], 'required': req,
            'externals_registered': r['externals_registered'], 'rolled': r['rolled'], 'L_storage': r['L_storage'],
            'rollover_h': rollover_h, 'target_epoch': s, 'fund_epoch': pl['fund_epoch'], 'fund_amount': pl['amount'],
            'unreachable_net': pl['unreachable_net'] if req else 0, 'lost_pots': pl['lost_pots'] if req else [],
            'fund_h': fund_h, 'confirm': confirm, 'paid': pd, 'fund_tx': str(txid)[:12] if txid else None,
            'short_atomic': max(0, pl['amount'] - pd) + pl['unreachable_net'] if req else 0}


def rollover_problems(tag, e, rm, L, g):
    """R34g-A3-F1: check_exercise's recomputation of one epoch's rollover make-whole from the record's own figures
    (W / w / ours / P0 / cap and rm.claimed): -> (problems, short atomic counted in net_external_transfer_atomic). Pure."""
    P = []
    if iv(rm.get('M'), -1) != V4_M or iv(rm.get('beta'), -1) != V4_BETA:
        P.append(f"{tag}: rollover make-whole M {rm.get('M')} / beta {rm.get('beta')} != the v4 contract's {V4_M} / {V4_BETA}")
    cl = list(rm.get('claimed') or [])
    if set(cl) - set(e['W']):
        P.append(f'{tag}: rollover make-whole names a claimer that is not credited')
    r = rollover_neutrality(e['W'], e['w'], e['ours'], e['P0'], cl, e.get('cap', 30), V4_M, V4_BETA)
    for k in ('L_act', 'L_cf', 'need_net', 'amount'):
        if iv(rm.get(k), -1) != r[k]:
            P.append(f'{tag}: rollover make-whole {k} {rm.get(k)} != recomputed {r[k]}')
    if iv(rm.get('L_storage'), -1) != r['L_act']:
        P.append(f"{tag}: the leftover storage holds ({rm.get('L_storage')}) != P0 - the stated claims ({r['L_act']}): the "
                 'claimer set is wrong')
    n = neutrality(e['W'], e['w'], e['ours'], e['P0'], e.get('cap', 30))
    req = rollover_required({**r, 'operator_boost_weight': n['operator_boost_weight'], 'externals': n['externals'],
                             'externals_registered': rm.get('externals_registered')})
    if rm.get('externals_registered') is None:
        P.append(f'{tag}: rollover make-whole without externals_registered')
    if bool(rm.get('required')) != req:
        P.append(f"{tag}: rollover make-whole required {rm.get('required')} != recomputed {req}")
    short = 0
    if req:
        s = rollover_target(e['epoch'], rm.get('rollover_h'), L, g)
        f = iv(rm.get('fund_epoch'), -1)
        if f < s:
            P.append(f"{tag}: rollover make-whole Fund({rm.get('fund_epoch')}) is not the pot Rollover({e['epoch']}) "
                     f"fed ({s})")
            short = r['amount']
        else:
            # R34h-A1-F3: a Fund into a later pot (the pass ran after the Fund(s) window) reaches only f .. s + M - 1
            pl = rollover_plan(r, s, f, V4_BETA)
            fa = iv(rm.get('fund_amount'), r['amount'] if f == s else -1)
            if fa != pl['amount']:
                P.append(f"{tag}: rollover make-whole fund_amount {rm.get('fund_amount')} != recomputed {pl['amount']} "
                         f"for Fund({f})")
            if iv(rm.get('unreachable_net')) != pl['unreachable_net']:
                P.append(f"{tag}: rollover make-whole unreachable_net {rm.get('unreachable_net')} != recomputed "
                         f"{pl['unreachable_net']}")
            short = max(0, pl['amount'] - iv(rm.get('paid'))) + pl['unreachable_net']
            if pl['unreachable_net']:
                P.append(f"{tag}: rollover make-whole Fund({f}) after the Fund({s}) window: pots {pl['lost_pots']} "
                         f"unreachable, {pl['unreachable_net']} atomic lost to them (R34h-A1-F3)")
        if iv(rm.get('paid')) and not rm.get('fund_tx'):
            P.append(f'{tag}: a rollover make-whole Fund without its txid')
        if short:
            P.append(f'{tag}: outside miners short {short} atomic of the leftover the boost kept from later pots '
                     '(rollover make-whole not paid)')
    if iv(rm.get('short_atomic'), -1) != short:
        P.append(f"{tag}: rollover make-whole short_atomic {rm.get('short_atomic')} != recomputed {short}")
    return P, short


def summarize(epochs):
    """the lock-exercise neutrality summary over its epoch records (check_exercise recomputes it). Pure."""
    ext = [x for x in epochs if x.get('external_credited')]
    return {'epochs': len(epochs), 'external_epochs': len(ext),
            'operator_boost_weight_with_external': sum(iv(x.get('operator_boost_weight')) for x in ext),
            'operator_stake_with_external': max([iv(x.get('operator_stake_boosted')) for x in ext if iv(x.get('operator_boost_weight'))] or [0]),
            'shortfall_atomic': sum(iv(x.get('shortfall_atomic')) for x in epochs),
            'makewhole_paid_atomic': sum(iv(x.get('makewhole_paid_atomic')) for x in epochs),
            'net_external_transfer_atomic': sum(iv(x.get('net_external_transfer_atomic')) for x in epochs)}


# ───────────────────────────── record checks ─────────────────────────────
_PRIV = (re.compile(r'(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])'), re.compile(r'(?<![0-9a-fA-F])[0-9a-fA-F]{66}(?![0-9a-fA-F])'),
         privkit.ADDR_RX)


def privacy_problems(rec):
    blob = json.dumps(rec)
    out = []
    for rx, what in zip(_PRIV, ('a 64-hex id', 'a 66-hex key', 'an address')):
        if rx.search(blob):
            out.append(f'the record holds {what}')
    if '/Users/' in blob or '/private/' in blob:
        out.append('the record holds a local path')
    if re.search(r'"tag(8)?": "[0-9a-f]{16}"', blob):
        out.append('the record holds a full 16-hex tag')
    return out


def record_problems(rec):
    """R34g-P3-F4: a pool record the tooling writes: privacy_problems plus the label rule (pool_ids.problems: no 64-hex
    id, no 16-hex tag anywhere; 12-hex prefixes and labels only). Pure."""
    return privacy_problems(rec) + [p for p in _ids().problems(rec) if p not in privacy_problems(rec)]


def check_preflight(rec):
    """the independent check of the DVM sim pre-flight record. -> [problem]. Pure."""
    P = []
    st, mem = rec.get('storage') or {}, rec.get('members') or {}
    S, L = iv(st.get('S')), iv(st.get('epochlen'), 400)
    if iv(st.get('ver')) != 4:
        P.append('storage ver is not 4')
    if not S:
        P.append('no S in storage')
        return P
    if sorted(iv(x) for x in rec.get('tiers', [])) != list(TIERS):
        P.append('tiers are not 2000/8000/32000/128000')
    if iv(rec.get('install_storage_gas')) > 18500 or iv(rec.get('install_storage_gas')) <= 0:
        P.append(f"install storage gas {rec.get('install_storage_gas')} not in (0, 18500]")
    # replay every Lock: the contract's acceptance, ul', the lkb increment
    state, lkb, used, events = {}, 0, set(), []
    extended_nothing = False
    for lk in rec.get('locks', []):
        who = lk['who']
        if who not in state and lk.get('ok') and (iv(lk['s_before']) or iv(lk['ul_before'])):
            P.append(f'lock {who}: the first lock does not start from s 0, ul 0 (Register)')
        s, ul = state.get(who, (0, 0))
        r = lock_step(s, ul, lkb, iv(lk['h']), iv(lk['T']), iv(lk['deposit']))
        if (r is not None) != bool(lk.get('ok')):
            P.append(f"lock {who}@{lk['h']} T {lk['T']}: rule says {'ok' if r else 'refused'}, record {lk.get('ok')}")
            continue
        if r is None:
            continue
        s2, ul2, lkb, inc = r
        if (s2, ul2, inc) != (iv(lk['s_after']), iv(lk['ul_after']), iv(lk['lkb_increment'])):
            P.append(f"lock {who}@{lk['h']}: s/ul/inc {s2}/{ul2}/{inc} != record {lk['s_after']}/{lk['ul_after']}/{lk['lkb_increment']}")
        if ul2 < ul:
            P.append(f'lock {who}: ul decreased (extend-only)')
        if s > 0 and ul2 == ul:
            extended_nothing = True
        state[who] = (s2, ul2)
        used.add(iv(lk['T']))
        events.append((iv(lk['h']), 1, len(events), who, s2, ul2))      # the record's s_after / ul_after (checked above)
    if lkb != iv(st.get('lkb')):
        P.append(f"lkb {st.get('lkb')} != the replayed sum of increments {lkb}")
    if used != set(TIERS):
        P.append(f'not every tier was locked: {sorted(used)}')
    if not extended_nothing:
        P.append('no top-up inside a longer commitment (extend-only not exercised)')
    # Unlock: accepted exactly from ul, the stake returned in full; one early refusal and one matured unlock
    early = matured = 0
    for u in rec.get('unlocks', []):
        s_now = state.get(u['who'], (0, 0))[0]
        want = unlock_ok(s_now, iv(u['ul']), iv(u['h']))
        if want != bool(u.get('ok')):
            P.append(f"unlock {u['who']}@{u['h']}: rule {want}, record {u.get('ok')}")
        if u.get('ok'):
            if iv(u.get('returned')) != s_now:
                P.append(f"unlock {u['who']}: returned {u.get('returned')} != stake {s_now}")
            state[u['who']] = (0, state[u['who']][1])
            events.append((iv(u['h']), 0, len(events), u['who'], 0, None))
            matured += 1
        elif s_now > 0 and iv(u['h']) < iv(u['ul']):
            early += 1
    if not early or not matured:
        P.append(f'unlock coverage: {early} early refusals, {matured} matured unlocks (need >= 1 each)')
    stk = sum(iv(m.get('s')) for m in mem.values())
    if stk != iv(st.get('stk')) or stk != sum(v[0] for v in state.values()):
        P.append(f"stk {st.get('stk')} != sum s_ {stk} / replayed {sum(v[0] for v in state.values())}")
    # weights: every credited miniblock group. R34c AP1-01: the contract weighs block h with the state after block
    # h - 1 (snap_state over the replayed Lock/Unlock sequence at the proof height ph); an event in the proof's own
    # block may execute before or after the proof, so both orders are accepted. Never above the at-block weight; equal
    # to it unless the member changed its lock in two or more blocks in [h, ph] (limit L8)
    seqs = {}
    for eh, _, _, who, s2, ul2 in sorted(events):      # by height; an Unlock before a Lock in the same block
        sq = seqs.setdefault(who, [])
        if ul2 is None:                                 # Unlock: s = 0, ul unchanged
            ul2 = sq[-1][3] if sq else 0
        sq.append((eh, s2, eh, ul2))
    G = iv(st.get('grace'), 100)
    for x in rec.get('weights', []):
        h = iv(x['h'])
        m = mem.get(x['who']) or {}
        if 'rh' not in m:
            P.append(f"weight {x['who']}@{h}: the member record has no registration height rh (AP2-01)")
        elif not registered_by(m.get('rh'), h, G):
            P.append(f"weight {x['who']}@{h}: credited though registered at {m['rh']} > h + grace {h + G} (AP2-01)")
        f = tier_f(h + iv(x['remaining']), h)
        if f != iv(x['f']):
            P.append(f"weight {x['who']}@{h}: f {x['f']} != tier_f {f}")
        want = 100 + (min(100 * iv(x['s']) // S, 100) * f // 100 if x.get('mature') else 0)
        if want != iv(x['wt']) or iv(x['wt']) > 200:
            P.append(f"weight {x['who']}@{x['h']}: {x['wt']} != {want}")
    P += replay_weight_problems(seqs, rec.get('weights', []), S, L)
    # the epoch: W/TW sums, transfer bound, cap
    W = {n: iv(m.get('W')) for n, m in mem.items() if iv(m.get('W'))}
    w = {n: iv(m.get('w')) for n, m in mem.items() if iv(m.get('w'))}
    if sum(W.values()) != iv(st.get('TW')):
        P.append(f"sum W {sum(W.values())} != TW {st.get('TW')}")
    for n in W:
        tr = realized_transfer(W, w, n)
        if tr > TRANSFER_BOUND + 1e-12:
            P.append(f'{n}: transfer {tr:.6f} > {TRANSFER_BOUND:.6f}')
    P0, cap = iv(st.get('P0')), iv(st.get('cap'), 30)
    for n, m in mem.items():
        c = iv(m.get('claim'))
        if c > P0 * cap // 100:
            P.append(f'{n}: claim {c} above the {cap} % cap of {P0}')
        if W.get(n) and c != min(P0 * W[n] // max(1, iv(st.get('TW'))), P0 * cap // 100):
            P.append(f'{n}: claim {c} != min(P0 W / TW, cap)')
        if m.get('label') != 'ours':
            P.append(f'{n}: not labelled ours')
    # R4 (B1): measured, never a literal. The pre-flight epoch's neutrality from its own members (all ours: 0 owed),
    # and the drill: an operator-boosted epoch with an outside member against the same chain unboosted, on the contract
    if 'r4' in rec:
        P.append('the record carries an r4 literal: neutrality is computed from the members, not stated')
    ours = [n for n, m in mem.items() if m.get('label') == 'ours']
    nm = neutrality({n: m.get('W') for n, m in mem.items()}, {n: m.get('w') for n, m in mem.items()}, ours, P0, cap)
    if nm['externals'] or nm['shortfall_atomic']:
        P.append(f"pre-flight epoch: {len(nm['externals'])} non-ours member(s), shortfall {nm['shortfall_atomic']}")
    P += check_drill(rec.get('r4_drill'))
    P += check_audit_input(rec.get('audit_input'), rec)
    return P + privacy_problems(rec)


def replay_weight_problems(seqs, weights, S, L):
    """R34c AP1-01: each credited weight {who, h, ph (proof height), wt} against the replayed Lock/Unlock sequences
    {who: [(event height, s, since, ul)]}: wt must be the snapshot weight snap_state gives at ph (or at ph - 1: an
    event in the proof's own block may execute after it), never above the at-block weight, and equal to it unless the
    member changed its lock in two or more blocks in [h, ph] (limit L8). -> [problem]. Pure."""
    P = []
    for x in weights:
        h, ph = iv(x['h']), iv(x.get('ph'), -1)
        if ph < 0:
            P.append(f"weight {x['who']}@{h}: no proof height (ph)")
            continue
        sq = seqs.get(x['who'], [])
        cands = {_wst(snap_state(sq, h, H), S, h, L) for H in (ph, ph - 1)}
        if iv(x['wt']) not in cands:
            P.append(f"weight {x['who']}@{h}: {x['wt']} != the replayed snapshot weight {sorted(cands)} (AP1-01)")
        ab = _wst(at_block(sq, h), S, h, L)
        nchg = len({eh for eh, *_ in sq if h <= eh <= ph})
        if iv(x['wt']) > ab or (nchg <= 1 and iv(x['wt']) != ab):
            P.append(f"weight {x['who']}@{h}: {x['wt']} vs the at-block weight {ab} with {nchg} lock block(s) in [h, ph] (AP1-01 / L8)")
    return P


def _wst(st, S, h, L):
    """weight() of a (s, since, ul) state at block h. Pure."""
    s, since, ul = st
    return weight(s, S, since, ul, h, L)


def check_drill(d):
    """the R4 make-whole drill (dvm/r34_pool_v4_test.go TestR34PoolV4OperatorNeutralDrill): the SAME blocks credited
    twice on the contract, once with the operator tags locked and boosted, once unlocked. neutrality() over the boosted
    epoch's W / w / P0 must owe each outside member exactly its unboosted on-chain claim minus its boosted one, and the
    drill must show a real shortfall (else it proves nothing). -> [problem]. Pure."""
    if not isinstance(d, dict):
        return ['no r4_drill (the make-whole formula is not measured against the contract)']
    P = []
    b, u = d.get('boosted') or {}, d.get('unboosted') or {}
    ours = d.get('ours') or []
    if iv(b.get('P0')) != iv(u.get('P0')) or not iv(b.get('P0')):
        P.append(f"drill: P0 differs or is 0 ({b.get('P0')} vs {u.get('P0')})")
    n = neutrality(b.get('W'), b.get('w'), ours, b.get('P0'), b.get('cap', 30))
    if not n['externals'] or not n['operator_boost_weight']:
        P.append('drill: no outside member or no operator boost (nothing measured)')
    for x, v in n['owed'].items():
        cb, cu = iv((b.get('claims') or {}).get(x), -1), iv((u.get('claims') or {}).get(x), -1)
        if cb != v['entitled'] or cu != v['counterfactual']:
            P.append(f'drill {x}: formula entitled/counterfactual {v["entitled"]}/{v["counterfactual"]} != contract claims {cb}/{cu}')
        if v['owed'] != cu - cb or v['owed'] <= 0:
            P.append(f'drill {x}: owed {v["owed"]} != unboosted - boosted claim {cu - cb} (or no shortfall)')
    if iv(d.get('owed_atomic'), -1) != n['shortfall_atomic']:
        P.append(f"drill: owed_atomic {d.get('owed_atomic')} != recomputed {n['shortfall_atomic']}")
    return P


def _pool_audit():
    import importlib.util as _iu
    sp = _iu.spec_from_file_location('pool_audit_v4', ROOT / 'harness/gametheory/pool_audit.py')
    m = _iu.module_from_spec(sp)
    sp.loader.exec_module(m)
    return m


def block_binding_problems(blocks, proven, mcount=10):
    """R34f-P1-F4: [problem] for each proven height whose audited blob is not bound (check_audit_input). blocks =
    {h: {'blob', 'txcount', 'binding'}}. Pure."""
    import hashlib
    P = []
    for h in proven:
        b = blocks.get(int(h)) or {}
        bd = b.get('binding')
        if not isinstance(bd, dict):
            P.append(f'block {h}: no binding to the proven id (b{h} / tip{h + 1})')
            continue
        try:
            got = hashlib.sha3_256(bytes.fromhex(str(b.get('blob') or ''))).hexdigest()
        except ValueError:
            got = ''
        want = str(bd.get('pseudo_sha3_12') or '').lower()
        if len(want) != 12 or not got.startswith(want):
            P.append(f'block {h}: SHA3 of the audited bytes {got[:12]} is not the bound {want[:12]}')
        if bd.get('kind') not in ('b', 'tip') or len(str(bd.get('id12') or '')) != 12:
            P.append(f'block {h}: binding names no proven id (kind {bd.get("kind")!r})')
        if not 0 <= iv(bd.get('pseudo_bytes_changed'), -1) <= 8 * int(mcount):
            P.append(f'block {h}: pseudonymization changed {bd.get("pseudo_bytes_changed")} bytes (more than the {mcount} Flags fields)')
    return P


def check_audit_input(ai, rec):
    """B2: harness/gametheory/pool_audit.py audits the pre-flight epoch from the contract's full storage (GetSC form),
    its balance, the proven blocks' bytes and the Lock/Unlock history, exactly as on mainnet; it must PASS with the v4
    path (tierf weights, the stk / lkb / ul_ identities) and agree with the record's TW and claims. R34f R3-F3: the
    verdict must be PASS (UNVERIFIED is refused) and the history must carry exec_h for every proven height.
    R34f-P1-F4: every proven height's block must carry its binding (dvm p4Binding): SHA3-256 of the blob audited here
    must start with pseudo_sha3_12, kind must be b / tip, and at most 8 bytes per miniblock (the Flags tag field) may
    differ from the original. What binds the original bytes to the proven id is the writer's check with the full values
    (SHA3(original) == b<h> / tip<h + 1>, else the record is not written); the record holds 12-hex prefixes only and
    the pseudonymized bytes (no full id, no tag), so this gate shows the audited bytes are the ones the writer bound,
    not the binding itself (limit stated in gametheory/contracts/gt_pool.md, L8 row). -> [problem]."""
    if not isinstance(ai, dict):
        return ['no audit_input: pool_audit was not run on the pre-flight']
    PA = _pool_audit()
    blocks = {int(h): b for h, b in (ai.get('blocks') or {}).items()}
    res = PA.audit_state(ai.get('storage') or {}, iv(ai.get('balance')), iv(rec.get('epoch')), None,
                         lambda h: {'blob': blocks[h]['blob'], 'block_header': {'txcount': blocks[h]['txcount']}},
                         history=ai.get('history'))
    P = [f'pool_audit: {x}' for x in res['problems']]
    # R34f R3-F3: the gate needs a PASS; an UNVERIFIED audit (a credit no source could weigh) is not one, and the
    # pre-flight history must name the proof height (exec_h) of every proven height, so nothing is left to storage
    if res.get('verdict') != 'PASS':
        P.append(f"pool_audit verdict {res.get('verdict')}, not PASS" +
                 (f": unverified {list(res.get('unverified') or [])[:3]}" if res.get('unverified') else ''))
    st0, L = ai.get('storage') or {}, iv((ai.get('storage') or {}).get('epochlen'), 400)
    eh = {str(k) for k in ((ai.get('history') or {}).get('exec_h') or {})}
    pr = sorted(int(k[2:]) for k in st0 if k.startswith('pr') and k[2:].isdigit() and int(k[2:]) // L == iv(rec.get('epoch')))
    miss = [h for h in pr if str(h) not in eh]
    if miss:
        P.append(f'pre-flight history: no exec_h (proof height) for proven height(s) {miss[:5]}')
    P += block_binding_problems(blocks, pr, iv(st0.get('mcount'), 10))
    if res.get('version') != 4 or not res.get('v4'):
        P.append('pool_audit did not take the v4 path')
    elif (res.get('v4') or {}).get('history') != 'replayed':
        # R34d AUD-P2: storage mode now applies the snapshot rule and can PASS, but the sim pre-flight holds every
        # Lock/Unlock it sent, so its audit must replay the full history (the stronger check: lkb == replayed sum)
        P.append(f"pool_audit history {(res.get('v4') or {}).get('history')}: the pre-flight must replay its full Lock/Unlock history")
    st = rec.get('storage') or {}
    if res.get('TW') != iv(st.get('TW')) or res.get('P0') != iv(st.get('P0')):
        P.append(f"pool_audit TW/P0 {res.get('TW')}/{res.get('P0')} != record {st.get('TW')}/{st.get('P0')}")
    if sorted(res.get('claims', {}).values()) != sorted(iv(m.get('claim')) for m in (rec.get('members') or {}).values() if iv(m.get('claim'))):
        P.append('pool_audit claims differ from the record members')
    return P


def check_exercise(rec):
    """a gt_pool_cycle lock-exercise record (v3 LK-5 or v4 tiers). Pure. Every neutrality figure is RECOMPUTED from the
    epoch's own credit figures (W / w by 8-hex tag, P0, cap, ours): owed per outside member, the operator boost weight,
    and net_external_transfer_atomic = sum max(0, owed - paid) must be 0 in every epoch (B1). The r4 gate must agree with
    its own fields. v3: what a record cannot show is that a make-whole transfer arrived (DERO amounts are private).
    v4 (GT-B86): a make-whole counts only up to the escrow the pool holds for that (epoch, tag) (mw, from storage), so
    the record is chain-verifiable; pool_audit re-derives W / w / P0 and the escrow identity from the chain."""
    P = []
    lx = rec.get('lock_exercise')
    if not isinstance(lx, dict):
        return ['no lock_exercise section']
    r4 = lx.get('r4')
    locked = lx.get('locks') or []
    held = [x for x in (lx.get('held') or []) if isinstance(x, dict)]
    if not isinstance(r4, dict):
        # R34f-P3-F1: a relaunch that sent no Lock (its stake was locked by an earlier process, `held` from storage)
        # has no gate of its own to show; any other record without r4 is a problem, and the epoch / window checks
        # below still run (they were skipped before, so the missing window epochs were never named). R34g-A1-F1: a
        # record gt_pool_cycle built from storage alone (source 'storage': run without lock flags, our boost next to
        # an external in storage) sent no Lock either
        if locked or not (held or lx.get('source') == 'storage'):
            P.append('no lock_exercise.r4 field')
        r4 = None
    else:
        for k in ('operator_stake_with_external', 'externals_registered', 'externals_credited', 'label', 'ok', 'surplus_cap', 'amount'):
            if k not in r4:
                P.append(f'r4.{k} missing')
        if r4.get('label') != 'ours':
            P.append('r4.label is not ours')
        want = r4_reasons(r4)
        if bool(r4.get('ok')) != (not want):
            P.append(f"r4.ok {r4.get('ok')} contradicts its own fields ({'; '.join(want) or 'all clear'})")
    r4 = r4 if r4 is not None else {}
    if locked and not r4.get('ok'):
        P.append('a lock was sent while the R4 gate was not ok')
    if locked and r4.get('surplus_cap') is not None and sum(iv(x.get('amount')) for x in locked) > iv(r4.get('surplus_cap')):
        P.append('operator locks above the sizing surplus')
    if lx.get('pool_version') == 3 and len(locked) > 1:
        P.append('v3 exercise: more than one Lock (LK-5: never top up)')
    for x in locked:
        if x.get('tier') is not None and iv(x.get('tier')) > OPERATOR_MAX_TIER:
            P.append(f"operator lock on tier {x.get('tier')} > {OPERATOR_MAX_TIER}")
    eps = lx.get('epochs') or []
    for e in eps:
        tag = f"epoch {e.get('epoch')}"
        if not all(k in e for k in ('W', 'w', 'P0', 'ours')):
            P.append(f'{tag}: no credit figures (W, w, P0, ours): neutrality not measurable')
            continue
        if set(e['ours']) - set(e['W']):
            P.append(f'{tag}: ours lists an uncredited tag')
        # R34g-P3-F2: a label that prefixes another (an 8-hex key next to a 12-hex one, or an outside tag merged into
        # ours under one 8-hex key by an older writer) makes every recomputed figure ambiguous: named, not inferred
        coll = label_collisions(set(e['W']) | set(e['w']) | set(e['ours']) | set(e.get('owed') or {}) | set(e.get('paid') or {}))
        if coll:
            P.append(f'{tag}: tag prefix collision: labels {coll[:3]} share a prefix (tags sharing 8 hex digits are keyed by 12)')
        if sum(iv(v) for v in e['W'].values()) != iv(e.get('TW'), -1):
            P.append(f'{tag}: sum W != TW' + ('' if coll else ' (two tags merged under one label, or a missing credit)'))
        n = neutrality(e['W'], e['w'], e['ours'], e['P0'], e.get('cap', 30))
        if sorted(e.get('external_credited') or []) != n['externals']:
            P.append(f"{tag}: external_credited {e.get('external_credited')} != recomputed {n['externals']}")
        if iv(e.get('operator_boost_weight'), -1) != n['operator_boost_weight']:
            P.append(f"{tag}: operator_boost_weight {e.get('operator_boost_weight')} != recomputed {n['operator_boost_weight']}")
        owed, paid, txs = e.get('owed') or {}, e.get('paid') or {}, e.get('makewhole_tx') or {}
        v4 = iv(lx.get('pool_version')) >= 4
        esc = e.get('escrow') or {}
        if v4 and any(v['owed'] for v in n['owed'].values()) and not isinstance(e.get('escrow'), dict):
            P.append(f'{tag}: v4 epoch without its escrow figures (mw / mp from storage)')
        net = 0
        for x, v in n['owed'].items():
            if iv(owed.get(x), -1) != v['owed']:
                P.append(f"{tag}: owed {x} {owed.get(x)} != recomputed {v['owed']}")
            got = iv(paid.get(x))
            if v4:
                mw = iv((esc.get(x) or {}).get('mw'))
                if got > mw:
                    P.append(f'{tag}: make-whole to {x} stated {got} but the pool escrow holds {mw}')
                got = min(got, mw)
            net += max(0, v['owed'] - got)
            if iv(paid.get(x)) and not txs.get(x):
                P.append(f'{tag}: a make-whole payment to {x} without its txid')
        if net:
            P.append(f'{tag}: outside miners short {net} atomic of their unboosted share (make-whole not paid)')
        # R34g-A3-F1: the boost also changes the leftover Rollover spreads into later pots; a v4 epoch with our boost
        # carries its rollover make-whole once its claim window closed (the claimer set is final), recomputed here
        win = lx.get('window') if isinstance(lx.get('window'), dict) else {}
        Lw, gw = iv(win.get('epochlen'), 400), iv(win.get('grace'), 100)
        rm = e.get('rollover_makewhole')
        if v4 and n['operator_boost_weight'] and isinstance(rm, dict):
            rp, rs = rollover_problems(tag, e, rm, Lw, gw)
            P += rp
            net += rs
        elif v4 and n['operator_boost_weight'] and win.get('checked_h') is not None and \
                (iv(e.get('epoch')) + 5) * Lw + gw + iv(win.get('depth')) <= iv(win['checked_h']):
            P.append(f'{tag}: claim window closed by height {win["checked_h"]} but no rollover make-whole record (R34g-A3-F1)')
        if iv(e.get('net_external_transfer_atomic'), -1) != net:
            P.append(f"{tag}: net_external_transfer_atomic {e.get('net_external_transfer_atomic')} != recomputed {net}")
        tr = e.get('realized_transfer')
        if tr is not None and tr > TRANSFER_BOUND + 1e-9:
            P.append(f'{tag}: realized transfer {tr} > bound')
    wl = [x for x in list(locked) + held if isinstance(x, dict) and x.get('h') is not None]
    if wl:
        # R34d audit round 2 R2-C: every epoch the lock can boost whose proof window closed has its record; R34f-P3-F1:
        # the stakes a relaunch holds from storage (`held`) too
        win = lx.get('window')
        if not isinstance(win, dict) or win.get('epochlen') is None or win.get('checked_h') is None:
            P.append('lock window not recorded (window.epochlen / grace / checked_h): the make-whole of the epochs the '
                     'lock boosts but the cycle did not measure cannot be shown (R2-C)')
        else:
            have = {iv(x.get('epoch'), -1) for x in eps}
            miss = [e for e in window_due(wl, win['epochlen'], win.get('grace', 100), win['checked_h'], win.get('depth', 0))
                    if e not in have]
            if miss:
                P.append(f"lock window epochs {miss} closed by height {win['checked_h']} have no epoch record: their "
                         'make-whole was never computed (R2-C)')
    if eps and lx.get('neutrality') != summarize(eps):
        P.append(f"neutrality summary {lx.get('neutrality')} != recomputed {summarize(eps)}")
    return P + record_problems(rec)


# ───────────────────────────── integration (B3): the WS4 / WS2 inputs v4 depends on ─────────────────────────────
# v4 tierf in econsim's LOCK_TIERS form ((remaining >= blocks, max boost %), econsim.tier_max): r > 0 -> 25,
# r > 2,000 -> 50, r > 8,000 -> 75, r > 32,000 -> 100 (integer remaining)
V4_TIER_TABLE = ((1, 25), (2001, 50), (8001, 75), (32001, 100))


def integration(econsim_path=None, sizing_path=None, who=None, seed=32, rt=None):
    """the acceptance items v4 cannot satisfy alone, checked where they live: econsim's lock gates (WS4) run over the
    tier table v4 ENFORCES (V4_TIER_TABLE must equal tier_f at every boundary, stay within the 2x / 0.1716 envelope,
    and every '[lock_*]' econsim check must pass), an S chosen from lock_leverage (a record naming it), and the WS2
    sizing surplus. -> {'status': PASS | PENDING | FAIL, 'items': [...]}. PENDING names the missing input."""
    import importlib.util as _iu
    items, fail, pend = [], [], []
    ep = Path(econsim_path or ROOT / 'harness/gametheory/econsim.py')
    E = None
    try:
        sp = _iu.spec_from_file_location('econsim_int', ep)
        E = _iu.module_from_spec(sp)
        sys.path.insert(0, str(ep.parent))
        sp.loader.exec_module(E)
    except Exception as ex:  # noqa: BLE001 — an unloadable econsim is a finding, not a crash
        fail.append(f'econsim not loadable: {type(ex).__name__}: {ex}')
    need = ('tier_max', 'lock_tier_table_bound', 'lock_leverage', 'analyse')
    miss = [n for n in need if E is not None and not hasattr(E, n)]
    if E is not None and miss:
        pend.append(f'econsim has no lock gates ({", ".join(miss)}): the WS4 lock gates are not in this tree')
    elif E is not None:
        bad = [r for r in (0, 1, 2000, 2001, 8000, 8001, 32000, 32001, 128000)
               if E.tier_max(r, V4_TIER_TABLE) != tier_f(10 ** 6 + r, 10 ** 6)]
        if bad:
            fail.append(f'econsim.tier_max over the v4 table != tier_f at remaining {bad}')
        tb = E.lock_tier_table_bound(V4_TIER_TABLE)
        if not tb.get('ok'):
            fail.append(f"the v4 tier table leaves the 2x / 0.1716 envelope: {tb}")
        lv = E.lock_leverage(tables={'v4': V4_TIER_TABLE})
        items.append({'item': 'lock_leverage over the v4 table', 'rows': len(lv.get('rows', [])),
                      'S_candidates': sorted({r.get('S') for r in lv.get('rows', []) if r.get('S') is not None})})
        res = E.analyse(seed, None)
        lk = [c for c in res['checks'] if c['check'].startswith('[lock_')]
        if not lk:
            pend.append('econsim analyse() reports no [lock_*] check')
        bad_lk = [c['check'][:80] for c in lk if not c['ok']]
        if bad_lk:
            fail.append(f'econsim lock gates fail: {bad_lk}')
        items.append({'item': 'econsim lock gates', 'checks': len(lk), 'ok': len(lk) - len(bad_lk)})
        if 'v4' not in getattr(E, 'LOCK_TIERS', {}):
            pend.append('econsim LOCK_TIERS has no v4 entry: the committed lock_leverage table does not cover the tiers v4 enforces')
    rt = Path(rt or RT)
    srec = sorted(glob.glob(str(rt / 'gt_pool_v4_S_*.json')))
    if not srec:
        pend.append('no harness/runtime/gt_pool_v4_S_*.json naming the S chosen from lock_leverage (--S-source)')
    else:
        try:
            S = iv(json.loads(Path(srec[-1]).read_text()).get('S'))
            if not S_MIN <= S <= POT_CAP:     # R34g-A2-F4: the range Initialize line 15 accepts, not 1..10^13
                fail.append(f'{Path(srec[-1]).name}: S {S} out of {S_MIN:,}..10^13 (Initialize line 15)')
            items.append({'item': 'S source', 'file': Path(srec[-1]).name, 'S': S})
        except (OSError, ValueError) as ex:
            fail.append(f'S record unreadable: {ex}')
    try:
        sz = json.loads(Path(sizing_path or rt / 'gt_sizing_last.json').read_text())
    except (OSError, ValueError):
        sz = None
    cap = sizing_surplus(sz, who) if sz is not None else None
    if cap is None:
        pend.append('no WS2 surplus_atomic in gt_sizing_last.json: the R4 gate cannot open')
    items.append({'item': 'WS2 surplus', 'surplus_atomic': cap})
    status = 'FAIL' if fail else ('PENDING' if pend else 'PASS')
    return {'status': status, 'fail': fail, 'pending': pend, 'items': items, 'econsim': ep.name}


LOCKERS_HEADROOM = 100   # r34 integration (D-GT-56): S is sized so 100 lockers at full saturation stay under the bound


def choose_S(lev, bound, headroom=LOCKERS_HEADROOM):
    """r34 integration (D-GT-56): S for gt_pool v4 from the econsim evidence, never a free figure. lev = econsim
    lock_leverage over the v4 table, bound = econsim lock_supply_bound. The transfer of a tier does not depend on S
    (the boost saturates at S), so a larger S buys proportionally more lock-DERO-days per atomic of sponsor value;
    the ceiling is the supply bound: S is the LARGEST candidate with headroom x S <= the strictest (smallest)
    max_locked_atomic row, i.e. even `headroom` lockers each at full saturation stay inside what sponsor money can
    hold at the highest hurdle. Returns the S record (no file). Pure."""
    rows = [r for r in (lev or {}).get('rows', []) if r.get('table') == 'v4']
    cands = sorted({int(r['S']) for r in rows})
    floor = min((int(r['max_locked_atomic']) for r in (bound or {}).get('rows', [])), default=None)
    ok = [S for S in cands if floor is not None and headroom * S <= floor]
    S = max(ok) if ok else None
    return {'S': S, 'rule': f'largest lock_leverage candidate with {headroom} x S <= the smallest lock_supply_bound row '
                            '(transfer is independent of S; S scales the lock bought)',
            'candidates': cands, 'headroom_lockers': headroom, 'supply_bound_min_atomic': floor,
            'leverage_at_S': [{k: r[k] for k in ('commit_blocks', 'commit_days', 'lock_dero_days', 'transfer_atomic', 'lock_dero_days_per_dero')}
                              for r in rows if int(r['S']) == S],
            'residual': 'a larger S raises what an outside miner must lock for the full boost; its unboosted share loses '
                        'at most 3 - 2 sqrt 2 = 0.1716 of a pot to boosted work whatever S is (TRANSFER_BOUND)',
            'install': 'S is passed at install (sc_rpc S); the v4 install still needs the independent D-GT-37 re-audit loop'}


def outbox():
    """the live-record outbox (harness/kit/recordfence.outbox: env DERO_RECORD_OUTBOX, else ~/derohe-persist/record-outbox)"""
    import os
    return Path(os.environ.get('DERO_RECORD_OUTBOX') or Path.home() / 'derohe-persist' / 'record-outbox')


# R34g-A2-F1: the KIT gate's record names. gt_pool_cycle writes gt_pool_lockex_<net>_<ts>.json (exercise) and
# gt_pool_lockex_plan_<net>_<ts>.json (a read-only plan, not an exercise); dvm TestR34PoolV4SimPreflight writes
# gt_pool_v4_sim_preflight_<date>.json. Name order put 'mainnet' < 'plan' < 'sim', so a newest-by-name pick never
# reached a mainnet exercise while a sim or plan record existed.
EXERCISE_NAME = re.compile(r'gt_pool_lockex_(mainnet|sim)_(\d{8}T\d{6})\.json')
PLAN_NAME = re.compile(r'gt_pool_lockex_plan_(?:mainnet|sim)_\d{8}T\d{6}\.json')
PREFLIGHT_NAME = re.compile(r'gt_pool_v4_sim_preflight_(\d{8})(?:T(\d{6}))?\.json')


def gate_records(dirs):
    """R34g-A2-F1: the records the KIT gate checks, from the given directories: the newest pre-flight by the timestamp
    in its name, EVERY mainnet lock-exercise record (each one must show outside miners made whole, B1/R4, D-GT-57) and
    the newest sim exercise by timestamp; plan records are not exercises. A gt_pool_lockex_* / pre-flight name that
    fits none of the patterns is returned as a problem (never silently skipped). -> ([(kind, path)], [problem]).
    Pure apart from the directory listing."""
    pf, sim, todo, probs = [], [], [], []
    for d in dirs:
        for f in sorted(glob.glob(str(Path(d) / 'gt_pool_v4_sim_preflight*.json'))):
            m = PREFLIGHT_NAME.fullmatch(Path(f).name)
            if m:
                pf.append((m.group(1) + (m.group(2) or '000000'), f))
            else:
                probs.append(f'{Path(f).name}: not a gt_pool_v4_sim_preflight_<yyyymmdd>[T<hhmmss>].json name')
        for f in sorted(glob.glob(str(Path(d) / 'gt_pool_lockex_*.json'))):
            n = Path(f).name
            if PLAN_NAME.fullmatch(n):
                continue
            m = EXERCISE_NAME.fullmatch(n)
            if not m:
                probs.append(f'{n}: not a gt_pool_lockex_<mainnet|sim>_<ts>.json or _plan_ name')
            elif m.group(1) == 'mainnet':
                todo.append((m.group(2), 'exercise', f))
            else:
                sim.append((m.group(2), f))
    out = []
    if pf:
        out.append(('preflight', max(pf)[1]))
    out += [(k, f) for _, k, f in sorted(todo)]
    if sim:
        out.append(('exercise', max(sim)[1]))
    return out, probs


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--check-preflight', default=None)
    ap.add_argument('--check-exercise', default=None)
    ap.add_argument('--check', action='store_true', help='the newest pre-flight, every mainnet and the newest sim exercise record (KIT gate)')
    ap.add_argument('--integration', action='store_true', help='the WS4 lock gates / lock_leverage S / WS2 surplus v4 needs')
    ap.add_argument('--econsim', default=None, help='--integration: the econsim.py to run (default: this tree)')
    ap.add_argument('--sizing', default=None, help='--integration: the sizing record (default harness/runtime/gt_sizing_last.json)')
    ap.add_argument('--choose-S', action='store_true', help='write harness/runtime/gt_pool_v4_S_<date>.json from econsim (D-GT-56)')
    a = ap.parse_args(argv)
    if a.choose_S:
        import datetime, importlib.util as _iu
        sp = _iu.spec_from_file_location('econsim_S', Path(a.econsim or ROOT / 'harness/gametheory/econsim.py'))
        E = _iu.module_from_spec(sp)
        sys.path.insert(0, str(ROOT / 'harness/gametheory'))
        sp.loader.exec_module(E)
        rec = choose_S(E.lock_leverage(tables={'v4': E.LOCK_TIERS['v4']}), E.lock_supply_bound())
        if rec['S'] is None:
            print('no S candidate inside the supply bound'); return 3
        rec['decided_at'] = datetime.datetime.now().astimezone().isoformat(timespec='seconds')
        rec['source'] = 'harness/gametheory/econsim.py lock_leverage (v4 table) + lock_supply_bound; child rft D-GT-56'
        f = RT / f"gt_pool_v4_S_{rec['decided_at'][:10].replace('-', '')}.json"
        f.write_text(json.dumps(rec, indent=1) + '\n')
        print(f"S {rec['S']} -> {f.relative_to(ROOT)}")
        return 0
    if a.integration:
        r = integration(a.econsim, a.sizing)
        print(json.dumps(r, indent=1))
        return {'PASS': 0, 'PENDING': 2}.get(r['status'], 3)
    todo = []
    if a.check_preflight:
        todo.append(('preflight', a.check_preflight))
    if a.check_exercise:
        todo.append(('exercise', a.check_exercise))
    names = []
    if a.check:
        # R34g-A2-F1: every mainnet exercise and the newest sim exercise / pre-flight by name timestamp
        sel, names = gate_records([RT, outbox() / 'harness' / 'runtime'])
        todo += sel
    for n in names:
        print(f'FAIL record name {n}')
    if not todo:
        print('pool_v4: no record to check')
        return 3 if names else 2
    bad = len(names)
    for kind, f in todo:
        try:
            rec = json.loads(Path(f).read_text())
        except (OSError, ValueError) as ex:
            print(f'FAIL {kind} {Path(f).name}: {ex}')
            bad += 1
            continue
        probs = (check_preflight if kind == 'preflight' else check_exercise)(rec)
        print(f"{'FAIL' if probs else 'PASS'} {kind} {Path(f).name}" + ''.join(f'\n  - {p}' for p in probs))
        bad += bool(probs)
    return 3 if bad else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
