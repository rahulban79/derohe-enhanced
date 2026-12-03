#!/usr/bin/env python3
"""pool_audit.py — R33/R34: an independent, read-only chain audit of one gt_pool epoch (no wallet, no run state).

The contract's own proven heights (`pr<h>` in DERO.GetSC) are the authoritative set (mainnet epoch 19,793: an audit
that trusted the driver's in-memory list missed 6 proofs made before a relaunch). For each proven height the block's
bytes are read again with DERO.GetBlock and parsed (playbooks/gt_pool_cycle.parse_block, 1- and 2-byte tx counts):
credits per member tag = non-final miniblocks carrying that tag in bytes 32..39, weights with the stake-maturity rule,
the total, and every claim against min(P0 x W / TW, cap % x P0). Every `tag_<t>` key is weighed (TW is over all of
them); --tags t1,t2 (16-hex) only narrows the per-tag w / W / claim checks to the named tags (R34e-A2: a subset TW
made a correct epoch FAIL), and the result names them (tags_checked); an entry that is not a registered 16-hex tag
(an 8-hex label, a prefix) is refused with exit 2 (R34f R3-F2: it narrowed the checks to nothing, a vacuous PASS).

Both contract versions are read (the version is the `ver` key; v2 has none):
  v2 (R33 mainnet, gametheory/contracts/r33/gt_pool.bas)  balance == burned + sum P<e> + sum s_<tag>
  v3 (R34, gametheory/contracts/gt_pool.bas)              the same, plus the provenance identities
      inF + inS == burned + sum P<e> + outP + outC, and for the audited epoch P<e> == Ff + Fs + Fr - Fp - claims - Fo;
      a member tag listed in u<h> (not yet registered when h was proven) counts only if it took its Late credit
      (l<h>_<tag>), exactly as the contract credits it.
  v4 (R34 WS5, gametheory/contracts/r34/gt_pool_v4.bas; verifier B2)  the v3 identities, with the v4 weight
      100 + min(100 s / S, 100) x tierf(ul_, h) / 100 (harness/gametheory/pool_v4.weight), and the lock identities:
      stk == sum s_<tag>; every open lock ul_ >= since_ + 2,000 (the shortest tier); lkb >= sum s_ x (ul_ - since_)
      (lkb is cumulative: equal only when each tag locked once). The stake that weighs a credit of block h is the one in
      force while h was mined (R34c AP1-01: the state after block h - 1, kept by snap() as ps_/pul_/psince_ when the
      first Lock/Unlock of a later block changes it; pool_v4.snap_state); storage holds only the latest state and one
      snapshot, so a history is needed for an epoch after which the member locked or unlocked again. Given the Lock/Unlock history
      (history = {'events': [{member (the 16-hex tag), h, kind lock|unlock, value, T}], 'exec_h': {h: proof height}}, the playbook's own
      locks or the DVM sim's), the audit replays it: each credit weighed with the state at its proof, lkb == the replayed
      sum of increments, the final state == storage, every Unlock at h >= ul. Without it the audit uses storage and
      says so (history: 'storage'): the state credit() read for block h is the stored one when since_ < h, else the
      snapshot ps_/pul_/psince_ (credit lines 52-60; exact unless the tag changed its lock in two different blocks
      after h, limit L8).
      R34e R3-P1: in that case (since_ >= h and psince_ >= h, storage_ambiguous) the credit is weighed with the state
      AT ITS PROOF: the RPC audit finds the topoheight T whose block first stored pr<h> (rpc_at_proof, a binary search
      of DERO.GetSC keysstring at a topoheight) and reads the tag's s_/since_/ul_/ps_/pul_/psince_ at T - 1 and T; a
      state file gives the same as at_proof {h: {H, before, after}}. A Lock/Unlock of the tag in the proof's own block
      leaves two candidates (proof before / after it): the contract's W must be one the block order allows. A history
      weighs a credit only when exec_h names its proof height (no H = h guess). A credit none of these can weigh is
      UNVERIFIED (exit 4), never a FAIL: another member's later lock changes cannot fail a correct epoch. R34d AUD-P2: a history may cover only some tags (history 'scope' = [16-hex tags], the
      playbook's own Locks); every other tag is weighed from storage as above, lkb - the replayed sum must cover the
      other tags' open locks (sum s x (ul - since)), and the summary says 'replayed+storage'.
      (r34 integration: WS4's lkb == sum s x (ul - since) and uh_/uul_ keys do not exist in the landed contract: lkb is
      the cumulative sum of Lock increments, Unlock does not lower it, and the contract itself refuses Unlock before ul.)
      (R34 GT-B47 / GT-B86 revision) every proven block is parsed with the start anchor (parse_block h=: the
      miniblock count at 112 + the varint length of h, RA1-01), the conservation adds the make-whole escrow
      (balance == burned + sum P<e> + sum s_<tag> + inM - outM) and the escrow identity inM - outM == sum (mw - mp)
      over every mw<e>_<tag> must hold, with mp <= mw for each.
      (R34c AP2-01) a member tag counts for block h only if it was registered by h + grace (rh_<tag> <= h + grace,
      credit line 35, pool_v4.registered_by), whenever h was proven; a Late credit l<h>_<tag> of a later registration
      is a FAIL.
Every version (r34 WS4, D-GT-48, GT-B77): the REALIZED boost transfer of the epoch against the unboosted
counterfactual (credits w instead of weights W): the share the boost moved, sum of max(0, W/TW - w/sum w), must stay
<= 3 - 2 sqrt 2 = 0.1716; each claim against min(P0 x w / sum w, cap % x P0) and its gain <= the capped one-member bound
(12.35 % of P0 at cap 30, 1 atomic rounding); no member weighs more than 2x its credits.

  python3 -I harness/gametheory/pool_audit.py --scid <pool scid> --epoch E [--tags t1,t2] [--rpc 127.0.0.1:10102]
                                            [--second-rpc 127.0.0.1:20102 [--settle 8]]
                                                                   # R34 GT-B87: both nodes at ONE topoheight
                                                                   # (min tips - settle), refused below the max of both
                                                                   # node floors (gtlib.node_floor) or when the nodes
                                                                   # name different blocks there; exit 3 on any field
                                                                   # that differs (both verdicts + the diff are printed)
  python3 -I harness/gametheory/pool_audit.py --state-file F       # no RPC: {storage, balance, epoch, blocks, history}
                                                                   # (the v4 sim pre-flight's audit_input has this form)
  python3 -I harness/gametheory/pool_audit.py --records            # no RPC: the boost transfer of every committed epoch audit
                                                                   # (gt_pool_mainnet_*.json 'audit', gt_pool_reaudit_*.json)
Exit 0 PASS · 3 FAIL · 4 UNVERIFIED (a credit no input can weigh, R34e R3-P1) · 2 bad input.
"""
import argparse, json, re, sys, urllib.request
from pathlib import Path



def _g():
    """the playbook's parser, imported only when an audit runs (r33 TK1: --help must work in a sandboxed harness copy)"""
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'playbooks'))
    import gt_pool_cycle
    return gt_pool_cycle


RPC_MIN_INTERVAL_S = 0.06      # R35: live reads paced (<= ~16 requests per second; the hard rule is <= 20)
_RPC_LAST = [0.0]


def rpc(url, method, params):
    import time as _t
    w = _RPC_LAST[0] + RPC_MIN_INTERVAL_S - _t.monotonic()
    if w > 0:
        _t.sleep(w)
    _RPC_LAST[0] = _t.monotonic()
    body = {'jsonrpc': '2.0', 'id': 1, 'method': method}
    if params is not None:                    # derod refuses params on parameterless methods (-32602, r27 B132)
        body['params'] = params
    req = urllib.request.Request(url, data=json.dumps(body).encode(),
                                 headers={'Content-Type': 'application/json'})
    return json.load(urllib.request.urlopen(req, timeout=60))['result']


def raw_var(x):
    """GetSC returns String variables hex-encoded (rpc_dero_getsc.go:138): the raw bytes"""
    try:
        return bytes.fromhex(x)
    except (ValueError, TypeError):
        return str(x).encode('latin-1')


def uncredited(v, epochlen, e):
    """v3: {(h, tag)} the contract did NOT credit: tags stored in u<h> (non-members at proof time) without l<h>_<tag>"""
    out = set()
    for k, x in v.items():
        m = re.fullmatch(r'u(\d+)', k)
        if not m or int(m.group(1)) // epochlen != e:
            continue
        h, b = int(m.group(1)), raw_var(x)
        for i in range(0, len(b) - len(b) % 8, 8):
            t = b[i:i + 8].hex()
            if f'l{h}_{t}' not in v:
                out.add((h, t))
    return out


def boost_transfer(credits, weights, TW, P0, cap, claims, base=100):
    """r34 WS4 (GT-B77): the epoch's realized boost transfer against the unboosted counterfactual. credits / weights
    {tag: w / W}, claims {tag: atomic}. Exact (Fractions); the claim figures carry the contract's integer floors. Pure."""
    from fractions import Fraction
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import econsim
    sw = sum(credits.values())
    out = {'bound_share': round(econsim.TRANSFER_BOUND, 6), 'bound_member': round(econsim.capped_member_gain(2, cap), 6),
           'share_transfer': 0.0, 'claims_transfer_atomic': 0, 'member_gain_max': 0.0, 'max_weight_over_credits': None,
           'counterfactual': {}, 'problems': []}
    if not sw or not TW:
        out['ok'] = True
        out['note'] = 'no credits in the epoch'
        return out
    st = sum((max(Fraction(0), Fraction(weights.get(t, 0), TW) - Fraction(w, sw)) for t, w in credits.items()), Fraction(0))
    out['share_transfer'] = float(st)
    out['max_weight_over_credits'] = max((weights.get(t, 0) / (base * w) for t, w in credits.items() if w), default=None)
    gains = {}
    for t, c in claims.items():
        cf = min(P0 * credits.get(t, 0) // sw, P0 * cap // 100)
        out['counterfactual'][t[:8]] = {'claim': c, 'unboosted': cf, 'gain': c - cf}
        gains[t] = c - cf
    out['claims_transfer_atomic'] = sum(max(0, g) for g in gains.values())
    out['member_gain_max'] = max(gains.values()) / P0 if gains and P0 else 0.0
    if st > Fraction(econsim.TRANSFER_BOUND):
        out['problems'].append(f'boost moved {float(st):.5f} of the pot > 3 - 2 sqrt 2')
    if P0 and out['claims_transfer_atomic'] > econsim.TRANSFER_BOUND * P0 + len(claims):
        out['problems'].append(f"claims moved {out['claims_transfer_atomic']} atomic > 0.1716 x P0 {P0}")
    for t, g in gains.items():
        if P0 and g > econsim.capped_member_gain(2, cap) * P0 + 1:
            out['problems'].append(f'member {t[:8]} gained {g} over its unboosted claim > the capped bound')
    if out['max_weight_over_credits'] and out['max_weight_over_credits'] > 2:
        out['problems'].append(f"a member weighs {out['max_weight_over_credits']:.3f}x its credits > 2x")
    out['ok'] = not out['problems']
    return out


def _pv4():
    import importlib.util as _iu
    sp = _iu.spec_from_file_location('pool_v4_pa', Path(__file__).resolve().parent / 'pool_v4.py')
    m = _iu.module_from_spec(sp)
    sp.loader.exec_module(m)
    return m


def replay_history(history):
    """v4: replay accepted Lock/Unlock events (in height order, file order within a height) with the contract rules
    (pool_v4.lock_step / unlock_ok) -> (states {tag: [(h, s, since, ul)]}, lkb, problems). Pure."""
    PV = _pv4()
    st, out, lkb, bad = {}, {}, 0, []
    for i, x in sorted(enumerate((history or {}).get('events') or []), key=lambda p: (int(p[1]['h']), p[0])):
        t, h = x.get('member') or x.get('tag'), int(x['h'])
        s, since, ul = st.get(t, (0, 0, 0))
        if x['kind'] == 'lock':
            r = PV.lock_step(s, ul, lkb, h, int(x['T']), int(x['value']))
            if r is None:
                bad.append(f'history: Lock of {t[:8]} at {h} is one the contract refuses')
                continue
            s, ul, lkb, _ = r
            since = h
        elif x['kind'] == 'unlock':
            if not PV.unlock_ok(s, ul, h):
                bad.append(f'v4: Unlock of {t[:8]} at {h} before ul {ul} (or without stake)')
            s = 0
            since = h          # R34c AP1-01: Unlock runs snap(), so since_ is the last Lock/Unlock height
        st[t] = (s, since, ul)
        out.setdefault(t, []).append((h, s, since, ul))
    return out, lkb, bad


def sha3_hex(blob_hex):
    """SHA3-256 of a hex blob, the block id pproc checks (line 40). Pure."""
    import hashlib
    try:
        return hashlib.sha3_256(bytes.fromhex(blob_hex)).hexdigest()
    except ValueError:
        return ''


def proof_ids(v, h):
    """R34e-A5: the block ids the contract can have proved block h against: b<h> (ProveBlock) and tip<h + 1>
    (ProveParent), as lower-case hex (GetSC returns String variables hex-encoded). Pure."""
    return {raw_var(v[k]).hex() for k in (f'b{h}', f'tip{h + 1}') if k in v}


def block_at_height(call, h, ids=(), hi_topo=None):
    """R34e-A5: DERO.GetBlock by HEIGHT. derod's GetBlock {'height': x} is a topoheight lookup
    (cmd/derod/rpc/rpc_dero_getblock.go:38-44, Load_Block_Topological_order_at_index) and derod has no
    GetBlockHeaderByHeight: the {'height': h} result is used when its header names height h (and, given ids, a hash in
    ids); otherwise the topoheights at or above h (topoheight >= height) are searched with
    DERO.GetBlockHeaderByTopoHeight for the blocks of height h, the one whose hash is in ids is taken (without ids the
    first), and its full block is read by hash. A header without a height (derod's BlockHeader always has one:
    cmd/derod/rpc/blockheader.go; a KAT fake node may not) is taken as is. Raises ValueError when no block of height h (with an id in ids) exists. call(method, params) -> result."""
    ids = {str(x).lower() for x in ids or ()}
    r = call('DERO.GetBlock', {'height': int(h)}) or {}
    hd = r.get('block_header') or {}
    hh, hs = hd.get('height'), str(hd.get('hash') or '').lower()
    if hh is None:
        return r
    if int(hh) == int(h) and (not ids or hs in ids):
        return r
    hdr = lambda t: ((call('DERO.GetBlockHeaderByTopoHeight', {'topoheight': int(t)}) or {}).get('block_header') or {})
    if hi_topo is None:
        hi_topo = int((call('DERO.GetInfo', None) or {}).get('topoheight'))
    lo, hi = int(h), int(hi_topo)
    if lo > hi or int(hdr(hi).get('height', -1)) < int(h):
        raise ValueError(f'no block of height {h} up to topoheight {hi_topo}')
    while lo < hi:                          # the first topoheight whose block height is >= h (height is monotone)
        mid = (lo + hi) // 2
        if int(hdr(mid).get('height', -1)) >= int(h):
            hi = mid
        else:
            lo = mid + 1
    t = lo
    while t <= int(hi_topo):
        x = hdr(t)
        if int(x.get('height', -1)) != int(h):
            break
        if not ids or str(x.get('hash') or '').lower() in ids:
            return call('DERO.GetBlock', {'hash': str(x['hash'])})
        t += 1
    raise ValueError(f'no block of height {h} with id in {sorted(i[:12] for i in ids)}')


def blocks_at_height(call, h, hi_topo=None):
    """R34e R2-F3: EVERY block of height h (side blocks share a height, blockchain/blockchain.go:1385-1397, and either
    can be proven: b<h> or tip<h + 1>), each a DERO.GetBlock result read by hash, in topo order. The topoheights at or
    above h are searched as block_at_height does. A result whose header carries no height or no hash (a KAT fake
    node) is returned alone. call(method, params) -> result (read-only)."""
    r = call('DERO.GetBlock', {'height': int(h)}) or {}
    hd = r.get('block_header') or {}
    if hd.get('height') is None or not hd.get('hash'):
        return [r]
    hdr = lambda t: ((call('DERO.GetBlockHeaderByTopoHeight', {'topoheight': int(t)}) or {}).get('block_header') or {})
    if hi_topo is None:
        hi_topo = int((call('DERO.GetInfo', None) or {}).get('topoheight'))
    lo, hi = int(h), int(hi_topo)
    if lo > hi or int(hdr(hi).get('height', -1)) < int(h):
        return []
    while lo < hi:
        mid = (lo + hi) // 2
        if int(hdr(mid).get('height', -1)) >= int(h):
            hi = mid
        else:
            lo = mid + 1
    out, t = [], lo
    while t <= int(hi_topo):
        x = hdr(t)
        if int(x.get('height', -1)) != int(h):
            break
        out.append(call('DERO.GetBlock', {'hash': str(x['hash'])}) or {})
        t += 1
    return out


def tag_in_block(b, tag, m, h, tag_of=None):
    """R34e R2-F3: does block b (a DERO.GetBlock result) carry a miniblock the contract would credit to `tag`? pproc
    credits the 8 bytes at miniblock offset 32 (the Flags field, gt_pool_v4.bas pproc lines 255-260) of every
    non-final miniblock, whoever mined it (the header's miners are the KeyHash addresses, cmd/derod/rpc/blockheader.go:
    73-99), so the answer is read from the blob (parse_block with the start anchor); a blob that does not parse cannot
    be proven (False). Only a result without a blob (a KAT fake) falls back to the header miners through tag_of."""
    if b.get('blob'):
        try:
            _, mbs = _g().parse_block(b['blob'], int((b.get('block_header') or {}).get('txcount', 0) or 0), int(m), h=h)
        except (ValueError, IndexError):
            return False
        return any(not x[0] and x[2] == tag for x in mbs)
    ms = (b.get('block_header') or {}).get('miners', []) or []
    ms = ms[:-1] if len(ms) >= 2 else ms
    return bool(tag_of) and any(tag_of(x) == tag for x in ms)


def entry_ids(v, h, entry):
    """R34e R2-F1: the ONE id a proof entry checks block h against: ProveBlock / ProveBlockC (and the ProveS of a
    staged ProveBlock, par 0) -> b<h> (gt_pool_v4.bas ProveBlock line 50), ProveParent / ProveParentC (ProveS par 1)
    -> tip<h + 1> (ProveParent line 40), lower-case hex; empty when storage does not hold it (block_at_height then
    reads by height alone). Pure."""
    k = f'tip{int(h) + 1}' if str(entry).startswith('ProveParent') else f'b{int(h)}'
    return {raw_var(v[k]).hex()} if k in v else set()


def blob_tip(blob_hex, ntx, m):
    """R34e R2-F1: the 32 bytes at q - 32 of a serialized block, which pproc line 170 stores as tip<h> (q found from
    the end as pproc lines 90-110 do: tx count varint of 1 or 2 bytes, m miniblocks of 48 bytes) -> hex, or None when
    the layout does not hold. Pure."""
    try:
        b = bytes.fromhex(blob_hex or '')
        p = len(b) - 32 * int(ntx) - 1 - (1 if int(ntx) > 127 else 0)
        q = p - 48 * int(m) - 1
        return b[q - 32:q].hex() if q >= 32 else None
    except (ValueError, TypeError):
        return None


def _str_var(x):
    """a String variable as text: GetSC hex-encodes it (rpc_dero_getsc.go:138); a raw value is taken as is. Pure."""
    s = str(x if x is not None else '')
    try:
        return bytes.fromhex(s).decode('latin-1')
    except ValueError:
        return s


def proof_mismatch(v, h, b):
    """R34e R2-F1: why block b (a DERO.GetBlock result) is NOT the block whose proof of h wrote the stored variables,
    or None when every stored trace agrees: tip<h> (pproc line 170, the 32 bytes at q - 32), t<h> (line 180, HEX of
    bytes 2..9), the census key k<e>_<keyhash> of each non-final miniblock with a count >= its count in b (line 250,
    census() 258-273), the credit counter w<e>_<tag> >= the block's miniblocks of each registered tag (credit adds 1
    per credited miniblock), and the uncredited u<h> (line 287) holds every non-final flag that is no registered tag.
    Each is a necessary condition only (the stored values are epoch-wide sums), never a proof. Pure."""
    m, L = int(v.get('mcount', 10) or 10), int(v.get('epochlen', 400) or 400)
    e = int(h) // L
    blob, ntx = b.get('blob') or '', int((b.get('block_header') or {}).get('txcount', 0) or 0)
    if f'tip{h}' in v and raw_var(v[f'tip{h}']).hex() != blob_tip(blob, ntx, m):
        return f'tip{h} differs'
    if f't{h}' in v and _str_var(v[f't{h}']).lower() != blob[4:20].lower():
        return f't{h} differs'
    try:
        _, mbs = _g().parse_block(blob, ntx, m, h=h)
    except ValueError as ex:
        return f'parse: {ex}'
    nf = [x for x in mbs if not x[0]]
    kc, tc = {}, {}
    for _, kh, fl, _ in nf:
        kc[kh] = kc.get(kh, 0) + 1
        tc[fl] = tc.get(fl, 0) + 1
    if f'kn{e}' in v:
        for kh, c in kc.items():
            if int(v.get(f'k{e}_{kh}', 0) or 0) < c:
                return f'census k{e}_{kh[:8]} below the block\'s {c}'
    tags = {k[4:] for k in v if k.startswith('tag_')}
    for fl, c in tc.items():
        if fl in tags and int(v.get(f'w{e}_{fl}', 0) or 0) < c and f'u{h}' not in v:
            return f'w{e}_{fl[:8]} below the block\'s {c}'
    if f'u{h}' in v:
        u = raw_var(v[f'u{h}'])
        held = {}
        for i in range(0, len(u) - len(u) % 8, 8):
            held[u[i:i + 8].hex()] = held.get(u[i:i + 8].hex(), 0) + 1
        for fl, c in tc.items():
            if fl not in tags and held.get(fl, 0) < c:
                return f'u{h} lacks the non-member flag {fl[:8]}'
    return None


def proven_block(call, v, h, hi_topo=None):
    """R34e R2-F1: the block whose proof of h the contract holds. b<h> (ProveBlock) and tip<h + 1> (ProveParent) can
    name two different blocks of height h (side blocks: blockchain/blockchain.go:1385-1397), and pr<h> does not say
    which one was proven. With one id (or both equal) this is block_at_height(ids). With two, each block is read and
    kept when proof_mismatch finds no stored trace against it; exactly one kept -> it; two kept with the same non-final
    (keyhash, flags) multiset -> the first (the credit is the same); otherwise {'unverified': reason, 'candidates':
    [blocks]}: audit_state reports UNVERIFIED for h, never a FAIL. Raises ValueError when no block of height h with
    either id exists (as block_at_height)."""
    ids = sorted(proof_ids(v, h))
    if len(ids) <= 1:
        return block_at_height(call, h, ids, hi_topo)
    found, why = [], []
    for i in ids:
        try:
            found.append(block_at_height(call, h, {i}, hi_topo))
        except ValueError as ex:
            why.append(str(ex)[:80])
    if not found:
        raise ValueError(f'no block of height {h} with id in {[i[:12] for i in ids]}: {why}')
    ok = []
    for b in found:
        r = proof_mismatch(v, h, b)
        if r is None:
            ok.append(b)
        else:
            why.append(f"{str((b.get('block_header') or {}).get('hash'))[:12]}: {r}")
    if len(ok) == 1 and len(found) == len(ids):
        return ok[0]
    if len(ok) == 2:
        m = int(v.get('mcount', 10) or 10)
        key = lambda b: sorted((x[1], x[2]) for x in _g().parse_block(b['blob'], int(b['block_header'].get('txcount', 0) or 0), m, h=h)[1] if not x[0])  # noqa: E731
        if key(ok[0]) == key(ok[1]):
            return ok[0]
    return {'unverified': f'{h}: b{h} and tip{h + 1} name two blocks and the stored traces do not single one out '
                          f'({len(ok)} of {len(found)} agree{"; " + "; ".join(why) if why else ""})', 'candidates': found,
            'block_header': {}}


def stored_state(v, t, h):
    """v4 credit() lines 52-60 from storage: (s, since, ul) of tag t for block h: the stored state when since_ < h,
    else the snapshot ps_/pul_/psince_ that snap() kept at the first later Lock/Unlock block. Pure."""
    g = lambda k: int(v.get(k, 0) or 0)
    if g(f'since_{t}') < h:
        return g(f's_{t}'), g(f'since_{t}'), g(f'ul_{t}')
    return g(f'ps_{t}'), g(f'psince_{t}'), g(f'pul_{t}')


def storage_ambiguous(v, t, h):
    """R34e R3-P1 (limit L8): storage alone cannot say what credit() read for block h when the tag changed its lock in
    two or more blocks at or after h (since_ >= h and psince_ >= h): the proof may have run before either. Below that,
    stored_state is exact (since_ < h: no change since h; psince_ < h: one change block, and its snapshot is the state
    at h whichever side of it the proof ran). Pure."""
    g = lambda k: int(v.get(k, 0) or 0)
    return g(f'since_{t}') >= h and g(f'psince_{t}') >= h


def state_weight(st, h, S, epochlen, base=100):
    """the weight of one credited miniblock of block h for the member state st = (s, since, ul) (lines 70-110); base
    10,000 on v5 (R36 GT-B141). Pure."""
    s_, since_, ul_ = st
    return _pv4().weight(s_, S, since_, ul_, h, epochlen, base)


def credit_weight(v, t, h, S, epochlen, base=100):
    """the weight credit() adds for one miniblock of tag t in block h when it reads the variables v (lines 52-110). Pure."""
    return state_weight(stored_state(v, t, h), h, S, epochlen, base)


AT_PROOF_KEYS = ('s_', 'since_', 'ul_', 'ps_', 'pul_', 'psince_')


def at_proof_weights(rec, t, h, S, epochlen, base=100):
    """R34e R3-P1: the candidate weights of one credit of tag t in block h from the state at its proof. rec = {'H': the
    proof tx's block height, 'before': the tag's variables after block H - 1, 'after': after block H}. A Lock/Unlock of
    t in block H itself sets since_ = H; the proof may have run before it (it read 'before') or after it (it read the
    snapshot, the same for every later Lock/Unlock of t in H, so 'after'). No change of t in H: exactly 'before'.
    R34e-A3: a record that does not hold tag t (none of AT_PROOF_KEYS for t in 'before' or 'after', and t not in its
    'tags', the set rpc_at_proof read explicitly, where an absent key is a key the contract never stored) cannot weigh
    t: None, and the caller falls back (storage exact, the RPC read, else UNVERIFIED), never zeros. Pure."""
    b, a = rec.get('before') or {}, rec.get('after') or {}
    if t not in (rec.get('tags') or {}) and not any(f'{k}{t}' in b or f'{k}{t}' in a for k in AT_PROOF_KEYS):
        return None
    wb = credit_weight(b, t, h, S, epochlen, base)
    if int(a.get(f'since_{t}', 0) or 0) == int(b.get(f'since_{t}', 0) or 0):
        return {wb}
    return {wb, credit_weight(a, t, h, S, epochlen, base)}


def achievable(fixed, pairs, want):
    """True when want = fixed + one choice from each candidate set in pairs (sets of weights). Pure."""
    sums = {fixed}
    for c in pairs:
        sums = {x + y for x in sums for y in c}
    return want in sums


def rpc_at_proof(call, scid, hi_topo, ids_of=None):
    """R34e R3-P1: fn(h, tags) -> {'H', 'T', 'before', 'after'}: the topoheight T of the block whose tx first stored
    pr<h> (binary search over DERO.GetSC keysstring at a topoheight; pr<h> is never deleted), and the tags' variables at
    T - 1 and T. call(method, params) -> result (read-only). Cached per h."""
    cache = {}

    def keys_at(topo, keys):
        r = call('DERO.GetSC', {'scid': scid, 'code': False, 'variables': False, 'keysstring': list(keys), 'topoheight': int(topo)}) or {}
        vals = r.get('valuesstring') or []
        return {k: x for k, x in zip(keys, vals) if not str(x).startswith('NOT AVAILABLE')}

    def fn(h, tags):
        if h not in cache:
            # R34e-A5: the topoheight of block h itself (by height, with the proven ids when known), not of topo h
            b = block_at_height(call, h, ids_of(h) if ids_of else (), hi_topo)
            lo = int((b.get('block_header') or {}).get('topoheight'))
            hi = int(hi_topo)
            pk = f'pr{h}'
            if pk in keys_at(lo, [pk]) or pk not in keys_at(hi, [pk]):
                raise ValueError(f'at-proof {h}: pr{h} is not first stored in ({lo}, {hi}]')
            while hi - lo > 1:                     # absent at lo, present at hi
                mid = (lo + hi) // 2
                if pk in keys_at(mid, [pk]):
                    hi = mid
                else:
                    lo = mid
            H = int(((call('DERO.GetBlockHeaderByTopoHeight', {'topoheight': hi}) or {}).get('block_header') or {}).get('height'))
            cache[h] = {'H': H, 'T': hi, 'tags': {}, 'before': {}, 'after': {}}
        c = cache[h]
        new = [t for t in tags if t not in c['tags']]
        if new:
            ks = [f'{k}{t}' for t in new for k in AT_PROOF_KEYS]
            c['before'].update(keys_at(c['T'] - 1, ks))
            c['after'].update(keys_at(c['T'], ks))
            c['tags'].update({t: True for t in new})
        return c
    return fn


def v4_identities(v, states=None, lkb_replayed=None, scope=None):
    """v4 lock identities over storage (and the replayed history when given; scope = the tags it covers, None = all)
    -> (problems, summary). Pure."""
    bad = []
    s = {k[2:]: int(x) for k, x in v.items() if re.fullmatch(r's_[0-9a-f]{16}', k)}
    stk, lkb = int(v.get('stk', -1)), int(v.get('lkb', -1))
    if stk != sum(s.values()):
        bad.append(f'v4: stk {v.get("stk")} != sum s_ {sum(s.values())}')
    lower = 0
    for t, x in s.items():
        if not x:
            continue
        since, ul = int(v.get(f'since_{t}', 0)), int(v.get(f'ul_{t}', 0))
        if ul < since + 2000:
            bad.append(f'v4: tag {t[:8]} ul {ul} < since + 2,000 {since + 2000}')
        lower += x * max(0, ul - since)
    if lkb < lower:
        bad.append(f'v4: lkb {lkb} < sum s x (ul - since) {lower}')
    other = 0
    if states is not None and scope is not None:      # R34d AUD-P2: the other tags' open locks are in lkb too
        other = sum(x * max(0, int(v.get(f'ul_{t}', 0)) - int(v.get(f'since_{t}', 0))) for t, x in s.items() if t not in scope)
    if states is not None:
        if scope is None and lkb != lkb_replayed:
            bad.append(f'v4: lkb {lkb} != the replayed sum of Lock increments {lkb_replayed}')
        elif scope is not None and lkb - lkb_replayed < other:
            bad.append(f'v4: lkb {lkb} - the replayed sum {lkb_replayed} of our Locks < the other tags\' open locks {other}')
        for t, ev in states.items():
            _, s1, since1, ul1 = ev[-1]
            got = (int(v.get(f's_{t}', 0)), int(v.get(f'since_{t}', 0)), int(v.get(f'ul_{t}', 0)))
            if got != (s1, since1, ul1):
                bad.append(f'v4: tag {t[:8]} storage s/since/ul {got} != replayed {(s1, since1, ul1)}')
    return bad, {'stk': stk, 'sum_s': sum(s.values()), 'lkb': lkb, 'lkb_lower_bound': lower, 'lkb_replayed': lkb_replayed,
                 'open_locks': sum(1 for x in s.values() if x),
                 'history': ('replayed+storage' if scope is not None else 'replayed') if states is not None else 'storage'}


def v4_lock_identities(v, unlocks=()):
    """r34 WS4 name, kept for its callers: the v4 identities from storage alone (v4_identities, the landed contract's
    semantics) plus observed Unlock calls [(tag, height, ul)] (an Unlock before its ul is a problem). Pure."""
    bad, summ = v4_identities(v)
    return bad + early_unlocks(unlocks), summ


def early_unlocks(unlocks):
    """observed Unlock calls [(tag, height, ul)] made before their ul -> problems. Pure."""
    bad = []
    for t, h, ul in unlocks:
        if int(h) < int(ul):
            bad.append(f'v4: Unlock of {str(t)[:8]} at {h} before ul {ul}')
    return bad


def escrow_identity(v):
    """v4 (R34 GT-B86) make-whole escrow from storage: held = inM - outM must equal sum (mw<e>_<tag> - mp<e>_<tag>),
    and mp <= mw for every entry. -> {'held', 'entries', 'deposited', 'claimed', 'problems'}. Pure."""
    bad = []
    mw = {k[2:]: int(x) for k, x in v.items() if re.fullmatch(r'mw\d+_[0-9a-f]{16}', k)}
    mp = {k[2:]: int(x) for k, x in v.items() if re.fullmatch(r'mp\d+_[0-9a-f]{16}', k)}
    for k, x in mw.items():
        if mp.get(k, 0) > x:
            bad.append(f'escrow {k.split("_")[0]}_{k.split("_")[1][:8]}: claimed {mp.get(k)} > deposited {x}')
    if set(mp) - set(mw):
        bad.append('escrow: a claim key without its deposit key')
    inM, outM = int(v.get('inM', 0)), int(v.get('outM', 0))
    if inM != sum(mw.values()) or outM != sum(mp.values()):
        bad.append(f'escrow: inM {inM} / outM {outM} != sum mw {sum(mw.values())} / sum mp {sum(mp.values())}')
    return {'held': inM - outM, 'entries': len(mw), 'deposited': inM, 'claimed': outM, 'problems': bad}


def iv_(x):
    try:
        return int(x)
    except (TypeError, ValueError):
        return None


def tags_refused(v, tags):
    """R34f R3-F2: why a --tags entry cannot narrow the per-tag checks: it is not 16 lower-case hex digits (the 8-hex
    labels the records carry matched no tag, so every per-tag check was skipped and the verdict was a vacuous PASS),
    or no tag_<t> key holds it (not a registered tag of this pool). [] = every entry is usable. Pure."""
    out = []
    for t in tags or ():
        if not isinstance(t, str) or not re.fullmatch(r'[0-9a-f]{16}', t):
            out.append(f'{str(t)[:20]!r}: not a 16-hex tag (a label or prefix narrows nothing)')
        elif f'tag_{t}' not in v:
            out.append(f'{t[:8]}: not a registered tag of this pool (no tag_{t[:8]}... key)')
    return out


def audit_state(v, bal, e, tags, get_block, history=None, unlocks=(), at_proof=None):
    """the audit of epoch e from the contract's variables v, its balance, and get_block(h) -> DERO.GetBlock result.
    history (v4): the Lock/Unlock events and proof heights (module doc); None = weigh with the stored stakes.
    unlocks (v4): observed Unlock calls [(tag, height, ul)], each checked against its ul.
    at_proof (v4, R34e R3-P1): {h: {'H', 'before', 'after'}} (a state file) or fn(h, tags) (rpc_at_proof): the member
    state at the proof of h. Each credit is weighed, in this order, from storage when storage is exact
    (storage_ambiguous false; R34f R3-F4: a state-file record that disagrees is listed in at_proof_ignored, never used),
    from at_proof[h] (a dict entry that holds the tag, R34e-A3), from the history when it holds events of
    the tag AND names the proof height exec_h[h] (R34e-A1), from fn(h, tags); a credit none of these can weigh makes
    the verdict UNVERIFIED (never a FAIL: the contract was not shown wrong). tags (R34e-A2) narrows only the per-tag
    w / W / claim checks; every registered tag is weighed and TW is recomputed over all of them. A block whose header
    carries its hash must hash (SHA3-256) to it and be b<h> or tip<h + 1> (R34e-A5), else a FAIL. get_block(h) may
    return {'unverified': reason, 'candidates': [...]} (proven_block, R34e R2-F1: b<h> and tip<h + 1> name two blocks
    and the stored traces do not single one out): h is reported UNVERIFIED, the tags of every candidate skip the w / W /
    claim checks and TW is the contract's, never a FAIL."""
    if tags:                        # R34f R3-F2: never a vacuous narrowing (None / empty = every tag)
        bad_tags = tags_refused(v, list(tags))
        if bad_tags:
            raise ValueError(f'--tags refused: {"; ".join(bad_tags[:3])}')
    g = _g()
    epochlen, m, cap, S = int(v.get('epochlen', 400)), int(v.get('mcount', 10)), int(v.get('cap', 30)), int(v.get('S', 100000))
    ver = int(v.get('ver', 2))
    wb = 100                                             # R36 GT-B141: v5 weighs on a 10,000 base (pool_v4 only from v5:
    if ver >= 5:                                         # a v3 audit never loads pool_v4)
        wb = _pv4().weight_base(ver)
        cap = _pv4().claim_cap(v, e)                     # v5 Claim: max(cap, 100 // nc<e>)
    # R34e-A2: TW is the contract's sum over EVERY credited tag, so the weighing always covers every registered tag;
    # tags only narrows the per-tag w / W / claim checks (checked) to the ones named
    tagset = {k[4:] for k in v if k.startswith('tag_')} | set(tags or ())
    checked = set(tags) if tags else tagset
    stakes = {t: (int(v.get(f's_{t}', 0)), int(v.get(f'since_{t}', 0))) for t in tagset}
    proven = sorted(int(k[2:]) for k in v if k.startswith('pr') and k[2:].isdigit() and int(k[2:]) // epochlen == e)
    blocks, bad, ids_checked = [], [], 0
    ublk, btags = [], set()
    for h in proven:
        b = get_block(h)
        if b.get('unverified'):     # R34e R2-F1: two blocks of height h, the stored traces do not single one out
            ublk.append(str(b['unverified'])[:300])
            for c in b.get('candidates') or []:
                try:
                    btags |= {x[2] for x in g.parse_block(c['blob'], int(c['block_header'].get('txcount', 0) or 0), m, h=h)[1]
                              if not x[0] and x[2] in tagset}
                except (ValueError, KeyError, TypeError):
                    btags |= set(tagset)        # a candidate that does not parse: no tag's w is known
            continue
        hd = b.get('block_header') or {}
        if hd.get('hash'):      # R34e-A5: the block read is the one the contract proved (pproc line 40: SHA3 == id)
            ids = proof_ids(v, h)
            if sha3_hex(b.get('blob') or '') != str(hd['hash']).lower() or str(hd['hash']).lower() not in ids:
                bad.append(f'block id at {h}: the block read ({str(hd["hash"])[:12]}) is not the one proven (b{h} / tip{h + 1})')
                continue
            ids_checked += 1
        if ver >= 4:      # GT-B47 RA1-01: the start anchor, as v4 pproc applies it (a mismatch is a FAIL, not a crash)
            try:
                _, mbs = g.parse_block(b['blob'], int(b['block_header'].get('txcount', 0) or 0), m, h=h)
            except ValueError as ex:
                bad.append(f'parse {h}: {ex}')
                continue
        else:
            _, mbs = g.parse_block(b['blob'], int(b['block_header'].get('txcount', 0) or 0), m)
        if any(x[3] != h for x in mbs):
            bad.append(f'height field at {h}')
        blocks.append((h, mbs))
    skip = uncredited(v, epochlen, e) if ver >= 3 else set()
    v4 = None
    unver, utags, src, pairs, apig = [], set(), {}, {}, []
    if ver >= 4:                                          # B2: the v4 weight (tierf) with the stake at proof time
        PV = _pv4()
        states, lkb_r, hb = replay_history(history) if history else (None, None, [])
        scope = set((history or {}).get('scope') or []) or None if history else None
        if scope is not None:      # a scoped history must hold only events of its scope
            hb += [f'history: event of {str(t)[:8]} outside its scope' for t in sorted(states or {}) if t not in scope]
        bad += hb
        exec_h = {int(k): int(x) for k, x in ((history or {}).get('exec_h') or {}).items()}
        apd = {int(k): x for k, x in at_proof.items()} if isinstance(at_proof, dict) else {}
        apf = at_proof if callable(at_proof) else None
        w, fixed, pairs, src, unver, utags, blk, apig = {}, {}, {}, {}, [], set(), {}, []
        G = int(v.get('grace', 100))
        for h, mbs in blocks:
            for final, _, fl, _ in mbs:
                if final or fl not in tagset or (h, fl) in skip:
                    continue
                if not PV.registered_by(v.get(f'rh_{fl}', 0), h, G):      # R34c AP2-01: a non-member for h
                    if f'l{h}_{fl}' in v:
                        bad.append(f'AP2-01: Late credit l{h}_{fl[:8]} for a tag registered after h + grace')
                    continue
                w[fl] = w.get(fl, 0) + 1
                Hx = exec_h.get(h)          # the proof height the history names (None: it does not)
                rcand = at_proof_weights(apd[h], fl, h, S, epochlen, wb) if h in apd else None   # R34e-A3: None = not held
                cand, how = None, 'at_proof'
                if not storage_ambiguous(v, fl, h):     # storage is exact here (R34d AUD-P2 snapshot rule)
                    # R34f R3-F4: storage-exact credits are always weighed from storage (gt_pool.md L8); a state-file
                    # record that disagrees is stale or mis-keyed: it is reported (at_proof_ignored), never used
                    cand, how = {credit_weight(v, fl, h, S, epochlen, wb)}, 'storage'
                    if rcand and not cand <= rcand and f'{h}/{fl[:8]}' not in apig:
                        apig.append(f'{h}/{fl[:8]}')
                elif rcand:                 # R34e R3-P1: the state at the proof (a state file that holds this tag)
                    cand = rcand
                elif states is not None and fl in states and Hx:
                    # R34c AP1-01 with the proof height: the proof ran before (H - 1) or after (H) the tag's Lock/Unlock
                    # in its own block, if any (R34e R3-P1: never H = h when the history does not name the proof).
                    # R34e-A1: only a tag the history holds events of, and only where storage is ambiguous: a tag in
                    # the scope with no event (locked by an earlier process) is weighed from storage or at its proof,
                    # never from an empty replay (0, 0, 0)
                    sq = [(x[0], x[1], x[2], x[3]) for x in states.get(fl, [])]
                    cand = set()
                    for H in (Hx - 1, Hx):
                        cand.add(state_weight(PV.snap_state(sq, h, H), h, S, epochlen, wb))
                    how = 'history'
                elif apf is not None:       # R34e R3-P1: read the chain at the proof
                    try:
                        cand, how = at_proof_weights(apf(h, [fl]), fl, h, S, epochlen, wb), 'at_proof'
                    except Exception as ex:  # noqa: BLE001 — a failed read is unverified, never a guessed weight
                        cand, how = None, f'at_proof read failed: {str(ex)[:80]}'
                else:
                    cand, how = None, 'storage ambiguous (L8: two lock changes after h) and no state at the proof'
                src[how if cand else 'unverified'] = src.get(how if cand else 'unverified', 0) + 1
                if not cand:
                    if f'{h}/{fl[:8]}: {how}' not in unver:
                        unver.append(f'{h}/{fl[:8]}: {how}')
                    utags.add(fl)
                    continue
                k = blk.setdefault((fl, h), [frozenset(cand), 0])
                k[1] += 1
        for (fl, h), (cand, k) in blk.items():  # one proof tx per block: its credits share one order
            if len(cand) == 1:
                fixed[fl] = fixed.get(fl, 0) + k * next(iter(cand))
            else:
                pairs.setdefault(fl, []).append({k * x for x in cand})
                fixed.setdefault(fl, 0)
        W = {}
        for fl in set(fixed) | set(pairs):
            cw = int(v.get(f'W{e}_{fl}', 0))
            if fl not in pairs:
                W[fl] = fixed[fl]
            elif achievable(fixed[fl], pairs[fl], cw):    # the contract's value is one the block order allows
                W[fl] = cw
            else:
                W[fl] = fixed[fl] + sum(min(c) for c in pairs[fl])
        for fl in utags:
            W.pop(fl, None)                 # its weight is unknown: the W / claim checks skip it
        # R34f-P1-F3: under UNVERIFIED, TW is the re-derived W of every weighable tag plus the contract's W of each
        # unweighable one (was the contract's TW, checked against itself)
        TW = sum(W.values()) + sum(int(v.get(f'W{e}_{t}', 0) or 0) for t in utags)
        p4, v4 = v4_identities(v, states, lkb_r, scope)
        bad += p4
    else:
        w, W, TW = g.expected_epoch(blocks, tagset, stakes, S, epochlen, skip)
    if ublk:                                # R34e R2-F1: a block not singled out: its tags' w / W / claims and TW unknown
        unver = list(unver) + ublk
        for t in btags:
            W.pop(t, None)
            w[t] = int(v.get(f'w{e}_{t}', 0) or 0)     # the contract's count stands in: its w is not re-derivable
        utags = set(utags) | btags
        TW = sum(x for t, x in W.items() if t not in utags) + sum(int(v.get(f'W{e}_{t}', 0) or 0) for t in utags)   # R34f-P1-F3
    for t in checked:
        if t in utags:                      # R34e R3-P1: unweighable, reported as unverified (its w is still checked)
            if int(v.get(f'w{e}_{t}', 0)) != w.get(t, 0):
                bad.append(f'tag {t}: contract w {v.get(f"w{e}_{t}")} vs chain {w.get(t, 0)}')
            continue
        if int(v.get(f'w{e}_{t}', 0)) != w.get(t, 0) or int(v.get(f'W{e}_{t}', 0)) != W.get(t, 0):
            bad.append(f'tag {t}: contract w {v.get(f"w{e}_{t}")} W {v.get(f"W{e}_{t}")} vs chain {w.get(t, 0)} {W.get(t, 0)}')
    if int(v.get(f'TW{e}', 0)) != TW:
        bad.append(f'TW {v.get(f"TW{e}")} vs {TW}')
    # R34f-P1-F3: the storage identity (Claim reads TW<e>; credit() adds wt to W<e>_<tag> and TW<e> together, gt_pool_v4.bas
    # credit lines 140-190): it needs no weighing, so it is checked under UNVERIFIED too
    sumW = sum(int(x or 0) for k, x in v.items() if re.fullmatch(rf'W{e}_[0-9a-f]{{16}}', k))
    if int(v.get(f'TW{e}', 0) or 0) != sumW:
        bad.append(f'TW identity: storage TW{e} {v.get(f"TW{e}")} vs sum W{e}_<tag> {sumW}')
    P0 = int(v.get(f'P0_{e}', 0))
    for t in checked:
        if f'c{e}_{t}' in v and t not in utags:
            want = min(P0 * W.get(t, 0) // TW, P0 * cap // 100) if TW else 0
            if int(v[f'c{e}_{t}']) != want:
                bad.append(f'claim {t}: {v[f"c{e}_{t}"]} vs formula {want}')
    pots = sum(int(x) for k, x in v.items() if re.fullmatch(r'P\d+', k))
    liab = int(v.get('burned', 0)) + pots + sum(int(x) for k, x in v.items() if k.startswith('s_'))
    esc = None
    if ver >= 4:          # GT-B86: the make-whole escrow is held by the pool until the outsider claims it
        esc = escrow_identity(v)
        bad += esc['problems']
        liab += esc['held']
    if liab != bal:
        bad.append(f'conservation: balance {bal} vs burned + pools + stakes{" + escrow" if esc else ""} {liab}')
    prov = None
    if ver >= 3:
        iv = lambda k: int(v.get(k, 0))
        if iv('inF') + iv('inS') != iv('burned') + pots + iv('outP') + iv('outC') + iv('outZ'):     # v5: + outZ (Sunset)
            bad.append(f"provenance: inF {iv('inF')} + inS {iv('inS')} != burned + pots {pots} + outP {iv('outP')} + outC {iv('outC')} + outZ {iv('outZ')}")
        claims = sum(int(x) for k, x in v.items() if re.fullmatch(rf'c{e}_[0-9a-f]{{16}}', k))
        prov = {k: iv(f'{k}{e}') for k in ('Ff', 'Fs', 'Fr', 'Fp', 'Fo', 'Fz')}
        if prov['Ff'] + prov['Fs'] + prov['Fr'] - prov['Fp'] - claims - prov['Fo'] - prov['Fz'] != iv(f'P{e}'):
            bad.append(f'epoch provenance: {prov} claims {claims} vs P{e} {iv(f"P{e}")}')
        prov['claims'] = claims
        inflow = prov['Ff'] + prov['Fs'] + prov['Fr']
        prov['entry_fee_share'] = round(prov['Ff'] / inflow, 4) if inflow else None
    bad += early_unlocks(unlocks)
    claims_e = {t: int(v[f'c{e}_{t}']) for t in tagset if f'c{e}_{t}' in v}
    Wbt = dict(W, **{t: int(v.get(f'W{e}_{t}', 0)) for t in utags})
    bt = boost_transfer({t: c for t, c in w.items() if c}, Wbt, TW, P0, cap, claims_e, wb)
    bad += [f'boost transfer: {x}' for x in bt['problems']]
    verdict = 'FAIL' if bad else ('UNVERIFIED' if unver else 'PASS')
    return {'boost_transfer': bt, 'v4': v4, 'escrow': esc, 'ok': not bad and not unver, 'verdict': verdict, 'problems': bad,
            'unverified': unver, 'weighed_from': src, 'at_proof_ignored': apig, 'order_ambiguous_blocks': sum(len(x) for x in pairs.values()),
            'epoch': e, 'version': ver, 'proven': len(proven), 'block_ids_checked': ids_checked,
            'tags_checked': sorted(t[:12] for t in checked) if tags else 'all',
            'proven_range': [proven[0], proven[-1]] if proven else [], 'credits': w, 'weights': W, 'TW': TW, 'P0': P0,
            'claims': {t: int(v[f'c{e}_{t}']) for t in tagset if f'c{e}_{t}' in v}, 'late_uncredited': len({x for x in skip if x[1] in tagset}),
            'provenance': prov, 'balance': bal, 'burned': int(v.get('burned', 0))}


def _scread():
    """harness/gametheory/sc_node_read.py (r34c GT-B53), loaded by path: next to this file, else under the working
    directory or on sys.path (a KAT runs a mutated copy of this file from a temporary directory)"""
    import importlib.util as _iu
    here = Path(__file__).resolve().parent / 'sc_node_read.py'
    cands = [here, Path.cwd() / 'harness/gametheory/sc_node_read.py'] + [Path(x) / 'sc_node_read.py' for x in sys.path if x]
    sp = _iu.spec_from_file_location('sc_node_read', next((c for c in cands if c.is_file()), here))
    m = _iu.module_from_spec(sp)
    sp.loader.exec_module(m)
    return m


def _gtl():
    """playbooks/gtlib.py (node_floor / floor_check, R34 GT-B88), imported on use (r33 TK1: --help works without it)"""
    if 'gtlib' in sys.modules:
        return sys.modules['gtlib']
    for c in [Path(__file__).resolve().parents[2] / 'playbooks', Path.cwd() / 'playbooks']:
        if (c / 'gtlib.py').is_file() and str(c) not in sys.path:
            sys.path.insert(0, str(c))
    import gtlib
    return gtlib


# R34 GT-B87 / GT-B88 / GT-B90 (D-GT-75, 2026-11-22): two nodes read at ONE pinned topoheight. node 1 (10102) is pruned
# to 7,498,540, node 2 (20102) to 7,930,057; each node's floor is gtlib.node_floor (max(PRUNED_FLOOR, its GetInfo
# prunedheight)); a read below the max of both floors is refused before anything else is read (gtlib.BelowFloor).
SETTLE = 8          # the pinned topoheight sits this many blocks under the lower tip (config.STABLE_LIMIT): a tip race
                    # between the nodes is not a disagreement
HEX64_RX = re.compile(r'(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])')
DIFF_IGNORE = ('read_at', 'nodes', 'measured_at', 'node')
NODE_ROLES = {10102: 'node1', 20102: 'node2', 40102: 'shadow'}   # R35 GT-B129: the RPC port names the node


def node_of(url, info=None, now=None):
    """R35 GT-B129: the node provenance a re-audit record carries: role (by RPC port: node1 10102, node2 20102, shadow
    40102, else other), the port (no host), version, prunedheight, topoheight and started_at (10 s bucket) from its
    GetInfo. Pure."""
    m = re.search(r':(\d+)(?:/|$)', str(url))
    port = int(m.group(1)) if m else None
    i = info or {}
    import time as _t
    now = int(now if now is not None else _t.time())
    return {'role': NODE_ROLES.get(port, 'other'), 'rpc_port': port, 'version': str(i.get('version', ''))[:60],
            'prunedheight': int(i.get('prunedheight') or 0), 'topoheight': int(i.get('topoheight') or 0),
            'started_at': (now - int(i.get('uptime') or 0)) // 10 * 10 if i.get('uptime') is not None else None}


def stamp(res, url, info=None):
    """R35 GT-B129: res with `node` (node_of) and `measured_at` added (a _node2 record names node 2). Pure but the clock."""
    import time as _t
    res['node'] = node_of(url, info)
    res['measured_at'] = _t.strftime('%Y-%m-%dT%H:%M:%S%z')
    return res


def pair_records(a, b):
    """R35 GT-B129: the comparator of one epoch's two re-audit records (node 1's and the _node2 one): {'epoch', 'roles',
    'match', 'diff_n', 'diff' (field_diff, node-local fields ignored), 'ok'}; ok needs both records to name their node
    (node1 / node2), the same epoch and identical results. Pure."""
    ra, rb = ((a or {}).get('node') or {}).get('role'), ((b or {}).get('node') or {}).get('role')
    d = field_diff(a or {}, b or {})
    same_epoch = (a or {}).get('epoch') is not None and (a or {}).get('epoch') == (b or {}).get('epoch')
    return {'epoch': (a or {}).get('epoch'), 'roles': [ra, rb], 'match': not d, 'diff_n': len(d), 'diff': d[:20],
            'ok': ra == 'node1' and rb == 'node2' and same_epoch and not d}


class NodeMismatch(RuntimeError):
    """the two nodes name different blocks (or heights) at the pinned topoheight: no shared chain point, refused"""


def node_floor_of(info, node='node'):
    """the node's read floor from its GetInfo (gtlib.node_floor with the GetInfo already read); None on a testnet / sim
    node (GetInfo testnet true: the mainnet pruned floor does not apply there)"""
    if info.get('testnet') is True:
        return None
    return _gtl().node_floor(node, rpc=lambda hp, m, p=None: info)


def shared_read_at(nodes, call, need_heights=(), settle=SETTLE):
    """one chain point both (all) nodes serve: T = min(tip topoheights) - settle; the block header at T must name the
    same hash and height on every node (else NodeMismatch); T's height and every height in need_heights must be >= the
    max of the nodes' floors (else gtlib.BelowFloor, nothing further read). call(node, method, params) -> result.
    Returns {'topoheight', 'height', 'floor', 'block12', 'nodes': [fingerprint per node]}; a fingerprint holds the
    node's rpc, tip, prunedheight, floor, network flag, version and the 12-hex prefix of its block at T (no address)."""
    nodes = list(nodes)
    if len(nodes) < 2 or len(set(nodes)) != len(nodes):
        raise ValueError('shared_read_at: two distinct nodes are needed')
    gl = _gtl()
    infos = {n: call(n, 'DERO.GetInfo', None) or {} for n in nodes}
    floors = {n: node_floor_of(i, n) for n, i in infos.items()}
    fl = [f for f in floors.values() if f is not None]
    floor = max(fl) if fl else None
    T = min(int(i['topoheight']) for i in infos.values()) - int(settle)
    if floor is not None:      # nothing is read at T when T itself lies under a node floor
        gl.floor_check(' + '.join(nodes), T, floor=floor)
    hdr = {n: ((call(n, 'DERO.GetBlockHeaderByTopoHeight', {'topoheight': int(T)}) or {}).get('block_header') or {}) for n in nodes}
    hs = {n: (str(h.get('hash', '')).lower(), int(h['height']) if h.get('height') is not None else None) for n, h in hdr.items()}
    if len(set(hs.values())) != 1 or None in {x[1] for x in hs.values()}:
        raise NodeMismatch('the nodes disagree at the pinned topoheight %d: %s' % (
            T, {n: (x[0][:12], x[1]) for n, x in hs.items()}))
    H = next(iter(hs.values()))[1]
    if floor is not None:
        for h in [H] + [int(x) for x in need_heights]:
            gl.floor_check(' + '.join(nodes), h, floor=floor)
    fps = [{'rpc': str(n).replace('http://', '').replace('/json_rpc', ''), 'tip_topoheight': int(infos[n]['topoheight']),
            'tip_height': int(infos[n].get('height', 0) or 0), 'prunedheight': int(infos[n].get('prunedheight') or 0),
            'floor': floors[n], 'testnet': bool(infos[n].get('testnet')), 'version': str(infos[n].get('version', ''))[:40],
            'block12_at_read_at': hs[n][0][:12]} for n in nodes]
    return {'topoheight': T, 'height': H, 'floor': floor, 'block12': hs[nodes[0]][0][:12], 'nodes': fps}


def _short(x):
    """a value as a diff shows it: a 64-hex id cut to 12 hex (a record never holds a full id). Pure."""
    if isinstance(x, str):
        return HEX64_RX.sub(lambda m: m.group(0)[:12] + '..', x)
    return x


def flat(d, pre=''):
    """{dotted path: leaf} of a JSON value (dict keys sorted, list items by index). Pure."""
    out = {}
    if isinstance(d, dict):
        for k in sorted(d, key=str):
            out.update(flat(d[k], f'{pre}.{k}' if pre else str(k)))
    elif isinstance(d, (list, tuple)):
        for i, x in enumerate(d):
            out.update(flat(x, f'{pre}[{i}]'))
        if not d:
            out[pre] = []
    else:
        out[pre] = d
    return out


def field_diff(a, b, ignore=DIFF_IGNORE):
    """[{'field', 'a', 'b'}] of every leaf that differs between two results (a field missing on one side is None there);
    top-level keys in ignore are skipped. Values are shown with 64-hex ids cut (_short). Pure."""
    fa = flat({k: v for k, v in (a or {}).items() if k not in ignore})
    fb = flat({k: v for k, v in (b or {}).items() if k not in ignore})
    return [{'field': _short(k), 'a': _short(fa.get(k)), 'b': _short(fb.get(k))}
            for k in sorted(set(fa) | set(fb)) if fa.get(k) != fb.get(k) or (k in fa) != (k in fb)]


def audit(url, scid, e, tags=None, strict=False, read_at=None, floor=None):
    """r34 COH-18: the state is read AT one topoheight (GetInfo first, then GetSC at that topoheight), and the result
    names it (read_at: topoheight + height), so balance and burned in a re-audit record are tied to a chain point.
    r34c GT-B53: the variables are read in pages (limit + nextcursor, sc_node_read.read_vars), not as one unbounded
    dump, and `installed` is checked (strict: the CLI; a node that does not report it is refused).
    R34 GT-B88: the node's floor (gtlib.node_floor from its GetInfo; none on a testnet node) is checked against the
    epoch's first height before any block is read (gtlib.BelowFloor; the variables are read at the tip, above it). R34 GT-B87: read_at
    ({'topoheight', 'height'}, shared_read_at) pins the read instead of this node's tip; floor then comes with it.
    The result also carries the chain-side fields a two-node diff compares: block_ids (b<h> / tip<h + 1> per proven
    h, 12 hex), stakes (s_ / since_ / ul_ per tag) and at_proof_read (T and the tag state at T - 1 / T per credit)."""
    if read_at is None:
        try:
            info = rpc(url, 'DERO.GetInfo', None)
            at = {'topoheight': int(info['topoheight']), 'height': int(info['height'])}
            floor = node_floor_of(info, url)
        except Exception:  # noqa: BLE001 — a node (or a KAT fake) without GetInfo: read at the tip, say so
            at = None
    else:
        at = {'topoheight': int(read_at['topoheight']), 'height': int(read_at['height'])}
    gl = _gtl()
    r = _scread().read_vars(lambda m, p: rpc(url, m, p), scid, topoheight=at['topoheight'] if at else None, strict=strict)
    v, bal = r['stringkeys'], int(r['balance'])
    if floor is not None:      # GT-B88: the epoch's blocks are read below; refused under the node floor
        gl.floor_check(url if read_at is None else 'both nodes (the shared floor)', int(e) * int(v.get('epochlen', 400)), floor=floor)
    call = lambda m, p: rpc(url, m, p)
    hi = at['topoheight'] if at else r.get('topoheight')
    apf0 = rpc_at_proof(call, scid, hi, lambda h: proof_ids(v, h)) if hi else None      # R34e R3-P1
    seen = {}

    def apf(h, tg):
        c = apf0(h, tg)
        seen[h] = c
        return c
    res = audit_state(v, bal, e, tags, lambda h: proven_block(call, v, h, hi),   # R34e-A5 / R2-F1
                      at_proof=apf if apf0 else None)
    res['getsc'] = {'installed': r['installed'], 'pages': r['pages']}
    res['read_at'] = at or {'topoheight': None, 'height': None, 'note': 'GetInfo unavailable: read at the tip'}
    if isinstance(res, dict) and 'epoch' in res:
        L = int(v.get('epochlen', 400))
        prs = sorted(int(k[2:]) for k in v if k.startswith('pr') and k[2:].isdigit() and int(k[2:]) // L == int(e))
        res['block_ids'] = {str(h): sorted(x[:12] for x in proof_ids(v, h)) for h in prs}
        res['stakes'] = {k[4:]: {x: v.get(f'{x}{k[4:]}') for x in ('s_', 'since_', 'ul_')}
                         for k in sorted(v) if k.startswith('tag_')}
        res['at_proof_read'] = {str(h): {'T': c.get('T'), 'H': c.get('H'), 'before': dict(sorted(c.get('before', {}).items())),
                                         'after': dict(sorted(c.get('after', {}).items()))} for h, c in sorted(seen.items())}
    return res


def audit_pair(url1, url2, scid, e, tags=None, strict=False, settle=SETTLE):
    """R34 GT-B87: the epoch audited on two nodes at ONE pinned topoheight (shared_read_at: refused below the max of both
    node floors, or when the nodes name different blocks there). Returns {'two_node', 'read_at', 'nodes' (fingerprints),
    'verdicts' {node: verdict}, 'match', 'diff' (field_diff of the two results), 'audits' [node 1, node 2],
    'verdict'}: verdict is node 1's when the results match field by field, else 'MISMATCH' (refused: ok false)."""
    at = shared_read_at([url1, url2], lambda n, m, p: rpc(n, m, p), settle=settle)
    rs = [audit(u, scid, e, tags, strict=strict, read_at=at, floor=at['floor']) for u in (url1, url2)]
    d = field_diff(rs[0], rs[1])
    fps = at['nodes']
    return {'two_node': True, 'epoch': e, 'read_at': {k: at[k] for k in ('topoheight', 'height', 'floor', 'block12')},
            'nodes': fps, 'verdicts': {fps[0]['rpc']: rs[0].get('verdict'), fps[1]['rpc']: rs[1].get('verdict')},
            'match': not d, 'diff': d, 'diff_n': len(d), 'audits': rs,
            'verdict': rs[0].get('verdict') if not d else 'MISMATCH', 'ok': (not d) and bool(rs[0].get('ok'))}


def records_transfer(root=None):
    """r34 WS4: the realized boost transfer of every epoch audit already in the committed records (no RPC): the
    pool records' 'audit' blocks and the re-audit records. Returns [{record, epoch, version, transfer...}]."""
    rt = Path(root or Path(__file__).resolve().parents[2]) / 'harness/runtime'
    out = []
    for f in sorted(rt.glob('gt_pool_mainnet_2*.json')) + sorted(rt.glob('gt_pool_reaudit_mainnet_*.json')):
        try:
            d = json.loads(f.read_text())
        except (OSError, ValueError):
            continue
        a = d.get('audit') if isinstance(d.get('audit'), dict) else d
        if not isinstance(a, dict) or 'credits' not in a or 'TW' not in a:
            continue
        cap = int(((d.get('params') or {}).get('cap')) or 30)
        bt = boost_transfer({t: c for t, c in (a.get('credits') or {}).items() if c}, a.get('weights') or {}, int(a.get('TW') or 0),
                            int(a.get('P0') or 0), cap, {t: int(x) for t, x in (a.get('claims') or {}).items()})
        out.append({'record': f.name, 'epoch': a.get('epoch', d.get('epoch')), 'version': a.get('version', 2), 'P0': a.get('P0'),
                    'members_credited': sum(1 for c in (a.get('credits') or {}).values() if c),
                    'share_transfer': round(bt['share_transfer'], 6), 'claims_transfer_atomic': bt['claims_transfer_atomic'],
                    'member_gain_max': round(bt['member_gain_max'], 6), 'max_weight_over_credits': bt['max_weight_over_credits'],
                    'ok': bt['ok'], 'problems': bt['problems']})
    return out


def write_out(out, text):
    """r34 INF-H4: a re-audit record aimed at harness/runtime/gt_pool_reaudit_*.json goes through the record fence
    (harness/kit/recordfence.write_record, the outbox); any other --out path is written as given."""
    root = Path(__file__).resolve().parents[2]
    p = Path(out) if Path(out).is_absolute() else Path.cwd() / out
    try:
        rel = p.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        rel = None
    if rel and re.fullmatch(r'harness/runtime/gt_pool_reaudit_[\w.-]+\.json', rel):
        # R34g-P3-F4: a committed re-audit holds 12-hex ids and tag labels only (pool_ids.label_text); a record with a
        # full id, key, address or path left is refused, nothing is written
        import importlib.util as _iu
        sp = _iu.spec_from_file_location('pool_ids', root / 'harness/gametheory/pool_ids.py')
        PI = _iu.module_from_spec(sp)
        sp.loader.exec_module(PI)
        text = PI.label_text(text)
        bad = PI.problems(json.loads(text)) + [x for x in ('/Users/', '/private/') if x in text]
        if bad:
            raise ValueError(f'pool re-audit record refused: {bad}')
        sys.path.insert(0, str(root / 'harness/kit'))
        import recordfence  # noqa: E402
        return recordfence.write_record(rel, text)
    p.write_text(text)
    return p


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--scid', default=None)
    ap.add_argument('--epoch', type=int, default=None)
    ap.add_argument('--records', action='store_true', help='the boost transfer of every committed epoch audit (no RPC)')
    ap.add_argument('--state-file', default=None, help='no RPC: a JSON {storage, balance, epoch, blocks {h: {blob, txcount}}, history}')
    ap.add_argument('--tags', default=None)
    ap.add_argument('--rpc', default='127.0.0.1:10102')
    ap.add_argument('--second-rpc', default=None, help='R34 GT-B87: audit on this node too, both at one pinned topoheight '
                    '(node 2: 127.0.0.1:20102); the result carries both verdicts and a field-by-field diff')
    ap.add_argument('--settle', type=int, default=SETTLE, help='--second-rpc: the pinned topoheight is min(tips) - settle')
    ap.add_argument('--out', default=None)
    a = ap.parse_args(argv)
    if a.records:
        rows = records_transfer()
        for r in rows:
            print(f"{'ok  ' if r['ok'] else 'FAIL'} {r['record']} epoch {r['epoch']} v{r['version']}: boost moved "
                  f"{r['share_transfer']:.4f} of the pot (<= 0.1716), claims {r['claims_transfer_atomic']} atomic over the "
                  f"unboosted counterfactual, top member gain {r['member_gain_max']:.4f} (<= 0.1235), max W/credit "
                  f"{r['max_weight_over_credits']}" + ('' if r['ok'] else f" · {r['problems']}"))
        bad = [r for r in rows if not r['ok']]
        print(f'pool boost transfer over the records: {len(rows) - len(bad)}/{len(rows)} epochs within the bounds')
        return 3 if bad or not rows else 0
    if a.state_file:
        try:
            d = json.loads(Path(a.state_file).read_text())
            d = d.get('audit_input', d) if isinstance(d, dict) else d
            ep = a.epoch if a.epoch is not None else int(d['epoch'])
            blocks = {int(h): b for h, b in d['blocks'].items()}
        except (OSError, ValueError, KeyError, TypeError) as ex:
            print(f'state file: {ex}'); return 2
        try:                # R34f R3-F2: a --tags entry that is not a registered 16-hex tag is refused (exit 2)
            res = audit_state(d['storage'], int(d.get('balance', 0)), ep, a.tags.split(',') if a.tags is not None else None,
                              lambda h: {'blob': blocks[h]['blob'], 'block_header': {'txcount': blocks[h]['txcount']}},
                              history=d.get('history'), at_proof=d.get('at_proof'))
        except ValueError as ex:
            if not str(ex).startswith('--tags refused'):
                raise
            print(f'refused: {ex}'); return 2
    else:
        if not a.scid or a.epoch is None or not re.fullmatch(r'[0-9a-f]{64}', a.scid.lower()):
            print('a SCID is 64 hex digits, and --epoch is needed'); return 2
        tg = a.tags.split(',') if a.tags is not None else None
        try:
            if a.second_rpc:            # R34 GT-B87: two nodes, one pinned topoheight, a field-by-field diff
                pr = audit_pair(f'http://{a.rpc}/json_rpc', f'http://{a.second_rpc}/json_rpc', a.scid.lower(), a.epoch, tg,
                                strict=True, settle=a.settle)
            else:
                res = audit(f'http://{a.rpc}/json_rpc', a.scid.lower(), a.epoch, tg, strict=True)
                try:
                    _info = rpc(f'http://{a.rpc}/json_rpc', 'DERO.GetInfo', None)
                except Exception:  # noqa: BLE001 — provenance without GetInfo: role and port only
                    _info = None
                stamp(res, a.rpc, _info)                # R35 GT-B129: the record names the node it came from
        except ValueError as ex:
            if not str(ex).startswith('--tags refused'):
                raise
            print(f'refused: {ex}'); return 2
        except (_gtl().BelowFloor, NodeMismatch) as ex:      # GT-B88 / GT-B87: refused before the audit read anything more
            print(f'refused: {ex}'); return 2
        if a.second_rpc:
            if a.out:
                write_out(a.out, json.dumps(pr, indent=1))
            print(f"pool audit epoch {a.epoch} on 2 nodes at topoheight {pr['read_at']['topoheight']} (height "
                  f"{pr['read_at']['height']}, floor {pr['read_at']['floor']}): verdicts {pr['verdicts']} · "
                  + ('results identical field by field' if pr['match'] else f"MISMATCH in {pr['diff_n']} field(s): {pr['diff'][:5]}"))
            if not pr['match']:
                return 3
            res = pr['audits'][0]
            return 0 if res['ok'] else (4 if res['verdict'] == 'UNVERIFIED' else 3)
    if a.out:
        write_out(a.out, json.dumps(res, indent=1))
    print(f"pool audit (v{res['version']}) epoch {res['epoch']}: {res['verdict']} · proven {res['proven']} {res['proven_range']} · "
          f"credits {sum(res['credits'].values())} · TW {res['TW']} · P0 {res['P0']} · claims {res['claims']} · burned {res['burned']}"
          + (f" · provenance {res['provenance']}" if res['provenance'] else '')
          + f" · boost transfer {res['boost_transfer']['share_transfer']:.5f} (<= {res['boost_transfer']['bound_share']}), "
            f"claims moved {res['boost_transfer']['claims_transfer_atomic']}"
          + (f" · v4 {res['v4']}" if res['v4'] else '')
          + (f" · weighed from {res['weighed_from']}" if res['weighed_from'] else '')
          + (f" · tags checked {res['tags_checked']} (w / W / claims; TW over every tag)" if res['tags_checked'] != 'all' else '')
          + (f" · unverified {res['unverified'][:3]}" if res['unverified'] else '')
          + ('' if not res['problems'] else f" · problems {res['problems'][:3]}"))
    return 0 if res['ok'] else (4 if res['verdict'] == 'UNVERIFIED' else 3)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
