#!/usr/bin/env python3
"""gt_pool_cycle.py — R33 GT-B29 / R34 W34-2 (artifacts/dero-game-theory-rft.md §8.1 M5/M6, §8.4): one measured epoch
of the verified mining pool gt_pool.bas, with the beacon gt_beacon.bas, run WITHOUT any LLM (python3 -I, stdlib only,
JSONL events). It installs the CURRENT sources (gt_pool v3, gt_beacon v2) and still reads and re-audits the R33 v2
contracts (gametheory/contracts/r33/) a run's state points at.

  install   gt_pool + gt_beacon from the wallet of the first name (txid = SCID; a re-run reuses the run's SCIDs and
            refuses an SCID whose on-chain code is not the file's code)
  register  every wallet Registers (the entry fee); its tag (gtlib.pool_tag) must then exist in the contract
  fund      the first wallet Funds the current epoch with --sponsor atomic
  mine      sim only: one tagged gt-dero-miner per wallet on the private chain (mainnet: the earn job mines with
            --game-tag, playbooks/gt_earn.py)
  prove     --anchors times: Anchor (the tx lands in some block H), ProveBlock(H), then ProveParent back --depth blocks
            (never below the epoch start or an already proven height); provers rotate over the MEMBERS (v3 pays the
            prover fee only to a member); --chunks uses ProveBlockC/ProveParentC (22 raw 32-byte Hash arguments, ~0.6 x
            the argument bytes) for blocks of at most 704 bytes (R34 ALT-N9-a; the live wallet send of Hash arguments is
            a pre-flight item)
  late      v3: a member whose tag a proof stored as a non-member (u<h>) takes its Late credit inside the window
  claim     after the epoch's proof window every wallet with credit Claims
  audit     the chain audit: for every proven height the block bytes are read again (DERO.GetBlock) and parsed here;
            credits per tag, weights, the total, every claim against pool x W / TW (cap), and the contract's DERO
            balance against burned + every pool + every stake
  beacon    the first wallet Publishes the measured figures with the height range they were measured over (R34 BC-02:
            pool_e<e> = that epoch's proven heights, pool_census = the lowest to the highest proven height of every
            epoch the census sums, pool_scid = from = upto = the install height)
  record    harness/runtime/gt_pool_<network>_<ts>.json (+ the audit verdict)

  python3 -I playbooks/gt_pool_cycle.py --network sim --wallets m1,m2,m3 [--anchors 3 --depth 6]
  python3 -I playbooks/gt_pool_cycle.py --network mainnet --mainnet-confirm --wallets m1,m2,m3,m4,m5
Mainnet spends real DERO of the NEW gt wallets only (D-GT-4); the user's address is banned by hash (D-GT-2).

R34 WS5 (D-GT-53, GT-B78/79; the lock rules: harness/gametheory/pool_v4.py):
  --pool-version 4   installs gametheory/contracts/r34/gt_pool_v4.bas (a NEW SCID) with Initialize(S): --S is required
                     and --S-source names the WS4 lock_leverage record it comes from (mainnet refuses without both);
                     --lock name=atomic:tier sends Lock(T) (tier 2000/8000/32000/128000)
  R4 gate            every operator Lock (--lock or --lock-exercise) is decided by pool_v4.r4_gate first: 0 external
                     accounts in our pool contracts (harness/runtime/gt_external_mainnet.json), 0 external credited tags
                     in the pool's storage, amount <= the WS2 sizing surplus (gt_sizing_last.json surplus_atomic; sim:
                     --sim-surplus), 0 external tags registered, the shortest tier (2,000) on v4; a refused gate sends
                     nothing. Make-whole (verifier B1): withholding a boosted operator Claim is NOT neutral (the outside
                     payout is P0 W / TW with the boosted TW whoever claims), so every claimed epoch with an external
                     credit and an operator boost pays each outside member min(P0 W / (TW - B), cap) - min(P0 W / TW,
                     cap) (pool_v4.epoch_neutrality, from storage) from our locking wallet to the address the pool
                     stores for its tag; the lockex record carries owed / paid per epoch and check_exercise recomputes
                     net_external_transfer_atomic = 0
  --lock-exercise W  LK-5: wallet W locks the contract's S once (never a top-up), keeps it --lock-periods N declared
                     lockh periods (v3 cannot enforce it: the record states declared_until), and every epoch record
                     carries the realized transfer W/TW - w/sum w of its tag (pool_audit WS4 measures it again)
  --lock-plan        read-only (GetInfo + GetSC, no wallet): the R4 decision for --lock-exercise, written as
                     harness/runtime/gt_pool_lockex_plan_<network>_<ts>.json
  R34 GT-B47 / GT-B86 (v4 revision; v3 behaviour unchanged): on --pool-version 4 a block above 280 txs is proven with
                     Stage / ProveS (stage_calls), the make-whole is MakeWhole(e, x) into the contract escrow (the
                     outsider takes it with ClaimMW), and pool_audit applies the start anchor (parse_block h=)
  --beacon-version 3 installs gametheory/contracts/r34/gt_beacon_v3.bas (history "<range> | <h> | <v>", Cancel, SweepAsset
                     to a named address, an identical re-Publish refused); every Publish is skipped when the beacon
                     already holds the same value and range (publish_needed), and the install height is the tx's
                     inclusion height (inclusion_height), never the current height
  --prove-tags all   follow mode proves blocks of EVERY registered tag (an outsider's work too), with the chunked
                     proofs of ALT-N9-a; default 'ours'. A documented join path, not a funded value channel
R35 (child rft D-GT-86):
  GT-B142 budget     every DERO deposit (Fund, the rollover make-whole Fund, Register, Lock, MakeWhole) is reserved from
                     the ONE declared round budget harness/runtime/gt_round_budget_<round>.json first (gtlib.budget_reserve,
                     PoolCycle.call); mainnet without a user-declared budget refuses (nothing sent); a Fund for an epoch
                     nobody proves (--max-proofs 0 / --anchors 0) is refused (fund_scheduled); each record carries 'budget'
  GT-B140 payout     a follow walk is made only while its marginal claim + prover-fee refund covers its fees
                     (PoolCycle.payout_gate, gtlib.proof_payout_ok, event walk_payout); --operator-subsidy makes it anyway,
                     labelled operator-subsidised
R36 (child rft GT-B114, D-GT-80):
  --parallel-provers N  the event follow (--follow --anchor-source miner-log) walks independent events at once, one member
                     wallet per worker (follow_workers: the Anchors from a wallet no worker holds; 0 = every member but
                     the anchor wallet; 1 or fewer than 2 provers = the serial follow); a height a running walk claimed
                     stops another walk above it
  --fast-confirm     a parallel walk's proof waits only for its own block (PROOF_FAST_DEPTH); the walk's last tx is then
                     waited final and every proof re-read (walk_final_check: a dropped proof is un-proven again)
  cutoff rule        an Anchor is sent only when its walk fits before the follow's last usable height (anchor_fits),
                     else anchor_refused_cutoff (epoch 19,855: 7 Anchors paid and never walked)
Exit 0 ok · 3 the audit failed · 5 mainnet without --mainnet-confirm · 6 banned address · 7 refused (R4 gate, S
without its source) · 1 error.
"""
import argparse, base64, datetime, itertools, json, os, re, sys, threading, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gtlib  # noqa: E402
import gt_cycle  # noqa: E402
from gtlib import arg_s, arg_u, banguard  # noqa: E402

ROOT = gtlib.ROOT
POOL = {'pool': 'gt_pool.bas', 'beacon': 'gt_beacon.bas'}
BEACON_SRC = {2: 'gt_beacon.bas', 3: 'r34/gt_beacon_v3.bas'}   # R34 GT-B47: v3 is a new SCID; v2 stays the live source
CHUNK_MAX = 704          # gt_pool v3 ProveBlockC/ProveParentC: 22 chunks of 32 bytes
HEX_MAX_TX = 280         # the hex proof's storage-gas budget at 280 txs: every credit shape with small epoch values 19,730 of
                         # 20,000 (r34d AUD-P6, TestR34dPoolR1HexEveryShape); mainnet-sized epoch values 19,767; every value
                         # the proof STOREs at its largest uvarint length: saturated 19,782 of 20,000, margin 218 (r34d audit
                         # round 2 R2-B, dvm TestR34dPoolR2HexSaturatedValues)
STAGE_PART = 6000        # gt_pool v4 Stage: bytes per call (18,094 storage gas measured, TestR34PoolV4RevisionGas)
STAGE_MAX_PARTS = 64     # gt_pool v4 Stage refuses i >= 64; ProveS n 1..64
STAGE_PROVABLE_TX = 5043  # r34c AP3-02 / r34d AUD-P1: the largest block ProveS proves on EVERY credit shape (tier x keyhash x
                          # Fr x prior proof x tag pattern; the minimum is the 2,000 tier with one shared keyhash, 9 boosted
                          # members on the snapshot path, fee paid, 6,000-byte parts). Compute binds (28 parts: 'Insufficient
                          # Gas'); the 128,000-tier shape alone allowed 6,048. Measured by dvm TestR34dPoolR1StagedEveryShape and
                          # TestR34PoolV4AP301StagedWorstCase, which fail when this constant differs from the minimum
S_MIN = 25000            # gt_pool v4 Initialize refuses S < 25,000 (R34c AP1-04; the smallest WS4 lock_leverage candidate)


def varint_len(h):
    """the length of the uvarint encoding of h (block.go serialize writes the height as one). Pure."""
    n = 1
    while h >= 0x80:
        h >>= 7
        n += 1
    return n


def stage_calls(h, ntx, blob_hex, entry, part=STAGE_PART):
    """gt_pool v4 (R34 GT-B47 RA1-02): the calls that prove a block too big for the hex form: Stage(h, i, hx) for each
    part of at most `part` bytes, then ProveS(h, ntx, n, par) (par 1 for a ProveParent). Raises when the block needs
    more than 64 parts. -> [(entry, args)]. Pure."""
    raw = bytes.fromhex(blob_hex)
    n = (len(raw) + part - 1) // part
    if int(ntx) > STAGE_PROVABLE_TX:      # r34c AP3-02: refuse BEFORE any Stage is paid (ProveS would run out of compute)
        raise ValueError(f'block of {ntx} txs is above the {STAGE_PROVABLE_TX}-tx worst-case ProveS bound (AP3-01): not staged')
    if not 1 <= n <= STAGE_MAX_PARTS:
        raise ValueError(f'block of {len(raw)} bytes needs {n} Stage parts (1..{STAGE_MAX_PARTS})')
    out = [('Stage', [arg_u('h', h), arg_u('i', i), arg_s('hx', raw[i * part:(i + 1) * part].hex())]) for i in range(n)]
    out.append(('ProveS', [arg_u('h', h), arg_u('ntx', ntx), arg_u('n', n), arg_u('par', 1 if entry.startswith('ProveParent') else 0)]))
    return out


STAGE_GAS_MEASURED = 18094   # storage gas of one full 6,000-byte Stage part (TestR34PoolV4RevisionGas)


def proof_price(ntx, nbytes, per, pool_version=4, part=STAGE_PART):
    """R34d AUD-P5: the fee one proof of a block costs, for the GT-B34 fees-per-credit budget: `per` (the measured
    median proof fee) for a hex proof; for a v4 block above HEX_MAX_TX txs (staged), every Stage part at the playbook's
    storage fee (gt_cycle.storage_fee(STAGE_GAS_MEASURED) = 20,000) plus the ProveS. nbytes = the block's length in
    bytes. Pure."""
    if int(pool_version) >= 4 and int(ntx) > HEX_MAX_TX:
        n = max(1, (int(nbytes) + part - 1) // part)
        return n * gt_cycle.storage_fee(STAGE_GAS_MEASURED) + int(per)
    return int(per)


def proof_spent(proofs, abandoned=(), reverted=()):
    """R34d AUD-P5: the fees this run's proofs paid: each proof's fee (the fee it set when the wallet has not indexed it
    yet) plus the Stage calls of a staged proof (rec['stage_fees']). R34d audit round 2 R2-A: `abandoned` = the staged
    proofs stopped before their ProveS (stage_stop), whose Stage and DropStage fees (stage_fees) were paid too.
    R34f-P1-F2: `reverted` = our proof calls that reverted because another prover's proof of h landed first (not
    proofs, but their fee and Stage fees were paid). Pure."""
    one = lambda p: int(p.get('fee') if p.get('fee') is not None else (p.get('fees_set') or 0)) + int(p.get('stage_fees') or 0)
    return sum(one(p) for p in proofs) + sum(int(p.get('stage_fees') or 0) for p in abandoned) + sum(one(p) for p in reverted)


def stage_leftovers(sv, tag, height=None, failed=()):
    """R34c AP1-03: DropStage(h, i) calls for tag's own staged parts x<h>_<tag>_<i> at heights already proven (pr<h>):
    a ProveS that lost the race to another prover (or a stray index) leaves them, and Stage / ProveS refuse a proven
    height. r34c AP3-02: with `height` (the tip), also the parts of a height whose claim window is over, height >=
    (h // epochlen + 1) * epochlen + grace (the pool's own epochlen / grace keys): that height is never proven, and
    its parts would stay in pool storage for good. r34d AP3-02: `failed` = heights whose own ProveS was sent but did not
    record pr<h> (reverted): their parts go at once, not only when the window closes (a ProveS that reverts restores
    them). sv = the pool's GetSC string keys. -> [(entry, args)]. Pure."""
    out = []
    L, g = int((sv or {}).get('epochlen', 0) or 0), int((sv or {}).get('grace', 0) or 0)
    for k in sorted(sv or {}):
        p = k.split('_')
        if not (len(p) == 3 and p[0][:1] == 'x' and p[0][1:].isdigit() and p[1] == tag and p[2].isdigit()):
            continue
        h = int(p[0][1:])
        over = height is not None and L > 0 and int(height) >= (h // L + 1) * L + g
        if f'pr{h}' in sv or over or h in set(int(x) for x in failed):
            out.append(('DropStage', [arg_u('h', h), arg_u('i', int(p[2]))]))
    return out


STAGE_BLOCKS_PER_CALL = 2   # gt_cycle.call: every call waits for its block + 2 more (confirm_wait, the R32 rule)


def stage_stop(sv, h, height, remaining, per_call=STAGE_BLOCKS_PER_CALL):
    """R34d audit round 2 R2-A: why a staged proof of h must stop before its next call, or None. A Stage or ProveS of
    a proven h reverts (Stage line 40, ProveS line 40) and keeps its fee, and every part already sent is lost to the
    race winner, so the playbook re-reads storage before EACH call: 'proven' when pr<h> exists (another member proved
    h); 'window' when the `remaining` calls (the Stage parts left + the ProveS), `per_call` blocks each, cannot land
    before h's proof window closes at (h // epochlen + 1) * epochlen + grace. sv = the pool's GetSC string keys. Pure."""
    sv = sv or {}
    if f'pr{int(h)}' in sv:
        return 'proven'
    L, g = int(sv.get('epochlen', 0) or 0), int(sv.get('grace', 0) or 0)
    if L > 0 and int(height) + int(per_call) * int(remaining) >= (int(h) // L + 1) * L + g:
        return 'window'
    return None


def publish_needed(bv, k, v, frm, upto):
    """R34 GT-B47 RA-BC-L1: False when the beacon already holds exactly this value and range for k (a re-Publish would
    add an identical history entry on v2 and revert on v3). bv = the beacon's GetSC string keys (hex-encoded). Pure."""
    bv = bv or {}
    return not (hexvar(bv.get('v_' + k, '')) == v and hexvar(bv.get('r_' + k, '')) == f'{int(frm)}-{int(upto)}')


def beacon_history(entry, version):
    """one o<n>_<k> history entry -> (range, height, value). v3 (R34 RA-BC-I1): "<from>-<upto> | <h> | <v>", split at
    the first two separators; v2: "<v> | <from>-<upto> | <h>", split at the LAST two (a value may hold " | "). Pure."""
    if int(version) >= 3:
        r, h, v = entry.split(' | ', 2)
    else:
        v, r, h = entry.rsplit(' | ', 2)
    return r, int(h), v
POOL_SRC = {3: 'gt_pool.bas', 4: 'r34/gt_pool_v4.bas', 5: 'r36/gt_pool_v5.bas'}   # R36 GT-B141: v5 (a NEW SCID)
PF_MIN, PF_MAX, PF_DESIGN = 500, 2000, 1700      # gt_pool v5 Initialize(S, PF) bound (line 17, R36-P5-04: <= 2,000) and the design value (R34 WS5: v4 is a new SCID; v3 stays the live source)


def _pool_v4():
    import importlib.util as _iu
    sp = _iu.spec_from_file_location('pool_v4', ROOT / 'harness/gametheory/pool_v4.py')
    PV = _iu.module_from_spec(sp)
    sp.loader.exec_module(PV)
    return PV


def parse_locks(spec, version):
    """--lock name=atomic[:tier] -> {name: (atomic, tier or None)}; v4 needs a valid tier, v3 refuses one. Pure."""
    out = {}
    for x in [y for y in (spec or '').split(',') if y]:
        n, v = x.split('=')
        amt, _, tier = v.partition(':')
        t = int(tier) if tier else None
        if version >= 4 and t not in _pool_v4().TIERS:
            raise ValueError(f'{n}: v4 Lock needs a tier in 2000/8000/32000/128000 (got {tier or "none"})')
        if version < 4 and t is not None:
            raise ValueError(f'{n}: v3 Lock has no tier')
        out[n] = (int(amt), t)
    return out


def install_args(version, S, S_source, network, PF=None):
    """the install sc_rpc arguments of the pool: v4 carries Initialize(S); mainnet needs S and its WS4 source. R36
    GT-B141: v5 carries Initialize(S, PF), PF in 500..20,000 (default the design value 1,700). Pure."""
    if version < 4:
        return []
    if version >= 5:
        pf = PF_DESIGN if PF is None else int(PF)
        if not PF_MIN <= pf <= PF_MAX:
            raise ValueError(f'v5 install needs --PF in {PF_MIN:,}..{PF_MAX:,} (Initialize line 17)')
        return install_args(4, S, S_source, network) + [arg_u('PF', pf)]
    if not S or S < S_MIN or S > 10000000000000:      # R34c AP1-04: the contract refuses S < 25,000 (Initialize 15)
        raise ValueError(f'v4 install needs --S in {S_MIN:,}..10^13')
    if network == 'mainnet' and not S_source:
        raise ValueError('mainnet v4 install needs --S-source (the WS4 lock_leverage record S comes from): no invented S')
    if network == 'mainnet':      # r34 integration (D-GT-56): the record must be pool_v4 --choose-S output naming this S
        try:
            rec = json.loads(Path(S_source).read_text())
        except (OSError, ValueError, TypeError) as e:
            raise ValueError(f'--S-source unreadable: {e}')
        if rec.get('S') != S or 'lock_leverage' not in str(rec.get('source', '')):
            raise ValueError(f"--S-source names S {rec.get('S')} (source {str(rec.get('source'))[:60]!r}), not --S {S}: "
                             'run harness/gametheory/pool_v4.py --choose-S and pass its record')
    return [arg_u('S', S)]


def member_address(sv, tag, network):
    """the address a pool member registered with: tag_<tag> holds SIGNER() (33-byte key, GetSC hex), re-encoded as a
    plain address (deto1 off mainnet) and checked against the tag rule (gtlib.pool_tag). Raises ValueError. Pure."""
    raw = bytes.fromhex(str((sv or {}).get('tag_' + tag, '')))
    if len(raw) != 33:
        raise ValueError(f'tag {tag[:8]}: no 33-byte key in tag_')
    a = banguard.plain_mainnet(raw)
    a = a if network == 'mainnet' else gtlib.network_form(a, 'deto')
    if gtlib.pool_tag(a) != tag:
        raise ValueError(f'tag {tag[:8]}: the stored key does not hash to the tag')
    return a


def parse_block(blob_hex, ntx, m, h=None):
    """(tip hex, [(final, keyhash hex, flags hex, height)]) of a serialized block, parsed from the end exactly as
    gt_pool.pproc does (block/block.go serialize; block/miniblock.go Serialize). The tx count is a varint: 1 byte up
    to 127, 2 bytes (0x80 | low 7 bits, then the rest) from 128 (gt_pool v3, R34 PA-01). Raises on a layout mismatch.
    h given (gt_pool v4, R34 GT-B47 RA1-01): the start anchor too, the miniblock count byte at 112 + varint_len(h)."""
    b = bytes.fromhex(blob_hex)
    p = len(b) - 32 * ntx - 1
    if ntx <= 127:
        if b[p] != ntx:
            raise ValueError(f'tx count byte {b[p]} != {ntx}')
    else:
        if b[p] != ntx >> 7 or b[p - 1] != 0x80 | (ntx & 0x7f):
            raise ValueError(f'tx count bytes {b[p - 1]:02x}{b[p]:02x} != varint {ntx}')
        p -= 1
    q = p - 48 * m - 1
    if b[q] != m or b[q - 33] != 1:
        raise ValueError('miniblock count / tip count mismatch')
    if h is not None and q != 112 + varint_len(int(h)):
        raise ValueError(f'start anchor: miniblock count at {q}, a block of height {h} has it at {112 + varint_len(int(h))}')
    mbs = []
    for i in range(m):
        x = b[q + 1 + 48 * i: q + 1 + 48 * (i + 1)]
        mbs.append((bool(x[0] & 0x20), x[16:32].hex(), x[32:40].hex(), int.from_bytes(x[3:8], 'big')))
    return b[q - 32:q].hex(), mbs


def expected_epoch(blocks, tags, stakes=None, S=100000, epochlen=400, skip=None):
    """credits per tag and weights from parsed proven blocks: [(h, mbs)] -> ({tag: w}, {tag: W}, TW). stakes =
    {tag: (amount, since)}: the boost min(100 * s / S, 100) applies when since + epochlen <= h (gt_pool credit()).
    skip = {(h, tag)} the contract did not credit (v3: a non-member at proof time that took no Late credit)."""
    w, W = {}, {}
    for h, mbs in blocks:
        for final, _, fl, _ in mbs:
            if final or fl not in tags or (skip and (h, fl) in skip):
                continue
            w[fl] = w.get(fl, 0) + 1
            amt, since = (stakes or {}).get(fl, (0, 0))
            b = min(100 * amt // S, 100) if amt and since + epochlen <= h else 0
            W[fl] = W.get(fl, 0) + 100 + b
    return w, W, sum(W.values())


def hexvar(v):
    """GetSC returns String variables hex-encoded (rpc_dero_getsc.go:138)."""
    try:
        return bytes.fromhex(v).decode('latin-1')
    except (ValueError, TypeError):
        return v


def chunk_args(h, ntx, blob_hex):
    """gt_pool v3 ProveBlockC/ProveParentC arguments: h, ntx, L and 22 Hash-typed ('H', 64 hex digits) 32-byte chunks
    ca..cv, zero-padded; None when the block is longer than 704 bytes (the hex form is used)."""
    raw = bytes.fromhex(blob_hex)
    if len(raw) > CHUNK_MAX:
        return None
    raw = raw + bytes(CHUNK_MAX - len(raw))
    return [arg_u('h', h), arg_u('ntx', ntx), arg_u('L', len(bytes.fromhex(blob_hex)))] + \
        [{'name': 'c' + chr(97 + i), 'datatype': 'H', 'value': raw[32 * i:32 * i + 32].hex()} for i in range(22)]


def beacon_ranges(v, epochlen, e, install_h=None):
    """R34 BC-02: the measured height range of each published figure, from the pool's own proven heights (pr<h>):
    pool_e<e> = the epoch's proven range, pool_census = lowest..highest proven height of every epoch the census sums
    (k<e>_ keys), pool_scid = the install height (or, unknown, the lowest anchored height)."""
    pr = sorted(int(k[2:]) for k in v if k.startswith('pr') and k[2:].isdigit())
    ce = {int(k[1:].split('_')[0]) for k in v if k.startswith('k') and k[1:].split('_')[0].isdigit() and '_' in k}
    pe = [h for h in pr if h // epochlen == e]
    pc = [h for h in pr if h // epochlen in ce]
    anchors = sorted(int(k[1:]) for k in v if k.startswith('b') and k[1:].isdigit())
    ih = install_h if install_h else (anchors[0] if anchors else None)
    return {'epoch': [pe[0], pe[-1]] if pe else None, 'census': [pc[0], pc[-1]] if pc else None,
            'scid': [ih, ih] if ih else None}


FOUND_RX = re.compile(r'Successfully found DERO miniblock[^\n]*?"height"\s*:\s*"?(\d+)')


def found_events(text):
    """[height] of every found-miniblock event in miner log text (the JSON log line 'Successfully found DERO miniblock
    (going to submit)' with its "height"). Pure."""
    return [int(x) for x in FOUND_RX.findall(text or '')]


# R36 GT-B114 (D-GT-80; mainnet epoch 19,855: a 9-proof walk held the follow ~20 min, 7 Anchors were queued and never
# walked, 7 of ~24 finds were credited): the blocks one follow step costs, from send to the moment the next step may go.
# A proof sent through gt_cycle.send waits until its tx is CONFIRM_DEPTH below the tip (wait_tx 'final'), i.e. its own
# block + CONFIRM_DEPTH; with --fast-confirm a walk's proof waits only for its own block (PROOF_FAST_DEPTH: the next
# ProveParent needs tip<h + 1> in the state, which the tx's block already holds) and the walk's LAST tx is then waited
# to CONFIRM_DEPTH and every proof of the walk re-read (walk_final_check). An Anchor is a gt_cycle.call: final +
# confirm_wait's 2 blocks.
PROOF_FAST_DEPTH = 1
ANCHOR_BLOCKS = 1 + gt_cycle.CONFIRM_DEPTH + 2


def proof_blocks(fast):
    """blocks one walk proof holds its prover wallet (send to the next send). Pure."""
    return 1 + (PROOF_FAST_DEPTH if fast else gt_cycle.CONFIRM_DEPTH)


def anchor_fits(height, m, cutoff, per_proof, proven=(), anchor_blocks=ANCHOR_BLOCKS):
    """R36 GT-B114: (ok, detail) — True when the walk of an event at height m, anchored NOW (tip `height`: the Anchor
    lands at height + 1 = H), can prove H .. m before the follow's last usable height `cutoff` ((e + 1) L - 3): the
    Anchor's own blocks plus one proof_blocks() step per unproven height of H .. m (the walk stops at the first proven
    height, as prove_follow_events does). An Anchor whose walk cannot fit would be paid for and never walked (epoch
    19,855: 7 such Anchors, 229 atomic each). Pure."""
    H = int(height) + 1
    n = 0
    for h in range(H, int(m) - 1, -1):
        if h in proven:
            break
        n += 1
    end = int(height) + int(anchor_blocks) + n * int(per_proof)
    return end <= int(cutoff), {'H_est': H, 'proofs': n, 'end_est': end, 'cutoff': int(cutoff), 'per_proof': int(per_proof)}


def follow_workers(names, members, want):
    """R36 GT-B114: (anchor wallet, [prover wallets]) of the parallel event follow. One wallet per worker (a wallet's
    txs stay serial: each spends the balance its previous tx left, gt_cycle.par), the Anchors from a wallet no worker
    holds; provers are members (v3+ pays the prover fee only to a member). want <= 0: every member but the anchor
    wallet. Fewer than 2 provers -> [] (the serial follow). Pure."""
    names, members = list(names or []), list(members or names or [])
    if not names:
        return None, []
    anchor = next((n for n in names if n not in members), None) or members[-1] if members else names[0]
    provers = [n for n in members if n != anchor]
    if int(want or 0) > 0:
        provers = provers[:int(want)]
    return anchor, (provers if len(provers) >= 2 else [])


def next_epoch(prev, height, epochlen, gap_end=None):
    """r34 GT-B12: the epoch the continuous loop measures next: the current epoch for the first, else at least prev + 2
    (the loop's Claim of e is sent at (e + 1) L + grace, inside epoch e + 1; R34f R3-F1: the contract keeps Claim(e)
    open until (e + 5) L + grace (gt_pool_v4.bas Claim lines 40-45), and claim_open sweeps any credited epoch of ours
    still unclaimed in that window) and never one that starts before the gap after the previous record ends (gap_end, a
    height; None = no gap). Pure."""
    h = int(height)
    if gap_end is not None and h < int(gap_end):
        h = int(gap_end)
    cur = h // int(epochlen)
    return cur if prev is None else max(int(prev) + 2, cur)


def start_wait(height, e, epochlen, gap_end=None):
    """r34 GT-B12 (verifier fix): the height the loop waits for before it measures epoch e, or None (no wait): the
    epoch's start + 2 when it has not begun, and never before the --cycle-gap after the previous record ends (gap_end),
    also when gap_end falls inside epoch e (next_epoch alone picked e but did not wait). Pure."""
    h, L = int(height), int(epochlen)
    t = e * L + 2 if h < e * L else None
    if gap_end is not None and h < int(gap_end):
        t = max(t or 0, int(gap_end))
    return t


def rollover_due(v, height, epochlen, grace):
    """[(e, left)] of the epochs gt_pool v3 Rollover(e) accepts at `height`: a pot P<e> > 0 whose claims closed, i.e.
    height >= (e + 5) * epochlen + grace (gt_pool.bas Rollover:40, the Claim deadline :45). The R33 rule
    `e + 5 <= height // epochlen` also fired in the first `grace` blocks of epoch e + 5, where the call reverts and only
    pays its fee (found in the R34 sim pre-flight). Sorted by epoch. Pure."""
    out = []
    for k, x in (v or {}).items():
        if k.startswith('P') and k[1:].isdigit() and int(x or 0) > 0 and int(height) >= (int(k[1:]) + 5) * int(epochlen) + int(grace):
            out.append((int(k[1:]), int(x)))
    return sorted(out)


def window_margin():
    """R34f-P1-F1: blocks of inclusion margin before a contract deadline. A tx sent at tip H (GetInfo height = the top
    block's height, blockchain.go:1189-1196, rpc_dero_getinfo.go:38) executes at BLOCK_HEIGHT >= H + 1, later when the
    mempool lags or the tx is lost and resent (gt_cycle LOST_S / SEND_TRIES), so a call whose deadline D the contract
    checks as BLOCK_HEIGHT >= D is sent only while H + margin < D: pool_v4.FUND_MARGIN (20 blocks, >= 1 + CONFIRM_DEPTH),
    the same margin Fund has. Pure."""
    return int(_pool_v4().FUND_MARGIN)


def before_deadline(height, deadline, margin=None):
    """R34f-P1-F1: True while a call sent at tip `height` still lands before `deadline` (exclusive) with `margin`
    blocks to spare: height + margin < deadline. Pure."""
    m = window_margin() if margin is None else int(margin)
    return int(height) + m < int(deadline)


def late_deadline(h, epochlen, grace):
    """R34f-P1-F1: the first BLOCK_HEIGHT gt_pool_v4.bas Late(h) refuses: (h / L + 1) L + grace (Late line 90). Pure."""
    return (int(h) // int(epochlen) + 1) * int(epochlen) + int(grace)


def claimable(v, tags, height, epochlen, grace, margin=None):
    """R34f R3-F1: [(e, name)] of every epoch our member `name` (tags {name: 16-hex tag}) holds a credit in
    (W<e>_<tag>) and has not claimed (no c<e>_<tag>), while gt_pool_v4.bas Claim accepts it: (e + 1) L + grace <=
    height (Claim line 40) and, R34f-P1-F1, height + margin < (e + 5) L + grace (Claim line 45 refuses BLOCK_HEIGHT >=
    (e + 5) L + grace, and a Claim sent at tip `height` executes at height + 1 or later; margin None = window_margin()).
    margin=0 lists the epochs still open at the tip itself (claim_open logs those inside the margin as closing). Sorted.
    Pure."""
    L, G, H = int(epochlen), int(grace), int(height)
    out = []
    for n, t in sorted((tags or {}).items()):
        for k in (v or {}):
            if k.startswith('W') and k.endswith(f'_{t}') and k[1:-len(t) - 1].isdigit():
                e = int(k[1:-len(t) - 1])
                if f'c{e}_{t}' not in v and (e + 1) * L + G <= H and before_deadline(H, (e + 5) * L + G, margin):
                    out.append((e, n))
    return sorted(out)


MLOG_STALE_S = 600     # R34 GT-B34: the earn miner logs every new job (~1 a block), so 10 min of silence is a dead log


def miner_log_stale(paths, now=None, stale_s=MLOG_STALE_S):
    """R34 GT-B34: None when every --miner-log file exists and was written within stale_s, else {'log', 'age_s'} of
    the first that was not (missing: age_s None). Pure apart from the stat."""
    now = time.time() if now is None else now
    for f in [x for x in str(paths or '').split(',') if x]:
        fp = Path(f)
        if not fp.exists():
            return {'log': fp.name, 'age_s': None}
        age = now - fp.stat().st_mtime
        if age > stale_s:
            return {'log': fp.name, 'age_s': round(age)}
    return None


def measure_epoch(c, a, e, epochlen, grace, m):
    """R34f R3-F1: one measured epoch: the proof walk, then Late, Claim and the audit of e. A failed walk (a
    RuntimeError / TxLost: an estimate that reverts, an anchor off the main chain) no longer skips the Late, the Claim
    and the audit, whose credits are already on the contract (the members' share went to Rollover). Returns
    (lates, claims, audit, prove_error or None)."""
    prove_error = None
    try:
        stale = miner_log_stale(a.miner_log) if a.follow and a.anchor_source == 'miner-log' else None
        if stale:
            # R34 GT-B34 (mainnet epoch 19,853): the earn miner wrote to a rotated-away inode and the visible log stood
            # still, so the event follow saw no finds; a log that has not moved for MLOG_STALE_S is not trusted: the
            # epoch falls back to the chain-scan follow (member blocks from the headers, no log needed)
            c.ev('miner_log_stale', epoch=e, **stale)
            c.prove_follow(e, epochlen, a.max_proofs)
        elif a.follow and a.anchor_source == 'miner-log':     # r34 close GT-B34: anchor on our found-miniblock events
            c.prove_follow_events(e, epochlen, a.max_proofs)
        elif a.follow:
            c.prove_follow(e, epochlen, a.max_proofs)
        else:
            c.prove(e, epochlen)
    except (RuntimeError, gt_cycle.TxLost) as ex:
        prove_error = f'{type(ex).__name__}: {ex}'[:300]
        c.ev('prove_failed', epoch=e, error=prove_error, then='late, claim and audit of the epoch still run')
    lates = c.late(e, epochlen)
    claims = c.claim(e, epochlen, grace)
    au = c.audit(e, m)
    return lates, claims, au, prove_error


def _pool_audit():
    import importlib.util as _iu
    sp = _iu.spec_from_file_location('pool_audit', ROOT / 'harness/gametheory/pool_audit.py')
    PA = _iu.module_from_spec(sp)
    sp.loader.exec_module(PA)
    return PA


# R34 GT-B87 (D-GT-75, 2026-11-22): the epoch is audited a second time on node 2, both nodes at ONE pinned topoheight
# (pool_audit.audit_pair), after the in-loop audit through node 1. The mainnet default second daemon is node 2's
# read-only RPC; 'none' turns it off; sim / testnet have no second node unless one is given.
VERIFY_DAEMON_MAINNET = '127.0.0.1:20102'


def verify_daemon(a):
    """the second daemon of the two-node audit (host:port), or None. Pure."""
    v = getattr(a, 'verify_daemon', None)
    if v is None:
        net = getattr(a, 'network', None)          # R35 GT-B134: testnet node1 is the testnet's second node
        return VERIFY_DAEMON_MAINNET if net == 'mainnet' else gtlib.second_daemon(net) if net == 'testnet' else None
    return None if str(v).lower() in ('', 'none', 'off') else str(v)


def second_audit(c, a, e, PA=None):
    """R34 GT-B87: after the pool_audit event, the two-node audit of epoch e (node 1 = this run's daemon, node 2 =
    verify_daemon(a)) as a 'pool_audit_2node' event, and its summary for the epoch record (both verdicts, the pinned
    read point, both node fingerprints, the field diff, at most 40 rows); a refusal (below a node floor, the nodes
    naming different blocks) or an unreadable second node is a 'pool_audit_2node_refused' event and a summary with
    the reason: the loop goes on, the record says why. None when no second daemon is configured."""
    n2 = verify_daemon(a)
    if not n2:
        return None
    PA = PA or _pool_audit()
    n1 = c.net['daemon']
    try:
        pr = PA.audit_pair(f'http://{n1}/json_rpc', f'http://{n2}/json_rpc', c.run.state['scids']['pool'], e)
    except Exception as ex:  # noqa: BLE001 — never stops the loop; the refusal is evidence
        why = f'{type(ex).__name__}: {ex}'[:300]
        c.ev('pool_audit_2node_refused', epoch=e, second=n2, error=why)
        return {'second_daemon': n2, 'refused': why, 'match': None}
    out = {'second_daemon': n2, 'read_at': pr['read_at'], 'nodes': pr['nodes'], 'verdicts': pr['verdicts'],
           'match': pr['match'], 'diff_n': pr['diff_n'], 'diff': pr['diff'][:40], 'verdict': pr['verdict']}
    c.ev('pool_audit_2node', epoch=e, match=pr['match'], verdicts=pr['verdicts'], read_at=pr['read_at'],
         diff_n=pr['diff_n'], diff=pr['diff'][:5])
    return out


_PA = []
def _pool_ids():
    """harness/gametheory/pool_ids.py (R34g-P3-F4), loaded by path (gtlib.load_pool_ids)"""
    return gtlib.load_pool_ids()


def labeled_record(rec):
    """R34g-P3-F4: a pool record as it may be written: every 64-hex id cut to its 12-hex prefix, every 16-hex tag
    replaced by its label (pool_ids.label_record: 8-hex, 12-hex where 8-hex prefixes collide); raises RuntimeError
    when pool_v4.record_problems still finds a full id, key, address, path or tag (nothing is written). Pure."""
    out = _pool_ids().label_record(rec)
    bad = _pool_v4().record_problems(out)
    if bad:
        raise RuntimeError(f'pool record refused: {bad}')
    return out


def block_of(c, h, ids=()):
    """R34e-A5: DERO.GetBlock of the block at HEIGHT h through c.daemon (derod's {'height': x} is a topoheight:
    pool_audit.block_at_height), the one whose id is in ids when given (read-only)"""
    if not _PA:
        _PA.append(_pool_audit())
    return _PA[0].block_at_height(lambda m_, p_: c.daemon(m_, p_), h, ids)


def entry_ids_of(c, h, entry):
    """R34e R2-F1: the one id `entry` proves block h against (pool_audit.entry_ids), from the pool's storage"""
    if not _PA:
        _PA.append(_pool_audit())
    return _PA[0].entry_ids(c.vars('pool')[0], h, entry)


def proof_ids_of(c, h):
    """R34e-A5: the ids the contract proves block h against (b<h>, tip<h + 1>), from the pool's storage"""
    if not _PA:
        _PA.append(_pool_audit())
    return _PA[0].proof_ids(c.vars('pool')[0], h)


MW_SEND_STALE = 60    # R34e R2-F2: blocks after which an unrecorded make-whole send is taken as never landed
MW_FINAL_DEPTH = gt_cycle.REORG_DEPTH   # R34g-A1-F3: an epoch's make-whole is final only this deep past its deadline


def rollover_height_of(sent, sv, e, h, chain_h=None):
    """R34g-A3-F1 / R34h-A2-F1, F2 (shared by gt_pool_cycle and gt_pool_close, R34h-A1-F4): the Rollover(e) height the
    make-whole Fund targets by (pool_v4.rollover_target), or None while it is not known well enough. Fo<e> in storage
    (anyone's Rollover ran): the chain-derived height (chain_h = chain_rollover_height: the block that first stored
    Fo<e>) whenever it was read; else the height a Fund already sent was aimed by (sent); else the tip while the tip is
    below (e + 7) L + grace (the call was before, so the target is e + 6 for certain); else None. A run-state 'rolled'
    entry is never a source (R34h-A2-F1: our own Rollover may have reverted behind a foreign one). Not rolled: the
    height a sent Fund was aimed by, or the tip when P<e> is 0 (no Rollover can run). Pure."""
    L, g = int(sv.get('epochlen', 400) or 400), int(sv.get('grace', 100) or 100)
    sent_h = int(sent['rollover_h']) if sent and sent.get('rollover_h') is not None else None
    if f'Fo{e}' in sv:
        if chain_h is not None:
            return int(chain_h)
        if sent_h is not None:
            return sent_h
        return int(h) if int(h) < (e + 7) * L + g else None
    if sent_h is not None:
        return sent_h
    if int(sv.get(f'P{e}', 0) or 0) == 0:
        return int(h)
    return None


def chain_rollover_height(c, e, sv):
    """R34h-A2-F1 / F2: the HEIGHT of the block that first stored Fo<e> (whoever's Rollover(e) it was: gt_pool_v4.bas
    Rollover 80-85 stores P<e> 0 and Fo<e> = left > 0 in the same block whose BLOCK_HEIGHT fixes the spread start,
    70-77) -> {'h', 'topo'}, or None when Fo<e> is not in storage. A binary search over DERO.GetSC keysstring at a
    topoheight (read-only, as pool_audit.rpc_at_proof does for pr<h>) between lo = (e + 5) L + grace - 1 (a block at
    topoheight lo has height <= lo, and Rollover reverts below (e + 5) L + grace: line 40) and the tip; the height by
    DERO.GetBlockHeaderByTopoHeight. Cached per process once MW_FINAL_DEPTH topoheights deep. Raises RuntimeError
    when the chain cannot be read or contradicts the bounds (the caller then waits)."""
    if f'Fo{e}' not in sv:
        return None
    cache = c.__dict__.setdefault('_rollover_chain', {})
    if e in cache:
        return cache[e]
    L, g = int(sv.get('epochlen', 400) or 400), int(sv.get('grace', 100) or 100)
    key = f'Fo{e}'
    tip = int(c.topoheight())
    lo, hi = (e + 5) * L + g - 1, tip
    if hi <= lo or not sc_keys_at(c, [key], hi)[key]:
        raise RuntimeError(f'Rollover({e}): Fo{e} not stored at the tip topoheight {hi}')
    if sc_keys_at(c, [key], lo)[key]:
        raise RuntimeError(f'Rollover({e}): Fo{e} already stored at topoheight {lo} (below the claim window close)')
    while hi - lo > 1:                     # absent at lo, present at hi
        mid = (lo + hi) // 2
        if sc_keys_at(c, [key], mid)[key]:
            hi = mid
        else:
            lo = mid
    hd = ((c.daemon('DERO.GetBlockHeaderByTopoHeight', {'topoheight': hi}) or {}).get('block_header') or {})
    if hd.get('height') is None:
        raise RuntimeError(f'Rollover({e}): topoheight {hi} has no block header height')
    out = {'h': int(hd['height']), 'topo': hi}
    if tip - hi >= MW_FINAL_DEPTH:
        cache[e] = out
    return out


def rollover_moved_by(c, e, txid):
    """R34h-A2-F1: True when the block that included txid is the one that moved pot e: P<e> > 0 at its topoheight
    T - 1, P<e> 0 and Fo<e> stored at T (read-only). A reverted call of ours behind someone else's Rollover(e) in an
    earlier block -> False. Two Rollover(e) in the same block share its height, so either is the right one. Raises
    RuntimeError when the tx or the state cannot be read."""
    t = (getattr(c, 'bh_of', {}) or {}).get(txid)
    if not t:
        try:
            tx = ((c.daemon('DERO.GetTransaction', {'txs_hashes': [str(txid)]}) or {}).get('txs') or [{}])[0]
        except Exception as ex:  # noqa: BLE001
            raise RuntimeError(f'Rollover({e}) tx unreadable ({ex})') from ex
        t = int(tx.get('block_height', 0) or 0)
    t = int(t or 0)
    if t <= 0:
        raise RuntimeError(f'Rollover({e}) tx: no block topoheight')
    keys = [f'P{e}', f'Fo{e}']
    a0, a1 = sc_keys_at(c, keys, t - 1), sc_keys_at(c, keys, t)
    return a0[f'P{e}'] > 0 and a1[f'P{e}'] == 0 and a1[f'Fo{e}'] > 0


def fund_pot_part(amount, sv):
    """the net a Fund(f) of `amount` adds to pot f (and so to Fs<f>): net // M + net % M, net = amount - the burn
    (gt_pool_v4.bas inflow 20-40, spread 30-75). Pure."""
    M, beta, a = int(sv.get('M', 8) or 8), int(sv.get('beta', 20) or 20), int(amount)
    net = a - a * beta // 100
    return net // M + net % M


def sc_keys_at(c, keys, topo):
    """the pool's uint64 keys at topoheight `topo` (DERO.GetSC keysstring, read-only; absent -> 0). Raises
    RuntimeError when the state cannot be read (a Fund is never recorded as landed unread)."""
    try:
        r = c.daemon('DERO.GetSC', {'scid': c.run.state['scids']['pool'], 'code': False, 'variables': False,
                                    'keysstring': list(keys), 'topoheight': int(topo)}) or {}
    except Exception as ex:  # noqa: BLE001
        raise RuntimeError(f'pool state at topoheight {topo} unreadable ({ex})') from ex
    vals = r.get('valuesstring')
    if not isinstance(vals, list) or len(vals) != len(keys):
        raise RuntimeError(f'pool state at topoheight {topo}: no values')
    out = {}
    for k, v in zip(keys, vals):
        v = str(v)
        out[k] = 0 if v.startswith('NOT AVAILABLE') else int(v)
    return out


def wallet_fund_txid(c, sent, exclude):
    """R34h-A1-F2: a Fund recorded before its send whose txid never came back (the wallet RPC itself failed): the
    payer wallet's own outgoing entries from the send height (GetTransfers out, read-only) with burn == fund_amount
    and a txid no other deposit of this run holds. -> txid, None (not found: never sent) or 'unknown' (unread)."""
    try:
        r = c.wallet(sent['payer'], 'GetTransfers', {'out': True, 'in': False, 'min_height': int(sent.get('h') or 0)}) or {}
    except Exception:  # noqa: BLE001
        return 'unknown'
    ents = [x for x in (r.get('entries') or []) if not x.get('incoming') and int(x.get('burn') or 0) == int(sent['fund_amount'])
            and x.get('txid') and x['txid'] not in exclude]
    ents.sort(key=lambda x: int(x.get('topoheight') or 0))
    return ents[-1]['txid'] if ents else None


def rollover_fund_state(c, sent, st):
    """R34h-A1-F2 / F5: the state of a rollover make-whole Fund recorded in run state (sent = {txid, h, fund_amount,
    fund_epoch, payer, ...}): 'landed' only when the tx is final in a valid block (gt_cycle.tx_state) AND that block
    itself raised inS by >= fund_amount and Fs<fund_epoch> by >= the pot-f part (the pool state at the block's
    topoheight minus the state before it, as reverted_copy_of reads pr<h>); a foreign Fund in another block is never
    counted as ours. 'reverted' = final but its block did not raise them; 'lost' = in no valid block (or, with no
    txid, none in the payer wallet MW_SEND_STALE blocks after the send); 'pending' / 'unknown' = wait. Sets
    sent['confirm'] ('block', or 'block-shared:<txcount>' when other txs share the block: ACCEPTED R34h-A1-F5-SB)."""
    txid = sent.get('txid')
    if not txid:
        if c.height() - int(sent.get('h') or 0) < MW_SEND_STALE:
            return 'pending'
        excl = {str(v.get('txid')) for k, v in st.items() if isinstance(v, dict) and v is not sent and v.get('txid')}
        excl |= {str(v.get('txid')) for v in (c.run.state.get('makewhole_sent') or {}).values() if isinstance(v, dict)}
        excl |= {str(v.get('txid')) for v in (c.run.state.get('makewhole') or {}).values() if isinstance(v, dict)}
        found = wallet_fund_txid(c, sent, excl)
        if found == 'unknown':
            return 'unknown'
        if found is None:
            return 'lost'
        sent['txid'] = txid = found
        c.run.save()
    try:
        tx = ((c.daemon('DERO.GetTransaction', {'txs_hashes': [str(txid)]}) or {}).get('txs') or [{}])[0]
        state = gt_cycle.tx_state(tx, c.topoheight())
    except Exception:  # noqa: BLE001
        return 'unknown'
    if state != 'final':
        return state
    topo = int(tx.get('block_height', 0) or 0)
    f = int(sent['fund_epoch'])
    keys = ['inS', f'Fs{f}']
    try:
        a0, a1 = sc_keys_at(c, keys, topo - 1), sc_keys_at(c, keys, topo)
        hd = ((c.daemon('DERO.GetBlockHeaderByTopoHeight', {'topoheight': topo}) or {}).get('block_header') or {})
    except RuntimeError:
        return 'unknown'
    sv = c.vars('pool')[0]
    ok = a1['inS'] - a0['inS'] >= int(sent['fund_amount']) and \
        a1[f'Fs{f}'] - a0[f'Fs{f}'] >= fund_pot_part(sent['fund_amount'], sv)
    n = int(hd.get('txcount', 0) or 0)
    sent['confirm'] = 'block' if n <= 1 else f'block-shared:{n}'
    return 'landed' if ok else 'reverted'


def rollover_fund(c, e, sv, ours, payers, st, rh):
    """R34g-A3-F1 / R34h-A1-F1..F5 (shared by PoolCycle.rollover_makewhole and gt_pool_close): the rollover make-whole
    Fund of epoch e, once. st = the run state 'rollover_mw' dict (written before the send, the txid persisted from the
    wallet's answer before any wait: gt_cycle.send's _on_txid hook). A recorded send is judged by rollover_fund_state
    (landed -> paid; pending / unknown -> wait, nothing sent; reverted / lost -> resent). The target is
    max(the pot Rollover(e) fed, the first pot still inside the inclusion margin) (R34h-A1-F3: a pass after the
    Fund(e + 6) window still reaches pots f .. e + 13; the pots before f are named unreachable in the record).
    -> the 'rollover_makewhole' record part (pool_v4.exercise_rollover)."""
    PV = _pool_v4()
    L, g, h = int(sv.get('epochlen', 400) or 400), int(sv.get('grace', 100) or 100), c.height()
    key = str(e)
    sent = st.get(key)
    if sent and sent.get('confirmed'):
        return PV.exercise_rollover(sv, e, ours, rh, int(sent['amount']), sent.get('txid'), L, g, sent.get('fund_epoch'),
                                    sent.get('h'), sent.get('confirm'))
    if sent:
        if 'fund_amount' not in sent:     # a run state written before R34h: the amount the Fund was sized at
            sent['fund_amount'] = int(PV.exercise_rollover(sv, e, ours, rh, 0, None, L, g, sent.get('fund_epoch'))['fund_amount'])
        if not sent.get('payer') and payers:
            sent['payer'] = payers[0]
        state = rollover_fund_state(c, sent, st)
        if state == 'landed':
            sent.update(amount=int(sent['fund_amount']), confirmed=True)
            c.run.save()
            c.ev('rollover_makewhole_paid', epoch=e, fund_epoch=sent['fund_epoch'], amount=sent['fund_amount'],
                 txid=str(sent['txid'])[:12], payer=sent.get('payer'), confirm=sent.get('confirm'))
            return PV.exercise_rollover(sv, e, ours, rh, int(sent['amount']), sent['txid'], L, g, sent['fund_epoch'],
                                        sent.get('h'), sent.get('confirm'))
        if state in ('pending', 'unknown'):
            c.ev('rollover_makewhole_pending', epoch=e, txid=str(sent.get('txid'))[:12], state=state)
            return PV.exercise_rollover(sv, e, ours, rh, 0, None, L, g, sent.get('fund_epoch'), sent.get('h'))
        c.ev('rollover_makewhole_resend', epoch=e, txid=str(sent.get('txid'))[:12], state=state)
        st.pop(key)
        c.run.save()
    part = PV.exercise_rollover(sv, e, ours, rh, 0, None, L, g)
    if not part['required']:
        return part
    f = max(int(part['target_epoch']), (h + PV.FUND_MARGIN) // L)
    part = PV.exercise_rollover(sv, e, ours, rh, 0, None, L, g, f, h)
    amt = int(part['fund_amount'])
    bad = PV.deposit_precheck(sv, 'Fund', h, f, amount=amt) if amt > 0 else ['every pot Rollover fed is unreachable']
    if not payers or bad:
        c.ev('rollover_makewhole_refused', epoch=e, fund_epoch=f, amount=amt,
             why=bad[:3] if bad else 'no wallet of ours holds the boosted tag')
        return part
    a0 = {k: int(sv.get(k, 0) or 0) for k in ('inS', f'Fs{f}')}
    st[key] = {'txid': None, 'h': h, 'amount': 0, 'fund_amount': amt, 'rollover_h': rh, 'fund_epoch': f,
               'payer': payers[0], 'in0': a0['inS'], 'fs0': a0[f'Fs{f}']}
    c.run.save()                          # before the send: a crash mid-call is never read as "not sent"

    def keep(t):
        st[key]['txid'] = t
        c.run.save()
    c._on_txid = keep
    c.budget_kind = 'rollover_fund'       # R35 GT-B142: debited from the round budget as its own kind
    try:
        tx = c.call(payers[0], 'pool', 'Fund', [arg_u('e', f)], dero=amt)
    finally:
        c._on_txid = None
        c.budget_kind = None
    st[key]['txid'] = tx
    c.run.save()
    state = rollover_fund_state(c, st[key], st)
    if state == 'landed':
        st[key].update(amount=amt, confirmed=True)
        c.run.save()
        c.ev('rollover_makewhole_paid', epoch=e, fund_epoch=f, amount=amt, txid=tx[:12], payer=payers[0],
             confirm=st[key].get('confirm'))
        return PV.exercise_rollover(sv, e, ours, rh, amt, tx, L, g, f, h, st[key].get('confirm'))
    if state == 'reverted':
        st.pop(key)                       # reverted: resent on the next pass
        c.run.save()
    c.ev('rollover_makewhole_unconfirmed', epoch=e, fund_epoch=f, amount=amt, txid=tx[:12], state=state)
    return part


def makewhole_state(c, sent, journal=None):
    """R34e R2-F2 / R35 GT-B138: the state of a recorded make-whole deposit sent = {'txid', 'h', 'payer', 'scope'}.
    Its txids are the recorded one, else (a crash before the txid reached the run state) every txid the write-ahead
    journal (`journal`, default c.journal) holds for (payer, pool.MakeWhole, scope). 'final' when one is final,
    'pending' / 'unknown' while one is in the pool or unread, 'lost' once none can change the escrow; with no txid
    anywhere: 'pending' for MW_SEND_STALE blocks after h, then 'lost'. Read-only (DERO.GetTransaction)."""
    sent = sent or {}
    txs = [str(sent['txid'])] if sent.get('txid') else []
    jr = journal if journal is not None else getattr(c, 'journal', None)    # False: no journal to consult
    if not txs and jr and sent.get('payer') and sent.get('scope'):
        txs = jr.txids_of(sent['payer'], 'pool.MakeWhole', tuple(sent['scope']))
    if not txs:
        return 'lost' if c.height() - int(sent.get('h') or 0) >= MW_SEND_STALE else 'pending'
    self = c

    def one(t):
        try:
            tx = ((self.daemon('DERO.GetTransaction', {'txs_hashes': [t]}) or {}).get('txs') or [{}])[0]
            return gt_cycle.tx_state(tx, self.topoheight())     # R34f-P3-F3: block_height is a topoheight
        except Exception:  # noqa: BLE001 — unread: neither paid nor safe to resend
            return 'unknown'
    states = [one(t) for t in txs]
    for st in ('final', 'pending', 'unknown'):
        if st in states:
            return st
    return 'lost'


class R4Refused(RuntimeError):
    """the R4 operator-neutral gate refused an operator Lock"""


POOL_DEPOSIT_KIND = {'Fund': 'pool_fund', 'Register': 'register', 'Lock': 'lock', 'MakeWhole': 'makewhole'}


def budget_round():
    """the round the deposits are debited to: GT_BUDGET_ROUND (a KAT / a pre-flight) or harness/round.json current."""
    return os.environ.get('GT_BUDGET_ROUND') or gtlib.round_id()


def fund_scheduled(a):
    """R35 GT-B142: (ok, reason) a Fund only for an epoch somebody will prove (mainnet epoch 19,854 was funded 100,000
    with 0 proofs and 0 claims, gt_pool_mainnet_20261123T070654). Follow modes need --max-proofs > 0; the fixed-depth
    mode needs --anchors > 0 and --depth >= 0. Pure."""
    if getattr(a, 'follow', False):
        if int(getattr(a, 'max_proofs', 0) or 0) <= 0:
            return False, 'follow mode with --max-proofs 0: no proof is scheduled for the epoch'
        return True, f'follow mode, up to {a.max_proofs} proofs'
    if int(getattr(a, 'anchors', 0) or 0) <= 0:
        return False, 'fixed-depth mode with --anchors 0: no proof is scheduled for the epoch'
    return True, f'fixed depth: {a.anchors} anchors x depth {getattr(a, "depth", 0)}'


def budget_record(network):
    """R35 GT-B142: {'round', 'declared', 'spent', 'by_kind', 'problem'} for the epoch record (spent vs declared)."""
    rid = budget_round()
    b, why = gtlib.load_round_budget(rid)
    sp = gtlib.budget_spent(rid, network=network)
    return {'round': rid, 'network': network, 'declared': b['budget_atomic'] if b else None, 'spent': sp['total'],
            'by_kind': sp['by_kind'], 'problem': why}


class PoolCycle(gt_cycle.Cycle):
    def __init__(self, a):
        super().__init__(a)
        self.proofs, self.proven = [], set()
        self.proof_h = {}            # R34e R3-P1: h -> the block height of our proof tx (lock_history exec_h)
        self.stage_abandoned = []      # R34d audit round 2 R2-A: staged proofs stopped by stage_stop
        self.reverted_copies = []      # R34f-P1-F2: our proof calls that lost the race to another prover's proof
        self.members = a.members.split(',') if a.members else list(self.names)
        self.pool_version = getattr(a, 'pool_version', 3) or 3
        self.beacon_version = getattr(a, 'beacon_version', 2) or 2
        self.locks = parse_locks(a.lock, self.pool_version)
        self.lockex = {'pool_version': self.pool_version, 'who': getattr(a, 'lock_exercise', None), 'locks': [], 'epochs': [],
                       'periods': getattr(a, 'lock_periods', 1), 'r4': None} if (getattr(a, 'lock_exercise', None) or self.locks) else None

    def call(self, n, key, entry, args=(), dero=0, asset=None):
        """R35 GT-B142 (D-GT-54, R8): every DERO deposit of the pool cycle (Fund, the rollover make-whole Fund, Register,
        Lock, MakeWhole) is first reserved from the ONE declared round budget (gtlib.budget_reserve; mainnet without a
        declared budget refuses: gtlib.BudgetRefused, nothing sent). A reserve is never released automatically: a send
        that raised may still have left the wallet, so the ledger over-counts rather than under-counts."""
        if dero and int(dero) > 0:
            kind = getattr(self, 'budget_kind', None) or POOL_DEPOSIT_KIND.get(entry, 'pool_fund')
            net = getattr(self.a, 'network', 'sim')
            st = gtlib.budget_reserve(budget_round(), kind, int(dero), net, note=f'{key}.{entry} by {n}')
            self.ev('budget_debit', budget_kind=kind, amount=int(dero), entry=f'{key}.{entry}', who=n,
                    declared=st.get('declared'), spent_before=(st.get('spent') or {}).get('total'), reason=st.get('reason'))
        return gt_cycle.Cycle.call(self, n, key, entry, args, dero, asset)

    @gt_cycle.sending                             # R34 GT-B93: no failover read inside a send
    def install(self):
        m = self.names[0]
        self.code_versions = {}
        for key, f in POOL.items():
            code = (ROOT / 'gametheory/contracts' / f).read_text()
            extra = []
            if key == 'pool' and self.pool_version >= 4:          # R34 WS5: v4 source and its Initialize(S)
                f = POOL_SRC[min(self.pool_version, 5)]           # R36 GT-B141: v5 = r36/gt_pool_v5.bas, Initialize(S, PF)
                code = (ROOT / 'gametheory/contracts' / f).read_text()
                extra = install_args(self.pool_version, getattr(self.a, 'S', None), getattr(self.a, 'S_source', None),
                                     self.a.network, getattr(self.a, 'PF', None))
            if key == 'beacon' and self.beacon_version >= 3:      # R34 GT-B47: gt_beacon v3 (a new SCID)
                f = BEACON_SRC[3]
                code = (ROOT / 'gametheory/contracts' / f).read_text()
            scid = self.run.state['scids'].get(key)
            if scid:
                # r34 GT-B9: byte for byte (was strip()-equal), via the shared guard; a mismatch stops the run (D-GT-20)
                self.code_versions[key] = dict(gtlib.code_version(f), guard=self.code_check(key, code, f), reused=True)
                continue
            gt_cycle.manifest_require(code, f)  # R34 GT-B21: only an audited, listed source is installed (else nothing sent)
            # R35 GT-B138 (TN-02): scoped (install, key, source): a crash between this send and the SCID write below
            # (wait_height(+2) sat in between) made a relaunch install a second copy; the journal now answers the txid
            with gt_cycle.action_scope(('install', key, f)):
                txid = self.send(m, {'sc': base64.b64encode(code.encode()).decode(), 'ringsize': 2, 'transfers': [], **({'sc_rpc': extra} if extra else {})},
                                 f'{key}.install')
            self.wait_height(self.height() + 2)
            self.run.state['scids'][key] = txid
            self.run.state.setdefault('install_h', {})[key] = self.inclusion_height(txid)
            self.run.save()
            # r34 GT-B9: the installed code must read back as the repo file byte for byte, else the run stops here
            self.code_versions[key] = dict(gtlib.code_version(f), guard=self.code_check(key, code, f), reused=False)
            self.ev('installed', contract=f, scid_prefix=txid[:12], fee=self.fee_of(m, txid))

    def inclusion_height(self, txid):
        """R34 GT-B47 RA-BC-L1: the height of the block that included txid: gt_cycle's bh_of when it kept it, else
        DERO.GetTransaction's block_height (read-only); never the current height (the beacon's pool_scid range is the
        install height). Raises when neither knows it."""
        bh = (getattr(self, 'bh_of', {}) or {}).get(txid)
        if bh:
            return PoolCycle.height_of_topo(self, bh)
        r = self.daemon('DERO.GetTransaction', {'txs_hashes': [txid]})
        tx = ((r or {}).get('txs') or [{}])[0]
        if int(tx.get('block_height', 0) or 0) > 0:
            return PoolCycle.height_of_topo(self, tx['block_height'])
        raise RuntimeError(f'install tx {txid[:12]}: inclusion height unknown')

    def height_of_topo(self, topo):
        """R34f-P3-F3: the block HEIGHT of the block at topoheight `topo`. DERO.GetTransaction block_height (gt_cycle's
        bh_of / last_bh) is a topoheight (cmd/derod/rpc/rpc_dero_gettransactions.go:121-125), while the contract's
        BLOCK_HEIGHT() (Anchor b<h>, Lock since_ / ul_, a proof's exec block) is the height (dvm/dvm_functions.go
        288-290, BL_HEIGHT); the two part after a side block takes a topo index. DERO.GetBlockHeaderByTopoHeight,
        read-only, as pool_audit.rpc_at_proof does. 0 for no topoheight; raises when the header has no height."""
        t = int(topo or 0)
        if t <= 0:
            return 0
        hd = ((self.daemon('DERO.GetBlockHeaderByTopoHeight', {'topoheight': t}) or {}).get('block_header') or {})
        if hd.get('height') is None:
            raise RuntimeError(f'topoheight {t}: no block header height')
        return int(hd['height'])

    def mcount(self):
        hdr = block_of(self, self.height() - 1)
        return len(hdr['block_header'].get('miners', [])) or 10

    def setup(self):
        v, _ = self.vars('pool')
        if self.a.network != 'mainnet' and int(v.get('nm', 0)) == 0:
            mc = self.mcount()
            if mc != int(v.get('mcount', 10)):
                self.call(self.names[0], 'pool', 'SetMcount', [arg_u('n', mc)])
                self.ev('mcount_set', n=mc)
        for n in self.members:
            if f'tag_{self.tags[n]}' in self.vars('pool')[0]:
                continue
            if self.tags[n] in ('0' * 16, 'f' * 16):
                self.ev('tag_refused', who=n)
                continue
            if self.pool_version >= 4:      # R34d AUD-P7 (L12): never send a Register the contract would revert
                bad = _pool_v4().deposit_precheck(self.vars('pool')[0], 'Register', self.height(), 0, x=self.tags[n],
                                                  amount=int(v.get('fee', 1000)))
                if bad:
                    raise RuntimeError(f'{n}: Register pre-check: {bad}')
            self.call(n, 'pool', 'Register', dero=int(v.get('fee', 1000)))
            if f'tag_{self.tags[n]}' not in self.vars('pool')[0]:
                raise RuntimeError(f'{n}: tag {self.tags[n]} not in the pool after Register (tag rule mismatch)')
            self.ev('registered', who=n, tag=self.tags[n])
        self.lock_h = None
        sv = self.vars('pool')[0]
        locks = dict(self.locks)
        if getattr(self.a, 'lock_exercise', None):               # LK-5: the contract's S, once
            n = self.a.lock_exercise
            locks[n] = (int(getattr(self.a, 'lock_amount', None) or sv.get('S', 0)), locks.get(n, (0, None))[1] if self.pool_version >= 4 else None)
            if self.pool_version >= 4 and locks[n][1] is None:
                locks[n] = (locks[n][0], 2000)
        locks = {n: x for n, x in locks.items() if int(sv.get(f's_{self.tags[n]}', 0) or 0) == 0}     # a relaunch: already locked
        if self.lockex is not None:          # R34f-P3-F1: the stakes an earlier process locked, from storage
            PoolCycle.note_held(self, sv)
        if locks:
            tiers = [t for _, t in locks.values() if t is not None]
            gate = self.r4(sum(a for a, _ in locks.values()), ','.join(sorted(locks)), sv, max(tiers) if tiers else None)
            self.lockex['r4'] = gate
            self.ev('r4_gate', ok=gate['ok'], reasons=gate['reasons'], amount=gate['amount'], cap=gate['surplus_cap'])
            if not gate['ok']:
                raise R4Refused('; '.join(gate['reasons']))
        if locks:
            self.note_unlocks(self.vars('pool')[0])            # R34e-A6: before a re-Lock moves since_
        for n, (amt, tier) in locks.items():
            if self.pool_version >= 4:      # R34c AP1-01 / L8: prove the member's pending blocks before its Lock
                PV4, sv4, h4 = _pool_v4(), self.vars('pool')[0], self.height()
                win = PV4.l8_window(sv4, self.tags[n], h4)        # R34e-A4: its unanchored blocks too
                pend = PV4.l8_pending(sv4, self.tags[n], h4, self.tag_blocks(self.tags[n], *win) if win else ())
                if pend:
                    raise RuntimeError(f'{n}: prove heights {pend[:5]} before the Lock (gt_pool v4 L8: they would lose their boost)')
            if int(self.vars('pool')[0].get(f's_{self.tags[n]}', 0)) == 0:       # never a top-up (LK-5)
                if self.pool_version >= 4:  # R34d AUD-P7 (L12): never send a Lock the contract would revert
                    bad = _pool_v4().deposit_precheck(self.vars('pool')[0], 'Lock', self.height(), 0, x=self.tags[n],
                                                      amount=int(amt), T=tier)
                    if bad:
                        raise RuntimeError(f'{n}: Lock pre-check: {bad}')
                self.call(n, 'pool', 'Lock', [arg_u('T', tier)] if self.pool_version >= 4 else [], dero=amt)
                # the Lock tx's block = BLOCK_HEIGHT(): the HEIGHT of last_bh's topoheight (R34f-P3-F3)
                self.lock_h = PoolCycle.height_of_topo(self, getattr(self, 'last_bh', 0)) or self.height()
                v2 = self.vars('pool')[0]
                lockh = int(v2.get('lockh', 0) or 0)
                ul = int(v2.get(f'ul_{self.tags[n]}', 0) or 0) or int(v2.get(f'since_{self.tags[n]}', self.lock_h)) + lockh
                self.lockex['locks'].append({'who': n, 'label': 'ours', 'amount': amt, 'tier': tier, 'h': self.lock_h,
                                             'unlock_from': ul, 'declared_until': (ul if self.pool_version >= 4 else
                                             int(v2.get(f'since_{self.tags[n]}', self.lock_h)) + max(1, int(self.lockex['periods'])) * lockh)})
                self.ev('stake_locked', who=n, amount=amt, h=self.lock_h, tier=tier)

    def r4(self, amount, who, sv, tier=None):
        """the R4 operator-neutral gate (pool_v4.r4_gate) over the external record, the sizing surplus and the storage"""
        PV = _pool_v4()
        def rd(path):
            try:
                return json.loads(Path(path).read_text())
            except (OSError, ValueError, TypeError):
                return None
        ext = rd(getattr(self.a, 'external_record', None) or ROOT / 'harness/runtime/gt_external_mainnet.json')
        sz = rd(getattr(self.a, 'sizing_record', None) or ROOT / 'harness/runtime/gt_sizing_last.json')
        if self.a.network != 'mainnet':
            ext = ext if getattr(self.a, 'external_record', None) else {'contracts': []}     # sim: no mainnet externals
            sz = {'surplus_atomic': getattr(self.a, 'sim_surplus', None)} if getattr(self.a, 'sim_surplus', None) else sz
        L = int(sv.get('epochlen', 400) or 400)
        cur = self.height() // L
        return PV.r4_gate(amount, who, ext, sz, sv, list(self.tags.values()), range(max(0, cur - 5), cur + 1),
                          (self.run.state.get('scids') or {}).get('pool', '')[:12] or None, self.a.network, tier)

    def sim_miners(self):
        if self.a.network == 'mainnet':
            return
        # GT-B1 strategy mixes: name:threads:cpu[:tag-of-whom|none]; default one tagged miner per member
        spec = self.a.miner_spec.split(',') if self.a.miner_spec else [f'{n}:1:40' for n in self.members]
        for item in spec:
            f = item.split(':')
            n, th, cpu = f[0], f[1], f[2]
            who = f[3] if len(f) > 3 else n
            argv = [str(gtlib.miner_exe(self.a.network)), f'--wallet-address={self.addr[n]}', f"--daemon-rpc-address={self.net['getwork']}",
                    f'--mining-threads={th}', '--testnet', '--node-rpc-address=off', f'--cpu-max={cpu}']
            if who != 'none':
                argv.append(f'--game-tag={self.tags[who]}')
            gtlib.start_proc(self.run, f'pool-miner-{n}', argv)
            self.ev('sim_miner', who=n, threads=int(th), cpu=int(cpu), tag_of=who)

    def prover(self, i):
        """v3 pays the prover fee only to a registered member: provers rotate over the members"""
        ps = self.members or self.names
        return ps[i % len(ps)]

    def proven_by_other(self, h, entry, when):
        """R34f R3-F1: True (and h marked proven) when the contract already holds pr<h>: anyone may prove a height
        (ProveBlock / ProveParent line 30-40 revert on an existing pr<h>, keeping the fee), so a height another prover
        proved first is done, not an error. Read-only."""
        if f'pr{h}' not in self.vars('pool')[0]:
            return False
        self.proven.add(h)
        self.ev('proof_skip_proven', h=h, entry=entry, when=when, reason='pr<h> already in storage: proven by another prover')
        return True

    @gt_cycle.sending                             # R34 GT-B93: no failover read inside a send
    def prove_call(self, prover, entry, h):
        # R34f R3-F1: re-read pr<h> before anything is sent; a height another prover proved first is skipped
        if PoolCycle.proven_by_other(self, h, entry, 'before'):
            return
        # R34e-A5 / R2-F1: the block of height h with the ONE id this entry checks (ProveBlock b<h>, ProveParent
        # tip<h + 1>): with both ids a sibling block of height h could be sent and revert, keeping its fee
        b = block_of(self, h, entry_ids_of(self, h, entry))
        ntx = int(b['block_header'].get('txcount', 0) or 0)
        args = [arg_u('h', h), arg_s('hx', b['blob']), arg_u('ntx', ntx)]
        staged = False
        stage_fees = 0
        if self.pool_version >= 4 and ntx > HEX_MAX_TX:      # R34 GT-B47 RA1-02: above the hex budget, stage the bytes
            calls = stage_calls(h, ntx, b['blob'], entry)    # refuses above STAGE_PROVABLE_TX before anything is paid
            f0 = len(self.fees)
            for de, da in stage_leftovers(self.vars('pool')[0], self.tags.get(prover, ''), self.height()):   # AP1-03 / AP3-02
                self.call(prover, 'pool', de, da)
            for j, (se, sa) in enumerate(calls):
                # R34d audit round 2 R2-A: re-read pr<h> and the proof window before every Stage and the ProveS; a
                # part sent after another member's proof reverts and keeps its fee, and the parts sent before it are lost
                sv = self.vars('pool')[0]
                why = stage_stop(sv, h, self.height(), len(calls) - j)
                if why:
                    drops = stage_leftovers(sv, self.tags.get(prover, ''), self.height(), failed=(h,))
                    for de, da in drops:
                        self.call(prover, 'pool', de, da)
                    lost = sum(int(r.get('fee') if r.get('fee') is not None else (r.get('fees_set') or 0)) for r in self.fees[f0:])
                    rec = {'who': prover, 'h': h, 'ntx': ntx, 'parts': len(calls) - 1, 'sent': j, 'dropped': len(drops),
                           'reason': why, 'stage_fees': lost}
                    if not hasattr(self, 'stage_abandoned'):
                        self.stage_abandoned = []
                    self.stage_abandoned.append(rec)
                    self.ev('stage_abandoned', **{k: v for k, v in rec.items() if k != 'who'}, prover=prover)
                    if why == 'proven':          # another member's proof credits the block: nothing left to do
                        self.proven.add(h)
                        return
                    raise RuntimeError(f'{entry}({h}): the staged proof cannot land in the proof window; {j} of {len(calls) - 1} parts were sent and dropped')
                if j == len(calls) - 1:
                    break
                self.call(prover, 'pool', se, sa)
            # R34d AUD-P5: the Stage (and DropStage) fees are part of this proof's cost (proof_spent)
            stage_fees = sum(int(r.get('fee') if r.get('fee') is not None else (r.get('fees_set') or 0)) for r in self.fees[f0:])
            entry, args = calls[-1]
            staged = True
        elif getattr(self.a, 'chunks', False) and self.ver >= 3:
            ca = chunk_args(h, ntx, b['blob'])
            if ca:
                entry, args = entry + 'C', ca
        scid = self.run.state['scids']['pool']
        p = {'scid': scid, 'ringsize': 2, 'sc_rpc': [arg_s('entrypoint', entry), *args], 'transfers': []}
        est = self.gas_estimate(prover, scid, p)           # per block: the storage gas depends on the block
        # r33 sim pre-flight: 1.3 x the estimate + 100 paid ~2,225 for ~1,637 storage gas, more than the 2,000 prover fee;
        # a proof's storage gas is set by the block (fixed per layout), so the estimate + 200 suffices
        if not est and PoolCycle.proven_by_other(self, h, entry, 'estimate'):    # R34f R3-F1: the estimate reverted on pr<h>
            if staged:      # the staged parts of a height another prover proved are dropped now (AP3-02)
                for de, da in stage_leftovers(self.vars('pool')[0], self.tags.get(prover, ''), self.height(), failed=(h,)):
                    self.call(prover, 'pool', de, da)
            return
        if not est:       # r34c AP3-04: a proof sent with a guessed fee (was 3,000) reverts 'Insufficient Storage Gas' and keeps it
            self.ev('proof_refused', h=h, entry=entry, reason='DERO.GetGasEstimate failed: nothing sent (AP3-04)')
            raise RuntimeError(f'{entry}({h}): no gas estimate, the proof was not sent (a guessed fee reverts and is kept)')
        p['fees'] = min(20000, est['gasstorage'] + 200)
        b0 = self.balance(prover)
        txid = self.send(prover, p, f'pool.{entry}')
        rec = {'who': prover, 'sc': 'pool', 'entry': entry, 'h': h, 'ntx': ntx, 'gas_est': est, 'fees_set': p['fees'],
               'fee': self.fee_of(prover, txid), 'txid_prefix': txid[:12], 'balance_delta_hint': None, 'stage_fees': stage_fees}
        if rec['fee'] is None and hasattr(self, '_unresolved'):
            self._unresolved.append((rec, prover, txid))      # r34 INF-P9 (lesson 39): resolved again before the record
        self.fees.append(rec)
        if f'pr{h}' in self.vars('pool')[0]:
            # R34f-P1-F2: pr<h> after our send is not our proof when another prover's stored it in an earlier block
            # (our copy then reverted at ProveBlock line 40 / ProveParent line 30 and kept its fee): read pr<h> in the
            # state our tx's block executed on (topoheight - 1); R34f-P2-F1: and after it (topoheight), so a proof stored
            # in a LATER block (our call reverted for another reason) is not recorded as ours either
            if not hasattr(self, 'reverted_copies'):
                self.reverted_copies = []
            try:
                first = PoolCycle.reverted_copy_of(self, h, txid)
            except RuntimeError:       # unread: never recorded as our proof; its fee still counts in proof_spent
                self.reverted_copies.append(dict(rec, reverted_copy=None))
                raise
            if first is not None:
                rec['reverted_copy'] = True
                self.reverted_copies.append(rec)          # its fee counts in proof_spent; it is not in self.proofs
                if staged:      # AP3-02: the reverted ProveS restored our parts; a proven height's parts go now
                    for de, da in stage_leftovers(self.vars('pool')[0], self.tags.get(prover, ''), self.height(), failed=(h,)):
                        self.call(prover, 'pool', de, da)
                self.proven.add(h)
                if first.get('H') and isinstance(getattr(self, 'proof_h', None), dict):
                    self.proof_h[h] = int(first['H'])      # exec_h[h]: the block of the proof that stored pr<h>
                self.ev('proof_reverted_copy', **{k: v for k, v in rec.items() if k != 'who'}, prover=prover,
                        proof_block=first.get('H'), when=first.get('when'),
                        reason='pr<h> was stored by another proof (before our tx\'s block, or after it when our call reverted): fee kept')
                return
        self.proofs.append(rec)
        self.ev('proof', **{k: v for k, v in rec.items() if k != 'who'}, prover=prover)
        if f'pr{h}' not in self.vars('pool')[0]:
            if staged:      # r34d AP3-02: the reverted ProveS kept the parts; drop them now (never left for good)
                drops = stage_leftovers(self.vars('pool')[0], self.tags.get(prover, ''), self.height(), failed=(h,))
                for de, da in drops:
                    self.call(prover, 'pool', de, da)
                self.ev('stage_dropped', h=h, parts=len(drops), reason='ProveS did not record the proof')
            raise RuntimeError(f'{entry}({h}) did not record the proof')
        self.proven.add(h)
        bh = int(getattr(self, 'bh_of', {}).get(txid) or 0)
        if bh and isinstance(getattr(self, 'proof_h', None), dict):    # R34e R3-P1: the proof tx's block (exec_h[h])
            self.proof_h[h] = PoolCycle.height_of_topo(self, bh)       # R34f-P3-F3: bh_of is a topoheight
        _ = b0

    def reverted_copy_of(self, h, txid):
        """R34f-P1-F2 / R34f-P2-F1: None only when our tx's block stored pr<h>: pr<h> is absent from the state that
        block executed on (topoheight bh_of[txid] - 1: gt_cycle.send keeps GetTransaction block_height, which derod
        fills with the topoheight, rpc_dero_gettransactions.go:121-125) AND present in the state after it (topoheight
        bh_of[txid]). Otherwise our call reverted and another prover's proof stored pr<h>, and the result is
        {'H': the height of the block that first stored pr<h> (pool_audit.rpc_at_proof's search) or None, 'when':
        'earlier' (pr<h> before our block) or 'later' (pr<h> absent after our block, stored in a later block before
        our read: the search runs over (T, tip])}. Raises RuntimeError when a state cannot be read (a proof is never
        recorded as ours unread). Limit (ACCEPTED R34f-P1-F2-SB, gt_pool.md L13): two proofs of h in ONE block cannot
        be told apart by storage (pr<h> holds 1, no prover); exec_h is that block either way. Read-only."""
        topo = int(getattr(self, 'bh_of', {}).get(txid) or 0)
        if topo <= 0:
            raise RuntimeError(f'proof of {h}: tx {txid[:12]} has no block: cannot tell our proof from a reverted copy')
        scid, pk = self.run.state['scids']['pool'], f'pr{h}'

        def stored_at(t):
            try:
                r = self.daemon('DERO.GetSC', {'scid': scid, 'code': False, 'variables': False, 'keysstring': [pk],
                                               'topoheight': t}) or {}
            except Exception as ex:  # noqa: BLE001 — any read failure fails closed
                raise RuntimeError(f'proof of {h}: state at topoheight {t} unreadable ({ex}): not recorded as ours') from ex
            vals = r.get('valuesstring') or []
            return bool(vals) and not str(vals[0]).startswith('NOT AVAILABLE')

        if not stored_at(topo - 1):
            if stored_at(topo):
                return None                 # our tx's block stored pr<h> (or a same-block copy: L13)
            when = 'later'                  # R34f-P2-F1: ours reverted; pr<h> came in a block after ours
            try:
                hi = int((self.daemon('DERO.GetInfo', {}) or {})['topoheight'])
            except Exception as ex:  # noqa: BLE001 — without the tip the search has no bound: fail closed
                raise RuntimeError(f'proof of {h}: tip unreadable ({ex}): not recorded as ours') from ex
        else:
            when, hi = 'earlier', topo - 1
        try:
            H = _pool_audit().rpc_at_proof(lambda m_, p_: self.daemon(m_, p_), scid, hi)(h, [])['H']
        except Exception:  # noqa: BLE001 — the proof block is unknown: exec_h stays unset, never guessed
            H = None
        return {'H': H, 'when': when}

    def proof_price_of(self, h, per):
        """R34d AUD-P5: proof_price of block h from its header (txcount) and blob length (DERO.GetBlock, read-only)."""
        b = block_of(self, h, getattr(self, '_walk', {}).get(h, ()))     # R34e-A5 / R2-F1: the walk's block of h
        return proof_price(int(b['block_header'].get('txcount', 0) or 0), len(b.get('blob') or '') // 2, per, self.pool_version)

    def drop_stale_parts(self):
        """r34d AP3-02: every member's own staged parts at a proven or closed height, dropped once per prove round, so
        a height that stays unproven never keeps its parts (stage_leftovers ran only before the next staged proof)."""
        if self.pool_version < 4:
            return 0
        n = 0
        for who, tag in sorted(self.tags.items()):
            for de, da in stage_leftovers(self.vars('pool')[0], tag, self.height()):
                self.call(who, 'pool', de, da)
                n += 1
        if n:
            self.ev('stage_dropped', parts=n, reason='proven or closed heights')
        return n

    def prove(self, e, epochlen):
        lo = e * epochlen
        self.drop_stale_parts()
        for i in range(self.a.anchors):
            if self.height() >= (e + 1) * epochlen - 2:
                break
            n = self.names[i % len(self.names)]
            H = self.anchor_h(self.call(n, 'pool', 'Anchor'))
            v, _ = self.vars('pool')
            if f'b{H}' not in v:
                self.ev('anchor_missing', h=H)        # the tx's block was not the one recorded (side block / reorg)
                continue
            want = hexvar(v[f'b{H}']).encode('latin-1').hex()
            try:                            # R34e-A5: a block of height H (not topoheight H) with the anchored id
                got = block_of(self, H, {want})['block_header']['hash']
            except ValueError:
                got = None
            if want != got:
                raise RuntimeError(f'anchor at {H} is not the main-chain block id')
            if H // epochlen != e:
                self.ev('anchor_next_epoch', h=H)
                break
            self.prove_call(self.prover(i + 1), 'ProveBlock', H)
            # R34d audit round 2 R2-E: the stop is exclusive, so lo - 1 lets the walk reach the epoch's first block e * L
            for k, h in enumerate(range(H - 1, max(lo - 1, H - 1 - self.a.depth), -1)):
                if h in self.proven:
                    break
                self.prove_call(self.prover(i + k), 'ProveParent', h)
            if i + 1 < self.a.anchors:
                self.wait_height(self.height() + self.a.gap)

    def anchor_h(self, txid):
        """the height of this Anchor tx's own block (r34 INF-P2: bh_of[txid] when gt_cycle keeps it, else last_bh), the
        key b<H> the contract stored with BLOCK_HEIGHT(): bh_of is a topoheight, converted (R34f-P3-F3)"""
        bh = getattr(self, 'bh_of', {}) or {}
        return PoolCycle.height_of_topo(self, bh.get(txid) or self.last_bh or 0)

    def late(self, e, epochlen):
        """v3 Late: a member whose tag a proof of epoch e stored as a non-member (u<h>) takes its credit (once per block)"""
        if self.ver < 3:
            return []
        v = self.vars('pool')[0]
        PA = _pool_audit()
        PV = _pool_v4() if self.ver >= 4 else None
        done = []
        for h, t in sorted(PA.uncredited(v, epochlen, e)):
            n = next((x for x in self.members if self.tags[x] == t), None)
            # R34d audit round 2 R2-D: v4 Late line 85 refuses a tag registered after h + grace (rh_<t>); such a call
            # reverts and keeps its fee, and the chain holds no credit for it
            if n and PV is not None and f'tag_{t}' in v and not PV.registered_by(v.get(f'rh_{t}'), h, v.get('grace', 100)):
                self.ev('late_refused', who=n, h=h, rh=PV.iv(v.get(f'rh_{t}')), reason='registered after h + grace (Late line 85)')
                continue
            if n and f'tag_{t}' in v:
                # R34f-P1-F1: Late line 90 refuses BLOCK_HEIGHT >= (h / L + 1) L + grace, and a Late sent at tip H
                # executes at H + 1 or later: sent only while H + margin < that deadline (was H < (e + 1) L + grace)
                H, dl = self.height(), late_deadline(h, epochlen, v.get('grace', 100))
                if not before_deadline(H, dl):
                    self.ev('late_window_closing', who=n, h=h, height=H, deadline=dl, margin=window_margin(),
                            reason='a Late sent now executes at or after Late line 90: not sent')
                    continue
                self.call(n, 'pool', 'Late', [arg_u('h', h)])
                done.append(h)
                self.ev('late_credit', who=n, h=h)
                v = self.vars('pool')[0]
        return done

    def member_blocks(self, lo, hi):
        """heights in [lo, hi] whose header names a member as the miner of a non-final miniblock (off-chain, read-only).
        --prove-tags all (R34 WS5): a member is any registered tag of the pool (pool_tag of the header's miner address
        in the contract's tag_ keys), so a registered outsider's work is proven too."""
        mine = set(self.addr.values())
        tags = None
        if getattr(self.a, 'prove_tags', 'ours') == 'all':
            tags = {k[4:] for k in self.vars('pool')[0] if k.startswith('tag_')}
        out = []
        for h in range(lo, hi + 1):
            ms = block_of(self, h)['block_header'].get('miners', [])          # R34e-A5: by height
            ms = ms[:-1] if len(ms) >= 2 else ms
            if any(x in mine for x in ms) or (tags and any(self._tag_of(x) in tags for x in ms)):
                out.append(h)
        return out

    def tag_blocks(self, tag, lo, hi):
        """R34e-A4 / R2-F3: heights in [lo, hi] where some block of that height (every side block too) carries a
        non-final miniblock whose Flags field is `tag`, the field the contract credits (pool_audit.tag_in_block), whoever
        mined it (off-chain, read-only; anchored or not)"""
        if not _PA:
            _PA.append(_pool_audit())
        PA = _PA[0]
        try:
            m = int(self.vars('pool')[0].get('mcount', 10) or 10)
        except Exception:  # noqa: BLE001 — a fake cycle without storage: the contract's default miniblock count
            m = 10
        out = []
        for h in range(max(1, int(lo)), int(hi) + 1):
            if any(PA.tag_in_block(b, tag, m, h, self._tag_of) for b in PA.blocks_at_height(lambda m_, p_: self.daemon(m_, p_), h)):
                out.append(h)
        return out

    def _tag_of(self, address):
        try:
            return gtlib.pool_tag(address)
        except (ValueError, IndexError):
            return None

    def member_mb(self, h):
        """member miniblocks (non-final) in block h, counted off-chain from its header's miners list (read-only)."""
        mine = set(self.addr.values())
        ms = block_of(self, h, getattr(self, '_walk', {}).get(h, ()))['block_header'].get('miners', [])   # R2-F1
        return sum(1 for x in (ms[:-1] if len(ms) >= 2 else ms) if x in mine)

    def walk_ids(self, H, lo):
        """R34e R2-F1: {h: {id}} for the walk H (ProveBlock against b<H>) down to lo (each ProveParent of h against
        tip<h + 1>): tip<h + 1> from storage when h + 1 is proven already, else the parent id the block of h + 1 the walk
        proves carries (the 32 bytes at q - 32, pool_audit.blob_tip), so member_mb / proof_price_of read the block of
        each height the walk will prove, not the first of its height. A height whose id is unknown maps to () (read by
        height). Read-only."""
        PA = _PA[0] if _PA else _pool_audit()
        v = self.vars('pool')[0]
        m = int(v.get('mcount', 10) or 10)
        out = {int(H): PA.entry_ids(v, H, 'ProveBlock')}
        for h in range(int(H) - 1, int(lo) - 1, -1):
            ids = PA.entry_ids(v, h, 'ProveParent')
            if not ids and out.get(h + 1):
                try:
                    up = block_of(self, h + 1, out[h + 1])
                    t = PA.blob_tip(up.get('blob') or '', int(up['block_header'].get('txcount', 0) or 0), m)
                    ids = {t} if t else set()
                except (ValueError, KeyError, TypeError):
                    ids = set()
            out[h] = ids
        return out

    def payout_gate(self, e, todo, mb, walk_fee):
        """R35 GT-B140 (R35-GT15): the payout side of one walk, from the pool storage: (ok, label, net, parts). The walk
        is made only while the claim our tags gain from its mb credits (gtlib.marginal_claim: with one credited member
        the 30 % cap binds from the first credit, so a further credit gains 0) plus the prover-fee refund of its
        crediting proofs (gtlib.prover_refund: pfee per crediting proof inside pcap % of the epoch inflow; v5: pfee per
        walk step, at most wmax steps per crediting proof) covers its fees. --operator-subsidy makes a negative walk
        anyway and labels it 'operator-subsidised' (the operator's money, never a member's EV). Off mainnet (no real
        DERO) the gate is computed and labelled 'sim-unenforced: ...', never refused, so sim pre-flights keep their walks."""
        v = self.vars('pool')[0]
        tags = getattr(self, 'tags', None) or {}
        ours = {tags[n] for n in (getattr(self, 'members', None) or getattr(self, 'names', None) or []) if n in tags}
        pre = f'W{e}_'
        W = {k[len(pre):]: int(x or 0) for k, x in v.items() if k.startswith(pre)}
        P = int(v.get(f'P{e}', 0) or 0)
        pv = getattr(self, 'pool_version', 4) or 4
        cap, ver = int(v.get('cap', 30) or 30), int(v.get('ver', pv) or pv)
        crediting = sum(1 for h in todo if self.member_mb(h) > 0)
        mine = sorted(ours & set(W), key=lambda t: -W[t]) or sorted(ours)
        base = 10000 if ver >= 5 else 100            # the credit() weight base: v4 100, v5 10,000 (gt_pool_v5.bas credit line 50)
        add = {mine[0]: base * int(mb)} if mine and mb else {}
        gain = gtlib.marginal_claim(P, W, add, ours, cap, ver)
        inflow = sum(int(v.get(f'{k}{e}', 0) or 0) for k in ('Ff', 'Fs', 'Fr'))
        steps = len(todo) if ver >= 5 else None
        refund = gtlib.prover_refund(crediting, int(v.get('pfee', 2000) or 0), inflow, int(v.get(f'Fp{e}', 0) or 0),
                                     int(v.get('pcap', 50) or 0), P, steps=steps, wmax=int(v.get('wmax', 8) or 8))
        ok, label, net = gtlib.proof_payout_ok(walk_fee, gain, refund, subsidised=bool(getattr(self.a, 'operator_subsidy', False)),
                                               claim_weight=float(getattr(self.a, 'payout_claim_weight', 1.0)))
        if getattr(self.a, 'network', 'sim') != 'mainnet' and not ok:
            ok, label = True, f'sim-unenforced: {label}'
        return ok, label, net, {'claim_gain': gain, 'refund': refund, 'fee': int(walk_fee), 'crediting_proofs': crediting,
                                'pot': P, 'credited_tags': len(W), 'version': ver}

    def proof_cap(self):
        """r34 GT-B34: the fees-per-credit cap from the measured mainnet proof fee (gtlib.proof_fee_cap over the pool
        records, the tree and the record outbox), else the default measured constant."""
        if getattr(self, '_proof_cap', None) is None:
            recs = []
            for f in gtlib.runtime_records('gt_pool_mainnet_*.json'):
                try:
                    recs.append(json.loads(f.read_text()))
                except (OSError, ValueError):
                    continue
            self._proof_cap = gtlib.proof_fee_cap(gtlib.fee_per_proof_measured(recs))
        return self._proof_cap

    def contract_proven(self, e, epochlen):
        v, _ = self.vars('pool')
        return {int(k[2:]) for k in v if k.startswith('pr') and k[2:].isdigit() and int(k[2:]) // epochlen == e}

    def found_heights(self, lo, hi):
        """r34 close GT-B34: heights in [lo, hi] at which our tagged miner logged a found miniblock (the event the
        Anchor is sent on). Reads only the new bytes of every --miner-log file since the last call. Pure apart from
        the reads."""
        self._mlog_off = getattr(self, '_mlog_off', {})
        out = set()
        for f in [x for x in str(getattr(self.a, 'miner_log', '') or '').split(',') if x]:
            fp = Path(f)
            if not fp.exists():
                continue
            st = fp.stat()
            if f not in self._mlog_off:
                # R34 GT-B34 (sim pre-flight r34i-sim-eager2: the shared sim miner log held 25 MB of earlier chains'
                # finds, read from offset 0 they gave an event at 399 with the tip at 269): only finds logged after
                # this follow started count
                self._mlog_off[f] = (st.st_ino, st.st_size)
                continue
            ino, off = self._mlog_off[f]
            data = b''
            if st.st_ino != ino:
                # R34 GT-B34 (mainnet epoch r34e-pool-mainnet-v4, 2026-11-22 19:27: the log is rotated by size to
                # <log>.1, <log>.2 ...; the new file outgrew the old offset before the next read, a size check saw no
                # rotation and the finds at 7,941,396 and 7,941,402 were never anchored): a rotation is an inode change;
                # the rest of the old file is read from where this follow stopped, then the new file from 0
                old = next((q for q in (Path(f'{f}.{i}') for i in range(1, 10)) if q.exists() and q.stat().st_ino == ino), None)
                if old is not None:
                    with open(old, 'rb') as fh:
                        fh.seek(off)
                        data = fh.read()
                else:
                    self.ev('miner_log_gap', log=fp.name, reason='rotated file not found; finds since the last read may be missed')
                off = 0
            elif st.st_size < off:
                off = 0                                   # truncated in place: start over
            with open(fp, 'rb') as fh:
                if os.fstat(fh.fileno()).st_ino != st.st_ino:
                    continue                              # rotated between stat and open: the next call reads it
                fh.seek(off)
                new = fh.read()
            self._mlog_off[f] = (st.st_ino, off + len(new))
            data += new
            out |= {h for h in found_events(data.decode('utf-8', 'replace')) if lo <= h <= hi}
        tip = self.height()
        # R34 GT-B34: a find above the NEXT block is not this chain's (the sim's stale 399 at tip 269). A getwork job builds
        # height tip + 1 (blockchain/miner_block.go:397: a template's Height is chain.Get_Height() + 1), so a find read
        # before its block lands is at tip + 1: the first rule (h <= tip) dropped those for good (mainnet epoch 19,854:
        # the find at 7,941,989, logged 22:32:34, never anchored)
        return sorted(h for h in out if h <= tip + 1)

    def prove_follow_events(self, e, epochlen, budget):
        """r34 close GT-B34 (--anchor-source miner-log): one Anchor per member block, sent as soon as our miner logs a
        found miniblock at height m (block m's template is fixed, so the Anchor lands at m + 1 at the earliest), then a
        walk H .. m back to that block only, never past an already proven height. The mainnet records gave 121 proofs
        for 25 member miniblocks in 6 follow epochs, 96 of them on blocks without member work; the per-event bound is
        49 (harness/runtime/gt_proof_walks_mainnet.json). The budget rule (gtlib.proof_budget_ok) still decides every
        walk from the header's member miniblocks, so a found miniblock the chain did not accept proves nothing."""
        lo = e * epochlen
        self.drop_stale_parts()                                    # r34d AP3-02
        self.proven |= self.contract_proven(e, epochlen)
        self.epoch_credits = 0
        k = 0
        poll = float(getattr(self.a, 'poll_s', None) or 2)
        # R34 GT-B34 (D-GT-75, the first chunked mainnet epoch 19,851): walks ran one at a time and an event found during
        # a walk got its Anchor only after the walk (lags 12 and 27 blocks), so both walks cost more than the budget cap
        # and 3 member miniblocks went unproven. An Anchor is one cheap tx independent of the walk: every new event is
        # anchored AT ONCE, between the walk's proofs too (anchor_new), and the walks run from the queue of anchored events
        # newest event first, and an event inside a span an Anchor already taken will walk ([m, H] of a queued or running
        # walk) needs no Anchor of its own (the sim pre-flight r34i-sim-eager: with a member block at nearly every sim
        # height, anchoring every event oldest-first gave a 392-proof walk past the epoch window)
        anchored, queue, spans = set(), [], []
        cut = (e + 1) * epochlen - 3                 # the loop's last usable height (the while below)
        anchor_wallet, provers = follow_workers(getattr(self, 'names', None), getattr(self, 'members', None),
                                                getattr(self.a, 'parallel_provers', 1))
        if int(getattr(self.a, 'parallel_provers', 1) or 0) == 1 or not provers:
            anchor_wallet, provers = None, []            # --parallel-provers 1 / < 2 provers: the serial follow (R34)
        fast = bool(getattr(self.a, 'fast_confirm', False)) and bool(provers)    # the serial walk keeps the final wait
        per_proof = proof_blocks(fast)

        def anchor_new():
            nonlocal k
            for m in sorted((h for h in self.found_heights(lo, (e + 1) * epochlen - 1) if h not in self.proven and h not in anchored),
                            reverse=True):
                if self.height() >= (e + 1) * epochlen - 3:
                    return
                anchored.add(m)
                if any(a_m <= m <= a_H for a_m, a_H in spans):
                    continue                             # the walk of an earlier Anchor proves it
                fits, fd = anchor_fits(self.height(), m, cut, per_proof, self.proven)
                if not fits:                             # R36 GT-B114: its walk would end past the cutoff: no Anchor
                    self.ev('anchor_refused_cutoff', event_h=m, **fd)
                    continue
                n = anchor_wallet or self.names[k % len(self.names)]
                k += 1
                H = self.anchor_h(self.call(n, 'pool', 'Anchor'))
                v, _ = self.vars('pool')
                if f'b{H}' not in v or H // epochlen != e or H < m:
                    self.ev('anchor_skip', h=H, event_h=m, reason='not recorded' if f'b{H}' not in v
                            else 'next epoch' if H // epochlen != e else 'anchor below the event')
                    continue
                queue.append((m, H))
                spans.append((m, H))
                return                                   # ONE Anchor per call: a backlog is anchored newest first, step by step
        self._anchor_new = anchor_new
        if provers:                                      # R36 GT-B114: independent events walk at once
            return PoolCycle.follow_parallel(self, e, epochlen, budget, queue, anchor_new, provers, poll, fast, anchored)
        while len(self.proofs) < budget and self.height() < (e + 1) * epochlen - 3:
            anchor_new()
            if not queue:
                time.sleep(poll)
                continue
            m, H = max(queue, key=lambda x: x[1])        # the newest anchor first: its walk is the shortest
            queue.remove((m, H))
            todo = []
            for h in range(H, max(lo, m) - 1, -1):
                if h in self.proven:
                    break
                todo.append(h)
            self._walk = self.walk_ids(H, min(todo)) if todo else {}     # R34e R2-F1
            mb = sum(self.member_mb(h) for h in todo)
            spent = proof_spent(self.proofs, getattr(self, 'stage_abandoned', ()), getattr(self, 'reverted_copies', ()))   # R34d AUD-P5 / audit round 2 R2-A: Stage fees included
            per = gtlib.fee_per_proof_measured([{'network': 'mainnet', 'proofs': self.proofs}]) or gtlib.PROOF_FEE_MEASURED
            ok, why = gtlib.proof_budget_ok(spent, self.epoch_credits, sum(self.proof_price_of(h, per) for h in todo), mb, self.proof_cap())
            self.ev('event_walk', event_h=m, anchor_h=H, lag=H - m, proofs=len(todo), member_mb=mb, ok=ok, reason=why)
            if ok and todo:                              # R35 GT-B140: the payout side, after the cost cap
                ok, label, net, parts = self.payout_gate(e, todo, mb, sum(self.proof_price_of(x, per) for x in todo))
                self.ev('walk_payout', event_h=m, ok=ok, label=label, net=net, **parts)
            if not ok or not todo:
                continue
            self.epoch_credits += mb
            for j, h in enumerate(todo):
                if len(self.proofs) >= budget:
                    break
                self.prove_call(self.prover(k + j), 'ProveBlock' if j == 0 else 'ProveParent', h)
                anchor_new()                             # R34 GT-B34: an event found during the walk is anchored now
        self.ev('follow_done', proofs=len(self.proofs), proven=len(self.proven), source='miner-log', anchors=len(anchored))

    # ---------------------------------------------------------------- R36 GT-B114: the parallel event follow
    def _tl(self):
        """this cycle's thread-local state (a fake cycle built with object.__new__ gets one on first use)"""
        tl = self.__dict__.get('_tl_state')
        if tl is None:
            tl = self.__dict__.setdefault('_tl_state', threading.local())
        return tl

    @property
    def _walk(self):
        """R34e R2-F1's {h: {id}} of the walk THIS thread proves (member_mb / proof_price_of read it); thread-local since
        R36 GT-B114, so parallel walks never read each other's ids"""
        return getattr(PoolCycle._tl(self), 'walk', None) or {}

    @_walk.setter
    def _walk(self, v):
        PoolCycle._tl(self).walk = v

    def wait_tx(self, txid, timeout=1800):
        """gt_cycle.Cycle.wait_tx, except inside a fast walk step (R36 GT-B114, --fast-confirm with parallel provers):
        there a proof tx is done once it is in a VALID block PROOF_FAST_DEPTH below the tip (the next ProveParent needs
        only the state that block wrote); its txid is kept for walk_final_check, which waits the walk's last tx to
        CONFIRM_DEPTH and re-reads every proof of the walk. Lost / still-chain handling as gt_cycle."""
        tl = PoolCycle._tl(self)
        if not getattr(tl, 'fast', False):
            return gt_cycle.Cycle.wait_tx(self, txid, timeout)
        t0, lost_since, last_topo, moved_at = time.time(), None, None, time.time()
        while time.time() - t0 < timeout:
            try:
                topo = self.topoheight()
                tx = (self.daemon('DERO.GetTransaction', {'txs_hashes': [txid]}).get('txs') or [{}])[0]
                st = gt_cycle.tx_state(tx, topo, depth=PROOF_FAST_DEPTH)
            except RuntimeError:
                tx, st, topo = None, 'pending', last_topo
            if topo != last_topo:
                last_topo, moved_at = topo, time.time()
            elif self.a.network != 'mainnet' and time.time() - moved_at > gt_cycle.still_s(self.a.network):
                raise RuntimeError(f'tx {txid[:12]} not in a block: the {self.a.network} chain has not grown')
            if st == 'final':
                tl.fast_txids = getattr(tl, 'fast_txids', []) + [txid]
                return tx
            if st == 'lost':
                lost_since = lost_since or time.time()
                if time.time() - lost_since > gt_cycle.LOST_S:
                    raise gt_cycle.TxLost(f'tx {txid[:12]} in no valid block and not in the pool for {gt_cycle.LOST_S} s')
            else:
                lost_since = None
            time.sleep(2)
        raise RuntimeError(f'tx {txid[:12]} not in a block')

    def walk_final_check(self, txids, heights):
        """R36 GT-B114: after a fast walk, wait its last tx to CONFIRM_DEPTH (gt_cycle's 'final') and re-read every
        proof tx of it; a proof whose tx is no longer in a valid block (a reorg dropped it) is un-proven again (its
        height leaves self.proven, event proof_reorged) so a later walk can prove it. -> the heights dropped."""
        if not txids:
            return []
        try:
            gt_cycle.Cycle.wait_tx(self, txids[-1])
        except (RuntimeError, gt_cycle.TxLost) as ex:
            self.ev('walk_final_wait_failed', error=str(ex)[:200])
        dropped = []
        for t, h in zip(txids, heights):
            try:
                tx = (self.daemon('DERO.GetTransaction', {'txs_hashes': [t]}).get('txs') or [{}])[0]
            except RuntimeError:
                continue
            if not (tx.get('valid_block') and int(tx.get('block_height', 0) or 0) > 0):
                self.proven.discard(h)
                dropped.append(h)
                self.ev('proof_reorged', h=h, txid_prefix=t[:12], reason='fast-confirmed proof tx no longer in a valid block')
        return dropped

    def event_walk(self, e, epochlen, budget, m, H, todo, prover, fast, gate):
        """R36 GT-B114: ONE event walk H .. m on ONE prover wallet (a worker of follow_parallel): the same budget and
        payout gates as the serial follow (taken under `gate`, so two walks never pass the cost cap together), then
        ProveBlock(H) and ProveParent down the walk, each proof from `prover`, stopping at the follow's cutoff."""
        cut = (e + 1) * epochlen - 3
        tl = PoolCycle._tl(self)
        self._walk = self.walk_ids(H, min(todo)) if todo else {}
        mb = sum(self.member_mb(h) for h in todo)
        per = gtlib.fee_per_proof_measured([{'network': 'mainnet', 'proofs': self.proofs}]) or gtlib.PROOF_FEE_MEASURED
        cost = sum(self.proof_price_of(h, per) for h in todo)
        with gate:
            spent = proof_spent(self.proofs, getattr(self, 'stage_abandoned', ()), getattr(self, 'reverted_copies', ()))
            ok, why = gtlib.proof_budget_ok(spent, self.epoch_credits, cost, mb, self.proof_cap())
            self.ev('event_walk', event_h=m, anchor_h=H, lag=H - m, proofs=len(todo), member_mb=mb, ok=ok, reason=why,
                    prover=prover, parallel=True)
            if ok and todo:
                ok, label, net, parts = self.payout_gate(e, todo, mb, cost)
                self.ev('walk_payout', event_h=m, ok=ok, label=label, net=net, **parts)
            if not ok or not todo:
                return 0
            self.epoch_credits += mb
        tl.fast, tl.fast_txids, done = fast, [], []
        try:
            for j, h in enumerate(todo):
                if len(self.proofs) >= budget or self.height() >= cut:
                    break
                n0 = len(tl.fast_txids)
                self.prove_call(prover, 'ProveBlock' if j == 0 else 'ProveParent', h)
                if h not in self.proven:
                    break                                # not proven (the walk cannot go on below it)
                if len(tl.fast_txids) > n0:
                    done.append(h)
        finally:
            tl.fast = False
        if fast:
            PoolCycle.walk_final_check(self, list(tl.fast_txids), done)
        return len(done)

    def follow_parallel(self, e, epochlen, budget, queue, anchor_new, provers, poll, fast, anchored):
        """R36 GT-B114: the event follow with one worker per independent event: the main thread anchors every new event
        (anchor_new, from the anchor wallet no worker holds) and hands the newest anchored walk to a free prover wallet;
        heights a running walk will prove are claimed, so another walk stops above them (the serial follow stopped at a
        proven height the same way). Waits for every running walk before follow_done."""
        lo, cut = e * epochlen, (e + 1) * epochlen - 3
        gate, claimed, free, running = threading.Lock(), set(), list(provers), {}
        walks = 0

        def reap(block=False):
            for f in [f for f in running if block or f.done()]:
                w, (m_, H_), todo_ = running.pop(f)
                ex = f.exception()
                if ex is not None:
                    self.ev('walk_failed', event_h=m_, anchor_h=H_, prover=w, error=str(ex)[:200])
                with gate:
                    claimed.difference_update(todo_)
                free.append(w)
        with ThreadPoolExecutor(max_workers=len(provers)) as ex:
            while len(self.proofs) < budget and self.height() < cut:
                anchor_new()
                reap()
                if not queue or not free:
                    time.sleep(poll)
                    continue
                m, H = max(queue, key=lambda x: x[1])
                queue.remove((m, H))
                todo = []
                with gate:
                    for h in range(H, max(lo, m) - 1, -1):
                        if h in self.proven or h in claimed:
                            break
                        todo.append(h)
                    claimed.update(todo)
                w = free.pop(0)
                walks += 1
                running[ex.submit(PoolCycle.event_walk, self, e, epochlen, budget, m, H, todo, w, fast, gate)] = (w, (m, H), todo)
            for f in list(running):
                f.exception()                            # wait; errors are reported by reap
            reap(block=True)
        self.ev('follow_done', proofs=len(self.proofs), proven=len(self.proven), source='miner-log', anchors=len(anchored),
                parallel=len(provers), walks=walks, fast_confirm=fast)

    def prove_follow(self, e, epochlen, budget):
        """R33 GT-B34: prove where member work is. Watch new blocks; after a block with member miniblocks, Anchor (the
        tx lands a few blocks later at H) and walk back from H to that block only. Costs ~(H - m + 1) proofs per member
        block instead of a fixed depth; stops at the epoch's last usable height or after `budget` proofs."""
        lo, seen = e * epochlen, max(e * epochlen, self.height() - 1)
        self.drop_stale_parts()                                    # r34d AP3-02
        self.proven |= self.contract_proven(e, epochlen)          # resume: proofs of a relaunched process
        self.epoch_credits = 0                                      # r34 GT-B34: member miniblocks this run's walks credit
        k = 0
        while len(self.proofs) < budget and self.height() < (e + 1) * epochlen - 3:
            top = self.height() - 1
            hits = [h for h in self.member_blocks(seen + 1, top) if h not in self.proven and h // epochlen == e]
            seen = max(seen, top)
            if not hits:
                time.sleep(20)
                continue
            target = min(hits)
            n = self.names[k % len(self.names)]
            k += 1
            H = self.anchor_h(self.call(n, 'pool', 'Anchor'))
            v, _ = self.vars('pool')
            if f'b{H}' not in v or H // epochlen != e:
                self.ev('anchor_skip', h=H, reason='not recorded' if f'b{H}' not in v else 'next epoch')
                continue
            # r34 GT-B34: the walk H .. target is made only while the epoch's fees per credited miniblock stay within the cap
            walk = list(range(H, max(lo, target) - 1, -1))
            todo = [h for h in walk if h not in self.proven]
            self._walk = self.walk_ids(H, min(todo)) if todo else {}     # R34e R2-F1
            mb = sum(self.member_mb(h) for h in todo)
            spent = proof_spent(self.proofs, getattr(self, 'stage_abandoned', ()), getattr(self, 'reverted_copies', ()))   # R34d AUD-P5 / audit round 2 R2-A: Stage fees included
            per = gtlib.fee_per_proof_measured([{'network': 'mainnet', 'proofs': self.proofs}]) or gtlib.PROOF_FEE_MEASURED
            ok, why = gtlib.proof_budget_ok(spent, self.epoch_credits, sum(self.proof_price_of(h, per) for h in todo), mb, self.proof_cap())
            if ok and todo:                              # R35 GT-B140: the payout side, after the cost cap
                ok, label, net, parts = self.payout_gate(e, todo, mb, sum(self.proof_price_of(x, per) for x in todo))
                self.ev('walk_payout', h=H, target=target, ok=ok, label=label, net=net, **parts)
                why = f'{why}; payout {label}'
            if not ok:
                self.ev('proof_skip_budget', h=H, target=target, proofs=len(todo), member_mb=mb, reason=why)
                seen = max(seen, H)
                continue
            self.epoch_credits += mb
            self.prove_call(self.prover(k), 'ProveBlock', H)
            for j, h in enumerate(range(H - 1, max(lo, target) - 1, -1)):
                if h in self.proven or len(self.proofs) >= budget:
                    break
                self.prove_call(self.prover(k + j), 'ProveParent', h)
            seen = max(seen, H)
        self.ev('follow_done', proofs=len(self.proofs), proven=len(self.proven))

    def claim(self, e, epochlen, grace):
        self.wait_height((e + 1) * epochlen + grace, timeout=4 * 3600)
        out = {}
        for n in self.members:
            v0 = self.vars('pool')[0]
            if f'W{e}_{self.tags[n]}' in v0 and f'c{e}_{self.tags[n]}' not in v0:      # resume: never claim twice
                H, dl = self.height(), (e + 5) * epochlen + grace
                if not before_deadline(H, dl):          # R34f-P1-F1: it would execute at or after Claim line 45
                    self.ev('claim_window_closing', epoch=e, who=n, height=H, deadline=dl, margin=window_margin(),
                            reason='a Claim sent now executes at or after Claim line 45: not sent')
                    continue
                self.call(n, 'pool', 'Claim', [arg_u('e', e)])
                out[n] = int(self.vars('pool')[0].get(f'c{e}_{self.tags[n]}', 0))
        PoolCycle.ensure_lockex(self)                     # R34g-A1-F1: also a run started without lock flags
        if self.lockex is not None:                       # R4 (B1): measured neutrality + make-whole, every claimed epoch
            # R34g-A1-F3: W / TW of e are final only MW_FINAL_DEPTH blocks past its proof deadline (a reorg of the last
            # pre-deadline blocks can still credit more boosted miniblocks)
            self.wait_height((e + 1) * epochlen + grace + MW_FINAL_DEPTH, timeout=3600)
            self.lockex['epochs'] = [x for x in self.lockex['epochs'] if x.get('epoch') != e] + [PoolCycle.makewhole_safe(self, e)]
            self.lockex['neutrality'] = _pool_v4().summarize(self.lockex['epochs'])
            self.makewhole_window()
        return out

    def claim_open(self, epochlen, grace):
        """R34f R3-F1: Claim every epoch a member of ours is credited in and has not claimed while the contract still
        accepts it (claimable): an epoch whose walk, wait or claim failed is not lost to Rollover. -> {(e, name): c}"""
        out = {}
        v, H, tg = self.vars('pool')[0], self.height(), {x: self.tags[x] for x in self.members}
        due = claimable(v, tg, H, epochlen, grace)
        for e, n in claimable(v, tg, H, epochlen, grace, margin=0):      # R34f-P1-F1: open at the tip, inside the margin
            if (e, n) not in due:
                self.ev('claim_window_closing', epoch=e, who=n, height=H, deadline=(e + 5) * int(epochlen) + int(grace),
                        margin=window_margin(), reason='a Claim sent now executes at or after Claim line 45: not sent')
        for e, n in due:
            self.call(n, 'pool', 'Claim', [arg_u('e', e)])
            got = self.vars('pool')[0].get(f'c{e}_{self.tags[n]}')
            out[(e, n)] = int(got) if got is not None else None
            self.ev('claim_open', epoch=e, who=n, claimed=out[(e, n)])
        return out

    def ensure_lockex(self, sv=None):
        """R34g-A1-F1: a v4 run started without --lock / --lock-exercise has lockex None, so claim() and makewhole_window
        never made an outsider whole while a tag of ours holds a boosted stake (the R34f-P3-F1 fix covered only runs
        with lock flags). Build the record from storage whenever pool storage shows a stake of ours (pool_v4
        storage_locks: s_ > 0) or an epoch with our boost next to an external credit (makewhole_epochs, any depth):
        'source' 'storage', no r4 (this process sends no Lock), so check_exercise judges it as a relaunch record.
        v4 only: a v3 make-whole is a private transfer that storage cannot show, so v3 keeps the lock-flag record
        (its run state alone guards against paying twice). -> lockex (None when nothing is owed or held)."""
        if self.lockex is not None or int(getattr(self, 'pool_version', 3) or 3) < 4:
            return self.lockex
        PV = _pool_v4()
        sv = sv if sv is not None else self.vars('pool')[0]
        if PV.storage_locks(sv, dict(self.tags)) or PV.makewhole_epochs(sv, list(self.tags.values()), self.height()) or \
                PV.rollover_makewhole_epochs(sv, list(self.tags.values()), self.height()):      # R34g-A3-F1
            self.lockex = {'pool_version': self.pool_version, 'who': None, 'locks': [], 'epochs': [], 'periods': 1,
                           'r4': None, 'source': 'storage'}
            if hasattr(self, 'ev'):
                self.ev('lockex_from_storage', reason='a stake or boost of ours in pool storage, no lock flags')
        return self.lockex

    def makewhole_safe(self, e):
        """R34g-A1-F2: makewhole(e), but a record error after (or before) a deposit never leaves the loop: a
        ValueError (a record label refused) or a KeyError (a figure missing) becomes the epoch record {'epoch', 'problem'} (check_exercise names
        it 'no credit figures', makewhole_window retries it on the next pass, and the deposit already in storage is
        never sent twice: makewhole re-reads mw<e>_<x>). RuntimeError (a failed send: epoch_failed), TxLost and
        BannedAddress still propagate."""
        try:
            return self.makewhole(e)
        except (ValueError, KeyError) as ex:
            self.ev('makewhole_record_refused', epoch=e, error=f'{type(ex).__name__}: {ex}'[:200])
            return {'epoch': e, 'problem': f'{type(ex).__name__}: {ex}'[:200]}

    def note_held(self, sv):
        """R34f-P3-F1: lockex['held'] = the stakes of ours that storage holds and this process did not Lock
        (pool_v4.storage_locks: h = since_, unlock_from = ul_), merged over the passes (earliest h, latest ul_), so a
        relaunch keeps the lock window and the make-whole duty of a stake locked by an earlier process. -> held"""
        if self.lockex is None:
            return []
        sent = {x.get('who') for x in self.lockex.get('locks') or []}
        held = {x['who']: x for x in self.lockex.get('held') or []}
        for x in _pool_v4().storage_locks(sv, {n: t for n, t in self.tags.items() if n not in sent}):
            o = held.get(x['who'])
            if o is not None:
                hs = [v for v in (o.get('h'), x.get('h')) if v is not None]
                us = [v for v in (o.get('unlock_from'), x.get('unlock_from')) if v is not None]
                x = dict(x, h=min(hs) if hs else None, unlock_from=max(us) if us else None, amount=max(int(o.get('amount') or 0), x['amount']))
            held[x['who']] = x
        self.lockex['held'] = [held[k] for k in sorted(held)]
        return self.lockex['held']

    def makewhole_window(self):
        """R34d audit round 2 R2-C: an operator Lock boosts our credits in every epoch of its commitment (lock h .. ul_),
        and any proof of a block that holds our boosted miniblocks next to an outsider's (an outsider proving its own
        blocks does exactly that) leaves the outsider short in an epoch this cycle may never measure. So in every cycle
        iteration: the make-whole of every lock-window epoch whose proof window has closed (pool_v4.window_due) and of
        every storage epoch with our boost next to an external credit (pool_v4.makewhole_epochs), each once it is final
        (MW_FINAL_DEPTH past its deadline) and again while storage disagrees with its record (R34g-A1-F3); the record
        states the window (epochlen, grace, checked_h, depth) so check_exercise can require every due epoch.
        -> [the epochs added]."""
        sv = self.vars('pool')[0]
        PoolCycle.ensure_lockex(self, sv)            # R34g-A1-F1: a run without lock flags too
        if self.lockex is None:
            return []
        PV = _pool_v4()
        L, g, h = int(sv.get('epochlen', 400) or 400), int(sv.get('grace', 100) or 100), self.height()
        dp = MW_FINAL_DEPTH                          # R34g-A1-F3: final only this deep past the deadline
        # R34f-P3-F1: a relaunch sent no Lock, but the stake an earlier process locked still boosts (held, from
        # storage), and storage alone names every epoch with our boost next to an external (makewhole_epochs)
        wl = list(self.lockex.get('locks') or []) + list(PoolCycle.note_held(self, sv))
        ours = list(self.tags.values())
        mwe = PV.makewhole_epochs(sv, ours, h, dp)
        if not wl and not mwe:
            return []
        due = set(PV.window_due(wl, L, g, h, dp)) | set(mwe)
        have = {x.get('epoch') for x in self.lockex['epochs']}
        # R34g-A1-F3: a recorded epoch is recomputed whenever storage disagrees with its record: storage still owes a
        # deposit (makewhole_due: owed - mw > 0, 'short' judged against the STORAGE owed, not the record's), the
        # record's TW / boost weight / shortfall differ from storage, or the record has no TW (a makewhole_safe problem)
        owing = {d['epoch'] for d in PV.makewhole_due(sv, ours, h, dp)} if self.pool_version >= 4 else set()
        stale = set()
        for x in self.lockex['epochs']:
            e = x.get('epoch')
            if e not in due:
                continue
            n = PV.epoch_neutrality(sv, e, ours)
            if e in owing or x.get('TW') is None or int(x['TW']) != n['TW'] or \
                    int(x.get('operator_boost_weight') or 0) != n['operator_boost_weight'] or \
                    int(x.get('shortfall_atomic') or 0) != n['shortfall_atomic']:
                stale.add(e)
        # R34e R2-F2: a v4 epoch whose record holds less escrow than owed (a MakeWhole reverted, or was in flight) is
        # made whole again on the next pass (makewhole re-reads mw<e>_<x> and sends only the remainder)
        short = {x.get('epoch') for x in self.lockex['epochs'] if self.pool_version >= 4 and x.get('epoch') in due
                 and int(x.get('makewhole_paid_atomic') or 0) < sum(int(o or 0) for o in (x.get('owed') or {}).values())}
        added = []
        for e in sorted((due - have) | short | stale):
            self.lockex['epochs'] = [x for x in self.lockex['epochs'] if x.get('epoch') != e]
            self.lockex['epochs'].append(PoolCycle.makewhole_safe(self, e))     # R34g-A1-F2: never stops later epochs
            added.append(e)
        self.lockex['epochs'].sort(key=lambda x: int(x.get('epoch') or 0))
        self.lockex['window'] = {'epochlen': L, 'grace': g, 'checked_h': h, 'depth': dp, 'epochs': PV.lock_window(wl, L)}
        self.lockex['neutrality'] = PV.summarize(self.lockex['epochs'])
        if added:
            self.ev('makewhole_window', epochs=added, checked_h=h)
        PoolCycle.rollover_makewhole_pass(self)        # R34g-A3-F1: a rebuilt record gets its rollover part back
        return added

    def makewhole(self, e):
        """R4 make-whole of epoch e (verifier B1): each outside member credited next to an operator boost is owed its
        unboosted share minus its boosted one (pool_v4.epoch_neutrality, from storage); the owed atomic go from our
        wallet that holds the boosted stake to the address the pool stores for the outsider's tag. Paid once per
        (epoch, tag) across relaunches: v4 (R34e R2-F2) from storage (mw<e>_<x> >= owed is paid; a deposit recorded in
        run state 'makewhole_sent' and still in flight is waited for; otherwise owed - mw is sent, and run state
        'makewhole' is written only once storage shows the escrow), v3 from run state. -> the epoch record
        (pool_v4.exercise_epoch)."""
        PV = _pool_v4()
        sv = self.vars('pool')[0]
        ours = list(self.tags.values())
        lockers = [self.tags[x['who']] for x in list(self.lockex.get('locks', [])) + list(self.lockex.get('held') or [])
                   if x.get('who') in self.tags]
        n = PV.epoch_neutrality(sv, e, ours)
        payers = [x['who'] for x in self.lockex.get('locks', [])] + \
                 [m for m, t in self.tags.items() if int(sv.get(f's_{t}', 0) or 0) > 0]
        # R34g-A1-F1: a stake already unlocked (s_ 0) still boosted epoch e's W: the wallet of that boosted tag pays,
        # as gt_pool_close.makewhole_pass does (makewhole_due payer_tag)
        payers += [m for m, t in sorted(self.tags.items()) if t in n['boosted'] and m not in payers]
        done = self.run.state.setdefault('makewhole', {})
        paid, txids = {}, {}
        for x, v in n['owed'].items():
            if not v['owed']:
                continue
            key = f'{e}_{x}'
            mw = int(sv.get(f'mw{e}_{x}', 0) or 0) if self.pool_version >= 4 else 0
            if self.pool_version >= 4 and mw >= int(v['owed']):     # R2-C: already deposited (gt_pool_close, a relaunch)
                paid[x], txids[x] = int(v['owed']), (done.get(key) or {}).get('txid', 'escrow-mw')
                continue
            if self.pool_version >= 4:      # R34e R2-F2: storage, never the run state, says a v4 make-whole is paid
                sent = self.run.state.setdefault('makewhole_sent', {}).get(key)
                if sent is None and key in done:
                    sent = {'txid': done[key].get('txid'), 'h': 0}
                if sent and self.makewhole_tx_state(sent) in ('pending', 'unknown'):
                    paid[x], txids[x] = mw, sent.get('txid') or ''     # in flight: never sent twice, retried next pass
                    self.ev('makewhole_pending', epoch=e, tag=x[:8], owed=int(v['owed']), mw=mw, txid=str(sent.get('txid'))[:12])
                    continue
                if key in done:                   # recorded paid but the escrow holds less: the MakeWhole reverted
                    self.ev('makewhole_resend', epoch=e, tag=x[:8], owed=int(v['owed']), mw=mw, txid=str(done[key].get('txid'))[:12])
                    done.pop(key)
            elif key in done:                     # v3 (a private transfer storage cannot show): never pay twice
                paid[x], txids[x] = done[key]['paid'], done[key]['txid']
                continue
            if not payers:
                self.ev('makewhole_unpaid', epoch=e, tag=x[:8], owed=v['owed'], why='no wallet of ours holds the boosted stake')
                continue
            addr = member_address(sv, x, self.a.network)
            banguard.assert_allowed(addr, f'make-whole destination {x[:8]}')
            if self.pool_version >= 4:      # R34 GT-B86: the contract-held escrow, chain-verifiable (mw<e>_<x>)
                # R34c AP2-03 / AP2-04 (L11 / L12): a make-whole deposit is x's for good, so only exactly what is owed
                # to a credited (e, x); a deposit the contract would revert is never sent
                rem = int(v['owed']) - mw                  # R2-C: only what the escrow does not hold yet
                bad = PV.deposit_precheck(sv, 'MakeWhole', self.height(), e, x=x, amount=rem, owed=rem)
                if bad:
                    self.ev('makewhole_refused', epoch=e, tag=x[:8], owed=int(v['owed']), why=bad[:3])
                    continue
                mw_scope = ('mw', int(e), x)       # R35 GT-B138: once-only per (epoch, tag) across relaunches
                if sent and getattr(self, 'journal', None) is not None:
                    # a recorded deposit that is final with the escrow still short (reverted) or lost: a NEW action
                    self.journal.release(sent.get('payer') or payers[0], 'pool.MakeWhole', mw_scope, why='escrow short after the deposit')
                self.run.state.setdefault('makewhole_sent', {})[key] = {'txid': None, 'h': self.height(), 'payer': payers[0],
                                                                        'scope': list(mw_scope)}
                self.run.save()                   # before the send: a crash mid-call is never read as "not sent"

                def keep(t, key=key):             # R35 GT-B138 (TN-02): the txid persisted as the wallet answers,
                    self.run.state['makewhole_sent'][key]['txid'] = t     # before call() waits for it to be final
                    self.run.save()
                txid = self.scall(mw_scope, payers[0], 'pool', 'MakeWhole', [arg_u('e', e), arg_s('x', x)], dero=rem, hook=keep)
                self.run.state['makewhole_sent'][key].update(txid=txid)
                self.run.save()
                mw2 = int(self.vars('pool')[0].get(f'mw{e}_{x}', 0) or 0)     # R34e R2-F2: what the escrow holds now
                if mw2 < int(v['owed']):          # reverted (e.g. Insufficient Storage Gas: the fee is kept)
                    paid[x], txids[x] = mw2, txid
                    self.ev('makewhole_unconfirmed', epoch=e, tag=x[:8], owed=int(v['owed']), mw=mw2, txid=txid[:12])
                    continue
            else:                           # v3: a private transfer (only the recipient's wallet sees the amount)
                with gt_cycle.action_scope(('mw3', int(e), x)):     # R35 GT-B138: once-only
                    txid = self.send(payers[0], {'transfers': [{'destination': addr, 'amount': int(v['owed'])}], 'ringsize': 16},
                                     f'makewhole.{e}.{x[:8]}')
            paid[x], txids[x] = int(v['owed']), txid
            done[key] = {'paid': int(v['owed']), 'txid': txid}
            self.run.save()
            self.ev('makewhole_paid', epoch=e, tag=x[:8], amount=int(v['owed']), txid=txid[:12], payer=payers[0])
        if self.pool_version >= 4:          # the escrow as the pool stores it after the deposits (GT-B86)
            sv = self.vars('pool')[0]
        return PV.exercise_epoch(sv, e, ours, lockers, paid, txids)

    def note_rollover(self, e, txid):
        """R34g-A3-F1: run state 'rolled'[e] = the height of the block that included our Rollover(e) (inclusion_height;
        the tip as an upper bound when it cannot be read, marked approx): Rollover spreads from e + 6 before
        (e + 7) L + grace, else from the next epoch, and the rollover make-whole Fund must feed the same pots."""
        try:
            h, approx = PoolCycle.inclusion_height(self, txid), False
        except Exception:  # noqa: BLE001 — unread: the tip is an upper bound on the inclusion height
            h, approx = self.height(), True
        self.run.state.setdefault('rolled', {})[str(e)] = {'h': int(h), 'approx': approx, 'txid': txid}
        self.run.save()
        return h

    def rollover_height(self, e, sv, h):
        """R34g-A3-F1 / R34h-A2-F1, F2: rollover_height_of over the chain (chain_rollover_height: the block that first
        stored Fo<e>, whoever sent the Rollover) and this run's 'rollover_mw'; an unreadable chain is logged and the
        pure fallbacks decide."""
        ch = None
        try:
            r = chain_rollover_height(self, e, sv)
            ch = r['h'] if r else None
        except RuntimeError as ex:
            self.ev('rollover_height_unread', epoch=e, error=str(ex)[:200])
        return rollover_height_of((self.run.state.get('rollover_mw') or {}).get(str(e)), sv, e, h, ch)

    def rollover_call(self, e, x, cur):
        """the main loop's Rollover(e) of a due epoch (rollover_due). R34h-A2-F1: the Rollover height is noted in run
        state 'rolled' only when OUR tx's block moved the pot (rollover_moved_by); a reverted call behind someone
        else's Rollover is logged 'rollover_foreign'. The make-whole target never depends on this note (the chain
        decides: rollover_height). -> 'rolled' | 'foreign' | 'reverted' | 'unverified'."""
        rtx = self.call(self.names[0], 'pool', 'Rollover', [arg_u('e', e)])
        left = int(self.vars('pool')[0].get(f'P{e}', 0))     # a reverted call keeps the pot (and paid its fee)
        if left != 0:
            self.ev('rollover_reverted', epoch=e, amount=x, to=cur, left=left)
            return 'reverted'
        try:
            mine = rollover_moved_by(self, e, rtx)
        except RuntimeError as ex:
            self.ev('rollover_unverified', epoch=e, amount=x, to=cur, error=str(ex)[:200])
            return 'unverified'
        if not mine:
            self.ev('rollover_foreign', epoch=e, amount=x, to=cur, left=0)
            return 'foreign'
        PoolCycle.note_rollover(self, e, rtx)
        self.ev('rollover', epoch=e, amount=x, to=cur, left=0)
        return 'rolled'

    def rollover_makewhole(self, e, sv=None):
        """R34g-A3-F1 (v4): the rollover make-whole of epoch e once its claim window closed (MW_FINAL_DEPTH past the
        Claim deadline): rollover_fund (shared with gt_pool_close) sends Fund of the grossed-up amount from a wallet of
        ours holding the boosted tag, once (run state 'rollover_mw'). -> the 'rollover_makewhole' record part, or None
        while not computable."""
        PV = _pool_v4()
        sv = sv if sv is not None else self.vars('pool')[0]
        ours = list(self.tags.values())
        L, g, h = int(sv.get('epochlen', 400) or 400), int(sv.get('grace', 100) or 100), self.height()
        if (e + 5) * L + g + MW_FINAL_DEPTH > h:
            return None
        rh = PoolCycle.rollover_height(self, e, sv, h)
        if rh is None:
            self.ev('rollover_makewhole_pending', epoch=e, reason='the Rollover height is not known yet')
            return None
        n = PV.epoch_neutrality(sv, e, ours)
        payers = [m for m, t in sorted(self.tags.items()) if t in n['boosted']] + \
                 [x['who'] for x in self.lockex.get('locks', [])]
        return rollover_fund(self, e, sv, ours, payers, self.run.state.setdefault('rollover_mw', {}), rh)

    def rollover_makewhole_pass(self):
        """R34g-A3-F1: attach the rollover make-whole to every v4 epoch record with our boost weight whose claim window
        closed, and to every storage epoch that owes one (pool_v4.rollover_makewhole_epochs: an epoch record is made
        first); the epoch's net_external_transfer_atomic counts its rollover short. -> [epochs attached]."""
        if int(getattr(self, 'pool_version', 3) or 3) < 4:
            return []
        sv = self.vars('pool')[0]
        PoolCycle.ensure_lockex(self, sv)
        if self.lockex is None:
            return []
        PV = _pool_v4()
        ours = list(self.tags.values())
        have = {x.get('epoch') for x in self.lockex['epochs']}
        for e in PV.rollover_makewhole_epochs(sv, ours, self.height(), MW_FINAL_DEPTH):
            if e not in have:
                self.lockex['epochs'].append(PoolCycle.makewhole_safe(self, e))
        out = []
        for x in sorted(self.lockex['epochs'], key=lambda r: int(r.get('epoch') or 0)):
            if 'W' not in x or not int(x.get('operator_boost_weight') or 0):
                continue
            old = x.get('rollover_makewhole') if isinstance(x.get('rollover_makewhole'), dict) else {}
            part = PoolCycle.rollover_makewhole(self, int(x['epoch']))
            if part is None:
                continue
            base = int(x.get('net_external_transfer_atomic') or 0) - int(old.get('short_atomic') or 0)
            x['rollover_makewhole'] = part
            x['net_external_transfer_atomic'] = base + int(part['short_atomic'])
            out.append(int(x['epoch']))
        self.lockex['epochs'].sort(key=lambda r: int(r.get('epoch') or 0))
        self.lockex['neutrality'] = PV.summarize(self.lockex['epochs'])
        return out

    def makewhole_tx_state(self, sent):
        """R34e R2-F2: the state of a make-whole deposit sent = {'txid', 'h' (the height when it was sent)}:
        gt_cycle.tx_state (DERO.GetTransaction, read-only): 'pending' while in the pool or shallow, 'final' / 'lost' once
        it can no longer change the escrow; 'unknown' when it cannot be read. Without a txid (a crash between the record
        and the send) it is 'pending' for MW_SEND_STALE blocks after h, then 'lost' (resent)."""
        return makewhole_state(self, sent)

    def note_unlocks(self, v):
        """R34e-A6: record into lockex 'unlocks' the Unlock of a tag of ours that storage proves: s_ == 0 with since_
        after the tag's last Lock this run knows (a v4 Lock always adds stake, Unlock runs snap(t, BLOCK_HEIGHT) and
        zeroes s_: gt_pool_v4.bas Unlock 95-100), so since_ is that Unlock's block. Exact for the LAST change only: an
        earlier unseen Lock / Unlock pair makes the replay end off storage, and lock_history then drops the history.
        Called before every Lock of ours (setup) and before every audit. -> the entries added."""
        if self.pool_version < 4 or not self.lockex:
            return []
        un = self.lockex.setdefault('unlocks', [])
        added = []
        for who, t in sorted(self.tags.items()):
            hs = [int(x['h']) for x in self.lockex.get('locks') or [] if x.get('who') == who]
            if not hs or int(v.get(f's_{t}', 0) or 0) != 0:
                continue
            since = int(v.get(f'since_{t}', 0) or 0)
            if since > max(hs) and not any(x.get('who') == who and int(x['h']) == since for x in un):
                x = {'who': who, 'h': since, 'source': 'storage: s_ 0, since_ = the Unlock block'}
                un.append(x)
                added.append(x)
        if added and hasattr(self, 'ev'):     # lockex is this process's record (written with the pool record at the end)
            self.ev('unlock_observed', tags=[self.tags[x['who']][:8] for x in added], h=[x['h'] for x in added])
        return added

    def lock_history(self, v):
        """v4 (B2): our Lock (and Unlock) events as pool_audit history, only when they explain every stake of ours in
        storage (a relaunch that lost them audits with the stored stakes instead, and the audit says so). R34d AUD-P2:
        the history is SCOPED to our tags (we see only our own Locks): every other tag, an outsider's lock included, is
        weighed from storage with the contract's snapshot rule, and lkb must cover the other tags' open locks.
        R34e R3-P1: the Unlocks this run state knows (lockex 'unlocks', written by note_unlocks from storage: R34e-A6)
        are events too, and exec_h carries the proof heights the run observed (proof_h: the proof tx's own block), so
        the history never weighs a block with H = h. R34e-A1: the scope is the tags the events are of (a tag of ours
        locked by an earlier process has no event here and is weighed from storage or at its proof, never from an
        empty replay).
        A history whose replay does not end in the stored s_/since_/ul_ of every tag it covers (a Lock or Unlock it
        did not see, e.g. gt_pool_close's Unlock and a later re-Lock) is not passed at all: the audit then weighs every
        credit from storage where storage is exact and from the state at the proof (pool_audit.rpc_at_proof) where it
        is not."""
        if self.pool_version < 4 or not self.lockex or not self.lockex.get('locks'):
            return None
        PoolCycle.note_unlocks(self, v)      # R34e-A6
        ev = [{'member': self.tags[x['who']], 'h': x['h'], 'kind': 'lock', 'value': x['amount'], 'T': x['tier']} for x in self.lockex['locks']]
        ev += [{'member': self.tags[x['who']], 'h': x['h'], 'kind': 'unlock'} for x in self.lockex.get('unlocks') or []]
        ev.sort(key=lambda x: int(x['h']))
        held = {t for t in self.tags.values() if int(v.get(f's_{t}', 0) or 0) > 0}
        if not held <= {x['member'] for x in ev}:
            return None
        hist = {'events': ev, 'exec_h': {str(h): int(H) for h, H in sorted(getattr(self, 'proof_h', {}).items()) if H},
                'scope': sorted({x['member'] for x in ev})}
        states, _, bad = _pool_audit().replay_history(hist)
        for t, sq in states.items():
            got = (int(v.get(f's_{t}', 0) or 0), int(v.get(f'since_{t}', 0) or 0), int(v.get(f'ul_{t}', 0) or 0))
            if bad or got != tuple(sq[-1][1:]):
                if hasattr(self, 'ev'):
                    self.ev('audit_history_dropped', tag=t[:8], replayed=list(sq[-1][1:]), storage=list(got), problems=bad[:2])
                return None
        return hist

    def audit(self, e, m):
        v, bal = self.vars('pool')
        # R34d AUD-P2: the epoch audit covers EVERY registered tag (an outsider's credit is in TW, so auditing our
        # members only made a correct epoch FAIL); our own credits and claims are reported beside it
        ours = {self.tags[n] for n in self.members}
        tagset = None
        epochlen = int(v.get('epochlen', 400))
        # mainnet epoch 19,793 (2026-11-17): a relaunched process audited only its own proofs and missed 6 proven by the
        # first process; the contract's pr<h> keys are the authoritative proven set
        chain_proven = sorted(int(k[2:]) for k in v if k.startswith('pr') and k[2:].isdigit() and int(k[2:]) // epochlen == e)
        self.proven |= set(chain_proven)
        # r34 INF-P19: one audit function, shared with the independent auditor (v2 and v3 contracts)
        PA = _pool_audit()
        try:                                # R34e R3-P1: credits storage cannot weigh are read at their proof
            hi = int((self.daemon('DERO.GetInfo', None) or {}).get('topoheight') or 0)
        except Exception:  # noqa: BLE001 — no topoheight: those credits stay UNVERIFIED, never FAIL
            hi = 0
        apf = (PA.rpc_at_proof(lambda m_, p_: self.daemon(m_, p_), self.run.state['scids']['pool'], hi, lambda h: PA.proof_ids(v, h))
               if hi else None)
        au = PA.audit_state(v, bal, e, tagset, lambda h: PA.proven_block(lambda m_, p_: self.daemon(m_, p_), v, h,
                                                                          hi or None),     # R34e-A5 / R2-F1
                            history=self.lock_history(v), at_proof=apf)
        au['proven_range'] = [min(self.proven, default=0), max(self.proven, default=0)]
        au['our_credits'] = {t: c for t, c in au['credits'].items() if t in ours}
        au['our_claims'] = {t: c for t, c in au['claims'].items() if t in ours}
        au['outside_tags'] = sorted(t[:8] for t in au['credits'] if t not in ours)
        return au

    def publish_entry(self, k, val, frm, upto):
        """one owner Publish, skipped when the beacon already holds this value and range (RA-BC-L1: v2 would keep an
        identical history entry, v3 refuses it)"""
        if not publish_needed(self.vars('beacon')[0], k, val, frm, upto):
            self.ev('beacon_skip', key=k, reason='identical value and range already published')
            return None
        return self.call(self.names[0], 'beacon', 'Publish', [arg_s('k', k), arg_s('v', val), arg_u('from', frm), arg_u('upto', upto)])

    def publish(self, e, au):
        v = self.vars('pool')[0]
        rg = beacon_ranges(v, int(v.get('epochlen', 400)), e, (self.run.state.get('install_h') or {}).get('pool'))
        if not rg['epoch']:
            return
        s = f"e{e}: proven {au['proven']} blocks, credits {sum(au['credits'].values())}, TW {au['TW']}, pool {au['P0']}, burned {au['burned']}"
        if au.get('provenance'):      # v3 ALT-N3-a: the pot's sources, as the contract booked them
            pv = au['provenance']
            s += f", sources entry {pv['Ff']} sponsor {pv['Fs']} rollover {pv['Fr']}, prover fees {pv['Fp']}"
        self.publish_entry(f'pool_e{e}', s[:512], rg['epoch'][0], rg['epoch'][1])
        # GT-B35: the concentration alarm over every epoch the pool holds (harness/gametheory/pool_census.py)
        import importlib.util as _iu
        sp = _iu.spec_from_file_location('pool_census', ROOT / 'harness/gametheory/pool_census.py')
        PC = _iu.module_from_spec(sp)
        sp.loader.exec_module(PC)
        cv = PC.verdict(PC.census(v))
        cs = f"census epochs {cv['epochs'][0]}-{cv['epochs'][-1]}: {cv['miniblocks']} miniblocks, {cv['keyhashes']} keyhashes, top {cv['top_share']:.3f}: {cv['state']}" if cv['epochs'] else 'census: none'
        if rg['census']:
            self.publish_entry('pool_census', cs[:512], rg['census'][0], rg['census'][1])
        self.ev('census', **cv)
        if rg['scid']:
            self.publish_entry('pool_scid', self.run.state['scids']['pool'], rg['scid'][0], rg['scid'][1])


def lock_plan(a):
    """--lock-plan: the R4 decision for --lock-exercise from the pool record, the external record, the sizing record and
    the pool storage (read-only: GetInfo + GetSC); no wallet, no Run directory. Writes gt_pool_lockex_plan_<net>_<ts>.json."""
    PV = _pool_v4()
    if not a.lock_exercise:
        print('--lock-plan needs --lock-exercise W')
        return 7
    recs = gtlib.runtime_records(f'gt_pool_{a.network}_2*.json')
    if not recs:
        print(f'no harness/runtime/gt_pool_{a.network}_*.json record: the pool SCID and our tags are unknown')
        return 7
    # R34g-P3-F4: the record holds labels; the full pool SCID and our tags come from the private sources (pool_ids)
    pr = _pool_ids().resolve(json.loads(recs[-1].read_text()), a.network, records=[json.loads(f.read_text()) for f in recs])
    if 'scids.pool' in pr['_unresolved'] or any(k.startswith('tags.') for k in pr['_unresolved']):
        print(f"the pool SCID / our tags are not in the private run states ({pr['_unresolved']}): run gt_pool_cycle once, "
              'or pool_ids.py --import-git')
        return 7
    net = gtlib.NETWORKS[a.network]
    scid = pr['scids']['pool']
    sv = gtlib.rpc_call(net['daemon'], 'DERO.GetSC', {'scid': scid, 'variables': True, 'code': False}).get('stringkeys') or {}
    h = int(gtlib.rpc_call(net['daemon'], 'DERO.GetInfo')['height'])
    def rd(path):
        try:
            return json.loads(Path(path).read_text())
        except (OSError, ValueError, TypeError):
            return None
    ext = rd(a.external_record or ROOT / 'harness/runtime/gt_external_mainnet.json')
    sz = rd(a.sizing_record or ROOT / 'harness/runtime/gt_sizing_last.json')
    if a.network != 'mainnet' and a.sim_surplus:
        sz = {'surplus_atomic': a.sim_surplus}
    amt = int(a.lock_amount or sv.get('S', 0) or 0)
    L = int(sv.get('epochlen', 400) or 400)
    ver = int(sv.get('ver', 3) or 3)
    gate = PV.r4_gate(amt, a.lock_exercise, ext, sz, sv, list(pr.get('tags', {}).values()), range(max(0, h // L - 5), h // L + 1), scid[:12], a.network,
                      PV.OPERATOR_MAX_TIER if ver >= 4 else None)
    lockh = int(sv.get('lockh', 0) or 0)
    rec = {'run': 'lock-plan', 'network': a.network, 'height': h, 'scid_prefix': scid[:12], 'plan_only': True,
           'lock_exercise': {'pool_version': int(sv.get('ver', 3) or 3), 'who': a.lock_exercise, 'amount': amt, 'S': int(sv.get('S', 0) or 0),
                             'periods': a.lock_periods, 'lockh': lockh, 'declared_hold_blocks': a.lock_periods * lockh,
                             'locks': [], 'epochs': [], 'r4': gate,
                             'mainnet_step': 'the main session runs gt_pool_cycle --network mainnet --mainnet-confirm --follow --lock-exercise '
                                             f'{a.lock_exercise} --lock-periods {a.lock_periods} for one epoch once r4.ok; pool_audit (WS4) '
                                             'measures the realized transfer'}}
    rec = labeled_record(rec)              # R34g-P3-F4
    probs = PV.check_exercise(rec)
    ts = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S')
    out = gtlib.write_record(f'harness/runtime/gt_pool_lockex_plan_{a.network}_{ts}.json', json.dumps(rec, indent=1))
    print(json.dumps({'file': out.name, 'r4_ok': gate['ok'], 'reasons': gate['reasons'], 'record_problems': probs}, indent=1))
    return 0 if gate['ok'] and not probs else 7


def dry_plan(a):
    """R36 (lane L8): --dry-run, offline: the source each contract would be installed from (or the SCID prefix the run
    state already holds: reused, nothing installed), its manifest verdict, and the run's flags. No wallet, no RPC, nothing
    sent. Exit 0, or 7 when an install would be refused by the audit manifest."""
    st = gtlib.GT_HOME / 'runs' / a.run_id / 'state.json'
    s = json.loads(st.read_text()) if st.exists() else {}
    have = s.get('scids') or {}
    srcs = {'pool': POOL_SRC[min(a.pool_version, 5)] if a.pool_version >= 4 else POOL['pool'],
            'beacon': BEACON_SRC[3] if a.beacon_version >= 3 else POOL.get('beacon')}
    out, bad = {}, []
    for k, f in srcs.items():
        if f is None:
            continue
        if k in have:
            out[k] = {'reused_scid_prefix': have[k][:12]}
            continue
        try:
            e = gt_cycle.manifest_require((ROOT / 'gametheory/contracts' / f).read_text(), f)
            out[k] = {'install': f, 'manifest': e.get('version'), 'sha12': e.get('sha256', '')[:12]}
        except Exception as ex:  # noqa: BLE001 — a refused install is reported, nothing is sent anyway
            out[k] = {'install': f, 'refused': str(ex)[:200]}
            bad.append(k)
    print(json.dumps({'dry_run': True, 'network': a.network, 'run': a.run_id, 'wallets': a.wallets, 'pool_version': a.pool_version,
                      'S': a.S, 'PF': a.PF if a.pool_version >= 5 else None, 'sponsor': a.sponsor, 'epochs': a.epochs,
                      'lock_exercise': a.lock_exercise, 'lock_amount': a.lock_amount, 'sizing_record': a.sizing_record,
                      'contracts': out, 'state_exists': st.exists()}, indent=1))
    return 7 if bad else 0


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--network', choices=list(gtlib.NETWORKS), default='sim')   # R35 GT-B134: + testnet
    ap.add_argument('--run-id', default=None)
    ap.add_argument('--wallets', default='m1,m2,m3')
    ap.add_argument('--sponsor', type=int, default=100000, help='atomic funded into the epoch by the first wallet (1 DERO)')
    ap.add_argument('--anchors', type=int, default=4)
    ap.add_argument('--depth', type=int, default=8, help='ProveParent steps back from each anchor')
    ap.add_argument('--gap', type=int, default=20, help='heights between anchors')
    ap.add_argument('--epochs', type=int, default=1, help='GT-B12 continuous mode: measured epochs in a row (every other epoch: the loop claims e inside e + 1; Claim(e) stays open to (e + 5) L + grace); 0 = until stopped (3 failures in a row stop it)')
    ap.add_argument('--cycle-gap', type=int, default=0, help='r34 GT-B12: extra blocks to wait after each recorded epoch '
                    'before the next one starts (continuous mode; 0 = the every-other-epoch rule only)')
    ap.add_argument('--chunks', action='store_true', help='v3: prove blocks of <= 704 bytes with ProveBlockC/ProveParentC (raw Hash chunks, ALT-N9-a)')
    ap.add_argument('--follow', action='store_true', help='GT-B34: prove only around blocks with member work')
    ap.add_argument('--max-proofs', type=int, default=40, help='proof budget per epoch (follow mode)')
    ap.add_argument('--parallel-provers', type=int, default=0, help='R36 GT-B114: event-follow walks at once, one '
                    'member wallet each (0 = every member but the anchor wallet; 1 = the serial follow)')
    ap.add_argument('--fast-confirm', action='store_true', help='R36 GT-B114: a parallel walk\'s proof waits only for '
                    'its own block; the walk\'s last tx is then waited final and every proof re-read')
    ap.add_argument('--operator-subsidy', action='store_true', help='R35 GT-B140: make a walk whose claim + prover-fee '
                    'refund is below its fees anyway, labelled operator-subsidised (default: refused on mainnet)')
    ap.add_argument('--payout-claim-weight', type=float, default=1.0, help='R35 GT-B140: the share of the marginal claim the '
                    'payout gate counts: 1 = the claim as it stands, 0 = safe (a walk only when its refund covers its fees)')
    ap.add_argument('--anchor-source', choices=['headers', 'miner-log'], default='headers', help='r34 close GT-B34: follow '
                    'mode anchors on member blocks seen in headers (20 s poll) or on our miner\'s found-miniblock log events')
    ap.add_argument('--miner-log', default=None, help='miner log file(s), comma list (default gtlib.miner_log(network): '
                    '<GT_HOME>/bin/gt-dero-miner.log on mainnet, <GT_HOME>/bin/gt-dero-miner-sim.log elsewhere)')
    ap.add_argument('--poll-s', type=float, default=None, help='miner-log poll interval, seconds (default 2)')
    ap.add_argument('--members', default=None, help='wallets that Register (default: all of --wallets)')
    ap.add_argument('--miner-spec', default=None, help='sim: name:threads:cpu[:tag-of|none],... (GT-B1 strategy mixes)')
    ap.add_argument('--lock', default=None, help='name=atomic[:tier],...: members that Lock stake before the measured epoch (v4: a tier)')
    ap.add_argument('--pool-version', type=int, choices=[3, 4, 5], default=3, help='R34 WS5: 4 installs gametheory/contracts/r34/gt_pool_v4.bas; '
                    'R36 GT-B141: 5 installs gametheory/contracts/r36/gt_pool_v5.bas (Initialize(S, PF))')
    ap.add_argument('--wallet-port-offset', type=int, default=50, help='R36: wallet RPC ports wallet_base + this + i (gt_cycle.Cycle)')
    ap.add_argument('--PF', type=int, default=None, help=f'v5 Initialize(S, PF): the prover fee per walk step ({PF_MIN}..{PF_MAX}, '
                    f'default {PF_DESIGN}, gametheory/gt_pool_v5.md §2)')
    ap.add_argument('--beacon-version', type=int, choices=[2, 3], default=2, help='R34 GT-B47: 3 installs gametheory/contracts/r34/gt_beacon_v3.bas')
    ap.add_argument('--S', type=int, default=None, help='v4 Initialize(S): from the WS4 lock_leverage table')
    ap.add_argument('--S-source', default=None, help='the WS4 lock_leverage record --S comes from (required on mainnet)')
    ap.add_argument('--lock-exercise', default=None, help='LK-5: this wallet locks S once and keeps it --lock-periods lockh periods')
    ap.add_argument('--lock-amount', type=int, default=None, help='LK-5: the amount (default: the contract S)')
    ap.add_argument('--lock-periods', type=int, default=1, help='LK-5: declared lockh periods the stake is kept')
    ap.add_argument('--lock-plan', action='store_true', help='read-only: the R4 decision for --lock-exercise; no wallet, nothing sent')
    ap.add_argument('--external-record', default=None)
    ap.add_argument('--sizing-record', default=None)
    ap.add_argument('--sim-surplus', type=int, default=None, help='sim: the R4 lock cap (atomic)')
    ap.add_argument('--prove-tags', choices=['ours', 'all'], default='ours', help='follow mode: prove our tags only, or every registered tag (chunked proofs)')
    ap.add_argument('--verify-daemon', default=None, help='R34 GT-B87: the second node of the two-node epoch audit '
                    f'(host:port; mainnet default {VERIFY_DAEMON_MAINNET}, node 2; none = off)')
    ap.add_argument('--mainnet-confirm', action='store_true')
    ap.add_argument('--dry-run', action='store_true', help='R36: offline plan (sources, manifest, reused SCIDs); nothing sent')
    ap.add_argument('--rebuild', action='store_true')
    a = ap.parse_args(argv)
    gt_cycle.term_as_exit()                       # R36: SIGTERM runs the finally (wallets / miners stopped)
    a.run_id = a.run_id or f'r33-pool-{a.network}'
    a.fast, a.plan = False, None
    if a.anchor_source == 'miner-log' and not a.miner_log:     # r34 close GT-B34: our gt-dero-miner's own log
        a.miner_log = str(gtlib.miner_log(a.network))      # R34 GT-B34: each network's miners log apart
    if a.prove_tags == 'all':
        a.chunks = True                       # ALT-N9-a: an outsider's blocks are proven with the cheaper chunk form
    if a.lock_plan:
        return lock_plan(a)
    try:
        parse_locks(a.lock, a.pool_version)
        install_args(a.pool_version, a.S if a.pool_version >= 4 else None, a.S_source, a.network, a.PF)
    except ValueError as ex:
        print(f'refused: {ex}')
        return 7
    if a.dry_run:
        return dry_plan(a)
    if a.network == 'mainnet' and not a.mainnet_confirm:
        print('mainnet needs --mainnet-confirm (D-GT-4); nothing done')
        return 5
    c = PoolCycle(a)
    c.ver = 3
    gtlib.preflight_equivalent('pool', a.network, code_versions={'pool': POOL_SRC[min(a.pool_version, 5) if a.pool_version >= 4 else 3], 'beacon': BEACON_SRC[3 if a.beacon_version >= 3 else 2]}, mode=('follow' if a.follow else 'anchors') + ('+chunks' if a.chunks else ''))   # R36 GT-B136; GT-B180: the RUN's pool source (v5 = r36), as install_args/srcs use
    gtlib.ensure_bins(c.run, ['gt-wallet', 'gt-dero-miner'], rebuild=a.rebuild)
    rc = 1
    try:
        c.serve()
        c.start_height = c.height()
        start = {n: c.balance(n) for n in c.names}
        c.ev('pool_cycle_start', start_dero={n: f'{x / 1e5:.5f}' for n, x in start.items()})
        c.tags = {n: gtlib.pool_tag(c.addr[n]) for n in c.names}
        c.run.state['tags'] = dict(c.tags)     # R34g-P3-F4: the full tags stay in the private run state (pool_ids)
        c.run.save()
        c.sim_miners()        # sim: blocks are mined only by these tagged miners, so they start before the first tx
        c.install()
        c.setup()
        v, _ = c.vars('pool')
        epochlen, grace, m = int(v.get('epochlen', 400)), int(v.get('grace', 100)), int(v.get('mcount', 10))
        c.ver = int(v.get('ver', 2))
        c.ev('pool_version', ver=c.ver)
        setup_calls = list(c.fees)     # r34c: Register / Lock of the setup; the epoch loop resets c.fees, so the first
                                       # record carries them (setup_calls), else no record ever showed them (GT-B3 census)
        fails, rc, e, gap_end = 0, 0, None, None
        for k in (itertools.count() if a.epochs == 0 else range(a.epochs)):    # r34 GT-B12: --epochs 0 = until stopped
            c.proofs, c.proven, c.fees, c.stage_abandoned, c.reverted_copies = [], set(), [], [], []
            if hasattr(c, '_unresolved'):
                c._unresolved = []
            e = next_epoch(e, c.height(), epochlen, gap_end)                # the loop claims e inside e + 1
            if c.lock_h is not None and k == 0:                    # stake must be locked one epoch before credited work
                e = max(e, (c.lock_h + epochlen) // epochlen + 1)
            try:                    # r34 GT-B12: a wait that times out is a failed epoch, not the end of an unattended run
                t_start = start_wait(c.height(), e, epochlen, gap_end)    # the epoch start and the --cycle-gap
                if t_start is not None:
                    c.wait_height(t_start, timeout=4 * 3600)
                if c.height() % epochlen > epochlen - 3 * a.gap - 10:     # too late in this epoch: use the next one
                    e += 1
                    c.wait_height(e * epochlen + 2, timeout=4 * 3600)
            except RuntimeError as ex:
                fails += 1
                c.ev('epoch_failed', epoch=e, error=str(ex)[:300], fails_in_a_row=fails, stage='wait')
                if fails >= 3:
                    c.ev('loop_stopped', reason='3 failed epochs in a row')
                    return 3
                continue
            # mainnet cycle 1 (2026-11-17): with one credited member the 30 % per-identity cap left 70 % of the pot; it is
            # not lost: Rollover moves an epoch's leftover into the current epoch once its claims closed (e + 5 epochs)
            try:                    # R34f R3-F1: a credited epoch of ours whose Claim never ran is claimed while open
                c.claim_open(epochlen, grace)
            except (RuntimeError, gt_cycle.TxLost) as ex:
                c.ev('claim_open_failed', error=str(ex)[:200])
            v, _ = c.vars('pool')
            cur = c.height() // epochlen
            for k2, x in rollover_due(v, c.height(), epochlen, grace):
                try:                        # R34h-A2-F1: noted only when our block moved the pot
                    PoolCycle.rollover_call(c, k2, x, cur)
                except RuntimeError as ex:
                    c.ev('rollover_failed', epoch=k2, error=str(ex)[:200])
            try:                    # R34g-A3-F1: the leftover the boost kept from later pots, restored by Fund(s)
                PoolCycle.rollover_makewhole_pass(c)
            except (RuntimeError, gt_cycle.TxLost) as ex:
                c.ev('rollover_makewhole_failed', error=str(ex)[:200])
            try:
                e0 = {n: c.balance(n) for n in c.names}
                done = c.run.state.setdefault('pool_epochs', {})
                if str(e) in done and done[str(e)].get('recorded'):      # a relaunch resumes, never re-plays an epoch
                    c.ev('epoch_skip', epoch=e, reason='already recorded by this run')
                    continue
                if not done.get(str(e), {}).get('funded'):
                    if c.pool_version >= 4:      # R34c AP2-04 (L12): never send a Fund the contract would revert
                        bad = _pool_v4().deposit_precheck(c.vars('pool')[0], 'Fund', c.height(), e, amount=a.sponsor)
                    else:
                        bad = []
                    sched_ok, sched_why = fund_scheduled(a)          # R35 GT-B142: never fund an epoch nobody proves
                    if not sched_ok:
                        bad = list(bad) + [sched_why]
                    if bad:
                        c.ev('fund_refused', epoch=e, why=bad[:3])      # nothing sent; the epoch runs unfunded
                    else:
                        try:
                            c.call(c.names[0], 'pool', 'Fund', [arg_u('e', e)], dero=a.sponsor)
                        except gtlib.BudgetRefused as ex:              # R35 GT-B142 (D-GT-54): outside the round budget
                            c.ev('fund_refused', epoch=e, why=[str(ex)[:300]], budget=True)
                        else:
                            done[str(e)] = {'funded': True}
                            c.run.save()
                else:
                    c.ev('fund_skip', epoch=e, reason='funded before a relaunch')
                lates, claims, au, prove_error = measure_epoch(c, a, e, epochlen, grace, m)     # R34f R3-F1
            except (RuntimeError, gt_cycle.TxLost) as ex:            # GT-B12: a failed epoch is recorded, the loop goes on
                fails += 1
                c.ev('epoch_failed', epoch=e, error=str(ex)[:300], fails_in_a_row=fails)
                if fails >= 3:
                    c.ev('loop_stopped', reason='3 failed epochs in a row')
                    return 3
                continue
            c.ev('pool_audit', ok=au['ok'], verdict=au.get('verdict'), problems=au['problems'][:5], unverified=(au.get('unverified') or [])[:5],
                 weighed_from=au.get('weighed_from'), proven=au['proven'], credits=au['credits'], epoch=e)
            au2 = second_audit(c, a, e)          # R34 GT-B87: node 2 at the same pinned topoheight
            if au['ok']:
                c.publish(e, au)
            end = {n: c.balance(n) for n in c.names}
            if hasattr(c, 'resolve_fees'):
                c.resolve_fees()           # r34 INF-P9 (lesson 39): a fee the wallet has not indexed yet is not zero
            fees = sum(int(r.get('fee') or 0) for r in c.fees)
            unresolved = sum(r.get('fee') is None for r in c.fees)
            ts = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S')
            rec = {'run': a.run_id, 'network': a.network, 'epoch': e, 'epochlen': epochlen, 'start_height': c.start_height,
                   'end_height': c.height(), 'scids': c.run.state['scids'], 'tags': c.tags, 'claims': claims, 'audit': au,
                   'audit_2node': au2, 'prove_error': prove_error, 'proofs': c.proofs, 'stage_abandoned': c.stage_abandoned, 'reverted_copies': c.reverted_copies, 'calls': c.fees, 'fees_total_atomic': fees, 'fees_unresolved': unresolved,
                   'mode': ('follow' if a.follow else 'anchors') + ('+chunks' if a.chunks else ''), 'pool_version': c.ver, 'late': lates,
                   'start_atomic': e0, 'end_atomic': end, 'wall_s': round(time.time() - c.t0), 'loop_index': k,
                   'code_versions': getattr(c, 'code_versions', {}),       # r34 GT-B9 / GT-B3: file + sha12 per contract
                   'setup_calls': setup_calls if k == 0 else [],             # r34c: the setup's calls, once (first record)
                   'setup_fees_atomic': sum(int(r.get('fee') or 0) for r in setup_calls) if k == 0 else 0,
                   'budget': budget_record(a.network)}           # R35 GT-B142: spent vs declared, this round
            # R34g-A1-F2: a record the label rule refuses (labeled_record: RuntimeError for a full id left, ValueError
            # for two 64-hex ids sharing 12 hex digits) is not written, but never stops the loop: the epoch is marked
            # refused (a relaunch does not re-play it) and the next epochs, their make-whole included, still run
            try:
                rec = labeled_record(rec)          # R34g-P3-F4: 12-hex SCIDs, tag labels; refused when a full id is left
                out = gtlib.write_record(f'harness/runtime/gt_pool_{a.network}_{ts}.json', json.dumps(rec, indent=1))   # r34 INF-H4: outbox
                rname = out.name
                c.ev('pool_record', file=out.name, ok=au['ok'], fees=fees, epoch=e)
            except (RuntimeError, ValueError) as ex:
                rname = f'refused: {type(ex).__name__}: {ex}'[:200]
                c.ev('pool_record_refused', epoch=e, error=rname)
            if c.lockex is not None:                                   # R34 WS5: the LK-5 / v4 lock-exercise record
                try:
                    lx = labeled_record({'run': a.run_id, 'network': a.network, 'scid_prefix': c.run.state['scids']['pool'][:12],
                                         'pool_record': rname, 'lock_exercise': c.lockex})
                    lo = gtlib.write_record(f'harness/runtime/gt_pool_lockex_{a.network}_{ts}.json', json.dumps(lx, indent=1))
                    c.ev('lockex_record', file=lo.name, problems=_pool_v4().check_exercise(lx))
                except (RuntimeError, ValueError) as ex:
                    c.ev('lockex_record_refused', epoch=e, error=f'{type(ex).__name__}: {ex}'[:200])
            c.run.state.setdefault('pool_epochs', {}).setdefault(str(e), {})['recorded'] = rname
            c.run.save()
            gap_end = c.height() + max(0, int(a.cycle_gap or 0))             # r34 GT-B12: the gap before the next epoch
            c.ev('loop_epoch_done', epoch=e, loop_index=k, audit_ok=au['ok'], gap_until=gap_end)
            fails = 0 if au['ok'] else (fails if au.get('verdict') == 'UNVERIFIED' else fails + 1)   # R34e R3-P1
            if prove_error:                 # R34f R3-F1: claimed and audited, but the walk failed: still a failed epoch
                fails += 1
            rc = 0 if au['ok'] and not prove_error else 3
            if fails >= 3:
                c.ev('loop_stopped', reason='3 failed audits in a row')
                return 3
        return rc
    except banguard.BannedAddress as ex:
        c.ev('banned', error=str(ex))
        return 6
    except R4Refused as ex:
        c.ev('r4_refused', error=str(ex)[:300])
        return 7
    except Exception as ex:  # noqa: BLE001
        c.ev('error', error=f'{type(ex).__name__}: {ex}'[:300])
        return 1
    finally:
        for n in c.names:
            gtlib.stop_proc(c.run, f'pool-miner-{n}')
            gtlib.stop_proc(c.run, f'cycle-wallet-{n}')


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
