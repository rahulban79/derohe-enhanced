#!/usr/bin/env python3
"""gt_cycle.py — r32 GT-B9 (artifacts/dero-game-theory-rft.md D-GT-5/6/7; gate G36): ONE full game-theory cycle between
two funded wallets, measured. No LLM; python3 -I; stdlib only.

  mainnet (the real path; every step needs --mainnet-confirm, the user's D-GT-4 authorisation):
    python3 -I playbooks/gt_cycle.py --network mainnet --wallets m1,m2 --mainnet-confirm [--fast]
  pre-flight on the sim chain (a chain + registered wallets from `gt_playbook.py ... --keep`):
    python3 -I playbooks/gt_cycle.py --network sim --run-id <sim run> --wallets m1,m2 [--fast]
  the dispute drill on the sim (GT-B16; R34f: each flag below was a failed try when missing):
    python3 -I playbooks/gt_playbook.py all --network sim --run-id <run> --keep      (--keep restarts the miners)
    python3 -I playbooks/gt_cycle.py --network sim --run-id <run> --wallets m1,m2,m3 --contracts audit \
        --audit-version 3.4 --wrong-audit 1 --audit-window 200 --plan <plan.json with plan.audits >= 2>
    (the sim makes ~3 blocks/s: the default 20-block audit window closes before Post is final; m1 deploys, so it is
    an owner and v3.4 Enter:50 refuses it: m2/m3 audit)

Steps (each logged to <GT_HOME>/runs/<run>/events.jsonl; the cycle record without addresses or SCIDs goes to the record
outbox (r34 INF-H4 / GT-B51c; regen_round ingests it): harness/runtime/gt_cycle_mainnet_<ts>.json + the G36 step file
gt_mainnet_cycle.json on mainnet, harness/runtime/gt_cycle_sim_<ts>.json + gt_cycle_sim.json on the sim):
  1 serve both wallets' RPC on loopback; read the starting balances; require each >= the sizing target
    (harness/runtime/gt_sizing_last.json, D-GT-7) on mainnet
  2 deploy gt_attest, gt_service, gt_prize from the first wallet (ring size 2: it is the owner); set the network's
    parameters (--fast: short windows for a first measured cycle: 20 blocks, epoch 40); link MAT; freeze
  3 M1: the first wallet claims k miniblocks it really mined in a past range (counted from the chain), unchallenged,
    finalized after the window -> MAT minted
  4 M3: both enter one prize round (principal + reveal bond), both reveal, draw, both withdraw
  5 M2: both notarize a digest, the first sponsors, after the epoch both claim the rebate
  6 measure: each tx's fee from the wallet balance before/after (minus its deposit), payoffs per wallet (DERO, MAT),
    gas per entrypoint from the DVM census, timings; write the cycle record
"""
import argparse, base64, datetime, hashlib, json, os, subprocess, sys, threading, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gtlib  # noqa: E402
import gtjournal  # noqa: E402
from gtlib import arg_s, arg_u, banguard, rpc_call  # noqa: E402

ROOT = gtlib.ROOT
CONTRACTS = {'attest': 'gt_attest.bas', 'service': 'gt_service.bas', 'prize': 'gt_prize.bas', 'audit': 'gt_audit.bas'}   # r32a: + audit
# R34 closure GT-B48/B49: the contract version is an explicit flag. The defaults are the LIVE sources (gt_prize v3.1,
# gt_service v3: the mainnet code, byte-identical); v3.2 / v3.1 are NEW contracts under gametheory/contracts/r34/ (their
# design notes: the sidecar .md next to each). Commit / reveal / claim formats are the same in every version (v3.1 service
# h must be lower-case hex, which gtlib.service_commit_v3 produces, AUD1-S3).
PRIZE_VERSIONS = {'v3.1': 'gt_prize.bas', 'v3.2': 'r34/gt_prize_v32.bas'}
SERVICE_VERSIONS = {'v3': 'gt_service.bas', 'v3.1': 'r34/gt_service_v31.bas'}


def contract_files(prize_version='v3.1', service_version='v3'):
    """{key: source file under gametheory/contracts/} for the chosen versions (unknown version -> KeyError). Pure."""
    out = dict(CONTRACTS)
    out['prize'] = PRIZE_VERSIONS[prize_version]
    out['service'] = SERVICE_VERSIONS[service_version]
    return out


def manifest_require(code, rel):
    """R34 GT-B21 (D-GT-75): the audit-manifest entry for the source about to be installed, or
    audit_manifest.InstallRefused (an unlisted / changed source, or one with open critical/high findings): called before
    the install transfer is built, so a refused install sends nothing. harness/gametheory/audit_manifest.py, by path."""
    import importlib.util as _iu
    spec = _iu.spec_from_file_location('audit_manifest', ROOT / 'harness/gametheory/audit_manifest.py')
    am = _iu.module_from_spec(spec)
    spec.loader.exec_module(am)
    return am.require(code, rel)


def term_as_exit():
    """R36 (lane L8, measured on the sim): a playbook stopped with SIGTERM died without its finally, so the gt-wallet
    serves and miners it had started kept running (and kept their ports). SIGTERM now raises SystemExit(143), which
    runs every finally on the way out. Idempotent; called at the top of main()."""
    import signal

    def _exit(signum, frame):
        raise SystemExit(128 + signum)
    signal.signal(signal.SIGTERM, _exit)


def sending(fn):
    """R34 GT-B93 (D-GT-75): a method that SENDS runs inside gtlib.send_sequence, so a failover read (gtlib.rpc_read,
    which may answer from node 2) is refused anywhere inside it: its reads stay pinned to node 1 (rpc_call)."""
    import functools

    @functools.wraps(fn)
    def run_in_sequence(self, *args, **kw):
        with gtlib.send_sequence(f'gt_cycle.{fn.__name__}'):
            return fn(self, *args, **kw)
    return run_in_sequence


def version_conflict(state_versions, key, f):
    """r34 closure: a relaunch must not reuse an SCID installed from ANOTHER source version (the run state records the
    file each SCID was installed from; a run without the record was installed from the live default). Pure: returns
    the conflicting recorded file or None."""
    default = {'prize': PRIZE_VERSIONS['v3.1'], 'service': SERVICE_VERSIONS['v3'],      # r34c integrate: every versioned
               'attest': gtlib.ATTEST_SRC[3], 'audit': gtlib.AUDIT_SRC['3.3']}.get(key, f)   # key, live default
    had = (state_versions or {}).get(key, default)
    return had if had != f else None
# gt_audit.bas v3.3 key map (outcome keys only, no signer bytes). v2 (r33/) stored cin/refund; v3 has neither: efee is
# the round's entry fee efee_r (v3.2), gs the guaranteed share (v3.3), mode the Settle path (0 nobody revealed, 1 the
# sponsor revealed, 2 withheld), nr/nd the revealers and dissenters, sb the bounty the sponsor may Reclaim (path 0 only).
AUDIT_VERDICT_KEYS = ('bounty', 'efee', 'gs', 'n', 'nr', 'st', 'mode', 'nw', 'nd', 'disp', 'share', 'pool', 'rem', 'forf',
                      'sb')
CONFIRM_DEPTH = 3     # blocks below the tip before a tx counts as final (r32 run 8: a tx seen mined was reorged away)
REORG_DEPTH = 8       # r34c AUD3-C1: config/config.go STABLE_LIMIT; a reveal goes out only once its deadline block is this deep


def reveal_after(deadline, window, depth=REORG_DEPTH, margin=2):
    """r34c AUD3-C1: the first height at which a reveal (prize Reveal, service Notarize) may be SENT: deadline + depth + 1,
    so a reorg that would let a producer add a commit after seeing the reveals must reach deeper than STABLE_LIMIT. A
    reveal window too short for that (window < depth + 1 + margin) is refused (ValueError) before anything is sent. Pure."""
    if int(window) < depth + 1 + margin:
        raise ValueError(f'reveal window {window} < {depth + 1 + margin}: a reveal {depth} blocks past the deadline would miss it')
    return int(deadline) + depth + 1
PRIZE_MIN_REVEALW = REORG_DEPTH + 1 + 2   # r34d AUD4-P2: gt_prize v3.2 SetParams 30 refuses revealw < 11 (reveal_after)


def prize_windows(plan, stringkeys):
    """r34d AUD4-P2: the prize parameters m3_round acts on: the plan with commitw / revealw replaced by the STORED keys
    (a frozen instance may hold windows other than the plan's, e.g. the v3.1 / old v3.2 default revealw 10). Missing or
    zero stored windows, or a stored revealw below the reveal_after floor, raise ValueError before any Enter is paid.
    Pure."""
    cw, rw = int(stringkeys.get('commitw', 0) or 0), int(stringkeys.get('revealw', 0) or 0)
    if cw <= 0 or rw <= 0:
        raise ValueError(f'stored commitw {cw} / revealw {rw}: not a frozen gt_prize')
    reveal_after(0, rw)
    return dict(plan, commitw=cw, revealw=rw)
LOST_S = 60           # a tx neither in a valid block nor in the pool for this long is lost and is resent
STILL_S = 120         # R34f: a sim/testnet chain whose topoheight has not moved for this long has no miner: fail fast
# R35 GT-B134: the isolated testnet mines at real difficulty (floor 10,000 per miniblock); its low-intensity producer
# makes a block every ~20-50 s (measured 46 s between heights 1 and 2 at 2.5 kH/s, 2026-11-25), so the sim's 120 s
# would fail a healthy testnet
STILL_S_TESTNET = 600


def still_s(network):
    """the no-growth limit of wait_tx on network (seconds). Pure."""
    return STILL_S_TESTNET if network == 'testnet' else STILL_S
SEND_TRIES = 3


def game_settled(rounds, players):
    """G36 step game_settled: at least one round drawn with a winner AND every player entered (r32 run 9: rounds with
    one entrant only recycle the sponsor's own prize and are not a game)."""
    return any(x.get('drawn') == 1 and x.get('winner_index', -1) >= 0 and int(x.get('entrants', 0)) >= players for x in rounds)


def withhold_set(spec, names, network):
    """R36 GT-B139 (child rft R35-GT14): the wallets that play the non_revealer adversary, from --withhold-reveal (comma
    list, '' = off, the default). Each one Enters every prize round (its commit and bond on chain) and then sends NO
    Reveal: gt_prize Draw forfeits its rbond (forf<r>) and only revealed tickets can win. Refused (ValueError, before
    anything is sent): a name that is not a cycle wallet, every wallet withheld (no honest revealer: nothing to judge), or
    any network but sim / testnet (a withheld reveal burns a real bond). Pure."""
    w = [x.strip() for x in (spec or '').split(',') if x.strip()]
    if not w:
        return frozenset()
    if network not in ('sim', 'testnet'):
        raise ValueError(f'--withhold-reveal plays on sim / testnet only (network {network})')
    bad = sorted(set(w) - set(names))
    if bad:
        raise ValueError(f'--withhold-reveal {bad}: not among the cycle wallets {list(names)}')
    if set(w) >= set(names):
        raise ValueError('--withhold-reveal names every wallet: at least one must reveal')
    return frozenset(w)


class TxLost(RuntimeError):
    pass


_ACTION = threading.local()


class action_scope:
    """R35 GT-B138: the once-only scope (and txid hook) of the sends this thread makes inside the block; nested blocks
    restore the outer one. Thread-local, so par() workers each carry their own."""
    def __init__(self, scope, hook=None):
        self.scope, self.hook = (tuple(scope) if scope is not None else None), hook

    def __enter__(self):
        self.prev = (getattr(_ACTION, 'scope', None), getattr(_ACTION, 'hook', None))
        _ACTION.scope, _ACTION.hook = self.scope, self.hook
        return self

    def __exit__(self, *exc):
        _ACTION.scope, _ACTION.hook = self.prev
        return False


def current_action():
    """(scope, hook) of the innermost action_scope of this thread, (None, None) outside any."""
    return getattr(_ACTION, 'scope', None), getattr(_ACTION, 'hook', None)


class NodesRefused(RuntimeError):
    """R34 GT-B102: --require-nodes refused an audit round BEFORE Post (nothing sent); `info` is the precheck."""
    def __init__(self, why, info=None):
        super().__init__(why)
        self.info = info or {}


def nodes_precheck(AT, fps, planned, need, unreachable=()):
    """R34 GT-B102: (ok, info) of the --require-nodes check before Post: every assigned daemon answered (unreachable
    empty), nodes_distinct over the PLANNED REVEALERS' fingerprints >= need, chain_agree True over every fingerprint
    read (revealers and sponsor). fps: {wallet: fingerprint}; planned: the revealer wallets. Pure given AT."""
    rev = [fps[n] for n in planned if n in fps]
    n = AT.nodes_distinct(rev)
    ag = AT.chain_agree(list(fps.values())) if fps else False
    why = []
    if unreachable:
        why.append(f'unreachable node(s) for {sorted(unreachable)}')
    if n < int(need):
        why.append(f'nodes_distinct {n} < {int(need)} over the planned revealers {sorted(planned)}')
    if not ag:
        why.append('chain_agree False (the nodes differ at upto)')
    info = {'need': int(need), 'nodes_distinct': n, 'chain_agree': ag, 'planned': sorted(planned),
            'unreachable': sorted(unreachable), 'weak_distinct': AT.weak_distinct(rev) if hasattr(AT, 'weak_distinct') else None,
            'why': '; '.join(why)}
    return not why, info


def tx_state(tx, height, depth=CONFIRM_DEPTH):
    """r32 run-8 lesson: 'final' only for a tx in a VALID block at least `depth` below the tip; 'pending' while it is
    in the pool or still shallow; 'lost' when the daemon has it in no valid block and not in the pool (attest Freeze
    6067a385fc44 was reported mined at 08:47, then sat in no main-chain block and in no pool). `height` is the tip's
    TOPOHEIGHT (Cycle.topoheight): DERO.GetTransaction block_height is a topoheight (rpc_dero_gettransactions.go
    121-125), so the depth compares topoheights (R34f-P3-F3; a tip height undercounts the depth after side blocks)."""
    if tx.get('in_pool'):
        return 'pending'
    bh = int(tx.get('block_height', 0) or 0)
    if tx.get('valid_block') and bh > 0:
        return 'final' if height - bh >= depth else 'pending'
    return 'lost'


ENTER_MARGIN = 4      # blocks before the commit window closes: later than this, the round is skipped, not entered
WINDOW_CALLS = 4      # a commit / reveal window holds this many confirmed calls (r32a sim pre-flight: a fixed 20 blocks
#                       closed before one confirmed call landed on a chain with ~0.7 s blocks; mainnet ~7 blocks per call)


STORAGE_GAS_FREE = 150   # below this a size-based fee already covers the storage gas (measured fees 226-417 on mainnet)
STORAGE_FEE_FLOOR = 600  # above every measured size-based fee (<= 417), so a set fee never undercuts the pool minimum


def cached_estimate(cache, k, fetch):
    """r32a D-41: the gas estimate of (contract, entrypoint) is fetched once per cycle and reused (each
    DERO.GetGasEstimate ran the DVM simulator, which printed every interpreted line on the derod console: 102 estimates
    in ladder step 3). A failed fetch (None) is not cached, so the next call asks again. Pure apart from fetch."""
    if k is None:                    # r34 INF-P3: a state-dependent call is estimated every time
        return fetch()
    if k in cache:
        return cache[k]
    v = fetch()
    if v is not None:
        cache[k] = v
    return v


# r34 INF-P3: entrypoints whose storage gas varies with the state or arguments the call meets are estimated at every call,
# never from the cycle's cache. Measured over every harness/runtime/gt_cycle_*.json gas_est: audit Settle 198-287,
# audit Reveal 277-351, prize Draw 98-119, attest Claim 154-168 (every other entrypoint: one value or +-2)
# r34 GT-B3 census refresh (623 mainnet calls, 10 records): audit Post 279-287 joins (gas_census state_dependent)
# r34 integration (PB11, failing since d26c5d4d): the census over the R34 v3 mainnet records also finds attest Freeze /
# SetParams, audit Enter, prize Enter / Freeze / Fund / Reveal / Withdraw and service Freeze state-dependent (their storage
# gas varied between calls): they are estimated per call too (one more GetGasEstimate each, never a stale fee)
STATEFUL_ENTRIES = {('audit', 'Settle'), ('audit', 'Reveal'), ('audit', 'Post'), ('prize', 'Draw'), ('attest', 'Claim'),
                    ('attest', 'Freeze'), ('attest', 'SetParams'), ('audit', 'Enter'), ('prize', 'Enter'), ('prize', 'Freeze'),
                    ('prize', 'Fund'), ('prize', 'Reveal'), ('prize', 'Withdraw'), ('service', 'Freeze'),
                    # R34d AUD-P4: gt_pool v4 Late runs credit() once per matching tag in u<h>: storage gas 129 (1
                    # miniblock) .. 296 (9), dvm TestR34dPoolR1LateGasVaries; Stage's last part is shorter than the others
                    ('pool', 'Late'), ('pool', 'Stage'),
                    # R34 step 1 (run r34e-mainnet-v4, gt_service v3.1): Commit and ClaimRebate storage gas differs per
                    # call on mainnet (census state_dependent, KAT PB11); a cached estimate could underpay and revert
                    ('service', 'Commit'), ('service', 'ClaimRebate'),
                    ('service', 'StakeMAT'),   # R34e: a first stake stores a new key, a top-up does not
                    # R36 pipeline run 8 (PB11): service Sponsor storage gas 100 / 101 / 101 / 122 over the four mainnet
                    # cycles (gt_cycle_mainnet_20261129T140511 at 122); a cached 100 would underpay the 122 call
                    ('service', 'Sponsor')}


def estimate_key(key, entry, args=()):
    """the gas-cache key of one call: (contract, entrypoint), or None (estimate this call, cache nothing) when its storage
    gas depends on the state the call meets (STATEFUL_ENTRIES). Pure."""
    return None if (key, entry) in STATEFUL_ENTRIES else (key, entry)


def storage_fee(gasstorage):
    """r32a sim pre-flight: the DVM's storage-gas limit IS the tx fee (blockchain/transaction_execute.go:395 passes
    tx.Fees() as gasstorage_incoming; dvm/sc.go:244-250, capped at config.MAX_STORAGE_GAS_ATOMIC_UNITS 20,000), and the
    wallet sizes the fee by tx size, so gt_audit Settle (a small tx with many STOREs) paid 235 and reverted with
    'Insufficient Storage Gas'. The fee is set to the estimate + 30 % + 100 (floor STORAGE_FEE_FLOOR, cap 20,000). Pure."""
    return min(20000, max(STORAGE_FEE_FLOOR, int(gasstorage) * 13 // 10 + 100))


def windows_for(bpc, base=20, calls=WINDOW_CALLS):
    """(window blocks, enter margin) from the measured blocks per confirmed call. Pure."""
    import math as _m
    w = max(base, _m.ceil(calls * max(1.0, bpc)))
    return w, max(ENTER_MARGIN, _m.ceil(bpc) + 2)


AUDIT_MIN_WINDOW = 10   # gt_audit v3.4 SetParams minimum for commitw and revealw (audit round 2 AUD2-05)
AUDIT_CREDITS_PER_BLOCK = 9   # non-final miniblocks per block at mcount 10: the most one tag gains from one proof
AUDIT_MAXTX = 280   # gt_audit v3.4 maxtx (wproc 30): a block with more txs is unprovable and cuts the WorkParent chain (E2-02)
AUDIT_MAX_LOCK = 100000  # r34d AUD3-05: the most blocks a bond may stay locked (commitw + 2 * revealw; v3.4 SetParams 36)
AUDIT_VALUE_ENTRIES = {'Post', 'Enter'}   # r34d AUD3-04: every other gt_audit entrypoint reverts on DEROVALUE != 0


def audit_value_refused(key, entry, dero):
    """r34d AUD3-04: '' when a call may carry `dero`, else why not. On gt_audit only Post and Enter take DERO; every
    other entrypoint reverts on any value, and an ANONYMOUS tx that reverts loses its value (blockchain/
    transaction_execute.go is_zero_signer_revert). This playbook signs every call (ringsize 2), so a revert would
    refund; the rule stops a value-carrying keeper call before it is built at all. Pure."""
    if key == 'audit' and int(dero or 0) != 0 and entry not in AUDIT_VALUE_ENTRIES:
        return f'gt_audit {entry} takes no DERO (sent {int(dero)}): it reverts, and an anonymous revert loses the value'
    return ''


def audit_windows_ok(stringkeys, margin=ENTER_MARGIN):
    """AUD2-05: (ok, why) for entering a gt_audit whose STORED windows are commitw / revealw. Each window must hold at
    least max(AUDIT_MIN_WINDOW, margin + 2) blocks: this playbook broadcasts at tip >= t + 1, so a call lands at >= t + 2,
    and a one-block window (accepted by v3.3 SetParams) would make the sponsor reveal and every honest Reveal land late
    (path 0: the bounty returns to the sponsor while every bond burns). Pure."""
    need = max(AUDIT_MIN_WINDOW, int(margin) + 2)
    cw, rw = int(stringkeys.get('commitw', 0) or 0), int(stringkeys.get('revealw', 0) or 0)
    if cw < need or rw < need:
        return False, f'commitw {cw} / revealw {rw} below {need} blocks'
    if cw + 2 * rw > AUDIT_MAX_LOCK:        # r34d AUD3-05: a bond is locked from Enter until Settle
        return False, f'commitw {cw} + 2 x revealw {rw} = {cw + 2 * rw} blocks of bond lock, above {AUDIT_MAX_LOCK}'
    return True, ''


def audit_work_reach(depth, mcount=10):
    """AUD2-03: the most credits ONE tag can gain from one audit_work call (Work at the anchor, then `depth`
    WorkParent steps): (mcount - 1) per proven block. A pw above it needs earlier proofs in the same two epochs. Pure."""
    return (int(mcount) - 1) * (int(depth) + 1)


PW_FOLLOW_POLL_S = 5          # R36 GT-B83: the pre-Post follower polls the tip this often
PW_FOLLOW_SCAN = 40           # R36 GT-B83: blocks below the tip scanned when the follower starts


def pw_post_margin(depth):
    """R36 GT-B83: blocks a proven credit must still have before its gate window closes: the Anchor, the Work and each
    WorkParent are one waited call each (~3 blocks), then the Post. Pure."""
    return 3 * (int(depth) + 2) + 10


def pw_follow_pick(scanned, tags, have, pw, tip, pwin, max_depth):
    """R36 GT-B83 (the --audit-pw > 0 path): the block to prove before Post, or None. scanned {h: {tag: credits}} (the
    gt_audit wproc parse of each scanned block, gtlib.audit_v34_credits); tags {wallet: 16-hex tag} of the planned
    auditors; have {wallet: credits already proven in the gate window}; pw the gate. The pick is the HIGHEST height whose
    block credits an auditor still short of pw (the shortest WorkParent walk from an Anchor at the tip), within
    max_depth of the tip, whose epoch stays in the gate window (a<n>_start // pwin and the epoch before) until a Post
    pw_post_margin(depth) blocks later. Pure."""
    short = {w: t for w, t in tags.items() if int(have.get(w, 0)) < int(pw)}
    for h in sorted(scanned, reverse=True):
        d = int(tip) - int(h) + 1
        if d > int(max_depth):
            break
        if int(h) // int(pwin) < (int(tip) + pw_post_margin(d)) // int(pwin) - 1:
            break
        if any(int(scanned[h].get(t, 0)) > 0 for t in short.values()):
            return int(h)
    return None


def pw_gate_ready(stringkeys, tags, pw, start_h, need=1):
    """R36 GT-B83: (ready, {wallet: credits}) for a round posted at start_h: the contract's wcred (w<e>_<tag> +
    w<e-1>_<tag>, e = start_h // pwin) per planned auditor; ready when at least `need` auditors hold >= pw. Pure."""
    v = stringkeys or {}
    pwin = int(v.get('pwin', 400) or 400)
    e = int(start_h) // pwin
    c = {w: int(v.get(f'w{e}_{t}', 0) or 0) + (int(v.get(f'w{e - 1}_{t}', 0) or 0) if e > 0 else 0) for w, t in tags.items()}
    return sum(1 for x in c.values() if x >= int(pw)) >= int(need), c


def audit_work_cut_ok(ntx, maxtx=AUDIT_MAXTX):
    """E2-02: True when a block of `ntx` txs can be proven (wproc 30 refuses ntx > maxtx). A block above maxtx is never
    proven, so tip<h> never exists and no WorkParent (nor a later Anchor) reaches any block before it: audit_work stops
    the chain there before building a tx that would only revert. Pure."""
    return 0 <= int(ntx) <= int(maxtx)


def sc_str_eq(v, s):
    """r32a sim pre-flight: DERO.GetSC returns every String variable hex-encoded (fmt.Sprintf("%x", []byte(v)),
    cmd/derod/rpc/rpc_dero_getsc.go:138), so a stored commit reads back as the hex of its ASCII bytes. Pure."""
    return isinstance(v, str) and v == s.encode().hex()


def entry_index(stringkeys, r, commit):
    """the index j the prize contract gave this wallet's entry in round r, found by its own commit (h<r>_<j>); None
    when the Enter was rejected. Parallel Enters land in any order, so j is read back, never assumed."""
    for k, v in (stringkeys or {}).items():
        if k.startswith(f'h{r}_') and sc_str_eq(v, commit):
            return int(k.split('_', 1)[1])
    return None


def entry_index_audit(stringkeys, a, commit):
    """the entrant index j gt_audit gave a commit in round a: the key whose value is that commit, named
    a<a>_<j>_c or a<a>_c<j> (both layouts accepted until the contract's key map is pinned). Pure."""
    import re as _re
    for k, v in (stringkeys or {}).items():
        if not sc_str_eq(v, commit):
            continue
        m = _re.match(rf'^a{a}_(\d+)_c$', k) or _re.match(rf'^a{a}_c(\d+)$', k)
        if m:
            return int(m.group(1))
    return None


def audit_binder(ver, scid, a):
    """R34 closure AUD1-04: the answer map of round a. gt_audit v3.4 (ver >= 34): digest -> gtlib.audit_answer_v34(digest,
    scid, a), the value sponsor, auditors and verifier commit, reveal and compare; v3.3 and earlier: the digest itself
    (the live contract's rule). Raises on v3.4 without the 64-hex SCID (no unbound answer is ever sent). Pure."""
    if int(ver) < 34:
        return lambda x: x
    gtlib.audit_answer_v34('0' * 64, scid, a)
    return lambda x: gtlib.audit_answer_v34(x, scid, a)


AUDIT_STORED = ('bond', 'commitw', 'revealw')


def audit_params_stored(u, v, ev=None):
    """R34 1b: the audit parameters a round is played with. Once gt_audit is frozen, SetParams reverts, so the stored
    bond / commitw / revealw are the contract's and the plan's values must not be used: Enter requires DEROVALUE ==
    bond + a<n>_efee exactly (gt_audit_v34.bas Enter:80), and a plan abond above the stored bond made every Enter
    revert in preflight (2026-11-21 01:10, run r34e-mainnet-v4, plan abond 1200, stored bond 600). Before Freeze the
    plan's values stand (the setup's SetParams stores them). Returns a new dict; ev(kind, **kw) gets the difference.
    Pure apart from ev."""
    if int(v.get('frozen', 0) or 0) != 1:
        return dict(u)
    st = {k: int(v[k]) for k in AUDIT_STORED if k in v}
    diff = {k: [u.get(k), x] for k, x in st.items() if u.get(k) != x}
    if diff and ev:
        ev('audit_params_stored', diff=diff)
    return dict(u, **st)


def audit_orphans(stringkeys, owner_hex):
    """R34 1b: [(round, settle_height)] for every gt_audit round posted by owner_hex (a<n>_own, the 33-byte key hex)
    with no entrant (a<n>_n == 0), or (R34e) with entrants of which none revealed (a<n>_nr == 0: Settle path 0
    returns the bounty and burns the unrevealed bonds), whose bounty is still held: not settled (a<n>_st 0), or settled on path 0 with the
    bounty not yet reclaimed (a<n>_sb > 0, a<n>_sbx 0). settle_height = start + commitw + 2 * revealw + 1 (Settle:60
    needs h > start + commitw + 2 revealw). Rounds with entrants are never listed. Pure."""
    v = stringkeys
    cw, rw = int(v.get('commitw', 0) or 0), int(v.get('revealw', 0) or 0)
    out = []
    for a in range(int(v.get('na', 0) or 0)):
        p = f'a{a}_'
        if str(v.get(p + 'own', '')).lower() != str(owner_hex).lower():
            continue
        if int(v.get(p + 'n', 0) or 0) != 0 and int(v.get(p + 'nr', 0) or 0) != 0:
            continue        # R34e: a round with entrants is swept only when NOBODY revealed (salts lost with a crashed cycle)
        st, sb, sbx = (int(v.get(p + k, 0) or 0) for k in ('st', 'sb', 'sbx'))
        if st == 0 and int(v.get(p + 'fund', 0) or 0) > 0 or st == 1 and sb > 0 and sbx == 0:
            out.append((a, int(v.get(p + 'start', 0) or 0) + cw + 2 * rw + 1))
    return out


def audit_past_owners(stringkeys, keys):
    """R34e: the wallets gt_audit v3.4 refuses at Enter:50 because they ever owned the contract (ow<key>, stored by
    Initialize:87 and Accept:42 and never removed; the call plan's owner hand-over m1 -> m2 -> m1 marked m2). keys:
    {wallet: 33-byte key}. Pure."""
    return sorted(n for n, k in keys.items() if ('ow' + gtlib.go_render(bytes(k))) in stringkeys)


def fingerprint_upto(task, hi, tip, settle):
    """R34 1c: the one height every node of an audit round is fingerprinted at: the round's settled hi, or for task 3
    (the turnstile at a topoheight near the tip) tip - settle - 1, read ONCE for all nodes. Pure."""
    if int(task) == 6:                  # R34 GT-B104: task 6 (SC storage) is over one topoheight, as task 3
        task = 3
    return int(hi) if int(task) != 3 else max(0, int(tip) - int(settle) - 1)


def audit_withdrawable(stringkeys, a, idx):
    """r34 GT-B51b: the entrants of audit round a whose Withdraw would pay: Settle credited them (a<a>_<j>_cr > 0) and
    they have not withdrawn (a<a>_<j>_x == 0). idx = {wallet: j or None}; a non-revealer (cr 0) is left out, since its
    Withdraw reverts (gt_audit.bas Withdraw:110) and only burns the fee. Pure."""
    v = stringkeys or {}
    return [n for n, j in idx.items() if j is not None and int(v.get(f'a{a}_{j}_cr', 0) or 0) > 0
            and int(v.get(f'a{a}_{j}_x', 0) or 0) == 0]


TURNSTILE_MAX = 32     # harness/gametheory/audit_tasks.MAX_SCIDS: an auditor refuses a longer list


def pool_scids(network, runtime=None, home=None):
    """r34 GT-B37 @pool: the union of the `scids` values (gt_pool + gt_beacon) of every harness/runtime/gt_pool_<net>_*.json
    record (the epoch records carry them; re-audit / census files have none). R34g-P3-F4: a record holds 12-hex
    prefixes; each resolves to the full SCID of the private run states (pool_ids.resolve), and a prefix that resolves
    to none is left out (never a 12-hex entry in a SCID list). Pure apart from the reads."""
    import glob as _g, re as _re
    recs = []
    for f in sorted(_g.glob(str(Path(runtime or ROOT / 'harness/runtime') / f'gt_pool_{network}_*.json'))):
        try:
            d = json.loads(Path(f).read_text())
        except (OSError, ValueError):
            continue
        if isinstance(d, dict) and isinstance(d.get('scids'), dict):
            recs.append(d)
    PI = gtlib.load_pool_ids()
    out = set()
    for d in recs:
        r = PI.resolve(d, network, home=home, records=recs)
        out |= {str(v) for v in r['scids'].values() if v and _re.fullmatch(r'[0-9a-f]{64}', str(v))}
    return sorted(out)


def run_scids(network, home=None):
    """r34 GT-B37 @all: every SCID in the private run states of this network (<GT_HOME>/runs/*/state.json `scids`),
    the retired R32/R32a contracts included (never written to a tracked file). Pure apart from the reads."""
    out = set()
    for f in sorted(Path(home or gtlib.GT_HOME).glob('runs/*/state.json')):
        try:
            d = json.loads(f.read_text())
        except (OSError, ValueError):
            continue
        if d.get('network') == network and isinstance(d.get('scids'), dict):
            out |= {str(v) for v in d['scids'].values() if v}
    return sorted(out)


def turnstile_scids(own, extra=None, network='sim', runtime=None, home=None):
    """r34 GT-B37: the SCID list of an audit task-3 round: the run's own contracts plus an explicit list. `extra` is a
    comma list of tokens: a 64-hex SCID, @FILE (one SCID per line, '#' comments), @pool (pool_scids) or @all (@pool plus
    every run state of the network, run_scids). Lowercase, sorted, duplicates dropped; a malformed SCID or more than
    TURNSTILE_MAX raises (the round is never posted with a list an auditor would refuse). Pure apart from the reads."""
    xs = [str(x) for x in own or []]
    for tok in [t.strip() for t in str(extra or '').split(',') if t.strip()]:
        if tok == '@pool':
            xs += pool_scids(network, runtime)
        elif tok == '@all':
            xs += pool_scids(network, runtime) + run_scids(network, home)
        elif tok.startswith('@'):
            xs += [ln.split('#', 1)[0].strip() for ln in Path(tok[1:]).read_text().splitlines()]
        else:
            xs.append(tok)
    ids = sorted({x.strip().lower() for x in xs if x.strip()})
    bad = [x for x in ids if len(x) != 64 or any(c not in '0123456789abcdef' for c in x)]
    if bad:
        raise ValueError(f'{len(bad)} turnstile SCID(s) are not 64 hex digits')
    if len(ids) > TURNSTILE_MAX:
        raise ValueError(f'{len(ids)} turnstile SCIDs > {TURNSTILE_MAX} (audit_tasks.MAX_SCIDS)')
    return ids


def export_target(a):
    """R34 GT-B89: the --export-scids target of a cycle: 'default' (scids_export_path) on mainnet unless 'none', the
    given path, or None (sim without the flag, or 'none'). Pure."""
    v = getattr(a, 'export_scids', None)
    if v is None:
        return 'default' if getattr(a, 'network', None) == 'mainnet' else None
    return None if str(v).lower() == 'none' else str(v)


def turnstile_record(ids):
    """what a cycle record keeps of a turnstile list: its size and the sha256 of the sorted list joined by newlines,
    never the SCIDs themselves (the header rule: no addresses or SCIDs in a tracked record). Pure."""
    import hashlib as _h
    ids = sorted(ids)
    return {'n': len(ids), 'scids_sha256': _h.sha256('\n'.join(ids).encode()).hexdigest()}


SCIDS_EXPORT_NAME = 'node2_scids.txt'     # R34 GT-B89: node2_check --scids FILE (A4), next to the private run states


def scids_export_path(path=None, home=None):
    """R34 GT-B89: where the turnstile SCID list is exported for node2_check A4: `path` when given, else
    <GT_HOME>/../private/node2_scids.txt (beside the run states, as gt_external's opset salts). Pure."""
    return Path(path) if path else Path(home or gtlib.GT_HOME).parent / 'private' / SCIDS_EXPORT_NAME


def export_scids(ids, path=None, home=None, root=None):
    """R34 GT-B89: write the turnstile / audit SCID list in the format node2_check.read_scids reads (one 64-hex SCID per
    line, '#' comments), mode 0600 (a directory it creates is 0700), OUTSIDE the repository: a path inside `root` (default the repo)
    is refused (ValueError) and nothing is written; a malformed SCID or an empty list is refused too. Returns
    {'n', 'scids_sha256'} (turnstile_record), what an event may keep."""
    ids = sorted({str(x).strip().lower() for x in ids or [] if str(x).strip()})
    if not ids or any(len(x) != 64 or any(c not in '0123456789abcdef' for c in x) for x in ids):
        raise ValueError('export_scids: refused: the list is empty or holds a SCID that is not 64 hex digits')
    p = scids_export_path(path, home).resolve()
    r = Path(root or ROOT).resolve()
    if p == r or r in p.parents:
        raise ValueError(f'export_scids: refused: {p.name} would be inside the repository (SCIDs never enter the tree)')
    if not p.parent.exists():
        p.parent.mkdir(parents=True, mode=0o700)      # a directory this export creates is private (0700)
    tr = turnstile_record(ids)
    tmp = p.with_name(p.name + '.tmp')
    tmp.write_text(f"# gt_cycle turnstile SCID list for node2_check --scids (sorted); sha256 {tr['scids_sha256'][:12]}\n"
                   + '\n'.join(ids) + '\n')
    os.chmod(tmp, 0o600)
    tmp.replace(p)
    ca = content_path(p, tr['scids_sha256'])      # R36 GT-B144: an immutable copy named by its hash (never overwritten)
    if not ca.exists():
        tca = ca.with_name(ca.name + '.tmp')
        tca.write_text(p.read_text())
        os.chmod(tca, 0o600)
        tca.replace(ca)
    return tr


def content_path(p, sha256):
    """R36 GT-B144: the content-addressed sibling of an exported list, <stem>_<sha12><suffix>. node2_scids.txt is
    re-exported (overwritten) by every cycle, so a past round's published list (gt_cycle record turnstile.scids_sha256)
    could no longer be found and audit_verify read its task-3 rounds UNVERIFIABLE (R36 2026-11-30, rounds 5 and 6:
    published 22 SCIDs, the file then held 23). Pure."""
    p = Path(p)
    return p.with_name(f'{p.stem}_{str(sha256)[:12]}{p.suffix}')


def turnstile_refuse_zero(network, total, allow_zero=False):
    """r34 GT-B37: the refusal text for a mainnet turnstile that attests a zero total (a list of empty or mistyped
    contracts proves nothing and still pays a bounty), or None. Pure."""
    if network == 'mainnet' and int(total) == 0 and not allow_zero:
        return 'the turnstile total is 0 on mainnet (pass --allow-zero to post it anyway)'
    return None


# ---- r34 GT-B16: the dispute drill
def audit_verdict_v3(rnd):
    """True when an audit round record was played on gt_audit v3 (its verdict holds the v3 key 'mode'). Pure."""
    return 'mode' in ((rnd or {}).get('verdict') or {})


def drill_verdict(rnd):
    """(ok, checks) for an audit round played with a planted wrong sponsor answer. Pure.
    v3 (gt_audit.bas Settle path 1, GA34-01 b): the sponsor revealed (mode 1), every revealer dissents (nd == nr >= 1,
    disp 1), no auditor is paid as a winner (nw 0) and the bounty is burned, never returned (sb 0, nothing reclaimed).
    v2 (r33/, a record without 'mode'): the round was disputed and refunded (disp 1, refund 1, nw 0) and reclaimed."""
    v = rnd.get('verdict') or {}
    if audit_verdict_v3(rnd):
        nr, nd = int(v.get('nr') or 0), int(v.get('nd') or 0)
        checks = {'planted_wrong': bool(rnd.get('planted_wrong')), 'mode1': int(v.get('mode') or 0) == 1,
                  'disp': int(v.get('disp') or 0) == 1, 'all_dissent': nr >= 1 and nd == nr,
                  'nw0': int(v.get('nw') or 0) == 0, 'burned_not_returned': int(v.get('sb') or 0) == 0
                  and int(rnd.get('reclaimed') or 0) == 0}
        return all(checks.values()), checks
    checks = {'planted_wrong': bool(rnd.get('planted_wrong')), 'disp': int(v.get('disp') or 0) == 1,
              'refund': int(v.get('refund') or 0) == 1, 'nw0': int(v.get('nw') or 0) == 0,
              'reclaimed': int(rnd.get('reclaimed') or 0) >= 1}
    return all(checks.values()), checks


def record_generation(record, key='audit'):
    """the sha12 of the `key` contract a cycle record played (its code_versions, r34 GT-B9), or None for a record
    written before code_versions existed. Pure."""
    cv = ((record or {}).get('code_versions') or {}).get(key) or {}
    return cv.get('sha12') if isinstance(cv, dict) else None


def drill_preflight_ok(record, v3=True, generation=None):
    """r34 GT-B16: True when a sim cycle record holds a planted-wrong audit round whose drill_verdict is ok (the mainnet
    drill runs only after the same argv passed on the private chain). r34r3 port: the round must have been played on
    the same contract generation (v3 by default), so a v2 drill record (r33 W16) does not clear a v3 mainnet drill.
    r34 close: `generation` (a gtlib.code_version dict or its sha12) keys the drill by the exact gt_audit FILE: the
    record must name the same sha12 in code_versions.audit, so a v3.3 drill never clears a v3.4 mainnet drill and a
    record without code_versions clears nothing once a generation is asked for. Pure."""
    if not isinstance(record, dict) or str(record.get('network')) != 'sim':
        return False
    if generation is not None:
        want = generation.get('sha12') if isinstance(generation, dict) else str(generation)
        if not want or record_generation(record) != want:
            return False
    rounds = (record.get('results') or {}).get('audits') or []
    return any(r.get('planted_wrong') and audit_verdict_v3(r) == bool(v3) and drill_verdict(r)[0] for r in rounds)


def drill_rounds_error(wrong_audit, plan):
    """R34f (GT-B16 sim drill try 2, run r34f-drill34b): --wrong-audit N plants the wrong answer in audit round N, but the
    rounds come from plan['audits'] (0 without a --plan), so a drill with N >= audits installed and froze gt_audit,
    played no round and exited 0 as if it had run. The message for that case, else None. Pure."""
    if wrong_audit is None or int(wrong_audit) < 0:
        return None
    n = int((plan or {}).get('audits', 0) or 0)
    if int(wrong_audit) >= n:
        return (f'--wrong-audit {wrong_audit} needs at least {int(wrong_audit) + 1} audit rounds; the plan has {n} '
                f'(set plan.audits in the --plan JSON)')
    return None


def contract_src_overrides(items, contracts):
    """r34 close (GT-B16 / new contract generations): {key: rel} from --contract-src key=rel tokens (rel under
    gametheory/contracts/, e.g. audit=r34/gt_audit_v3_4.bas). Only a key the cycle plays and an existing .bas file are
    accepted; the deployed files stay untouched (a new generation is a NEW file, selected explicitly). Raises
    ValueError. Pure apart from the exists()."""
    out = {}
    for it in items or []:
        for tok in [t.strip() for t in str(it).split(',') if t.strip()]:
            k, sep, rel = tok.partition('=')
            k, rel = k.strip(), rel.strip()
            if not sep or k not in contracts:
                raise ValueError(f'bad --contract-src {tok!r} (want key=rel with key in {sorted(contracts)})')
            p = (ROOT / 'gametheory/contracts' / rel).resolve()
            if not rel.endswith('.bas') or not p.is_file() or (ROOT / 'gametheory/contracts').resolve() not in p.parents:
                raise ValueError(f'--contract-src {k}: {rel} is not a .bas file under gametheory/contracts/')
            out[k] = rel
    return out


# ---- r34 WS3 (D-GT-51/52): collusion and Sybil drills, labelled, each gated on a passed sim record
DRILLS = ('D-ALL', 'D-PART', 'D-SYB', 'D-NODE')     # R34 GT-B101 D-NODE: a lying node 1, sim / in-process only


def drill_kind(drill, wrong):
    """the drill of a round: D-ALL / D-PART / D-SYB, 'SPONSOR-WRONG' (the GT-B16 sponsor-only drill, wrong=True), or
    None. Pure."""
    if drill:
        if drill not in DRILLS:
            raise ValueError(f'unknown drill {drill}')
        return drill
    return 'SPONSOR-WRONG' if wrong else None


def drill_planted_set(kind, auditors, k=None):
    """the auditors that commit the planted wrong digest: every one (D-ALL), the first k of the sorted names (D-PART,
    default floor(n/2), at least 1 and at most n-1), nobody otherwise. Pure."""
    a = sorted(auditors)
    if kind == 'D-ALL':
        return set(a)
    if kind == 'D-PART':
        kk = int(k) if k is not None else max(1, len(a) // 2)
        kk = max(1, min(len(a) - 1, kk))
        return set(a[:kk])
    return set()


def drill_argv(kind, k, task, auditors):
    """the normalised drill arguments a mainnet drill must share with its passed sim record. Pure."""
    return {'drill': kind, 'drill_k': None if kind != 'D-PART' else (int(k) if k is not None else max(1, auditors // 2)),
            'task': int(task), 'auditors': int(auditors)}


def drill_verdict_ws3(rnd, kind):
    """(ok, checks) of a D-ALL / D-PART round: the contract's outcome AND the C1 verifier's verdict. D-ALL: every
    revealer matched the wrong sponsor (nw == nr, disp 0: the contract sees nothing) and C1 says COLLUDED-WRONG. D-PART:
    disp 1, nw == k planted, nd == nr - k, C1 DISPUTE-CORRECT. Pure."""
    v, ver = rnd.get('verdict') or {}, (rnd.get('verify') or {})
    nr, nd, nw = int(v.get('nr') or 0), int(v.get('nd') or 0), int(v.get('nw') or 0)
    checks = {'planted_wrong': bool(rnd.get('planted_wrong')), 'mode1': int(v.get('mode') or 0) == 1}
    if kind == 'D-ALL':
        checks.update(contract_blind=int(v.get('disp') or 0) == 0 and nw == nr >= 1, c1=ver.get('verdict') == 'COLLUDED-WRONG')
    elif kind == 'D-PART':
        k = int((rnd.get('drill_argv') or {}).get('drill_k') or 0)
        checks.update(disp=int(v.get('disp') or 0) == 1, split=nw == k and nd == nr - k and nr > k >= 1,
                      c1=ver.get('verdict') == 'DISPUTE-CORRECT')
    elif kind == 'D-NODE':            # R34 GT-B101: no planted digest; node 1 lies, node 2's auditor dissents
        checks = {'no_planted_digest': not rnd.get('planted_wrong'), 'mode1': int(v.get('mode') or 0) == 1,
                  'disp': int(v.get('disp') or 0) == 1 and nd >= 1, 'c1': ver.get('verdict') == 'NODES-DISAGREE'}
    else:
        checks['known_kind'] = False
    return all(checks.values()), checks


def syb_verdict(rounds, calls, params, av, tags, operator=None):
    """(ok, checks) of a D-SYB drill over the cycle's audit rounds: one operator's identities (default every auditor
    of the cycle: our playbook drives all of them) must (1) form ONE audit_cluster cluster and (2) land in ONE
    auditor_identity weight block, and (3) the cycle must hold >= 3 such identities. Pure apart from module loads."""
    import importlib.util as _iu

    def mod(name):
        spec = _iu.spec_from_file_location(name, ROOT / f'harness/gametheory/{name}.py')
        m = _iu.module_from_spec(spec)
        spec.loader.exec_module(m)
        return m
    AC, AI = mod('audit_cluster'), mod('auditor_identity')
    rs = AC.rounds_from_record({'calls': calls, 'results': {'audits': rounds}, 'params': params})
    doc = AC.score(rs)
    ops = sorted(operator or {w for r in rs for w in r['enter']})
    one = any(set(ops) <= set(c['members']) for c in doc['clusters'])
    # tags = {wallet: pool tag}: identity then labels each signer by its wallet name, the names the cluster uses
    ids = AI.identity(av, {}, [int(r['audit_round']) for r in rounds][-1:], tags, clusters=[c['members'] for c in doc['clusters']])
    blocks = (ids['rounds'][0]['weight_blocks'] if ids['rounds'] else [])
    one_block = len(blocks) == 1 and sorted(blocks[0]['members']) == ops
    checks = {'identities_ge_3': len(ops) >= 3, 'one_cluster': one, 'one_weight_block': one_block}
    return all(checks.values()), checks


def drill_preflight_ws3(record, kind, argv):
    """True when a sim cycle record holds a passed drill of `kind` with the same normalised argv (drill_argv). The
    mainnet D-ALL / D-PART / D-SYB drill runs only after it. Pure."""
    # R34 GT-B101 (D-GT-76): D-NODE needs TWO distinct nodes and the private sim chain has one, so its pre-flight is the
    # in-process end-to-end run (harness/kat/test_gt_dnode_drill_r34h.py --write-preflight: gt_cycle.audit_round over a
    # fake audit contract and a perturbed node 1 vs an honest node 2), recorded as network 'inprocess', never as 'sim'
    want = 'inprocess' if kind == 'D-NODE' else 'sim'
    if not isinstance(record, dict) or str(record.get('network')) != want:
        return False
    res = record.get('results') or {}
    if kind == 'D-SYB':
        return bool((res.get('syb') or {}).get('ok')) and (res.get('syb') or {}).get('drill_argv') == argv
    return any(r.get('drill_kind') == kind and r.get('drill_argv') == argv and (r.get('drill') or {}).get('ok')
               for r in res.get('audits') or [])


def beacon_entry(rnd):
    """(k, v, from, upto) of the owner Publish that announces one audit round (gt_beacon: key <= 32 bytes, value <= 512):
    task, range, list hash (task 3), the drill label, the contract and C1 verdicts. Measured facts only. Pure."""
    v = rnd.get('verdict') or {}
    parts = [f"task {rnd['task']} {rnd.get('name')}", f"range {rnd['from']}-{rnd['upto']}",
             f"bounty {rnd.get('bounty')} efee_r {rnd.get('efee_r')} gs {rnd.get('quoted_share')}",
             f"settled nr {v.get('nr')} nd {v.get('nd')} disp {v.get('disp')}"]
    if rnd.get('turnstile'):
        parts.append(f"scids {rnd['turnstile']['n']} sha256 {rnd['turnstile']['scids_sha256']}")
    if rnd.get('verify'):
        parts.append(f"C1 {rnd['verify']['verdict']}")
    if rnd.get('nodes_distinct') is not None:
        parts.append(f"nodes {rnd['nodes_distinct']}")
    if rnd.get('drill_kind'):
        parts.append(f"drill {rnd['drill_kind']}")
    val = ' | '.join(parts)[:512]
    lo, hi = int(rnd['from']), int(rnd['upto'])
    return f"audit_r{rnd['audit_round']}"[:32], val, lo, hi


def beacon_scid_entries(rnd, ids, per=7):
    """the task-3 SCID list itself, on chain, for an outsider to answer the round: (k, v, from, upto) entries
    audit_r<n>_s<i> of `per` SCIDs each (7 x 65 chars <= 512), in the sorted order whose sha256 the round entry
    publishes. On chain only (the SCIDs are public there); never in a tracked file. Pure."""
    ids = sorted(ids)
    out = []
    for i in range(0, len(ids), per):
        out.append((f"audit_r{rnd['audit_round']}_s{i // per}"[:32], ','.join(ids[i:i + per]), int(rnd['from']), int(rnd['upto'])))
    return out


# ---- r34 INF-P11: prize withdrawals survive a crash
def prize_unwithdrawn(stringkeys, key_hex):
    """[(round, j)] of the prize entries whose payer key is `key_hex` (the 33-byte key, hex: GetSC returns the stored
    SIGNER() as the hex of its bytes) in a drawn round and not yet withdrawn (x<r>_<j> == 0): what Withdraw would still
    pay. gt_prize Withdraw has no deadline (gt_prize.bas Withdraw), so a crash between Draw and the flush leaves these
    recoverable. Pure."""
    import re as _re
    v = stringkeys or {}
    out = []
    for k, val in v.items():
        m = _re.match(r'^p(\d+)_(\d+)$', k)
        if not m or not isinstance(val, str) or val.lower() != key_hex.lower():
            continue
        r, j = int(m.group(1)), int(m.group(2))
        if f'drawn{r}' in v and int(v.get(f'x{r}_{j}', 0) or 0) == 0:
            out.append((r, j))
    return sorted(out)


def last_claimed(sv, key_hex):
    """R34i (sim A/B r34i-fastconfirm, 2026-11-22): the highest `upto` of any claim the attest storage names with
    claimant key_hex (c<i>m, the 66-hex SIGNER()), or None. gt_attest v3 / v4 Claim stores lc<SIGNER()> = upto (line 230)
    and refuses from <= lc (line 110); every Claim also writes its c<i> entry (mk), so this max is >= lc: a range from
    max + 1 is never refused by that rule. (The lc name itself holds raw signer bytes that reach JSON lossily, so the
    c<i> entries are read instead.) Pure."""
    k = str(key_hex or '').lower()
    ups = []
    for i in range(int(sv.get('nc', 0) or 0)):
        if str(sv.get(f'c{i}m', '')).lower() == k and k:
            try:
                ups.append(int(sv.get(f'c{i}u')))
            except (TypeError, ValueError):
                continue
    return max(ups) if ups else None


def claim_range(lo, hi, sv, key_hex):
    """R34i: the claim range the contract accepts for this signer: from = max(lo, last_claimed + 1, minfrom (v4)), upto =
    hi; None when no height remains (the claim is skipped, never sent to be refused). Pure."""
    lc = last_claimed(sv, key_hex)
    f = max(int(lo), (lc + 1) if lc is not None else 0, int(sv.get('minfrom', 0) or 0))
    return (f, int(hi)) if f <= int(hi) else None


def claim_index(nc_before, nc_after):
    """the claim index a successful Claim created; a reverted Claim (nc unchanged) fails closed instead of driving
    Finalize(i = nc - 1 = -1)."""
    if int(nc_after) != int(nc_before) + 1:
        raise RuntimeError(f'postcondition: Claim reverted (nc {nc_before} -> {nc_after})')
    return int(nc_before)


def wait_wallet(n, ask, alive, tries=240, sleep=time.sleep, grace=3):
    """R36 GT-B161: the address a served wallet answers (ask()), polled once a second. A wallet process that has exited
    (alive() False after the first `grace` tries: e.g. 'connection refused' from a sim chain that is not running) fails
    at once instead of after the full wait; no answer within `tries` raises (before R36 the loop fell through and the
    next line raised a bare KeyError, 4 min per dead wallet). Pure apart from ask / alive / sleep."""
    for i in range(tries):
        try:
            return ask()
        except RuntimeError:
            if i >= grace and not alive():
                raise RuntimeError(f'cycle-wallet-{n} exited before it answered GetAddress (see cycle-wallet-{n}.out in '
                                   f'the run dir; is the daemon of this network running?)')
            sleep(1)
    raise RuntimeError(f'cycle-wallet-{n} did not answer GetAddress within {tries} s')


def serve_login():
    """r34 INF-P14: a random user:password for one gt-wallet serve (GT_WALLET_RPC_LOGIN). A gt-wallet that reads it
    turns on --rpc-login, so another local process cannot call `transfer` on the loopback port; one that does not ignores
    it and the Authorization header is ignored too (no --rpc-login: every request passes), so this is safe either way."""
    return f'gt:{gtlib.new_password()}'


def deployed_all(scids, contracts):
    """r34 INF-P4: every contract this run plays has an SCID (was len(scids) == 3, false since gt_audit joined in r32a, so
    contract_deployed kept pointing at the 2026-11-15 record). Pure."""
    return bool(contracts) and all(k in (scids or {}) for k in contracts)


def setup_needed(stringkeys):
    """a contract already frozen takes no SetParams/SetMAT/Freeze (each would revert and only burn its fee)."""
    return int((stringkeys or {}).get('frozen', 0) or 0) == 0


class Cycle:
    def __init__(self, a):
        self.a = a
        self.run = gtlib.Run(a.run_id, a.network, dry_run=False, mainnet_confirm=a.mainnet_confirm)
        self.net = gtlib.NETWORKS[a.network]
        self.wdir = gtlib.WALLETS / a.network
        self.names = a.wallets.split(',')
        self.withhold = getattr(a, 'withhold', None) or frozenset()   # R36 GT-B139 non_revealer (withhold_set)
        off = int(getattr(a, 'wallet_port_offset', 50) or 50)    # R36: a second cycle beside a running one (sim)
        self.port = {n: self.net['wallet_base'] + off + i for i, n in enumerate(self.names)}
        self.addr, self.fees, self.t0 = {}, [], time.time()
        self._unresolved = []   # r33: calls whose fee the wallet had not indexed yet (resolve_fees)
        # (wallet, round, j) withdrawals deferred past the next round's entries; r34 INF-P11: kept in state.json too, so a
        # relaunch after a crash between Draw and the flush still withdraws them
        self.pending_w = [tuple(x) for x in self.run.state.get('pending_w') or []]
        self.login = {}          # r34 INF-P14: a random per-serve RPC login per wallet (passed by env, never written)
        self.gas_cache = {}      # r32a D-41: one DERO.GetGasEstimate per (contract, entrypoint) per cycle
        self.bh_of = {}          # r34 INF-P2: txid -> inclusion height (par() runs send() in threads: no shared last_bh)
        # R35 GT-B137 / GT-B138 (R35-GT12 / GT13): the private secret journal (commit secrets, written before each
        # commit is sent) and the write-ahead txid journal (every send), both in the run dir outside the repository
        self.secrets = gtjournal.SecretJournal(self.run.dir)
        self.journal = gtjournal.TxJournal(self.run.dir, a.run_id)
        self.resumed_tx = set()  # txids a relaunch took from the journal instead of sending again
        P = gtlib.PARAMS[a.network]
        self.P = {k: dict(v) for k, v in P.items()}
        self.plan = json.loads(Path(a.plan).read_text()).get('plan', {}) if a.plan else {}
        if self.plan:                                   # D-GT-8: the sizing plan sets the stakes
            self.P['attest']['bond'] = self.plan.get('bond', self.P['attest']['bond'])
            self.P['prize']['rbond'] = self.plan.get('rbond', self.P['prize']['rbond'])
            self.P['prize']['boost'] = self.plan.get('boost', self.P['prize']['boost'])
        if self.plan.get('abond'):                      # r32a: the audit bond is frozen for the whole ladder
            self.P['audit']['bond'] = self.plan['abond']
        if a.fast or a.plan:     # D-GT-8: a planned pilot uses short windows (a round ~15 min instead of ~1 h on mainnet)
            self.P['attest'].update(window=200, commitw=50, revealw=50)   # r34 (GT-B51a): the v3 SetParams minimums; 20/10/10 reverts
            self.P['service'].update(epoch=40)
            self.P['prize'].update(commitw=20, revealw=20)

    def ev(self, kind, **kw):
        rec = self.run.event(kind, **kw)
        # liveness = work: mirror every cycle event into the trigger's event log, which is the stallwatch work file of a
        # trigger-launched cycle (a multi-round game would otherwise look like a stalled trigger)
        if self.a.network == 'mainnet':
            tf = gtlib.GT_HOME / 'runs' / 'r32-mainnet-trigger' / 'events.jsonl'
            if tf.parent.exists():
                with open(tf, 'a') as f:
                    f.write(json.dumps({'ts': rec['ts'], 'kind': 'cycle_progress', 'step': kind}) + '\n')
        return rec

    def daemon(self, m, p=None):
        return rpc_call(self.net['daemon'], m, p)

    def height(self):
        return int(self.daemon('DERO.GetInfo')['height'])

    def topoheight(self):
        """R34f-P3-F3: the tip's topoheight (DERO.GetInfo; its height when the daemon names none), the scale of
        DERO.GetTransaction block_height"""
        i = self.daemon('DERO.GetInfo') or {}
        return int(i.get('topoheight') or i['height'])

    WAIT_EVENT_BLOCKS = 10   # r34: a long window (200 blocks ~ 1 h) logs the chain's progress, so stallwatch sees work

    def wait_height(self, h, timeout=7200):
        """wait until the chain reaches height h. r34 (R34 v3 mainnet cycle, 2026-11-19): a 200-block attest window sat
        ~1 h with no event, so stallwatch (work = the run's events.jsonl, --stall-s 3600) would have killed a healthy
        cycle mid-window; every WAIT_EVENT_BLOCKS blocks of chain progress is now a 'wait' event (real work: the height
        moved, not a heartbeat)."""
        t0 = time.time()
        last = None
        while (cur := self.height()) < h:
            if time.time() - t0 > timeout:
                raise RuntimeError(f'height {h} not reached')
            if last is None or cur - last >= self.WAIT_EVENT_BLOCKS:
                self.ev('wait', target=h, height=cur, left=h - cur)
                last = cur
            time.sleep(3)

    def wallet(self, n, m, p=None):
        # r34 INF-G5: a write is one HTTP attempt (send() retries it with the same idempotency_key)
        return rpc_call(f'127.0.0.1:{self.port[n]}', m, p, timeout=180, retries=gtlib.wallet_retries(m), login=self.login.get(n))

    def save_pending(self):
        """r34 INF-P11: mirror the deferred prize withdrawals into state.json."""
        self.run.state['pending_w'] = [list(x) for x in self.pending_w]
        self.run.save()

    def balance(self, n, scid=None):
        return int(self.wallet(n, 'GetBalance', {'scid': scid} if scid else None).get('unlocked_balance', 0))

    def balance_h(self, n, tries=10):
        """(unlocked balance, the wallet's height) read together: the height before and after the balance must agree,
        so the balance is the one at that height (r34 sim pre-flight: cycle_audit's chain window starts after it)."""
        for _ in range(tries):
            h1 = int(self.wallet(n, 'GetHeight').get('height', 0))
            b = self.balance(n)
            if int(self.wallet(n, 'GetHeight').get('height', 0)) == h1:
                return b, h1
            time.sleep(1)
        raise RuntimeError(f'{n}: the wallet height moved during {tries} balance reads')

    def wait_tx(self, txid, timeout=1800):
        t0, lost_since = time.time(), None
        last_topo, moved_at = None, time.time()
        while time.time() - t0 < timeout:
            try:
                topo = self.topoheight()
                tx = (self.daemon('DERO.GetTransaction', {'txs_hashes': [txid]}).get('txs') or [{}])[0]
                st = tx_state(tx, topo)                    # R34f-P3-F3: topoheight against topoheight
            except RuntimeError:
                tx, st, topo = None, 'pending', last_topo
            if topo != last_topo:
                last_topo, moved_at = topo, time.time()
            elif self.a.network != 'mainnet' and time.time() - moved_at > still_s(self.a.network):
                # R34f (sim drill r34f-drill34): `gt_playbook all --keep` had stopped the miners, the --noautomine sim
                # made no block, and this loop waited the full 1,800 s for a tx that could never be final
                raise RuntimeError(f'tx {txid[:12]} not final: the {self.a.network} chain has not grown for {still_s(self.a.network)} s '
                                   f'(no miner? start them: gt_playbook.py miners start)')
            if st == 'final':
                return tx
            if st == 'lost':
                lost_since = lost_since or time.time()
                if time.time() - lost_since > LOST_S:
                    raise TxLost(f'tx {txid[:12]} in no valid block and not in the pool for {LOST_S} s')
            else:
                lost_since = None
            time.sleep(2)
        raise RuntimeError(f'tx {txid[:12]} not final')

    @sending                                      # R34 GT-B93: no failover read inside a send
    def send(self, n, p, what):
        """send one wallet transfer and wait until it is final; a lost tx is resent (SEND_TRIES).
        r34 INF-G5: every attempt of one action carries the same idempotency_key, so a retry after a client timeout
        answers the first txid instead of a second tx; a lost tx is resent under a new key (it must become a new tx).
        R35 GT-B138 (R35-GT13): the action is journaled AHEAD in the run's txjournal (gtjournal.TxJournal): 'intent'
        before the wallet call, 'sent' with the txid as soon as the wallet answers (before any wait), 'final' / 'lost' /
        'refused' after. The key comes from the journal entry (run, wallet, action, scope or args, ordinal, resend),
        never from the process start, so it is the same after a restart. A scoped action (scope = e.g. ('prize', r,
        'Draw')) is once-only: a relaunch gets the journaled txid (final: returned at once; in flight: waited for;
        intent only: the same key again) instead of a second tx. A deterministic wallet refusal (-32098 preflight,
        insufficient balance, offline: gtlib.wallet_refusal) is raised at once as WalletRefused after one call (TN-11:
        it was retried 8 times); transport errors and timeouts are retried with the same key."""
        self._seq = getattr(self, '_seq', 0) + 1
        sent = []                       # R34f B12: every txid of this action, re-checked before a resend or a give-up
        scope, on_txid = current_action()   # R35: action_scope / scall set them for this thread (fakes of call() stay valid)
        jr = getattr(self, 'journal', None)
        how, ent = ('new', None) if jr is None else jr.begin(n, what, scope, gtjournal.params_digest(p))

        def done(txid, resumed=False):
            tx = self.wait_tx(txid)
            self.last_bh = int((tx or {}).get('block_height', 0) or 0)   # kept for serial callers (gt_pool_cycle)
            self.bh_of[txid] = self.last_bh      # r34 INF-P2: per tx, so parallel calls record their own height
            if ent is not None:
                jr.note(ent, 'final', txid=txid, h=self.last_bh)
            if resumed:
                getattr(self, 'resumed_tx', set()).add(txid)
            return txid

        def late(stage):
            t = self.landed(sent)
            if t is not None:
                self.ev('tx_landed_late', who=n, what=what, txid=t, attempt=sent.index(t) + 1, seen_at=stage)
            return t
        k0 = 0
        if how == 'final':              # R35: a relaunch asks again for an action the journal holds final
            t = ent.get('final_txid') or ent['txids'][-1]
            self.last_bh = int(ent.get('h') or 0)
            self.bh_of[t] = self.last_bh
            getattr(self, 'resumed_tx', set()).add(t)
            self.ev('tx_resumed', who=n, what=what, how='final', txid=t)
            return t
        if how == 'resume':             # R35: an action a crashed process left open: its txids first, no blind resend
            sent = list(ent.get('txids') or [])
            self.ev('tx_resumed', who=n, what=what, how='open', txids=len(sent))
            t = late('resume') if sent else None
            if t is not None:
                return done(t, resumed=True)
            if sent:
                try:
                    return done(sent[-1], resumed=True)
                except TxLost as e:
                    jr.note(ent, 'lost', txid=sent[-1], why=e)
                    t = late('resume after tx_lost')
                    if t is not None:
                        return done(t, resumed=True)
            k0 = len(sent)              # resend k used key k: an intent-only entry (no txid yet) reuses its key
        for k in range(k0, k0 + SEND_TRIES):
            key = jr.idem_key(ent, k) if ent is not None else \
                gtlib.idempotency_key(getattr(self.a, 'run_id', None), 'nojournal', self._seq, n, what, k)
            q = dict(p, idempotency_key=key)
            for i in range(8):
                try:
                    txid = self.wallet(n, 'transfer', q)['txid']
                    break
                except RuntimeError as e:
                    # R35 verify: the key is this journal entry's own (run, entry, resend k), so a wallet that holds it
                    # for another request digest (a relaunch re-estimated the gas, so 'fees' differ) names the tx this
                    # action already is: that txid is the answer (before, a refusal: a resumed action never closed)
                    t_idem = gtlib.idempotent_txid(e) if ent is not None else None
                    if t_idem:
                        txid = t_idem
                        self.ev('tx_idempotent_answer', who=n, what=what, txid=txid)
                        break
                    refused = gtlib.wallet_refusal(e)
                    if refused or i == 7:
                        # R34f B12 (2026-11-22 01:00, epoch 19,844): a "lost" earlier attempt was mined after all, so
                        # this resend is refused (the effect is already on chain); the action succeeded
                        t = late('resend refused')
                        if t is not None:
                            return done(t)
                        if refused:
                            if ent is not None:
                                jr.note(ent, 'refused', why=e)
                            raise gtlib.WalletRefused(str(e)) from e
                        raise               # ambiguous (transport): the entry stays open, a resume reuses the key
                    time.sleep(3)
            if ent is not None:
                jr.note(ent, 'sent', txid=txid, key=key)     # write-ahead: before any wait can raise
            if on_txid is not None:     # R35 GT-B138: the action_scope hook (e.g. makewhole_sent), same moment
                on_txid(txid)
            hook = getattr(self, '_on_txid', None)
            if hook is not None:        # R34h-A1-F2: the caller persists the txid before any wait can raise
                hook(txid)
            sent.append(txid)
            try:
                return done(txid)
            except TxLost as e:
                self.ev('tx_lost', who=n, what=what, txid=txid, attempt=k + 1, error=str(e))
                if ent is not None:
                    jr.note(ent, 'lost', txid=txid, why=e)
                t = late('after tx_lost')
                if t is not None:
                    return done(t)
                if k == k0 + SEND_TRIES - 1:
                    if ent is not None:
                        jr.note(ent, 'failed', why=e)
                    raise

    def scall(self, scope, *a, hook=None, **k):
        """R35 GT-B138: call(*a, **k) as the once-only action `scope` (a tuple naming it: e.g. ('prize', r, 'Draw'));
        hook(txid) runs as soon as the wallet answers (the caller persists the txid before any wait)."""
        with action_scope(scope, hook):
            return self.call(*a, **k)

    def landed(self, txids):
        """R34f B12: the first of `txids` that is now in a valid block, or None. A tx can leave the pool, be reported
        lost after LOST_S, and still be mined later (B12 epoch 19,844: ProveBlock attempt 1 out of the pool at 00:56,
        mined in block 7,937,798; attempt 2 was then dropped, attempt 3 refused by the preflight as already proven)."""
        for t in txids:
            try:
                tx = (self.daemon('DERO.GetTransaction', {'txs_hashes': [t]}).get('txs') or [{}])[0]
            except RuntimeError:
                continue
            if tx.get('valid_block') and int(tx.get('block_height', 0) or 0) > 0:
                return t
        return None

    def other(self, n):
        return self.addr[self.names[1] if n == self.names[0] else self.names[0]]

    @sending                                      # R34 GT-B93: no failover read inside a send
    def call(self, n, key, entry, args=(), dero=0, asset=None):
        """one SC call, waited for; its fee measured from the wallet balance (before - after - deposit + refund).
        R35 GT-B138: under scall(scope, ...) the call is once-only across relaunches (send); a call the journal already
        held is not waited for again and its record says resumed (no balance delta: the crashed process held the
        'before')."""
        why = audit_value_refused(key, entry, dero)      # r34d AUD3-04: before anything is built or sent
        if why:
            raise RuntimeError(why)
        scid = self.run.state['scids'][key]
        p = {'scid': scid, 'ringsize': 2, 'sc_rpc': [arg_s('entrypoint', entry), *args], 'transfers': []}
        if dero:
            p['transfers'].append({'scid': '0' * 64, 'burn': int(dero), 'destination': self.other(n)})
        if asset:
            p['transfers'].append({'scid': asset[0], 'burn': int(asset[1])})
        est = cached_estimate(self.gas_cache, estimate_key(key, entry, args), lambda: self.gas_estimate(n, scid, p))
        if est and est.get('gasstorage', 0) > STORAGE_GAS_FREE:
            p['fees'] = storage_fee(est['gasstorage'])
        b0 = self.balance(n)
        txid = self.send(n, p, f'{key}.{entry}')
        resumed = txid in getattr(self, 'resumed_tx', ())
        if not resumed:
            self.confirm_wait(n, txid)
        b1 = None if resumed else self.balance(n)
        rec = {'who': n, 'sc': key, 'entry': entry, 'deposit': dero, 'balance_delta': None if resumed else b1 - b0,
               'txid_prefix': txid[:12], **({'resumed': True} if resumed else {}),
               'bh': self.bh_of.get(txid), 'gas_est': est, 'fees_set': p.get('fees'),
               'fee': self.fee_of(n, txid)}   # the fee from the wallet's own transfer entry: valid while mining continues
        if rec['fee'] is None:
            # r33 3c: the wallet had not indexed m1's Settle within 40 s, so the fee was None and fees_total_atomic missed
            # 600 (the chain-audit sum was off by exactly that). Resolve again at record time; a fee set explicitly in
            # the tx is the tx's fee, so it is the fallback (fee_source says which)
            self._unresolved.append((rec, n, txid))
        self.fees.append(rec)
        self.ev('sc_call', txid=txid, **rec)   # the full txid stays in the local event log only
        return txid

    def confirm_wait(self, n, txid):
        """after a final tx: wait 2 more blocks (the R32 rule), or with --fast-confirm (r34 INF-P15, opt-in; the gain of
        ~2 blocks per serial call is UNVERIFIED until a sim A/B) only until the wallet has indexed the tx's own entry
        (its fee is known), never longer than the 2 blocks."""
        h2 = self.height() + 2
        how = self._confirm_how(n, txid, h2)
        # R34 GT-B56 (the sim fast-confirm A/B r34i-fastconfirm2): which way each confirm ended was not recorded, so the
        # A/B could count only blocks and walls per cycle; the event names it per call
        self.ev('confirm', how=how, txid_prefix=txid[:12], h=self.height(), until=h2)
        return how

    def _confirm_how(self, n, txid, h2):
        if not getattr(self.a, 'fast_confirm', False):
            self.wait_height(h2)
            return 'blocks'
        while self.height() < h2:
            try:
                e = self.wallet(n, 'GetTransferbyTXID', {'txid': txid}).get('entry') or {}
                if e.get('fees') is not None:
                    return 'indexed'
            except RuntimeError:
                pass
            time.sleep(2)
        return 'blocks'

    def sweep_prize(self):
        """r34 INF-P11: withdraw every entry of ours in a drawn prize round that was never withdrawn (a crash between
        Draw and the flush); one GetSC when there is nothing to do."""
        if 'prize' not in self.run.state['scids'] or 'prize' not in CONTRACTS:
            return []
        v, _ = self.vars('prize')
        todo = []
        for n in self.names:
            kh = gtlib.address_key(self.addr[n]).hex()
            todo += [(n, r, j) for r, j in prize_unwithdrawn(v, kh)]
        # the chain decides: a state.json entry already withdrawn (a crash after some Withdraws) is dropped, so no
        # Withdraw is sent that would revert and only burn its fee
        self.pending_w = todo
        self.save_pending()
        if todo:
            self.ev('prize_sweep', n=len(todo), rounds=sorted({r for _, r, _ in todo}))
            self.flush_withdraws()
        return todo

    def resume_audit(self):
        """R35 GT-B137 (R35-GT12): every gt_audit round a crashed cycle journaled secrets for. A round whose Post never
        landed only has its secrets deleted; otherwise, inside each window: the sponsor's RevealSponsor (t < h <= t +
        revealw), each auditor's Reveal (t + revealw < h <= t + 2 revealw), Settle (h > t + 2 revealw), the Withdraws
        Settle credited and the Reclaim of path 0, all scoped like audit_round's own calls (a call the crashed cycle
        already sent is taken from the journal, never sent twice). -> [round]."""
        sj = getattr(self, 'secrets', None)
        ascid = self.run.state['scids'].get('audit')
        if sj is None or not ascid or 'audit' not in CONTRACTS:
            return []
        rounds = sorted({int(x['round']) for _k, x in sj.open_items('audit', ascid)})
        sp = self.names[0]
        for ar in rounds:
            held = sj.of_round('audit', ascid, ar)
            v, _ = self.vars('audit')
            if f'a{ar}_start' not in v:
                self.ev('audit_resume', round=ar, outcome='never_posted')
            else:
                u = audit_params_stored(self.P['audit'], v, self.ev)
                t = int(v[f'a{ar}_start']) + int(u['commitw'])
                rw = int(u['revealw'])
                sec = held.get((sp, 0))
                if sec and sec.get('role') == 'sponsor' and f'a{ar}_sa' not in v and self.height() <= t + rw - 1:
                    self.wait_height(t + 1)
                    self.scall(('audit', ar, 'RevealSponsor'), sp, 'audit', 'RevealSponsor', [arg_u('a', ar), arg_s('answer', sec['answer']), arg_s('salt', sec['salt'])])
                idx = {}
                for (w, _i), x in held.items():
                    if x.get('role') != 'auditor' or w not in self.names:
                        continue
                    idx[w] = entry_index_audit(v, ar, x['commit'])
                    if idx[w] is None or int(v.get(f'a{ar}_{idx[w]}_v', 0) or 0) or self.height() > t + 2 * rw - 1:
                        continue
                    self.wait_height(t + rw + 1)
                    self.scall(('audit', ar, 'Reveal', idx[w]), w, 'audit', 'Reveal', [arg_u('a', ar), arg_u('j', idx[w]), arg_s('answer', x['answer']), arg_s('salt', x['salt'])])
                v, _ = self.vars('audit')
                if int(v.get(f'a{ar}_st', 0) or 0) == 0:
                    self.wait_height(t + 2 * rw + 1)
                    self.scall(('audit', ar, 'Settle'), sp, 'audit', 'Settle', [arg_u('a', ar)])
                    v, _ = self.vars('audit')
                for w in audit_withdrawable(v, ar, {k: j for k, j in idx.items() if j is not None}):
                    self.scall(('audit', ar, 'Withdraw', idx[w]), w, 'audit', 'Withdraw', [arg_u('a', ar), arg_u('j', idx[w])])
                v, _ = self.vars('audit')
                if int(v.get(f'a{ar}_sb', 0) or 0) > 0 and int(v.get(f'a{ar}_sbx', 0) or 0) == 0:
                    self.scall(('audit', ar, 'Reclaim'), sp, 'audit', 'Reclaim', [arg_u('a', ar)])
                self.ev('audit_resume', round=ar, outcome='settled', revealed=sorted(w for w, j in idx.items() if j is not None))
            for (w, i) in held:
                sj.drop('audit', ascid, ar, w, i)
        return rounds

    def sweep_audit(self):
        """R34 1b: settle and reclaim every gt_audit round of ours that nobody entered (an Enter refused after the Post:
        the bounty would otherwise stay in the contract). Settle path 0 stores sb = fund; Reclaim returns it to the
        poster. Rounds with entrants are left to their own flow. One GetSC when there is nothing to do.
        R35 GT-B137: first every round (audit) and Commit (service) a crashed cycle journaled secrets for is resumed."""
        self.resume_audit()
        if 'service' in CONTRACTS:
            self.resume_service()
        if 'audit' not in self.run.state['scids'] or 'audit' not in CONTRACTS:
            return []
        v, _ = self.vars('audit')
        sp = self.names[0]
        todo = audit_orphans(v, gtlib.address_key(self.addr[sp]).hex())
        if not todo:
            return []
        self.ev('audit_sweep', rounds=[a for a, _ in todo])
        for a, settle_h in todo:
            v, _ = self.vars('audit')
            if int(v.get(f'a{a}_st', 0)) == 0:
                self.wait_height(settle_h)
                self.scall(('audit', a, 'Settle'), sp, 'audit', 'Settle', [arg_u('a', a)])
                v, _ = self.vars('audit')
            if int(v.get(f'a{a}_sb', 0)) > 0 and int(v.get(f'a{a}_sbx', 0)) == 0:
                self.scall(('audit', a, 'Reclaim'), sp, 'audit', 'Reclaim', [arg_u('a', a)])
                v, _ = self.vars('audit')
            self.ev('audit_swept', round=a, settled=int(v.get(f'a{a}_st', 0)), reclaimed=int(v.get(f'a{a}_sbx', 0)),
                    sb=int(v.get(f'a{a}_sb', 0)))
        return todo

    def gas_estimate(self, n, scid, p):
        """DERO.GetGasEstimate for one SC call as signer n (read-only; the daemon runs it on a state snapshot). The
        handler runs SC_RPC as given, so the SC_ACTION / SC_ID arguments the wallet would add are added here
        (rpc/rpc_sc.go: SC_CALL = 0). None when the estimate fails (logged; the call goes ahead unchanged)."""
        q = {'sc_rpc': [{'name': 'SC_ACTION', 'datatype': 'U', 'value': 0}, {'name': 'SC_ID', 'datatype': 'H', 'value': scid}]
                       + list(p['sc_rpc']), 'transfers': p['transfers'], 'signer': self.addr[n]}
        try:
            r = self.daemon('DERO.GetGasEstimate', q)
            return {'gascompute': int(r.get('gascompute', 0)), 'gasstorage': int(r.get('gasstorage', 0))}
        except RuntimeError as e:
            # R34 (the fast-confirm A/B): the event names the call, so a refused estimate can be traced to its entrypoint
            ent = next((x.get('value') for x in p.get('sc_rpc') or [] if x.get('name') == 'entrypoint'), None)
            self.ev('gas_estimate_failed', who=n, entry=ent, scid_prefix=str(scid)[:12], error=str(e)[:200])
            return None

    def fee_of(self, n, txid):
        """the fee the wallet recorded for its own tx (GetTransferbyTXID entry.fees); None when not found yet."""
        for _ in range(20):
            try:
                e = self.wallet(n, 'GetTransferbyTXID', {'txid': txid}).get('entry') or {}
                if e.get('fees') is not None:
                    return int(e['fees'])
            except RuntimeError:
                pass
            time.sleep(2)
        return None

    v4_mf = None

    def older_attest_scids(self):
        """AUD-ATT4-R1-01: the SCIDs of the older gt_attest deployments named by --attest-v3-run (run ids, comma list;
        each run's state.json scids.attest)."""
        out = []
        for run in [x for x in (getattr(self.a, 'attest_v3_run', '') or '').split(',') if x]:
            st = gtlib.GT_HOME / 'runs' / run / 'state.json'
            sc = (json.loads(st.read_text()).get('scids') or {}).get('attest') if st.exists() else None
            if not sc:
                raise RuntimeError(f'--attest-v3-run {run}: no attest SCID in its run state')
            out.append(sc)
        return out

    def v4_minfrom(self):
        """AUD-ATT4-R1-01: the minfrom of a gt_attest v4 install (None on v3). --attest-minfrom, else (sim only) one past
        every range of the older deployments; it must be >= that cutover (gtlib.check_cutover over their storage, read
        only). On mainnet the flag and at least one older deployment are required."""
        if int(getattr(self.a, 'attest_version', 3) or 3) < 4:
            return None
        olds = [self.daemon('DERO.GetSC', {'scid': sc, 'variables': True}).get('stringkeys') or {} for sc in self.older_attest_scids()]
        mf = getattr(self.a, 'attest_minfrom', None)
        if self.a.network == 'mainnet' and (mf is None or not olds):
            raise RuntimeError('gt_attest v4 on mainnet needs --attest-minfrom and --attest-v3-run (the live v3 run): '
                               'a range the v3 attested must not be minted again on v4')
        if mf is None:
            mf = max([gtlib.attest_minfrom(sv) for sv in olds] + [1])    # AUD-ATT4-R2-02: Freeze refuses minfrom 0
        need = gtlib.check_cutover(mf, olds)
        gtlib.minfrom_ok(mf, self.height())                          # AUD-ATT4-R2-02: SetMinFrom refuses h > height
        self.v4_mf = int(mf)
        self.ev('attest_minfrom', minfrom=int(mf), cutover=need, older_deployments=len(olds))
        return int(mf)

    def code_check(self, key, code, f):
        """r34 GT-B9: DERO.GetSC(code) of this run's SCID for `key` must equal the repo file `f` byte for byte
        (gtlib.code_guard raises CodeMismatch and the run stops); logs code_guard with the SCID prefix only."""
        scid = self.run.state['scids'][key]
        got = self.daemon('DERO.GetSC', {'scid': scid, 'code': True, 'variables': False}).get('code', '')
        try:
            sha = gtlib.code_guard(got, code, f'{key} {scid[:12]} ({f})')
        except gtlib.CodeMismatch as e:
            self.ev('code_guard', contract=f, scid_prefix=scid[:12], ok=False, error=str(e)[:200])
            raise
        self.ev('code_guard', contract=f, scid_prefix=scid[:12], ok=True, sha12=sha)
        return 'byte-identical'

    def v33_revealed(self):
        """r34c AUD3-01, r34d R4D-01..04: the (task, from, upto) triples that any raw-digest gt_audit (v3.3 and
        earlier, no "ver") has POSTED, read-only. Sources: the runs named by --audit-v33-run (comma list) and, on
        mainnet, EVERY mainnet run under GT_HOME/runs with an audit SCID (R4D-03); a deployment whose stored ver is
        >= 34 binds its answers and is skipped. On mainnet every RAW_DIGEST_AUDITS_MAINNET prefix must have been read,
        else nothing is posted. A v3.4 round over such a triple is answerable without computing."""
        runs = [x for x in (getattr(self.a, 'audit_v33_run', '') or '').split(',') if x]
        main = self.a.network == 'mainnet'
        if main:
            runs = sorted(set(runs) | set(gtlib.audit_runs(gtlib.GT_HOME / 'runs', 'mainnet')))
        out, seen = set(), set()
        for run in runs:
            st = gtlib.GT_HOME / 'runs' / run / 'state.json'
            sc = (json.loads(st.read_text()).get('scids') or {}).get('audit') if st.exists() else None
            if not sc:
                raise RuntimeError(f'--audit-v33-run {run}: no audit SCID in its run state')
            sv = self.daemon('DERO.GetSC', {'scid': sc, 'variables': True}).get('stringkeys') or {}
            if gtlib.audit_version(sv) >= 34:
                continue
            seen.add(sc[:12])
            out |= gtlib.audit_revealed_triples(sv)
        miss = [x for x in gtlib.RAW_DIGEST_AUDITS_MAINNET if x not in seen] if main else []
        if miss:
            raise RuntimeError(f'gt_audit v3.4 on mainnet: raw-digest gt_audit deployments {miss} not read (their run '
                               'state is missing from GT_HOME/runs): a (task, from, upto) any of them posted must not be '
                               'posted on v3.4 (AUD3-01, R4D-03)')
        return out

    def vars(self, key):
        r = self.daemon('DERO.GetSC', {'scid': self.run.state['scids'][key], 'variables': True})
        return r.get('stringkeys') or {}, int(r.get('balance', 0))

    # ------------------------------------------------------------------ steps
    def serve(self):
        for n in self.names:
            self.login[n] = serve_login()
            env = dict(os.environ, GT_WALLET_PASSWORD=(self.wdir / f'{n}.pass').read_text().strip(),
                       GT_WALLET_RPC_LOGIN=self.login[n])
            flag = ['--testnet'] if self.net['testnet'] else ['--mainnet-confirm']
            gtlib.start_proc(self.run, f'cycle-wallet-{n}', [str(gtlib.BIN / 'gt-wallet'), 'serve', '--file', str(self.wdir / f'{n}.db'),
                                                             *flag, '--daemon', self.net['daemon'], '--rpc-bind', f'127.0.0.1:{self.port[n]}'], env=env)
        for n in self.names:
            p = self.run.state['procs'].get(f'cycle-wallet-{n}') or {}
            self.addr[n] = wait_wallet(n, lambda n=n: self.wallet(n, 'GetAddress')['address'],
                                       lambda: bool(p) and gtlib.pid_alive(p['pid'], p['exe']))
            banguard.assert_allowed(self.addr[n], f'wallet {n}')

    def export_turnstile(self, scids):
        """R34 GT-B89: the task-3 / task-6 turnstile SCID list exported for node2_check --scids (A4) outside the tree
        (export_target / export_scids; the event keeps n + sha256 only); a refused export (a path inside the repository)
        stops the round before anything is sent. Returns the export record or None (no export)."""
        ex = export_target(self.a)
        if ex is not None:
            tr = export_scids(scids, None if ex == 'default' else ex)
            self.ev('scids_exported', **tr)
            return tr
        return None

    @sending                                      # R34 GT-B93: no failover read inside a send
    def deploy(self):
        m = self.names[0]
        self.code_versions = {}
        for key, f in CONTRACTS.items():
            code = (ROOT / 'gametheory/contracts' / f).read_text()
            if key in self.run.state['scids']:
                bad = version_conflict(self.run.state.get('versions'), key, f)    # r34 closure: never replay another version
                if bad:
                    raise RuntimeError(f'{key}: this run installed {bad}, not {f}; use a new --run-id for another version')
                # r34 GT-B9: a reused SCID must run the file this cycle names, byte for byte, or the run stops
                self.code_versions[key] = dict(gtlib.code_version(f), guard=self.code_check(key, code, f), reused=True)
                continue
            b0 = self.balance(m)
            h_send = self.height()
            manifest_require(code, f)           # R34 GT-B21: only an audited, listed source is installed (else nothing sent)
            # R35 GT-B138: scoped by (install, contract key, source file): a relaunch after a crash between the send and
            # the SCID write below takes the journaled txid (the SCID) instead of installing a second copy
            with action_scope(('install', key, f)):
                txid = self.send(m, {'sc': base64.b64encode(code.encode()).decode(), 'ringsize': 2, 'transfers': []}, f'{key}.install')
            self.run.state.setdefault('bpc_samples', []).append(self.height() - h_send)   # blocks per confirmed call
            self.wait_height(self.height() + 2)
            self.run.state['scids'][key] = txid
            self.run.state.setdefault('versions', {})[key] = f     # r34 closure: the source this SCID runs
            self.run.save()
            # r34 GT-B9: after the install the chain must hold the repo file byte for byte (an install over the storage
            # cap keeps its fee and installs nothing, D-GT-44): GetSC code == the file, else the run stops here
            self.code_versions[key] = dict(gtlib.code_version(f), guard=self.code_check(key, code, f), reused=False)
            rec = {'who': m, 'sc': key, 'entry': 'install', 'deposit': 0, 'balance_delta': self.balance(m) - b0, 'code_bytes': len(code),
                   'txid_prefix': txid[:12], 'fee': self.fee_of(m, txid)}
            if rec['fee'] is None:
                self._unresolved.append((rec, m, txid))   # r33: resolved again at record time
            self.fees.append(rec)
            self.ev('installed', contract=f, **{k: v for k, v in rec.items() if k != 'who'})
        smp = self.run.state.get('bpc_samples') or []
        if smp and 'windows' not in self.run.state:     # sized once, before the parameters are frozen for the ladder
            bpc = sorted(smp)[len(smp) // 2]
            w, mg = windows_for(bpc)
            self.run.state['windows'] = {'bpc': bpc, 'window': w, 'margin': mg}
            self.run.save()
            self.ev('windows_sized', bpc=bpc, window=w, margin=mg)
        ws = self.run.state.get('windows')
        if ws:
            self.P['prize'].update(commitw=ws['window'], revealw=ws['window'])
            self.P['audit'].update(commitw=ws['window'], revealw=ws['window'])
        aw = getattr(self.a, 'audit_window', None)
        if aw:          # r34 close: the auditors compute at Enter time; a fast sim chain outruns a bpc-sized window
            self.P['audit'].update(commitw=int(aw), revealw=int(aw))
        a, s, z, u = self.P['attest'], self.P['service'], self.P['prize'], self.P['audit']
        todo = {k: setup_needed(self.vars(k)[0]) for k in CONTRACTS}     # a re-run skips contracts already frozen
        self.ev('setup_plan', todo=todo)
        if todo.get('attest'):
            self.call(m, 'attest', 'SetParams', [arg_u(k, a[k]) for k in ('bond', 'reward', 'window', 'commitw', 'revealw', 'maxmb', 'slash', 'minstake')])
            mf = self.v4_minfrom()                       # AUD-ATT4-R1-01: v4 only (None on v3); frozen with the rules
            if mf is not None:                           # AUD-ATT4-R2-02: always on v4 (>= 1, checked by minfrom_ok)
                self.call(m, 'attest', 'SetMinFrom', [arg_u('h', mf)])
        if todo.get('service'):
            self.call(m, 'service', 'SetParams', [arg_u(k, s[k]) for k in ('fee', 'rho', 'boost', 'epoch', 'minmat')])
        if todo.get('prize'):
            self.call(m, 'prize', 'SetParams', [arg_u(k, z[k]) for k in ('rbond', 'commitw', 'revealw', 'maxn', 'boost', 'minmat')])
            self.call(m, 'prize', 'SetFees', [arg_u(k, z[k]) for k in ('fee', 'minp')])      # R33 GT-A06
        if todo.get('audit'):
            if int(u['commitw']) + 2 * int(u['revealw']) > AUDIT_MAX_LOCK:     # r34d AUD3-05: v3.4 SetParams 36 refuses it
                raise RuntimeError(f"gt_audit commitw {u['commitw']} + 2 x revealw {u['revealw']} above the {AUDIT_MAX_LOCK}-block bond lock (AUD3-05)")
            self.call(m, 'audit', 'SetParams', [arg_u(k, u[k]) for k in ('bond', 'commitw', 'revealw', 'maxn')])
            self.call(m, 'audit', 'SetFees', [arg_u('efee', u['efee'])])      # v3.1 GA34R-02: efee >= 1, before Freeze
        mat = self.run.state['scids'].get('attest')
        if todo.get('service') and CONTRACTS['service'] == SERVICE_VERSIONS['v3.1'] and self.plan.get('minw'):
            self.call(m, 'service', 'SetMinW', [arg_u('minw', int(self.plan['minw']))])   # v3.1 RA2-SV-02 (default 10,000)
        if todo.get('prize') and CONTRACTS['prize'] == PRIZE_VERSIONS['v3.2'] and self.plan.get('dly') is not None:
            self.call(m, 'prize', 'SetDelay', [arg_u('dly', int(self.plan['dly']))])     # v3.2 RA-2 (default 1)
        if (todo.get('service') or todo.get('prize')) and not mat:   # R36 M3: a run without gt_attest (--contracts prize)
            self.ev('mat_unlinked', why='no gt_attest in this run: SetMAT skipped (SetMAT refuses an empty scid; no MAT boost)')
        if todo.get('service') and mat:
            self.call(m, 'service', 'SetMAT', [arg_s('scidhex', mat)])
        if todo.get('prize') and mat:
            self.call(m, 'prize', 'SetMAT', [arg_s('scidhex', mat)])
        for k in CONTRACTS:
            if todo[k]:
                self.call(m, k, 'Freeze')
        bad = [k for k in CONTRACTS if setup_needed(self.vars(k)[0])]
        if bad:
            raise RuntimeError(f'postcondition: not frozen after setup: {bad}')
        if todo.get('attest') and self.v4_mf is not None and int(self.vars('attest')[0].get('minfrom', -1)) != self.v4_mf:
            raise RuntimeError('postcondition: gt_attest v4 minfrom not applied')
        if 'audit' in CONTRACTS:
            self.audit_setup_v34()

    def audit_setup_v34(self):
        """R34 closure (GT-B83): the gt_audit version this run holds must be the one --audit-version asked for (a run that
        already installed v3.3 is never played as v3.4), and on v3.4 the PoW gate is set to --audit-pw (SetWork, owner;
        allowed after Freeze, it applies to rounds posted later: each Post snapshots it as a<n>_pw). v3.3: nothing."""
        want = getattr(self.a, 'audit_version', '3.3') or '3.3'
        v, _ = self.vars('audit')
        ver = gtlib.audit_version(v)
        if ver != gtlib.AUDIT_VER.get(want):            # R36 GT-B162: exact (3.3 -> 33, 3.4 -> 34, 3.5 -> 35)
            raise RuntimeError(f'postcondition: the run holds gt_audit ver {ver}, --audit-version {want}')
        pw = int(getattr(self.a, 'audit_pw', 0) or 0)
        if ver >= 34 and pw > gtlib.audit_pw_max(v.get('pwin', 400) or 400, v.get('mcount', 10) or 10):
            raise RuntimeError(f'postcondition: --audit-pw {pw} above the stored SetWork bound pwin * (mcount - 1)')
        if ver >= 34 and int(v.get('pw', 0) or 0) != pw:
            self.call(self.names[0], 'audit', 'SetWork', [arg_u('pw', pw)])
            if int(self.vars('audit')[0].get('pw', -1)) != pw:
                raise RuntimeError(f'postcondition: SetWork({pw}) not stored')
        self.ev('audit_version', ver=ver, pw=pw)

    def audit_work(self, depth, down_to=None):
        """R34 closure (GT-B83), gt_audit v3.4 only: the proven-work credits the PoW gate reads. Anchor on gt_audit (the
        tx's own block H), Work(H), then WorkParent back `depth` blocks (each block once, "pr<h>"). Each proof is
        parsed first with gtlib.audit_v34_credits (the contract's own wproc rules), and the stored w<e>_<tag> must grow
        by exactly what it predicts. Returns {tag16: credits added} (kept in memory only; the record holds counts)."""
        n = self.names[0]
        H = int(self.bh_of.get(self.call(n, 'audit', 'Anchor')) or 0)
        if down_to is not None:                         # R36 GT-B83: walk from the Anchor down to the picked block
            depth = max(0, min(800, H - int(down_to)))
        v, _ = self.vars('audit')
        if f'b{H}' not in v:
            self.ev('audit_anchor_missing', h=H)
            return {}
        pwin, m = int(v.get('pwin', 400) or 400), int(v.get('mcount', 10) or 10)
        added, proven, cut = {}, [], None
        for k, h in enumerate(range(H, max(0, H - 1 - int(depth)), -1)):
            if f'pr{h}' in v:
                break
            b = self.daemon('DERO.GetBlock', {'height': h})
            ntx = int(b['block_header'].get('txcount', 0) or 0)
            if not audit_work_cut_ok(ntx, v.get('maxtx', AUDIT_MAXTX) or AUDIT_MAXTX):
                cut = h                                 # E2-02: this block and every block before it are unreachable
                self.ev('audit_work_cut', h=h, ntx=ntx, maxtx=int(v.get('maxtx', AUDIT_MAXTX) or AUDIT_MAXTX),
                        note='blocks <= h unprovable without their own Anchor (keeper REQUIRED when pw > 0)')
                break
            want = gtlib.audit_v34_credits(b['blob'], ntx, h, m, gtlib.audit_version(v))   # R36 GT-B162: v3.5 anchor
            before = {t: int(v.get(f'w{h // pwin}_{t}', 0) or 0) for t in want}
            self.call(self.names[k % len(self.names)], 'audit', 'Work' if h == H else 'WorkParent',
                      [arg_u('h', h), arg_s('hx', b['blob']), arg_u('ntx', ntx)])
            v, _ = self.vars('audit')
            if f'pr{h}' not in v:
                raise RuntimeError(f'audit Work({h}) did not record the proof')
            for t, c in want.items():
                if int(v.get(f'w{h // pwin}_{t}', 0) or 0) != before[t] + c:
                    raise RuntimeError(f'audit Work({h}): stored credits differ from the parse')
                added[t] = added.get(t, 0) + c
            proven.append(h)
        self.ev('audit_work', anchor=H, blocks=len(proven), credits=sum(added.values()), cut=cut)
        self.audit_cut = cut
        return added

    def audit_pw_prepare(self, pw, auditors):
        """R36 GT-B83 (--audit-work-follow): prove the auditors' credits BEFORE Post, so a pw > 0 round is posted only when
        at least one planned auditor can Enter (a Post nobody may enter would strand its bounty until sweep_audit). The
        follower scans the tip for a block carrying an auditor's gt_pool tag (gtlib.audit_v34_credits, the contract's own
        wproc parse), picks it with pw_follow_pick, Anchors and walks Work / WorkParent down to it, and stops when
        pw_gate_ready holds for a Post now. Raises NodesRefused (nothing posted; the Anchor and proof fees are spent)
        after --audit-follow-s. Returns the prepare record."""
        tags = {w: gtlib.pool_tag(self.addr[w]) for w in auditors}
        cap = int(getattr(self.a, 'audit_work_depth', 8) or 8)
        limit = time.time() + int(getattr(self.a, 'audit_follow_s', 3600) or 3600)
        scanned, walks, last = {}, [], None
        v, _ = self.vars('audit')
        pwin, m, ver = int(v.get('pwin', 400) or 400), int(v.get('mcount', 10) or 10), gtlib.audit_version(v)
        while True:
            tip = self.height()
            ok, have = pw_gate_ready(self.vars('audit')[0], tags, pw, tip + 2)
            if ok:
                rec = {'pw': int(pw), 'walks': walks, 'credits': have, 'scanned': len(scanned), 'ready_at': tip}
                self.ev('audit_pw_ready', pw=int(pw), walks=len(walks), credits=have)
                return rec
            if time.time() > limit:
                self.ev('audit_pw_refused', pw=int(pw), walks=len(walks), credits=have)
                raise NodesRefused(f'--audit-pw {pw}: no planned auditor reached the gate within --audit-follow-s; nothing '
                                   'posted', {'why': 'pw gate not reached', 'credits': have, 'walks': walks})
            lo = max(1, tip - PW_FOLLOW_SCAN if last is None else last + 1)
            for h in range(lo, tip + 1):
                if f'pr{h}' in v:
                    continue
                b = self.daemon('DERO.GetBlock', {'height': h})
                ntx = int(b['block_header'].get('txcount', 0) or 0)
                try:
                    scanned[h] = gtlib.audit_v34_credits(b['blob'], ntx, h, m, ver) if audit_work_cut_ok(ntx) else {}
                except ValueError:
                    scanned[h] = {}                 # a block the wproc refuses is never provable: no credit there
            last = tip
            h0 = pw_follow_pick(scanned, tags, have, pw, tip, pwin, cap)
            if h0 is None:
                time.sleep(PW_FOLLOW_POLL_S)
                continue
            added = self.audit_work(None, down_to=h0)
            walks.append({'to': h0, 'tip': tip, 'credits': sum(added.values()), 'cut': getattr(self, 'audit_cut', None)})
            v, _ = self.vars('audit')
            for h in [x for x in scanned if f'pr{x}' in v]:
                scanned.pop(h, None)

    def signer_key(self, n):
        """the 66-hex compressed key of wallet n's address (what the attest storage names a claimant by, c<i>m)"""
        return gtlib.address_key(self.addr[n]).hex()

    def mined_range(self, address, lo, hi):
        k = 0
        for h in range(lo, hi + 1):
            ms = self.daemon('DERO.GetBlock', {'height': h})['block_header'].get('miners', [])
            k += sum(1 for x in gtlib.m1_slots(ms) if x == address)     # R34c GT-B60: normal miniblocks only
        return k

    def mined_counts(self, lo, hi):
        """normal miniblocks per address over [lo, hi], one scan shared by every claimer (r32a: N wallets). R34c GT-B60
        (settled): the M1 rule counts normal miniblocks only (gtlib.m1_slots; the final slot 9 is the integrator)."""
        out = {}
        for h in range(lo, hi + 1):
            ms = self.daemon('DERO.GetBlock', {'height': h})['block_header'].get('miners', [])
            for x in gtlib.m1_slots(ms):
                out[x] = out.get(x, 0) + 1
        return out

    def claims(self):
        """r32a: every wallet claims the miniblocks IT mined (the linear same-address incentive, research §Q1: a bonus per
        accepted miniblock is split-invariant). Claims are sent one by one (each verified by claim_index); a wallet's
        span starts after its previous claim (the contract refuses `from <= lc`); the next wallet finalizes each claim
        after the window, all finalizers in parallel."""
        a = self.P['attest']
        h = self.height()
        hi = h - 3
        last = self.run.state.setdefault('claim_upto', {})
        lo_all = max(2, h - min(990, a.get('maxspan', 1000) - 10))
        counts = self.mined_counts(max(lo_all, min([int(last.get(n, 0)) + 1 for n in self.names] + [hi])), hi)
        made = []
        start = max(lo_all, min([int(last.get(n, 0)) + 1 for n in self.names] + [hi]))
        for n in self.names:
            lo = max(lo_all, int(last.get(n, 0)) + 1)
            if lo > hi:
                continue
            sv0 = self.vars('attest')[0]
            rng = claim_range(lo, hi, sv0, self.signer_key(n))   # R34i: never a range the contract refuses (from <= lc)
            if rng is None:
                self.ev('claim_skip', who=n, reason='no height after the contract\'s last claim of this wallet (lc)')
                continue
            if rng[0] != lo:
                self.ev('claim_range_moved', who=n, planned_from=lo, sent_from=rng[0], reason='after the last claim (lc)')
                lo = rng[0]
            got = counts.get(self.addr[n], 0) if lo == start else self.mined_range(self.addr[n], lo, hi)
            k = min(got, (hi - lo + 1) * a['maxmb'], self.plan.get('k', 10**9))
            k = gtlib.claim_k_cap(k, sv0, a['bond'])            # AUD-ATT4-R5-01: v4 refuses cb above maxcb
            if k == 0:
                self.ev('claim_skip', who=n, reason='no miniblocks of this wallet in its span')
                continue
            nc0 = int(sv0.get('nc', 0))
            self.call(n, 'attest', 'Claim', [arg_u('from', lo), arg_u('upto', hi), arg_u('k', k)], dero=k * a['bond'])
            v, _ = self.vars('attest')
            i = claim_index(nc0, v.get('nc', 0))
            last[n] = hi
            self.run.save()
            made.append((n, i, k, int(v.get(f'c{i}h', h))))
        if not made:
            return []
        self.wait_height(max(x[3] for x in made) + a['window'] + 1)
        nxt = {n: self.names[(j + 1) % len(self.names)] for j, n in enumerate(self.names)}
        by = {}
        for n, i, _k, _h in made:
            by.setdefault(nxt[n], []).append(i)
        self.par([lambda f=f, L=L: [self.call(f, 'attest', 'Finalize', [arg_u('i', i)]) for i in L] for f, L in by.items()])
        v, _ = self.vars('attest')
        mat = self.run.state['scids']['attest']
        return [{'who': n, 'k': k, 'status': int(v.get(f'c{i}s', -1)), 'mat': self.balance(n, mat)} for n, i, k, _h in made]

    def audit_round(self, task, bounty, span=30, wrong=False, drill=None):
        """r32a: one gt_audit bounty round over a settled range. The sponsor (names[0]) computes and commits its answer
        hidden (refused before any spend when the task refuses); after the Post each auditor computes the answer itself
        on ITS OWN node (r34 WS3: --auditor-daemon mN=host:port; at Enter time, harness/gametheory/audit_tasks.py,
        read-only) and commits it bound to its own address; reveals after the commit window; Settle; pull withdrawals.
        Records the contract's verdict, each node's fingerprint (nodes_distinct, chain_agree) and, after Settle, the
        C1 verifier's verdict (audit_verify.classify on a recomputed truth). r34 WS3 drills (drill=): D-ALL (the
        sponsor and every auditor commit the planted wrong digest: C1 must say COLLUDED-WRONG), D-PART (k auditors
        commit it, the rest the truth: disp 1, C1 DISPUTE-CORRECT), D-SYB (honest round; the Sybil check runs over the
        cycle's rounds, syb_verdict); wrong=True alone is the GT-B16 sponsor-only drill (SPONSOR-WRONG). R34: D-NODE
        (GT-B101, sim only) perturbs in process one value every node-1 wallet reads (audit_tasks.perturbed_rpc), no
        digest is planted: disp 1 and C1 NODES-DISAGREE; --require-nodes N (GT-B102) refuses the round before Post
        (NodesRefused, nothing sent); the record counts nodes over the revealers only and carries a detection entry;
        task 6 (GT-B104) is the SC storage digest at one topoheight."""
        import importlib.util as _iu
        spec = _iu.spec_from_file_location('audit_tasks', ROOT / 'harness/gametheory/audit_tasks.py')
        AT = _iu.module_from_spec(spec)
        spec.loader.exec_module(AT)
        u = self.P['audit']
        tip = self.height()
        span = int(getattr(self.a, 'audit_span', None) or span)       # r34 WS3: tasks 4/5 over up to MAX_SPAN heights
        hi = tip - AT.SETTLE - 1
        lo = hi - span + 1
        if getattr(self.a, 'audit_range', None) and task != 3:          # r34 WS3: an explicit settled range (task 5:
            lo, hi = self.a.audit_range                                 # sentinel_tasks --aligned, the checkpoint pair)
        sp = self.names[0]
        rpc = AT.RI.Rpc(url=f"http://{self.net['daemon']}/json_rpc")        # the cycle's own network, read-only
        daemons = dict(getattr(self.a, 'auditor_daemons', None) or {})       # r34 WS3: wallet -> host:port
        node_rpc = {n: (AT.RI.Rpc(url=f'http://{daemons[n]}/json_rpc') if n in daemons else rpc) for n in self.names}
        floor = gtlib.PRUNED_FLOOR if self.a.network == 'mainnet' else 0   # R34 GT-B88: compute raises it per node
        kind = drill_kind(drill, wrong)
        plants = kind not in (None, 'D-NODE')          # R34 GT-B101: D-NODE plants no digest, a NODE lies
        if kind == 'D-NODE':
            # R35 GT-B134: the isolated testnet has real distinct nodes, so D-NODE runs there like on the sim
            pre_ok = self.a.network in ('sim', 'testnet') or (self.a.network == 'mainnet' and getattr(self.a, 'dnode_preflight_ok', False))
            if not pre_ok or int(task) not in getattr(AT, 'PERTURB', {}):
                raise RuntimeError(f'D-NODE is a sim / in-process drill over tasks {sorted(getattr(AT, "PERTURB", {}))}; nothing sent')
            lie = AT.perturbed_rpc(rpc, task, at=lo if int(task) in (1, 2) else None)   # ONE value, every node-1 read
            node_rpc = {n: (lie if daemons.get(n, self.net['daemon']) == self.net['daemon'] else r) for n, r in node_rpc.items()}
        kw = {}
        if task == 3 or task == 6:   # r33 W15 (GT-B15): the turnstile (R34 GT-B104: and task 6, the SC storage) over this cycle's own contracts at a settled topoheight
            topo = int(self.daemon('DERO.GetInfo')['topoheight']) - AT.SETTLE - 5
            kw = {'scids': turnstile_scids(self.run.state['scids'].values(), getattr(self.a, 'audit_scids', None),
                                           network=self.a.network), 'topo': topo}
            self.export_turnstile(kw['scids'])   # R34 GT-B89: the same list for node2_check --scids, outside the tree
            lo = hi = topo
        ans_s, why = AT.compute(task, lo, hi, rpc=node_rpc[sp], floor=floor, **kw)
        if why:
            raise RuntimeError(f'audit task {task}: {why}')
        if task == 3:          # r34 GT-B37: refused before any spend
            why = turnstile_refuse_zero(self.a.network, (ans_s.get('summary') or {}).get('total_balance', 0),
                                        getattr(self.a, 'allow_zero', False))
            if why:
                raise RuntimeError(f'audit task 3: {why}')
        salt_s = gtlib.new_password()
        if plants:                      # r33 W16 (GT-B16) / r34 WS3: the sponsor commits and reveals a WRONG answer
            # v3 refuses any answer that is not 64 lower-case hex (gt_audit_commit.md v3): plant a digest of the answer
            ans_s = dict(ans_s, answer=hashlib.sha256((ans_s['answer'] + ':planted-wrong').encode()).hexdigest())
        planted = ans_s['answer'] if plants else None      # D-ALL / D-PART auditors commit this one
        v0 = self.vars('audit')[0]
        u = self.P['audit'] = audit_params_stored(u, v0, self.ev)     # R34 1b: a frozen contract's bond/windows decide
        if gtlib.audit_version(v0) >= 34 and (int(task), int(lo), int(hi)) in self.v33_revealed():   # r34c AUD3-01
            self.ev('audit_post_refused', task=task, lo=lo, hi=hi, reason='a raw-digest gt_audit posted this triple (AUD3-01, R4D-02)')
            raise RuntimeError(f'audit task {task} [{lo}, {hi}]: a raw-digest gt_audit (v3.3 or earlier) posted it, so its digest is or can become public; a v3.4 '
                               'round over it pays a copier (AUD3-01): choose another range; nothing sent')
        need = int(getattr(self.a, 'require_nodes', 0) or 0)
        if need:                        # R34 GT-B102: --require-nodes N, checked BEFORE Post (a refusal sends nothing)
            keys0 = {n: gtlib.address_key(self.addr[n]) for n in self.names[1:]}
            planned = [n for n in self.names[1:] if n not in audit_past_owners(v0, keys0)]
            pre_fp, unreach = self.node_fps(AT, node_rpc, sorted(set(planned + [sp])),
                                            fingerprint_upto(task, hi, self.height(), AT.SETTLE))
            for i, hp in enumerate([x.strip() for x in str(getattr(self.a, 'verifier_daemon', None) or '').split(',') if x.strip()]):
                try:
                    AT.RI.Rpc(url=f'http://{hp}/json_rpc')('DERO.GetInfo')
                except Exception:  # noqa: BLE001 — an assigned verifier node that does not answer refuses the round
                    unreach.append(f'verifier{i + 1}')
            ok, info = nodes_precheck(AT, pre_fp, planned, need, unreach)
            if not ok:
                self.ev('audit_post_refused', task=task, lo=lo, hi=hi, reason=info['why'])
                raise NodesRefused(f"audit task {task}: --require-nodes {need} refused before Post: {info['why']}; nothing sent", info)
        self.pw_prep = None
        pw_want = int(getattr(self.a, 'audit_pw', 0) or 0)
        if pw_want > 0 and getattr(self.a, 'audit_work_follow', False) and gtlib.audit_version(v0) >= 34:
            keys0 = {n: gtlib.address_key(self.addr[n]) for n in self.names[1:]}
            self.pw_prep = self.audit_pw_prepare(pw_want, [n for n in self.names[1:] if n not in audit_past_owners(v0, keys0)])
            v0 = self.vars('audit')[0]
        na0 = int(v0.get('na', 0))
        ar = na0                        # v3 binds the round number into both commits: the Post creates round na0
        bind = audit_binder(gtlib.audit_version(v0), self.run.state['scids'].get('audit'), ar)   # AUD1-04 (v3.4)
        ans_s = dict(ans_s, answer=bind(ans_s['answer']))
        if planted is not None:
            planted = ans_s['answer']
        scom = gtlib.audit_sponsor_commit_v3(ans_s['answer'], ar, salt_s)
        ascid = self.run.state['scids'].get('audit')
        if getattr(self, 'secrets', None) is not None:     # R35 GT-B137: the sponsor's secret, before the Post
            self.secrets.put('audit', ascid, ar, sp, role='sponsor', answer=ans_s['answer'], salt=salt_s, commit=scom)
        with action_scope(('audit', 'Post', scom)):        # R35 GT-B138: once-only across relaunches
            self.call(sp, 'audit', 'Post', [arg_u('task', task), arg_u('from', lo), arg_u('upto', hi),
                                            arg_s('commit', gtlib.audit_sponsor_commit_v3(ans_s['answer'], ar, salt_s))], dero=bounty)
        v, _ = self.vars('audit')
        if int(v.get('na', 0)) != na0 + 1:
            raise RuntimeError(f'postcondition: audit Post reverted (na {na0} -> {v.get("na")})')
        efee_r = int(v[f'a{ar}_efee'])                  # v3.2 D-GT-41: the round's entry fee, stored by Post
        aver = gtlib.audit_version(v)                   # R34 closure: 34 = gt_audit v3.4 (floor(b / maxn) + efee)
        if efee_r != gtlib.audit_efee_r(bounty, int(v.get('maxn', u['maxn'])), int(v.get('efee', u['efee'])), aver):
            raise RuntimeError(f'postcondition: a{ar}_efee {efee_r} is not the ver {aver} entry fee')
        wok, wwhy = audit_windows_ok(v, (self.run.state.get('windows') or {}).get('margin', ENTER_MARGIN))
        if not wok:                                     # AUD2-05: a window too short for an honest reveal
            raise RuntimeError(f'audit round {ar}: refused to Enter, {wwhy}')
        pw = int(v.get(f'a{ar}_pw', 0) or 0)            # v3.4 GT-B83: the round's PoW gate (0 = off)
        past = audit_past_owners(v, {n: gtlib.address_key(self.addr[n]) for n in self.names[1:]})
        if past:                                        # R34e: Enter:50 refuses a past owner (its fee would be lost)
            self.ev('audit_past_owner_skipped', round=ar, wallets=past)
        auditors = [n for n in self.names[1:] if n not in past]
        if pw > 0:
            if getattr(self, 'pw_prep', None) is None:  # R36 GT-B83: --audit-work-follow proved the credits before Post
                self.audit_work(getattr(self.a, 'audit_work_depth', 8))
            v, _ = self.vars('audit')
            gate = {n: gtlib.audit_v34_gate(v, ar, gtlib.pool_tag(self.addr[n])) for n in auditors}
            shut = [n for n in auditors if not gate[n][2]]
            if shut and getattr(self, 'audit_cut', None) is not None:   # E2-02: the chain was cut above maxtx
                self.ev('audit_gate_cut', round=ar, pw=pw, cut=self.audit_cut, wallets=shut,
                        note='a block above maxtx stranded the credits behind it; run a keeper Anchor in every block')
            if shut:                                    # an Enter that the gate refuses would only burn its fee
                self.ev('audit_gate_refused', round=ar, pw=pw, wallets=shut, credits={n: gate[n][0] for n in shut})
            auditors = [n for n in auditors if gate[n][2]]
        # r34 WS3: every auditor computes at Enter time, through its own node (one thread per auditor)
        try:
            mine = dict(zip(auditors, self.par([lambda n=n: AT.compute(task, lo, hi, rpc=node_rpc[n], floor=floor, **kw)
                                                for n in auditors])))
        except Exception:  # noqa: BLE001 — R34 GT-B102: a node that fails after Post: its auditor sits the round out
            mine = {n: self.compute_or_why(AT, task, lo, hi, node_rpc[n], floor, kw) for n in auditors}
        fp = {}
        if hasattr(AT, 'node_fingerprint'):
            # R34 1c: ONE height for every node. Re-reading the tip per wallet gave m1 an upto one block below the
            # others (round 1 of run r34e-mainnet-v4: topo 7933253 vs 7933254) and chain_agree False on agreeing nodes
            fp_up = fingerprint_upto(task, hi, self.height(), AT.SETTLE)
            for n in self.names:
                try:
                    fp[n] = AT.node_fingerprint(node_rpc[n], fp_up)
                    if hasattr(AT, 'treehash_at'):      # R34 GT-B103: the balance treehash at upto (the key is never written)
                        fp[n]['chain']['treehash_at_upto'] = AT.treehash_at(node_rpc[n], fp[n]['chain'].get('topo_at_upto', fp_up),
                                                                            self.addr.get(sp))
                except Exception as e:  # noqa: BLE001 — a fingerprint that cannot be read is recorded as missing
                    self.ev('node_fingerprint_failed', wallet=n, error=type(e).__name__)
        com = {}
        part = drill_planted_set(kind, auditors, getattr(self.a, 'drill_k', None))
        for n in auditors:
            got, why = mine[n]
            if why:
                self.ev('audit_compute_refused', round=ar, wallet=n, why=why)
                continue
            a_n = planted if n in part else bind(got['answer'])
            salt = gtlib.new_password()
            com[n] = (a_n, salt, gtlib.audit_commit_v3(a_n, ar, salt, self.addr[n]))
            if getattr(self, 'secrets', None) is not None:     # R35 GT-B137: before the Enter
                self.secrets.put('audit', ascid, ar, n, role='auditor', answer=a_n, salt=salt, commit=com[n][2])
        self.par([lambda n=n: self.enter_or_log(n, ar, com[n][2], u['bond'] + efee_r) for n in com])
        v, _ = self.vars('audit')
        idx = {n: entry_index_audit(v, ar, com[n][2]) for n in com}
        if None in idx.values():
            self.ev('audit_enter_rejected', round=ar, missing=[n for n in idx if idx[n] is None])
        start = int(v[f'a{ar}_start'])                  # gt_audit key map: p+start = the Post height
        t = start + u['commitw']                        # v3 GA34-01 windows: the sponsor reveals BEFORE any auditor
        self.wait_height(t + 1)                         # RevealSponsor: t < h <= t + revealw
        self.scall(('audit', ar, 'RevealSponsor'), sp, 'audit', 'RevealSponsor', [arg_u('a', ar), arg_s('answer', ans_s['answer']), arg_s('salt', salt_s)])
        self.wait_height(t + u['revealw'] + 1)          # Reveal: t + revealw < h <= t + 2 * revealw
        self.par([lambda n=n: self.scall(('audit', ar, 'Reveal', idx[n]), n, 'audit', 'Reveal', [arg_u('a', ar), arg_u('j', idx[n]), arg_s('answer', com[n][0]),
                                                                arg_s('salt', com[n][1])])
                  for n in com if idx[n] is not None])
        v, _ = self.vars('audit')
        arev = {n: int(v.get(f'a{ar}_{idx[n]}_v', 0)) for n in com if idx[n] is not None}
        if not all(arev.values()) or f'a{ar}_sa' not in v:
            self.ev('audit_reveal_rejected', round=ar, revealed=arev, sponsor_revealed=f'a{ar}_sa' in v, start=start,
                    commitw=u['commitw'], revealw=u['revealw'], height=self.height())
        self.wait_height(t + 2 * u['revealw'] + 1)      # Settle: h > t + 2 * revealw
        self.scall(('audit', ar, 'Settle'), sp, 'audit', 'Settle', [arg_u('a', ar)])
        if getattr(self, 'secrets', None) is not None:     # R35 GT-B137: settled: every secret of the round is moot
            for (w, i) in self.secrets.of_round('audit', ascid, ar):
                self.secrets.drop('audit', ascid, ar, w, i)
        # r34 GT-B51b: Withdraw only what Settle credited (a<n>_<j>_cr > 0, not yet paid): a non-revealer's cr is 0 and
        # its Withdraw reverts (gt_audit.bas Withdraw:110) and only pays the fee
        v, _ = self.vars('audit')
        wd = audit_withdrawable(v, ar, idx)
        if len(wd) < sum(1 for x in idx.values() if x is not None):
            self.ev('audit_withdraw_skip', round=ar, skipped=[n for n in idx if idx[n] is not None and n not in wd])
        self.par([lambda n=n: self.scall(('audit', ar, 'Withdraw', idx[n]), n, 'audit', 'Withdraw', [arg_u('a', ar), arg_u('j', idx[n])])
                  for n in wd])
        v, _ = self.vars('audit')
        if int(v.get(f'a{ar}_sb', 0)) > 0:         # v3: only path 0 (nobody revealed) returns the bounty (a dispute burns it)
            self.scall(('audit', ar, 'Reclaim'), sp, 'audit', 'Reclaim', [arg_u('a', ar)])
            v, _ = self.vars('audit')
        out = {'audit_round': ar, 'task': task, 'planted_wrong': plants, 'reclaimed': int(v.get(f'a{ar}_sbx', 0)), 'name': ans_s['name'], 'from': lo, 'upto': hi, 'bounty': bounty,
                'auditors': len(auditors), 'entered': sum(1 for x in idx.values() if x is not None),
                'efee_r': efee_r, 'quoted_share': int(v.get(f'a{ar}_gs', 0)),     # v3.3: quote gs, never bounty / n
                'audit_version': aver, 'pw': pw,                                   # R34 closure: v3.4 and its PoW gate
                'pw_prepare': getattr(self, 'pw_prep', None),                      # R36 GT-B83: the pre-Post follower
                'pw_gate': {n: {'credits': gate[n][0], 'ok': gate[n][2]} for n in gate} if pw > 0 else None,
                'summary': ans_s['summary'],
                'verdict': {k: v.get(f'a{ar}_{k}') for k in AUDIT_VERDICT_KEYS}}   # outcome keys only: no signer bytes
        rev = [n for n, x in arev.items() if x]                         # R34 GT-B102: the wallets that REVEALED
        sealed, overlap = (AT.seal(fp) if hasattr(AT, 'seal') else (fp, {})) if fp else ({}, {})
        if fp:                                                          # r34 WS3: node diversity of this round
            out['nodes'] = {n: sealed[n] for n in rev if n in sealed}   # R34 GT-B102: revealers only, never the sponsor
            out['sponsor_node'] = sealed.get(sp)
            out['nodes_distinct'] = AT.nodes_distinct(list(out['nodes'].values()))
            out['chain_agree'] = AT.chain_agree(list(sealed.values()))  # every node read, the sponsor's included
            out['peer_overlap'] = overlap                               # R34 GT-B103: counts only (node2_check A5)
            out['weak_distinct'] = AT.weak_distinct(list(out['nodes'].values())) if hasattr(AT, 'weak_distinct') else None
        # R34 GT-B102: every round, the drill rounds included, carries its detection entry
        out['detection'] = {'nodes_distinct': out.get('nodes_distinct', 0), 'chain_agree': out.get('chain_agree'),
                            'weak_distinct': out.get('weak_distinct'),
                            'detection_capable': int(out.get('nodes_distinct', 0) or 0) >= 2 and out.get('chain_agree') is True}
        out['node_assigned'] = {n: n in daemons for n in [sp] + auditors}   # a False wallet used the cycle's own node
        self._vctx = {'fp': sealed, 'fp_raw': fp or {}, 'auditors': list(com) or list(auditors), 'fp_up': fp_up if fp else hi}
        out['verify'] = self.verify_round(v, ar, task, lo, hi, kw, AT, node_rpc, floor, bind)   # r34 WS3 C1 after Settle
        if kind is not None:
            out['drill_kind'] = kind                                    # the 'drill' label of the record and the beacon
            out['drill_argv'] = drill_argv(kind, getattr(self.a, 'drill_k', None), task, len(auditors))
        if task == 3 or task == 6:
            out['turnstile'] = turnstile_record(kw['scids'])          # r34 GT-B37: n + sha256 only, never the SCIDs
        if kind is not None and kind != 'D-SYB':
            ok, checks = drill_verdict(out) if kind == 'SPONSOR-WRONG' else drill_verdict_ws3(out, kind)   # r34 GT-B16 / WS3
            out['drill'] = {'ok': ok, 'checks': checks}
            self.ev('drill_verdict', round=ar, ok=ok, drill=kind, **checks)
        if getattr(self.a, 'publish_beacon', None):                    # r34 WS3: the round's parameters, for outsiders
            self.publish_round(out, kw.get('scids'))
        return out

    def node_fps(self, AT, node_rpc, names, up):
        """R34 GT-B102/B103: ({wallet: fingerprint with the treehash at upto}, [wallets whose node did not answer])."""
        fps, bad = {}, []
        for n in names:
            try:
                f = AT.node_fingerprint(node_rpc[n], up)
                if hasattr(AT, 'treehash_at'):
                    f['chain']['treehash_at_upto'] = AT.treehash_at(node_rpc[n], f['chain'].get('topo_at_upto', up),
                                                                    self.addr.get(self.names[0]))
                fps[n] = f
            except Exception as e:  # noqa: BLE001 — an unreachable node is the refusal reason, never a crash
                self.ev('node_unreachable', wallet=n, error=type(e).__name__)
                bad.append(n)
        return fps, bad

    def compute_or_why(self, AT, task, lo, hi, r, floor, kw):
        """AT.compute on one node; a node error is (None, why), never an exception (R34 GT-B102)."""
        try:
            return AT.compute(task, lo, hi, rpc=r, floor=floor, **kw)
        except Exception as e:  # noqa: BLE001
            return None, f'node error {type(e).__name__}'

    def verify_round(self, v, ar, task, lo, hi, kw, AT, node_rpc, floor, bind=None):
        """r34 WS3 C1 + R34 GT-B100: recompute the truth on EVERY distinct verifier node: each --verifier-daemon node
        (comma list) and the node of every auditor of the round (one group per same rpc / same_node fingerprint), and
        classify the settled round (audit_verify.classify_nodes): nodes computing different truths read NODES-DISAGREE.
        Each verifier node is fingerprinted. On mainnet a truth from the sponsor's own node alone is never accepted
        (UNVERIFIABLE); the sponsor's node is used only on the sim and only when no other node exists. A verifier that
        fails is recorded UNVERIFIABLE and never loses the cycle record. None when audit_verify.py is absent."""
        f = ROOT / 'harness/gametheory/audit_verify.py'
        if not f.exists():
            return None
        ctx = getattr(self, '_vctx', None) or {}
        try:
            import importlib.util as _iu
            spec = _iu.spec_from_file_location('audit_verify', f)
            AV = _iu.module_from_spec(spec)
            spec.loader.exec_module(AV)
            sp = self.names[0]
            # R34 GT-B100 (honest two-node mainnet round 6, 2026-11-22 21:34): the verifier compared peer_set labels of
            # different seal() calls (its own fingerprint sealed alone is always 0, a round fingerprint has the round's
            # label), so node 2 read twice counted as 2 verifier nodes and node 2 matched the sponsor's label 0 (sponsor_node
            # True). Grouping now uses the RAW fingerprints (peer digests) and the endpoint URL; the record seals them all
            # in ONE seal() call
            fps = ctx.get('fp_raw') or ctx.get('fp') or {}
            up = ctx.get('fp_up', hi)
            url = lambda r: getattr(r, 'url', None)
            cands = []
            for i, hp in enumerate([x.strip() for x in str(getattr(self.a, 'verifier_daemon', None) or '').split(',') if x.strip()]):
                cands.append([f'verifier{i + 1}', AT.RI.Rpc(url=f'http://{hp}/json_rpc'), None])
            for n in ctx.get('auditors') or self.names[1:]:
                cands.append([f'node of {n}', node_rpc[n], fps.get(n)])
            for c in cands:
                if c[2] is None and hasattr(AT, 'node_fingerprint'):
                    try:
                        c[2] = AT.node_fingerprint(c[1], up)
                    except Exception:  # noqa: BLE001 — a verifier node whose fingerprint fails still computes
                        c[2] = None
            groups = []
            for c in cands:
                if any(c[1] is g[1] or (url(c[1]) and url(c[1]) == url(g[1])) or (c[2] and g[2] and AT.same_node(c[2], g[2])) for g in groups):
                    continue
                groups.append(c)
            if not groups:                  # nobody to verify on: the sponsor's node (excluded on mainnet below)
                groups = [['sponsor node', node_rpc[sp], fps.get(sp)]]
            truths, vn = [], []
            sealed_v = AT.seal({g[0]: g[2] for g in groups if g[2]})[0] if hasattr(AT, 'seal') else {g[0]: g[2] for g in groups if g[2]}
            for label, r, fpr in groups:
                try:
                    got, why = AT.compute(task, lo, hi, rpc=r, floor=floor, **kw)
                except Exception as e:  # noqa: BLE001 — a verifier node error is that node's missing truth
                    got, why = None, f'verifier node error {type(e).__name__}'
                ans = None if why else (bind or (lambda x: x))(got['answer'])
                spn = bool(r is node_rpc[sp] or (url(r) and url(r) == url(node_rpc[sp]))
                           or (fpr and fps.get(sp) and AT.same_node(fpr, fps[sp])))
                truths.append({'node': label, 'answer': ans, 'why': why, 'sponsor_node': spn})
                vn.append({'node': label, 'sponsor_node': spn, 'fingerprint': sealed_v.get(label), 'truth_prefix': (ans or '')[:12],
                           'why': why})
            verdict, facts = AV.classify_nodes(AV.read_round(v, ar), truths, exclude_sponsor=self.a.network == 'mainnet')
            return {'verdict': verdict, 'facts': facts, 'verifier': f'{len(groups)} node(s)', 'verifier_nodes': vn,
                    'verifier_nodes_distinct': AT.nodes_distinct([g[2] for g in groups if g[2]])}
        except Exception as e:  # noqa: BLE001 — R34 GT-B102: a verifier failure is UNVERIFIABLE; the record is kept
            self.ev('verify_failed', round=ar, error=f'{type(e).__name__}: {e}'[:200])
            return {'verdict': 'UNVERIFIABLE', 'facts': {'why': f'the verifier failed: {type(e).__name__}'}, 'verifier': 'failed'}

    def publish_round(self, out, scids=None):
        """r34 WS3: owner Publish of the round's parameters on gt_beacon (beacon_entry), so an outsider can answer the
        next round and check this one. The beacon SCID is taken from the run named by --publish-beacon."""
        st = json.loads((gtlib.GT_HOME / 'runs' / self.a.publish_beacon / 'state.json').read_text())
        if 'beacon' not in self.run.state['scids']:
            self.run.state['scids']['beacon'] = st['scids']['beacon']
        for k, val, fr, up in [beacon_entry(out)] + (beacon_scid_entries(out, scids) if scids else []):
            self.call(self.names[0], 'beacon', 'Publish', [arg_s('k', k), arg_s('v', val), arg_u('from', fr), arg_u('upto', up)])

    def m1_claim(self):
        m, a = self.names[0], self.P['attest']
        h = self.height()
        lo, hi = max(2, h - min(990, a.get('maxspan', 1000) - 10)), h - 3
        sv0 = self.vars('attest')[0]
        rng = claim_range(lo, hi, sv0, self.signer_key(m))       # R34i: never a range the contract refuses (from <= lc)
        if rng is None:
            self.ev('m1_skip', reason='no height after the contract\'s last claim of the first wallet (lc)')
            return None
        if rng[0] != lo:
            self.ev('claim_range_moved', who=m, planned_from=lo, sent_from=rng[0], reason='after the last claim (lc)')
            lo = rng[0]
        k = min(self.mined_range(self.addr[m], lo, hi), (hi - lo + 1) * a['maxmb'], self.plan.get('k', 10**9))
        k = gtlib.claim_k_cap(k, sv0, a['bond'])                # AUD-ATT4-R5-01: v4 refuses cb above maxcb
        if k == 0:
            self.ev('m1_skip', reason='no miniblocks of the first wallet in the last 300 heights')
            return None
        nc0 = int(sv0.get('nc', 0))
        self.call(m, 'attest', 'Claim', [arg_u('from', lo), arg_u('upto', hi), arg_u('k', k)], dero=k * a['bond'])
        v, _ = self.vars('attest')
        i = claim_index(nc0, v.get('nc', 0))
        self.wait_height(int(v.get(f'c{i}h', h)) + a['window'] + 1)
        self.call(self.names[1], 'attest', 'Finalize', [arg_u('i', i)])
        v, _ = self.vars('attest')
        return {'k': k, 'status': int(v.get(f'c{i}s', -1)), 'mat': self.balance(m, self.run.state['scids']['attest'])}

    def enter_or_log(self, n, ar, commit, dero):
        """R34e: one auditor's Enter; a refusal (preflight or send error) is logged and the round goes on with the
        others (an exception here used to abort the round after the other Enters, losing every salt)."""
        try:
            with action_scope(('audit', ar, 'Enter', commit)):   # R35 GT-B138: once-only across relaunches
                return self.call(n, 'audit', 'Enter', [arg_u('a', ar), arg_s('commit', commit)], dero=dero)
        except RuntimeError as e:
            self.ev('audit_enter_failed', round=ar, wallet=n, error=str(e)[:200])
            return None

    def par(self, jobs):
        """r32 run-9 lesson: one call per wallet at the same time (independent accounts); calls of ONE wallet stay serial
        because each spends the balance its previous tx left."""
        if not jobs:
            return []
        with ThreadPoolExecutor(max_workers=len(jobs)) as ex:
            return [f.result() for f in [ex.submit(fn) for fn in jobs]]

    def flush_withdraws(self):
        by = {}
        for n, r, j in self.pending_w:
            by.setdefault(n, []).append((r, j))
        self.par([lambda n=n, L=L: [self.scall(('prize', r, 'Withdraw', j), n, 'prize', 'Withdraw', [arg_u('r', r), arg_u('j', j)])
                                    for r, j in L]
                  for n, L in by.items()])
        self.pending_w = []          # r34 INF-P11: cleared only after every Withdraw went through
        self.save_pending()

    def m3_round(self):
        """r32 run-9 lesson: on 2026-11-15 rounds 3-5 took m2's Enter 21-22 blocks after the Draw, past the 20-block
        commit window, because Withdraw x2, Fund and m1's Enter ran serially first. Now: both Enters in parallel,
        first in the window; then the previous round's Withdraws and the Fund; Reveals in parallel; Draw."""
        v, _ = self.vars('prize')
        try:                                            # r34d AUD4-P2: windows from the STORED keys, not the plan
            z = prize_windows(self.P['prize'], v)       # r34c AUD3-C1: revealw < 11 refused before any Enter is paid
        except ValueError as x:
            raise RuntimeError(f'prize: {x} (AUD3-C1 / AUD4-P2)')
        r, rs = int(v.get('rd', 0)), int(v.get('rs', 0))
        margin = (self.run.state.get('windows') or {}).get('margin', ENTER_MARGIN)
        scid = self.run.state['scids'].get('prize')
        # R35 GT-B137 (R35-GT12): a round a crashed cycle entered is RESUMED while its reveal window is open: the secrets
        # it journaled before its Enters are revealed (before R35 they were lost and the bonds burned at the Draw)
        held = {w: x for (w, _), x in self.secrets.of_round('prize', scid, r).items()} if getattr(self, 'secrets', None) else {}
        resume = bool(held) and self.height() <= rs + z['commitw'] + z['revealw']
        if held:
            self.ev('prize_resume' if resume else 'prize_resume_late', round=r, wallets=sorted(held), height=self.height(),
                    reveal_end=rs + z['commitw'] + z['revealw'])
        if not resume and self.height() > rs + z['commitw'] - margin:
            self.wait_height(rs + z['commitw'] + z['revealw'] + 1)
            self.scall(('prize', r, 'Draw'), self.names[0], 'prize', 'Draw')
            for w in held:              # past the reveal window: the bond is burned by that Draw; the secret is moot
                self.secrets.drop('prize', scid, r, w)
                self.ev('prize_secret_expired', round=r, wallet=w)
            v, _ = self.vars('prize')
            r, rs = int(v.get('rd', 0)), int(v.get('rs', 0))
        if self.height() < rs:                          # gt_prize v3.2 (RA-2): the commit phase opens dly blocks after
            self.wait_height(rs)                        # the Draw / Freeze block; v3.1 has rs <= height here
        principal = self.plan.get('principal', self.a.principal)
        com = {}
        v32 = CONTRACTS['prize'] == PRIZE_VERSIONS['v3.2']
        for n in self.names:
            num, salt = int.from_bytes(os.urandom(7), 'big'), gtlib.new_password()
            # AUD1-P2 client rule: a FRESH (num, salt) per Enter, never reused across rounds or deployments (a Reveal
            # publishes both, so a reused pair tells a later entrant the number before its commit phase closes)
            c3 = gtlib.commit_num_v3(num, salt, self.addr[n])   # r34 gt_prize v3 P3: bound to the entrant
            if getattr(self, 'secrets', None) is not None:
                # R35 GT-B137: written (0600, fsync) BEFORE the Enter; a slot already held (a resumed round) keeps the
                # first secret, so the commit on chain and the secret always match
                x = self.secrets.put('prize', scid, r, n, num=num, salt=salt, commit=c3)
                num, salt, c3 = int(x['num']), x['salt'], x['commit']
            com[n] = (num, salt, c3)
        jr = getattr(self, 'journal', None)
        if resume and jr is not None and any(jr.is_open(n, 'prize.Enter', ('prize', r, 'Enter', com[n][2])) for n in self.names):
            # R35: an Enter the crashed cycle sent (or may have sent: the wallet answered, the journal did not see it)
            # is given CONFIRM_DEPTH + 1 blocks to land before storage decides who still has to enter
            self.wait_height(self.height() + CONFIRM_DEPTH + 1)
        v, _ = self.vars('prize')
        late_enter = self.height() > rs + z['commitw'] - margin
        todo = [n for n in self.names if entry_index(v, r, com[n][2]) is None]
        if late_enter and todo:                         # a resumed round past its commit window: an Enter would revert
            self.ev('enter_skip', round=r, wallets=todo, height=self.height(), window_end=rs + z['commitw'])
            for n in todo:
                if getattr(self, 'secrets', None) is not None:
                    self.secrets.drop('prize', scid, r, n)
            todo = []
        self.par([lambda n=n: self.scall(('prize', r, 'Enter', com[n][2]), n, 'prize', 'Enter', [arg_s('commit', com[n][2])],
                                         dero=principal + z['rbond'] + z['fee'])      # R33 GT-A06: + entry fee
                  for n in todo])
        v, _ = self.vars('prize')
        idx = {n: entry_index(v, r, com[n][2]) for n in self.names}
        entrants = int(v.get(f'n{r}', 0))
        if entrants < len(self.names) or None in idx.values():
            self.ev('enter_rejected', round=r, entrants=entrants, missing=[n for n in self.names if idx[n] is None],
                    height=self.height(), window_end=rs + z['commitw'])
        # gt_prize v3.2 (AUD1-P1/P3): Fund needs Freeze and is refused after the commit phase, so it goes first,
        # before the previous round's Withdraws; past the window it is skipped (a reverted Fund would only cost gas)
        if v32 and self.height() > rs + z['commitw']:
            self.ev('fund_skip', round=r, height=self.height(), window_end=rs + z['commitw'])
        else:
            try:
                self.scall(('prize', r, 'Fund'), self.names[0], 'prize', 'Fund', dero=self.plan.get('sponsor', self.a.sponsor))
            except RuntimeError as x:                   # mined past the window: a known funder's revert keeps its DERO
                if not v32:
                    raise
                self.ev('fund_skip', round=r, error=str(x)[:120])
        self.flush_withdraws()
        self.wait_height(reveal_after(rs + z['commitw'], z['revealw']))   # r34c AUD3-C1: the commit deadline 8 deep
        v, _ = self.vars('prize')
        hold = getattr(self, 'withhold', frozenset())   # R36 GT-B139: the non_revealer committed and now withholds
        if hold:
            self.ev('reveal_withheld', round=r, wallets=sorted(hold), entries=[idx[n] for n in sorted(hold)], height=self.height())
        self.par([lambda n=n: self.scall(('prize', r, 'Reveal', idx[n]), n, 'prize', 'Reveal', [arg_u('j', idx[n]), arg_u('num', com[n][0]), arg_s('salt', com[n][1])])
                  for n in self.names if idx[n] is not None and n not in hold and not int(v.get(f'v{r}_{idx[n]}', 0) or 0)])
        v, _ = self.vars('prize')
        revealed = {n: int(v.get(f'v{r}_{idx[n]}', 0)) for n in self.names if idx[n] is not None}
        if not all(x for n, x in revealed.items() if n not in hold):                  # r32a pre-flight: rounds drew no winner; say which reveal failed
            self.ev('reveal_rejected', round=r, revealed=revealed, rs=rs, commitw=z['commitw'], revealw=z['revealw'],
                    height=self.height())
        for n in self.names:            # R35 GT-B137: a final reveal (or no entry) makes the secret moot: deleted
            if (idx[n] is None or revealed.get(n)) and getattr(self, 'secrets', None) is not None:
                self.secrets.drop('prize', scid, r, n)
        self.wait_height(rs + z['commitw'] + z['revealw'] + 1)
        if f'drawn{r}' not in v:        # R35: a resumed round the crashed cycle already drew is not drawn again
            self.scall(('prize', r, 'Draw'), self.names[0], 'prize', 'Draw')
        for n in self.names:            # the window is closed: an unrevealed secret can no longer be used
            if getattr(self, 'secrets', None) is not None:
                self.secrets.drop('prize', scid, r, n)
        self.pending_w += [(n, r, idx[n]) for n in self.names if idx[n] is not None]
        self.save_pending()
        v, _ = self.vars('prize')
        if int(v.get(f'rf{r}', 0) or 0) > 0:            # gt_prize v3.2 (RA2-I2 b): nobody revealed -> the Fund is refundable
            try:
                self.scall(('prize', r, 'RefundFund'), self.names[0], 'prize', 'RefundFund', [arg_u('r', r)])
            except RuntimeError as x:
                self.ev('refund_skip', round=r, error=str(x)[:120])
            v, _ = self.vars('prize')
        return {'round': r, 'entrants': entrants, 'entries': {str(j): n for n, j in idx.items() if j is not None},
                'revealed': sum(revealed.values()),
                'winner_index': int(v.get(f'win{r}', -1)), 'paid': int(v.get(f'paid{r}', 0)),   # v3: paid is capped
                'prize': int(v.get(f'prize{r}', 0)), 'carried': int(v.get(f'prize{r + 1}', 0)),   # prize{r} = before the cap
                'drawn': int(v.get(f'drawn{r}', 0)),
                # R36 GT-B139: the non_revealer's entries, the bonds Draw forfeited (forf<r>) and the bond per entry
                'withheld': sorted(hold), 'withheld_entries': sorted(idx[n] for n in hold if idx.get(n) is not None),
                'forfeited': int(v.get(f'forf{r}', 0) or 0), 'rbond': int(v.get('rbond', z['rbond']) or 0)}

    def m2_epoch(self):
        s = self.P['service']
        e = self.height() // s['epoch']
        # r34 gt_service v3 (SV-01 / GT-B6): Commit(h) with the fee, then Notarize(doc, salt) without a deposit, at
        # least 1 block after the commit and within rw (200) blocks of it
        # v3.1 (AUD1-S2): Freeze needs minw >= 5 boosted fees, so two wallets reach minw only with several commits
        # each: plan key service_commits (default 1 = the v3 flow)
        notes, ceps, chs = {}, set(), []
        k = max(1, int(self.plan.get('service_commits', 1)))
        self.resume_service()           # R35 GT-B137: a crashed cycle's journaled Commits are notarized first
        scid = self.run.state['scids'].get('service')
        for n in self.names:
            notes[n] = []
            for i in range(k):
                doc, salt = gtlib.commit_num(time.time_ns(), f'{n}:{i}')[:32], gtlib.new_password()
                hc = gtlib.service_commit_v3(doc, self.addr[n], salt)
                if getattr(self, 'secrets', None) is not None:     # R35 GT-B137: written before the Commit is sent
                    self.secrets.put('service', scid, hc[:16], n, i, doc=doc, salt=salt, h=hc)
                notes[n].append((doc, salt))
                tx = self.scall(('service', 'Commit', hc), n, 'service', 'Commit', [arg_s('h', hc)], dero=s['fee'])
                if self.bh_of.get(tx):      # r34 close GT-B62: the epoch of each Commit's own block (its weight's epoch)
                    ceps.add(int(self.bh_of[tx]) // s['epoch'])
                    chs.append(int(self.bh_of[tx]))
        self.call(self.names[0], 'service', 'Sponsor', dero=s['fee'])
        if chs:                         # r34c AUD3-C1: Notarize only once every Commit's block is STABLE_LIMIT deep
            self.wait_height(max(chs) + REORG_DEPTH + 1)
        for n in self.names:            # call() waited 2 blocks after each Commit: every commit height < this height
            for i, (doc, salt) in enumerate(notes[n]):
                hc = gtlib.service_commit_v3(doc, self.addr[n], salt)
                self.scall(('service', 'Notarize', hc), n, 'service', 'Notarize', [arg_s('doc', doc), arg_s('salt', salt)])
                if getattr(self, 'secrets', None) is not None:
                    self.secrets.drop('service', scid, hc[:16], n, i)
        e2 = self.height() // s['epoch']
        eps = sorted({e, e2} | ceps)       # r34 close: every epoch a Commit landed in (sim 2026-11-20: m2/m3 in e + 1)
        self.wait_height((max(eps) + 1) * s['epoch'] + 1)
        for ep in eps:
            for n in self.names:
                # r34 GT-B62: ClaimRebate only when storage says it pays (every ClaimRebate guard + pay > 0); a call
                # with nothing to claim reverts and keeps its fee
                ok, why, pay = gtlib.rebate_claimable(self.vars('service')[0], ep, gtlib.address_key(self.addr[n]), self.height())
                if not ok:
                    self.ev('claim_skip', who=n, epoch=ep, reason=why, source='storage')
                    continue
                try:
                    self.call(n, 'service', 'ClaimRebate', [arg_u('e', ep)])
                    self.ev('rebate_claimed', who=n, epoch=ep, expected=pay)
                except RuntimeError as x:
                    self.ev('claim_skip', who=n, epoch=ep, error=str(x)[:120])
        if CONTRACTS['service'] == SERVICE_VERSIONS['v3.1']:   # v3.1 RA2-SV-02: below minw the sponsor takes its part back
            v, _ = self.vars('service')
            for ep in eps:
                if int(v.get(f'W{ep}', 0) or 0) < int(v.get('minw', 1) or 1) and int(v.get(f'S{ep}', 0) or 0) > 0:
                    try:
                        self.call(self.names[0], 'service', 'RefundSponsor', [arg_u('e', ep)])
                    except RuntimeError as x:
                        self.ev('refund_skip', epoch=ep, error=str(x)[:120])
        v, _ = self.vars('service')
        return {'epochs': eps, 'docs': int(v.get('ndocs', 0)), 'treasury': int(v.get('treasury', 0)),
                'burned': int(v.get('burned', 0) or 0)}   # v3.1 AUD1-S1/AUD6-S1: all of T<e> per settled subsidised epoch

    SERVICE_RW = 200        # gt_service v3: Notarize within rw blocks of its Commit (the playbook's own bound)

    def resume_service(self):
        """R35 GT-B137: every gt_service secret a crashed cycle journaled before its Commit: a Commit the chain holds is
        notarized while it is inside the reveal bound (SERVICE_RW blocks, the Commit block REORG_DEPTH deep first);
        a Commit that never landed, or one past the bound, only has its secret deleted. -> [(wallet, outcome)]."""
        sj = getattr(self, 'secrets', None)
        scid = self.run.state['scids'].get('service')
        if sj is None or not scid:
            return []
        out = []
        for _k, x in sj.open_items('service', scid):
            n, i, hc = x['wallet'], int(x.get('i', 0)), x['h']
            if n not in self.names:
                continue
            txs = self.journal.txids_of(n, 'service.Commit', ('service', 'Commit', hc)) if getattr(self, 'journal', None) else []
            t = self.landed(txs) if txs else None
            if t is None:
                out.append((n, 'never_committed'))
            else:
                ch, topo = self.inclusion_h(t), self.topoheight()     # R34f-P3-F3: block_height is a topoheight
                if ch is not None and topo <= ch + self.SERVICE_RW - REORG_DEPTH - 2:
                    if topo < ch + REORG_DEPTH + 1:
                        self.wait_height(self.height() + ch + REORG_DEPTH + 1 - topo)
                    try:
                        self.scall(('service', 'Notarize', hc), n, 'service', 'Notarize', [arg_s('doc', x['doc']), arg_s('salt', x['salt'])])
                        out.append((n, 'notarized'))
                    except RuntimeError as e:
                        out.append((n, 'notarize_failed'))
                        self.ev('service_resume_failed', who=n, error=str(e)[:160])
                else:
                    out.append((n, 'expired'))
            sj.drop('service', scid, x['round'], n, i)
            self.ev('service_resumed', who=n, outcome=out[-1][1])
        return out

    def inclusion_h(self, txid):
        """the block_height (a topoheight, R34f-P3-F3) of a landed tx (DERO.GetTransaction), or None (read-only)."""
        try:
            tx = (self.daemon('DERO.GetTransaction', {'txs_hashes': [txid]}).get('txs') or [{}])[0]
        except RuntimeError:
            return None
        h = int(tx.get('block_height', 0) or 0)
        return h if h > 0 else None

    def resolve_fees(self):
        """r33: every call whose wallet entry was not indexed in time gets its fee from a second lookup, else from the
        fee the tx set explicitly; `fee_source` records which (a call with neither stays None and is counted)."""
        for rec, n, txid in self._unresolved:
            f = self.fee_of(n, txid)
            if f is not None:
                rec['fee'], rec['fee_source'] = f, 'wallet entry (late)'
            elif rec.get('fees_set') is not None:
                rec['fee'], rec['fee_source'] = int(rec['fees_set']), 'fees set in the tx'
        self._unresolved = [u for u in self._unresolved if u[0]['fee'] is None]

    def record(self, start, res):
        self.resolve_fees()
        eh = {n: self.balance_h(n) for n in self.names}
        end = {n: x[0] for n, x in eh.items()}
        mat = self.run.state['scids'].get('attest')
        out = {'network': self.a.network, 'measured_at': gtlib.now(), 'run': self.a.run_id, 'fast': self.a.fast,
               'start_height': getattr(self, 'start_height', None), 'end_height': self.height(),   # r32a: the audit's window
               'wallets': self.names, 'start_dero': {n: f'{v / 1e5:.5f}' for n, v in start.items()},
               'end_dero': {n: f'{v / 1e5:.5f}' for n, v in end.items()},
               'payoff_atomic': {n: end[n] - start[n] for n in self.names},
               'mat': {n: self.balance(n, mat) for n in self.names} if mat else {},
               'calls': self.fees, 'results': res, 'wall_s': round(time.time() - self.t0, 1),
               'fees_total_atomic': sum(int(c.get('fee') or 0) for c in self.fees),
               'fees_unresolved': sum(c.get('fee') is None for c in self.fees),   # r33: 0 = the total is complete
               'sc_balances_atomic': {k: self.vars(k)[1] for k in self.run.state['scids']},
               # r34: the contracts' balances at cycle start (0 = installed by this cycle) and each wallet's height at its
               # start / end balance read, so cycle_audit's window and sum check are exact (chain_windows, sc_kept)
               'sc_balances_start_atomic': {k: (getattr(self, 'sc_start', {}) or {}).get(k, 0) for k in self.run.state['scids']},
               'wallet_heights': {'start': getattr(self, 'start_wh', None), 'end': {n: x[1] for n, x in eh.items()}},
               'contract_versions': {k: CONTRACTS[k] for k in CONTRACTS},   # r34 closure: the source of each SCID
               'plan': self.plan,
               'code_versions': getattr(self, 'code_versions', {}),     # r34 GT-B9/B16: file + sha12 per played contract
               'params': self.P}
        text = json.dumps(out, indent=1, sort_keys=True)
        if banguard.scan_text(text):
            raise banguard.BannedAddress('the cycle record would carry a banned address')
        (self.run.dir / 'cycle.json').write_text(text)
        if self.a.network == 'mainnet':
            ev = f'harness/runtime/gt_cycle_mainnet_{datetime.datetime.now().strftime("%Y%m%dT%H%M%S")}.json'
            gtlib.write_record(ev, text + '\n')       # r34 INF-H4: the record outbox, never the tree mid-run
            # r34 GT-B51c / INF-P5: the step file is read from the outbox copy when one exists (the newest, not yet
            # ingested) and written back to the outbox, never into the tree mid-run
            cyc = json.loads(gtlib.runtime_record(CYCLE_STEPS_REL).read_text())
            cycle_steps_update(cyc, ev, out['measured_at'], start, self.run.state['scids'], CONTRACTS, res, len(self.names))
            gtlib.write_record(CYCLE_STEPS_REL, json.dumps(cyc, indent=1) + '\n')
        else:
            # r34 GT-B51c: the sim record goes to the record outbox too (a timestamped copy keeps every pre-flight).
            # R35 GT-B134: named by network (gt_cycle_testnet_<ts>.json was written as gt_cycle_sim_<ts>.json before); the
            # sim step file gt_cycle_sim.json stays the sim's
            ts = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
            gtlib.write_record(cycle_record_rel(self.a.network, ts), text + '\n')
            if self.a.network == 'sim':
                gtlib.write_record(CYCLE_SIM_REL, text + '\n')
        self.ev('cycle_record', payoff=out['payoff_atomic'], wall_s=out['wall_s'])
        return out


PLAN_REL = 'harness/runtime/gt_plan_mainnet.json'


def cycle_record_rel(network, ts):
    """R35 GT-B134: the outbox path of a non-mainnet cycle record, named by its network. Pure."""
    return f'harness/runtime/gt_cycle_{network}_{ts}.json'

CYCLE_STEPS_REL = 'harness/runtime/gt_mainnet_cycle.json'
CYCLE_SIM_REL = 'harness/runtime/gt_cycle_sim.json'


def cycle_steps_update(cyc, evidence, at, start, scids, contracts, res, players):
    """r34 GT-B51c / INF-P5: set the G36 steps this cycle measured in the step file `cyc` (in place) to the NEWEST record
    `evidence`: roles_funded (every start balance >= 1 atomic), contract_deployed (every played contract has an SCID,
    deployed_all) and game_settled. A step this cycle did not measure keeps its earlier evidence. Returns the steps set.
    Pure."""
    st = cyc.setdefault('steps', {})
    done = []
    for k, ok in (('roles_funded', all(v >= 1 for v in start.values())), ('contract_deployed', deployed_all(scids, contracts)),
                  ('game_settled', game_settled(res.get('m3_rounds') or [res.get('m3') or {}], players))):
        if ok:
            st[k] = {'status': 'measured', 'evidence': evidence, 'at': at}
            done.append(k)
    return done


def beacon_entries_of(doc):
    """the (k, v, from, upto) entries a record asks to publish (its `beacon` field: one entry or a list), each checked
    against the gt_beacon limits (key 1..32 bytes, value 1..512, from <= upto). Raises on a bad entry. Pure."""
    b = (doc or {}).get('beacon') or []
    ents = [b] if b and not isinstance(b[0], (list, tuple)) else b
    out = []
    for e in ents:
        k, v, fr, up = str(e[0]), str(e[1]), int(e[2]), int(e[3])
        if not (1 <= len(k.encode()) <= 32 and 1 <= len(v.encode()) <= 512 and 0 <= fr <= up):
            raise ValueError(f'beacon entry {k!r} is outside the gt_beacon limits')
        out.append((k, v, fr, up))
    return out


def parse_daemons(items):
    """r34 WS3: {'m2': 'host:port', ...} from --auditor-daemon mN=host:port tokens (comma lists allowed). Pure."""
    out = {}
    for it in items or []:
        for tok in [t.strip() for t in str(it).split(',') if t.strip()]:
            n, sep, hp = tok.partition('=')
            if not sep or not n or ':' not in hp:
                raise ValueError(f'bad token {tok!r} (want mN=host:port)')
            out[n.strip()] = hp.strip()
    return out


def plan_path(plan):
    """r34 INF-H4: the trigger writes gt_plan_mainnet.json to the record outbox, so a --plan naming the tree's copy reads
    the outbox copy first (gtlib.runtime_record); any other path is used as given. Pure apart from an exists()."""
    if not plan:
        return plan
    p = Path(plan)
    if (p if p.is_absolute() else ROOT / p).resolve() == (ROOT / PLAN_REL).resolve():
        return str(gtlib.runtime_record(PLAN_REL))
    return plan


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--network', choices=list(gtlib.NETWORKS), default='mainnet')   # R35 GT-B134: + testnet
    ap.add_argument('--run-id', default='r32-mainnet-cycle')
    ap.add_argument('--wallets', default='m1,m2')
    ap.add_argument('--fast', action='store_true')
    ap.add_argument('--principal', type=int, default=100000, help='M3 principal per wallet, atomic (default 1 DERO)')
    ap.add_argument('--sponsor', type=int, default=10000, help='M3 sponsor prize from the first wallet, atomic')
    ap.add_argument('--mainnet-confirm', action='store_true')
    ap.add_argument('--rebuild', action='store_true', help='rebuild a gt-* binary older than its Go sources (else refuse)')
    ap.add_argument('--plan', default=None, help='a sizing plan JSON (harness/runtime/gt_plan_mainnet.json, D-GT-8)')
    ap.add_argument('--with-m2', action='store_true', help='also run the M2 notary epoch (not in the D-GT-8 plan)')
    ap.add_argument('--attest-version', type=int, choices=sorted(gtlib.ATTEST_SRC), default=3,
                    help='R34c: 4 installs gametheory/contracts/r34/gt_attest_v4.bas (a NEW SCID); 3 (default) the live v3')
    ap.add_argument('--attest-minfrom', type=int, default=None, help='AUD-ATT4-R1-01: v4 only, the lowest claimable '
                    'height (SetMinFrom before Freeze); must be above every range of --attest-v3-run; required on mainnet')
    ap.add_argument('--audit-v33-run', default='', help='r34c AUD3-01: --audit-version 3.4 / 3.5 only, run ids (comma) whose state '
                    'names a raw-digest gt_audit (v3.3 or earlier); a triple it posted is never posted on v3.4 (mainnet: every mainnet '
                    'run with an audit SCID is read as well, and all RAW_DIGEST_AUDITS_MAINNET must be among them, R4D-03)')
    ap.add_argument('--attest-v3-run', default='', help='AUD-ATT4-R1-01: v4 only, run ids (comma) whose state names an older '
                    'gt_attest; its storage is read to check the cutover (mainnet: the live v3 run, e.g. r34-mainnet-v3)')
    ap.add_argument('--prize-version', choices=list(PRIZE_VERSIONS), default='v3.1', help='r34 closure GT-B48: v3.1 = the '
                    'live gt_prize.bas; v3.2 = gametheory/contracts/r34/gt_prize_v32.bas (a NEW contract; strict cap, '
                    'entry delay, RefundFund)')
    ap.add_argument('--service-version', choices=list(SERVICE_VERSIONS), default='v3', help='r34 closure GT-B49: v3 = the '
                    'live gt_service.bas; v3.1 = gametheory/contracts/r34/gt_service_v31.bas (a NEW contract; contested '
                    'ties, minw subsidy rule, asset guards)')
    ap.add_argument('--contracts', default=None, help='r33 3c: deploy and play only these contracts (e.g. audit)')
    ap.add_argument('--audit-tasks', default=None, help='r33 W15: the audit task per round, e.g. 1,3 (default 1,2)')
    ap.add_argument('--export-scids', default=None, metavar='FILE|none', help='R34 GT-B89: write the task-3/6 turnstile '
                    'SCID list for node2_check --scids (outside the repository; mainnet default <GT_HOME>/../private/'
                    f'{SCIDS_EXPORT_NAME}; none = off)')
    ap.add_argument('--audit-scids', default=None, help='r34 GT-B37: extra SCIDs for task 3, comma tokens: a 64-hex SCID, '
                    '@FILE, @pool (the gt_pool records\' pool + beacon), @all (@pool + every run state of the network)')
    ap.add_argument('--allow-zero', action='store_true', help='r34 GT-B37: post a mainnet turnstile whose total is 0')
    ap.add_argument('--wrong-audit', type=int, default=-1, help='r33 W16 / r34 GT-B16: index of the audit round whose '
                    'sponsor answer is planted wrong (the dispute drill; on mainnet only with --drill-preflight)')
    ap.add_argument('--drill-preflight', default=None, help='r34 GT-B16: the sim cycle record whose planted-wrong round '
                    'passed drill_verdict (required for --wrong-audit on mainnet)')
    ap.add_argument('--fast-confirm', action='store_true', help='r34 INF-P15: after a final tx wait only until the '
                    'wallet indexed it (<= 2 blocks); opt-in until a sim A/B measures it')
    ap.add_argument('--auditor-daemon', action='append', default=[], help='r34 WS3: mN=host:port, the node auditor (or '
                    'sponsor) mN computes its answer on (repeat per wallet; default the cycle network\'s node)')
    ap.add_argument('--verifier-daemon', default=None, help='r34 WS3 C1: host:port of a node the verifier recomputes on '
                    '(comma list; R34 GT-B100: the truth is ALSO recomputed on every auditor node, and on mainnet never '
                    'on the sponsor\'s node alone)')
    ap.add_argument('--require-nodes', type=int, default=0, help='R34 GT-B102: refuse an audit round BEFORE Post (nothing '
                    'sent) unless every assigned node answers, the planned revealers sit on >= N distinct nodes and the '
                    'nodes agree at upto (chain_agree); 0 = off')
    ap.add_argument('--drill', choices=list(DRILLS), default=None, help='r34 WS3: D-ALL / D-PART / D-SYB on the audit round '
                    '--wrong-audit (default 0); on mainnet only with --drill-preflight holding the same drill passed on sim')
    ap.add_argument('--drill-k', type=int, default=None, help='r34 WS3 D-PART: auditors that commit the planted digest')
    ap.add_argument('--withhold-reveal', default='', help='R36 GT-B139 non_revealer (sim / testnet only; default off): '
                    'comma list of cycle wallets that Enter each prize round and then send no Reveal (their rbond is '
                    'forfeited at the Draw); at least one wallet must still reveal')
    ap.add_argument('--audit-window', type=int, default=None, help='r34 close: gt_audit commitw = revealw (blocks), set '
                    'before Freeze; on a fast sim chain the auditors\' compute time outruns the bpc-sized window')
    ap.add_argument('--contract-src', action='append', default=[], help='r34 close: key=rel (under gametheory/contracts/), '
                    'play this contract generation instead of the default file, e.g. audit=r34/gt_audit_v3_4.bas; the '
                    'record names file + sha12 (code_versions) and a mainnet drill needs a sim drill of the same sha12')
    ap.add_argument('--audit-span', type=int, default=None, help='r34 WS3: heights per audit round (default 30, <= 100)')
    ap.add_argument('--audit-range', default=None, help='r34 WS3: LO-HI, the settled heights of tasks 1/2/4/5 (task 5: '
                    'sentinel_tasks.py --aligned gives the emission checkpoint pair, so the GetEmissionAudit diff is exact)')
    ap.add_argument('--beacon-publish', default=None, help='r34 WS3: publish the `beacon` entries of a record (audit_verify, '
                    'sentinel_respond) with the first wallet on the gt_beacon of --publish-beacon, then stop')
    ap.add_argument('--audit-version', choices=sorted(gtlib.AUDIT_SRC), default='3.3', help='R34 closure: 3.4 installs '
                    'gametheory/contracts/r34/gt_audit_v34.bas (a NEW SCID; default 3.3 = the live gt_audit.bas); R36 '
                    'GT-B162: 3.5 installs gametheory/contracts/r35/gt_audit_v35.bas (v3.4 + the RA1-01 start anchor, a NEW SCID)')
    ap.add_argument('--audit-pw', type=int, default=0, help='R34 closure GT-B83, v3.4 / v3.5 only: SetWork(pw), the proven-work '
                    'credits an auditor key needs to Enter (0 = off, the default)')
    ap.add_argument('--audit-work-depth', type=int, default=8, help='v3.4 with --audit-pw: WorkParent steps back from the anchor '
                    '(0..800 = two 400-block epochs; each step is one tx of ~1,300-1,500 storage gas at small ntx (measured: '
                    'first WorkParent 1,431, a 9-tag Work 1,447), up to 19,440 at ntx 280 (fresh-state worst); see '
                    'gt_audit_v34.md PROOF COST and WORK AT maxtx (AUD2-03, R2D-01, R5D-01))')
    ap.add_argument('--dry-run', action='store_true', help='R36: print the offline plan (installs vs reused SCIDs, pw path); nothing sent')
    ap.add_argument('--wallet-port-offset', type=int, default=50, help='R36: the wallet RPC ports are wallet_base + this + i '
                    '(default 50; a sim run beside another cycle takes another offset)')
    ap.add_argument('--audit-work-follow', action='store_true', help='R36 GT-B83, with --audit-pw > 0: prove the planned '
                    'auditors\' credits BEFORE Post (follow the tip for a block with an auditor\'s tag, Anchor, walk down to it '
                    'within --audit-work-depth); no Post until one auditor passes the gate')
    ap.add_argument('--audit-follow-s', type=int, default=3600, help='R36 GT-B83: the follower\'s limit (s); then the '
                    'round is refused before Post')
    ap.add_argument('--sim-tag-miners', default=None, help='R36 GT-B83, sim / testnet only: wallets (comma) that each get '
                    'one tagged gt-dero-miner (--game-tag = the wallet\'s gt_pool tag) for the cycle, the earn miner\'s '
                    'stand-in')
    ap.add_argument('--publish-beacon', default=None, help='r34 WS3: owner Publish each round\'s parameters on the gt_beacon '
                    'of this run (e.g. r34-pool-mainnet-1)')
    a = ap.parse_args(argv)
    term_as_exit()                                # R36: SIGTERM runs the finally (wallets / miners stopped)
    try:
        a.auditor_daemons = parse_daemons(a.auditor_daemon)
    except ValueError as e:
        print(f'--auditor-daemon: {e}; nothing done')
        return 2
    if a.drill == 'D-NODE' and a.network not in ('sim', 'testnet', 'mainnet'):   # R34 GT-B101 (+ R35 testnet)
        print('--drill D-NODE runs on the sim, the testnet or, after its in-process pre-flight, on mainnet (GT-B101); nothing done')
        return 2
    if a.drill == 'D-NODE' and a.network == 'mainnet' and not any(d != gtlib.NETWORKS['mainnet']['daemon'] for d in a.auditor_daemons.values()):
        # R34 GT-B101 (D-GT-76): the lie wraps node 1 only; without an auditor on another node nobody can dissent
        print('mainnet --drill D-NODE needs --auditor-daemon mN=<node 2> for at least one auditor; nothing done')
        return 2
    try:                                          # R36 GT-B139: refused before anything is sent
        a.withhold = withhold_set(a.withhold_reveal, a.wallets.split(','), a.network)
    except ValueError as e:
        print(f'{e}; nothing done')
        return 2
    if a.drill and a.wrong_audit < 0:
        a.wrong_audit = 0
    if a.audit_range:
        try:
            lo_, hi_ = (int(x) for x in a.audit_range.split('-'))
            assert 0 <= lo_ <= hi_ and hi_ - lo_ + 1 <= 100
        except (ValueError, AssertionError):
            print('--audit-range must be LO-HI with at most 100 heights; nothing done')
            return 2
        a.audit_range = (lo_, hi_)
    if a.audit_pw and gtlib.AUDIT_VER[a.audit_version] < 34:     # R36 GT-B162: 3.4 or 3.5
        print('--audit-pw needs --audit-version 3.4 or 3.5 (v3.3 has no PoW gate); nothing done')
        return 2
    if not 0 <= a.audit_pw <= gtlib.audit_pw_max() or not 0 <= a.audit_work_depth <= 800:
        print(f'--audit-pw must be 0..{gtlib.audit_pw_max()} and --audit-work-depth 0..800 (gt_audit v3.4 SetWork bound '
              'pwin * (mcount - 1), AUD1-01; two epochs of proofs); nothing done')
        return 2
    if a.sim_tag_miners and a.network == 'mainnet':
        print('--sim-tag-miners is a sim / testnet stand-in for the earn miner; on mainnet the earn job tags; nothing done')
        return 2
    if a.audit_work_follow and not a.audit_pw:
        print('--audit-work-follow needs --audit-pw > 0; nothing done')
        return 2
    if a.audit_pw > audit_work_reach(a.audit_work_depth):
        print(f'--audit-pw {a.audit_pw} above the {audit_work_reach(a.audit_work_depth)} credits one tag can gain from '
              f'--audit-work-depth {a.audit_work_depth} (9 per proven block, AUD2-03): raise the depth; nothing done')
        return 2
    CONTRACTS['audit'] = gtlib.AUDIT_SRC[a.audit_version]      # R34 closure: the install source by version
    CONTRACTS['attest'] = gtlib.attest_src(a.attest_version)   # R34c: --attest-version 4 = r34/gt_attest_v4.bas (NEW SCID)
    if a.beacon_publish and not a.publish_beacon:
        print('--beacon-publish needs --publish-beacon <run with the gt_beacon>; nothing done')
        return 2
    a.plan = plan_path(a.plan)
    try:
        CONTRACTS.update(contract_src_overrides(a.contract_src, CONTRACTS))
    except ValueError as e:
        print(f'{e}; nothing done')
        return 2
    if a.network == 'mainnet' and not a.mainnet_confirm and not getattr(a, 'dry_run', False):
        print('mainnet needs --mainnet-confirm (D-GT-4); nothing done')
        return 5
    if a.network == 'mainnet' and a.wrong_audit >= 0:      # r34 GT-B16: the mainnet drill follows a passed sim drill
        try:
            pre = json.loads(Path(a.drill_preflight).read_text()) if a.drill_preflight else None
        except (OSError, ValueError):
            pre = None
        tasks0 = [int(x) for x in a.audit_tasks.split(',')] if a.audit_tasks else [1, 2]
        argv_d = drill_argv(a.drill, a.drill_k, tasks0[a.wrong_audit % len(tasks0)], len(a.wallets.split(',')) - 1) if a.drill else None
        gen = gtlib.code_version(CONTRACTS['audit']) if 'audit' in CONTRACTS else None     # r34 close: same gt_audit file
        a.dnode_preflight_ok = bool(a.drill == 'D-NODE' and drill_preflight_ws3(pre, a.drill, argv_d))   # R34 GT-B101
        if not (drill_preflight_ws3(pre, a.drill, argv_d) if a.drill else drill_preflight_ok(pre, generation=gen)):
            print('mainnet --wrong-audit needs --drill-preflight <sim cycle record with a passed drill on the same gt_audit '
                  f"file, sha12 {(gen or {}).get('sha12')}>; nothing done")
            return 2
    CONTRACTS.update(contract_files(a.prize_version, a.service_version))   # r34 closure: explicit version flags
    if a.contracts:
        keep = set(a.contracts.split(','))
        for k in list(CONTRACTS):
            if k not in keep:
                del CONTRACTS[k]
    if getattr(a, 'dry_run', False):              # R36 (lane L8): the offline plan of this run; nothing opened or sent
        st = gtlib.GT_HOME / 'runs' / a.run_id / 'state.json'
        s = json.loads(st.read_text()) if st.exists() else {}
        have = s.get('scids') or {}
        print(json.dumps({'dry_run': True, 'network': a.network, 'run': a.run_id, 'wallets': a.wallets, 'plan': a.plan,
                          'contracts': {k: ({'reused_scid_prefix': have[k][:12]} if k in have else {'install': f})
                                        for k, f in CONTRACTS.items()},
                          'audit_version': a.audit_version, 'audit_pw': a.audit_pw, 'audit_work_follow': a.audit_work_follow,
                          'audit_work_depth': a.audit_work_depth, 'audit_tasks': a.audit_tasks, 'state_exists': st.exists()}, indent=1))
        return 0
    c = Cycle(a)
    err = drill_rounds_error(a.wrong_audit, c.plan)      # R34f: refuse a drill that would play no planted round
    if err:
        print(f'refused: {err}')
        return 2
    gtlib.preflight_equivalent('cycle', a.network, code_versions=CONTRACTS)   # R36 GT-B136: a matching sim/testnet record, else nothing sent
    gtlib.ensure_bins(c.run, ['gt-wallet'], rebuild=a.rebuild)
    try:
        c.serve()
        for n in [x for x in (a.sim_tag_miners or '').split(',') if x]:     # R36 GT-B83: sim stand-in of the earn miner
            gtlib.start_proc(c.run, f'tag-miner-{n}', [str(gtlib.miner_exe(a.network)), f'--wallet-address={c.addr[n]}',
                             f"--daemon-rpc-address={c.net['getwork']}", '--mining-threads=1', '--testnet',
                             '--node-rpc-address=off', '--cpu-max=40', f'--game-tag={gtlib.pool_tag(c.addr[n])}'])
            c.ev('sim_tag_miner', who=n)
        c.start_height = c.height()                       # r32a: the chain audit counts mining from here
        sh = {n: c.balance_h(n) for n in c.names}         # r34: each balance with the wallet height it was read at
        start, c.start_wh = {n: x[0] for n, x in sh.items()}, {n: x[1] for n, x in sh.items()}
        c.sc_start = {k: c.vars(k)[1] for k in c.run.state['scids'] if k in CONTRACTS}
        c.ev('cycle_start', start_dero={n: f'{v / 1e5:.5f}' for n, v in start.items()})
        if a.network == 'mainnet':
            # D-GT-8: mining continues in parallel (fees come from the wallets' transfer entries, not balance deltas);
            # the start threshold is the plan's (1 DERO each by default), else the sizing targets
            need = int((json.loads(Path(a.plan).read_text()).get('threshold_atomic') if a.plan else 0) or 0)
            sz = json.loads((ROOT / 'harness/runtime/gt_sizing_last.json').read_text())
            needs = (json.loads(Path(a.plan).read_text()).get('needs_atomic') or {}) if a.plan else {}   # r32a: per wallet
            short = {n: start[n] for n in c.names
                     if start[n] < int(needs.get(n) or need or int(sz['targets_atomic'].get(n, 0)))}
            if short:
                c.ev('cycle_wait', reason='below the sizing target (D-GT-7)', short={k: f'{v / 1e5:.5f}' for k, v in short.items()})
                return 7
        if a.beacon_publish:                              # r34 WS3: publish a record's beacon entries, nothing else
            ents = beacon_entries_of(json.loads(Path(a.beacon_publish).read_text()))
            st = json.loads((gtlib.GT_HOME / 'runs' / a.publish_beacon / 'state.json').read_text())
            c.run.state['scids'].setdefault('beacon', st['scids']['beacon'])
            for k, val, fr, up in ents:
                c.call(c.names[0], 'beacon', 'Publish', [arg_s('k', k), arg_s('v', val), arg_u('from', fr), arg_u('upto', up)])
            c.ev('beacon_published', entries=len(ents))
            return 0
        c.deploy()
        c.sweep_prize()                                  # r34 INF-P11: an earlier crash's unwithdrawn prize entries
        c.sweep_audit()                                  # R34 1b: a Posted round nobody entered returns its bounty
        ladder = 'audits' in c.plan                      # r32a: a ladder step (N wallets, every wallet claims, audit rounds)
        if 'attest' not in CONTRACTS:                    # r33 3c: an audit-only run (no M1 claims, no prize rounds)
            res = {'claims': [], 'm1': None, 'm3_rounds': [], 'audits': []}
        elif ladder:
            cl = c.claims()
            res = {'claims': cl, 'm1': next((x for x in cl if x['who'] == c.names[0]), None), 'm3_rounds': [], 'audits': []}
        else:
            res = {'m1': c.m1_claim(), 'm3_rounds': []}
        for _ in range(int(c.plan.get('rounds', 1)) if 'prize' in CONTRACTS else 0):
            res['m3_rounds'].append(c.m3_round())
        res['m3'] = res['m3_rounds'][-1] if res['m3_rounds'] else None
        c.flush_withdraws()
        for t in range(int(c.plan.get('audits', 0))):
            tasks = [int(x) for x in a.audit_tasks.split(',')] if a.audit_tasks else [1, 2]
            try:
                res['audits'].append(c.audit_round(tasks[t % len(tasks)], int(c.plan['bounty']), wrong=(t == a.wrong_audit),
                                                   drill=a.drill if t == a.wrong_audit and a.drill != 'D-SYB' else None))   # r33 W15/W16, r34 WS3
            except NodesRefused as e:                   # R34 GT-B102: refused before Post, nothing sent; the record is kept
                res.setdefault('audits_refused', []).append({'index': t, 'task': tasks[t % len(tasks)], 'why': str(e)[:300],
                                                             'precheck': e.info})
                c.ev('audit_refused', index=t, why=str(e)[:300])
                break
        if a.drill == 'D-SYB' and res['audits']:          # r34 WS3: the Sybil drill reads the cycle's rounds together
            ok, checks = syb_verdict(res['audits'], c.fees, c.P, c.vars('audit')[0], {n: gtlib.pool_tag(c.addr[n]) for n in c.names})
            res['syb'] = {'ok': ok, 'checks': checks, 'drill_argv': drill_argv('D-SYB', None, res['audits'][a.wrong_audit % len(res['audits'])]['task'], len(c.names) - 1)}
            c.ev('drill_verdict', drill='D-SYB', ok=ok)
        if a.with_m2:
            res['m2'] = c.m2_epoch()
        c.record(start, res)
        return 0
    except banguard.BannedAddress as e:
        c.ev('banned', error=str(e))
        return 6
    except Exception as e:  # noqa: BLE001
        c.ev('error', error=f'{type(e).__name__}: {e}'[:300])
        return 1
    finally:
        for n in [x for x in (a.sim_tag_miners or '').split(',') if x]:
            gtlib.stop_proc(c.run, f'tag-miner-{n}')
        for n in c.names:
            gtlib.stop_proc(c.run, f'cycle-wallet-{n}')


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
