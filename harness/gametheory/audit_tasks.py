#!/usr/bin/env python3
"""audit_tasks.py — r32a: the deterministic answers an auditor computes for a gt_audit bounty round.

Why: research (scratchpad r32a/research_web.md §Q3-Q4; security_inventory.md group 1-2): a smart contract cannot check
consensus, see the miner or find value an unsound proof created, but a game CAN pay independent nodes to re-derive
public facts and to raise an alarm when the sponsor's answer is wrong (detection, not prevention). Every honest full
node computes the same answer for a settled height range, so the sponsor's hidden answer and each auditor's must match;
a strict majority against the sponsor is the contract's dispute signal (gt_audit.bas Settle).

Tasks (the contract does not interpret them; the playbook and every auditor agree on the id):
  1 headers   sha256 over one line per height  "<h>:<block hash>:<topoheight>:<sha256(miner keys joined '|')>"
              — an auditor that answers correctly has read and validated the same chain as the sponsor (peer/chain
              validation by independent nodes)
  2 emission  sha256 over one line per height  "<h>:<header reward>:<code reward>:<ok 0|1>" then "total:<sum>:<bad>"
              — the base reward per block re-derived from the Go constants (reward_intel.constants, anchored lines)
              and compared with what each header carries (coin-supply integrity, the auditable part of it)
  3 turnstile sha256 over one line per SCID (lowercase, sorted, duplicates dropped)  "<scid>:<DERO balance>" then
              "total:<sum>:<n>" at ONE settled topoheight (DERO.GetSC with topoheight; r33 GT-B15, the SC balance
              turnstile) — the DERO held by the listed contracts, which every node computes alike from the same state
              snapshot; the sponsor's sum against the auditors' is the alarm when a contract's balance was moved
  4 consensus / 5 flows (r34 WS3, GT-B73/GT-B74): registered from sentinel_tasks.py (consensus-rule digest with
              DiffBig recomputed in Python; plaintext-flow digest cross-checked against GetEmissionAudit)
  6 storage   (R34 GT-B104) sha256 over one line per SCID (the task-3 list rules)  "<scid>:<sha256(storage lines)>:<keys>"
              then "total:<keys>:<n>" at ONE settled topoheight; the storage lines are "s:<key>=<json value>" for every
              stringkeys entry and "u:<key>=<json value>" for every uint64keys entry of DERO.GetSC (variables true,
              topoheight), sorted — one changed contract variable changes the answer (task 3 sees only the balance)
The answer is the 64-hex digest (lowercase, as the DVM's HEX(SHA256()) writes it).

r34 WS3 node diversity: compute() takes any node's read-only RPC (gt_cycle --auditor-daemon mN=host:port), and
node_fingerprint() records the node an answer came from: chain facts (version, topoheight, hash at upto, treehash,
tip-block age; lag is judged by the tip block's age, never by GetInfo) and an identity part (start time = now - uptime,
pruned height, peer-list sizes) so two names of ONE node are not counted as two nodes (nodes_distinct()).
R34 GT-B103: `network` is no longer part of the identity (it is "" on both live nodes); the identity adds a peer-set
digest (GetPeerInfo hosts hashed IN MEMORY, `_peers`, never written: seal() replaces it by a per-round group label and
the round records only the overlap counts, like node2_check A5) and the chain part the balance treehash AT upto
(GetEncryptedBalance of a registered key at upto's topoheight; the key is never written). When both fingerprints carry
a peer digest it decides same_node (a relay that rewrites uptime / prunedheight still forwards the same peer set);
otherwise start time and pruned height decide, and a separation by ONE of them only is flagged weak_distinct.
chain_agree compares hash_at_upto AND treehash_at_upto.
R34 GT-B88: the pruned floor is per node (node_floor: gtlib.node_floor = max(PRUNED_FLOOR, the node's prunedheight));
floor 0 keeps the private sim chain unfloored.
R34 GT-B101: perturbed_rpc() wraps a node's RPC and alters ONE value it serves (the D-NODE drill, sim / in-process only).
Task 3's SCID list may come from a file (--scids-file; default the ledger list of the network,
<GT_HOME>/ledger/scids_<network>.txt, GT_LEDGER_SCIDS overrides): scid_list_hash() is the published sha256.

READ-ONLY JSON-RPC 10102 (reward_intel.Rpc, <= 4 requests/s); never below the node's floor (node_floor: at least
PRUNED_FLOOR, and the node's own prunedheight); `upto` must be at least SETTLE blocks below the tip (a range a reorg can
still change is refused); at most MAX_SPAN heights. Tasks 3 and 6 apply the same rules to their one topoheight (>= the
node floor, <= the tip topoheight - SETTLE) and take 1..MAX_SCIDS 64-hex SCIDs. Miner keys are hashed in memory and
never written.

  python3 -I harness/gametheory/audit_tasks.py --task 1 --from H --upto H2      # prints {"task", "answer", "summary"}
  python3 -I harness/gametheory/audit_tasks.py --task 3 --scids S1,S2 --topoheight T
  python3 -I harness/gametheory/audit_tasks.py --task 6 --scids S1,S2 --topoheight T      # R34 GT-B104 SC storage
Exit 0 · 2 refused (pruned floor / not settled / span / bad SCID) · 3 RPC error.
"""
import argparse, hashlib, json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import reward_intel as RI  # noqa: E402

SETTLE = 20
MAX_SPAN = 100
MAX_SCIDS = 32
TASKS = {1: 'headers', 2: 'emission', 3: 'turnstile'}
TOPO_TASKS = (3, 6)                      # tasks over ONE settled topoheight and a SCID list (lo = hi = topoheight)
try:                                     # r34 WS3: tasks 4 (consensus rules) and 5 (plaintext flows)
    import sentinel_tasks as ST  # noqa: E402
    TASKS.update(ST.TASKS)
except ImportError:                      # pragma: no cover — a tree without sentinel_tasks keeps tasks 1-3
    ST = None
TASKS[6] = 'storage'                     # R34 GT-B104: after the sentinel tasks, so the id is never taken twice


def headers_answer(blocks):
    """blocks: [{'height', 'hash', 'topoheight', 'miners'}] in height order -> 64-hex answer. Pure."""
    lines = [f"{b['height']}:{b['hash']}:{b['topoheight']}:{hashlib.sha256('|'.join(b.get('miners') or []).encode()).hexdigest()}"
             for b in blocks]
    return hashlib.sha256('\n'.join(lines).encode()).hexdigest()


def emission_answer(blocks, c):
    """blocks: [{'height', 'reward'}] -> (64-hex answer, summary). The code reward is BaseReward >> ((h+RRI)/RRI). Pure."""
    lines, total, bad = [], 0, 0
    for b in blocks:
        want = RI.calc_block_reward(int(b['height']), c)
        ok = int(b['reward']) == want
        bad += 0 if ok else 1
        total += int(b['reward'])
        lines.append(f"{b['height']}:{int(b['reward'])}:{want}:{int(ok)}")
    lines.append(f'total:{total}:{bad}')
    return hashlib.sha256('\n'.join(lines).encode()).hexdigest(), {'blocks': len(blocks), 'total_reward': total, 'mismatches': bad}


def norm_scids(scids):
    """the canonical SCID list of task 3: lowercase, sorted, duplicates dropped (the answer cannot depend on the order an
    auditor lists them). Pure."""
    return sorted({str(s).strip().lower() for s in scids or [] if str(s).strip()})


def turnstile_answer(balances):
    """balances: {scid: DERO balance (atomic)} -> (64-hex answer, summary). Pure."""
    bal = {str(k).strip().lower(): int(v) for k, v in balances.items()}
    ids = norm_scids(bal)
    lines = [f'{s}:{bal[s]}' for s in ids]
    total = sum(bal[s] for s in ids)
    lines.append(f'total:{total}:{len(ids)}')
    return hashlib.sha256('\n'.join(lines).encode()).hexdigest(), {'scids': len(ids), 'total_balance': total}


def storage_lines(stringkeys, uint64keys):
    """R34 GT-B104: the canonical lines of one contract's storage: "s:<key>=<json value>" per stringkeys entry and
    "u:<key>=<json value>" per uint64keys entry, sorted (json keeps a String "1" apart from a Uint64 1). Pure."""
    out = [f's:{k}={json.dumps(v, sort_keys=True)}' for k, v in (stringkeys or {}).items()]
    out += [f'u:{k}={json.dumps(v, sort_keys=True)}' for k, v in (uint64keys or {}).items()]
    return sorted(out)


def storage_answer(stores):
    """stores: {scid: (stringkeys, uint64keys)} -> (64-hex answer, summary): one line per SCID (sorted)
    "<scid>:<sha256 of its storage lines>:<keys>" then "total:<keys>:<n>". Pure."""
    st = {str(k).strip().lower(): v for k, v in stores.items()}
    lines, keys = [], 0
    for s in norm_scids(st):
        ln = storage_lines(*st[s])
        keys += len(ln)
        lines.append(f"{s}:{hashlib.sha256(chr(10).join(ln).encode()).hexdigest()}:{len(ln)}")
    lines.append(f'total:{keys}:{len(st)}')
    return hashlib.sha256('\n'.join(lines).encode()).hexdigest(), {'scids': len(st), 'keys': keys}


def fetch_storage(rpc, scids, topo):
    """{scid: (stringkeys, uint64keys)} at topoheight `topo` (DERO.GetSC, variables true, no code); an SCID the node
    reports as not installed raises sc_node_read.NotInstalled, as in task 3."""
    rpc = _installed_checked(rpc)
    out = {}
    for s in norm_scids(scids):
        r = rpc('DERO.GetSC', {'scid': s, 'code': False, 'variables': True, 'topoheight': int(topo)})
        out[s] = (r.get('stringkeys') or {}, r.get('uint64keys') or {})
    return out


def refuse_topo(topo, tip_topo, scids, floor=RI.PRUNED_FLOOR):
    """the refusal text for task 3, or None: the same pruned floor and settle depth as tasks 1-2, on topoheight
    (topoheight 0 would mean 'the tip' to DERO.GetSC, so the floor is at least 1). Pure."""
    ids = norm_scids(scids)
    if topo < max(floor, 1):
        return f'topoheight {topo} is below the pruned floor {max(floor, 1)}'
    if topo > tip_topo - SETTLE:
        return f'topoheight {topo} is not settled (tip topoheight {tip_topo}, needs {SETTLE} below)'
    if not ids:
        return 'no SCID given'
    if len(ids) > MAX_SCIDS:
        return f'{len(ids)} SCIDs > {MAX_SCIDS}'
    bad = [s for s in ids if len(s) != 64 or any(ch not in '0123456789abcdef' for ch in s)]
    if bad:
        return f'{len(bad)} SCID(s) are not 64 hex digits'
    return None


def fetch_balances(rpc, scids, topo):
    """{scid: DERO balance} at topoheight `topo` (DERO.GetSC, no code, no variables). r34c GT-B53: an SCID the node
    reports as not installed (installed false) raises sc_node_read.NotInstalled: an unknown SCID answers status OK
    with balance 0, so a typo would have been audited as an empty contract. A node that does not report the field
    (older than r34) is still read."""
    rpc = _installed_checked(rpc)
    return {s: int(rpc('DERO.GetSC', {'scid': s, 'code': False, 'variables': False, 'topoheight': int(topo)}).get('balance') or 0)
            for s in norm_scids(scids)}


def _installed_checked(rpc):
    """rpc with every DERO.GetSC answer checked by sc_node_read.require_installed (r34c GT-B53)"""
    scr = _scread()

    def call(m, p=None):
        r = rpc(m, p) if p is not None else rpc(m)
        if m == 'DERO.GetSC':
            scr.require_installed(r, (p or {}).get('scid'), strict=False)
        return r
    return call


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


def _gtlib():
    """playbooks/gtlib.py (R34 GT-B88 node_floor / floor_check): the loaded module when it has node_floor, else loaded by
    path (next to this tree, under the working directory or on sys.path: a KAT runs a mutated copy elsewhere)"""
    m = sys.modules.get('gtlib')
    if m is not None and hasattr(m, 'node_floor'):
        return m
    import importlib.util as _iu
    here = Path(__file__).resolve().parent.parent.parent / 'playbooks' / 'gtlib.py'
    cands = [here, Path.cwd() / 'playbooks/gtlib.py'] + [Path(x) / 'gtlib.py' for x in sys.path if x]
    f = next((c for c in cands if c.is_file()), here)
    if str(f.parent) not in sys.path:
        sys.path.insert(0, str(f.parent))          # gtlib imports banguard from its own directory
    sp = _iu.spec_from_file_location('gtlib', f)
    m = _iu.module_from_spec(sp)
    sp.loader.exec_module(m)
    sys.modules.setdefault('gtlib', m)
    return m


def node_floor(rpc, floor=RI.PRUNED_FLOOR):
    """R34 GT-B88: the floor a read on THIS node must respect: 0 on a private sim chain (floor 0: no pruned history),
    else max(floor, gtlib.node_floor) = max(floor, PRUNED_FLOOR, the node's own GetInfo.prunedheight). Node 2 is pruned
    to 7,930,057: a static 7,498,540 would ask it for state it no longer holds."""
    if not floor:
        return 0
    return max(int(floor), int(_gtlib().node_floor('node', lambda hp, m, p=None: rpc(m) if p is None else rpc(m, p))))


def refuse(lo, hi, tip, floor=RI.PRUNED_FLOOR):
    """the refusal text for a range, or None (floor 0 only on a private sim chain, where there is no pruned history).
    Pure."""
    if lo < floor:
        return f'from {lo} is below the pruned floor {floor}'
    if hi < lo:
        return 'upto < from'
    if hi - lo + 1 > MAX_SPAN:
        return f'span {hi - lo + 1} > {MAX_SPAN}'
    if hi > tip - SETTLE:
        return f'upto {hi} is not settled (tip {tip}, needs {SETTLE} blocks below)'
    return None


def fetch(rpc, lo, hi):
    out = []
    for h in range(lo, hi + 1):
        bh = rpc('DERO.GetBlock', {'height': h})['block_header']
        out.append({'height': int(bh['height']), 'hash': bh['hash'], 'topoheight': int(bh['topoheight']),
                    'miners': list(bh.get('miners') or []), 'reward': int(bh.get('reward', 0))})
    return out


def compute(task, lo, hi, rpc=None, root=RI.ROOT, floor=RI.PRUNED_FLOOR, scids=None, topo=None):
    """tasks 1-2 (4-5) over heights [lo, hi]; tasks 3 and 6 over `scids` at topoheight `topo` (lo/hi unused). The floor
    is the node's own (node_floor, R34 GT-B88); floor 0 = the private sim chain."""
    rpc = rpc or RI.Rpc()
    floor = node_floor(rpc, floor)
    if task in TOPO_TASKS:
        tip_topo = int(rpc('DERO.GetInfo')['topoheight'])
        topo = int(topo if topo is not None else -1)
        why = refuse_topo(topo, tip_topo, scids, floor)
        if why:
            return None, why
        try:
            if task == 6:
                ans, summ = storage_answer(fetch_storage(rpc, scids, topo))
            else:
                ans, summ = turnstile_answer(fetch_balances(rpc, scids, topo))
        except RuntimeError as ex:       # r34c GT-B53: sc_node_read.NotInstalled / GetSCError
            return None, str(ex)
        return {'task': task, 'name': TASKS[task], 'topoheight': topo, 'scids': norm_scids(scids), 'answer': ans,
                'summary': summ, 'tip_topoheight': tip_topo}, None
    tip = int(rpc('DERO.GetInfo')['height'])
    why = refuse(lo, hi, tip, floor)
    if why:
        return None, why
    if task in (4, 5) and ST is not None:          # r34 WS3: the sentinel tasks
        summ, ans = ST.compute(task, lo, hi, rpc, root=root, cross=(task == 5))
        return {'task': task, 'name': TASKS[task], 'from': lo, 'upto': hi, 'answer': ans, 'summary': summ, 'tip': tip}, None
    blocks = fetch(rpc, lo, hi)
    if task == 1:
        ans, summ = headers_answer(blocks), {'blocks': len(blocks)}
    elif task == 2:
        ans, summ = emission_answer(blocks, RI.constants(root)[0])
    else:
        return None, f'unknown task {task}'
    return {'task': task, 'name': TASKS[task], 'from': lo, 'upto': hi, 'answer': ans, 'summary': summ, 'tip': tip}, None


# ---- r34 WS3: the task-3 SCID list file and the node an answer came from
def ledger_path(network='mainnet', home=None):
    """the default task-3 SCID list: GT_LEDGER_SCIDS, else <GT_HOME>/ledger/scids_<network>.txt (private, never in the
    tree; the WS4 ledger writes it). Pure apart from the environment."""
    import os
    if os.environ.get('GT_LEDGER_SCIDS'):
        return Path(os.environ['GT_LEDGER_SCIDS'])
    base = Path(home or os.environ.get('GT_HOME') or Path.home() / 'derohe-persist' / 'gt-sim')
    return base / 'ledger' / f'scids_{network}.txt'


def read_scid_file(path):
    """the SCIDs of a list file (one per line, '#' comments), normalised as task 3 does. Pure apart from the read."""
    return norm_scids(ln.split('#', 1)[0].strip() for ln in Path(path).read_text().splitlines())


def scid_list_hash(scids):
    """the published digest of a task-3 list: sha256 of the normalised SCIDs joined by newlines (gt_cycle
    turnstile_record uses the same). Pure."""
    return hashlib.sha256('\n'.join(norm_scids(scids)).encode()).hexdigest()


def _host(addr):
    """the host part of 'host:port' / '[v6]:port' / a bare host (node2_check.host_of restated). Pure."""
    t = str(addr or '').strip()
    if t.startswith('['):
        return t[1:t.find(']')] if ']' in t else t[1:]
    return t.rsplit(':', 1)[0] if t.count(':') == 1 else t


def peer_digest(rpc):
    """R34 GT-B103: the node's peer set as a frozenset of sha256(host), IN MEMORY only (never written: seal() turns it into
    a per-round group label and an overlap count); None when the node does not serve DERO.GetPeerInfo (it is loopback-only)
    or lists no peer."""
    try:
        pi = rpc('DERO.GetPeerInfo') or {}
    except Exception:  # noqa: BLE001 — a node without the method has no peer evidence; never a failure of the round
        return None
    hs = frozenset(hashlib.sha256(_host(p.get('address')).encode()).hexdigest() for p in pi.get('peers') or []
                   if isinstance(p, dict) and p.get('address'))
    return hs or None


def treehash_at(rpc, topo, key):
    """R34 GT-B103: the balance treehash at topoheight `topo` (GetEncryptedBalance of a registered `key`, its 'treehash';
    the key is only sent to the node's read-only RPC, never written), 12 hex, or None when not readable."""
    if not key:
        return None
    try:
        r = rpc('DERO.GetEncryptedBalance', {'address': key, 'topoheight': int(topo)}) or {}
    except Exception:  # noqa: BLE001 — recorded as not read, never a failure of the round
        return None
    return str(r.get('treehash') or '')[:12].lower() or None


def node_fingerprint(rpc, upto, now=None, key=None):
    """what a cycle record keeps of the node that computed an answer (no host, no address). chain: version, topoheight,
    hash at `upto` (12 hex), tip treehash (12 hex), treehash at upto (12 hex, when `key` is given: R34 GT-B103), tip-block
    age in seconds (the tip block's own timestamp; GetInfo cannot show lag); ident: started_at (now - uptime, 10 s
    buckets), prunedheight, white/grey peer-list sizes, network (recorded, never compared: R34 GT-B103), and `_peers`
    (the in-memory peer digest; seal() before writing)."""
    import time as _t
    now = int(now if now is not None else _t.time())
    gi = rpc('DERO.GetInfo')
    tip = rpc('DERO.GetBlockHeaderByTopoHeight', {'topoheight': int(gi['topoheight'])}).get('block_header') or {}
    at = rpc('DERO.GetBlock', {'height': int(upto)}).get('block_header') or {}     # (derod serves no ...ByHeight)
    fp = {'chain': {'version': str(gi.get('version')), 'topoheight': int(gi.get('topoheight') or 0),
                    'hash_at_upto': str(at.get('hash') or '')[:12], 'treehash': str(gi.get('treehash') or '')[:12],
                    'topo_at_upto': int(at.get('topoheight') or upto),
                    'treehash_at_upto': treehash_at(rpc, at.get('topoheight') or upto, key) if key else None,
                    'tip_age_s': max(0, now - int(tip.get('timestamp') or 0) // 1000)},
          'ident': {'started_at': (now - int(gi.get('uptime') or 0)) // 10 * 10, 'prunedheight': int(gi.get('prunedheight') or 0),
                    'white': int(gi.get('white_peerlist_size') or 0), 'grey': int(gi.get('grey_peerlist_size') or 0),
                    'network': str(gi.get('network'))}}     # kept for readers (node2_check); never compared (GT-B103)
    peers = peer_digest(rpc)
    if peers is not None:
        fp['ident']['_peers'] = peers
        fp['ident']['peers'] = len(peers)
    return fp


IDENT_SLACK_S = 20     # two reads of one node's start time differ by at most the read gap plus a 10 s bucket
PEER_SAME = 0.5        # one node read twice keeps most of its peers; a relay forwards the SAME set; node 2 shares none (A5)


def _peer_share(ia, ib):
    """the overlap of two in-memory peer digests over the smaller set, or None when either is missing. Pure."""
    pa, pb = ia.get('_peers'), ib.get('_peers')
    if not pa or not pb:
        return None
    return len(pa & pb) / min(len(pa), len(pb))


def separation(a, b, slack=IDENT_SLACK_S):
    """R34 GT-B103: how two fingerprints compare: (same, basis). basis 'peers' when a peer digest (raw `_peers`, or the
    sealed per-round `peer_set` label) decided; else the ident fields that differ: 'start+pruned', 'start-only',
    'pruned-only', or 'ident' (same). `network` is not compared (it is "" on both live nodes). Pure."""
    ia, ib = (a or {}).get('ident') or {}, (b or {}).get('ident') or {}
    sh = _peer_share(ia, ib)
    if sh is not None:
        return sh >= PEER_SAME, 'peers'
    if ia.get('peer_set') is not None and ib.get('peer_set') is not None:
        return ia['peer_set'] == ib['peer_set'], 'peers'
    ds = abs(int(ia.get('started_at', 0)) - int(ib.get('started_at', 0))) > slack
    dp = ia.get('prunedheight') != ib.get('prunedheight')
    if not ds and not dp:
        return True, 'ident'
    return False, 'start+pruned' if ds and dp else ('start-only' if ds else 'pruned-only')


def same_node(a, b, slack=IDENT_SLACK_S):
    """True when two fingerprints are one node: the peer digest decides when both carry one (R34 GT-B103), else the same
    start time (within slack) and pruned height. Peer-list sizes move, so they never split one node in two. Pure."""
    ia, ib = (a or {}).get('ident') or {}, (b or {}).get('ident') or {}
    if not ia or not ib:
        return False
    return separation(a, b, slack)[0]


def _groups(fps):
    groups = []
    for f in fps or []:
        if not (f or {}).get('ident'):
            continue
        if not any(same_node(f, g) for g in groups):
            groups.append(f)
    return groups


def nodes_distinct(fps):
    """the number of distinct nodes among fingerprints (greedy grouping by same_node; a fingerprint without an ident
    part counts as unknown and never as a node). Pure."""
    return len(_groups(fps))


def weak_distinct(fps):
    """R34 GT-B103: True when two of the counted nodes are told apart by ONE rewritable ident field only (start time or
    pruned height) and no peer digest: a relay that rewrites that field would be counted as a second node. Pure."""
    g = _groups(fps)
    return any(separation(x, y)[1] in ('pruned-only', 'start-only') for i, x in enumerate(g) for y in g[i + 1:])


def chain_agree(fps, require_tree=False):
    """True when every node reports the same hash at upto and (R34 GT-B103) the same balance treehash at upto (a
    different value is a fork, eclipse or corrupt-state signal). R35 GT-B127: a comparison counts only fields EVERY node
    reported: when some fingerprints carry treehash_at_upto and others do not, the tree hash was not compared and the
    answer is None (unknown, never agreement); require_tree (mainnet) gives None also when no node reported it. False
    on any difference. Pure."""
    fl = [f for f in fps or [] if f]
    hs = {(f.get('chain') or {}).get('hash_at_upto') for f in fl}
    tv = [(f.get('chain') or {}).get('treehash_at_upto') for f in fl]
    th = set(tv) - {None}
    if len(hs) > 1 or len(th) > 1:
        return False
    if None in tv and (th or require_tree):
        return None
    return True


def seal(fps):
    """R34 GT-B103: the fingerprints as a record may keep them: each in-memory peer digest is replaced by `peer_set`, the
    index of its peer group in THIS round (a label, not a hash), and the round gets the pairwise peer overlap counts
    {'a~b': n}. -> (sealed {name: fp}, overlaps). Pure."""
    names = [n for n in fps if (fps[n] or {}).get('ident', {}).get('_peers')]
    labels, reps = {}, []
    for n in names:
        p = fps[n]['ident']['_peers']
        for i, q in enumerate(reps):
            if len(p & q) / min(len(p), len(q)) >= PEER_SAME:
                labels[n] = i
                break
        else:
            labels[n] = len(reps)
            reps.append(p)
    over = {f'{a}~{b}': len(fps[a]['ident']['_peers'] & fps[b]['ident']['_peers'])
            for i, a in enumerate(names) for b in names[i + 1:]}
    out = {}
    for n, f in fps.items():
        g = json.loads(json.dumps({k: v for k, v in (f or {}).items() if k != 'ident'}))
        g['ident'] = {k: v for k, v in ((f or {}).get('ident') or {}).items() if not k.startswith('_')}
        if n in labels:
            g['ident']['peer_set'] = labels[n]
        out[n] = g
    return out, over


def detection_entry(fps, require_tree=False):
    """R34 GT-B102/B103: the detection facts of one round from its revealers' fingerprints (sealed or not). R35 GT-B127:
    detection_capable needs chain_agree True (None, a tree hash one node did not report, is not capable). Pure."""
    fl = [f for f in (fps or {}).values() if f]
    n = nodes_distinct(fl)
    ag = chain_agree(fl, require_tree) if fl else None
    return {'nodes_distinct': n, 'chain_agree': ag, 'weak_distinct': weak_distinct(fl),
            'detection_capable': n >= 2 and ag is True}


# ---- R34 GT-B101: the lying-node drill D-NODE (sim / in-process only)
PERTURB = {1: ('DERO.GetBlock', 'hash'), 2: ('DERO.GetBlock', 'reward'), 3: ('DERO.GetSC', 'balance'),
           6: ('DERO.GetSC', 'stringkeys')}


def _alter(v):
    """one value changed: a number + 1, a hex string with its last digit flipped, a dict with one marker key added."""
    if isinstance(v, bool):
        return not v
    if isinstance(v, int):
        return v + 1
    if isinstance(v, str):
        return (v[:-1] + ('0' if v[-1:] != '0' else '1')) if v else '0'
    if isinstance(v, dict):
        return dict(v, d_node='1')
    return v


def perturbed_rpc(rpc, task, at=None):
    """R34 GT-B101: `rpc` with ONE value of what it serves altered, the value task `task` reads (PERTURB): the block
    hash / reward of height `at` (tasks 1/2; default every height read), the GetSC balance / storage (tasks 3/6). Every
    other call passes through unchanged. In-process only: the node itself is never touched."""
    method, field = PERTURB[int(task)]

    def call(m, p=None):
        r = rpc(m, p) if p is not None else rpc(m)
        if m != method:
            return r
        r = json.loads(json.dumps(r))
        if method == 'DERO.GetBlock':
            bh = r.get('block_header') or {}
            if at is None or int(bh.get('height', -1)) == int(at):
                bh[field] = _alter(bh.get(field))
        else:
            r[field] = _alter(r.get(field))
        return r
    call.perturbed = (method, field, at)
    return call


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--task', type=int, required=True, choices=sorted(TASKS))
    ap.add_argument('--from', dest='lo', type=int, default=None, help='tasks 1-2: first height')
    ap.add_argument('--upto', dest='hi', type=int, default=None, help='tasks 1-2: last height')
    ap.add_argument('--scids', default='', help='tasks 3 / 6: comma-separated 64-hex SCIDs')
    ap.add_argument('--topoheight', type=int, default=None, help='tasks 3 / 6: the settled topoheight')
    ap.add_argument('--scids-file', default=None, help='task 3: a SCID list file (default: the network ledger list)')
    ap.add_argument('--rpc', default=None, help='r34 WS3: this node\'s read-only JSON-RPC URL (node diversity)')
    a = ap.parse_args(argv)
    if a.task in TOPO_TASKS and not a.scids:
        f = Path(a.scids_file) if a.scids_file else ledger_path()
        if f.exists():
            a.scids = ','.join(read_scid_file(f))
    if a.task in (1, 2, 4, 5) and (a.lo is None or a.hi is None):
        ap.error(f'task {a.task} needs --from and --upto')
    if a.task in TOPO_TASKS and (a.topoheight is None or not a.scids):
        ap.error(f'task {a.task} needs --scids and --topoheight')
    try:
        out, why = compute(a.task, a.lo, a.hi, rpc=RI.Rpc(url=a.rpc) if a.rpc else None, scids=a.scids.split(','),
                           topo=a.topoheight)
        if out and a.task in TOPO_TASKS:
            out['scids_sha256'] = scid_list_hash(out.pop('scids'))   # the list itself is never printed
    except (RuntimeError, OSError) as e:
        print(f'audit_tasks: RPC error {type(e).__name__}')
        return 3
    if why:
        print(f'audit_tasks: refused: {why}')
        return 2
    text = json.dumps(out, sort_keys=True)
    if RI.ADDR_RX.search(text):
        print('audit_tasks: refused: an address would be printed')
        return 6
    print(text)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
