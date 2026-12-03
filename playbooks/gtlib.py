"""gtlib.py — r32 shared library of the game-theory playbooks (artifacts/dero-game-theory-rft.md §6, D-GT-1/D-GT-2).

No LLM, stdlib only, python3 -I. Everything a playbook does goes through here: the network table, the ban guard, the
JSONL event log, the JSON-RPC clients (daemon and wallet), and process control limited to the processes the playbook
itself started (pidfile + basename check; a foreign pid is never signalled).
"""
import base64, datetime, hashlib, json, os, re, secrets, signal, subprocess, sys, time, urllib.error, urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
HOME = Path.home()
GT_HOME = Path(os.environ.get('GT_HOME') or HOME / 'derohe-persist' / 'gt-sim')
WALLETS = Path(os.environ.get('GT_WALLETS') or HOME / 'dero-wallets' / 'gt')
BIN = GT_HOME / 'bin'
MAINNET_DATA = HOME / 'dero-data'                     # the user's mainnet chain: never written, never a --data-dir

sys.path.insert(0, str(ROOT / 'harness' / 'gametheory'))
import banguard  # noqa: E402

# the networks. sim: cmd/simulator (difficulty 1, --noautomine, opt-in loopback getwork); testnet: an isolated
# derod --testnet with its own data dir (no peers); mainnet: the user's live node, read-only unless --mainnet-confirm
NETWORKS = {
    'sim': {'testnet': True, 'daemon': '127.0.0.1:47102', 'getwork': '127.0.0.1:47100', 'explorer': '127.0.0.1:47180',
            'wallet_base': 47200, 'spends_real_dero': False},
    # r34 INF-P10: the isolated testnet of testnet/gt-testnet (node0 of `gt-testnet up --dir <scratch>/gt-testnet
    # --derod <bin>/derod --nodes 2 --port 47500`: getwork first+0, RPC first+2; stop with `gt-testnet down --dir ...`).
    # Its wallets sit at 47600+ so they never take a port of the node plan (47500..47519 for 2 nodes).
    'testnet': {'testnet': True, 'daemon': '127.0.0.1:47502', 'getwork': '127.0.0.1:47500', 'explorer': None,
                'wallet_base': 47600, 'spends_real_dero': False},
    # mainnet getwork: the local derod's (the miner path runs only behind --mainnet-confirm, which the USER passes)
    'mainnet': {'testnet': False, 'daemon': '127.0.0.1:10102', 'getwork': '127.0.0.1:10100', 'explorer': None,
                'wallet_base': 47800, 'spends_real_dero': True},
}

# the R32 mechanism parameters per network: the sim chain makes ~6 blocks/s, so its windows are wider in blocks
PARAMS = {
    'sim': {'attest': {'bond': 100000, 'reward': 100, 'window': 240, 'commitw': 120, 'revealw': 120, 'maxmb': 9,
                       'slash': 10, 'minstake': 100000},
            'service': {'fee': 1000, 'rho': 50, 'boost': 100, 'epoch': 300, 'minmat': 100},
            'prize': {'rbond': 10000, 'commitw': 150, 'revealw': 150, 'maxn': 32, 'boost': 100, 'minmat': 100}},
}
# r34 INF-P10: a real testnet entry, not an alias of the sim table (an alias let --network testnet run as the sim under
# a testnet label). The isolated testnet mines at real testnet difficulty, so it starts from the sim windows (a copy).
PARAMS['testnet'] = json.loads(json.dumps(PARAMS['sim']))
PARAMS['mainnet'] = {'attest': {'bond': 100000, 'reward': 100, 'window': 200, 'commitw': 100, 'revealw': 100,
                                'maxmb': 9, 'slash': 10, 'minstake': 100000},
                     'service': {'fee': 1000, 'rho': 50, 'boost': 100, 'epoch': 400, 'minmat': 100},
                     'prize': {'rbond': 10000, 'commitw': 100, 'revealw': 100, 'maxn': 32, 'boost': 100, 'minmat': 100}}

# the pipeline's enhancement stage writes the derived parameters (playbooks/params_r32.json); they override the table
_GEN = HERE / 'params_r32.json'
if _GEN.exists():
    for _net, _p in json.loads(_GEN.read_text()).get('params', {}).items():
        PARAMS[_net] = {k: {kk: vv for kk, vv in v.items()} for k, v in _p.items() if k in ('attest', 'service', 'prize')}
# R33 GT-A06: gt_prize entry fee (non-refundable, burned in v3.1) and minimum principal; SetFees(fee, minp) before
# Freeze. Defaults = the contract's Initialize values; params_r32.json may not carry them, so they are set here.
for _net in PARAMS:
    PARAMS[_net]['prize'].setdefault('fee', 1000)
    PARAMS[_net]['prize'].setdefault('minp', 1000)
# r32a: the gt_audit bounty game (gametheory/contracts/gt_audit.bas). The auditor bond is frozen at SetParams for the whole
# ladder; sizing.plan_n_wallet sizes it at 2 calls' fees (a lazy wrong answer costs more than one Enter).
for _net in PARAMS:
    PARAMS[_net].setdefault('audit', {'bond': 600, 'commitw': 20, 'revealw': 20, 'maxn': 8})
    # r34r3 port (gt_audit v3.1 GA34R-02 / v3.2 D-GT-41): SetFees(efee) before Freeze; efee >= 1 (0 is refused) is only
    # the floor of every round's entry fee efee_r = max(efee, ceil(bounty / maxn)). The cycle sets the minimum 1, so
    # efee_r = ceil(bounty / maxn): that term alone closes the full Sybil fill (RR2-01), and a higher efee would only cut
    # the honest auditor's net (the Initialize value 1000 would make the 6000-bounty ladder step a loss; sizing.AUDIT_EFEE).
    PARAMS[_net]['audit'].setdefault('efee', 1)


def audit_sponsor_commit(answer, salt):
    """gt_audit Post: HEX(SHA256(answer + ":" + salt)) — the sponsor's hidden answer. Pure."""
    return hashlib.sha256(f'{answer}:{salt}'.encode()).hexdigest()


_B32 = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'


def _b32_polymod(values):
    g = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        for i in range(5):
            chk ^= g[i] if (b >> i) & 1 else 0
    return chk


def _b32_hrp(h):
    return [ord(x) >> 5 for x in h] + [0] + [ord(x) & 31 for x in h]


def mainnet_form(address):
    """the dero1... form of a DERO address (BIP-173 bech32: same data, hrp 'dero', checksum recomputed). Why: gt_audit
    binds a commit to ADDRESS_STRING(SIGNER()), which always encodes the MAINNET form (dvm/dvm_functions.go:358 ->
    rpc.NewAddressFromKeys, Mainnet: true, rpc/address.go:196-198); on a sim/testnet chain a wallet reports deto1...,
    so the r32a sim pre-flight's auditors bound the wrong string and every reveal failed. Raises on a bad checksum. Pure."""
    return network_form(address, 'dero')


def network_form(address, hrp_to):
    """the same address under another bech32 hrp ('dero' mainnet, 'deto' sim/testnet): same data, checksum recomputed.
    Raises on a bad checksum. Pure."""
    a = address.strip().lower()
    hrp, _, rest = a.rpartition('1')
    data = [_B32.index(c) for c in rest]
    if _b32_polymod(_b32_hrp(hrp) + data) != 1:
        raise ValueError('bad bech32 checksum')
    if hrp == hrp_to:
        return a
    payload = data[:-6]
    pm = _b32_polymod(_b32_hrp(hrp_to) + payload + [0] * 6) ^ 1
    return hrp_to + '1' + ''.join(_B32[c] for c in payload + [(pm >> 5 * (5 - i)) & 31 for i in range(6)])


def address_key(address):
    """the 33-byte compressed public key inside a DERO address (bech32 data = [1] + key [+ arguments], rpc/address.go:58).
    Raises on a bad checksum. Pure."""
    a = address.strip().lower()
    hrp, _, rest = a.rpartition('1')
    data = [_B32.index(c) for c in rest]
    if _b32_polymod(_b32_hrp(hrp) + data) != 1:
        raise ValueError('bad bech32 checksum')
    acc, bits, out = 0, 0, []
    for v in data[:-6]:                                   # 5-bit groups -> bytes (convertbits 5 -> 8, no padding)
        acc, bits = (acc << 5) | v, bits + 5
        while bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xff)
    if len(out) < 34 or out[0] != 1:
        raise ValueError('not a DERO address payload')
    return bytes(out[1:34])


def _audit_answer_ok(answer):
    """gt_audit v3: an answer is exactly 64 lower-case hex characters (RevealSponsor/Reveal: STRLEN == 64 and
    HEX(HEXDECODE(answer)) == answer). Pure."""
    return isinstance(answer, str) and len(answer) == 64 and all(c in '0123456789abcdef' for c in answer)


def audit_sponsor_commit_v3(answer, a, salt):
    """gt_audit v3 Post: HEX(SHA256(answer + ":" + ITOA(a) + ":" + salt)), bound to the round a
    (gametheory/contracts/gt_audit_commit.md v3; gt_audit.bas RevealSponsor:100). A v2 commit never opens on v3. Pure."""
    if not _audit_answer_ok(answer):
        raise ValueError('gt_audit v3 answer must be 64 lower-case hex characters')
    return hashlib.sha256(f'{answer}:{int(a)}:{salt}'.encode()).hexdigest()


def audit_commit_v3(answer, a, salt, address):
    """gt_audit v3 Enter: HEX(SHA256(answer + ":" + ITOA(a) + ":" + salt + ":" + ADDRESS_STRING(SIGNER()))), bound to
    the round and to the auditor's mainnet-form address (gt_audit.bas Reveal:120). Pure."""
    if not _audit_answer_ok(answer):
        raise ValueError('gt_audit v3 answer must be 64 lower-case hex characters')
    return hashlib.sha256(f'{answer}:{int(a)}:{salt}:{mainnet_form(address)}'.encode()).hexdigest()


def audit_efee_r(bounty, maxn, efee, ver=33):
    """gt_audit v3.2 (D-GT-41) round entry fee, stored by Post as a<n>_efee: max(efee, ceil(bounty / maxn)). The Enter
    deposit is exactly bond + efee_r; a client reads a<n>_efee from the SC and uses this only to check it.
    R34 closure (GT-B41 / RA1-03): gt_audit v3.4 (ver >= 34, gametheory/contracts/r34/gt_audit_v34.bas, storage "ver" 34)
    stores floor(bounty / maxn) + efee: efee is the non-recoverable price of a slot (a full squat costs maxn * efee).
    Pure."""
    if int(ver) >= 34:
        return int(bounty) // int(maxn) + int(efee)
    return max(int(efee), (int(bounty) + int(maxn) - 1) // int(maxn))


# R34 closure (GT-B83): gt_audit sources by version. v3.3 is the live mainnet code; v3.4 is a NEW SCID
# R36 GT-B162: v3.5 (gametheory/contracts/r35/gt_audit_v35.bas, storage "ver" 35, a NEW SCID) = v3.4 + the RA1-01 start anchor
AUDIT_SRC = {'3.3': 'gt_audit.bas', '3.4': 'r34/gt_audit_v34.bas', '3.5': 'r35/gt_audit_v35.bas'}
# R36 GT-B162: --audit-version string -> the contract's stored "ver" (v3.3 and earlier store none: audit_version 33)
AUDIT_VER = {'3.3': 33, '3.4': 34, '3.5': 35}


def audit_version(stringkeys):
    """33 for a gt_audit without "ver" (v3.3 and earlier), else the stored "ver" (34 for v3.4). Pure."""
    try:
        return int((stringkeys or {}).get('ver', 33) or 33)
    except (TypeError, ValueError):
        return 33


# r34d R4D-03: every mainnet gt_audit deployment that stores raw digests (no "ver": v3.3 and earlier), by 12-hex SCID
# prefix (run r32a-mainnet-ladder, r33-audit-3c, r34-mainnet-v3). gt_cycle.v33_revealed refuses a mainnet v3.4 Post
# unless it has read every one of them.
RAW_DIGEST_AUDITS_MAINNET = ('afca64cdafff', 'dea5d6bea280', '83414abe8c38')


def audit_revealed_triples(stringkeys):
    """r34c AUD3-01, r34d R4D-01/02/04: {(task, from, upto)} of EVERY round a<k>_ that a raw-digest gt_audit (v3.3 and
    earlier) has POSTED, revealed or not. A v3.4 answer is a one-way function of the raw digest, so a v3.4 round over
    such a triple is answerable by a copier as soon as the digest is public. A posted v3.3 round makes it public in
    ways a storage scan of reveals cannot bound: the sponsor's a<k>_sa, any auditor's a<k>_<j>_ans (sponsor withheld,
    R4D-01), a reveal that lands later inside the v3.4 commit window (R4D-02), or the argument of a reverted late
    Reveal / RevealSponsor (no storage at all, R4D-04). So a posted triple is enough. Pure."""
    sv, out = stringkeys or {}, set()
    for k in sv:
        if k.startswith('a') and k.endswith('_task') and k[1:-5].isdigit():
            p = k[:-4]
            try:
                out.add((int(sv[p + 'task']), int(sv[p + 'from']), int(sv[p + 'upto'])))
            except (KeyError, TypeError, ValueError):
                continue
    return out


def audit_runs(runs_dir, network):
    """r34d R4D-03: the run ids under runs_dir whose state.json is on `network` and holds an audit SCID. Pure (reads
    files only)."""
    out = []
    for st in sorted(Path(runs_dir).glob('*/state.json')):
        try:
            s = json.loads(st.read_text())
        except (OSError, ValueError):
            continue
        if s.get('network') == network and (s.get('scids') or {}).get('audit'):
            out.append(st.parent.name)
    return out


def varint_len(h):
    """bytes of the unsigned LEB128 varint of h (gt_pool v4 / gt_audit v3.5 hvl(h), capped at 5 as hvl is). Pure."""
    h = int(h)
    return 1 if h < 128 else 2 if h < 16384 else 3 if h < 2097152 else 4 if h < 268435456 else 5


def audit_v34_credits(blob_hex, ntx, h, m=10, ver=34):
    """{tag: credits} that gt_audit v3.4 Work / WorkParent(h) adds for this block, parsed exactly as its wproc does: the
    gt_pool v3 layout checks (varint tx count, miniblock count m, one tip), every miniblock must carry height h, final
    miniblocks and the all-zero tag never count. The credits land in w<h // pwin>_<tag>. Raises on a layout mismatch
    (the contract reverts). R36 GT-B162: ver >= 35 (gt_audit v3.5 wproc 115, the RA1-01 start anchor) also refuses a
    block whose miniblock-count offset q is not 112 + varint_len(h) (a non-standard header: accepted limit L1). Pure."""
    b = bytes.fromhex(blob_hex)
    ntx, m = int(ntx), int(m)
    if ntx > 280 or len(b) <= 32 * ntx + 48 * m + 47:
        raise ValueError('ntx above maxtx or block too short')
    p = len(b) - 32 * ntx - 1
    if ntx <= 127:
        if b[p] != ntx:
            raise ValueError('tx count byte')
    else:
        if b[p] != ntx // 128 or b[p - 1] != 128 + ntx % 128:
            raise ValueError('tx count varint')
        p -= 1
    q = p - 48 * m - 1
    if int(ver) >= 35 and q != 112 + varint_len(h):     # v3.5 wproc 115 (R36 GT-B162)
        raise ValueError(f'start anchor: miniblock count at {q}, want 112 + varint_len({int(h)}) = {112 + varint_len(h)}')
    if b[q] != m or b[q - 33] != 1:
        raise ValueError('miniblock count / tip count')
    out = {}
    for i in range(m):
        x = b[q + 1 + 48 * i: q + 1 + 48 * (i + 1)]
        if int.from_bytes(x[3:8], 'big') != int(h):
            raise ValueError(f'miniblock {i} is not of height {h}')
        if x[0] & 0x0f != 1:            # wproc 235 (AUD1-07): a miniblock version other than 1 refuses the block
            raise ValueError(f'miniblock {i} version {x[0] & 0x0f} != 1')
        if x[0] in (0x21, 0x31, 0x61, 0x71, 0xa1, 0xb1, 0xe1, 0xf1):
            continue
        t = x[32:40].hex()
        if t != '0' * 16:
            out[t] = out.get(t, 0) + 1
    return out


def audit_pw_max(pwin=400, mcount=10):
    """gt_audit v3.4 SetWork bound (AUD1-01): pw <= pwin * (mcount - 1), the credits ONE tag can hold in one full epoch
    (every non-final miniblock of pwin blocks). The gate window is the round's epoch and the one before, and the epoch
    before is complete at any Post height, so a pw at this bound is attainable wherever Post falls. Pure."""
    return int(pwin) * (int(mcount) - 1)


def audit_answer_v34(digest, scid, a):
    """gt_audit v3.4 answer (AUD1-04): the value every party commits and reveals is the task digest bound to the
    deployment and the round, HEX(SHA256(digest + ":" + scid + ":" + ITOA(a))) with scid the 64 lower-case hex SCID.
    A revealed answer of one deployment or round therefore says nothing about another one's (a copier needs the digest
    itself, which is never published on v3.4). The contract only compares strings; this rule lives in the tooling of
    the sponsor, the auditors and the verifier (gametheory/contracts/r34/gt_audit_v34.md COMMITS). Pure."""
    if not _audit_answer_ok(digest):
        raise ValueError('gt_audit digest must be 64 lower-case hex characters')
    sc = str(scid or '').lower()
    if len(sc) != 64 or any(c not in '0123456789abcdef' for c in sc):
        raise ValueError('gt_audit v3.4 answer binding needs the 64-hex SCID')
    return hashlib.sha256(f'{digest}:{sc}:{int(a)}'.encode()).hexdigest()


def audit_v34_gate(stringkeys, a, tag):
    """(credits, pw, ok) of gt_audit v3.4 Enter for the key with gt_pool tag `tag` in round a: credits = w<e>_<tag> +
    w<e-1>_<tag> with e = a<a>_start // pwin (the contract's wcred), pw = a<a>_pw (snapshot at Post); ok when pw == 0 or
    credits >= pw. Pure."""
    v = stringkeys or {}
    pw = int(v.get(f'a{a}_pw', 0) or 0)
    e = int(v.get(f'a{a}_start', 0) or 0) // int(v.get('pwin', 400) or 400)
    c = int(v.get(f'w{e}_{tag}', 0) or 0) + (int(v.get(f'w{e - 1}_{tag}', 0) or 0) if e > 0 else 0)
    return c, pw, pw == 0 or c >= pw


def audit_gs(bounty, maxn):
    """gt_audit v3.3 (RA1-01) guaranteed share, stored by Post as a<n>_gs: floor(bounty / maxn). Every paid share is at
    least gs, so this (never floor(bounty / n) at entry) is the share a client quotes. Pure."""
    return int(bounty) // int(maxn)


def pool_tag(address):
    """R33 gt_pool member tag: the first 8 bytes of SHA3-256(the 33-byte key), as 16 hex digits — the contract's
    HEX(SUBSTR(SHA3256(SIGNER()), 0, 8)) and the miner's --game-tag (vector: dvm/testdata/r33_tagvec.json). Tags 0000000000000000/ffffffffffffffff are refused by the pool."""
    return hashlib.sha3_256(address_key(address)).hexdigest()[:16]


def audit_commit(answer, salt, address):
    """gt_audit Enter: HEX(SHA256(answer + ":" + salt + ":" + ADDRESS_STRING(SIGNER()))) — bound to the auditor's own
    address, so a copied commit cannot be revealed by another wallet. Pure."""
    return hashlib.sha256(f'{answer}:{salt}:{mainnet_form(address)}'.encode()).hexdigest()


# R36 GT-B160: a newly registered miner wallet's miniblocks are refused ("unregistered miner") until the checking
# node's top is 25 topoheights past the registration: IsAddressHashValid(false, ...) reads the balance tree at
# top - 25 (blockchain/miner_block.go:627-633; measured by TestR35RegistrationLagPin: first valid at registration topo
# + 25, exactly). Peers check at their own top, which may lag ours by one, so a playbook waits one more: >= 26.
# (The parameter is named skip_cache but true is the path that USES the positive-answer cache.)
REGISTRATION_LAG_TOPO = 25
REGISTRATION_WAIT_TOPO = REGISTRATION_LAG_TOPO + 1


def miner_wallet_ready(registration_topo, top_topo):
    """R36 GT-B160: may a wallet registered at registration_topo mine at top_topo (every peer accepts its miniblocks)?
    True once top_topo - registration_topo >= REGISTRATION_WAIT_TOPO (26). Pure."""
    return int(top_topo) - int(registration_topo) >= REGISTRATION_WAIT_TOPO


def now():
    return datetime.datetime.now().astimezone().isoformat(timespec='seconds')


class Run:
    """One playbook run: <GT_HOME>/runs/<run_id>/ holds state.json (idempotence) and events.jsonl."""

    def __init__(self, run_id, network, dry_run=False, mainnet_confirm=False):
        if network not in NETWORKS:
            raise SystemExit(f'unknown network {network}')
        self.id, self.network, self.dry, self.mc = run_id, network, dry_run, mainnet_confirm
        self.net = NETWORKS[network]
        self.dir = GT_HOME / 'runs' / run_id
        self.dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.dir, 0o700)
        self.state_file = self.dir / 'state.json'
        self.state = json.loads(self.state_file.read_text()) if self.state_file.exists() else {
            'run_id': run_id, 'network': network, 'created': now(), 'steps': {}, 'wallets': {}, 'procs': {}, 'scids': {}}
        if self.state.get('network') != network:
            raise SystemExit(f'run {run_id} belongs to network {self.state.get("network")}')
        self.save()

    def save(self):
        tmp = self.state_file.with_suffix('.tmp')
        tmp.write_text(json.dumps(self.state, indent=1, sort_keys=True))
        tmp.replace(self.state_file)

    def event(self, kind, **kw):
        rec = dict(ts=now(), run=self.id, network=self.network, kind=kind, dry_run=self.dry, **kw)
        text = json.dumps(rec, sort_keys=True)
        if banguard.scan_text(text):
            raise banguard.BannedAddress('an event would carry a banned address; refused')
        with open(self.dir / 'events.jsonl', 'a') as f:
            f.write(text + '\n')
        # r34: flush, so a job's redirected stdout (earn.out) is current, not 8 KiB behind (earn.out sat 2.5 h behind
        # events.jsonl on 2026-11-23 while the job ran)
        print(f"[{rec['ts']}] {kind} " + ' '.join(f'{k}={v}' for k, v in kw.items() if k not in ('detail',))[:300], flush=True)
        return rec

    def done(self, step):
        return self.state['steps'].get(step, {}).get('status') == 'done'

    def mark(self, step, **kw):
        self.state['steps'][step] = dict(status='done', at=now(), **kw)
        self.save()

    # the mainnet rule (D-GT-1): anything that spends real DERO or starts/stops a mainnet miner is a USER action
    def user_action_gate(self, what, cmd):
        if self.net['spends_real_dero'] and not self.mc:
            self.event('user_action_required', what=what, cmd=cmd,
                       note='mainnet: pass --mainnet-confirm yourself to run this step (D-GT-1); nothing was done')
            return False
        if self.dry:
            self.event('dry_run', what=what, cmd=cmd)
            return False
        return True


# ---------------------------------------------------------------- JSON-RPC
# R34 GT-B88 (D-GT-75, 2026-11-22): a node-aware pruned floor. Node 1 is pruned to 7,498,540, node 2 to 7,930,057; a
# static 7,498,540 pointed at node 2 would ask it for state it no longer holds. Every read path that takes a height
# uses node_floor(rpc) = max(PRUNED_FLOOR, the node's own GetInfo.prunedheight) and refuses below it, before reading.
PRUNED_FLOOR = 7498540  # literal-ok: node 1's prunedheight, the standing floor (never read below it)


class BelowFloor(RuntimeError):
    pass


def node_floor(hostport, rpc=None):
    """max(PRUNED_FLOOR, the node's GetInfo.prunedheight). `rpc(hostport, method, params)` is injectable."""
    rpc = rpc or rpc_call
    info = rpc(hostport, 'DERO.GetInfo', None) or {}
    return max(PRUNED_FLOOR, int(info.get('prunedheight') or 0))


def floor_check(hostport, height, rpc=None, floor=None):
    """the floor, or BelowFloor when `height` is below it (nothing is read). `floor` skips the GetInfo when known."""
    f = floor if floor is not None else node_floor(hostport, rpc)
    if int(height) < f:
        raise BelowFloor(f'refused: height {int(height)} is below the node floor {f} at {hostport} '
                         f'(max(PRUNED_FLOOR {PRUNED_FLOOR}, the node prunedheight)); nothing read')
    return f


def rpc_call(hostport, method, params=None, timeout=30, retries=6, login=None):
    req_obj = {'jsonrpc': '2.0', 'id': '1', 'method': method}
    if params is not None:                    # derod refuses params on parameterless methods (-32602, r27 B132)
        req_obj['params'] = params
    body = json.dumps(req_obj).encode()
    hdr = {'Content-Type': 'application/json'}
    if login:
        hdr['Authorization'] = 'Basic ' + base64.b64encode(login.encode()).decode()
    last = None
    for i in range(retries):
        try:
            req = urllib.request.Request(f'http://{hostport}/json_rpc', body, hdr)
            d = json.load(urllib.request.urlopen(req, timeout=timeout))
            if d.get('error'):
                raise RuntimeError(f"{method}: {d['error']}")
            return d.get('result')
        except (urllib.error.URLError, ConnectionError, TimeoutError, json.JSONDecodeError) as e:
            last = e
            time.sleep(min(0.25 * 2 ** i, 4))
        except RuntimeError as e:
            msg = str(e)
            if 'rate' in msg.lower() or 'too many' in msg.lower():
                last = e
                time.sleep(min(0.25 * 2 ** i, 4))
                continue
            raise
    raise RuntimeError(f'{method} at {hostport}: {last}')



# R34 GT-B93 (D-GT-75, 2026-11-22): a read-only failover node 1 -> node 2, for four read methods only, each call logged
# with the node that answered. rpc_call is unchanged (one host, retries). A sequence that will SEND (a wallet transfer,
# SendRawTransaction, a GetGasEstimate as signer) wraps itself in send_sequence(): inside it rpc_read is refused, so a
# read that silently came from node 2 can never feed a send on node 1 (the reads of such a sequence use rpc_call,
# pinned to node 1).
READ_FAILOVER_METHODS = ('DERO.GetInfo', 'DERO.GetSC', 'DERO.GetBlock', 'DERO.GetBlockHeaderByTopoHeight')
NODE2_DAEMON = '127.0.0.1:20102'                     # node 2's read-only RPC (same Mac, its own datadir and peers)
READ_NODES = (NETWORKS['mainnet']['daemon'], NODE2_DAEMON)
# R35 GT-B134 (TN-03): the SECOND node of each network's two-node reads (gt_watch, sentinel_respond, audit_verify, the pool
# cycle's verify daemon): mainnet node 2; on the isolated testnet node1 of the default `gt-testnet up --port 47500`
# plan (node i RPC = 47502 + 10 i); the sim chain has one node.
SECOND_DAEMON = {'mainnet': NODE2_DAEMON, 'testnet': '127.0.0.1:47512', 'sim': None}


def second_daemon(network):
    """the second node (host:port) of `network`'s two-node reads, or None. Pure."""
    return SECOND_DAEMON.get(network)


def testnet_genesis_address(daemon, rpc=None):
    """R35 GT-B134: the address the testnet genesis registered (block 0's miner_tx miner_address, premined at genesis:
    the upstream testnet dev key), re-encoded as deto1. On a fresh isolated testnet it is the only registered key, so
    the registration miner mines to it until the playbook's wallets are registered. rpc(hostport, method, params)
    is injectable (default rpc_call)."""
    b = (rpc or rpc_call)(daemon, 'DERO.GetBlock', {'topoheight': 0})
    raw = bytes(json.loads(b['json'])['miner_tx']['miner_address'])
    if len(raw) != 33:
        raise ValueError('genesis miner_address is not a 33-byte key')
    return network_form(banguard.plain_mainnet(raw), 'deto')


def require_network(daemon, want, rpc=None):
    """R35 GT-B134: the GetInfo of `daemon` when it answers on network `want` (node_network), else SystemExit naming
    how to start it (a testnet playbook never starts or adopts a node of another network). Pure on rpc."""
    try:
        info = (rpc or rpc_call)(daemon, 'DERO.GetInfo', None)
    except (RuntimeError, OSError) as e:
        raise SystemExit(f'--network {want}: no node answers at {daemon} ({str(e)[:120]}); start the isolated testnet with '
                         '`gt-testnet up --dir <dir> --derod <bin> --nodes 3 --topology star --port 47500` and its '
                         'producer (`gt-testnet produce`)')
    got = node_network(info)
    if got != want:
        raise SystemExit(f'--network {want}: the node at {daemon} answers network {got or "unknown"}; nothing done')
    return info
READ_LOG = []                                        # [{ts, method, node, ok, tried, error}] of every rpc_read call
READ_LOG_MAX = 2000
_SEND_SEQ = []                                       # the open send sequences (labels), innermost last


class ReadRefused(RuntimeError):
    pass


class NetworkMismatch(ReadRefused):
    """R35 GT-B132: the node that would answer an rpc_read is not on the network the read is for (nothing is used)."""


# R35 GT-B132 (R35-GT7): a failover read could come from any node that answers at the configured host:port, also one
# started on another network (a testnet or simulator daemon on the same port after a swap). rpc_read now checks the
# answering node's DERO.GetInfo identity once per process per node: mainnet is testnet false and network not
# 'Simulator' (cmd/derod/rpc/rpc_dero_getinfo.go: testnet = Config.Name != Mainnet; network 'Simulator' only in
# simulator mode; mainnet answers network ''). An identity that cannot be told (no boolean testnet) is a mismatch.
_NET_VERIFIED = {}                                   # host:port -> the network its GetInfo proved (this process)


def node_network(info):
    """'mainnet' | 'testnet' | 'simulator' | None (unknown) from a DERO.GetInfo result. Pure."""
    if not isinstance(info, dict) or not isinstance(info.get('testnet'), bool):
        return None
    if str(info.get('network') or '').lower() == 'simulator':
        return 'simulator'
    return 'testnet' if info['testnet'] else 'mainnet'


def verify_node_network(hp, rpc, want='mainnet', info=None):
    """None when node hp is proven on `want` (cached per process), else NetworkMismatch. `info`: a GetInfo result the
    caller already holds (no extra call); else one DERO.GetInfo through rpc(hp, method, params)."""
    if _NET_VERIFIED.get(hp) == want:
        return None
    got = node_network(info if info is not None else rpc(hp, 'DERO.GetInfo', None))
    if got != want:
        raise NetworkMismatch(f'rpc_read: the node at {hp} answers network {got or "unknown"}, not {want}; nothing read from it')
    _NET_VERIFIED[hp] = want
    return None


class send_sequence:
    """`with gtlib.send_sequence('label'):` around a sequence that will send: rpc_read is refused inside it."""

    def __init__(self, label):
        self.label = str(label)

    def __enter__(self):
        _SEND_SEQ.append(self.label)
        return self

    def __exit__(self, *exc):
        if _SEND_SEQ and _SEND_SEQ[-1] == self.label:
            _SEND_SEQ.pop()
        elif self.label in _SEND_SEQ:
            _SEND_SEQ.remove(self.label)
        return False


def in_send_sequence():
    return _SEND_SEQ[-1] if _SEND_SEQ else None


def rpc_read(method, params=None, nodes=None, rpc=None, log=None, retries=2, timeout=30, network='mainnet'):
    """a read through node 1, failing over to node 2 (nodes, in order; default READ_NODES) on any error, for
    READ_FAILOVER_METHODS only. Every call is logged (log list, default READ_LOG) with the node that answered and the
    nodes tried. Refused (ReadRefused, nothing read) for any other method and inside a send_sequence. Returns the
    result; rpc(hostport, method, params, **kw) is injectable (default rpc_call).
    R35 GT-B132: each node's network is verified once per process (verify_node_network) before its answer is used; a
    node on another network raises NetworkMismatch (logged, never failed over past: a mis-wired node is an operator
    error to see, not a reason to read elsewhere). A GetInfo read verifies on its own result (no extra call)."""
    if method not in READ_FAILOVER_METHODS:
        raise ReadRefused(f'rpc_read: {method} is not a failover read ({", ".join(READ_FAILOVER_METHODS)}); use rpc_call')
    seq = in_send_sequence()
    if seq is not None:
        raise ReadRefused(f'rpc_read: refused inside the send sequence {seq!r} (its reads stay on node 1: rpc_call)')
    nodes = list(nodes or READ_NODES)
    rpc = rpc or (lambda hp, m, p: rpc_call(hp, m, p, timeout=timeout, retries=retries))
    log = READ_LOG if log is None else log
    tried, last = [], None
    for hp in nodes:
        tried.append(hp)
        try:
            if method != 'DERO.GetInfo':
                verify_node_network(hp, rpc, network)
            res = rpc(hp, method, params)
            if method == 'DERO.GetInfo':
                verify_node_network(hp, rpc, network, info=res)
        except NetworkMismatch as e:
            log.append({'ts': now(), 'method': method, 'node': None, 'ok': False, 'tried': tried, 'error': str(e)[:200],
                        'network_mismatch': hp})
            del log[:-READ_LOG_MAX]
            raise
        except Exception as e:  # noqa: BLE001 — the next node is tried; the error is logged
            last = e
            continue
        log.append({'ts': now(), 'method': method, 'node': hp, 'ok': True, 'tried': tried, 'failover': hp != nodes[0],
                    'network': network})
        del log[:-READ_LOG_MAX]
        return res
    log.append({'ts': now(), 'method': method, 'node': None, 'ok': False, 'tried': tried, 'error': str(last)[:200]})
    del log[:-READ_LOG_MAX]
    raise RuntimeError(f'rpc_read {method}: every node failed ({", ".join(tried)}): {last}')

def arg_u(name, v):
    """a DVM Uint64 argument; fail closed on a value outside [0, 2^64) (r32 run-8 lesson: Finalize(i=-1) reached the
    wallet as an undecodable param and came back as an opaque -32602 after 8 retries)."""
    v = int(v)
    if not 0 <= v < 1 << 64:
        raise ValueError(f'arg_u {name}={v}: outside Uint64')
    return {'name': name, 'datatype': 'U', 'value': v}


def arg_s(name, v):
    return {'name': name, 'datatype': 'S', 'value': str(v)}


def commit_vote(i, vote, salt, address, scid=None):
    """gt_attest CommitVote: HEX(SHA256(ITOA(i) + ":" + ITOA(vote) + ":" + salt + ":" + ADDRESS_STRING(SIGNER()))).
    R33 GT-A08: bound to the juror's own address (dero1... form, as audit_commit), so a copied commit cannot be revealed.
    R34c GT-B44 (gt_attest v4 only, gametheory/contracts/r34/gt_attest_v4.bas RevealVote:120): pass scid (the 64-hex
    SCID of the v4 deployment) and the preimage starts with HEX(SCID()) + ":"; scid=None is the v3 format, unchanged."""
    return commit_vote_str(i, vote, salt, mainnet_form(address), scid)


def commit_vote_str(i, vote, salt, addr_str, scid=None):
    """the gt_attest commit over an ADDRESS_STRING value as given (no bech32 conversion): v3 without scid, v4 with the
    lower-case 64-hex SCID first (dvm/r34_attest_v4_test.go at4CommitVote; vector TestR34CAttestV4CommitVector). Pure."""
    if scid is None:
        return hashlib.sha256(f'{i}:{vote}:{salt}:{addr_str}'.encode()).hexdigest()
    sc = str(scid).lower()
    if len(sc) != 64 or any(c not in '0123456789abcdef' for c in sc):
        raise ValueError('commit_vote: scid must be the 64-hex SCID of the v4 deployment')
    return hashlib.sha256(f'{sc}:{i}:{vote}:{salt}:{addr_str}'.encode()).hexdigest()


# R34c (GT-B60, SETTLED): an M1 claim's k counts the key's NORMAL miniblocks only. A block header's miners[] lists
# slots 0..8 by the miniblock KeyHash (the miner's key, each paid one share); slot 9 of a 10-miniblock block is the
# INTEGRATOR, written from Miner_TX.MinerAddress (cmd/derod/rpc/blockheader.go header_miners), i.e. the assembling
# node's --integrator-address (dev default), because the final miniblock's KeyHash is the block-header hash
# (blockchain/miner_block.go ConvertBlockToMiniblock). The final slot names no miner, so it never counts.
M1_RULE = 'normal'
M1_RULE_TEXT = 'k = normal miniblocks of the key (header slots 0..8); the final (integrator) slot 9 does not count'


def m1_slots(miners):
    """the header miners[] entries an M1 claim counts (GT-B60 rule): every slot but the final slot 9 of a block with
    >= 10 miniblocks. Pure."""
    ms = list(miners or [])
    return ms[:9] + ms[10:] if len(ms) >= 10 else ms


def claim_k_cap(k, sv, bond):
    """AUD-ATT4-R5-01 (gt_attest v4 r5): Claim refuses a bond k * bond above the stored per-claim cap `maxcb` (one
    watcher key must deposit exactly cb = k * bond to challenge, so maxcb bounds the capital one challenge needs). The
    claim is cut to floor(maxcb / bond) miniblocks: an under-claim is honest (it is never challenged) and the range is
    spent (lc). v3 storage has no maxcb: k is returned unchanged. Pure."""
    k = int(k)
    if not isinstance(sv, dict) or sv.get('maxcb') in (None, '') or int(bond or 0) <= 0:
        return k
    return max(0, min(k, int(sv['maxcb']) // int(bond)))


ATTEST_SRC = {3: 'gt_attest.bas', 4: 'r34/gt_attest_v4.bas'}   # R34c: v4 is a NEW SCID; v3 stays the live source


def attest_src(version):
    """the gt_attest source file (relative to gametheory/contracts) of --attest-version. Pure."""
    v = int(version or 3)
    if v not in ATTEST_SRC:
        raise ValueError(f'--attest-version must be one of {sorted(ATTEST_SRC)}')
    return ATTEST_SRC[v]


def attest_minfrom(v3_sv):
    """AUD-ATT4-R1-01: the v4 cutover height minfrom = one past the highest range any older gt_attest attested (the
    upto of every claim c<i>u in its storage; a signer's lc is its highest upto). v4 refuses Claim(from < minfrom), so
    a range an older version already attested cannot be minted again on v4. Pure."""
    sv = v3_sv or {}
    top = 0
    for i in range(int(sv.get('nc', 0) or 0)):
        u = sv.get(f'c{i}u')
        if u is not None and int(u) + 1 > top:
            top = int(u) + 1
    return top


def minfrom_ok(minfrom, height):
    """AUD-ATT4-R2-02: raise ValueError unless 1 <= minfrom <= height. gt_attest v4 Freeze refuses minfrom == 0 and
    SetMinFrom refuses h > BLOCK_HEIGHT(), so a call outside the bound would only revert and burn its fee; a v4 with no
    older deployment sets 1. Pure."""
    mf, h = int(minfrom), int(height)
    if mf < 1:
        raise ValueError('v4 minfrom must be >= 1: Freeze refuses minfrom 0 (AUD-ATT4-R2-02); set 1 without a predecessor')
    if mf > h:
        raise ValueError(f'v4 minfrom {mf} is above the chain height {h}: SetMinFrom refuses it (AUD-ATT4-R2-02)')
    return mf


def check_cutover(minfrom, v3_svs):
    """raise ValueError unless minfrom is above every range attested in each older gt_attest storage in v3_svs.
    Pure."""
    need = max([attest_minfrom(sv) for sv in (v3_svs or [])] or [0])
    if int(minfrom) < need:
        raise ValueError(f'v4 minfrom {minfrom} is below the cutover {need}: an older gt_attest already attested a range '
                         f'at or above it (AUD-ATT4-R1-01)')
    return need


def commit_num(n, salt):
    return hashlib.sha256(f'{n}:{salt}'.encode()).hexdigest()


def commit_num_v3(n, salt, address):
    """gt_prize v3 Enter (P3): HEX(SHA256(ITOA(n) + ":" + salt + ":" + ADDRESS_STRING(SIGNER()))) — bound to the
    entrant, so a copied commit cannot be revealed by another wallet (gametheory/contracts/gt_prize.bas Reveal:110).
    ADDRESS_STRING is always the mainnet form (mainnet_form). Pure."""
    return hashlib.sha256(f'{n}:{salt}:{mainnet_form(address)}'.encode()).hexdigest()


def service_commit_v3(doc, address, salt):
    """gt_service v3 Commit(h) (R34 SV-01 / GT-B6): h = HEX(SHA256(doc + ":" + ADDRESS_STRING(SIGNER()) + ":" + salt));
    Notarize(doc, salt) recomputes it for the signer in (commit height, commit height + rw] (gt_service.bas Notarize:60).
    Pure."""
    return hashlib.sha256(f'{doc}:{mainnet_form(address)}:{salt}'.encode()).hexdigest()


# r34 INF-G5: wallet writes (transfer / scinvoke) are sent once per HTTP attempt (retries=1, a client timeout is not
# resent blindly) and carry a per-action idempotency_key, so a resend after a timeout answers the first txid
# (walletapi/rpcserver/r34_preflight.go; a wallet without the option ignores the field).
WALLET_WRITE_METHODS = ('transfer', 'scinvoke')
IDEMPOTENCY_MAX = 128


def idempotency_key(*parts):
    """the per-action idempotency key: sha256 of the parts (round / run, step, entrypoint, args ...), 64 hex <= 128.
    The same parts give the same key (a retry of one action); any differing part gives another key. Pure."""
    k = hashlib.sha256('\x1f'.join(str(x) for x in parts).encode()).hexdigest()
    assert len(k) <= IDEMPOTENCY_MAX
    return k


class WalletRefused(RuntimeError):
    """R35 GT-B138 (TN-11): a deterministic wallet refusal: nothing was built or sent, and the same request would be
    refused again (retrying it only re-runs the daemon gas estimate). A RuntimeError, so every existing handler of a
    failed call still catches it."""


# the refusal classes (rpc_call formats a JSON-RPC error as "<method>: {'code': c, 'message': m}"). The R34 wallet
# preflight answers "preflight: the SC call fails in the daemon's simulator ..." / "preflight: the call needs N storage
# gas ..." (walletapi/rpcserver/r34_preflight.go); an answer that says the estimator was UNAVAILABLE (capacity, deadline,
# rate limit, transport: RPC35-06) is not a refusal of the call and stays retryable. The CODE -32098 is NOT a class:
# it is jrpc2's SystemError, the code of every untyped error a handler returns (vendor/github.com/creachadair/jrpc2/
# code/code.go FromError), so transient wallet errors ("could not obtain random ring member", "somehow the tx could not
# be built, please retry", "transaction not accepted by the daemon after 2 attempts") carry it too and stay retryable.
# The wallet spells "Insufficent funds" (walletapi/wallet_transfer.go:170).
_REFUSAL_RX = re.compile(r"preflight: the (?:SC )?call (?:fails|needs)|insuffici?ent (?:balance|funds)|offline mode"
                         r"|idempotency[_ ]key (?:reused|mismatch|misuse)|did u try sending more than you have", re.I)
_UNAVAILABLE_RX = re.compile(r'unavailable|deadline|capacity|rate.?limit|too many|timed? ?out|-32029|-32030', re.I)


_IDEM_USED_RX = re.compile(r'was already used for a different request \(txid ([0-9a-f]{64})\)')


def idempotent_txid(msg):
    """the txid a wallet names when it refuses an idempotency_key already recorded for another request digest
    (walletapi/rpcserver/r34_preflight.go lookup: "idempotency_key %q was already used for a different request (txid
    %s); nothing was sent"), else None. Pure."""
    m = _IDEM_USED_RX.search(str(msg or ''))
    return m.group(1) if m else None


def wallet_refusal(msg):
    """True when a wallet error message is a deterministic refusal (WalletRefused: never retried), False for a
    transport error, a timeout, a rate limit or an unavailable estimator (retried with the same idempotency key). Pure."""
    s = str(msg or '')
    return bool(_REFUSAL_RX.search(s)) and not _UNAVAILABLE_RX.search(s)


def wallet_retries(method, default=6):
    """rpc_call retries for a wallet method: 1 for a write (INF-G5), the default for a read. Pure."""
    return 1 if method in WALLET_WRITE_METHODS else default


# ---------------------------------------------------------------- records (r34 INF-H4)
def _recordfence():
    sys.path.insert(0, str(ROOT / 'harness/kit'))
    import recordfence  # noqa: E402
    return recordfence


_POOL_IDS = []


def load_pool_ids():
    """harness/gametheory/pool_ids.py (R34g-P3-F4: pool records hold labels; full SCIDs / tags resolve from the private
    run states), loaded by path"""
    if not _POOL_IDS:
        import importlib.util as _iu
        sp = _iu.spec_from_file_location('pool_ids', ROOT / 'harness/gametheory/pool_ids.py')
        m = _iu.module_from_spec(sp)
        sp.loader.exec_module(m)
        _POOL_IDS.append(m)
    return _POOL_IDS[0]


def write_record(rel, text):
    """a live job's record write goes to the record outbox (harness/kit/recordfence.write_record), never straight into
    the tree mid-run; regen_round ingests it. Returns the written path."""
    return Path(_recordfence().write_record(rel, text))


def runtime_records(pattern, root=None, box=None):
    """the union by name of harness/runtime/<pattern> in the tree and in the record outbox (the outbox copy wins: it
    is the newer, not yet ingested one); sorted by name. A reader of a LIVE_RECORDS shape must use this."""
    rf = _recordfence()
    out = {p.name: p for p in sorted(Path(root or ROOT).joinpath('harness/runtime').glob(pattern))}
    out.update({p.name: p for p in sorted(Path(box or rf.outbox()).joinpath('harness/runtime').glob(pattern))})
    return [out[k] for k in sorted(out)]


def runtime_record(rel, root=None, box=None):
    """the outbox copy of a record when it exists, else the tree's (a reader of e.g. gt_plan_mainnet.json)."""
    b = Path(box or _recordfence().outbox()) / rel
    return b if b.exists() else Path(root or ROOT) / rel


# ---------------------------------------------------------------- processes (own only)
def _argval(argv, flag):
    """the value after flag in an argv list (None when absent). Pure."""
    return argv[argv.index(flag) + 1] if flag in argv and argv.index(flag) + 1 < len(argv) else None


def wallet_holders(argv, ps_text):
    """R36 GT-B112 (2026-11-29): the pids of OTHER live `gt-wallet serve` processes that hold the same --file or the same
    --rpc-bind as argv. The B112 cycle started m1..m5 while the GT-B141 follower already served the same wallet files on
    the same ports: the second serve opened m1.db again and the cycle's calls reached the follower's wallet (login
    refused, 45 min of retries, nothing sent). ps_text: `ps -axo pid=,command=` output. Pure."""
    if Path(argv[0]).name != 'gt-wallet' or 'serve' not in argv:
        return []
    want = {('--file', _argval(argv, '--file')), ('--rpc-bind', _argval(argv, '--rpc-bind'))} - {('--file', None), ('--rpc-bind', None)}
    out = []
    for line in ps_text.splitlines():
        parts = line.split()
        if len(parts) < 3 or not parts[0].isdigit():
            continue
        cmd = parts[1:]
        i = next((k for k, x in enumerate(cmd) if Path(x).name == 'gt-wallet'), None)
        if i is None or 'serve' not in cmd[i:]:
            continue
        if any(_argval(cmd[i:], f) == v for f, v in want):
            out.append(int(parts[0]))
    return out


def start_proc(run, name, argv, cwd=None, env=None):
    """nohup-style start at nice 15; pid + argv basename recorded; idempotent (a live recorded pid is kept). R36: a
    gt-wallet serve whose wallet file or RPC port another live gt-wallet serve holds is refused (wallet_holders)."""
    p = run.state['procs'].get(name)
    if p and pid_alive(p['pid'], p['exe']):
        run.event('proc_kept', name=name, pid=p['pid'])
        return p['pid']
    exe = Path(argv[0]).name
    if not exe.startswith('gt-'):
        raise SystemExit(f'refusing to start {exe}: playbooks start only gt-* binaries')
    held = wallet_holders(argv, subprocess.run(['ps', '-axo', 'pid=,command='], capture_output=True, text=True,
                                               timeout=10).stdout) if exe == 'gt-wallet' else []
    if held:
        run.event('wallet_in_use', name=name, pids=held)
        raise SystemExit(f'refusing to start {name}: its wallet file or RPC port is held by gt-wallet pid(s) {held} '
                         f'(another playbook serves it; stop that job first, e.g. follower.py stop)')
    log = open(run.dir / f'{name}.out', 'ab')
    pr = subprocess.Popen(['nice', '-n', '15'] + argv, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                          cwd=cwd or run.dir, env=env, start_new_session=True)
    run.state['procs'][name] = {'pid': pr.pid, 'exe': exe, 'started': now()}
    run.save()
    run.event('proc_started', name=name, pid=pr.pid, exe=exe)
    return pr.pid


def pid_alive(pid, exe):
    """True only if pid runs and its command basename is exe (a recycled pid of another program is not ours)."""
    try:
        out = subprocess.run(['ps', '-p', str(pid), '-o', 'comm='], capture_output=True, text=True, timeout=5).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return False
    return bool(out) and Path(out).name == exe


def stop_proc(run, name, wait_s=15):
    p = run.state['procs'].get(name)
    if not p:
        return False
    if pid_alive(p['pid'], p['exe']):
        os.kill(p['pid'], signal.SIGTERM)
        t0 = time.time()
        while time.time() - t0 < wait_s and pid_alive(p['pid'], p['exe']):
            time.sleep(0.2)
        if pid_alive(p['pid'], p['exe']):
            os.kill(p['pid'], signal.SIGKILL)
    run.state['procs'].pop(name, None)
    run.save()
    run.event('proc_stopped', name=name, pid=p['pid'])
    return True


def base_unit():
    """Atomic units per DERO (5 decimals)."""
    return 100000


def new_password():
    return secrets.token_hex(16)


# r32 (main-session lesson 2026-11-15 03:28): a relaunched earn run passed --progress to a gt-wallet built before the
# flag existed and died with a usage error. Every playbook checks its gt-* binaries against their Go sources first.
BIN_SOURCES = {'gt-wallet': 'cmd/gt-wallet', 'gt-simulator': 'cmd/simulator', 'gt-dero-miner': 'cmd/dero-miner'}


# r33 GT-B18 (lesson 26): a relaunch refused for an hour because cmd/dero-miner/hsreport_r30.go had been TOUCHED (its
# content as committed): file times are not content. rebuild_bins records a content hash of the sources next to the
# binary (<bin>.srchash); stale_bins compares that hash. r34 GT-B18: no recorded hash = stale (never file times).
SRCHASH_SUFFIX = '.srchash'
MODULE_FILES = ('go.mod', 'go.sum', 'vendor/modules.txt')          # a dependency change rebuilds too
_IMPORT_BLOCK = re.compile(r'^import\s*\((.*?)\)', re.S | re.M)
_IMPORT_ONE = re.compile(r'^import\s+(?:[\w.]+\s+)?"([^"]+)"', re.M)


def _go_files(d):
    return sorted(f for f in Path(d).glob('*.go') if not f.name.endswith('_test.go'))


def build_sources(root, cmd_dir):
    """the files a `go build ./<cmd_dir>` reads: the non-test .go files of cmd_dir and of every package it imports
    transitively from this module (go.mod `module`) or from vendor/, plus go.mod, go.sum and vendor/modules.txt.
    Imports are read with a regex (no build-tag evaluation: a file of another platform is included, which can only make
    the hash change more often, never miss a change). Standard-library imports are skipped. Pure apart from the reads."""
    root = Path(root)
    gm = root / 'go.mod'
    mod = None
    if gm.is_file():
        m = re.search(r'^module\s+(\S+)', gm.read_text(errors='replace'), re.M)
        mod = m.group(1) if m else None
    seen, todo, files = set(), [root / cmd_dir], []
    while todo:
        d = todo.pop()
        if d in seen or not d.is_dir():
            continue
        seen.add(d)
        for f in _go_files(d):
            files.append(f)
            text = re.sub(r'/\*.*?\*/|//[^\n]*', '', f.read_text(errors='replace'), flags=re.S)
            imps = _IMPORT_ONE.findall(text) + [x for blk in _IMPORT_BLOCK.findall(text) for x in re.findall(r'"([^"]+)"', blk)]
            for ip in imps:
                if mod and (ip == mod or ip.startswith(mod + '/')):
                    todo.append(root / ip[len(mod):].lstrip('/'))
                elif (root / 'vendor' / ip).is_dir():
                    todo.append(root / 'vendor' / ip)
    files += [root / m for m in MODULE_FILES if (root / m).is_file()]
    return sorted(set(files))


def source_hash(root, cmd_dir):
    """sha-256 over (relative path, length, content) of build_sources(), sorted by path: the same sources give the same
    hash whatever their file times. Pure apart from the reads."""
    root = Path(root)
    files = build_sources(root, cmd_dir)
    h = hashlib.sha256()
    for f in files:
        rel = f.relative_to(root).as_posix()
        data = f.read_bytes()
        h.update(f'{rel}\0{len(data)}\0'.encode())
        h.update(data)
    return h.hexdigest()


def stale_bins(bin_dir=None, root=None, names=None):
    """[(binary, newest source file)] for each gt-* binary that is missing or whose sources changed since its build:
    the recorded <bin>.srchash differs from source_hash() of its command directory. r34 GT-B18: a binary WITHOUT a
    recorded hash is stale (it was built outside rebuild_bins, so nothing says which sources it holds: file times are
    not content, lesson 26; gt-simulator built 2026-11-15 had no hash and read fresh although dvm/ changed after it).
    Every name in BIN_SOURCES is checked. Pure apart from the file reads."""
    bin_dir, root = Path(bin_dir or BIN), Path(root or ROOT)
    out = []
    for b in names or BIN_SOURCES:
        src = root / BIN_SOURCES[b]
        gos = [f for f in src.glob('*.go') if not f.name.endswith('_test.go')]
        newest = max(gos, key=lambda f: f.stat().st_mtime) if gos else None
        bp = bin_dir / b
        hp = bin_dir / (b + SRCHASH_SUFFIX)
        if bp.exists() and hp.is_file() and hp.read_text().strip() == source_hash(root, BIN_SOURCES[b]):
            continue
        out.append((b, str(newest.relative_to(root)) if newest else None))
    return out


def bins_report(bin_dir=None, root=None):
    """r34 GT-B18: {binary: 'fresh' | 'stale: no .srchash' | 'stale: sources changed' | 'missing'} for every gt-*
    binary of BIN_SOURCES (the pipeline's view; nothing is built). Pure apart from the reads."""
    bin_dir, root = Path(bin_dir or BIN), Path(root or ROOT)
    out = {}
    for b in BIN_SOURCES:
        bp, hp = bin_dir / b, bin_dir / (b + SRCHASH_SUFFIX)
        if not bp.exists():
            out[b] = 'missing'
        elif not hp.is_file():
            out[b] = 'stale: no .srchash'
        elif hp.read_text().strip() != source_hash(root, BIN_SOURCES[b]):
            out[b] = 'stale: sources changed'
        else:
            out[b] = 'fresh'
    return out


def rebuild_bins(stale, bin_dir=None, root=None):
    """go build each stale binary to a temp name in bin_dir, then an atomic rename (a running copy keeps its inode); the
    source hash taken BEFORE the build is recorded next to it (<bin>.srchash, r33 GT-B18), so a source edited during
    the build still reads as stale."""
    bin_dir, root = Path(bin_dir or BIN), Path(root or ROOT)
    for b, _ in stale:
        tmp = bin_dir / f'.{b}.new'
        sh = source_hash(root, BIN_SOURCES[b])
        subprocess.run(['nice', '-n', '15', 'go', 'build', '-o', str(tmp), './' + BIN_SOURCES[b]], cwd=root, check=True,
                       timeout=1800)
        os.replace(tmp, bin_dir / b)
        htmp = bin_dir / f'.{b}{SRCHASH_SUFFIX}.new'
        htmp.write_text(sh + '\n')
        os.replace(htmp, bin_dir / (b + SRCHASH_SUFFIX))


def ensure_bins(run, names, rebuild=False):
    """refuse (SystemExit 8) or rebuild when a needed gt-* binary is older than its sources."""
    st = stale_bins(names=names)
    if not st:
        return
    run.event('stale_binaries', stale=[b for b, _ in st], newest_source=[s for _, s in st], rebuild=rebuild)
    if not rebuild:
        raise SystemExit(f'stale gt binaries {[b for b, _ in st]}: rebuild them (pass --rebuild) before this run')
    rebuild_bins(st)


def miner_exe(network, bin_dir=None):
    """R34 GT-B34 (mainnet epoch 19,853, 2026-11-22): the gt-dero-miner a miner of `network` runs. The miner logs to
    <exe>.log and rotates it by size; the sim miners and the mainnet earn miner ran ONE exe, so they wrote and rotated
    one file: the earn miner kept writing to a rotated-away (unlinked) inode and the follow's miner-log anchoring saw
    none of its finds after 19:45. Mainnet keeps bin/gt-dero-miner; every other network runs a byte-identical copy
    bin/gt-dero-miner-sim (refreshed when its sha256 differs), so each network has its own log."""
    d = Path(bin_dir or BIN)
    main = d / 'gt-dero-miner'
    if network == 'mainnet':
        return main
    sim = d / 'gt-dero-miner-sim'
    if main.exists():
        h = lambda p: hashlib.sha256(p.read_bytes()).hexdigest() if p.exists() else None
        if h(sim) != h(main):
            tmp = d / '.gt-dero-miner-sim.tmp'
            tmp.write_bytes(main.read_bytes())
            os.chmod(tmp, 0o755)
            os.replace(tmp, sim)
    return sim


def miner_log(network, bin_dir=None):
    """R34 GT-B34: the log file the miners of `network` write (miner_exe + '.log')."""
    return Path(str(miner_exe(network, bin_dir)) + '.log')


# ---------------------------------------------------------------- r34 shared rules
# CRIT-06: the earn job's credit counter feeds sizing (harness/gametheory/sizing.measured_rate via the earn log), so it
# is NOT display only. Every earn_tick written since r34 names its counter and its launch; a consumer counts only ticks
# of this counter (fee-inclusive: (base reward + the block's tx fees) // len(miniblocks), cycle_audit.chain_mined) and
# restarts the sum at every new launch id (the old rule, "a counter that went down is a relaunch", undercounts a relaunch
# whose new counter passed the old value before the next tick).
EARN_COUNTER = 'chain_mined/fee-inclusive/v2'


def earn_launch_id():
    """a fresh id for one launch of the earn job (16 hex digits). Not secret, not an address."""
    return secrets.token_hex(8)


# GT-B34 (INF-P18): the proof-economics budget rule. A gt_pool proof costs ~1,700 atomic on mainnet (storage gas
# ~1,540 + 200; records gt_pool_mainnet_*.json proofs[].fee 1,672-1,773) and earns credits only for member work in the
# proven block. Follow mode measured 0.20 credits per proof (3 / 15, epoch 19,791), fixed depth 0.11 (4 / 36). The
# rule proves a block only while (a) the block (or its anchor window) holds at least `min_member_mb` member miniblocks
# and (b) the epoch's fees per credit, counting this proof and its credits, stay at or below the cap.
PROOF_FEE_MEASURED = 1700        # atomic per proof, the mainnet median order (records above)
PROOFS_PER_CREDIT_CAP = 5.0      # 1 / 0.20: follow mode's measured rate is the worst rate the budget accepts


def proof_fee_cap(fee_per_proof=None, proofs_per_credit=PROOFS_PER_CREDIT_CAP):
    """the cap on fees per credit (atomic): the fee of one proof times the proofs per credit the budget accepts. Pure."""
    f = PROOF_FEE_MEASURED if fee_per_proof is None else int(fee_per_proof)
    if f <= 0 or proofs_per_credit <= 0:
        raise ValueError('fee per proof and proofs per credit must be > 0')
    return int(f * proofs_per_credit)


def proof_budget_ok(spent_fees, credits, next_fee, member_mb, cap, min_member_mb=1):
    """(ok, reason) for one more proof: `spent_fees` / `credits` so far this epoch, `next_fee` the proof's fee (estimate
    or measured), `member_mb` the member miniblocks the proof would credit (counted off-chain from the block's miners),
    `cap` = proof_fee_cap(). A proof with fewer than min_member_mb member miniblocks is refused; otherwise it is made only
    if (spent + next) / (credits + member_mb) <= cap. Pure."""
    spent_fees, credits, next_fee, member_mb = int(spent_fees), int(credits), int(next_fee), int(member_mb)
    if min(spent_fees, credits, next_fee, member_mb) < 0:
        raise ValueError('negative budget input')
    if member_mb < max(1, int(min_member_mb)):
        return False, f'{member_mb} member miniblock(s) < {max(1, int(min_member_mb))}'
    per = (spent_fees + next_fee) / (credits + member_mb)
    if per > cap:
        return False, f'fees per credit {per:.0f} > cap {cap}'
    return True, f'fees per credit {per:.0f} <= cap {cap}'


def fee_per_proof_measured(records):
    """the median fee of the ProveBlock / ProveParent calls in gt_pool mainnet records ([dict]), or None. A null fee is
    unknown, never 0 (INF-P19). Pure."""
    fees = sorted(int(p['fee']) for r in records if str(r.get('network', '')).lower() == 'mainnet'
                  for p in (r.get('proofs') or []) if isinstance(p, dict) and p.get('fee') is not None)
    if not fees:
        return None
    m = len(fees) // 2
    return fees[m] if len(fees) % 2 else (fees[m - 1] + fees[m]) // 2


# ---------------------------------------------------------------- R35 GT-B140 (R35-GT15): the payout side of a proof
# proof_budget_ok caps COST only. The nine v4 mainnet epochs (gt_pool_mainnet_20261121T140153 .. 20261123T091540) paid
# 421,544 atomic of proof + anchor fees for 58 credits against 81,539 claimed and 88,000 prover fees refunded
# (harness/gametheory/pool_econ.py, record gt_poolecon_mainnet.json): claims + refunds - proof, anchor and claim fees
# was negative in 8 of the 9 epochs (-255,086 in total, -4,398 per credit). With ONE credited member the 30 % cap binds from the first credit (Claim lines 150-175: min(P W / TW,
# cap P) = cap P for any W), so every further credit adds 0 to the claim and only the contract's prover fee (pfee per
# crediting proof, pproc lines 290-330, bounded by pcap % of the epoch inflow) can pay for its walk. The rule: a walk
# is made only while its marginal claim + its marginal prover-fee refund >= its fees; otherwise it is refused, or (with
# the operator's explicit subsidy flag) made and labelled 'operator-subsidised'.
def pool_claims(P, weights, cap_pct, version=4):
    """{tag: claim} the contract pays from pot P0 = P for credited weights {tag: W} (Claim: P W / TW capped at
    cap % of P; v5 (gametheory/contracts/r35/gt_pool_v5.bas, NOT INSTALLED): cap = max(cap, 100 // n_credited)). Pure."""
    P, cap_pct = int(P), int(cap_pct)
    w = {t: int(x) for t, x in (weights or {}).items() if int(x) > 0}
    TW = sum(w.values())
    if TW <= 0 or P <= 0:
        return {t: 0 for t in w}
    if version >= 5:
        cap_pct = max(cap_pct, 100 // len(w))
    mx = P * cap_pct // 100
    return {t: min(P * x // TW, mx) for t, x in w.items()}


def marginal_claim(P, weights, add, ours, cap_pct, version=4):
    """the claim OUR tags gain when the weights `add` {tag: W} are credited next to `weights`. Pure."""
    before = sum(v for t, v in pool_claims(P, weights, cap_pct, version).items() if t in ours)
    w2 = {t: int(x) for t, x in (weights or {}).items()}
    for t, x in (add or {}).items():
        w2[t] = w2.get(t, 0) + int(x)
    after = sum(v for t, v in pool_claims(P, w2, cap_pct, version).items() if t in ours)
    return after - before


def prover_refund(n_crediting, pfee, inflow, fp_paid, pcap_pct, pot, steps=None, wmax=8):
    """the prover fees the contract would refund for n_crediting more crediting proofs. v4 (steps None; pproc lines
    300-330): one pfee per crediting proof. v5 (steps = the walk's proofs): pfee per walk step, at most wmax steps per
    crediting proof (gt_pool_v5.bas pproc). Each unit is paid while Fp + paid + pfee <= inflow x pcap / 100 and the pot
    holds it (the contract's own checks, unit by unit). Pure."""
    n, pfee, room, pot = int(n_crediting), int(pfee), int(inflow) * int(pcap_pct) // 100 - int(fp_paid), int(pot)
    units = max(0, n) if steps is None else (min(int(steps), int(wmax) * max(0, n)) if n > 0 else 0)
    paid = 0
    for _ in range(units):
        if pfee <= 0 or paid + pfee > room or paid + pfee > pot:
            break
        paid += pfee
    return paid


def proof_payout_ok(walk_fee, gain_claim, gain_refund, subsidised=False, claim_weight=1.0):
    """(ok, label, net) for one walk: net = claim_weight x marginal claim + marginal refund - the walk's fees. net >= 0
    is 'member-positive'; a negative net is refused unless the operator subsidises it ('operator-subsidised').
    claim_weight 0 ('safe') counts the refund only: a walk the refund covers never loses, whatever later credits do to
    the claim; 1 counts the claim as it stands when the walk is made (later credits of others can dilute it). Pure."""
    walk_fee, gain_claim, gain_refund = int(walk_fee), int(gain_claim), int(gain_refund)
    if min(walk_fee, gain_refund) < 0:
        raise ValueError('negative payout input')
    cw = float(claim_weight)
    if not 0.0 <= cw <= 1.0:
        raise ValueError('claim_weight must be in [0, 1]')
    net = int(cw * gain_claim) + gain_refund - walk_fee
    if net >= 0:
        return True, 'member-positive', net
    if subsidised:
        return True, 'operator-subsidised', net
    return False, f'refused: claim {gain_claim} + refund {gain_refund} < fees {walk_fee} (net {net})', net


def epoch_payout_ok(fees, claims, refunds, credits):
    """(ok, reason) for a whole epoch: a member-positive epoch needs claim + refund per credit >= fee per credit
    (GT-B140 KAT: a planted epoch with fee / credit > (claim + refund) / credit is refused). Pure."""
    fees, claims, refunds, credits = int(fees), int(claims), int(refunds), int(credits)
    if credits <= 0:
        return (fees <= 0), ('no credit: every fee is a loss' if fees > 0 else 'no credit, no fee')
    fpc, cpc = fees / credits, (claims + refunds) / credits
    if fpc > cpc:
        return False, f'fee per credit {fpc:.0f} > claim + refund per credit {cpc:.0f}'
    return True, f'fee per credit {fpc:.0f} <= claim + refund per credit {cpc:.0f}'


# ---------------------------------------------------------------- R35 GT-B142 (R35-GT17): ONE declared round budget
# D-GT-54 (R8): one declared budget for everything we pay. R34 enforced it only in gt_sponsor.py; gt_pool_cycle Funded
# 100,000 per epoch by default (900,000 into pool v4, gt_status provenance inS) outside it, 100,000 of it into epoch
# 19,854 that was never proven. Every operator deposit of the pool cycle (Fund, the rollover make-whole Fund, Lock,
# MakeWhole) is now debited from harness/runtime/gt_round_budget_<round>.json and REFUSED past it. No declared budget
# (no file, status != 'declared', declared.by != 'user', or no budget_atomic) refuses on mainnet: the default is refuse.
# A sim / testnet run (no real DERO) without a budget file is allowed and labelled; a budget file given for a sim run
# is enforced the same way (the pre-flight of a mainnet plan). The debit ledger is private run state
# (GT_HOME/budget/<round>.jsonl): one JSON line per reserve / release, written BEFORE the send (a crash never reads as
# "not spent"; a send that raised releases its reserve).
BUDGET_KINDS = ('pool_fund', 'rollover_fund', 'register', 'lock', 'makewhole', 'prize_fund', 'tips', 'bounties')


class BudgetRefused(RuntimeError):
    """a deposit outside the declared round budget: nothing is sent."""


def round_id(root=None):
    """the current round id ('r35') from harness/round.json via harness/kit/roundtracks.round_info, '' when none."""
    kit = str(Path(root or ROOT) / 'harness' / 'kit')
    if kit not in sys.path:
        sys.path.append(kit)
    import roundtracks
    return roundtracks.round_info(root=Path(root or ROOT)).get('id') or ''


def round_budget_path(rid, root=None):
    return Path(root or ROOT) / 'harness/runtime' / f'gt_round_budget_{rid}.json'


def budget_ledger_path(rid, home=None):
    return Path(home or GT_HOME) / 'budget' / f'{rid}.jsonl'


def load_round_budget(rid, root=None):
    """(budget dict or None, problem or None): a budget counts only when the user declared it. Pure apart from the read."""
    p = round_budget_path(rid, root)
    try:
        b = json.loads(p.read_text())
    except OSError:
        return None, f'no declared round budget ({p.name} missing)'
    except ValueError:
        return None, f'{p.name} is not JSON'
    if not isinstance(b, dict):
        return None, f'{p.name} is not an object'
    if b.get('status') != 'declared' or (b.get('declared') or {}).get('by') != 'user':
        return None, f'{p.name} is not declared by the user (status {b.get("status")!r})'
    if not isinstance(b.get('budget_atomic'), int) or isinstance(b.get('budget_atomic'), bool) or b['budget_atomic'] <= 0:
        return None, f'{p.name} has no positive integer budget_atomic'
    if b.get('round') not in (None, rid):
        return None, f'{p.name} names round {b.get("round")!r}, not {rid!r}'
    return b, None


def budget_spent(rid, home=None, network=None):
    """{'total': atomic, 'by_kind': {kind: atomic}, 'entries': n} of the ledger (reserves minus releases). network given:
    only that network's lines count (a sim pre-flight's reserves never debit the mainnet budget; a line without a
    network counts everywhere, so an old or hand-written line over-counts rather than under-counts)."""
    tot, by, n = 0, {}, 0
    p = budget_ledger_path(rid, home)
    try:
        lines = p.read_text().splitlines()
    except OSError:
        lines = []
    for ln in lines:
        try:
            d = json.loads(ln)
            amt, kind, op = int(d['amount']), str(d['kind']), d.get('op', 'reserve')
        except (ValueError, KeyError, TypeError):
            continue
        if network is not None and d.get('network') not in (None, network):
            continue
        sign = -1 if op == 'release' else 1
        tot += sign * amt
        by[kind] = by.get(kind, 0) + sign * amt
        n += 1
    return {'total': tot, 'by_kind': by, 'entries': n}


def budget_check(rid, kind, amount, network, root=None, home=None):
    """(ok, reason, state) for one deposit of `amount` atomic of `kind`. state = {declared, spent, remaining}. Pure apart
    from the reads. Refuses: amount <= 0, an unknown kind, mainnet without a declared budget, the total or the kind's
    split cap (when the budget names one) exceeded."""
    amount = int(amount)
    if amount <= 0:
        return False, f'deposit {amount} <= 0', {}
    if kind not in BUDGET_KINDS:
        return False, f'unknown deposit kind {kind!r}', {}
    b, why = load_round_budget(rid, root)
    sp = budget_spent(rid, home, network)
    if b is None:
        if network == 'mainnet':
            return False, f'refused: {why} (D-GT-54: no deposit outside one declared round budget)', {'spent': sp}
        return True, f'{network}: no real DERO, no declared budget needed ({why})', {'spent': sp, 'declared': None}
    total = int(b['budget_atomic'])
    st = {'declared': total, 'spent': sp, 'remaining': total - sp['total']}
    if sp['total'] + amount > total:
        return False, f'refused: {sp["total"]} spent + {amount} > declared {total} (round {rid})', st
    split = b.get('split') if isinstance(b.get('split'), dict) else {}
    if kind in split:
        cap = int(split[kind])
        if sp['by_kind'].get(kind, 0) + amount > cap:
            return False, f'refused: {kind} {sp["by_kind"].get(kind, 0)} + {amount} > its split {cap}', st
    return True, f'within the declared budget: {sp["total"]} + {amount} <= {total}', st


def budget_reserve(rid, kind, amount, network, note=None, root=None, home=None):
    """budget_check, then the reserve line written before the send; raises BudgetRefused when refused. -> the state."""
    ok, why, st = budget_check(rid, kind, amount, network, root, home)
    if not ok:
        raise BudgetRefused(why)
    p = budget_ledger_path(rid, home)
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, 'a') as f:
        f.write(json.dumps({'ts': datetime.datetime.now().astimezone().isoformat(timespec='seconds'), 'op': 'reserve',
                            'kind': kind, 'amount': int(amount), 'network': network, 'note': note}) + '\n')
    st = dict(st, reason=why)
    return st


def budget_release(rid, kind, amount, network, note=None, home=None):
    """the release line of a reserve whose send raised (nothing left the wallet)."""
    p = budget_ledger_path(rid, home)
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, 'a') as f:
        f.write(json.dumps({'ts': datetime.datetime.now().astimezone().isoformat(timespec='seconds'), 'op': 'release',
                            'kind': kind, 'amount': int(amount), 'network': network, 'note': note}) + '\n')


# ---------------------------------------------------------------- r34 GT-B9 / GT-B16: on-chain code = the repo file
CONTRACTS_DIR = ROOT / 'gametheory/contracts'


class CodeMismatch(RuntimeError):
    """the code an SCID runs is not the repo file the run installed or meant to reuse: the run stops (D-GT-20)."""


def code_version(rel, root=None):
    """{'file': rel, 'sha12': first 12 hex of sha256(file bytes)} of a contract file (rel to gametheory/contracts/): the
    contract GENERATION a record names (a v3.3 and a v3.4 gt_audit differ in sha12 even when the label is the same).
    Pure apart from the read."""
    b = (Path(root or ROOT) / 'gametheory/contracts' / rel).read_bytes()
    return {'file': str(rel), 'sha12': hashlib.sha256(b).hexdigest()[:12]}


def code_guard(got, code, label):
    """r34 GT-B9: raise CodeMismatch unless the code DERO.GetSC returned (`got`, its `code` field) equals the repo file
    text `code` byte for byte (no strip: on mainnet the six R34 contracts read back exactly, 2026-11-20). `label` names
    the contract and the SCID prefix only. Returns the sha12 of the code. Pure."""
    if not isinstance(got, str) or got.encode('utf-8', 'surrogateescape') != code.encode('utf-8', 'surrogateescape'):
        n = len(got) if isinstance(got, str) else None
        raise CodeMismatch(f'{label}: on-chain code ({n} bytes) is not the repo file ({len(code)} bytes): the run stops '
                           '(GT-B9 / D-GT-20: never play code that is not the audited file)')
    return hashlib.sha256(code.encode()).hexdigest()[:12]


# ---------------------------------------------------------------- r34 GT-B62: a rebate is claimed only when it pays
def go_render(b):
    """the string derod's JSON encoder makes of raw bytes (a GetSC key holding SIGNER()): valid UTF-8 kept, every
    invalid byte one U+FFFD (Go utf8.DecodeRune returns (RuneError, 1)); the same rule as gt_external.go_render. Pure."""
    out, i = [], 0
    while i < len(b):
        c = b[i]
        n = 1 if c < 0x80 else 2 if 0xC2 <= c <= 0xDF else 3 if 0xE0 <= c <= 0xEF else 4 if 0xF0 <= c <= 0xF4 else 0
        if n and i + n <= len(b):
            try:
                ch = bytes(b[i:i + n]).decode('utf-8')
                if len(ch) == 1:
                    out.append(ch)
                    i += n
                    continue
            except UnicodeDecodeError:
                pass
        out.append('\ufffd')
        i += 1
    return ''.join(out)


U64_MAX = 18446744073709551615


def service_rebate_pay(pp, wt, ww):
    """the rebate gt_service ClaimRebate pays (gt_service.bas ClaimRebate lines 80-93, the same integer arithmetic). Pure."""
    pp, wt, ww = int(pp), int(wt), int(ww)
    if ww == 0:
        return 0
    if wt and pp > U64_MAX // wt:
        sh = wt * 100000 // ww if wt <= 184467440737095 else wt // (ww // 100000 + 1)
        return pp // 100000 * sh + pp % 100000 * sh // 100000
    return pp * wt // ww


def rebate_claimable(stringkeys, e, key, height):
    """(claimable, reason, pay) for ClaimRebate(e) by the wallet whose 33-byte key is `key`, from gt_service v3 storage
    (GetSC stringkeys) at `height`: every guard ClaimRebate checks (gt_service.bas ClaimRebate 30-75: the epoch ended,
    the claim window cend(e) = (e + 1) epoch + max(4800, 10 epoch) is open, the wallet has weight w<e>:<signer>, it has
    not claimed (z<e>:<signer>), W<e> != 0) and the rebate it would pay is > 0. A key holding SIGNER() reaches GetSC
    through Go's JSON encoder (go_render), so it is matched in that form. A call refused here would revert and keep
    its fee (GT-B62: 9 such calls on mainnet 2026-11-19). Pure."""
    v = stringkeys or {}
    ep, h = int(e), int(height)
    L = int(v.get('epoch', 0) or 0)
    if L <= 0:
        return False, 'no epoch length in storage', 0
    if (ep + 1) * L > h:
        return False, f'epoch {ep} not ended (ends at {(ep + 1) * L})', 0
    cend = (ep + 1) * L + max(4800, 10 * L)
    if h >= cend:
        return False, f'claim window closed at {cend}', 0
    k = f'{ep}:' + go_render(bytes(key))
    if f'w{k}' not in v:
        return False, f'no weight in epoch {ep} (no Commit)', 0
    if f'z{k}' in v:
        return False, f'already claimed epoch {ep}', 0
    ww = int(v.get(f'W{ep}', 0) or 0)
    if ww == 0:
        return False, f'W{ep} is 0', 0
    if int(v.get('ver', 0) or 0) == 31:
        # gt_service v3.1 (ver 31) ClaimRebate 80-94 (R34 AUD5-S1): the own rebate parts f<e>:<signer> + the boosted-weight
        # share of the subsidy part epool(e) - F<e>; epool = P below minw less the known sponsorship S, else P
        pool = int(v.get(f'P{ep}', 0) or 0)
        if ww < int(v.get('minw', 0) or 0):
            pool -= int(v.get(f'S{ep}', 0) or 0)
        pay = service_rebate_pay(max(0, pool - int(v.get(f'F{ep}', 0) or 0)), int(v.get(f'w{k}', 0) or 0), ww) + \
            int(v.get(f'f{k}', 0) or 0)
    else:
        pay = service_rebate_pay(int(v.get(f'P{ep}', 0) or 0), int(v.get(f'w{k}', 0) or 0), ww)
    if pay <= 0:
        return False, f'the rebate of epoch {ep} would pay 0', 0
    return True, f'pays {pay}', pay


def preflight_equivalent(kind, network, code_versions=None, mode=None, source_hash=None, extra=None, max_age_days=7,
                         root=None, box=None, now=None, env=None, log=None):
    """R36 GT-B136 (R35-GT11): the pre-flight EQUIVALENCE gate before any mainnet send. A mainnet run of a playbook is
    refused (SystemExit 2, 'nothing done', before the first send) unless a sim or testnet record of the SAME kind exists
    that ran the same thing:
      code_versions  {key: rel file | {'file', 'sha12'}}: every planned contract's sha12 equals the record's
                     code_versions[key].sha12 (a v3.3 and a v3.4 file with one label differ here)
      mode           the record's 'mode' (gt_pool_cycle: follow/anchors[+chunks]) equals it (None: not compared)
      source_hash    the record's 'source_hash' equals it (None: not compared; a record without one does NOT match)
      extra          {record field: value}: each equal (gt_pool_close source + params, gt_sponsor plan_sha)
      age            the record's timestamp (name _YYYYMMDDTHHMMSS, else measured_at) is <= max_age_days old; a record
                     with no readable timestamp, a mainnet record under any name, ok False or a non-empty 'error' never match
    The only way past a refusal is a LOGGED user override: env GT_PREFLIGHT_OVERRIDE = the user's words (>= 8 chars); the
    override is appended (fsync) to <GT_HOME>/preflight_overrides.jsonl (or `log`) BEFORE it is honoured, and an override
    that cannot be logged refuses. sim/testnet runs pass unchecked. Records: runtime_records (tree + outbox). Returns
    {'kind', 'network', 'checked', 'match', 'why', 'override'}."""
    out = {'kind': kind, 'network': network, 'checked': False, 'match': None, 'why': [], 'override': False}
    if network != 'mainnet':
        return out
    out['checked'] = True
    pats = {'cycle': 'gt_cycle_{n}_2*.json', 'pool': 'gt_pool_{n}_2*.json', 'pool_close': 'gt_pool_close_{n}_2*.json',
            'sponsor': 'gt_sponsor_preflight_{n}*.json'}
    if kind not in pats:
        raise ValueError(f'preflight_equivalent: unknown record kind {kind!r}')
    want = {}
    for k, v in (code_versions or {}).items():
        want[k] = (v if isinstance(v, dict) else code_version(v, root))['sha12']
    tnow = now if now is not None else time.time()
    best, whys = None, []
    for net in ('sim', 'testnet'):
        for p in runtime_records(pats[kind].format(n=net), root=root, box=box):
            try:
                rec = json.loads(p.read_text())
            except (OSError, ValueError):
                whys.append(f'{p.name}: unreadable'); continue
            bad = []
            rn = str(rec.get('network') or '')
            if not (rn.startswith('sim') or rn.startswith('testnet')):
                bad.append(f'network {rn or "absent"}')
            if rec.get('ok') is False or rec.get('error'):
                bad.append('a failed run')
            m = re.search(r'_(\d{8}T\d{6})', p.name)
            ts = None
            try:
                if m:
                    ts = datetime.datetime.strptime(m.group(1), '%Y%m%dT%H%M%S').replace(tzinfo=datetime.timezone.utc).timestamp()
                elif rec.get('measured_at'):
                    ts = datetime.datetime.strptime(str(rec['measured_at']), '%Y-%m-%dT%H:%M:%S%z').timestamp()
            except ValueError:
                ts = None
            if ts is None:
                bad.append('no timestamp')
            elif tnow - ts > max_age_days * 86400:
                bad.append(f'{(tnow - ts) / 86400:.1f} d old > {max_age_days} d')
            rcv = rec.get('code_versions') or {}
            for k, s in want.items():
                got = (rcv.get(k) or {}).get('sha12')
                if got != s:
                    bad.append(f'{k} sha12 {got} != {s}')
            if mode is not None and rec.get('mode') != mode:
                bad.append(f"mode {rec.get('mode')} != {mode}")
            if source_hash is not None and rec.get('source_hash') != source_hash:
                bad.append(f"source_hash {rec.get('source_hash')} != {source_hash}")
            for k, v in (extra or {}).items():
                if rec.get(k) != v:
                    bad.append(f'{k} {rec.get(k)!r} != {v!r}')
            if bad:
                whys.append(f"{p.name}: {'; '.join(bad)}")
            elif best is None or ts > best[1]:
                best = (p.name, ts)
    if best:
        out['match'] = best[0]
        return out
    out['why'] = whys[-8:] or [f'no {kind} sim/testnet record at all']
    words = str((env if env is not None else os.environ).get('GT_PREFLIGHT_OVERRIDE') or '').strip()
    if len(words) >= 8:
        lp = Path(log) if log else GT_HOME / 'preflight_overrides.jsonl'
        try:
            lp.parent.mkdir(parents=True, exist_ok=True)
            with open(lp, 'a') as fh:
                fh.write(json.dumps({'at': datetime.datetime.fromtimestamp(tnow, datetime.timezone.utc).isoformat(timespec='seconds'),
                                     'kind': kind, 'network': network, 'want': want, 'mode': mode, 'extra': extra,
                                     'override': words, 'why': out['why']}, sort_keys=True) + '\n')
                fh.flush()
                os.fsync(fh.fileno())
            out['override'] = True
            print(f'preflight_equivalent: {kind}: NO equivalent sim/testnet record; user override logged to {lp.name}')
            return out
        except OSError as e:
            out['why'].append(f'override not logged ({type(e).__name__}): refused')
    print(f'refused (GT-B136): no sim/testnet {kind} record equivalent to this mainnet run within {max_age_days} d '
          f'({"; ".join(out["why"][-3:])}); run the same thing on sim/testnet first, or set GT_PREFLIGHT_OVERRIDE to the '
          'user\'s words (logged); nothing done')
    raise SystemExit(2)
