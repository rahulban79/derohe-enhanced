#!/usr/bin/env python3
"""gt_external.py — who else plays our games: every outside account seen in the storage of the game contracts we
deployed on mainnet, labelled, never identified (R34 GT-B63, D-GT-45; the user 2026-11-20: "external miners might be
joining the game-theory ... update external wallets/miners activities").

Reads, never writes the chain or a wallet:
  <GT_HOME>/runs/*/state.json (network mainnet)      every contract we installed (attest, service, prize, audit, pool,
                                                     beacon of every generation: R32, R32a, R33 v2, R34 v3) and the run
                                                     that installed it
  harness/runtime/gt_pool_mainnet_2*.json            our wallets' 8-byte pool tags (m1..m5) and full pool SCIDs
  harness/runtime/gt_cycle_mainnet_2*.json, gt_pool_*mainnet_2*.json and the same names in the record outbox
                                                     (<GT_HOME>/../record-outbox/harness/runtime): our own recorded calls
  DERO.GetInfo, DERO.GetSC (variables), DERO.GetBlock (only for an outside claim's height range, once: the result is
  kept in the previous record and reused) on the node's read-only RPC (Content-Type: application/json)
Writes harness/runtime/gt_external_mainnet.json.

Our keys are derived, never typed: the pool contracts' tag_<tag> values for our recorded tags, and each contract's
owner (we installed every contract here). A signer value (66 hex = a 33-byte compressed key) that is none of them is
EXTERNAL. Externals are labelled 'external #1', '#2', ... in order of first appearance (height, then contract and storage
order); the label sticks through the record (labels: a 12-hex sha256 prefix of the key -> label). No key, no address
and no full SCID is written: --check refuses a 64-hex or 66-hex value, a dero1 address and a local path.
Signer-keyed storage NAMES ("lc"+SIGNER(), "st"+SIGNER(), ...) reach JSON lossily (derod's encoder turns invalid
UTF-8 into U+FFFD); each is matched against the known keys rendered the same way (go_render) and otherwise counted as
an unattributed signer entry of that contract.

Per external claim on gt_attest the chain check of GT-B60: the normal and the final (integrator, slot 9 of a
10-miniblock header, cmd/derod/rpc/blockheader.go header_miners) miniblocks of the claimant's key in [from, upto].
MAT check per gt_attest: the contract's `minted` equals sum(k * reward) over its status-2 claims (ours + external).
R34 WS2 (GT-B60 as code): chain_counts also counts unresolved ('unknown') header slots; b60_rule(k, counts, ver) decides
ok / unresolved / final-band / over-claim (R34c: the rule is settled, normal miniblocks only; a final-band claim on a v3
contract is grandfathered, never challenged; only an over-claim is challengeable:
gametheory/contracts/README.md §10a, playbooks/gt_watch.py); every chain check carries its b60 decision; key_window and
outsider_windows give the H6 before/after windows of an outsider (harness/gametheory/miner_value.py).

R34 GT-B19 / GT-B26 (gametheory/research/r33_outreach.md OR-7, OR-8; the outreach rules any invitation needs first):
  OR-7  outside counts exclude EVERY operator key: the operator set is our wallets' pool-tag keys plus the owner of
        every contract we deployed (any contract, not only the one acted on), and an action by any of them is ours.
        The set is committed as a salted Merkle root (opset_root: sha3-256 leaves sha3-256(salt_i || key_i), sorted,
        pairs hashed with sha3-256, an odd last leaf carried up), so a later edit of the set is detectable when a jury
        is shown a salt; the salts stay in a private file next to the run states (--opset-salts, never committed). The
        record keeps the set size and the root in base64url (a commitment, not an id); outside.opset_overlap counts
        outside ids that are in the operator set (must be 0).
  OR-8  every published aggregate over outside keys (miniblocks the chain check counted, MAT, DERO bonded) carries k =
        the distinct outside keys that contribute; it is published only when k >= 5 (K_ANON), else its value is None and
        the reason says 'suppressed'. --check refuses a published aggregate with k < 5 or a suppressed one with a value.
        The announcement and the beacon content (harness/gametheory/gt_announce.py) read only these fields.

  python3 -I harness/gametheory/gt_external.py [--rpc URL] [--gt-home DIR] [--out FILE] [--opset-salts FILE] [--check]
exit 0 written (or the node unreachable and the previous record kept) or --check PASS · 2 node unreachable and no
previous record · 3 --check failed · 1 error.
"""
import argparse, base64, glob, hashlib, json, os, re, secrets, sys, time, urllib.request
from pathlib import Path
_KIT = str(Path(__file__).resolve().parents[1] / 'kit')
if _KIT not in sys.path:
    sys.path.append(_KIT)
import privkit  # noqa: E402  (R35 B375 FX-GT-11: the shared privacy recogniser)

ROOT = Path(__file__).resolve().parent.parent.parent
RT = ROOT / 'harness' / 'runtime'
OUT = RT / 'gt_external_mainnet.json'


def _gtl():
    """playbooks/gtlib.py (node_floor / floor_check / PRUNED_FLOOR, R34 GT-B88), imported on use: next to this tree,
    else under the working directory (a KAT may run a copy of harness/gametheory without playbooks/)"""
    if 'gtlib' in sys.modules:
        return sys.modules['gtlib']
    for c in (ROOT / 'playbooks', Path.cwd() / 'playbooks'):
        if (c / 'gtlib.py').is_file() and str(c) not in sys.path:
            sys.path.insert(0, str(c))
    import gtlib
    return gtlib


def __getattr__(name):
    """R34 GT-B88: PRUNED is gtlib.PRUNED_FLOOR (one source), kept as the alias harness/gametheory/miner_value.py reads
    (a static floor there, not node-aware: reported with GT-B88)"""
    if name == 'PRUNED':
        return _gtl().PRUNED_FLOOR
    raise AttributeError(name)
KEY_RX = re.compile(r'[0-9a-f]{66}')
STATUS = {0: 'open', 1: 'challenged', 2: 'finalized, minted', 3: 'rejected', 4: 'undecided'}
K_ANON = 5                                     # OR-8: an aggregate over outside keys is published only from k >= 5
GEN = (('r36-pool', 'v5 (R36)'),   # R36 GT-B141: the v5 pool (run r36-pool-mainnet-v5); BEFORE the r36 catch-all, which
       # labelled it 'v3.5' (the R36 audit generation) and so mis-named the pool on every page and record (2026-11-29)
       ('r36', 'v3.5 (R36)'), ('r34e', 'v4 (R34e)'),   # r36: gt_audit v3.5 (run r36-mainnet-v35, GT-B162)
       ('r34', 'v3 (R34)'),   # r34e: install step 1 (attest v4, audit v3.4, prize v3.2, service v3.1)
       ('r33', 'v2 (R33)'), ('r32a', 'v1 (R32a)'), ('r32', 'v1 (R32)'))


# ───────────────────────────── pure helpers ─────────────────────────────
def iv(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def kid(keyhex):
    """the stable short id of a key: 12 hex of sha256 over its 33 bytes (never the key). Pure."""
    return hashlib.sha256(bytes.fromhex(keyhex)).hexdigest()[:12]


def go_render(b):
    """the string derod's JSON encoder makes of raw bytes: valid UTF-8 kept, every invalid byte one U+FFFD (Go's
    utf8.DecodeRune returns (RuneError, 1) for each). Pure."""
    out, i = [], 0
    while i < len(b):
        c = b[i]
        n = 1 if c < 0x80 else 2 if 0xC2 <= c <= 0xDF else 3 if 0xE0 <= c <= 0xEF else 4 if 0xF0 <= c <= 0xF4 else 0
        if n:
            try:
                s = bytes(b[i:i + n]).decode('utf-8')
                if len(s) == 1 and i + n <= len(b):
                    out.append(s)
                    i += n
                    continue
            except UnicodeDecodeError:
                pass
        out.append('�')
        i += 1
    return ''.join(out)


_B32 = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'


def _polymod(values):
    g = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        for i in range(5):
            chk ^= g[i] if ((b >> i) & 1) else 0
    return chk


def addr_key(a):
    """the 33-byte compressed key (hex) of a plain DERO address (bech32, version byte 1 + key; rpc/address.go
    MarshalText), or None. The address is never kept. Pure."""
    a = str(a or '').lower()
    pos = a.rfind('1')
    if pos < 1 or a[:pos] not in ('dero', 'deto'):
        return None
    try:
        data = [_B32.index(c) for c in a[pos + 1:]]
    except ValueError:
        return None
    hrp = a[:pos]
    if _polymod([ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp] + data) != 1:
        return None
    acc, bits, out = 0, 0, []
    for v in data[:-6]:
        acc, bits = (acc << 5) | v, bits + 5
        while bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xff)
    if len(out) != 34 or out[0] != 1:
        return None
    return bytes(out[1:]).hex()


def generation(run):
    for p, g in GEN:
        if str(run).startswith(p):
            return g
    return str(run)


def roles(name, sv):
    """[(storage key, key hex, role dict)] of every signer VALUE of a contract's storage (name = attest, service, prize,
    audit, pool, beacon). Pure."""
    out = []
    for k in sorted(sv):
        v = str(sv[k])
        if not KEY_RX.fullmatch(v):
            continue
        r = {'role': 'value ' + re.sub(r'[^A-Za-z_]+.*$', '', k)[:12]}
        if k == 'owner':
            r = {'role': 'owner'}
        elif name == 'attest' and re.fullmatch(r'c\d+m', k):
            i = int(k[1:-1])
            r = {'role': 'claim', 'claim': i}
            if iv(sv.get('ver')) is not None:              # R34c: v4 states the GT-B60 rule; b60_rule reads the version
                r['ver'] = iv(sv.get('ver'))
        elif name == 'attest' and re.fullmatch(r'c\d+x\d+', k):
            i, n = map(int, k[1:].split('x'))
            r = {'role': 'challenge', 'claim': i, 'slot': n}
        elif name == 'attest' and re.fullmatch(r'c\d+j\d+', k):
            i, n = map(int, k[1:].split('j'))
            r = {'role': 'juror', 'claim': i, 'slot': n}
        elif name == 'prize' and re.fullmatch(r'p\d+_\d+', k):
            rr, n = map(int, k[1:].split('_'))
            r = {'role': 'prize entry', 'round': rr, 'slot': n}
        elif name == 'audit' and re.fullmatch(r'a\d+_\d+_who', k):
            rr, n = map(int, k[1:-4].split('_'))
            r = {'role': 'audit entry', 'round': rr, 'slot': n}
        elif name == 'service' and k.startswith('by'):
            r = {'role': 'notarize', 'doc': k[2:10]}
        elif name == 'pool' and k.startswith('tag_'):
            r = {'role': 'pool member', 'tag': k[4:12]}
        out.append((k, v, r))
    return out


def action(name, sv, k, r):
    """the action an outside (or our) role stands for, with what storage says it paid in and got out. Pure."""
    a = dict(r)
    a['height'] = None
    a['dero_in'] = a['dero_out'] = a['mat'] = None
    if r['role'] == 'claim':
        p = f'c{r["claim"]}'
        s, b, cb, kk, nx = (iv(sv.get(p + x)) for x in ('s', 'b', 'cb', 'k', 'nx'))
        reward = iv(sv.get('reward')) or 0
        a.update(height=iv(sv.get(p + 'h')), k=kk, from_h=iv(sv.get(p + 'f')), upto_h=iv(sv.get(p + 'u')), bond=b,
                 generation_g=iv(sv.get(p + 'g')), challengers=nx or 0, status=s, status_name=STATUS.get(s, str(s)),
                 dero_in=b, mat=(kk or 0) * reward if s == 2 else 0)
        if s == 2:
            a['dero_out'] = (b or 0) + ((nx or 0) * (cb or 0)) // 2
        elif s == 4:
            a['dero_out'] = (b or 0) - (iv(sv.get(p + 'tf')) or 0)
        elif s == 3:
            a['dero_out'] = 0
        a['settled'] = s in (2, 3, 4)
    elif r['role'] == 'challenge':
        p = f'c{r["claim"]}'
        s, cb, b, nx = (iv(sv.get(p + x)) for x in ('s', 'cb', 'b', 'nx'))
        a.update(height=None, dero_in=cb, settled=s in (2, 3, 4))
        if s == 2:
            a['dero_out'] = 0
        elif s == 3 and sv.get(p + 'xr') is not None:      # v4: the stored due; the n0 first-block slots also keep xf
            n0 = iv(sv.get(p + 'n0')) or 1                 # (AUD-ATT4-R1-03, R2-01: slots 0 .. n0-1)
            a['dero_out'] = (iv(sv.get(p + 'xr')) or 0) + ((iv(sv.get(p + 'xf')) or 0) if r.get('slot') is not None and r['slot'] < n0 else 0)
        elif s == 3:
            a['dero_out'] = (cb or 0) + ((b or 0) // 2) // max(nx or 1, 1)
        elif s == 4:
            a['dero_out'] = (cb or 0) - (iv(sv.get(p + 'tx')) or 0)
    elif r['role'] == 'prize entry':
        q = f'{r["round"]}_{r["slot"]}'
        amt = iv(sv.get('a' + q))
        a.update(dero_in=amt, dero_out=amt if iv(sv.get('x' + q)) == 1 else 0, winner=iv(sv.get(f'win{r["round"]}')) == r['slot'])
    elif r['role'] == 'audit entry':
        q = f'a{r["round"]}_{r["slot"]}_'
        a.update(revealed=iv(sv.get(q + 'v')) == 1, withdrawn=iv(sv.get(q + 'x')) == 1)
    elif r['role'] == 'notarize':
        a['height'] = iv(sv.get('d' + k[2:]))
    elif r['role'] == 'pool member':
        t = k[4:]
        claimed = sum(iv(v) or 0 for kk, v in sv.items() if re.fullmatch(r'c\d+_' + re.escape(t), kk))
        credits = sum(iv(v) or 0 for kk, v in sv.items() if re.fullmatch(r'w\d+_' + re.escape(t), kk))
        a.update(height=iv(sv.get('since_' + t)) or None, stake=iv(sv.get('s_' + t)) or 0, credits=credits,
                 dero_in=(iv(sv.get('fee')) or 0) + (iv(sv.get('s_' + t)) or 0), dero_out=claimed)
        del a['tag']                                       # a tag identifies a miner on chain: not kept for externals
    return a


def lossy(sv, renders):
    """(attributed {kid: [prefix, ...]}, unattributed {prefix: n}) of the storage NAMES that carry raw signer bytes.
    renders = {kid: go_render(key bytes)}. Pure."""
    att, un = {}, {}
    for k in sv:
        if all(32 <= ord(c) < 127 for c in k):
            continue
        hit = next((i for i, r in renders.items() if r in k), None)
        if hit:
            att.setdefault(hit, []).append(k[:k.index(renders[hit])][:12])
        else:
            pre = re.match(r'[ -~]*', k).group(0)[:12]
            un[pre] = un.get(pre, 0) + 1
    return att, un


def mat_check(sv):
    """gt_attest: minted == sum(k * reward) over the status-2 claims. Pure."""
    reward = iv(sv.get('reward')) or 0
    n = iv(sv.get('nc')) or 0
    want = sum((iv(sv.get(f'c{i}k')) or 0) * reward for i in range(n) if iv(sv.get(f'c{i}s')) == 2)
    return {'minted': iv(sv.get('minted')) or 0, 'sum_of_finalized': want, 'ok': (iv(sv.get('minted')) or 0) == want}


def chain_counts(get_miners, keyhex, lo, hi):
    """normal and final miniblocks of key `keyhex` in heights [lo, hi]; get_miners(h) -> header miners[] (addresses).
    Slot 9 of a 10-slot header is the final (integrator) miniblock. Pure but for get_miners."""
    normal = final = unknown = 0
    for h in range(lo, hi + 1):
        ms = get_miners(h)
        for i, a in enumerate(ms):
            if a == 'unknown':
                unknown += 1                  # an unresolved slot: it may be the key's (GT-B60 rule: never a challenge basis)
                continue
            if addr_key(a) != keyhex:
                continue
            if i == 9 and len(ms) >= 10:
                final += 1
            else:
                normal += 1
    return {'normal': normal, 'final': final, 'unknown': unknown, 'blocks': hi - lo + 1}


M1_RULE = 'normal'   # R34c GT-B60 SETTLED: k counts the key's NORMAL miniblocks only (playbooks/gtlib.py M1_RULE, m1_slots)


def b60_rule(k, cc, ver=None):
    """GT-B60 rule as code (SETTLED in R34c: gametheory/contracts/README.md §10a, r34/gt_attest_v4.md "M1 claim rule",
    mechanisms.json M1). An M1 claim's k counts the claimant key's NORMAL miniblocks only: header slot 9 of a
    10-miniblock block is the integrator (Miner_TX.MinerAddress, the assembling node's --integrator-address), because
    the final miniblock's KeyHash is the block-header hash, so a final slot names no miner. Decisions:
      ok           k <= normal
      unresolved   normal < k <= normal + unknown (an unresolved slot may be the key's): never challenged
      final-band   normal + unknown < k <= normal + final + unknown on a contract that did NOT state the rule at claim
                   time (ver None or < 4: v3 and older): an over-claim under the rule, reported, never challenged
                   (grandfathered; the outsider claims c3 / c4 on the v3 gt_attest are in this band)
      over-claim   above that; on v4 (ver >= 4, whose storage states the rule as m1rule) every k > normal + unknown
    Only an over-claim is challengeable, so a challenge is never false: on v3 it exceeds every miniblock the key could
    be named in, on v4 it exceeds the rule the contract publishes. Pure.
    Returns {'decision': ok | unresolved | final-band | over-claim, 'challenge': bool, 'normal', 'final', 'unknown'}."""
    n, f, u = int(cc.get('normal') or 0), int(cc.get('final') or 0), int(cc.get('unknown') or 0)
    k = int(k or 0)
    stated = ver is not None and int(ver) >= 4
    if k <= n:
        d = 'ok'
    elif k <= n + u:
        d = 'unresolved'
    elif not stated and k <= n + f + u:
        d = 'final-band'
    else:
        d = 'over-claim'
    return {'decision': d, 'challenge': d == 'over-claim', 'normal': n, 'final': f, 'unknown': u}


def key_window(get_miners, keyhex, lo, hi):
    """{'blocks', 'k', 'all'}: the key's miniblocks (normal + final) and every key's miniblocks in [lo, hi] (the H6
    before/after windows of an outsider; the control is the share of all keys). Pure but for get_miners."""
    k = allmb = 0
    for h in range(lo, hi + 1):
        ms = get_miners(h)
        allmb += len(ms)
        k += sum(1 for a in ms if addr_key(a) == keyhex)
    return {'blocks': hi - lo + 1, 'k': k, 'all': allmb}


def outsider_windows(first_h, tip, w=1000, floor=None):
    """((lo, hi) before, (lo, hi) after) of an outsider's first action at height first_h: w blocks each side, the after
    window cut at the last block below the tip; the before window never starts under floor (the node floor,
    gtlib.node_floor; None = gtlib.PRUNED_FLOOR). Pure."""
    floor = _gtl().PRUNED_FLOOR if floor is None else int(floor)
    return (max(floor, first_h - w), first_h - 1), (first_h, min(tip - 1, first_h + w - 1))


def verdict(k, cc):
    n, f = cc['normal'], cc['final']
    if k == n:
        return 'k = normal miniblocks (the playbook rule)'
    if k == n + f:
        return 'k = normal + final miniblocks (GT-B60 rule: the final integrator slot does not count, an over-claim by the finals)'
    if k > n + f:
        return 'k exceeds every miniblock of the key in the range (an over-claim: challengeable)'
    return 'k is below the normal miniblocks of the key (an under-claim)'


def operator_set(contracts, ours):
    """OR-7: every operator key: our wallets' pool-tag keys and the owner of EVERY contract we deployed. Pure."""
    opset = set(ours)
    for c in contracts:
        opset |= {v for k, v, r in roles(c['name'], c['sv']) if r['role'] == 'owner'}
    return opset


def opset_root(keys, salts):
    """OR-7: the salted Merkle root (bytes) of the operator set: leaves sha3-256(salt || key) sorted, parents
    sha3-256(left || right), an odd last node carried up. salts = {kid: salt hex}; a key without a salt raises KeyError.
    Pure."""
    h = lambda b: hashlib.sha3_256(b).digest()
    level = sorted(h(bytes.fromhex(salts[kid(k)]) + bytes.fromhex(k)) for k in keys)
    if not level:
        return h(b'')
    while len(level) > 1:
        level = [h(level[i] + level[i + 1]) if i + 1 < len(level) else level[i] for i in range(0, len(level), 2)]
    return level[0]


def opset_salts(path, keys):
    """the private salt file {kid: 32-byte salt hex}: read, a salt added for every operator key that has none (mode
    600), returned. Never committed: it lives beside the run states (OR-7: shown to a jury, one salt at a time)."""
    p = Path(path)
    salts = json.loads(p.read_text()) if p.exists() else {}
    new = {kid(k): secrets.token_hex(32) for k in keys if kid(k) not in salts}
    if new:
        salts.update(new)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix('.tmp')
        tmp.write_text(json.dumps(salts, indent=1, sort_keys=True) + '\n')
        os.chmod(tmp, 0o600)
        tmp.replace(p)
    return salts


def k_agg(name, value, contributors, k_min=K_ANON):
    """OR-8: one aggregate over outside keys: published only when at least k_min distinct keys contribute. Pure."""
    k = len(set(contributors))
    pub = k >= k_min
    return {'name': name, 'k': k, 'k_min': k_min, 'published': pub, 'value': value if pub else None,
            'reason': f'k = {k} >= {k_min}' if pub else f'suppressed: k = {k} < {k_min} distinct outside keys (OR-8)'}


def outside(externals, checks, opset_kids, opset_size, root_b64):
    """OR-7 counts (operator keys excluded) and OR-8 aggregates from the classified externals and their chain checks.
    opset_kids = {kid of every operator key} (in memory only). Pure."""
    ext = [e for e in externals if e['id'] not in opset_kids]
    ids = {e['id'] for e in ext}
    mb = {}
    for c in checks:
        if c['id'] in ids:
            mb[c['id']] = mb.get(c['id'], 0) + int(c.get('normal') or 0) + int(c.get('final') or 0)
    aggs = [k_agg('outside miniblocks counted by the chain check of outside claims', sum(mb.values()), [i for i, v in mb.items() if v > 0]),
            k_agg('MAT minted to outside accounts', sum(e['totals']['mat'] for e in ext), [e['id'] for e in ext if e['totals']['mat']]),
            k_agg('DERO bonded by outside accounts (atomic)', sum(e['totals']['dero_in'] for e in ext), [e['id'] for e in ext if e['totals']['dero_in']])]
    return {'counts': {'outside_accounts': len(ids), 'outside_actions': sum(len(e['actions']) for e in ext),
                       'outside_claims': sum(1 for e in ext for a in e['actions'] if a['role'] == 'claim'),
                       'operator_keys_excluded': opset_size,
                       'opset_overlap': sum(1 for e in externals if e['id'] in opset_kids)},
            'opset': {'size': opset_size, 'root_b64': root_b64,
                      'scheme': 'sha3-256 Merkle: leaves sha3-256(salt_i || key_i) sorted, parents sha3-256(l || r), odd last carried up',
                      'salts': 'private (beside the run states; never committed)'},
            'aggregates': aggs, 'k_min': K_ANON}


def classify(contracts, ours, labels, first_seen=None):
    """the record body from contract storage. contracts = [{name, run, scid, sv, balance, install_h}], ours = {key hex:
    wallet name}, labels = {kid: label} carried over. Returns (contracts out, externals, labels). Pure."""
    seen = {}                                                           # kid -> (order key, key hex)
    per = []
    opset = operator_set(contracts, ours)                               # OR-7: every operator key, every contract
    for ci, c in enumerate(contracts):
        sv = c['sv']
        rs = roles(c['name'], sv)
        own = {v for k, v, r in rs if r['role'] == 'owner'}
        acts = []
        for si, (k, v, r) in enumerate(rs):
            if r['role'] == 'owner':
                continue
            a = action(c['name'], sv, k, r)
            mine = v in ours or v in own or v in opset
            acts.append((v, mine, a))
            if not mine:
                o = (a['height'] if a['height'] is not None else (c.get('install_h') or 10 ** 9), ci, si)
                i = kid(v)
                if i not in seen or o < seen[i][0]:
                    seen[i] = (o, v)
        per.append((c, rs, own, acts))
    nxt = 1 + max([int(re.sub(r'\D', '', x) or 0) for x in labels.values()] + [0])
    labels = dict(labels)
    for i, (o, v) in sorted(seen.items(), key=lambda kv: kv[1][0]):
        if i not in labels:
            labels[i] = f'external #{nxt}'
            nxt += 1
    renders = {kid(k): go_render(bytes.fromhex(k)) for k in set(ours) | {v for _, v in seen.values()}}
    for c, rs, own, acts in per:
        renders.update({kid(k): go_render(bytes.fromhex(k)) for k in own})
    ext = {}
    cout = []
    for c, rs, own, acts in per:
        sv = c['sv']
        att, un = lossy(sv, renders)
        tot = {w: {'actions': 0, 'dero_in': 0, 'dero_out': 0, 'mat': 0, 'accounts': set()} for w in ('ours', 'external')}
        for v, mine, a in acts:
            t = tot['ours' if mine else 'external']
            t['actions'] += 1
            t['accounts'].add(kid(v))
            for x in ('dero_in', 'dero_out', 'mat'):
                t[x] += a.get(x) or 0
            if not mine:
                e = ext.setdefault(kid(v), {'label': labels[kid(v)], 'id': kid(v), 'actions': [], '_key': v})
                e['actions'].append(dict(a, contract=c['name'], generation=generation(c['run']), scid=c['scid'][:12]))
        for i, pres in att.items():
            if i in ext or (i in labels and i not in {kid(k) for k in ours} | {kid(k) for k in own}):
                e = ext.get(i)
                if e is not None:
                    e.setdefault('signer_keyed_entries', []).extend(f'{c["name"]}:{p}' for p in pres)
        mine_ids = {kid(k) for k in ours} | {kid(k) for k in own}
        ext_ids = {i for i in att if i not in mine_ids}
        co = {'contract': c['name'], 'generation': generation(c['run']), 'install_run': c['run'], 'scid': c['scid'][:12],
              'balance': c.get('balance'), 'keys': len(sv),
              'totals': {w: dict({x: y for x, y in t.items() if x != 'accounts'}, accounts=len(t['accounts'])) for w, t in tot.items()},
              'signer_keyed_entries': {'ours': sum(len(v) for i, v in att.items() if i in mine_ids),
                                       'external': sum(len(v) for i, v in att.items() if i in ext_ids),
                                       'unattributed': sum(un.values()), 'unattributed_prefixes': un}}
        if c['name'] == 'attest':
            co['mat_check'] = mat_check(sv)
        cout.append(co)
    externals = sorted(ext.values(), key=lambda e: int(re.sub(r'\D', '', e['label']) or 0))
    for e in externals:
        e['first_height'] = min([a['height'] for a in e['actions'] if a['height'] is not None], default=None)
        e['contracts'] = sorted({f'{a["contract"]} {a["generation"]}' for a in e['actions']})
        e['totals'] = {x: sum(a.get(x) or 0 for a in e['actions']) for x in ('dero_in', 'dero_out', 'mat')}
        e['totals']['mat_by_scid'] = mat_by_scid(e['actions'])
    return cout, externals, labels


def mat_by_scid(actions):
    """AUD-ATT4-R1-01: MAT is per SCID (each gt_attest deployment mints its own asset): {scid prefix: MAT} over the
    actions. A 'mat' total over several SCIDs is a gross count of different assets, never one balance. Pure."""
    out = {}
    for a in actions:
        if a.get('mat'):
            out[a.get('scid') or '?'] = out.get(a.get('scid') or '?', 0) + int(a['mat'])
    return out


def summary(cout, externals):
    return {'externals': len(externals), 'external_actions': sum(len(e['actions']) for e in externals),
            'contracts': len(cout), 'contracts_with_external': sum(1 for c in cout if c['totals']['external']['actions']),
            'external_mat': sum(e['totals']['mat'] for e in externals),
            'external_mat_by_scid': mat_by_scid([a for e in externals for a in e['actions']]),
            'external_mat_note': 'gross count over gt_attest SCIDs; each SCID is its own asset (AUD-ATT4-R1-01): never add '
                                 'MAT across versions as one balance',
            'external_dero_in': sum(e['totals']['dero_in'] for e in externals),
            'external_dero_out': sum(e['totals']['dero_out'] for e in externals),
            'external_claims': sum(1 for e in externals for a in e['actions'] if a['role'] == 'claim'),
            'unattributed_signer_entries': sum(c['signer_keyed_entries']['unattributed'] for c in cout),
            'mat_minted_ok': all(c['mat_check']['ok'] for c in cout if 'mat_check' in c)}


# ───────────────────────────── reading ─────────────────────────────
def rpc(url, method, params=None):
    body = {'jsonrpc': '2.0', 'id': 1, 'method': method}
    if params is not None:
        body['params'] = params
    req = urllib.request.Request(url, json.dumps(body).encode(), {'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=30) as r:
        j = json.load(r)
    if 'result' not in j:
        raise RuntimeError(f'{method}: {str(j.get("error"))[:160]}')
    return j['result']


def record_dirs(gt_home):
    out = [RT]
    ob = Path(gt_home).parent / 'record-outbox' / 'harness' / 'runtime'
    if ob.is_dir():
        out.append(ob)
    return out


def records(dirs, pattern):
    seen = {}
    for d in dirs:
        for f in sorted(glob.glob(str(Path(d) / pattern))):
            seen.setdefault(Path(f).name, Path(f))
    return [seen[k] for k in sorted(seen)]


def inventory(gt_home, dirs):
    """[{name, run, scid, install_h}] of every contract our mainnet runs installed (deduplicated by SCID, the earliest
    run first) and the full pool SCIDs of the pool records."""
    runs = []
    for f in sorted(glob.glob(str(Path(gt_home) / 'runs' / '*' / 'state.json'))):
        try:
            s = json.loads(Path(f).read_text())
        except (OSError, ValueError):
            continue
        if s.get('network') != 'mainnet' or not s.get('scids'):
            continue
        runs.append((s.get('created', ''), s.get('run_id') or Path(f).parent.name, s['scids'], s.get('install_h') or {}))
    out, have = [], set()
    for _, run, scids, ih in sorted(runs):
        for n, sc in sorted(scids.items()):
            if re.fullmatch(r'[0-9a-f]{64}', str(sc)) and sc not in have:
                have.add(sc)
                out.append({'name': n, 'run': run, 'scid': sc, 'install_h': ih.get(n)})
    for f in records(dirs, 'gt_pool_mainnet_2*.json'):
        r = json.loads(f.read_text())
        for n, sc in (r.get('scids') or {}).items():
            if re.fullmatch(r'[0-9a-f]{64}', str(sc)) and sc not in have:
                have.add(sc)
                out.append({'name': n, 'run': r.get('run', '?'), 'scid': sc, 'install_h': None})
    return out, {run: scids for _, run, scids, _ in runs}


def export_inventory(inv, gt_home, export=None):
    """R36 GT-B144: export every inventory SCID (run states + pool records) as node 2's list (gt_cycle.export_scids:
    <gt_home>/../private/node2_scids.txt, 0600, outside the repository, plus its content-addressed copy). Only gt_cycle
    exported it, so contracts installed by another playbook (the v5 pool and beacon, keeper 2026-11-29) were missing:
    gt_fresh node2_sc 'node 2 read 23 SCs, gt_external summary.contracts is 25'. Returns turnstile_record or None (the
    export is refused or unavailable: the record is never blocked by it). No SCID is written to any record."""
    ids = sorted({c['scid'] for c in inv or [] if re.fullmatch(r'[0-9a-f]{64}', str(c.get('scid')))})
    if not ids:
        return None
    try:
        if export is None:
            import importlib.util as _iu
            sp = _iu.spec_from_file_location('gt_cycle_x', Path(__file__).resolve().parent.parent.parent / 'playbooks/gt_cycle.py')
            m = _iu.module_from_spec(sp)
            sp.loader.exec_module(m)
            export = m.export_scids
        return export(ids, str(Path(gt_home).parent / 'private' / 'node2_scids.txt'))
    except (ValueError, OSError, ImportError):
        return None


def _pool_ids():
    import importlib.util as _iu
    sp = _iu.spec_from_file_location('pool_ids', Path(__file__).resolve().parent / 'pool_ids.py')
    m = _iu.module_from_spec(sp)
    sp.loader.exec_module(m)
    return m


def our_tags(dirs, gt_home=None):
    """{wallet: 16-hex tag} of the pool records. R34g-P3-F4: a record holds tag labels; each resolves to the full tag
    of the private run states (pool_ids.resolve, `gt_home`), a legacy record's full tag is kept, and a label no private
    source knows stays the label (it matches no storage tag: counted as not ours, the fail-closed side of R4)."""
    tags = {}
    recs = [json.loads(f.read_text()) for f in records(dirs, 'gt_pool_mainnet_2*.json')]
    PI = _pool_ids() if recs else None
    for r in recs:
        tags.update(PI.resolve(r, 'mainnet', home=gt_home, records=recs).get('tags') or {})
    return tags


def recorded_calls(dirs, run_scids):
    """{scid: {'calls': n, 'deposit': atomic}} of our own recorded calls (cycle and pool records)."""
    out = {}
    for f in records(dirs, 'gt_cycle_mainnet_2*.json') + records(dirs, 'gt_pool_mainnet_2*.json') + records(dirs, 'gt_pool_close_mainnet_2*.json'):
        try:
            r = json.loads(f.read_text())
        except (OSError, ValueError):
            continue
        sc = run_scids.get(r.get('run')) or {}
        for c in (r.get('calls') or []) + (r.get('proofs') or []):
            s = sc.get(c.get('sc') or ('pool' if r.get('pool_version') else None))
            if s:
                o = out.setdefault(s, {'calls': 0, 'deposit': 0})
                o['calls'] += 1
                o['deposit'] += int(c.get('deposit') or 0)
    return out


def node_floor_of(info, node):
    """R34 GT-B88: the node's read floor (gtlib.node_floor from the GetInfo already read); None on a testnet node"""
    if info.get('testnet') is True:
        return None
    return _gtl().node_floor(node, rpc=lambda hp, m, p=None: info)


def build(a, prev, get=None):
    get = get or (lambda m, p=None: rpc(a.rpc, m, p))
    info = get('DERO.GetInfo')
    h = int(info['height'])
    floor = node_floor_of(info, a.rpc)
    if floor is not None:
        try:
            _gtl().floor_check(a.rpc, h, floor=floor)        # R34 GT-B88: was a static 7,498,540
        except _gtl().BelowFloor as ex:
            raise RuntimeError(str(ex))
    dirs = record_dirs(a.gt_home)
    inv, run_scids = inventory(a.gt_home, dirs)
    if not inv:
        raise RuntimeError('no mainnet contract in the run states')
    export_inventory(inv, a.gt_home)                 # R36 GT-B144: node 2's SCID list follows the inventory
    tags = our_tags(dirs, a.gt_home)
    cs = []
    for c in inv:
        r = get('DERO.GetSC', {'scid': c['scid'], 'code': False, 'variables': True})
        cs.append(dict(c, sv=r.get('stringkeys') or {}, balance=int(r.get('balance', 0))))
    ours = {}
    for c in cs:
        if c['name'] == 'pool':
            for w, t in tags.items():
                v = str(c['sv'].get(f'tag_{t}', ''))
                if KEY_RX.fullmatch(v):
                    ours[v] = w
    if len(set(ours.values())) < len(tags):
        raise RuntimeError(f'our keys: {len(set(ours.values()))} of {len(tags)} wallets resolved from the pool tags')
    cout, externals, labels = classify(cs, ours, (prev or {}).get('labels') or {})
    ops = operator_set(cs, ours)                                        # OR-7 (in memory; only size + root are written)
    salts = opset_salts(a.opset_salts or Path(a.gt_home).parent / 'private' / 'opset_salts.json', ops)
    root_b64 = base64.urlsafe_b64encode(opset_root(ops, salts)).decode().rstrip('=')
    calls = recorded_calls(dirs, run_scids)
    for co, c in zip(cout, cs):
        rc = calls.get(c['scid']) or {}
        co['ours_recorded'] = {'calls': rc.get('calls', 0), 'deposit': rc.get('deposit', 0)}
    # GT-B60 chain check of every outside claim (scanned once; reused from the previous record while the claim is the same)
    old = {(x['id'], x['scid'], x['claim'], x['from_h'], x['upto_h']): x for x in (prev or {}).get('chain_checks', [])}
    checks = []
    for e in externals:
        for x in e['actions']:
            if x['role'] != 'claim' or x.get('from_h') is None:
                continue
            key = (e['id'], x['scid'], x['claim'], x['from_h'], x['upto_h'])
            if key in old and 'unknown' in old[key]:      # R34 WS2: a check without unresolved slots is rescanned
                cc = {k: old[key].get(k, 0) for k in ('normal', 'final', 'unknown', 'blocks')}
            else:
                if floor is not None and int(x['from_h']) < floor:
                    # R34 GT-B88: a claim range under the node floor is not read (the node no longer holds it): the
                    # claim stays unchecked, as a claim without a range does, and says why
                    x['chain_refused'] = f'from_h {x["from_h"]} below the node floor {floor}'
                    continue
                cc = chain_counts(lambda hh: get('DERO.GetBlock', {'height': hh})['block_header'].get('miners') or [],
                                  e['_key'], x['from_h'], x['upto_h'])
            x['chain'] = dict(cc, verdict=verdict(x['k'], cc), b60=b60_rule(x['k'], cc, x.get('ver'))['decision'])
            checks.append(dict(id=e['id'], scid=x['scid'], claim=x['claim'], from_h=x['from_h'], upto_h=x['upto_h'], **cc))
    out_ = outside(externals, checks, {kid(k) for k in ops}, len(ops), root_b64)
    for e in externals:
        e.pop('_key', None)
    rec = {'measured_at': time.strftime('%Y-%m-%dT%H:%M:%S%z'), 'network': 'mainnet', 'height': h,
           'sources': {'contracts': 'the mainnet run states (operator machine) and harness/runtime/gt_pool_mainnet_*.json',
                       'our_keys': 'pool tag_<tag> values for the recorded tags of m1..m5, and each contract\'s owner',
                       'rpc': 'DERO.GetInfo, DERO.GetSC, DERO.GetBlock (outside claim ranges only), read-only'},
           'ours': {'wallets': sorted(set(ours.values())), 'keys_resolved': len(ours)},
           'summary': summary(cout, externals), 'contracts': cout, 'externals': externals,
           'chain_checks': checks, 'labels': labels, 'outside': out_,
           'note': 'labels, not identities: an external is one signer key seen in our contracts\' storage; no key, '
                   'address or full id is kept. DERO in/out are what the contract storage records per action (claim '
                   'bonds and refunds, prize principal, pool fee + stake and claims); None where storage keeps no amount.'}
    return rec


def check(rec):
    bad = []
    if not rec.get('contracts'):
        bad.append('no contract')
    if not (rec.get('summary') or {}).get('mat_minted_ok', False):
        bad.append('a gt_attest minted total != sum of its finalized claims')
    sm = rec.get('summary') or {}
    if 'external_mat_by_scid' in sm and sum(sm['external_mat_by_scid'].values()) != sm.get('external_mat'):
        bad.append('external MAT per SCID does not add up to the gross count')
    blob = json.dumps(rec)
    if privkit.HEX_KEY_RX.search(blob) or privkit.ADDR_RX.search(blob) or '/Users/' in blob:
        bad.append('a full id or key, an address or a local path in the record')
    for e in rec.get('externals', []):
        if not re.fullmatch(r'external #\d+', e.get('label', '')) or not re.fullmatch(r'[0-9a-f]{12}', e.get('id', '')):
            bad.append(f'an external without a stable label: {e.get("label")}')
    o = rec.get('outside')
    if o is not None:                                   # OR-7 / OR-8 (records from before GT-B19 have none)
        cnt = o.get('counts') or {}
        if cnt.get('opset_overlap') != 0:
            bad.append(f'OR-7: {cnt.get("opset_overlap")} outside id(s) are in the operator set')
        if cnt.get('outside_accounts') != len({e.get('id') for e in rec.get('externals', [])}) - (cnt.get('opset_overlap') or 0):
            bad.append('OR-7: the outside count is not the externals minus the operator set')
        if not (o.get('opset') or {}).get('size') or not re.fullmatch(r'[A-Za-z0-9_-]{43}', str((o.get('opset') or {}).get('root_b64', ''))):
            bad.append('OR-7: no operator-set size and 32-byte root')
        for g in o.get('aggregates') or []:
            if g.get('published') and (g.get('k') or 0) < K_ANON:
                bad.append(f'OR-8: {g.get("name")} published with k = {g.get("k")} < {K_ANON}')
            if not g.get('published') and g.get('value') is not None:
                bad.append(f'OR-8: {g.get("name")} is suppressed but carries a value')
    return bad


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--rpc', default='http://127.0.0.1:10102/json_rpc')
    ap.add_argument('--gt-home', default=os.environ.get('GT_HOME', str(Path.home() / 'derohe-persist' / 'gt-sim')))
    ap.add_argument('--out', default=str(OUT))
    ap.add_argument('--opset-salts', default=None, help='OR-7: the private salt file (default <gt-home>/../private/opset_salts.json)')
    ap.add_argument('--check', action='store_true')
    a = ap.parse_args(argv)
    out = Path(a.out)
    prev = json.loads(out.read_text()) if out.exists() else None
    if a.check:
        if prev is None:
            print('no record'); return 3
        bad = check(prev)
        print('ok' if not bad else 'FAIL ' + '; '.join(bad)); return 3 if bad else 0
    try:
        rec = build(a, prev)
    except (OSError, RuntimeError) as e:
        if prev is not None:                       # the page keeps the previous snapshot, dated; the pipeline goes on
            print(f'node unreachable or refused ({e}); previous record kept ({prev.get("measured_at")})'); return 0
        print(f'node unreachable or refused ({e}); no previous record'); return 2
    bad = check(rec)
    if bad:
        print('FAIL ' + '; '.join(bad)); return 3
    tmp = out.with_suffix('.tmp')
    tmp.write_text(json.dumps(rec, indent=1) + '\n')
    tmp.replace(out)
    s = rec['summary']
    print(f"written {out.name}: height {rec['height']}, {s['contracts']} contracts, {s['externals']} external account(s), "
          f"{s['external_actions']} external action(s), external MAT {s['external_mat']}, unattributed signer entries "
          f"{s['unattributed_signer_entries']}")
    return 0


if __name__ == '__main__':
    sys.exit(main())
