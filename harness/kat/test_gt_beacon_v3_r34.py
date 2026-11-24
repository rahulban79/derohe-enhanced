#!/usr/bin/env python3
"""R34 GT-B47 KATs: gt_beacon v3 (gametheory/contracts/r34/gt_beacon_v3.bas) and the cycle helpers that write to a
beacon (playbooks/gt_pool_cycle.py). Pure: no node, no wallet, nothing sent.

  B1 the live v2 source is byte-identical to the one installed on mainnet (sha256 pinned at 2ca8e2a9), and v3 is a
     separate file with ver 3 and a sidecar (gametheory/contracts/gt_beacon.md) that names every v3 entrypoint
  B2 RA-BC-I1: v3 Publish writes the history as "<range> | <h> | <v>" (line 98, the value last); beacon_history splits
     v3 at the first two separators and v2 at the last two, so values holding " | " come back byte for byte
  B3 RA-BC-L1: v3 Publish refuses an identical value and range (line 95); publish_needed is False exactly for the
     stored (hex-encoded) value and range; the cycle's publish_entry skips such a call (fake cycle) and every beacon
     Publish of the cycle goes through publish_entry; the install height is inclusion_height (bh_of, else
     GetTransaction block_height, never the current height)
  B4 RA-BC-I3 / RA-BC-I2: Cancel is owner-only and deletes pend; SweepAsset pays ADDRESS_RAW(to) after IS_ADDRESS_VALID,
     refuses DERO; no function sends DERO; every function refuses a DERO deposit
  B5 the install-cap test targets r34/gt_beacon_v3.bas, and the cycle installs it only with --beacon-version 3
  B6 R34c AB1-01: Subscribe and Unsubscribe key sub_<SHA3256(SCID() + SIGNER())> (bound to the beacon, no prefix in
     common with the gt_pool tag SHA3256(SIGNER())[0:8]); no other function hashes SIGNER() alone; the sidecar states
     it, and states AB2-01 (the key is a pseudonym anyone links from a known key, not unlinkable)
  B7 R34c AB1-02 (ACCEPTED, bounded): a ProveParent of h - 1 after h widens the pool_e<e> range beacon_ranges computes
     backwards (from falls), so v3 must keep from free: Publish has no from-monotone refusal, keeps upto monotone
     (line 94) and the replaced range in the history (line 98); the sidecar states the limit

Each KAT has planted defects (MUTATIONS) that must be caught by an assertion; a crash does not count.
  python3 -I harness/kat/test_gt_beacon_v3_r34.py      exit 0 PASS · 3 a KAT failed · 4 a mutation survived
"""
import hashlib, importlib.util, re, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PATHS = {'v3': 'gametheory/contracts/r34/gt_beacon_v3.bas', 'v2': 'gametheory/contracts/gt_beacon.bas',
         'md': 'gametheory/contracts/gt_beacon.md', 'cycle': 'playbooks/gt_pool_cycle.py', 'cap': 'dvm/r34_install_cap_test.go'}
V2_SHA256 = 'a2885bb3255502d5'   # sha256 prefix of git show 2ca8e2a9:gametheory/contracts/gt_beacon.bas


def text(over, key):
    return Path(over.get(key) or ROOT / PATHS[key]).read_text()


def load(over, key, name):
    sys.path.insert(0, str(ROOT / 'playbooks'))
    spec = importlib.util.spec_from_file_location(name, Path(over.get(key) or ROOT / PATHS[key]))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def functions(src):
    return {m.group(1): m.group(0) for m in re.finditer(r'(?s)Function (\w+)\(.*?End Function', src)}


def lines(body):
    out = {}
    for ln in body.split('\n')[1:]:
        m = re.match(r'\s*(\d+)\s+(.*)$', ln)
        if m:
            out[int(m.group(1))] = m.group(2).strip()
    return out


def b1(over):
    bad = []
    if hashlib.sha256(text(over, 'v2').encode()).hexdigest()[:16] != V2_SHA256:
        bad.append('gt_beacon.bas (v2, on chain) changed')
    v3 = text(over, 'v3')
    if 'STORE("ver", 3)' not in v3:
        bad.append('v3 does not store ver 3')
    md = text(over, 'md')
    ep = re.search(r'Entrypoints: ([^(]*)\(', md)
    names = {x.strip() for x in re.split(r'[,\s]+', ep.group(1)) if x.strip()} if ep else set()
    for n in functions(v3):
        if n not in names:
            bad.append(f'{n} not in the sidecar')
    return not bad, bad or 'v2 pinned, v3 ver 3, every entrypoint in gt_beacon.md'


def b2(over):
    bad = []
    pub = lines(functions(text(over, 'v3')).get('Publish', ''))
    if pub.get(98) != 'STORE("o" + ITOA(LOAD("n_" + k)) + "_" + k, LOAD("r_" + k) + " | " + ITOA(LOAD("h_" + k)) + " | " + LOAD("v_" + k))':
        bad.append(f'v3 history line {pub.get(98)}')
    C = load(over, 'cycle', 'cycle_b2')

    def rd(e, ver):
        try:
            return C.beacon_history(e, ver)
        except ValueError as ex:      # a misread that cannot even parse the height is a wrong read, not a pass
            return ('error', str(ex))
    for v in ('a', 'a | b', 'x | 1-2 | 3', ' | ', '||'):
        if rd(f'900-950 | 1000 | {v}', 3) != ('900-950', 1000, v):
            bad.append(f'v3 read of {v!r}: {rd(f"900-950 | 1000 | {v}", 3)}')
        if rd(f'{v} | 900-950 | 1000', 2) != ('900-950', 1000, v):
            bad.append(f'v2 read of {v!r}')
    return not bad, bad or 'value last on v3; both readers return 5 bar-laden values exactly'


class _Run:
    def __init__(self):
        self.state = {'scids': {'beacon': 'ab' * 32}}

    def save(self):
        pass


def b3(over):
    bad = []
    pub = lines(functions(text(over, 'v3')).get('Publish', ''))
    if pub.get(95) != 'IF LOAD("v_" + k) == v && LOAD("r_" + k) == r THEN GOTO 900' or pub.get(75) != 'LET r = ITOA(from) + "-" + ITOA(upto)':
        bad.append('v3 Publish does not refuse an identical value and range')
    C = load(over, 'cycle', 'cycle_b3')
    bv = {'v_pool_scid': '3f2a'.encode().hex(), 'r_pool_scid': '900-900'.encode().hex()}
    if C.publish_needed(bv, 'pool_scid', '3f2a', 900, 900) or not C.publish_needed(bv, 'pool_scid', '3f2a', 900, 950) \
            or not C.publish_needed(bv, 'pool_scid', '3f2b', 900, 900) or not C.publish_needed({}, 'pool_scid', '3f2a', 900, 900):
        bad.append('publish_needed is not "different value or range"')
    c = object.__new__(C.PoolCycle)
    c.names, c.calls, c.events = ['m1'], [], []
    c.vars = lambda key: (dict(bv), 0)
    c.ev = lambda kind, **kw: c.events.append(kind)
    c.call = lambda n, key, entry, args=(), dero=0: c.calls.append(entry) or 'aa' * 32
    c.publish_entry('pool_scid', '3f2a', 900, 900)
    c.publish_entry('pool_scid', '3f2a', 900, 950)
    if c.calls != ['Publish'] or c.events != ['beacon_skip']:
        bad.append(f'publish_entry calls {c.calls} events {c.events}')
    src = text(over, 'cycle')
    if re.search(r"'beacon', 'Publish'", src.split('def publish_entry')[1].split('def lock_plan')[0].replace(
            "return self.call(self.names[0], 'beacon', 'Publish'", '', 1)):
        bad.append('a cycle Publish bypasses publish_entry')
    # inclusion height
    c.bh_of = {'tx1': 7000}
    # R34f-P3-F3: block_height is a topoheight, converted by GetBlockHeaderByTopoHeight (this fake chain: topo == height)
    c.daemon = lambda m, p=None: ({'block_header': {'height': int(p['topoheight'])}} if m == 'DERO.GetBlockHeaderByTopoHeight' else
                                  {'txs': [{'block_height': 6990}]} if p['txs_hashes'] == ['tx2'] else {'txs': [{'block_height': 0}]})
    c.height = lambda: 99999
    if c.inclusion_height('tx1') != 7000 or c.inclusion_height('tx2') != 6990:
        bad.append('inclusion_height does not use bh_of / GetTransaction')
    try:
        c.inclusion_height('tx3')
        bad.append('an unknown inclusion height fell back to something')
    except RuntimeError:
        pass
    if "self.run.state.setdefault('install_h', {})[key] = self.inclusion_height(txid)" not in src:
        bad.append('install does not record the inclusion height')
    return not bad, bad or 'identical Publish refused on v3; publish_needed; publish_entry skips; inclusion height (bh_of, GetTransaction, never current)'


def b4(over):
    bad = []
    fn = functions(text(over, 'v3'))
    ca = lines(fn.get('Cancel', ''))
    if 'IF LOAD("owner") != SIGNER() THEN GOTO 900' not in ca.values() or 'DELETE("pend")' not in ca.values():
        bad.append('Cancel is not an owner-only delete of pend')
    sw = fn.get('SweepAsset', '')
    if 'SEND_ASSET_TO_ADDRESS(r, amt, a)' not in sw or 'IF IS_ADDRESS_VALID(r) == 0 THEN GOTO 900' not in sw \
            or 'HEXDECODE("0000000000000000000000000000000000000000000000000000000000000000")' not in sw:
        bad.append('SweepAsset does not pay a valid named address / refuse DERO')
    for n, b in fn.items():
        if 'SEND_DERO_TO_ADDRESS' in b:
            bad.append(f'{n} sends DERO')
        if 'IF DEROVALUE() != 0 THEN GOTO 900' not in b:
            bad.append(f'{n} accepts a deposit')
    return not bad, bad or f'Cancel owner-only, sweep to a named address, {len(fn)} functions: no DERO in or out'


def b5(over):
    bad = []
    if '"r34/gt_beacon_v3.bas": 18500' not in text(over, 'cap'):
        bad.append('no install-cap target for beacon v3')
    src = text(over, 'cycle')
    if "BEACON_SRC = {2: 'gt_beacon.bas', 3: 'r34/gt_beacon_v3.bas'}" not in src or "if key == 'beacon' and self.beacon_version >= 3:" not in src \
            or "ap.add_argument('--beacon-version', type=int, choices=[2, 3], default=2" not in src:
        bad.append('the cycle does not select beacon v3 by --beacon-version (default 2)')
    return not bad, bad or 'install-cap target; --beacon-version 3 selects v3, default stays v2'


def b6(over):
    bad = []
    fn = functions(text(over, 'v3'))
    for n in ('Subscribe', 'Unsubscribe'):
        if 'LET s = "sub_" + HEX(SHA3256(SCID() + SIGNER()))' not in fn.get(n, ''):
            bad.append(f'{n} does not key the subscriber by SHA3256(SCID() + SIGNER())')
    for n, b in fn.items():
        if 'SHA3256(SIGNER())' in b:
            bad.append(f'{n} hashes SIGNER() alone (the gt_pool tag prefix)')
    if 'AB1-01' not in text(over, 'md') or 'SHA3256(SCID() + key)' not in text(over, 'md'):
        bad.append('the sidecar does not state AB1-01')
    if 'AB2-01' not in text(over, 'md') or 'links it from a known key' not in text(over, 'md'):
        bad.append('the sidecar does not state the AB2-01 limit (pseudonym, linkable from a known key)')
    return not bad, bad or 'Subscribe / Unsubscribe key sub_<SHA3256(SCID() + SIGNER())>; no SIGNER()-only hash; sidecar states AB1-01'


def b7(over):
    bad = []
    C = load(over, 'cycle', 'cycle_b7')
    v1 = {'pr1601': '1', 'pr1650': '1'}
    v2 = {**v1, 'pr1600': '1'}             # a later ProveParent of 1600 (1601 proven first)
    r1, r2 = C.beacon_ranges(v1, 400, 4), C.beacon_ranges(v2, 400, 4)
    if r1['epoch'] != [1601, 1650] or r2['epoch'] != [1600, 1650]:
        bad.append(f"beacon_ranges {r1['epoch']} -> {r2['epoch']}: the widening case is not reproduced")
    pb = functions(text(over, 'v3')).get('Publish', '')
    if re.search(r'IF from < ', pb):
        bad.append('Publish refuses a smaller from: the cycle\'s widened pool_e<e> republish would revert')
    if '94 IF upto < LOAD("u_" + k) THEN GOTO 900' not in pb or '20 IF LOAD("owner") != SIGNER() THEN GOTO 900' not in pb:
        bad.append('Publish lost the owner check or the upto-monotone bound')
    if 'AB1-02' not in text(over, 'md'):
        bad.append('the sidecar does not state AB1-02')
    return not bad, bad or f"pool_e range widens {r1['epoch']} -> {r2['epoch']}; Publish keeps from free, upto monotone, owner-only; sidecar states AB1-02"


KATS = [('B1', b1), ('B2', b2), ('B3', b3), ('B4', b4), ('B5', b5), ('B6', b6), ('B7', b7)]
MUTATIONS = [
    ('B1', 'v2', 'STORE("ver", 2)', 'STORE("ver", 3)', 'the live v2 source edited'),
    ('B1', 'md', 'Cancel, Accept, SetHdr', 'Accept, SetHdr', 'an entrypoint missing from the sidecar'),
    ('B2', 'v3', 'LOAD("r_" + k) + " | " + ITOA(LOAD("h_" + k)) + " | " + LOAD("v_" + k))', 'LOAD("v_" + k) + " | " + LOAD("r_" + k) + " | " + ITOA(LOAD("h_" + k)))', 'value first again'),
    ('B2', 'cycle', "        v, r, h = entry.rsplit(' | ', 2)", "        v, r, h = entry.split(' | ', 2)", 'v2 read left to right'),
    ('B3', 'v3', '95 IF LOAD("v_" + k) == v && LOAD("r_" + k) == r THEN GOTO 900\n', '', 'identical republish accepted'),
    ('B3', 'cycle', "    return not (hexvar(bv.get('v_' + k, '')) == v and hexvar(bv.get('r_' + k, '')) == f'{int(frm)}-{int(upto)}')",
     "    return not (hexvar(bv.get('v_' + k, '')) == v)", 'a new range not republished'),
    ('B3', 'cycle', "        if not publish_needed(self.vars('beacon')[0], k, val, frm, upto):", "        if False:", 'no skip'),
    ('B3', 'cycle', "        if int(tx.get('block_height', 0) or 0) > 0:\n            return PoolCycle.height_of_topo(self, tx['block_height'])\n        raise",
     "        if int(tx.get('block_height', 0) or 0) > 0:\n            return PoolCycle.height_of_topo(self, tx['block_height'])\n        return self.height()\n        raise", 'install height falls back to the current height'),
    ('B4', 'v3', '40 DELETE("pend")\n', '', 'Cancel keeps pend'),
    ('B4', 'v3', '70 SEND_ASSET_TO_ADDRESS(r, amt, a)\n', '70 SEND_ASSET_TO_ADDRESS(SIGNER(), amt, a)\n', 'sweep pays the owner'),
    ('B5', 'cycle', "            if key == 'beacon' and self.beacon_version >= 3:", "            if key == 'beacon':", 'v3 installed by default'),
    ('B6', 'v3', '40 LET s = "sub_" + HEX(SHA3256(SCID() + SIGNER()))', '40 LET s = "sub_" + HEX(SHA3256(SIGNER()))', 'Subscribe keyed by the pool-tag hash again (AB1-01 back)'),
    ('B6', 'v3', '30 LET s = "sub_" + HEX(SHA3256(SCID() + SIGNER()))', '30 LET s = "sub_" + HEX(SHA3256(SIGNER()))', 'Unsubscribe keyed by the pool-tag hash'),
    ('B6', 'md', 'SHA3256(SCID() + key)', 'SHA3256(key)', 'the sidecar does not state the fix'),
    ('B6', 'md', 'links it from a known key', 'cannot link it', 'the sidecar claims unlinkability again (AB2-01)'),
    ('B7', 'v3', '94 IF upto < LOAD("u_" + k) THEN GOTO 900\n', '94 IF upto < LOAD("u_" + k) THEN GOTO 900\n944 IF from < 1 THEN GOTO 900\n', 'Publish refuses a smaller from (breaks the widened republish)'),
    ('B7', 'v3', '94 IF upto < LOAD("u_" + k) THEN GOTO 900\n', '', 'upto no longer monotone'),
    ('B7', 'cycle', "    pe = [h for h in pr if h // epochlen == e]", "    pe = [h for h in pr if h // epochlen == e][-1:]", 'beacon_ranges no longer widens'),
]


def main():
    fails = 0
    for k, f in KATS:
        try:
            ok, why = f({})
        except Exception as ex:  # noqa: BLE001
            ok, why = False, f'{type(ex).__name__}: {ex}'
        print(f"{'ok  ' if ok else 'FAIL'} {k}: {why}")
        fails += not ok
    if fails:
        print(f'\nr34 gt_beacon v3 KATs: {len(KATS) - fails}/{len(KATS)} ok · mutations not run (a KAT failed)')
        return 3
    missed = 0
    with tempfile.TemporaryDirectory() as td:
        for i, (k, key, old, new, what) in enumerate(MUTATIONS):
            src = (ROOT / PATHS[key]).read_text()
            if src.count(old) != 1:
                print(f'MISSED {k}: target not found once ({what})')
                missed += 1
                continue
            mp = Path(td) / f'm{i}_{Path(PATHS[key]).name}'
            mp.write_text(src.replace(old, new, 1))
            try:
                ok, _ = dict(KATS)[k]({key: str(mp)})
            except Exception:  # noqa: BLE001 — a crash proves nothing
                ok = True
            caught = not ok
            missed += not caught
            print(f"{'CAUGHT' if caught else 'MISSED'} {k}: {what}")
    print(f'\nr34 gt_beacon v3 KATs: {len(KATS)}/{len(KATS)} ok · mutations proved {len(MUTATIONS) - missed}/{len(MUTATIONS)}')
    return 4 if missed else 0


if __name__ == '__main__':
    sys.exit(main())
