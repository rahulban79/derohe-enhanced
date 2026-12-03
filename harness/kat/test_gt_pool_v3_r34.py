#!/usr/bin/env python3
"""R34 W34-2 KATs: the pool tooling reads gt_pool v3 and still reads v2 (artifacts/dero-game-theory-rft.md §8.4).
Pure: no node, no wallet; real mainnet blocks from dvm/testdata/r33_mainnet_blocks.json, synthetic contract storage
in the contract's own key layout (gametheory/contracts/gt_pool.bas v3; gametheory/contracts/r33/gt_pool.bas v2).

  V1 parse_block reads a 2-byte varint tx count (128, 200, 280 txs) exactly as v3 pproc does, and refuses a wrong
     count, including a wrong low byte (R34 PA-01)
  V2 expected_epoch leaves out a (height, tag) the contract did not credit (v3: non-member at proof time, no Late)
  V3 pool_audit.audit_state: a consistent v3 epoch PASSES (provenance identities, Late credit counted); a tampered
     sponsor total, a tampered global total, or a missing Late mark FAILS; a v2 storage is audited as v2
  V4 beacon_ranges (R34 BC-02): pool_e<e> = the epoch's proven range, pool_census = lowest..highest proven height of
     every census epoch, pool_scid = the install height
  V5 chunk_args (ALT-N9-a): h, ntx, L and 22 Hash ('H') chunks that reassemble the block; None above 704 bytes
  V6 gt_status.pool_state v3: future smoothed pots count in the decomposition; provenance_ok; a broken identity is
     refused by check()
  V7 pool_census.provenance: v3 per-epoch sources and the entry-fee share; None for v2
  V8 the playbook installs the current sources, rotates provers over members, and keeps the resume rules
  V9 rollover_due follows the contract's Rollover deadline (e + 5) * epochlen + grace (R34 sim pre-flight)

  python3 -I harness/kat/test_gt_pool_v3_r34.py       exit 0 PASS · 3 a KAT failed · 4 a mutation survived
"""
import hashlib, importlib.util, json, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PATHS = {'cycle': 'playbooks/gt_pool_cycle.py', 'audit': 'harness/gametheory/pool_audit.py',
         'status': 'harness/gametheory/gt_status.py', 'census': 'harness/gametheory/pool_census.py'}


def load(over, key, name):
    path = Path(over.get(key) or ROOT / PATHS[key])
    sys.path.insert(0, str(ROOT / 'playbooks'))
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def blocks():
    return json.loads((ROOT / 'dvm/testdata/r33_mainnet_blocks.json').read_text())


def varint(n):
    out = bytearray()
    while True:
        b = n & 0x7f
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def synth(b, n, tags=None, h=None):
    """real block b with n tx hashes (varint count), optional tags in non-final miniblocks and height fields set to h"""
    raw = bytearray.fromhex(b['blob'])
    p = len(raw) - 32 * b['txcount'] - 1
    q = p - 48 * 10 - 1
    for i, t in enumerate(tags or []):
        if t:
            raw[q + 1 + 48 * i + 32:q + 1 + 48 * i + 40] = bytes.fromhex(t)
    if h is not None:
        for i in range(10):
            raw[q + 1 + 48 * i + 3:q + 1 + 48 * i + 8] = h.to_bytes(5, 'big')
    raw = bytes(raw[:p]) + varint(n) + b''.join(hashlib.sha3_256(f'tx{i}'.encode()).digest() for i in range(n))
    return raw.hex()


def v1(over):
    g = load(over, 'cycle', 'v1')
    b, bad = blocks()[0], []
    for n in (127, 128, 200, 280):
        try:
            _, mbs = g.parse_block(synth(b, n), n, 10)
        except (ValueError, IndexError) as ex:          # the true count must parse: a refusal is a defect, not a crash
            bad.append(f'{n} txs refused: {ex}')
            continue
        if len(mbs) != 10 or any(x[3] != b['height'] for x in mbs) or not mbs[-1][0]:
            bad.append(f'{n} txs: layout')
        for wrong in (n - 1, n + 1):
            try:
                g.parse_block(synth(b, n), wrong, 10)
                bad.append(f'{n} txs parsed as {wrong}')
            except (ValueError, IndexError):
                pass
    raw = bytearray.fromhex(synth(b, 200))
    raw[len(raw) - 32 * 200 - 2] ^= 0x01                 # the low varint byte of 200 (0xc8) corrupted
    try:
        g.parse_block(raw.hex(), 200, 10)
        bad.append('a wrong low count byte accepted')
    except ValueError:
        pass
    return not bad, '; '.join(bad) or '127/128/200/280 txs parsed; wrong counts and a wrong low byte refused'


def v2(over):
    g = load(over, 'cycle', 'v2')
    b = blocks()[0]
    A, B = 'a1' * 8, 'b2' * 8
    h = b['height']
    _, mbs = g.parse_block(synth(b, 0, [A, A, B]), 0, 10)
    w, W, TW = g.expected_epoch([(h, mbs)], {A, B}, skip={(h, A)})
    ok = w == {B: 1} and TW == 100
    w2, _, _ = g.expected_epoch([(h, mbs)], {A, B})
    return ok and w2 == {A: 2, B: 1}, f'with skip {w} TW {TW}; without {w2}'


def v3_storage(late_marked=True):
    """one v3 epoch: alice (member) 2 miniblocks credited at proof time; lena registered after the proof (her 3
    miniblocks in u<h>), credited by Late when late_marked; a Fund of 80,000 net spread 10,000 into e; one claim."""
    b = blocks()[0]
    A, Ln = 'a1' * 8, 'c3' * 8
    h, e = b['height'], b['height'] // 400
    blob = synth(b, 0, [A, A, Ln, Ln, Ln, '', '', '', ''], h)
    unk = bytes.fromhex(Ln) * 3 + bytes.fromhex(blob)[0:0]
    mb = g_parse(blob)
    others = b''.join(bytes.fromhex(x[2]) for x in mb[5:9])
    v = {'ver': 3, 'epochlen': 400, 'mcount': 10, 'cap': 30, 'S': 100000, f'tag_{A}': 'x', f'tag_{Ln}': 'y',
         f's_{A}': 0, f'since_{A}': 0, f's_{Ln}': 0, f'since_{Ln}': 0, f'pr{h}': 1, f'u{h}': (unk + others).hex()}
    credits_l = 3 if late_marked else 0
    if late_marked:
        v[f'l{h}_{Ln}'] = 3
        v[f'w{e}_{Ln}'], v[f'W{e}_{Ln}'] = 3, 300
    v[f'w{e}_{A}'], v[f'W{e}_{A}'] = 2, 200
    TW = 200 + 100 * credits_l
    v[f'TW{e}'] = TW
    # pot: Fs 10,000 + Ff 1,600 (two entry fees of 1,000, net 800 each, all 8 parts in e for the test) - prover fee 2,000
    v[f'Fs{e}'], v[f'Ff{e}'], v[f'Fp{e}'] = 10000, 1600, 2000
    P0 = 10000 + 1600 - 2000
    c = min(P0 * 200 // TW, P0 * 30 // 100)
    v[f'P0_{e}'], v[f'c{e}_{A}'], v[f'P{e}'] = P0, c, P0 - c
    v.update({'inF': 2000, 'inS': 12500, 'burned': 2000 * 20 // 100 + 12500 * 20 // 100})
    # 12,500 sponsor gross: 10,000 net in e, the other 0 elsewhere (the test keeps one epoch: 10,000 = 12,500 * 0.8)
    v['outP'], v['outC'] = 2000, c
    bal = v['burned'] + v[f'P{e}']
    return v, bal, e, blob, h


def g_parse(blob):
    g = load({}, 'cycle', 'v3p')
    return g.parse_block(blob, 0, 10)[1]


def v3(over):
    pa = load(over, 'audit', 'v3')
    bad = []
    for marked in (True, False):
        v, bal, e, blob, h = v3_storage(marked)
        r = pa.audit_state(v, bal, e, None, lambda hh: {'blob': blob, 'block_header': {'txcount': 0}})
        if not r['ok'] or r['version'] != 3:
            bad.append(f'consistent v3 (late {marked}) FAILED: {r["problems"][:3]}')
        if r['late_uncredited'] != (0 if marked else 1):          # (h, member tag) pairs without a Late mark
            bad.append(f'late_uncredited {r["late_uncredited"]}')
    v, bal, e, blob, h = v3_storage(True)
    gb = lambda hh: {'blob': blob, 'block_header': {'txcount': 0}}
    for k, d in ((f'Fs{e}', 1), ('inS', 1)):
        t = dict(v)
        t[k] += d
        if pa.audit_state(t, bal, e, None, gb)['ok']:
            bad.append(f'tampered {k} passed')
    t = dict(v)
    del t[f'l{h}_c3c3c3c3c3c3c3c3']
    if pa.audit_state(t, bal, e, None, gb)['ok']:
        bad.append('credits of a member with no Late mark passed')
    v2s = {k: x for k, x in v.items() if k not in ('ver', 'inF', 'inS', 'outP', 'outC') and not k.startswith('F') and not k.startswith('u') and not k.startswith('l')}
    v2s[f'w{e}_c3c3c3c3c3c3c3c3'], v2s[f'W{e}_c3c3c3c3c3c3c3c3'] = 3, 300
    r2 = pa.audit_state(v2s, bal, e, None, gb)
    if r2['version'] != 2 or not r2['ok'] or r2['provenance'] is not None:
        bad.append(f'v2 storage: version {r2["version"]} ok {r2["ok"]} {r2["problems"][:2]}')
    return not bad, '; '.join(bad) or 'v3 identities and Late; tampered totals and a missing Late mark refused; v2 read as v2'


def v4(over):
    g = load(over, 'cycle', 'v4')
    v = {'pr800': 1, 'pr805': 1, 'pr1210': 1, 'pr1390': 1, 'pr1650': 1, 'k2_' + 'ab' * 16: 4, 'k3_' + 'ab' * 16: 9,
         'kn3': 9, 'km3': 9, 'b790': 'x', 'b1200': 'y'}
    r = g.beacon_ranges(v, 400, 3, 700)
    r2 = g.beacon_ranges(v, 400, 3)
    ok = r == {'epoch': [1210, 1390], 'census': [800, 1390], 'scid': [700, 700]} and r2['scid'] == [790, 790]
    return ok, f'{r} · no install height: {r2["scid"]}'


def v5(over):
    g = load(over, 'cycle', 'v5')
    b = blocks()[3]
    a = g.chunk_args(b['height'], b['txcount'], b['blob'])
    raw = bytes.fromhex(b['blob'])
    bad = []
    if a is None or len(a) != 25 or [x['name'] for x in a[:3]] != ['h', 'ntx', 'L'] or a[2]['value'] != len(raw):
        bad.append('argument layout')
    else:
        if any(x['datatype'] != 'H' or len(x['value']) != 64 for x in a[3:]):
            bad.append('chunks not 32-byte Hash arguments')
        if bytes.fromhex(''.join(x['value'] for x in a[3:]))[:len(raw)] != raw:
            bad.append('chunks do not reassemble the block')
    try:
        if g.chunk_args(1, 128, synth(blocks()[0], 128)) is not None:
            bad.append('a block above 704 bytes got chunk arguments')
    except ValueError as ex:
        bad.append(f'a block above 704 bytes broke chunk_args ({ex})')
    return not bad, '; '.join(bad) or f'{len(raw)}-byte block -> 22 Hash chunks + L; a 128-tx block uses hex'


def v6(over):
    st = load(over, 'status', 'v6')
    T = 'aa' * 8
    sv = {'ver': '3', 'epochlen': '400', 'grace': '100', 'lockh': '2000', 'nm': '1', 'burned': '20000', f'tag_{T}': 'x',
          f's_{T}': '0', f'since_{T}': '0', 'P10': '10000', 'P11': '10000', 'P12': '10000', 'Fs10': '10000', 'Fs11': '10000',
          'Fs12': '10000', 'inF': '0', 'inS': '50000', 'outP': '0', 'outC': '0'}
    # 50,000 funded: 10,000 burned... (beta 20 % of 50,000 = 10,000) + 30,000 pots shown + 10,000 claimed off-record
    sv['burned'], sv['outC'] = '10000', '10000'
    p = st.pool_state(sv, 10000 + 30000, 4100, {'m1': T})
    bad = []
    if not p['decomposition_ok'] or p['decomposition']['unclaimed_pots'] != 30000:
        bad.append(f'decomposition {p["decomposition"]} ok {p["decomposition_ok"]}')
    if p['provenance_ok'] is not True or p['version'] != 3:
        bad.append(f'provenance_ok {p["provenance_ok"]}')
    t = dict(sv, inS='50001')
    q = st.pool_state(t, 40000, 4100, {'m1': T})
    if q['provenance_ok'] is not False or not st.check({'contracts': {'pool': q}, 'wallets': []}):
        bad.append('a broken provenance identity was not refused')
    v2 = {k: x for k, x in sv.items() if k not in ('ver', 'inF', 'inS', 'outP', 'outC') and not k.startswith('Fs')}
    if st.pool_state(v2, 40000, 4100, {'m1': T})['provenance_ok'] is not None:
        bad.append('v2 storage got a provenance verdict')
    return not bad, '; '.join(bad) or 'smoothed future pots decomposed; provenance identity checked; v2 untouched'


def v7(over):
    pc = load(over, 'census', 'v7')
    sk = {'ver': 3, 'Ff10': 800, 'Fs10': 9200, 'Fr10': 50, 'Fp10': 2000, 'Fs11': 10000, 'inF': 1000, 'inS': 24000,
          'outP': 2000, 'outC': 0, 'burned': 5000}
    p = pc.provenance(sk)
    ok = p is not None and p['epochs'][10] == {'Ff': 800, 'Fs': 9200, 'Fr': 50, 'Fp': 2000, 'Fo': 0} and p['entry_fee_share'] == 0.04 \
        and pc.provenance({'k1_' + 'ab' * 16: 3}) is None
    return ok, f'{p}'


def v8(over):
    src = Path(over.get('cycle') or ROOT / PATHS['cycle']).read_text()
    need = ["code = (ROOT / 'gametheory/contracts' / f).read_text()", "self.prove_call(self.prover(i + 1), 'ProveBlock', H)",
            "self.prove_call(self.prover(i + k), 'ProveParent', h)", "lates = c.late(e, epochlen)",
            "done[str(e)].get('recorded')", "if not done.get(str(e), {}).get('funded'):"]
    miss = [x for x in need if x not in src]
    return not miss, f'missing {miss}' if miss else f'{len(need)} rules present'


def v9(over):
    """R34 sim pre-flight: Rollover(e) is sent only when gt_pool v3 accepts it, height >= (e + 5) * epochlen + grace
    (gt_pool.bas Rollover:40, read from the contract); the R33 rule e + 5 <= height // epochlen also fired in the first
    grace blocks of epoch e + 5, where the call reverts and keeps its fee. A zero pot and P0_<e> snapshots are skipped."""
    g = load(over, 'cycle', 'v9')
    rule = 'IF BLOCK_HEIGHT() < (e + 5) * LOAD("epochlen") + LOAD("grace") THEN GOTO 900'
    for rel in ('gametheory/contracts/gt_pool.bas', 'gametheory/contracts/r33/gt_pool.bas'):      # v3 and the frozen v2
        fn = (ROOT / rel).read_text().split('Function Rollover', 1)[1].split('End Function', 1)[0]
        if rule not in fn:
            return False, f'{rel}: the Rollover deadline line was not found'
    L, G = 400, 100
    v = {'P10': 5, 'P11': 0, 'P0_10': 7, 'P12': 3, 'epochlen': L}
    cases = {(15 * L): [], (15 * L + G - 1): [], (15 * L + G): [(10, 5)], (17 * L + G): [(10, 5), (12, 3)]}
    got = {h: g.rollover_due(v, h, L, G) for h in cases}
    return got == cases, f'got {got}'


KATS = [('V1', v1), ('V2', v2), ('V3', v3), ('V4', v4), ('V5', v5), ('V6', v6), ('V7', v7), ('V8', v8), ('V9', v9)]
MUTATIONS = [  # (KAT, file key, old, new, what)
    ('V1', 'cycle', "if b[p] != ntx >> 7 or b[p - 1] != 0x80 | (ntx & 0x7f):", "if b[p] != ntx >> 7:", 'the low varint byte is not checked'),
    ('V1', 'cycle', "        p -= 1\n    q = p - 48 * m - 1", "    q = p - 48 * m - 1", 'the 2-byte count does not move the parse'),
    ('V2', 'cycle', "(skip and (h, fl) in skip)", "False", 'the skip set is ignored'),
    ('V3', 'audit', "            if f'l{h}_{t}' not in v:", "            if True:", 'a Late mark is ignored'),
    ('V3', 'audit', "        if iv('inF') + iv('inS') != ", "        if False and iv('inF') + iv('inS') != ", 'the global provenance identity is not checked'),
    ('V3', 'audit', "if prov['Ff'] + prov['Fs'] + prov['Fr'] - prov['Fp'] - claims - prov['Fo'] - prov['Fz'] != iv(f'P{e}'):", "if False:", 'the epoch provenance identity is not checked'),
    ('V4', 'cycle', "pc = [h for h in pr if h // epochlen in ce]", "pc = pe", 'the census range is the current epoch only (BC-02)'),
    ('V5', 'cycle', "    if len(raw) > CHUNK_MAX:", "    if False:", 'a long block gets chunk arguments'),
    ('V6', 'status', "| {int(k[1:]) for k in sv if k[:1] == 'P' and k[1:].isdigit() and iv(sv[k])}", "", 'pots without a snapshot are left out'),
    ('V6', 'status', "'provenance_ok': (tot['inF'] + tot['inS'] == burned + left + tot['outP'] + tot['outC']) if tot else None,", "'provenance_ok': True if tot else None,", 'the provenance identity is not checked'),
    ('V7', 'census', "    if int(stringkeys.get('ver', 2) or 2) < 3:", "    if True:", 'v3 provenance is never read'),
    ('V9', 'cycle', ">= (int(k[1:]) + 5) * int(epochlen) + int(grace):", ">= (int(k[1:]) + 5) * int(epochlen):",
     'Rollover is sent inside the grace of epoch e + 5 (the R33 rule; the call reverts)'),
    ('V9', 'cycle', "int(x or 0) > 0 and int(height)", "int(height)", 'Rollover is sent for an empty pot'),
    ('V8', 'cycle', "self.prove_call(self.prover(i + 1), 'ProveBlock', H)", "self.prove_call(self.names[(i + 1) % len(self.names)], 'ProveBlock', H)", 'provers rotate over non-members'),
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
        print(f'\nr34 gt_pool v3 KATs: {len(KATS) - fails}/{len(KATS)} ok · mutations not run (a KAT failed)')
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
            over = {key: str(mp)}
            try:
                ok, _ = dict(KATS)[k](over)
            except Exception:  # noqa: BLE001 — a crash proves nothing
                ok = True
            caught = not ok
            missed += not caught
            print(f"{'CAUGHT' if caught else 'MISSED'} {k}: {what}")
    print(f'\nr34 gt_pool v3 KATs: {len(KATS)}/{len(KATS)} ok · mutations proved {len(MUTATIONS) - missed}/{len(MUTATIONS)}')
    return 4 if missed else 0


if __name__ == '__main__':
    sys.exit(main())
