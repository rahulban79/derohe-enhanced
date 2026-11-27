#!/usr/bin/env python3
"""test_gt_external_r34.py — KATs for harness/gametheory/gt_external.py (R34 GT-B63, D-GT-45), offline: synthetic
storage in the contracts' own key layout (gametheory/contracts/gt_attest.bas c<i>m/f/u/k/b/cb/h/s/nx, minted, reward,
nc, "lc"+SIGNER(); gt_pool.bas tag_<tag>; owner), synthetic block headers, no node. Keys are random 33-byte values made
here; addresses are built here from them (bech32, rpc/address.go) and never leave the process.

  EX1 ours vs external: a pool-tag key and the owner are OURS, every other signer value is EXTERNAL; externals are
      labelled '#1', '#2' by first height; a carried-over label map keeps its numbers when the order changes
  EX2 a finalized (status 2) claim pays the bond back and mints k * reward; an open one has no payout yet; the MAT
      check holds on consistent storage and fails when `minted` disagrees
  EX3 a signer-keyed storage NAME ("lc" + raw key, rendered as derod's JSON encoder renders invalid UTF-8) is
      attributed to its external; an unknown one is counted unattributed
  EX4 the GT-B60 chain check: normal vs final (slot 9 of a 10-slot header) miniblocks of the key in the range; the
      verdict names GT-B60 when k = normal + final; addr_key inverts the address encoding
  EX5 the record check refuses a 64-hex id, a 66-hex key, a dero1 address, a local path and an external without a
      stable label, and accepts a clean record
  EX7 (GT-B65) harness/gametheory/gt_contracts.py: funcs() lists only public entrypoints; deposit() skips the
      `!= 0` guard, substitutes LET variables and stored parameters (Claim: k x bond; Enter: rbond + fee + minp = a
      number); entries() labels ours / external and counts MAT only for finalized claims; the committed card record (if
      present) passes its check
  EX8 (R34 WS2, GT-B60 as code; R34c: the rule SETTLED, normal miniblocks only) chain_counts counts normal, final and
      unresolved ('unknown') slots apart; b60_rule: k <= normal ok, <= normal + unknown unresolved; on v3 (no ver)
      <= normal + final + unknown final-band (grandfathered, never challenged), above over-claim; on v4 (ver 4) every
      k > normal + unknown is an over-claim (the only challenge);
      key_window counts the key's miniblocks and all keys' (the H6 control); outsider_windows cuts at the tip
  EX9 (GT-B19 OR-7) the operator set is every pool-tag key plus the owner of EVERY contract: the owner of one contract
      acting in another is ours, not an outsider; the salted Merkle root is order-independent, changes with a key or a
      salt, refuses a key without a salt; the private salt file gains a salt only for a new key (mode 600) and keeps
      the old ones (so the root is stable across runs)
  EX10 (GT-B19 OR-8) an aggregate over outside keys is published only from k >= 5 distinct keys, else suppressed with
      no value; outside() counts exclude the operator set and report an overlap; the record check refuses a published
      k < 5 aggregate, a suppressed one with a value, an operator-set overlap and a missing root
  EX6 the committed record (harness/runtime/gt_external_mainnet.json, if present) passes the check, every external
      claim carries its chain check, and its summary equals the sum of its externals
Planted defects (each must be caught by an assertion, a crashing mutant is INVALID; the last two in gt_contracts.py):
the final miniblock taken from slot 8; MAT counted for an undecided claim; an unresolved slot not counted; k = normal +
final challenged; the H6 window dropping final miniblocks;
labels renumbered every run; the 66-hex key test dropped from the check; the owner not counted as ours; the deposit
read from the `!= 0` guard; MAT counted for an open claim on a card.

  python3 -I harness/kat/test_gt_external_r34.py      exit 0 all pass · 1 a KAT failed or a planted defect survived
"""
import hashlib, importlib.util, json, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/gametheory/gt_external.py'
CSRC = ROOT / 'harness/gametheory/gt_contracts.py'
BAS = '''Function Claim(from Uint64, upto Uint64, k Uint64) Uint64
10 DIM b as Uint64
25 IF DEROVALUE() != 0 THEN GOTO 26
120 LET b = k * LOAD("bond")
130 IF DEROVALUE() != b THEN GOTO 900
End Function
Function Enter(commit String) Uint64
90 IF DEROVALUE() < LOAD("rbond") + LOAD("fee") + LOAD("minp") THEN GOTO 900
End Function
Function mk(x Uint64) Uint64
10 RETURN 0
End Function
Function Finalize(i Uint64) Uint64
25 IF DEROVALUE() != 0 THEN GOTO 900
End Function
'''
B32 = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'


def load(src_text=None):
    spec = importlib.util.spec_from_file_location('gt_external_kat', SRC)
    m = importlib.util.module_from_spec(spec)
    if src_text is None:
        spec.loader.exec_module(m)
    else:
        exec(compile(src_text, str(SRC), 'exec'), m.__dict__)
    return m


def key(n):
    """a deterministic 33-byte test key (hex) with bytes >= 0x80 (so its name rendering is lossy)."""
    return (bytes([0x02]) + hashlib.sha256(f'kat-key-{n}'.encode()).digest()).hex()


def addr(keyhex):
    """bech32 'dero' address of version 1 + key, the KAT's own encoder (rpc/address.go MarshalText)."""
    data = [1] + list(bytes.fromhex(keyhex))
    acc, bits, five = 0, 0, []
    for b in data:
        acc, bits = (acc << 8) | b, bits + 8
        while bits >= 5:
            bits -= 5
            five.append((acc >> bits) & 31)
    if bits:
        five.append((acc << (5 - bits)) & 31)
    hrp = 'dero'
    g = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]

    def pm(vals):
        c = 1
        for v in vals:
            t = c >> 25
            c = (c & 0x1ffffff) << 5 ^ v
            for i in range(5):
                c ^= g[i] if (t >> i) & 1 else 0
        return c
    exp = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]
    p = pm(exp + five + [0] * 6) ^ 1
    return hrp + '1' + ''.join(B32[c] for c in five + [(p >> 5 * (5 - i)) & 31 for i in range(6)])


OWN, M2, INST, X1, X2, X3 = key(1), key(2), key(3), key(10), key(11), key(12)
TAG1, TAG2 = 'aa' * 8, 'bb' * 8


def attest_sv(m, minted=None):
    sv = {'owner': INST, 'reward': '100', 'nc': '4', 'bond': '615'}     # installed by a wallet that is not a pool member
    claims = [(INST, 100, 109, 10, 2, 1000), (X2, 200, 299, 5, 0, 1500), (X1, 300, 399, 20, 2, 1200), (M2, 400, 499, 3, 4, 1600)]
    for i, (who, f, u, k, s, h) in enumerate(claims):
        sv.update({f'c{i}m': who, f'c{i}f': str(f), f'c{i}u': str(u), f'c{i}k': str(k), f'c{i}b': str(k * 615),
                   f'c{i}cb': str(k * 615), f'c{i}h': str(h), f'c{i}s': str(s), f'c{i}nx': '0', f'c{i}tf': '0'})
    sv['minted'] = str(minted if minted is not None else (10 + 20) * 100)
    sv['lc' + m.go_render(bytes.fromhex(X1))] = '399'
    sv['lc' + m.go_render(bytes.fromhex(X3))] = '50'                 # a signer that left no value: unattributed
    return sv


def contracts(m, minted=None):
    pool = {'owner': OWN, f'tag_{TAG1}': OWN, f'tag_{TAG2}': M2, 'fee': '1000', f's_{TAG1}': '0', f's_{TAG2}': '0'}
    return [{'name': 'attest', 'run': 'r34-x', 'scid': 'ab' * 32, 'sv': attest_sv(m, minted), 'balance': 0, 'install_h': 90},
            {'name': 'pool', 'run': 'r34-p', 'scid': 'cd' * 32, 'sv': pool, 'balance': 2000, 'install_h': 80}]


OURS = {OWN: 'm1', M2: 'm2'}


def load_c(src_text=None):
    sys.path.insert(0, str(SRC.parent))
    spec = importlib.util.spec_from_file_location('gt_contracts_kat', CSRC)
    c = importlib.util.module_from_spec(spec)
    if src_text is None:
        spec.loader.exec_module(c)
    else:
        exec(compile(src_text, str(CSRC), 'exec'), c.__dict__)
    return c


def ex7(m, c):
    fs = c.funcs(BAS)
    d1 = c.deposit(fs['Claim'], {'bond': 615})
    d2 = c.deposit(fs['Enter'], {'rbond': 11000, 'fee': 1000, 'minp': 1000})
    d3 = c.deposit(fs['Finalize'], {})
    sv = attest_sv(m)
    sv['window'] = '200'
    rows = c.entries('attest', sv, OURS, {INST}, {m.kid(X1): 'external #1', m.kid(X2): 'external #2'})
    lab = [(r['player'], r['side'], r['minted']) for r in rows]
    want = [('owner', 'ours', 1000), ('external #2', 'external', 0), ('external #1', 'external', 2000), ('m2', 'ours', 0)]
    rec = ROOT / 'harness/runtime/gt_contracts_mainnet.json'
    rok = (not rec.exists()) or not c.check(json.loads(rec.read_text()))
    ok = (sorted(fs) == ['Claim', 'Enter', 'Finalize'] and d1 == ('exactly k × 615', None) and d2[1] == 13000 and d2[0].startswith('at least')
          and d3 == ('no deposit', 0) and lab == want and rok)
    return ('EX7', ok, (d1, d2, d3, lab, rok))


def kats(m, c=None):
    out = []
    cout, ext, labels = m.classify(contracts(m), OURS, {})
    lab = {e['id']: e['label'] for e in ext}
    want = {m.kid(X1): 'external #1', m.kid(X2): 'external #2'}
    ours_ok = [c['totals']['ours']['accounts'] for c in cout] == [2, 2]
    # the order flips (X2 now earlier): carried labels keep their numbers
    cs2 = contracts(m)
    cs2[0]['sv']['c2h'] = '9999'
    _, ext2, _ = m.classify(cs2, OURS, labels)
    out.append(('EX1', lab == want and ours_ok and {e['id']: e['label'] for e in ext2} == want
                and len(ext) == 2 and labels == want, (lab, ours_ok)))
    sv = attest_sv(m)
    a2 = m.action('attest', sv, 'c2m', {'role': 'claim', 'claim': 2})
    a1 = m.action('attest', sv, 'c1m', {'role': 'claim', 'claim': 1})
    a3 = m.action('attest', sv, 'c3m', {'role': 'claim', 'claim': 3})
    out.append(('EX2', a2['dero_out'] == 20 * 615 and a2['mat'] == 2000 and a1['dero_out'] is None and a1['mat'] == 0
                and a3['mat'] == 0 and m.mat_check(sv)['ok'] and not m.mat_check(attest_sv(m, minted=3100))['ok'],
                (a2['dero_out'], a2['mat'], a1['dero_out'], a3['mat'])))
    att, un = m.lossy(sv, {m.kid(k): m.go_render(bytes.fromhex(k)) for k in (OWN, M2, INST, X1, X2)})
    e1 = next(e for e in ext if e['id'] == m.kid(X1))
    out.append(('EX3', att == {m.kid(X1): ['lc']} and un == {'lc': 1} and e1.get('signer_keyed_entries') == ['attest:lc']
                and cout[0]['signer_keyed_entries']['unattributed'] == 1, (att, un)))
    A, O = addr(X1), addr(OWN)
    hdr = {300: [A] * 9 + [A], 301: [O] * 9 + [A], 302: [A, O, O], 303: [O] * 10}
    cc = m.chain_counts(lambda h: hdr.get(h, []), X1, 300, 303)
    out.append(('EX4', cc == {'normal': 10, 'final': 2, 'unknown': 0, 'blocks': 4} and 'GT-B60' in m.verdict(12, cc)
                and 'over-claim' in m.verdict(13, cc) and m.addr_key(A) == X1 and m.addr_key(A[:-1] + 'q') is None, cc))
    good = {'contracts': [{}], 'summary': {'mat_minted_ok': True}, 'externals': [{'label': 'external #1', 'id': 'ab' * 6}]}
    bad = [m.check(dict(good, x=v)) for v in ('ab' * 32, X1, A, '/Users/x')]
    bad.append(m.check(dict(good, externals=[{'label': 'outsider', 'id': 'ab' * 6}])))
    out.append(('EX5', all(bad) and not m.check(good), [bool(b) for b in bad]))
    rec = ROOT / 'harness/runtime/gt_external_mainnet.json'
    ok6, det = True, 'no committed record'
    if rec.exists():
        r = json.loads(rec.read_text())
        s = r['summary']
        claims = [a for e in r['externals'] for a in e['actions'] if a['role'] == 'claim']
        ok6 = (not m.check(r) and all('chain' in a for a in claims) and s['externals'] == len(r['externals'])
               and s['external_mat'] == sum(e['totals']['mat'] for e in r['externals'])
               and s['external_actions'] == sum(len(e['actions']) for e in r['externals']))
        det = f"{s['externals']} external(s), {len(claims)} claim(s)"
    out.append(('EX6', ok6, det))
    out.append(ex7(m, c or load_c()))
    out.append(ex8(m))
    out.append(ex9(m))
    out.append(ex10(m))
    return out


def ex9(m):
    import tempfile, os, stat
    pool = {'owner': OWN, f'tag_{TAG1}': OWN, f'tag_{TAG2}': M2}
    beacon = {'owner': INST, 'nent': '1'}                               # installed by a wallet that is no pool member
    other = {'owner': OWN, 'x_val': INST}                               # INST acts in a contract it does not own
    cs = [{'name': 'pool', 'run': 'r34-p', 'scid': 'cd' * 32, 'sv': pool, 'balance': 0, 'install_h': 80},
          {'name': 'beacon', 'run': 'r34-p', 'scid': 'ef' * 32, 'sv': beacon, 'balance': 0, 'install_h': 81},
          {'name': 'service', 'run': 'r34-p', 'scid': '12' * 32, 'sv': other, 'balance': 0, 'install_h': 82}]
    ops = m.operator_set(cs, OURS)
    _, ext, _ = m.classify(cs, OURS, {})
    salts = {m.kid(k): f'{i:02x}' * 32 for i, k in enumerate(sorted(ops))}
    r1 = m.opset_root(sorted(ops), salts)
    r2 = m.opset_root(sorted(ops, reverse=True), salts)
    r3 = m.opset_root(sorted(ops) + [X1], dict(salts, **{m.kid(X1): '00' * 32}))
    r4 = m.opset_root(sorted(ops), dict(salts, **{m.kid(OWN): 'ff' * 32}))
    try:
        m.opset_root(sorted(ops) + [X2], salts)
        refused = False
    except KeyError:
        refused = True
    with tempfile.TemporaryDirectory() as d:
        f = Path(d) / 'private' / 'opset_salts.json'
        s1 = m.opset_salts(f, [OWN, M2])
        mode = stat.S_IMODE(os.stat(f).st_mode)
        s2 = m.opset_salts(f, [OWN, M2, INST])
        kept = all(s2[k] == v for k, v in s1.items()) and len(s2) == 3 and len(s1) == 2
    ok = (ops == {OWN, M2, INST} and ext == [] and r1 == r2 and len(r1) == 32 and r3 != r1 and r4 != r1 and refused
          and mode == 0o600 and kept)
    return ('EX9', ok, (len(ops), [e['label'] for e in ext], r1 == r2, refused, oct(mode), kept))


def ex10(m):
    def e(i, mat=0, din=0):
        return {'id': f'{i:012x}', 'label': f'external #{i}', 'actions': [{'role': 'claim'}], 'totals': {'mat': mat, 'dero_in': din, 'dero_out': 0}}
    ext5 = [e(i, mat=100, din=615) for i in range(1, 6)]
    checks5 = [{'id': x['id'], 'normal': 3, 'final': 1} for x in ext5]
    o5 = m.outside(ext5, checks5, set(), 5, 'A' * 43)
    o4 = m.outside(ext5[:4], checks5[:4], set(), 5, 'A' * 43)
    ov = m.outside(ext5, checks5, {ext5[0]['id']}, 5, 'A' * 43)
    pub5 = [g['published'] for g in o5['aggregates']]
    pub4 = [(g['published'], g['value']) for g in o4['aggregates']]
    mb5 = o5['aggregates'][0]['value']
    rec = {'contracts': [{}], 'summary': {'mat_minted_ok': True}, 'externals': [{'label': x['label'], 'id': x['id']} for x in ext5[:4]],
           'outside': o4}
    clean = m.check(rec)
    bad_pub = m.check(dict(rec, outside=dict(o4, aggregates=[dict(o4['aggregates'][0], published=True, value=16)])))
    bad_val = m.check(dict(rec, outside=dict(o4, aggregates=[dict(o4['aggregates'][0], value=16)])))
    bad_ov = m.check(dict(rec, outside=dict(o4, counts=dict(o4['counts'], opset_overlap=1, outside_accounts=3))))
    bad_root = m.check(dict(rec, outside=dict(o4, opset={'size': 5, 'root_b64': ''})))
    ok = (pub5 == [True, True, True] and mb5 == 20 and all(p is False and v is None for p, v in pub4)
          and o4['counts']['outside_accounts'] == 4 and ov['counts']['outside_accounts'] == 4 and ov['counts']['opset_overlap'] == 1
          and not clean and bool(bad_pub and bad_val and bad_ov and bad_root))
    return ('EX10', ok, (pub5, pub4, clean, bool(bad_pub), bool(bad_val), bool(bad_ov), bool(bad_root)))


def ex8(m):
    """R34 WS2 GT-B60 rule as code: normal / final / unknown counted separately; ok / ambiguous / unresolved / over-claim;
    only a definite over-claim is challengeable; the outsider before/after windows and the all-key control."""
    A, O = addr(X1), addr(OWN)
    hdr = {500: [A] * 9 + [A], 501: [O] * 4 + ['unknown'] + [O] * 4 + [A], 502: [O] * 10}
    cc = m.chain_counts(lambda h: hdr.get(h, []), X1, 500, 502)
    dec = [m.b60_rule(k, cc) for k in (9, 10, 12, 13)]
    dec4 = [m.b60_rule(k, cc, 4) for k in (9, 10, 11)]
    win = m.key_window(lambda h: hdr.get(h, []), X1, 500, 502)
    wb, wa = m.outsider_windows(7926973, 7928900, 1000)
    wc = m.outsider_windows(7928800, 7928900, 1000)
    ok = (cc == {'normal': 9, 'final': 2, 'unknown': 1, 'blocks': 3}
          and [d['decision'] for d in dec] == ['ok', 'unresolved', 'final-band', 'over-claim']
          and [d['challenge'] for d in dec] == [False, False, False, True]
          and [d['decision'] for d in dec4] == ['ok', 'unresolved', 'over-claim'] and dec4[2]['challenge']
          and win == {'blocks': 3, 'k': 11, 'all': 30} and wb == (7925973, 7926972) and wa == (7926973, 7927972) and wc[1] == (7928800, 7928899))
    return ('EX8', ok, (cc, [d['decision'] for d in dec], [d['decision'] for d in dec4], win))


MUTANTS = [
    ("if i == 9 and len(ms) >= 10:", "if i == 8 and len(ms) >= 10:", 'the final miniblock taken from slot 8'),
    ("mat=(kk or 0) * reward if s == 2 else 0)", "mat=(kk or 0) * reward if s in (2, 4) else 0)", 'MAT counted for an undecided claim'),
    ("            if a == 'unknown':\n                unknown += 1", "            if a == 'unknown' and False:\n                unknown += 1",
     'GT-B60: an unresolved header slot not counted (a false challenge possible)'),
    ("    elif not stated and k <= n + f + u:\n        d = 'final-band'", "    elif k <= n + f + u:\n        d = 'final-band'",
     'GT-B60: a v4 final-band over-claim left unchallenged (the stated rule not applied)'),
    ("    stated = ver is not None and int(ver) >= 4", "    stated = True", 'GT-B60: a v3 final-band claim challenged (grandfathering dropped)'),
    ("    elif k <= n + u:\n        d = 'unresolved'", "    elif k <= n:\n        d = 'unresolved'",
     'GT-B60: an unresolved slot ignored (a false challenge possible)'),
    ("        k += sum(1 for a in ms if addr_key(a) == keyhex)", "        k += sum(1 for a in ms[:-1] if addr_key(a) == keyhex)",
     'H6: the outsider window drops its final miniblocks'),
    ("        if i not in labels:\n            labels[i] = f'external #{nxt}'", "        if True:\n            labels[i] = f'external #{nxt}'",
     'labels renumbered every run'),
    # R35 B375: the hex shape is privkit.HEX_KEY_RX now (shared); the mutant swaps the check back to a 64-only regex
    ("privkit.HEX_KEY_RX.search(blob) or privkit.ADDR_RX.search(blob)",
     "re.search(r'(?<![0-9a-f])(?:[0-9a-f]{64})(?![0-9a-f])', blob) or privkit.ADDR_RX.search(blob)", 'the 66-hex key test dropped from the check'),
    ("mine = v in ours or v in own or v in opset", "mine = v in ours", 'the owner not counted as ours'),
    ("    for c in contracts:\n        opset |= {v for k, v, r in roles(c['name'], c['sv']) if r['role'] == 'owner'}",
     "    for c in contracts[:1]:\n        opset |= {v for k, v, r in roles(c['name'], c['sv']) if r['role'] == 'owner'}",
     'OR-7: the owner of another contract is counted as an outsider'),
    ("    level = sorted(h(bytes.fromhex(salts[kid(k)]) + bytes.fromhex(k)) for k in keys)",
     "    level = [h(bytes.fromhex(salts[kid(k)]) + bytes.fromhex(k)) for k in keys]", 'OR-7: the root depends on the key order'),
    ("    new = {kid(k): secrets.token_hex(32) for k in keys if kid(k) not in salts}", "    new = {kid(k): secrets.token_hex(32) for k in keys}",
     'OR-7: the salts are redrawn every run (the root is not stable)'),
    ("    pub = k >= k_min\n", "    pub = k >= 1\n", 'OR-8: an aggregate over fewer than 5 outside keys is published'),
    ("            if g.get('published') and (g.get('k') or 0) < K_ANON:", "            if False:", 'OR-8: the check accepts a published k < 5 aggregate'),
    ("        if cnt.get('opset_overlap') != 0:", "        if False:", 'OR-7: the check accepts an operator-set overlap'),
]
CMUTANTS = [
    ("        if op == '!=' and expr.strip() == '0':\n            continue\n", "", 'the deposit read from the `!= 0` guard'),
    ("'minted': (iv(sv.get(p + 'k')) or 0) * (iv(sv.get('reward')) or 0) if s == 2 else 0", "'minted': (iv(sv.get(p + 'k')) or 0) * (iv(sv.get('reward')) or 0) if s in (0, 2) else 0",
     'MAT counted for an open claim on a card'),
]


def main():
    m = load()
    res = kats(m)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {d}")
    src = SRC.read_text()
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            r = kats(load(src.replace(a, b)))
            dead = not all(ok for _, ok, _ in r)
            tag = 'caught  ' if dead else 'SURVIVED'
        except Exception:                                        # noqa: BLE001 — R34 WS2: a crash proves nothing
            dead, tag = False, 'INVALID '
        caught += dead
        print(f"  {tag} {why}")
    csrc = CSRC.read_text()
    for a, b, why in CMUTANTS:
        if csrc.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            r = kats(m, load_c(csrc.replace(a, b)))
            dead = not all(ok for _, ok, _ in r)
            tag = 'caught  ' if dead else 'SURVIVED'
        except Exception:                                        # noqa: BLE001 — a crash proves nothing
            dead, tag = False, 'INVALID '
        caught += dead
        print(f"  {tag} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS) + len(CMUTANTS)
    print(f'r34 gt-external KATs: {sum(ok for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS) + len(CMUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
