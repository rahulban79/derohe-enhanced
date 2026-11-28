#!/usr/bin/env python3
"""test_audit_v35_tooling_r36b.py — R36 GT-B162: the game tooling drives the gt_audit v3.5 candidate
(gametheory/contracts/r35/gt_audit_v35.bas = installed r34/gt_audit_v34.bas + hvl(h) + wproc line
`115 IF q != 112 + hvl(h) THEN GOTO 900`, storage "ver" 35). Before this row: gtlib.AUDIT_SRC had no '3.5', gt_cycle's
version check raised for 3.5, gtlib.audit_v34_credits predicted credits for a block v3.5 refuses, and the audit_verify
record labelled a v3.5 deployment "gt_audit v3.4". Offline: no network, no node, no wallet.

  V1 gtlib.AUDIT_SRC['3.5'] is r35/gt_audit_v35.bas; AUDIT_VER maps EVERY AUDIT_SRC key to the "ver" its source stores
     (v3.3 stores none: 33); gt_cycle installs by AUDIT_SRC and --audit-version offers 3.5
  V2 gtlib.varint_len == the contract's hvl (1..5) on both sides of every boundary, and == len(LEB128(h)) below 2^35
  V3 audit_v34_credits(ver=35) on standard headers (q == 112 + varint_len(h)) at heights 127 .. 268,435,456 and ntx
     1 / 127 / 128 / 280 returns exactly the ver-34 credits; on a header grown by 63, by 1 (minor version 128) or with a
     2-byte Minor_Version varint ver 35 RAISES ('start anchor') while ver 34 (and the default) still credit
  V4 Cycle.audit_setup_v34: ver 35 + --audit-version 3.5 accepted (SetWork sent for pw 3); ver 35 as 3.4, ver 34 as 3.5,
     ver 33 as 3.5 and ver 35 as 3.3 refused; ver 33 as 3.3 and ver 34 as 3.4 still accepted
  V5 Cycle.audit_work on a ver-35 run reads the stored ver: a standard block proves (Anchor, Work, credits match);
     a +1-byte-header block is refused by the parse BEFORE any Work is sent
  V6 gt_cycle.main: --audit-version 3.5 --audit-pw 1000001 reaches the pw bound (exit 2, 'must be 0..'), not the
     version refusal; --audit-version 3.3 --audit-pw 5 is still refused as 'needs --audit-version 3.4 or 3.5'
  V7 audit_verify.contract_label: {} -> gt_audit v3.3, 34 -> v3.4, 35 -> v3.5
  V8 econsim with AUDIT_VER_LIVE set to 35 (the install-time flip): the M4 live check still passes (v3.5 keeps the v3.4
     entry fee 1,876 / 2,875); sizing.audit_efee_r(15000, 8, 1, 35) == 1,876
Planted defects: '3.5' dropped from AUDIT_SRC; the version check back to (ver >= 34) != (want == '3.4'); the anchor
  dropped from audit_v34_credits; audit_work not passing the stored ver; varint_len off by one at 128; the --audit-pw
  gate back to != '3.4'; contract_label pinned to v3.4; the econsim M4 guard back to == 34.
  python3 -I harness/kat/test_audit_v35_tooling_r36b.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import contextlib, importlib.util, io, re, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = {'gtlib': ROOT / 'playbooks/gtlib.py', 'cycle': ROOT / 'playbooks/gt_cycle.py',
       'verify': ROOT / 'harness/gametheory/audit_verify.py', 'econsim': ROOT / 'harness/gametheory/econsim.py',
       'sizing': ROOT / 'harness/gametheory/sizing.py'}
CDIR = ROOT / 'gametheory/contracts'
for _d in ('playbooks', 'harness/gametheory', 'harness/kit'):
    if str(ROOT / _d) not in sys.path:
        sys.path.insert(0, str(ROOT / _d))


def load(key, text):
    spec = importlib.util.spec_from_file_location(f'{key}_{uuid.uuid4().hex[:6]}', SRC[key])
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC[key])
    exec(compile(text, str(SRC[key]), 'exec'), m.__dict__)
    return m


def leb(h):
    out = bytearray()
    while True:
        b, h = h & 0x7f, h >> 7
        out.append(b | (0x80 if h else 0))
        if not h:
            return bytes(out)


def std_block(h, tags, ntx=1, m=10, grow=None):
    """a block with the real header layout: major, minor, 8 timestamp bytes, varint(h), 69 bytes (coinbase header +
    proof), tip count 1, tip, m, m miniblocks (the last final), varint(ntx), ntx hashes. q == 112 + len(varint(h)).
    grow(bytes) -> bytes rewrites the header (prefix before the tip count)."""
    hdr = b'\x01\x01' + bytes(8) + leb(h) + bytes(69)
    if grow:
        hdr = grow(hdr)
    out = bytearray(hdr) + b'\x01' + bytes(32) + bytes([m])
    for i in range(m):
        x = bytearray(48)
        x[0] = 0x21 if i == m - 1 else 0x41
        x[3:8] = int(h).to_bytes(5, 'big')
        x[32:40] = bytes.fromhex(tags[i % len(tags)])
        out += x
    out += leb(ntx) + bytes(32 * ntx)
    return out.hex()


GROW = (('+63', lambda r: r[:1] + bytes(63) + r[1:]), ('minor 128', lambda r: r[:1] + b'\x80\x01' + r[2:]),
        ('2-byte Minor_Version', lambda r: r[:1] + bytes([r[1] | 0x80, 0]) + r[2:]))
TAGS = ['a1' * 8, 'b2' * 8, 'c3' * 8]


def stored_ver(rel):
    t = (CDIR / rel).read_text()
    mm = re.search(r'STORE\("ver", (\d+)\)', t)
    return int(mm.group(1)) if mm else 33


class FakeA:
    def __init__(self, want, pw):
        self.audit_version, self.audit_pw = want, pw


class FakeCycle:
    def __init__(self, G, ver, want, pw=0, H=200):
        self.G, self.a, self.names, self.calls, self.bh_of, self.H = G, FakeA(want, pw), ['m1'], [], {}, H
        self.st = {'pwin': 400, 'mcount': 10, 'pw': 0}
        if ver != 33:
            self.st['ver'] = ver
        self.blocks = {}

    def vars(self, key):
        return dict(self.st), 0

    def ev(self, *a, **k):
        pass

    def daemon(self, m, p):
        return {'blob': self.blocks[p['height']], 'block_header': {'txcount': 1}}

    def call(self, n, key, entry, args=()):
        d = {x['name']: x['value'] for x in args}
        self.calls.append((entry, d))
        txid = f'tx{len(self.calls)}'
        if entry == 'SetWork':
            self.st['pw'] = int(d['pw'])
        elif entry == 'Anchor':
            self.bh_of[txid] = self.H
            self.st[f'b{self.H}'] = 'id'
        elif entry in ('Work', 'WorkParent'):
            h = int(d['h'])
            self.st[f'pr{h}'] = 1
            for t, c in self.G.audit_v34_credits(d['hx'], int(d['ntx']), h, 10, int(self.st.get('ver', 33))).items():
                k = f'w{h // 400}_{t}'
                self.st[k] = int(self.st.get(k, 0)) + c
        return txid


def kats(T):
    out = []
    G = load('gtlib', T['gtlib'])
    C = load('cycle', T['cycle'])
    C.gtlib = G
    # V1
    vmap = {k: stored_ver(v) for k, v in G.AUDIT_SRC.items() if (CDIR / v).exists()}
    choices = None
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            C.main(['--network', 'mainnet', '--audit-version', '3.5', '--audit-pw', '1000001'])
        choices = True
    except SystemExit:
        choices = False
    out.append(('V1', G.AUDIT_SRC.get('3.5') == 'r35/gt_audit_v35.bas' and vmap == G.AUDIT_VER and len(vmap) == len(G.AUDIT_SRC)
                and vmap.get('3.5') == 35 and "CONTRACTS['audit'] = gtlib.AUDIT_SRC[a.audit_version]" in T['cycle'] and choices,
                (G.AUDIT_SRC, vmap, getattr(G, 'AUDIT_VER', None), choices)))
    # V2
    hv = [(h, G.varint_len(h)) for h in (0, 127, 128, 16383, 16384, 2097151, 2097152, 268435455, 268435456, 2 ** 35 - 1, 2 ** 40)]
    want = [1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 5]
    out.append(('V2', [v for _, v in hv] == want and all(G.varint_len(h) == len(leb(h)) for h in range(0, 70000, 7)), hv))
    # V3
    bad = []
    for h in (127, 128, 16383, 16384, 2097151, 2097152, 268435455, 268435456, 7930647):
        for ntx in (1, 127, 128, 280):
            b = std_block(h, TAGS, ntx)
            try:
                c34, c35 = G.audit_v34_credits(b, ntx, h), G.audit_v34_credits(b, ntx, h, 10, 35)
            except Exception as e:      # noqa: BLE001
                bad.append((h, ntx, repr(e)[:60]))
                continue
            if c34 != c35 or c35 != {TAGS[0]: 3, TAGS[1]: 3, TAGS[2]: 3}:
                bad.append((h, ntx, c34, c35))
    for why, g in GROW:
        b = std_block(7930647, TAGS, 280, grow=g)
        try:
            ok34 = G.audit_v34_credits(b, 280, 7930647) == G.audit_v34_credits(b, 280, 7930647, 10, 34) == {t: 3 for t in TAGS}
        except Exception as e:          # noqa: BLE001
            ok34 = repr(e)[:60]
        try:
            G.audit_v34_credits(b, 280, 7930647, 10, 35)
            r35 = 'accepted'
        except ValueError as e:
            r35 = 'refused' if 'start anchor' in str(e) else str(e)[:60]
        except Exception as e:          # noqa: BLE001
            r35 = repr(e)[:60]
        if ok34 is not True or r35 != 'refused':
            bad.append((why, ok34, r35))
    out.append(('V3', not bad, bad or 'standard headers: v3.5 == v3.4; +63 / minor 128 / 2-byte minor refused on v3.5 only'))
    # V4
    res = {}
    for ver, want, pw in ((35, '3.5', 3), (35, '3.4', 0), (34, '3.5', 0), (33, '3.5', 0), (35, '3.3', 0), (33, '3.3', 0), (34, '3.4', 0)):
        f = FakeCycle(G, ver, want, pw)
        try:
            C.Cycle.audit_setup_v34(f)
            res[(ver, want)] = [e for e, _ in f.calls]
        except RuntimeError:
            res[(ver, want)] = 'refused'
        except Exception as e:          # noqa: BLE001
            res[(ver, want)] = repr(e)[:50]
    out.append(('V4', res == {(35, '3.5'): ['SetWork'], (35, '3.4'): 'refused', (34, '3.5'): 'refused', (33, '3.5'): 'refused',
                               (35, '3.3'): 'refused', (33, '3.3'): [], (34, '3.4'): []}, res))
    # V5
    f = FakeCycle(G, 35, '3.5', H=200)
    f.blocks = {200: std_block(200, TAGS), 199: std_block(199, TAGS)}
    f.st['pr198'] = 1
    try:
        got = C.Cycle.audit_work(f, 2)
    except Exception as e:              # noqa: BLE001
        got = repr(e)[:60]
    g = FakeCycle(G, 35, '3.5', H=200)
    g.blocks = {200: std_block(200, TAGS, grow=GROW[1][1])}
    try:
        C.Cycle.audit_work(g, 0)
        r = 'accepted'
    except ValueError as e:
        r = 'refused' if 'start anchor' in str(e) else str(e)[:60]
    except Exception as e:              # noqa: BLE001
        r = repr(e)[:60]
    out.append(('V5', got == {t: 6 for t in TAGS} and r == 'refused' and [e for e, _ in g.calls] == ['Anchor'],
                (got, r, [e for e, _ in g.calls])))
    # V6
    o = {}
    for argv in (['--network', 'mainnet', '--audit-version', '3.5', '--audit-pw', '1000001'],
                 ['--network', 'mainnet', '--audit-version', '3.3', '--audit-pw', '5']):
        buf = io.StringIO()
        try:
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
                rc = C.main(argv)
        except SystemExit as e:
            rc = f'exit {e.code}'
        o[argv[3]] = (rc, buf.getvalue()[:70])
    out.append(('V6', o['3.5'][0] == 2 and o['3.5'][1].startswith('--audit-pw must be 0..') and o['3.3'][0] == 2
                and 'needs --audit-version 3.4 or 3.5' in o['3.3'][1], o))
    # V7
    V = load('verify', T['verify'])
    lab = (V.contract_label({}), V.contract_label({'ver': 34}), V.contract_label({'ver': 35}))
    out.append(('V7', lab == ('gt_audit v3.3', 'gt_audit v3.4', 'gt_audit v3.5') and 'contract=contract_label(sv)' in T['verify'], lab))
    # V8
    E = load('econsim', T['econsim'])   # R36: the committed value is 35 since the mainnet install
    with contextlib.redirect_stdout(io.StringIO()):
        chk = [c for c in E.analyse()['checks'] if str(c.get('check', '')).startswith('M4 live gt_audit')]
    Z = load('sizing', T['sizing'])
    out.append(('V8', E.AUDIT_VER_LIVE == 35 and len(chk) == 1 and chk[0]['ok'] and 'v3.5' in chk[0]['check']
                and Z.audit_efee_r(15000, 8, 1, 35) == 1876, (E.AUDIT_VER_LIVE, chk[:1])))
    return out


MUTANTS = [
    ('gtlib', "'3.4': 'r34/gt_audit_v34.bas', '3.5': 'r35/gt_audit_v35.bas'}\n", "'3.4': 'r34/gt_audit_v34.bas'}\n",
     "'3.5' dropped from AUDIT_SRC"),
    ('cycle', "        if ver != gtlib.AUDIT_VER.get(want):", "        if (ver >= 34) != (want == '3.4'):",
     'the version check back to the 3.4-only test'),
    ('gtlib', "    if int(ver) >= 35 and q != 112 + varint_len(h):", "    if False:", 'the anchor dropped from audit_v34_credits'),
    ('cycle', "want = gtlib.audit_v34_credits(b['blob'], ntx, h, m, gtlib.audit_version(v))",
     "want = gtlib.audit_v34_credits(b['blob'], ntx, h, m)", 'audit_work not passing the stored ver'),
    ('gtlib', "    return 1 if h < 128 else 2", "    return 1 if h <= 128 else 2", 'varint_len off by one at 128'),
    ('cycle', "    if a.audit_pw and gtlib.AUDIT_VER[a.audit_version] < 34:", "    if a.audit_pw and a.audit_version != '3.4':",
     "the --audit-pw gate back to != '3.4'"),
    ('verify', "    return f'gt_audit v{v // 10}.{v % 10}'", "    return 'gt_audit v3.4' if v >= 34 else 'gt_audit v3.3'",
     'contract_label pinned to v3.4'),
    ('econsim', "                   AUDIT_VER_LIVE >= 34 and fl['efee_r'] == 1876", "                   AUDIT_VER_LIVE == 34 and fl['efee_r'] == 1876",
     'the econsim M4 guard back to == 34'),
]


def main():
    T = {k: p.read_text() for k, p in SRC.items()}
    res = kats(T)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:160]}")
    caught = 0
    for key, a, b, why in MUTANTS:
        if T[key].count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        mt = dict(T, **{key: T[key].replace(a, b)})
        try:
            dead = not all(ok for _, ok, _ in kats(mt))
        except Exception:      # noqa: BLE001
            dead = True
        caught += dead
        print(f"  {'caught  ' if dead else 'MISSED  '} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f"r36b audit v3.5 tooling KATs: {sum(ok for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}")
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
