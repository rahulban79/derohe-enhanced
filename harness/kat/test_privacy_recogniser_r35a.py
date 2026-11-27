#!/usr/bin/env python3
"""test_privacy_recogniser_r35a.py — KAT: one shared privacy recogniser, fail closed (R35 B375, findings HK-04, HK-05,
FX-GT-11). Before R35 privkit was IPv4-only (an IPv6 peer passed pseudonymisation and the page leak scan), a corrupt
private terms file read as absent (every private name silently dropped from the publish rules), and 16 intel /
gametheory tools had their own lower-case de[rt]o1 regexes (an integrated deroi1 / detoi1 or an upper-case address
passed their output refusal). Offline: no RPC, no node, no repository writes; terms files live in a temp dir.

  P1 IPv6: a bracketed [addr]:port, a compressed form and an IPv4-mapped ::ffff:a.b.c.d are pseudonymised with the
     peer_intel pseudonym, masked, and reported by page_ip_leaks; ::1, ::, fe80::/10, 2001:db8::/32, a clock time, a
     MAC address and short hex fragments ('4b::') are not
  P2 addresses: ADDR_RX matches dero1 / deto1 / deroi1 / detoi1 in any case; HEX_KEY_RX matches upper-case 64/66 hex;
     scrub_argv rewrites an integrated upper-case address
  P3 private_terms: absent file -> host name only; corrupt JSON, a non-object document and an unreadable file raise
     PrivateTermsError ('refusing to publish'); a valid file yields its terms; gen_deroarch exits non-zero on a corrupt one
  P4 the 16 tools: no own de[rt]o1 literal, each imports privkit; every check function refuses an integrated and an
     upper-case address (and upper-case hex where it checks hex); the module-level guards are the shared objects
  P5 tooling_intel.private_hits (the mirror check) counts an integrated address and a non-reserved IPv6; an isolated
     copy of tooling_intel (no harness/kit beside it) fails closed ('privkit-missing' on any text)
Planted defects: IPv6 dropped from pseudonymise_text / ips_in / mask; ADDR_RX back to lower-case de[rt]o1; the mapped
IPv4 read as reserved; the corrupt-file raise back to 'doc = {}'; the non-object check dropped; a tool back to its own
regex (reward_intel, miner_value, w13); tooling_intel's r25 'dero[i1]q' shape back; the isolated-copy fail-closed hit
dropped.
  python3 -I harness/kat/test_privacy_recogniser_r35a.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import contextlib, importlib.util, io, json, os, re, subprocess, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
PK_SRC = ROOT / 'harness/kit/privkit.py'
TI_SRC = ROOT / 'harness/intel/tooling_intel.py'
GT = ROOT / 'harness/gametheory'
TOOLS = ['harness/intel/miner_intel.py'] + [f'harness/gametheory/{n}.py' for n in (
    'gt_announce', 'gt_external', 'reward_intel', 'payoff_spread', 'gas_census', 'miner_value', 'proof_walks',
    'retired_audit', 'pool_v4', 'w13', 'earn_split', 'gt_contracts', 'w13_earn', 'supply_lock', 'call_plan')]
TMP = Path(tempfile.mkdtemp(prefix='kat_priv35a_'))
for sub in ('playbooks', 'harness/gametheory', 'harness/kit'):
    if str(ROOT / sub) not in sys.path:
        sys.path.append(str(ROOT / sub))

# synthetic address shapes, built from parts (bech32 alphabet; no real address)
BODY = 'qyx2' * 16
INTEGRATED = 'der' + 'oi1' + BODY
UPPER = ('der' + 'o1' + BODY).upper()
TESTNET_I = 'det' + 'oi1' + BODY
HEX_UP = 'AB' * 32
V6 = '3fff:0:' + '1:2::7'      # RFC 9637 documentation prefix 3fff::/20: synthetic, and not one of privkit's reserved nets
MAPPED = '::ffff:' + '203.0.113.9'   # RFC 5737; P1 makes the IPv4 test nets non-reserved for the mapped case


def load_file(path, src=None, name=None):
    spec = importlib.util.spec_from_file_location(name or f'k35a_{uuid.uuid4().hex[:6]}', path)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(path)
    exec(compile(src if src is not None else Path(path).read_text(), str(path), 'exec'), m.__dict__)
    return m


def p1(K):
    salt = '0' * 64
    keep = K.TEST_NETS
    K.TEST_NETS = [n for n in keep if str(n) == '240.0.0.0/4']     # so the RFC 5737 tail of MAPPED names a 'host'
    try:
        return _p1(K, salt)
    finally:
        K.TEST_NETS = keep


def _p1(K, salt):
    line = f'P2P.outgoing.[{V6}]:11011 then {V6} and {MAPPED} ok ::1 :: fe80::1 2001:db8::5 10:20:30 aa:bb:cc:dd:ee:ff 4b:: ::cd'
    ps = K.pseudonymise_text(line, salt)
    want = K.pseudo_ip(V6, salt)
    ok = (V6 not in ps and ps.count(want) == 2 and '203.0.113.9' not in ps and '::ffff:' not in ps
          and all(x in ps for x in ('::1', 'fe80::1', '2001:db8::5', '10:20:30', 'aa:bb:cc:dd:ee:ff', '4b::', '::cd')))
    mk = K.mask(line)
    ok = ok and V6 not in mk and mk.count(K.TOKEN) == 3
    leaks = K.page_ip_leaks(line)
    ok = ok and sorted(leaks) == sorted([V6, MAPPED]) and K.ips_in(f'x {MAPPED} y') == [MAPPED]
    return ok, (ps[:160], leaks)


def p2(K):
    hits = [bool(K.ADDR_RX.search(f'a {s} b')) for s in (INTEGRATED, UPPER, TESTNET_I, 'der' + 'o1' + BODY)]
    neg = [bool(K.ADDR_RX.search(s)) for s in ('dero1short', 'the derod node', 'deto1x')]
    hx = bool(K.HEX_KEY_RX.search(f'id {HEX_UP} x')) and not K.HEX_KEY_RX.search('ab' * 31)
    argv = K.scrub_argv(f'123 ./derod --priority {UPPER} --x {INTEGRATED}', '0' * 64)
    ok = all(hits) and not any(neg) and hx and UPPER not in argv and INTEGRATED not in argv and K.PRIV_RX == (K.HEX_KEY_RX, K.ADDR_RX)
    return ok, (hits, neg, hx, argv)


def p3(K):
    d = TMP / uuid.uuid4().hex[:6]
    d.mkdir()
    host = __import__('socket').gethostname().split('.')[0]
    absent = K.private_terms(d / 'absent.json')
    good = d / 'good.json'
    good.write_text(json.dumps({'user': ['Zqxjkvb Person'], '_doc': 'x'}))
    terms = K.private_terms(good)
    raised = []
    for name, body in (('corrupt.json', '{"user": ["x"'), ('list.json', '["a", "b"]')):
        f = d / name
        f.write_text(body)
        try:
            K.private_terms(f)
            raised.append(False)
        except Exception as e:                            # only the named refusal counts (not a crash)
            raised.append(isinstance(e, K.PrivateTermsError) and 'refusing to publish' in str(e))
    unreadable = d / 'dir.json'
    unreadable.mkdir()                                    # present, but reading it fails (IsADirectoryError)
    try:
        K.private_terms(unreadable)
        raised.append(False)
    except K.PrivateTermsError:
        raised.append(True)
    ph = [p for _, p in terms]
    ok = (len(absent) == (1 if len(host) >= 4 else 0) and 'user' in ph and all(raised)
          and any(rx.search('a Zqxjkvb Person b') for rx, _ in terms))
    return ok, (len(absent), ph, raised)


def p3_gen(K_src_ok=True):
    """gen_deroarch builds PUB_RULES from private_terms at import: a corrupt terms file stops it (non-zero, message)."""
    f = TMP / 'gen_corrupt.json'
    f.write_text('{"my-node": ')
    r = subprocess.run([sys.executable, '-I', '-c', 'import sys; sys.path.insert(0, sys.argv[1]); import gen_deroarch', str(ROOT / 'harness')],
                       capture_output=True, text=True, timeout=120, env=dict(os.environ, DERO_PUB_TERMS=str(f)))
    return r.returncode != 0 and 'refusing to publish' in r.stderr, (r.returncode, r.stderr[-160:])


def tool_mods(srcs=None):
    out = {}
    for t in TOOLS:
        p = ROOT / t
        with contextlib.redirect_stdout(io.StringIO()):
            out[Path(t).stem] = load_file(p, (srcs or {}).get(t))
    return out


def p4(srcs=None):
    bad = []
    for t in TOOLS:
        s = (srcs or {}).get(t) or (ROOT / t).read_text()
        if re.search(r"de\[rt\]o", s):
            bad.append(f'{t}: own de[rt]o regex')
        if 'privkit.' not in s:
            bad.append(f'{t}: does not use privkit')
    M = tool_mods(srcs)
    import privkit as PKmod
    shared = lambda rx: rx.pattern in (PKmod.ADDR_RX.pattern, PKmod.ADDR_PREFIX_RX.pattern)
    for n in ('payoff_spread', 'gas_census', 'proof_walks', 'retired_audit', 'w13', 'earn_split', 'w13_earn', 'call_plan', 'reward_intel'):
        rx = M[n].ADDR_RX
        if not (shared(rx) and all(rx.search(x) for x in (INTEGRATED, UPPER, TESTNET_I))):
            bad.append(f'{n}: ADDR_RX misses an integrated / upper-case address')
    for s in (INTEGRATED, UPPER):
        try:
            M['reward_intel'].assert_private({'k': [f'x {s}']})
            bad.append('reward_intel.assert_private passed an address')
        except ValueError:
            pass
        rec = {'note': f'paid {s}'}
        for n in ('miner_value', 'gt_external', 'gt_contracts', 'retired_audit'):
            base, got = M[n].check({}), M[n].check(rec)
            if len(got) <= len(base):
                bad.append(f'{n}.check passed {s[:6]}...')
        if len(M['pool_v4'].privacy_problems(rec)) == 0:
            bad.append(f'pool_v4.privacy_problems passed {s[:6]}...')
        if not any('privacy' in x for x in M['gt_announce'].rule_problems(f'see {s}', [])):
            bad.append(f'gt_announce.rule_problems passed {s[:6]}...')
        if not any(rx.search(json.dumps(rec)) for rx in M['supply_lock'].PRIV_RX):
            bad.append(f'supply_lock.PRIV_RX passed {s[:6]}...')
    hexrec = {'id': HEX_UP}
    for n in ('miner_value', 'gt_external', 'gt_contracts'):
        if len(M[n].check(hexrec)) <= len(M[n].check({})):
            bad.append(f'{n}.check passed upper-case 64-hex')
    if not M['pool_v4'].privacy_problems(hexrec):
        bad.append('pool_v4.privacy_problems passed upper-case 64-hex')
    # miner_intel.raw_excerpt drops a log line with an address
    log = TMP / f'mi_{uuid.uuid4().hex[:6]}.log'
    log.write_text('\n'.join(json.dumps({'T': '2026-11-25T00:00:01', 'msg': f'share accepted {x}'}) for x in ('ok', INTEGRATED, UPPER)) + '\n')
    mi = M['miner_intel']
    try:
        ex = mi.raw_excerpt([str(log)], [{'start': '2026-11-25T00:00:00', 'end': '2026-11-26'}])
    except TypeError:
        ex = mi.raw_excerpt(str(log), [{'start': '2026-11-25T00:00:00', 'end': '2026-11-26'}])
    if any(INTEGRATED in l or UPPER in l for l in ex):
        bad.append('miner_intel.raw_excerpt kept an address line')
    return not bad, bad


def p5(ti_src=None):
    with contextlib.redirect_stdout(io.StringIO()):
        T = load_file(TI_SRC, ti_src)
    h = dict(T.private_hits(f'a {INTEGRATED} and [{V6}]:11011, ::1, 2001:db8::1'))
    # an isolated copy (no harness/kit next to it) fails closed: every text is a hit
    iso = TMP / f'iso_{uuid.uuid4().hex[:6]}' / 'harness/intel'
    iso.mkdir(parents=True)
    (iso / 'tooling_intel.py').write_text(ti_src if ti_src is not None else TI_SRC.read_text())
    r = subprocess.run([sys.executable, '-I', '-c', 'import importlib.util as u, sys; s = u.spec_from_file_location("t", sys.argv[1]); '
                        'm = u.module_from_spec(s); s.loader.exec_module(m); print(sorted(dict(m.private_hits("plain words"))))',
                        str(iso / 'tooling_intel.py')], capture_output=True, text=True, timeout=120)
    closed = 'privkit-missing' in r.stdout
    return h.get('dero-address') == 1 and h.get('ipv6') == 1 and closed, (h, r.stdout.strip()[-80:])


def run_all(pk_src=None, tool_srcs=None, ti_src=None):
    # a mutated privkit must reach the tools too: they import 'privkit' from sys.modules
    K = load_file(PK_SRC, pk_src, name='privkit')
    old = sys.modules.get('privkit')
    sys.modules['privkit'] = K
    try:
        res = [('P1', *p1(K)), ('P2', *p2(K)), ('P3', *p3(K)), ('P4', *p4(tool_srcs)), ('P5', *p5(ti_src))]
    finally:
        if old is not None:
            sys.modules['privkit'] = old
    return res


PK_MUT = [
    ("    s = _sub6(s, lambda a: a if reserved(a) else pseudo_ip(a, salt))   # R35 B375 (HK-04): the peer_intel pseudonym\n", '',
     'IPv6 dropped from pseudonymise_text'),
    ('    return [ip for _, ip in sorted(v6 + v4)]', '    return [ip for _, ip in sorted(v4)]', 'IPv6 dropped from ips_in (page_ip_leaks)'),
    ("    s = _sub6(str(s or ''), lambda a: a if reserved(a) else TOKEN)\n", "    s = str(s or '')\n", 'IPv6 dropped from mask'),
    ("ADDR_RX = re.compile(r'(?i)de[rt]oi?1[0-9a-z]{20,}')", "ADDR_RX = re.compile(r'de[rt]o1[0-9a-z]{20,}')",
     'ADDR_RX back to lower-case de[rt]o1'),
    ('            return reserved(str(x.ipv4_mapped))', '            return True', 'an IPv4-mapped address read as reserved'),
    ("            raise PrivateTermsError(f'private terms file unreadable: refusing to publish ({f.name}: {type(e).__name__})') from None",
     '            doc = {}', "a corrupt terms file back to 'doc = {}' (fail open)"),
    ("        if not isinstance(doc, dict):\n            raise PrivateTermsError(", "        if False:\n            raise PrivateTermsError(",
     'the non-object check dropped'),
]
TOOL_MUT = [
    ('harness/gametheory/reward_intel.py', 'ADDR_RX = privkit.ADDR_PREFIX_RX', "ADDR_RX = re.compile(r'de' + '[rt]o1')",
     'reward_intel back to its own lower-case prefix'),
    ('harness/gametheory/miner_value.py', 'privkit.HEX_KEY_RX.search(blob) or privkit.ADDR_RX.search(blob)',
     "re.search(r'(?<![0-9a-f])(?:[0-9a-f]{64}|[0-9a-f]{66})(?![0-9a-f])', blob) or re.search(r'\\bde' + r'[rt]o1[0-9a-z]{50,}', blob)",
     'miner_value back to its own lower-case regexes'),
    ('harness/gametheory/w13.py', 'ADDR_RX = privkit.ADDR_RX', "ADDR_RX = re.compile(r'de' + r'[rt]o1[0-9a-z]{20,}')",
     'w13 back to its own regex'),
]
TI_MUT = [("    ('dero-address', privkit.ADDR_RX if privkit else re.compile(r'(?s).')),",
           "    ('dero-address', re.compile(r'\\bdero[i1]q[0-9a-z]{30,}')),",
           "tooling_intel's r25 'dero[i1]q' shape back"),
          ("        return out + [('privkit-missing', 1)]", "        return out", 'the isolated-copy fail-closed hit dropped')]


def main():
    res = run_all()
    res.append(('P3g', *p3_gen()))
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:220]}")
    caught, total = 0, 0

    def judge(why, fn):
        nonlocal caught, total
        total += 1
        try:
            dead = not all(ok for _, ok, _ in fn())
        except Exception as e:
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")

    pk = PK_SRC.read_text()
    for a, b, why in PK_MUT:
        if pk.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({pk.count(a)}): {why}')
            total += 1
            continue
        judge(why, lambda: run_all(pk_src=pk.replace(a, b)))
    for f, a, b, why in TOOL_MUT:
        s = (ROOT / f).read_text()
        if s.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({s.count(a)}): {why}')
            total += 1
            continue
        judge(why, lambda: run_all(tool_srcs={f: s.replace(a, b)}))
    ti = TI_SRC.read_text()
    for a, b, why in TI_MUT:
        if ti.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({ti.count(a)}): {why}')
            total += 1
            continue
        judge(why, lambda: run_all(ti_src=ti.replace(a, b)))
    good = all(ok for _, ok, _ in res) and caught == total
    print(f'r35a privacy recogniser KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{total}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
