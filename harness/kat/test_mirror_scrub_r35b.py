#!/usr/bin/env python3
"""test_mirror_scrub_r35b.py — KAT: the memory-mirror scrubber covers the partial subnet, the login, the private names,
IPv6 and session UUIDs, and its final residual fails closed (R35 B375, findings cr-tools-mirror FX-07 and FX-11;
tools/memory-mirror/sync_mirror.py, harness/intel/tooling_intel.py). Offline: synthetic stamps, a stand-in scrubber, a
temp repository and a temp terms file (DERO_PUB_TERMS); the real mirror and the real terms file are never touched.

  S1 redact(): 'a.b.c.x' -> '<lan-subnet>' (a test-net prefix is kept), a UUID -> '<uuid>', a non-reserved IPv6 ->
     '<ip>' (::1 kept), the terms file's names -> '<user>' / '<my-node>', the login -> '<login>'
  S2 the refusal test (mirror_hits) refuses a file that still names the login or a private name; a '<user>'
     placeholder is not a hit; tooling_intel.private_hits names 'ipv4-partial' and 'uuid'
  S3 main() with a stand-in scrubber that prints no report line: every file refused, exit 1, 'REFUSED ALL'; with
     --allow-unmeasured the clean file mirrors (exit 0) with every shape redacted
  S4 a present but corrupt terms file: exit 2 ('refusing to sync'), the mirror directory is not written
Planted defects: the UUID, partial-subnet, IPv6 or private-name rule of redact dropped; the unmeasured residual back to
fail open; mirror_hits without the private names; a corrupt terms file swallowed; tooling_intel's 'uuid' or
'ipv4-partial' shape dropped.
  python3 -I harness/kat/test_mirror_scrub_r35b.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import contextlib, importlib.util, io, json, os, shutil, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SM = ROOT / 'tools/memory-mirror/sync_mirror.py'
TI = ROOT / 'harness/intel/tooling_intel.py'
PK = ROOT / 'harness/kit/privkit.py'
TMP = Path(tempfile.mkdtemp(prefix='kat_mirror35b_'))
STAND_IN = '''import shutil, sys
for f in sys.argv[2:]:
    shutil.copy(f, sys.argv[1])
'''
SUBNET = '.'.join(['172', '20', '3', 'x'])          # an RFC 1918 LAN prefix with its host part elided
TESTNET_SUB = '.'.join(['192', '0', '2', 'x'])      # RFC 5737: kept
V6 = '3fff:0:' + '1:2::7'                           # RFC 9637 documentation prefix (synthetic)
USER, HOST, LOGIN = 'Zqxjkvb', 'kathost' + 'q', 'katlogin' + 'z'


def load(path, src=None, name=None):
    spec = importlib.util.spec_from_file_location(name or f'k35b_{uuid.uuid4().hex[:6]}', path)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(path)
    exec(compile(src if src is not None else Path(path).read_text(), str(path), 'exec'), m.__dict__)
    return m


def terms_file(body=None):
    f = TMP / f'terms_{uuid.uuid4().hex[:6]}.json'
    f.write_text(body if body is not None else json.dumps({'user': [USER], 'my-node': [HOST]}))
    return f


def text_with_all(sid):
    return (f'---\noriginSessionId: {sid}\n---\nthe laptop on the LAN ({SUBNET}), test net {TESTNET_SUB}, peer [{V6}]:11011 '
            f'and ::1; {USER} set it up on {HOST}; {LOGIN} stopped it at 21:09.\n')


def s1(S, T, K):
    os.environ['DERO_PUB_TERMS'] = str(terms_file())
    K2 = load(PK, name='privkit_s1')
    priv = S.private_rules(K2, login=[LOGIN])
    sid = str(uuid.uuid4())
    out = S.redact(text_with_all(sid).encode(), T, (), priv, K2).decode()
    want = ['<lan-subnet>', '<uuid>', '[<ip>]:11011', '::1', '<user>', '<my-node>', '<login> stopped', TESTNET_SUB]
    gone = [SUBNET, sid, V6, USER, HOST, LOGIN]
    ok = all(w in out for w in want) and not any(g in out for g in gone)
    return ok, out[:240]


def s2(S, T, K):
    os.environ['DERO_PUB_TERMS'] = str(terms_file())
    K2 = load(PK, name='privkit_s2')
    priv = S.private_rules(K2, login=[LOGIN])
    hits = S.mirror_hits(T, priv)
    keep, refused = S.plan({'a.md': b'x', 'b.md': b'x', 'c.md': b'x'},
                           {'a.md': f'{LOGIN} was here'.encode(), 'b.md': b'the <user> placeholder only', 'c.md': f'by {USER}'.encode()},
                           hits, None)
    ti = dict(T.private_hits(f'lan {SUBNET} id {uuid.uuid4()} and {TESTNET_SUB}'))
    ok = refused == ['a.md', 'c.md'] and keep['b.md'] is not None and ti.get('ipv4-partial') == 1 and ti.get('uuid') == 1
    return ok, (refused, ti)


def repo_tree(ti_src=None):
    r = TMP / f'repo_{uuid.uuid4().hex[:6]}'
    (r / 'harness/intel').mkdir(parents=True)
    (r / 'harness/kit').mkdir(parents=True)
    (r / 'harness/intel/tooling_intel.py').write_text(ti_src if ti_src is not None else TI.read_text())
    shutil.copy(PK, r / 'harness/kit/privkit.py')
    stamp = r.parent / (r.name + '_stamp')
    stamp.mkdir()
    (stamp / 'clean.md').write_text(text_with_all(str(uuid.uuid4())))
    (stamp / 'other.md').write_text('a plain note\n')
    scrub = r.parent / (r.name + '_scrub.py')
    scrub.write_text(STAND_IN)
    return r, stamp, scrub


def run_main(S, argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = S.main(argv)
    return rc, out.getvalue()


def s3(S, ti_src=None):
    os.environ['DERO_PUB_TERMS'] = str(terms_file())
    os.environ.pop('DERO_MIRROR_ALLOW_UNMEASURED', None)
    r, stamp, scrub = repo_tree(ti_src)
    base = ['--stamp', str(stamp), '--repo', str(r), '--pubscrub', str(scrub)]
    rc1, o1 = run_main(S, base)
    m = r / 'memory-mirror'
    all_refused = not (m / 'clean.md').exists() and not (m / 'other.md').exists()
    rc2, o2 = run_main(S, base + ['--allow-unmeasured'])
    body = (m / 'clean.md').read_text() if (m / 'clean.md').exists() else ''
    ok = (rc1 == 1 and all_refused and 'REFUSED ALL' in o1 and rc2 == 0 and (m / 'other.md').exists()
          and '<lan-subnet>' in body and '<uuid>' in body and '<user>' in body and SUBNET not in body)
    return ok, (rc1, rc2, o1.strip()[-160:], body[:120])


def s4(S):
    os.environ['DERO_PUB_TERMS'] = str(terms_file('{"user": ['))
    r, stamp, scrub = repo_tree()
    rc, o = run_main(S, ['--stamp', str(stamp), '--repo', str(r), '--pubscrub', str(scrub), '--allow-unmeasured'])
    ok = rc == 2 and 'refusing' in o and not (r / 'memory-mirror').exists()
    return ok, (rc, o.strip()[:160])


def run_all(sm_src=None, ti_src=None):
    keep = os.environ.get('DERO_PUB_TERMS')
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            S = load(SM, sm_src)
            T = load(TI, ti_src)
            K = load(PK, name='privkit_base')
        return [('S1', *s1(S, T, K)), ('S2', *s2(S, T, K)), ('S3', *s3(S, ti_src)), ('S4', *s4(S))]
    finally:
        if keep is None:
            os.environ.pop('DERO_PUB_TERMS', None)
        else:
            os.environ['DERO_PUB_TERMS'] = keep


SM_MUT = [
    ("    t = UUID_RX.sub('<uuid>', t)\n", '', 'the UUID rule of redact dropped'),
    ("    t = PARTIAL_RX.sub(lambda m: m.group(0) if T.IP_OK.match(m.group(0)) else '<lan-subnet>', t)\n", '',
     'the partial-subnet rule of redact dropped'),
    ('    if PK is not None:\n        t = PK.IPV6.sub(', '    if False:\n        t = PK.IPV6.sub(', 'the IPv6 rule of redact dropped'),
    ('    for rx, ph in priv:\n        t = rx.sub(', '    for rx, ph in ():\n        t = rx.sub(', 'the private-name rule of redact dropped'),
    ('    if unmeasured:      # R35 B375 (FX-11)', '    if False:      # R35 B375 (FX-11)', 'the unmeasured residual back to fail open'),
    ('    return lambda x: T.private_hits(x) + priv_hits(x, priv)', '    return T.private_hits', 'mirror_hits without the private names'),
    ('        priv = private_rules(PK)\n', '        priv = login_rules()\n', 'a corrupt terms file swallowed'),
]
TI_MUT = [
    ("    ('uuid', re.compile(", "    ('uuid-off', re.compile(", "tooling_intel's 'uuid' shape dropped"),
    ("    ('ipv4-partial', re.compile(", "    ('ipv4-partial-off', re.compile(", "tooling_intel's 'ipv4-partial' shape dropped"),
]


def main():
    res = run_all()
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:240]}")
    caught = total = 0
    for f, muts, key in ((SM, SM_MUT, 'sm_src'), (TI, TI_MUT, 'ti_src')):
        src = f.read_text()
        for a, b, why in muts:
            total += 1
            if src.count(a) != 1:
                print(f'  MUTANT ANCHOR LOST ({src.count(a)}): {why}')
                continue
            try:
                dead = not all(ok for _, ok, _ in run_all(**{key: src.replace(a, b)}))
            except Exception as e:
                dead = True
                print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
            caught += dead
            print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    shutil.rmtree(TMP, ignore_errors=True)
    good = all(ok for _, ok, _ in res) and caught == total
    print(f'r35b mirror scrub KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{total}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
