#!/usr/bin/env python3
"""test_gt_attest_v4_r34.py — KATs for gt_attest v4 (R34c: GT-B42, GT-B43, GT-B44, GT-B59, GT-B60) and the tools that
build its calls: gametheory/contracts/r34/gt_attest_v4.bas + r34/gt_attest_v4.md, playbooks/gtlib.py (commit_vote
scid=, m1_slots, attest_src), playbooks/gt_cycle.py / gt_playbook.py (--attest-version, the M1 counters),
playbooks/gt_watch.py (b60 by version, pulls_due, the v4 drill), harness/gametheory/gt_external.py b60_rule.
Offline: synthetic headers and storage, the DVM simulator through go test; no node, no wallet.

  AV1 the deployed mainnet sources (gt_attest/gt_audit/gt_prize/gt_service/gt_beacon/gt_pool.bas, r34/gt_pool_v3.bas)
      are byte-identical to BASE; v4 is a new file with exactly one comment line (a pointer to its sidecar); the sidecar
      names GT-B42/B43/B44/B59/B60, the M1 rule and the commit vector; the install-cap test has a v4 target
  AV2 the v4 juror commit: gtlib.commit_vote_str with scid equals the Go vector (TestR34CAttestV4CommitVector), the
      contract's RevealVote preimage starts with HEX(SCID()); scid=None is the v3 format, unchanged; a bad scid raises
  AV3 the version flag: attest_src(3) = gt_attest.bas, attest_src(4) = r34/gt_attest_v4.bas, anything else raises;
      gt_cycle / gt_playbook accept --attest-version; gt_playbook.vote_commit binds the SCID only on v4
  AV4 GT-B60 one rule in every counter: gtlib.m1_slots, gt_cycle.mined_counts / mined_range, gt_playbook
      count_miniblocks and gt_external.chain_counts['normal'] agree on synthetic headers (the final slot 9 excluded, a
      short block counted whole); b60_rule: v3 grandfathers the final band, v4 challenges it
  AV5 gt_watch: pulls_due lists our challenges of settled v4 claims (none on v3); drill_scenario(ver=4) challenges the
      final band; the committed drill records (v3, v4) pass
  AV6 the DVM tests: go test ./dvm -run the v4 regressions, the v3 PoCs (TestR34R3ReauditAttest1*), the v4 watcher drill
      and the install cap: PASS (the audit round 1 regressions TestR34CAttestV4R1* are in the TestR34CAttestV4.* set)
  AV7 audit round 1 (AUD-ATT4-R1-01..08) tools and notes: gtlib.attest_minfrom / check_cutover (one past every older
      range; a lower minfrom raises), gt_cycle --attest-minfrom / --attest-v3-run, gt_watch alerts (many-challengers
      nx > 8, repeated-ties >= 2) and cross_attested (overlap, rejected excluded, other keys never matched),
      gt_external v4 challenger due (xr, + xf for slot 0) and mat_by_scid, the sidecar names every finding
  AV8 audit round 2 (AUD-ATT4-R2-01..04): gtlib.minfrom_ok (1 <= minfrom <= height, else raises), gt_cycle defaults
      v4 minfrom to >= 1 and checks it, gt_playbook always sets it on v4, gt_watch 'shared-first-block' (n0 > 1) and
      check() accepts the kind, gt_external pays xf to every first-block slot (< n0), the contract holds the R2 guards
      (SetMinFrom h <= BLOCK_HEIGHT(), Freeze minfrom != 0, c<i>h0 / c<i>n0) and no "inc" key, the sidecar names
      AUD-ATT4-R2-01..04 and states the round-2 due
  AV9 audit round 3 (r34d, AUD-ATT4-R3-01..04): the contract burns the loser part (upheld lb - floor(lb/2), rejected
      b - xf * n0 - each * n), pays coherent jurors only pot = floor((cw - cwin) * slash / 100), keeps no c<i>pool /
      c<i>rz, holds maxage = 50000 with the Claim freshness check and the ReClaim deadline; gt_playbook's v4 M1
      conservation counts burned; the v4 call plan scenario keeps WithdrawTreasury reachable (m4 stakes minstake + 1 and
      does not reveal) and gt_call_plan resolves 'minstake+1'; the sidecar names AUD-ATT4-R3-01..04, the restated bound
      (Cout), the measured gas 468,400 and no 'compute gas 503,800'
  AV10 audit round 4 (r34d, AUD-ATT4-R4-01..02): the contract stores maxmb 9 and SetParams refuses maxmb > 9; jclaim
      pays floor(pot * w / cwin) by the exact long-multiplication loop (no 10^-6 fallback, no second payout path);
      every effective gtlib.PARAMS attest maxmb, params_r32.json and the gt_pipeline generator use 9; the sidecar names
      AUD-ATT4-R4-01..02
  AV11 audit round 5 (closure round 2, AUD-ATT4-R5-01): the contract stores maxcb = 3,000,000, Claim refuses a bond
      above it and Freeze refuses bond > maxcb; gtlib.claim_k_cap cuts k to floor(maxcb / bond) (k unchanged on v3
      storage, never below 0), gt_cycle claims / m1_claim and gt_playbook game_attest apply it; gt_watch.capital_alerts
      reports 'challenge-capital' once the cumulative cb of the due challenges exceeds the free balance (none when the
      balance is unknown or enough, none for non-challenge rows) and check() accepts the kind; the sidecar names
      AUD-ATT4-R5-01 and states ACCEPTED AUD-ATT4-R5-01 (the aggregate)
Planted defects (each must be CAUGHT by an assertion; a crashing mutant is INVALID, never caught):
  contract (GT_ATTEST_V4_SRC, one go test run each): the SCID dropped from the commit, the 32-slot cap restored, the
      claimant tie forfeit on the escalated b, the paid-once guard dropped, the owed counter not raised on a rejection,
      the rule key dropped, the challenger loop put back into Finalize (gas), a comment block added (headroom);
      audit r1: the minfrom check dropped, the settle-for timeout dropped, settle-for paying the caller, the
      first-challenger reserve not paid / zeroed, the own-MAT refusal dropped from Stake / Finalize, the challenger list
      not stored; audit r2: the reserve back to slot 0 only, cclaim paying xf to slot 0 only, the SetMinFrom height
      bound dropped, the Freeze minfrom guard dropped, the c<i>inc STORE put back; audit r3: the loser bond part back in
      the jurors' pot (rejected; upheld), the split rounding back to the treasury, the c<i>rz STORE put back, the Claim
      freshness check dropped, the ReClaim deadline dropped; audit r4: the 10^-6 payout fallback put back, Initialize
      maxmb 10, the SetParams maxmb bound back to 100; audit r5: the Claim maxcb cap dropped, Initialize maxcb =
      900,000,000, the Freeze bond <= maxcb check dropped
  tools (in memory): m1_slots counting the final slot, commit_vote_str ignoring scid, attest_src 4 -> the v3 file,
      b60_rule grandfathering v4, pulls_due on v3; audit r1: attest_minfrom off by one, check_cutover not enforced,
      the nx alert threshold ignored, cross_attested matching rejected claims, gt_external ignoring xf; audit r2:
      minfrom_ok without the height bound, minfrom_ok accepting 0, the shared-first-block alert never firing,
      gt_external paying xf to slot 0 only, gt_cycle defaulting v4 minfrom to 0; audit r3: gt_playbook's v4
      conservation ignoring burned, gt_call_plan resolving 'minstake+1' as minstake, the v4 scenario revealing m4 again;
      audit r5: claim_k_cap not cutting, claim_k_cap ignoring maxcb from storage, capital_alerts never firing,
      capital_alerts not cumulative, gt_watch check() refusing 'challenge-capital'

  python3 -I harness/kat/test_gt_attest_v4_r34.py [--no-go]    exit 0 PASS · 3 a KAT failed · 4 a mutation survived
"""
import hashlib, importlib.util, json, os, re, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BASE = '2ca8e2a9'
V4 = ROOT / 'gametheory/contracts/r34/gt_attest_v4.bas'
SIDE = ROOT / 'gametheory/contracts/r34/gt_attest_v4.md'
DEPLOYED = ['gametheory/contracts/gt_attest.bas', 'gametheory/contracts/gt_audit.bas', 'gametheory/contracts/gt_prize.bas',
            'gametheory/contracts/gt_service.bas', 'gametheory/contracts/gt_beacon.bas', 'gametheory/contracts/gt_pool.bas',
            'gametheory/contracts/r34/gt_pool_v3.bas']
GO_OK = ('^(TestR34CAttestV3HeadroomPoC|TestR34CAttestV4.*|TestR34DAttestV4R3.*|TestR34DAttestV4R4.*|TestR34DAttestV4R5.*|TestR34WatchDrillV4|TestR34WatchDrill|'
         'TestR34R3ReauditAttest1.*|TestR34InstallCapEveryContract)$')
ADDR = 'dero1qy-test-juror'


class Fail(Exception):
    pass


def load(name, path, text=None):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    sys.modules[name] = m
    if text is None:
        spec.loader.exec_module(m)
    else:
        exec(compile(text, str(path), 'exec'), m.__dict__)
    return m


def mods(over=None):
    """fresh tool modules; over = {module name: replacement source} (gtlib first, the others import it)."""
    over = over or {}
    for p in (ROOT / 'harness/gametheory', ROOT / 'playbooks'):
        if str(p) not in sys.path:
            sys.path.insert(0, str(p))
    for n in ('gtlib', 'gt_external', 'gt_cycle', 'gt_playbook', 'gt_watch', 'call_plan', 'gt_call_plan'):
        sys.modules.pop(n, None)
    out = {}
    for n, p in (('gtlib', 'playbooks/gtlib.py'), ('gt_external', 'harness/gametheory/gt_external.py'),
                 ('gt_cycle', 'playbooks/gt_cycle.py'), ('gt_playbook', 'playbooks/gt_playbook.py'), ('gt_watch', 'playbooks/gt_watch.py'),
                 ('call_plan', 'harness/gametheory/call_plan.py'), ('gt_call_plan', 'playbooks/gt_call_plan.py')):
        out[n] = load(n, ROOT / p, over.get(n))
    return out


def git_show(rev, path):
    p = subprocess.run(['git', 'show', f'{rev}:{path}'], cwd=ROOT, capture_output=True, timeout=60)
    if p.returncode != 0:
        raise Fail(f'git show {rev}:{path} failed')
    return p.stdout


def av1(v4_text, side_text):
    same = [f for f in DEPLOYED if (ROOT / f).read_bytes() == git_show(BASE, f)]
    comments = [i for i, l in enumerate(v4_text.split('\n'), 1) if l.strip().startswith('//') or '/*' in l]
    cap = (ROOT / 'dvm/r34_install_cap_test.go').read_text()
    need = ['GT-B42', 'GT-B43', 'GT-B44', 'GT-B59', 'GT-B60', 'NORMAL miniblocks', 'ClaimChallenger', 'HEX(SCID())']
    ok = (len(same) == len(DEPLOYED) and comments == [1] and 'gt_attest_v4.md' in v4_text.split('\n')[0]
          and all(x in side_text for x in need) and go_vector() in side_text and '"r34/gt_attest_v4.bas":' in cap)
    return ('AV1', ok, (len(same), comments[:3], [x for x in need if x not in side_text]))


def go_vector():
    m = re.search(r'const at4CommitVector = "([0-9a-f]{64})"', (ROOT / 'dvm/r34_attest_v4_test.go').read_text())
    if not m:
        raise Fail('no at4CommitVector in dvm/r34_attest_v4_test.go')
    return m.group(1)


def av2(M, v4_text):
    g = M['gtlib']
    v4 = g.commit_vote_str(7, 1, 's4lt', ADDR, '11' * 32)
    v3 = g.commit_vote_str(7, 1, 's4lt', ADDR)
    try:
        g.commit_vote_str(7, 1, 's4lt', ADDR, 'xyz')
        bad = False
    except ValueError:
        bad = True
    rv = re.search(r'IF HEX\(SHA256\(HEX\(SCID\(\)\) \+ ":" \+ ITOA\(i\) \+ ":" \+ ITOA\(vote\) \+ ":" \+ salt \+ ":" \+ '
                   r'ADDRESS_STRING\(SIGNER\(\)\)\)\) != LOAD\(p \+ "v" \+ SIGNER\(\)\)', v4_text)
    ok = (v4 == go_vector() and v3 == hashlib.sha256(f'7:1:s4lt:{ADDR}'.encode()).hexdigest() and v3 != v4 and bad
          and rv is not None and g.commit_vote_str(7, 1, 's4lt', ADDR, 'AB' * 32) == g.commit_vote_str(7, 1, 's4lt', ADDR, 'ab' * 32))
    return ('AV2', ok, (v4[:12], v3[:12], bad, rv is not None))


class _Run:
    def __init__(self, scid):
        self.state = {'scids': {'attest': scid}}


def av3(M):
    g, pb = M['gtlib'], M['gt_playbook']
    try:
        g.attest_src(5)
        bad = False
    except ValueError:
        bad = True
    src_ok = g.attest_src(3) == 'gt_attest.bas' and g.attest_src(4) == 'r34/gt_attest_v4.bas' and g.attest_src(None) == 'gt_attest.bas'
    flags = all("'--attest-version'" in (ROOT / p).read_text() for p in ('playbooks/gt_cycle.py', 'playbooks/gt_playbook.py', 'playbooks/gt_watch.py'))
    sc = 'cd' * 32
    addr = None
    # a real bech32 address of the test form: build one from 33 bytes with gtlib's own encoder when available
    if hasattr(g, 'network_form'):
        addr = _test_address(g)
    commits = {}
    for ver in (3, 4):
        stub = type('S', (), {})()
        stub.a = type('A', (), {'attest_version': ver})()
        stub.run = _Run(sc)
        stub.addr = lambda j, _a=addr: _a
        stub.attest_version = lambda _s=stub: pb.Playbook.attest_version(_s)
        commits[ver] = pb.Playbook.vote_commit(stub, 3, 1, 'salt', 'j1')
    ok = (src_ok and bad and flags and commits[3] == g.commit_vote(3, 1, 'salt', addr)
          and commits[4] == g.commit_vote(3, 1, 'salt', addr, scid=sc) and commits[3] != commits[4])
    return ('AV3', ok, (src_ok, bad, flags, commits[3][:8], commits[4][:8]))


def _test_address(g):
    """a valid dero1 bech32 string built with the module's own codec (no real wallet): 'dero' + a fixed 33-byte key."""
    B = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'

    def polymod(v):
        gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
        c = 1
        for x in v:
            b = c >> 25
            c = (c & 0x1ffffff) << 5 ^ x
            for i in range(5):
                c ^= gen[i] if (b >> i) & 1 else 0
        return c
    data = bytes([1]) + bytes([2]) + bytes(range(1, 33))
    acc, bits, out = 0, 0, []
    for x in data:
        acc = (acc << 8) | x
        bits += 8
        while bits >= 5:
            bits -= 5
            out.append((acc >> bits) & 31)
    if bits:
        out.append((acc << (5 - bits)) & 31)
    hrp = 'dero'
    exp = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    pm = polymod(exp + out + [0] * 6) ^ 1
    chk = [(pm >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + '1' + ''.join(B[d] for d in out + chk)


def av4(M):
    g, gx, gc, pb = M['gtlib'], M['gt_external'], M['gt_cycle'], M['gt_playbook']
    K = '02' + '11' * 32
    A = 'deroA'
    O = 'deroO'
    hdr = {500: [A] * 9 + [A], 501: [O] * 9 + [A], 502: [A, O, A], 503: [O] * 4 + ['unknown'] + [O] * 4 + [O], 504: [A] * 10}

    class D:
        def daemon(self, method, params):
            return {'block_header': {'miners': hdr.get(params['height'], [])}}
    d = D()
    counts = gc.Cycle.mined_counts(d, 500, 504)
    rng = gc.Cycle.mined_range(d, A, 500, 504)
    pbn = pb.Playbook.count_miniblocks(d, A, 500, 504)
    slots = sum(1 for h in range(500, 505) for x in g.m1_slots(hdr[h]) if x == A)
    orig = gx.addr_key
    gx.addr_key = lambda a: K if a == A else ('03' + '22' * 32 if a == O else None)
    try:
        cc = gx.chain_counts(lambda h: hdr.get(h, []), K, 500, 504)
    finally:
        gx.addr_key = orig
    want_normal = 9 + 0 + 2 + 0 + 9
    dec3 = [gx.b60_rule(k, cc)['decision'] for k in (20, 22)]
    dec4 = [gx.b60_rule(k, cc, 4)['decision'] for k in (20, 22)]
    ok = (counts.get(A) == want_normal == rng == pbn == slots == cc['normal'] and cc['final'] == 3
          and dec3 == ['ok', 'final-band'] and dec4 == ['ok', 'over-claim'] and g.M1_RULE == gx.M1_RULE == 'normal')
    return ('AV4', ok, (counts.get(A), rng, pbn, slots, cc, dec3, dec4))


def av5(M):
    gw = M['gt_watch']
    import json
    ours = {'02' + 'aa' * 32}
    o = next(iter(ours))
    sv = {'ver': '4', 'nc': '3', 'c0s': '3', 'c0nx': '2', 'c0x0': '02' + 'bb' * 32, 'c0x1': o, 'c1s': '1', 'c1nx': '1', 'c1x0': o,
          'c2s': '4', 'c2nx': '1', 'c2x0': '02' + 'bb' * 32}
    due4 = gw.pulls_due(sv, ours)
    due3 = gw.pulls_due({k: v for k, v in sv.items() if k != 'ver'}, ours)
    s4 = gw.drill_scenario(ver=4)
    s3 = gw.drill_scenario()
    recs = []
    for f in ('gt_watch_drill_sim.json', 'gt_watch_drill_v4_sim.json'):
        p = ROOT / 'harness/runtime' / f
        recs.append(p.exists() and json.loads(p.read_text()).get('ok') is True)
    ok = (due4 == [(0, o)] and due3 == [] and [x['challenge'] for x in s4] == [False, True, True]
          and [x['challenge'] for x in s3] == [False, False, True] and all(recs))
    return ('AV5', ok, (due4 and due4[0][0], due3, [x['decision'] for x in s4], recs))


def av7(M, side_text):
    g, gw, gx, gc = M['gtlib'], M['gt_watch'], M['gt_external'], M['gt_cycle']
    sv3 = {'nc': '3', 'c0u': '999', 'c1u': '1500', 'c2u': '1200'}
    mf = g.attest_minfrom(sv3)
    try:
        g.check_cutover(1500, [sv3])
        low_refused = False
    except ValueError:
        low_refused = True
    ok_cut = g.check_cutover(1501, [sv3]) == 1501 and g.attest_minfrom({}) == 0
    K, O = '02' + 'aa' * 32, '02' + 'bb' * 32
    sva = {'nc': '5', 'c0nx': '9', 'c0s': '1', 'c3nx': '8', 'c3s': '1',
           'c1s': '4', 'c1m': K, 'c1f': '10', 'c1u': '20', 'c1k': '5', 'c2s': '4', 'c2m': K, 'c2f': '10', 'c2u': '20', 'c2k': '5',
           'c4s': '4', 'c4m': K, 'c4f': '30', 'c4u': '40', 'c4k': '5'}
    al = gw.alerts(sva)
    kinds = sorted((x['kind'], x['claim']) for x in al)
    sv4 = {'nc': '2', 'c0m': K, 'c0f': '1000', 'c0u': '1010', 'c0s': '0', 'c1m': O, 'c1f': '1000', 'c1u': '1010', 'c1s': '0'}
    old = {'nc': '3', 'c0m': K, 'c0f': '1005', 'c0u': '1020', 'c0s': '2', 'c1m': K, 'c1f': '900', 'c1u': '1003', 'c1s': '3',
           'c2m': K, 'c2f': '1011', 'c2u': '1030', 'c2s': '0'}
    cr = gw.cross_attested(sv4, old, 'abcdefabcdef')
    svx = {'c0s': '3', 'c0cb': '100', 'c0b': '1000', 'c0nx': '2', 'c0xr': '125', 'c0xf': '250'}
    d0 = gx.action('attest', svx, 'c0x0', {'role': 'challenge', 'claim': 0, 'slot': 0})['dero_out']
    d1 = gx.action('attest', svx, 'c0x1', {'role': 'challenge', 'claim': 0, 'slot': 1})['dero_out']
    mbs = gx.mat_by_scid([{'mat': 1000, 'scid': 'aaaaaaaaaaaa'}, {'mat': 500, 'scid': 'bbbbbbbbbbbb'}, {'mat': 0, 'scid': 'cc'}])
    src = (ROOT / 'playbooks/gt_cycle.py').read_text()
    flags = all(x in src for x in ("'--attest-minfrom'", "'--attest-v3-run'", "'SetMinFrom'", 'check_cutover'))
    ids = [f'AUD-ATT4-R1-0{i}' for i in range(1, 9)]
    notes = all(x in side_text for x in ids) and side_text.count('ACCEPTED') >= 4 and 'MAT is per SCID' in side_text
    ok = (mf == 1501 and low_refused and ok_cut and kinds == [('many-challengers', 'c0'), ('repeated-ties', 'c2')]
          and al[1].get('claims') == ['c1', 'c2'] and K not in str(al)
          and cr == [{'claim': 'c0', 'kind': 'cross-deployment', 'other': 'abcdefabcdef:c0', 'overlap': [1005, 1010]}]
          and d0 == 375 and d1 == 125 and mbs == {'aaaaaaaaaaaa': 1000, 'bbbbbbbbbbbb': 500} and flags and notes
          and hasattr(gc.Cycle, 'v4_minfrom'))
    return ('AV7', ok, (mf, low_refused, kinds, cr, d0, d1, mbs, flags, notes))


def av8(M, v4_text, side_text):
    g, gw, gx = M['gtlib'], M['gt_watch'], M['gt_external']
    refused = []
    for mf, h in ((0, 100), (101, 100), (2 ** 64 - 1, 100)):
        try:
            g.minfrom_ok(mf, h)
            refused.append(False)
        except ValueError:
            refused.append(True)
    ok_mf = g.minfrom_ok(100, 100) == 100 and g.minfrom_ok(1, 5) == 1
    sv = {'nc': '3', 'c0nx': '4', 'c0n0': '4', 'c0s': '1', 'c1nx': '3', 'c1n0': '1', 'c1s': '1', 'c2nx': '0', 'c2s': '0'}
    al = sorted((x['kind'], x['claim'], x['n']) for x in gw.alerts(sv))
    chk = gw.check({'rows': [], 'coverage': None, 'every': 1, 'alerts': [{'claim': 'c0', 'kind': 'shared-first-block', 'n': 4}]})
    svx = {'c0s': '3', 'c0cb': '100', 'c0b': '1000', 'c0nx': '3', 'c0n0': '2', 'c0xr': '116', 'c0xf': '125'}
    dues = [gx.action('attest', svx, f'c0x{n}', {'role': 'challenge', 'claim': 0, 'slot': n})['dero_out'] for n in range(3)]
    pbk = (ROOT / 'playbooks/gt_playbook.py').read_text()

    class C:                                   # a sim gt_cycle with no older deployment, chain at height 100
        a = type('A', (), {'attest_version': 4, 'network': 'sim', 'attest_minfrom': None})()

        def older_attest_scids(self):
            return []

        def daemon(self, *x):
            return {}

        def height(self):
            return 100

        def ev(self, *x, **k):
            pass
    c = C()
    try:
        cyc_mf = M['gt_cycle'].Cycle.v4_minfrom(c)
    except ValueError:
        cyc_mf = None                          # refused by minfrom_ok: reported by the assertion below
    c.a.attest_minfrom = 101
    try:
        M['gt_cycle'].Cycle.v4_minfrom(c)
        high_refused = False
    except ValueError:
        high_refused = True
    tools = (cyc_mf == 1 and high_refused and 'gtlib.minfrom_ok(1 if mf is None else mf, self.height())' in pbk)
    con = ('37 IF h > BLOCK_HEIGHT() THEN GOTO 900' in v4_text and '19 IF LOAD("minfrom") == 0 THEN GOTO 900' in v4_text
           and 'STORE(p + "h0", BLOCK_HEIGHT())' in v4_text and 'STORE(p + "n0", n + 1)' in v4_text
           and 'IF LOAD(p + "xi" + who) >= LOAD(p + "n0")' in v4_text and '"inc"' not in v4_text)
    notes = (all(f'AUD-ATT4-R2-0{i}' in side_text for i in range(1, 5)) and '`each = floor((floor(b/2) - fb0) / n)`' in side_text
             and '`each = floor(b/2 / n)`' not in side_text and 'shared-first-block' in side_text)
    ok = (refused == [True, True, True] and ok_mf and al == [('shared-first-block', 'c0', 4)] and chk == []
          and dues == [241, 241, 116] and tools and con and notes)
    return ('AV8', ok, (refused, ok_mf, al, chk, dues, cyc_mf, high_refused, tools, con, notes))


def av9(M, v4_text, side_text):
    con = ('320 STORE("burned", LOAD("burned") + lb - half)' in v4_text
           and '420 STORE("burned", LOAD("burned") + b - fb * f - each * n)' in v4_text
           and '322 STORE(p + "pot", (LOAD(p + "cw") - yes) * LOAD("slash") / 100)' in v4_text
           and '422 STORE(p + "pot", (LOAD(p + "cw") - no) * LOAD("slash") / 100)' in v4_text
           and '"pool"' not in v4_text and '"rz"' not in v4_text and 'STORE("maxage", 50000)' in v4_text
           and 'IF BLOCK_HEIGHT() - upto > LOAD("maxage") THEN GOTO 900' in v4_text
           and '65 IF BLOCK_HEIGHT() > LOAD(p + "h") + LOAD("window") + LOAD("commitw") + 11 * LOAD("revealw") THEN GOTO 900' in v4_text
           and v4_text.count('LOAD("burned")') == v4_text.count('STORE("burned", LOAD("burned") + ') == 3)
    pbk = (ROOT / 'playbooks/gt_playbook.py').read_text() if M.get('_pbk') is None else M['_pbk']
    pb = ("burned = int(av.get('vars', {}).get('burned', 0) or 0) if self.attest_version() >= 4 else 0" in pbk
          and "'ok': int(av.get('balance', 99)) - burned <= 10})" in pbk)
    sc = dict(M['call_plan'].NEW_SCENARIOS['r34/gt_attest_v4.bas'])['attest4-juror']
    st = [(e, d.get('who'), d.get('deposit')) for e, d in sc if e in ('Stake', 'RevealVote', 'WithdrawTreasury')]
    plan = st == [('Stake', 'm3', 'minstake'), ('Stake', 'm4', 'minstake+1'), ('RevealVote', 'm3', None), ('WithdrawTreasury', 'owner', None)]
    fake = type('R', (), {'ctx': {}})()
    try:
        dep = M['gt_call_plan'].Runner.resolve(fake, {'deposit': 'minstake+1'}, 'm4', {'minstake': '100000'})[1]
    except Exception:  # noqa: BLE001 — reported by the assertion below
        dep = None
    notes = (all(f'AUD-ATT4-R3-0{i}' in side_text for i in range(1, 5)) and 'Cout' in side_text and '468,400' in side_text
             and 'compute gas 503,800' not in side_text and '`maxage`' in side_text)
    ok = con and pb and plan and dep == 100001 and notes
    return ('AV9', ok, (con, pb, plan, dep, notes))


R4_EXACT = ('150 LET m = 1073741824\n155 LET e = e % cwin * 2 + w / m % 2 * (x % cwin)\n160 LET pay = pay * 2 + e / cwin\n'
            '170 LET m = m / 2\n175 IF m > 0 THEN GOTO 155\n177 LET pay = x / cwin * w + pay\n')
R4_OLD = ('150 IF x > 18446744073709551615 / w THEN GOTO 170\n155 LET pay = x * w / cwin\n160 GOTO 180\n'
          '170 LET pay = x / 1000000 * (w * 1000000 / cwin) + x % 1000000 * (w * 1000000 / cwin) / 1000000\n')


def av10(M, v4_text, side_text):
    con = ('70 STORE("maxmb", 9)\n' in v4_text and '|| maxmb > 9 THEN GOTO 900' in v4_text and v4_text.count(R4_EXACT) == 1
           and '1000000 / cwin' not in v4_text and v4_text.count('LET pay =') == 2 and 'maxmb > 100' not in v4_text)
    eff = {n: M['gtlib'].PARAMS[n]['attest']['maxmb'] for n in M['gtlib'].PARAMS}
    gen = json.loads((ROOT / 'playbooks/params_r32.json').read_text())['params']
    tools = (all(v == 9 for v in eff.values()) and all(gen[n]['attest']['maxmb'] == 9 for n in gen)
             and "revealw=windows[2], maxmb=9)" in (ROOT / 'harness/gametheory/gt_pipeline.py').read_text()
             and re.findall(r"'maxmb': (\d+)", (ROOT / 'playbooks/gtlib.py').read_text()) == ['9', '9'])
    notes = all(f'AUD-ATT4-R4-0{i}' in side_text for i in (1, 2)) and '1,325,600' in side_text
    return ('AV10', con and tools and notes, (con, eff, tools, notes))


def av11(M, v4_text, side_text):
    con = ('152 STORE("maxcb", 3000000)\n' in v4_text
           and '130 IF DEROVALUE() != k * LOAD("bond") || DEROVALUE() > LOAD("maxcb") THEN GOTO 900\n' in v4_text
           and '18 IF LOAD("bond") > LOAD("maxcb") THEN GOTO 900\n' in v4_text)
    cap = M['gtlib'].claim_k_cap
    v4sv, v3sv = {'maxcb': 3000000}, {'nc': 3}
    caps = (cap(9000, v4sv, 2000), cap(20, v4sv, 2000), cap(9000, v4sv, 100000), cap(31, v4sv, 100000), cap(9000, v3sv, 2000),
            cap(5, {'maxcb': 1}, 2000), cap(7, None, 2000))
    caps_ok = caps == (1500, 20, 30, 30, 9000, 0, 7)
    ca, W = M['gt_watch'].capital_alerts, M['gt_watch']
    rows = [{'i': 0, 'action': 'challenge', 'cb': 2000000}, {'i': 1, 'action': 'none', 'cb': 9000000},
            {'i': 2, 'action': 'challenge', 'cb': 2000000}]
    a1, a2, a3, a4 = ca(rows, 3000000), ca(rows, 4000000), ca(rows, None), ca(rows, 1999999)
    al_ok = ([x['claim'] for x in a1] == ['c2'] and a1[0]['need'] == 4000000 and a1[0]['kind'] == 'challenge-capital'
             and a2 == [] and a3 == [] and [x['claim'] for x in a4] == ['c0', 'c2'])
    rec = {'rows': [], 'coverage': W.coverage([]), 'every': 50, 'alerts': a1}
    chk_ok = W.check(rec) == []
    cyc = (ROOT / 'playbooks/gt_cycle.py').read_text()
    pbk = M.get('_pbk') or (ROOT / 'playbooks/gt_playbook.py').read_text()
    use_ok = cyc.count("k = gtlib.claim_k_cap(k, sv0, a['bond'])") == 2 and pbk.count("k = gtlib.claim_k_cap(k, sv0, P['bond'])") == 1
    notes = 'AUD-ATT4-R5-01 (info)' in side_text and 'ACCEPTED AUD-ATT4-R5-01' in side_text
    return ('AV11', con and caps_ok and al_ok and chk_ok and use_ok and notes, (con, caps, al_ok, chk_ok, use_ok, notes))


def go_run(pattern, src=None, timeout=1500):
    env = dict(os.environ)
    if src is not None:
        env['GT_ATTEST_V4_SRC'] = str(src)
    p = subprocess.run(['nice', '-n', '15', 'go', 'test', './dvm/', '-count=1', '-timeout', '900s', '-run', pattern], cwd=ROOT,
                       env=env, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout + p.stderr


def kats(M, go=True):
    v4, side = V4.read_text(), SIDE.read_text()
    out = [av1(v4, side), av2(M, v4), av3(M), av4(M), av5(M), av7(M, side), av8(M, v4, side), av9(M, v4, side), av10(M, v4, side), av11(M, v4, side)]
    if go:
        rc, txt = go_run(GO_OK)
        out.append(('AV6', rc == 0 and 'ok' in txt and 'FAIL' not in txt, txt.strip().split('\n')[-1][:120]))
    return out


# contract mutants: (anchor, replacement, the test that must FAIL, a substring of its assertion message, why)
CMUT = [
    ('IF HEX(SHA256(HEX(SCID()) + ":" + ITOA(i)', 'IF HEX(SHA256(ITOA(i)', 'TestR34CAttestV4CommitBoundToSCID', 'RevealVote by j1',
     'GT-B44: the SCID dropped from the commit preimage'),
    ('86 LET n = LOAD(p + "nx")\n', '86 LET n = LOAD(p + "nx")\n88 IF n >= 32 THEN GOTO 900\n', 'TestR34CAttestV4UncappedChallengers',
     'UNCAPPED', 'GT-B43: the 32-slot challenger cap restored'),
    ('264 SEND_DERO_TO_ADDRESS(LOAD(p + "m"), b - tx)', '264 SEND_DERO_TO_ADDRESS(LOAD(p + "m"), b - tx * (b / cb))',
     'TestR34CAttestV4TieOneToOne', 'DERO balance of miner', 'GT-B42: the claimant tie forfeit on the escalated b'),
    ('70 IF EXISTS(p + "xp" + who) == 1 THEN GOTO 900\n', '', 'TestR34CAttestV4UncappedChallengers', 'PULL: paid once',
     'GT-B43: the paid-once guard of ClaimChallenger dropped'),
    ('435 STORE("owed", LOAD("owed") + n * (cb + each) + f * fb)\n', '', 'TestR34CAttestV4UncappedChallengers', 'PULL: c0xr',
     'GT-B43: owed not raised on a rejection'),
    ('146 STORE("m1rule"', '146 STORE("m1rulX"', 'TestR34CAttestV4Outcomes', 'RULE', 'GT-B60: the rule key dropped'),
    ([('20 DIM b, cb, n, yes, no, half, each, lb, tx, fb, f as Uint64', '20 DIM b, cb, n, yes, no, half, each, lb, tx, fb, f, j as Uint64'),
      ('264 SEND_DERO_TO_ADDRESS(LOAD(p + "m"), b - tx)', '258 LET j = 0\n259 IF j >= n THEN GOTO 264\n260 LET j = j + 1 + 0 * LOAD("nc")\n'
       '261 GOTO 259\n264 SEND_DERO_TO_ADDRESS(LOAD(p + "m"), b - tx)')], None, 'TestR34CAttestV4FinalizeGasFlat', 'GASFLAT',
     'GT-B43: a per-challenger loop put back into Finalize'),
    ('Function Initialize() Uint64\n', '/*' + ' padding comment: a header put back into the source.' * 130 + ' */\nFunction Initialize() Uint64\n',
     'TestR34CAttestV3HeadroomPoC', 'HEADROOM', 'GT-B59: the comment header put back (no headroom)'),
    # audit round 1
    ('45 IF from < LOAD("minfrom") THEN GOTO 900\n', '', 'TestR34CAttestV4R1MinFrom', 'MINFROM',
     'AUD-ATT4-R1-01: the minfrom check of Claim dropped'),
    ('60 IF BLOCK_HEIGHT() <= LOAD(p + "h") + LOAD("window") + LOAD("commitw") + 11 * LOAD("revealw") THEN GOTO 900\n70 IF cclaim',
     '70 IF cclaim', 'TestR34CAttestV4R1ChallengerFor', 'FORGATE', 'AUD-ATT4-R1-02: the settle-for timeout dropped'),
    ('70 IF cclaim(i, LOAD(p + "x" + ITOA(n))) != 0', '70 IF cclaim(i, SIGNER()) != 0', 'TestR34CAttestV4R1ChallengerFor',
     'SETTLEFOR', 'AUD-ATT4-R1-02: settle-for settles the caller, not the challenger'),
    ('94 LET d = d + LOAD(p + "xf")\n', '', 'TestR34CAttestV4R1FirstChallengerFloor', 'DERO balance of chal',
     'AUD-ATT4-R1-03: the first-challenger reserve not paid'),
    ('403 LET fb = half / 2 / f\n', '403 LET fb = 0\n', 'TestR34CAttestV4R1FirstChallengerFloor', 'FLOOR',
     'AUD-ATT4-R1-03: the first-challenger reserve zeroed'),
    ('25 IF ASSETVALUE(SCID()) != 0 THEN GOTO 900\n30 IF DEROVALUE() == 0', '30 IF DEROVALUE() == 0', 'TestR34CAttestV4R1OwnMatRefused',
     'OWNMAT: Stake', 'AUD-ATT4-R1-04: the own-MAT refusal dropped from Stake'),
    ('27 IF ASSETVALUE(SCID()) != 0 THEN GOTO 900\n30 IF i >= LOAD("nc") THEN GOTO 900\n40 LET p = "c" + ITOA(i)\n50 LET b',
     '30 IF i >= LOAD("nc") THEN GOTO 900\n40 LET p = "c" + ITOA(i)\n50 LET b', 'TestR34CAttestV4R1OwnMatRefused', 'OWNMAT: Finalize',
     'AUD-ATT4-R1-04: the own-MAT refusal dropped from Finalize'),
    ('160 STORE(p + "x" + ITOA(n), SIGNER())\n', '160 LET n = n\n', 'TestR34CAttestV4R1ChallengerFor', 'SETTLEFOR',
     'AUD-ATT4-R1-05: the challenger list not stored (settle-for cannot find the challenger)'),
    # audit round 2
    ('150 IF BLOCK_HEIGHT() != LOAD(p + "h0") THEN GOTO 160', '150 IF n > 0 THEN GOTO 160', 'TestR34CAttestV4R2SameBlockFrontRun',
     'FRONTRUN', 'AUD-ATT4-R2-01: the reserve back to slot 0 only (n0 stays 1)'),
    ('90 IF LOAD(p + "xi" + who) >= LOAD(p + "n0") THEN GOTO 100', '90 IF LOAD(p + "xi" + who) != 0 THEN GOTO 100',
     'TestR34CAttestV4R2SameBlockFrontRun', 'FRONTRUN', 'AUD-ATT4-R2-01: cclaim pays the reserve share to slot 0 only'),
    ('37 IF h > BLOCK_HEIGHT() THEN GOTO 900\n', '', 'TestR34CAttestV4R2MinFromBounded', 'MINFROM2',
     'AUD-ATT4-R2-02: the SetMinFrom height bound dropped'),
    ('19 IF LOAD("minfrom") == 0 THEN GOTO 900\n', '', 'TestR34CAttestV4R2MinFromBounded', 'MINFROM2',
     'AUD-ATT4-R2-02: the Freeze minfrom guard dropped'),
    ('287 STORE(p + "tf", tx)\n', '286 STORE(p + "inc", LOAD(p + "cw"))\n287 STORE(p + "tf", tx)\n', 'TestR34CAttestV4R2NoDeadIncKey',
     'NOINC', 'AUD-ATT4-R2-04: the dead c<i>inc STORE put back'),
    # audit round 3 (r34d)
    ([('420 STORE("burned", LOAD("burned") + b - fb * f - each * n)\n422 STORE(p + "pot", (LOAD(p + "cw") - no) * LOAD("slash") / 100)\n',
       '420 STORE("burned", LOAD("burned") + half - fb * f - each * n)\n421 STORE(p + "pool", b - half)\n'
       '422 STORE(p + "pot", b - half + (LOAD(p + "cw") - no) * LOAD("slash") / 100)\n'),
      ('420 STORE("treasury", LOAD("treasury") + LOAD(p + "cuts") - LOAD(p + "paid"))\n',
       '420 STORE("treasury", LOAD("treasury") + LOAD(p + "pool") + LOAD(p + "cuts") - LOAD(p + "paid"))\n')], None,
     'TestR34DAttestV4R3SelfJuryBound', 'SELFJURY', 'AUD-ATT4-R3-01: the rejected loser part back in the jurors\' pot'),
    ([('320 STORE("burned", LOAD("burned") + lb - half)\n322 STORE(p + "pot", (LOAD(p + "cw") - yes) * LOAD("slash") / 100)\n',
       '320 STORE(p + "pool", lb - half)\n322 STORE(p + "pot", lb - half + (LOAD(p + "cw") - yes) * LOAD("slash") / 100)\n'),
      ('420 STORE("treasury", LOAD("treasury") + LOAD(p + "cuts") - LOAD(p + "paid"))\n',
       '420 STORE("treasury", LOAD("treasury") + LOAD(p + "pool") + LOAD(p + "cuts") - LOAD(p + "paid"))\n')], None,
     'TestR34CAttestV4Outcomes', 'upheld: burned', 'AUD-ATT4-R3-01: the upheld loser part back in the jurors\' pot'),
    ('420 STORE("burned", LOAD("burned") + b - fb * f - each * n)\n',
     '420 STORE("burned", LOAD("burned") + b - half)\n421 STORE("treasury", LOAD("treasury") + half - fb * f - each * n)\n',
     'TestR34CAttestV4UncappedChallengers', 'SELFJURY: burned', 'AUD-ATT4-R3-01: the split rounding back to the treasury'),
    ('210 STORE(p + "rc", LOAD("nc"))\n230 IF mk(', '210 STORE(p + "rc", LOAD("nc"))\n220 STORE(p + "rz", 1)\n230 IF mk(',
     'TestR34DAttestV4R3NoDeadRzKey', 'NORZ', 'AUD-ATT4-R3-02: the dead c<i>rz STORE put back'),
    ('75 IF BLOCK_HEIGHT() - upto > LOAD("maxage") THEN GOTO 900\n', '', 'TestR34DAttestV4R3Freshness', 'FRESH',
     'AUD-ATT4-R3-04: the Claim freshness check dropped'),
    ('65 IF BLOCK_HEIGHT() > LOAD(p + "h") + LOAD("window") + LOAD("commitw") + 11 * LOAD("revealw") THEN GOTO 900\n', '',
     'TestR34DAttestV4R3Freshness', 'FRESH', 'AUD-ATT4-R3-04: the ReClaim deadline dropped'),
    # audit round 4 (r34d)
    (R4_EXACT, R4_OLD, 'TestR34DAttestV4R4FallbackExact', 'PAYOUT', 'AUD-ATT4-R4-01: the 10^-6 payout fallback put back'),
    ('70 STORE("maxmb", 9)\n', '70 STORE("maxmb", 10)\n', 'TestR34DAttestV4R4MaxmbNormalSlots', 'MAXMB',
     'AUD-ATT4-R4-02: Initialize maxmb 10 (above the 9 normal miniblocks)'),
    ('|| maxmb > 9 THEN GOTO 900', '|| maxmb > 100 THEN GOTO 900', 'TestR34DAttestV4R4MaxmbNormalSlots', 'MAXMB',
     'AUD-ATT4-R4-02: the SetParams maxmb bound back to 100'),
    # audit round 5 (r34d closure round 2)
    (' || DEROVALUE() > LOAD("maxcb") THEN GOTO 900', ' THEN GOTO 900', 'TestR34DAttestV4R5ChallengeCapitalBounded', 'CAPITAL',
     'AUD-ATT4-R5-01: the Claim maxcb cap dropped'),
    ('152 STORE("maxcb", 3000000)\n', '152 STORE("maxcb", 900000000)\n', 'TestR34DAttestV4R5ChallengeCapitalBounded', 'CAPITAL',
     'AUD-ATT4-R5-01: Initialize maxcb = 9000 bonds'),
    ('18 IF LOAD("bond") > LOAD("maxcb") THEN GOTO 900\n', '', 'TestR34DAttestV4R5ChallengeCapitalBounded', 'CAPITAL',
     'AUD-ATT4-R5-01: the Freeze bond <= maxcb check dropped'),
]

# tool mutants (in memory): (module, anchor, replacement, the KAT that must fail, why)
TMUT = [
    ('gtlib', '    return ms[:9] + ms[10:] if len(ms) >= 10 else ms', '    return ms', 'AV4', 'GT-B60: m1_slots counts the final slot'),
    ('gtlib', "    return hashlib.sha256(f'{sc}:{i}:{vote}:{salt}:{addr_str}'.encode()).hexdigest()",
     "    return hashlib.sha256(f'{i}:{vote}:{salt}:{addr_str}'.encode()).hexdigest()", 'AV2', 'GT-B44: commit_vote ignores scid'),
    ('gtlib', "ATTEST_SRC = {3: 'gt_attest.bas', 4: 'r34/gt_attest_v4.bas'}", "ATTEST_SRC = {3: 'gt_attest.bas', 4: 'gt_attest.bas'}",
     'AV3', 'the v4 flag installs the v3 file'),
    ('gt_external', '    stated = ver is not None and int(ver) >= 4', '    stated = False', 'AV4', 'GT-B60: v4 grandfathered like v3'),
    ('gt_watch', "    if (gx.iv(sv.get('ver')) or 0) < 4:\n        return []", "    if False:\n        return []", 'AV5',
     'GT-B43: pulls listed on v3 (v3 pays inside Finalize)'),
    ('gtlib', '        if u is not None and int(u) + 1 > top:\n            top = int(u) + 1',
     '        if u is not None and int(u) > top:\n            top = int(u)', 'AV7', 'AUD-ATT4-R1-01: attest_minfrom off by one'),
    ('gtlib', '    if int(minfrom) < need:', '    if False:', 'AV7', 'AUD-ATT4-R1-01: check_cutover not enforced'),
    ('gt_watch', '        if nx > nx_max:', '        if nx > 10 ** 9:', 'AV7', 'AUD-ATT4-R1-03: the many-challengers alert never fires'),
    ('gt_watch', "        if gx.iv(other_sv.get(q + 's')) == 3:\n            continue\n", '', 'AV7',
     'AUD-ATT4-R1-01: cross_attested matches a rejected claim'),
    ('gt_external', "((iv(sv.get(p + 'xf')) or 0) if r.get('slot') is not None and r['slot'] < n0 else 0)", '0', 'AV7',
     'AUD-ATT4-R1-03: gt_external ignores the first-challenger reserve'),
    # audit round 2
    ('gtlib', '    if mf > h:\n', '    if False:\n', 'AV8', 'AUD-ATT4-R2-02: minfrom_ok without the height bound'),
    ('gtlib', '    if mf < 1:\n', '    if False:\n', 'AV8', 'AUD-ATT4-R2-02: minfrom_ok accepts 0'),
    ('gt_watch', '        if n0 > 1:\n', '        if n0 > 10 ** 9:\n', 'AV8', 'AUD-ATT4-R2-01: the shared-first-block alert never fires'),
    ('gt_external', "if r.get('slot') is not None and r['slot'] < n0 else 0)", "if r.get('slot') == 0 else 0)", 'AV8',
     'AUD-ATT4-R2-01: gt_external pays xf to slot 0 only'),
    ('gt_cycle', 'for sv in olds] + [1])', 'for sv in olds] + [0])', 'AV8', 'AUD-ATT4-R2-02: gt_cycle defaults v4 minfrom to 0'),
    # audit round 3 (r34d)
    ('gt_playbook', "'ok': int(av.get('balance', 99)) - burned <= 10})", "'ok': int(av.get('balance', 99)) <= 10})", 'AV9',
     'AUD-ATT4-R3-01: gt_playbook v4 conservation ignores burned'),
    ('gt_call_plan', "            dep = U(v, 'minstake') + 1\n", "            dep = U(v, 'minstake')\n", 'AV9',
     "AUD-ATT4-R3-01: gt_call_plan resolves 'minstake+1' as minstake"),
    ('call_plan', "            ('RevealVote', {'who': 'm3', 'args': {'i': 'claim', 'vote': '1'",
     "            ('RevealVote', {'who': 'm3,m4', 'args': {'i': 'claim', 'vote': '1'", 'AV9',
     'AUD-ATT4-R3-01: the v4 scenario reveals m4 again (treasury 0, WithdrawTreasury unreachable)'),
    # audit round 5 (r34d closure round 2)
    ('gtlib', "    return max(0, min(k, int(sv['maxcb']) // int(bond)))", "    return k", 'AV11',
     'AUD-ATT4-R5-01: claim_k_cap does not cut'),
    ('gtlib', "    if not isinstance(sv, dict) or sv.get('maxcb') in (None, '') or int(bond or 0) <= 0:",
     "    if True:", 'AV11', 'AUD-ATT4-R5-01: claim_k_cap ignores maxcb in storage'),
    ('gt_watch', "        if need > free:\n", "        if False:\n", 'AV11', 'AUD-ATT4-R5-01: capital_alerts never fires'),
    ('gt_watch', "        need += int(r.get('cb') or 0)\n", "        need = int(r.get('cb') or 0)\n", 'AV11',
     'AUD-ATT4-R5-01: capital_alerts not cumulative'),
    ('gt_watch', "'cross-deployment', 'challenge-capital'):", "'cross-deployment'):", 'AV11',
     "AUD-ATT4-R5-01: gt_watch check() refuses 'challenge-capital'"),
]


def main(argv):
    go = '--no-go' not in argv
    M = mods()
    res = kats(M, go)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {d}")
    if not all(ok for _, ok, _ in res):
        print('r34c gt_attest v4 KATs: a KAT failed · mutations not run')
        return 3
    caught = total = 0
    srcs = {n: (ROOT / p).read_text() for n, p in (('gtlib', 'playbooks/gtlib.py'), ('gt_external', 'harness/gametheory/gt_external.py'),
                                                   ('gt_watch', 'playbooks/gt_watch.py'), ('gt_cycle', 'playbooks/gt_cycle.py'),
                                                   ('gt_playbook', 'playbooks/gt_playbook.py'), ('call_plan', 'harness/gametheory/call_plan.py'),
                                                   ('gt_call_plan', 'playbooks/gt_call_plan.py'))}
    for mod, a, b, owner, why in TMUT:
        total += 1
        if srcs[mod].count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            mm = mods({mod: srcs[mod].replace(a, b)})
            if mod == 'gt_playbook':                 # AV9 reads the playbook source text: hand it the mutant
                mm['_pbk'] = srcs[mod].replace(a, b)
            r = kats(mm, go=False)
        except Exception as e:  # noqa: BLE001 — a crash is INVALID, never caught
            print(f'  INVALID  {why} ({type(e).__name__})')
            continue
        dead = any(k == owner and not ok for k, ok, _ in r)
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}  [{owner}]")
    if go:
        v4 = V4.read_text()
        with tempfile.TemporaryDirectory(prefix='gtattest4-mut-') as d:
            for a, b, test, msg, why in CMUT:
                total += 1
                pairs = a if isinstance(a, list) else [(a, b)]
                if any(v4.count(x) != 1 for x, _ in pairs):
                    print(f'  MUTANT ANCHOR LOST: {why}')
                    continue
                t = v4
                for x, y in pairs:
                    t = t.replace(x, y)
                f = Path(d) / 'mut.bas'
                f.write_text(t)
                rc, txt = go_run(f'^{test}$', f)
                failed = rc != 0 and f'--- FAIL: {test}' in txt
                crash = 'panic:' in txt and 'ConsumeStorageGas' not in txt
                dead = failed and msg in txt and not crash
                caught += dead
                tag = 'caught  ' if dead else ('INVALID ' if crash or (failed and msg not in txt) else 'SURVIVED')
                print(f'  {tag} {why}  [{test}: {msg}]')
    good = caught == total
    print(f"r34c gt_attest v4 KATs: {len(res)}/{len(res)} ok · planted defects caught {caught}/{total}")
    return 0 if good else 4


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
