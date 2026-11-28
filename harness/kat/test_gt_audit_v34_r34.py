#!/usr/bin/env python3
"""R34 closure KATs (child rft GT-B41, GT-B50, GT-B59, GT-B80, GT-B83): gt_audit v3.4, statically over its source, the
tooling that builds or reads its calls, and its DVM pre-flight record. Pure: no node, no wallet, nothing sent. Sources:
gametheory/contracts/r34/gt_audit_v34.bas (+ sidecar gt_audit_v34.md), the live v3.3 gametheory/contracts/gt_audit.bas,
gametheory/contracts/gt_pool.bas (the proof it ports), playbooks/gtlib.py, playbooks/gt_cycle.py,
harness/gametheory/{sizing,econsim,audit_verify,auditor_identity}.py, dvm/r34_install_cap_test.go and the record
harness/runtime/gt_audit_v34_sim_preflight_20261120.json (dvm/r34_gt_audit_v34_test.go TestR34V34SimPreflight).

  A1 unchanged paths: every v3.3 function except Initialize, Post, Enter, SetParams is byte-identical in v3.4; v3.4 adds exactly
     SetWork, SetMcount, wget, wcred, Anchor, isfinal, hexh, hx2, wproc, Work, WorkParent; no /* */ comment in v3.4; the
     live v3.3 source is byte-identical to the 2ca8e2a9 base (on-chain code = repo file)
  A2 the entry fee: Post's statements evaluated over a grid give gs = floor(b/maxn) and e_r = gs + efee, and every helper
     (gtlib.audit_efee_r, sizing.audit_efee_r, econsim.m4_efee_r at ver 34) agrees, while ver 33 keeps max(efee, ceil);
     audit_verify.bounty_floor(ver=34) is the least b with b//nr - b//maxn - efee - fees >= 0
  A3 the PoW gate: Post snapshots p+pw from the global pw; Enter reads p+pw (never the global), skips the gate only at
     0 and refuses when wcred(p+start) < p+pw, before any STORE; q+wc stored; SetWork is owner-only, takes no DERO,
     bounds pw and does not depend on frozen; Initialize stores pw 0 (off by default)
  A4 the proof is gt_pool's: isfinal and hexh byte-identical to gt_pool.bas; wproc keeps every pproc layout check
     (maxtx, SHA3 id, length, varint, mcount, one tip, the height field, final skipped); Work / WorkParent mirror
     ProveBlock / ProveParent; gtlib.audit_v34_credits on synthetic blocks counts exactly the non-final non-zero tags
     and refuses another height, a wrong count and a wrong tx count
  A5 auditor_identity: v3.3 storage gives no audit-work weight; v3.4 credits of the start epoch and the one before
     count with lock factor 1, older ones do not; a non-member auditor gets source audit-work
  A6 gt_cycle: --audit-version maps through gtlib.AUDIT_SRC to an existing source; --audit-pw without 3.4 and an
     out-of-bound pw are refused before anything runs (main returns 2 on a mainnet argv without --mainnet-confirm);
     gtlib.audit_v34_gate reproduces wcred (e and e-1 only; pw 0 always admits)
  A7 the pre-flight record: install storage gas <= 15,000; every round's efee = gs + efee and gs = bounty // maxn;
     audit_verify.read_round / classify over the record's storage give the expected verdict with the contract
     consistent; burned = sum(n x e_r) + forf + rem (paths 1/2) and equals the SC balance; every admitted entrant's
     wc >= the round's pw and every refused one's credits < pw; no 64-hex digest, 66-hex key or address in the record
  A8 sidecar and cap: the md states the slot price, the trade-off, R3 and R4 as DECIDED limits, no carry / counts are
     keys, the lock factor decision, and the record's install storage gas; dvm/r34_install_cap_test.go targets
     r34/gt_audit_v34.bas at <= 15,000
  A9 registration: every Test function of dvm/r34_gt_audit_v34_test.go is in harness/pipeline/fix_build_verify.py
     NEW_TESTS and this KAT is listed in harness/areas.json (code_paths and kat_files)
  A11 audit round 1 (AUD1-01..09, dvm/r34_gt_audit_v34_aud1_test.go): SetWork bound pwin * (mcount - 1) and SetMcount
     refused while pw != 0 (AUD1-01); wproc refuses a miniblock version nibble != 1 before isfinal, and with the nibble
     at 1 the isfinal list equals the bytes with bit 0x20 (AUD1-07); Transfer / Accept byte-identical to gt_beacon.bas
     (AUD1-08); gtlib.audit_answer_v34 matches the Go vector, separates SCIDs and rounds and refuses a missing SCID,
     gt_cycle.audit_binder / audit_round / verify_round and audit_verify.bind_truth / verify bind v3.4 answers and
     leave v3.3 alone (AUD1-04); gtlib.audit_v34_credits refuses a version-2 miniblock; gtlib.audit_pw_max and
     Cycle.audit_setup_v34 enforce the stored bound; the sidecar states every finding with its status and test, and
     every Test of the aud1 file is in NEW_TESTS
  A10 the playbook on a fake cycle (no node, no wallet): Cycle.audit_setup_v34 refuses a run whose installed version
     differs from --audit-version and sends SetWork only when the stored pw differs; Cycle.audit_work sends Anchor, Work
     at the anchor's own height, then WorkParent back `depth` blocks, stops at a block already proven, and raises when
     the stored credits differ from gtlib.audit_v34_credits (a contract that credits more or less is caught)

  A12 audit round 2 (AUD2-01..05, dvm/r34_gt_audit_v34_aud2_test.go): Enter refuses every key in ow<key> and never
     reads the current owner; Initialize and Accept record ow / o<k> / no, Post records p+own, Accept refuses while the
     newest round's windows are open (before its STORE) (AUD2-01); Enter binds t<tag> to the first gated key and refuses
     another, wcred takes the tag (AUD2-02); SetParams refuses windows below 10 (AUD2-05); auditor_identity counts a
     former owner, a pending owner and each round's sponsor as ours, reads a v3.4 without owner history as
     UNVERIFIABLE, gives a shared-tag audit-work row weight 0 and its check refuses an UNVERIFIABLE round shown as
     independently audited (AUD2-04, AUD2-02); gt_cycle.audit_windows_ok and audit_work_reach / main bound windows and
     --audit-pw (AUD2-05, AUD2-03); the sidecar table states every AUD2 row; every Test of the aud2 file is in NEW_TESTS
  A13 audit round 3 (AUD3-01..05, dvm/r34_gt_audit_v34_aud3_test.go): SetParams 35-36 bound each window to 100,000 and
     the bond lock commitw + 2 * revealw to 100,000 before any STORE, and gt_cycle.AUDIT_MAX_LOCK equals it; setup
     refuses such a SetParams and audit_windows_ok refuses to Enter it (AUD3-05); Accept 41 skips the history append for
     a key already in ow<key> (AUD3-02); gt_cycle.audit_value_refused keeps DERO off every gt_audit entrypoint but Post /
     Enter and Cycle.call raises on it before anything is built (AUD3-04); audit_revealed_triples / the audit round's
     v33 check precede Post (AUD3-01); the sidecar states the measured gas figures (AUD3-03), the CALLER VALUE and
     MAXIMUM BOND LOCK sections and every AUD3 row; TestR34V34GasBudget checks the sidecar; every aud3 Test is in NEW_TESTS
  A14 independent audit R4D-01..05 (dvm/r34_gt_audit_v34_aud4_test.go): the three raw-digest storage dumps the Go tests
     produce and check (auditor-only answer, in-flight round, reverted late reveal) are each refused by
     gtlib.audit_revealed_triples (every POSTED triple); gt_cycle.v33_revealed on mainnet reads every mainnet run with an
     audit SCID without --audit-v33-run, skips a ver >= 34 deployment, and refuses when any RAW_DIGEST_AUDITS_MAINNET
     prefix was not read; the sidecar states the R4D rows and the dated, non-exhaustive snapshot of all 13 posted
     triples of the three deployments; every aud4 Test is in NEW_TESTS and checks the dump fixture
  A15 independent audit R2D-01..03 (dvm/r34_gt_audit_v34_aud5_test.go): the sidecar's Work storage figures are
     self-consistent (headroom = 20,000 - storage, the AUD1-05 percentages = storage / 200), carry the fresh-state worst
     case and none of the audited stale figures, and the Go test checks them against its measurement (R2D-01); the
     SIZING pw text states the window as read at the Enter (R2D-02) and the proof bullet the dropped pproc 150 grace
     (R2D-03), with the old sentences gone; the bounds hold in the source (Enter 70 closes at start + commitw, wcred
     reads e and e - 1 only, wproc has no grace); the R2D rows; every aud5 Test is in NEW_TESTS
  A16 independent audit R3D-01..02 (dvm/r34_gt_audit_v34_aud6_test.go): the sidecar states the junk-dissent pool shrink
     ceil(b / nr) and burn floor(b / nr) + (b mod nr) with the measured b 100,001 figures (R3D-01, restated by E2-01)
     and the pw 3,600 reach as 400 proven blocks inside epochs e - 1 and e (R3D-02), the old sentences gone; Settle
     174 / 320 and wcred 50 / 70 are the lines the statements describe; TestR34V34DisputeSpoofBounded runs b 100,000 ..
     100,003 and checks floor + mod; the Go tests call r3dSidecar; the R3D rows; every aud6 Test is in NEW_TESTS
  A17 independent audit R5D-01 (dvm/r34_gt_audit_v34_aud7_test.go): the gt_cycle.py --audit-work-depth help states
     the first WorkParent, the 9-tag Work and the ntx-280 worst storage equal to the sidecar's figures (which the Go
     tests re-measure), the stale ~1,435-1,451 gone; the R5D row; the Go test calls r5dCycleHelp; every aud7 Test is in
     NEW_TESTS
  A18 independent audit E2-01..02 (dvm/r34_gt_audit_v34_aud8_test.go): the sidecar states the junk-dissent burn as
     floor(b / nr) + (b mod nr) and the pool shrink as ceil(b / nr) with b 100,002 / 100,003 (E2-01; the identity holds
     for every b and nr 2..33 by Settle 174 / 176 / 320 arithmetic), and the maxtx chain cut with the keeper REQUIRED
     when pw > 0 (E2-02, ACCEPTED), the false sentences gone; wproc 30 / 170, Anchor 20, Work 30, WorkParent 20 are the
     lines the cut statement describes; Cycle.audit_work on a fake cycle stops the chain at a 281-tx block without
     building a tx for it (audit_work_cut event), audit_work_cut_ok(280) / (281) and the Enter-path audit_gate_cut
     warning; the aud6 test runs b 100,002 / 100,003; the E2 rows; both aud8 Tests call e2Sidecar and are in NEW_TESTS

Each KAT has planted defects (MUTATIONS) that must be caught by an assertion; a crash does not count.
  python3 -I harness/kat/test_gt_audit_v34_r34.py      exit 0 PASS · 3 a KAT failed · 4 a mutation survived
"""
import contextlib, hashlib, importlib.util, io, json, re, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BASE = '2ca8e2a9'
PATHS = {'v34': 'gametheory/contracts/r34/gt_audit_v34.bas', 'v33': 'gametheory/contracts/gt_audit.bas',
         'md': 'gametheory/contracts/r34/gt_audit_v34.md', 'pool': 'gametheory/contracts/gt_pool.bas',
         'gtlib': 'playbooks/gtlib.py', 'cycle': 'playbooks/gt_cycle.py', 'sizing': 'harness/gametheory/sizing.py',
         'econsim': 'harness/gametheory/econsim.py', 'av': 'harness/gametheory/audit_verify.py',
         'ai': 'harness/gametheory/auditor_identity.py', 'cap': 'dvm/r34_install_cap_test.go',
         'rec': 'harness/runtime/gt_audit_v34_sim_preflight_20261120.json', 'gotest': 'dvm/r34_gt_audit_v34_test.go',
         'fbv': 'harness/pipeline/fix_build_verify.py', 'areas': 'harness/areas.json',
         'beacon': 'gametheory/contracts/gt_beacon.bas', 'aud1': 'dvm/r34_gt_audit_v34_aud1_test.go',
         'aud2': 'dvm/r34_gt_audit_v34_aud2_test.go', 'aud3': 'dvm/r34_gt_audit_v34_aud3_test.go',
         'aud4': 'dvm/r34_gt_audit_v34_aud4_test.go', 'aud5': 'dvm/r34_gt_audit_v34_aud5_test.go', 'aud6': 'dvm/r34_gt_audit_v34_aud6_test.go', 'aud7': 'dvm/r34_gt_audit_v34_aud7_test.go', 'aud8': 'dvm/r34_gt_audit_v34_aud8_test.go',
         'mech': 'gametheory/mechanisms.json', 'dumps': 'harness/runtime/r34d_audit_raw_digest_dumps.json'}
HEX64 = re.compile(r'(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])')
KEY66 = re.compile(r'(?<![0-9a-f])[0-9a-f]{66}(?![0-9a-f])')
ADDR = re.compile(r'\bde[rt]o1[02-9ac-hj-np-z]{20,}')
FUNC = re.compile(r'(?ms)^Function (\w+)\(.*?^End Function\n')


def path(over, key):
    return Path(over.get(key) or ROOT / PATHS[key])


def text(over, key):
    return path(over, key).read_text()


def load(over, key, name):
    for d in ('playbooks', 'harness/gametheory', 'harness/kit'):
        if str(ROOT / d) not in sys.path:
            sys.path.insert(0, str(ROOT / d))
    spec = importlib.util.spec_from_file_location(name, path(over, key))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def funcs(src):
    return {m.group(1): m.group(0) for m in FUNC.finditer(src)}


def lines(fn):
    """{BASIC line number: statement} of one function's text."""
    out = {}
    for ln in fn.splitlines():
        m = re.match(r'^(\d+) (.*)$', ln)
        if m:
            out[int(m.group(1))] = m.group(2)
    return out


# ───────────────────────────── A1 ─────────────────────────────
CHANGED = {'Initialize', 'Post', 'Enter', 'SetParams'}   # audit round 2 AUD2-05: SetParams window minimums
ADDED = {'SetWork', 'SetMcount', 'wget', 'wcred', 'Anchor', 'isfinal', 'hexh', 'hx2', 'wproc', 'Work', 'WorkParent',
         'Transfer', 'Accept'}   # audit round 1 AUD1-08: gt_beacon's owner transfer


def a1(over):
    v33, v34 = text(over, 'v33'), text(over, 'v34')
    f3, f4 = funcs(v33), funcs(v34)
    bad = []
    if len(f3) != 12:
        bad.append(f'v3.3 has {len(f3)} functions')
    for k, body in f3.items():
        if k in CHANGED:
            if f4.get(k) == body:
                bad.append(f'{k} listed as changed but identical')
        elif f4.get(k) != body:
            bad.append(f'{k} differs from v3.3')
    extra = set(f4) - set(f3)
    if extra != ADDED:
        bad.append(f'added functions {sorted(extra)} != {sorted(ADDED)}')
    if '/*' in v34 or '*/' in v34:
        bad.append('v3.4 carries a /* */ comment (GT-B80)')
    if sum(1 for ln in v34.splitlines() if ln.startswith('//')) != 1:
        bad.append('v3.4 must carry exactly one // pointer line')
    r = subprocess.run(['git', '-C', str(ROOT), 'show', f'{BASE}:{PATHS["v33"]}'], capture_output=True, timeout=300)
    if r.returncode != 0 or r.stdout.decode() != v33:
        bad.append('the live v3.3 source differs from the 2ca8e2a9 base (on-chain code = repo file)')
    return not bad, bad or f'{len(f3) - len(CHANGED)} functions identical, {len(CHANGED)} changed, {len(ADDED)} added; v3.3 = base; no /* */'


# ───────────────────────────── A2 ─────────────────────────────
def eval_post(post, b, maxn, efee):
    """the Post statements that set p+efee and p+gs, evaluated for one (b, maxn, efee). Raises on an unknown form."""
    env = {'DEROVALUE()': b, 'LOAD("maxn")': maxn, 'LOAD("efee")': efee}
    L = lines(post)
    var, out = {}, {}

    def ev(expr):
        e = expr
        for k, v in env.items():
            e = e.replace(k, str(v))
        for k, v in var.items():
            e = re.sub(rf'\b{k}\b', str(v), e)
        if not re.fullmatch(r'[0-9+\-*/() ]+', e):
            raise ValueError(f'cannot evaluate {expr!r}')
        return eval(e.replace('/', '//'), {'__builtins__': {}})  # noqa: S307 — digits and operators only
    for n in sorted(L):
        s = L[n]
        m = re.fullmatch(r'LET (\w+) = (.*)', s)
        if m and m.group(1) in ('a', 'p'):          # the round number and its key prefix: not part of the fee
            continue
        if m:
            var[m.group(1)] = ev(m.group(2))
            continue
        m = re.fullmatch(r'STORE\(p \+ "(efee|gs)", (.*)\)', s)
        if m:
            out[m.group(1)] = ev(m.group(2))
            continue
        m = re.fullmatch(r'IF (.*) THEN GOTO (\d+)', s)
        if m and ('LOAD("efee")' in m.group(1) or re.search(r'\be\b', m.group(1))):
            raise ValueError(f'a conditional on the fee at line {n}: not the v3.4 form')
    return out


def a2(over):
    bad = []
    post = funcs(text(over, 'v34'))['Post']
    G = load(over, 'gtlib', 'gtlib_a2')
    S = load(over, 'sizing', 'sizing_a2')
    E = load(over, 'econsim', 'econsim_a2')
    AV = load(over, 'av', 'audit_verify_a2')
    for b in (1, 5, 15000, 16000, 100000, 100001, 100015, 10 ** 12):
        for maxn in (1, 7, 8, 16, 32):
            for efee in (1, 100, 1000):
                try:
                    got = eval_post(post, b, maxn, efee)
                except ValueError as ex:
                    return False, [str(ex)]
                gs, er = b // maxn, b // maxn + efee
                if got != {'efee': er, 'gs': gs}:
                    bad.append(f'Post b {b} maxn {maxn} efee {efee}: {got}, want efee {er} gs {gs}')
                old = max(efee, (b + maxn - 1) // maxn)
                for nm, f in (('gtlib', G.audit_efee_r), ('sizing', S.audit_efee_r), ('econsim', E.m4_efee_r)):
                    if f(b, maxn, efee, 34) != er or f(b, maxn, efee) != old or f(b, maxn, efee, 33) != old:
                        bad.append(f'{nm} efee_r({b},{maxn},{efee}) disagrees (v3.4 {er}, v3.3 {old})')
                if bad:
                    return False, bad[:4]
    fees = {'Enter': 300, 'Reveal': 300, 'Withdraw': 300}
    for nr, maxn, efee in ((2, 8, 1), (3, 8, 100), (4, 16, 1000)):
        fl = AV.bounty_floor(nr, maxn, efee, fees, ver=34)
        net = lambda x: x // nr - x // maxn - efee - 900  # noqa: E731
        if fl is None or net(fl) < 0 or net(fl - 1) >= 0:
            bad.append(f'bounty_floor v3.4 nr {nr} maxn {maxn}: {fl}')
        fl3 = AV.bounty_floor(nr, maxn, efee, fees)
        if fl3 is None or fl3 // nr - max(efee, (fl3 + maxn - 1) // maxn) - 900 < 0:
            bad.append(f'bounty_floor v3.3 changed: {fl3}')
    if S.audit_bounty_floor(3, 300, 8, 100, 34) == S.audit_bounty_floor(3, 300, 8, 100):
        bad.append('sizing.audit_bounty_floor ignores ver')
    return not bad, bad or 'Post evaluated over 120 cases: e_r = floor(b/maxn) + efee; gtlib / sizing / econsim / audit_verify agree; v3.3 kept'


# ───────────────────────────── A3 ─────────────────────────────
def a3(over):
    f = funcs(text(over, 'v34'))
    bad = []
    P, E, W, I = lines(f['Post']), lines(f['Enter']), lines(f['SetWork']), lines(f['Initialize'])
    if 'STORE(p + "pw", LOAD("pw"))' not in P.values():
        bad.append('Post does not snapshot p+pw')
    if 'STORE("pw", 0)' not in I.values():
        bad.append('Initialize does not set pw 0 (off by default)')
    g0 = [n for n, s in E.items() if s == 'IF LOAD(p + "pw") == 0 THEN GOTO 140']
    g1 = [n for n, s in E.items() if s == 'LET c = wcred(LOAD(p + "start"), f)']
    g2 = [n for n, s in E.items() if s == 'IF c < LOAD(p + "pw") THEN GOTO 900']
    st = [n for n, s in E.items() if s.startswith('STORE(')]
    if E.get(127) != 'LET f = HEX(SUBSTR(SHA3256(SIGNER()), 0, 8))' or E.get(140, '').split(' =')[0] != 'LET q':
        bad.append('Enter: the tag is not computed at 127 or the gated block does not skip to 140')
    if not (g0 and g1 and g2 and st and g0[0] < g1[0] < g2[0] < min(st)):
        bad.append('the Enter gate is missing, reordered or after a STORE')
    if any('LOAD("pw")' in s for s in E.values()):
        bad.append('Enter reads the global pw (a round gate must not move after Post)')
    if 'STORE(q + "wc", c)' not in E.values():
        bad.append('Enter does not store q+wc')
    ws = list(W.values())
    if 'IF LOAD("owner") != SIGNER() THEN GOTO 900' not in ws or 'IF DEROVALUE() != 0 THEN GOTO 900' not in ws \
            or 'IF pw > LOAD("pwin") * (LOAD("mcount") - 1) THEN GOTO 900' not in ws or 'STORE("pw", pw)' not in ws:
        bad.append('SetWork guards (owner, no DERO, bound) or its store missing')
    if any('frozen' in s for s in ws):
        bad.append('SetWork depends on frozen (it must be usable after Freeze)')
    wc = lines(f['wcred'])
    if not f['wcred'].startswith('Function wcred(h Uint64, f String) Uint64') or 'LET c = c + wget(e - 1, f)' not in wc.values():
        bad.append('wcred is not the gt_pool tag over the epoch and the one before')
    return not bad, bad or 'p+pw snapshot, gate before any STORE, q+wc, SetWork owner/no-DERO/bounded, off by default'


# ───────────────────────────── A4 ─────────────────────────────
def synth_block(h, mbs, ntx=1, m=10):
    """bytes ending like a DERO block: ... 0x01 tip(32) m miniblocks(48 each) varint(ntx) txs(32 each)."""
    out = bytearray(b'\x01' * 40) + b'\x01' + bytes(32) + bytes([m])
    for final, tag, hh in mbs:
        x = bytearray(48)
        x[0] = 0x21 if final else 0x01
        x[3:8] = int(hh).to_bytes(5, 'big')
        x[32:40] = bytes.fromhex(tag)
        out += x
    out += bytes([ntx]) if ntx <= 127 else bytes([128 + ntx % 128, ntx // 128])
    out += bytes(32 * ntx)
    return out.hex()


def a4(over):
    bad = []
    f4, fp = funcs(text(over, 'v34')), funcs(text(over, 'pool'))
    for k in ('isfinal', 'hexh'):
        if f4.get(k) != fp.get(k):
            bad.append(f'{k} differs from gt_pool.bas')
    W, Pp = lines(f4['wproc']), lines(fp['pproc'])
    for n in (30, 40, 50, 60, 70, 90, 100, 103, 105, 110, 130, 160, 170, 185, 220, 225, 230, 240):
        if W.get(n) != Pp.get(n):
            bad.append(f'wproc line {n} differs from pproc ({W.get(n)!r})')
    for n, want in ((102, 'IF HEX(SUBSTR(b, p, 1)) != hx2(ntx) THEN GOTO 900'), (104, 'IF HEX(SUBSTR(b, p, 1)) != hx2(ntx / 128) THEN GOTO 900'),
                    (106, 'IF HEX(SUBSTR(b, p, 1)) != hx2(128 + ntx % 128) THEN GOTO 900'), (120, 'IF HEX(SUBSTR(b, q, 1)) != hx2(m) THEN GOTO 900'),
                    (140, 'LET e = h / LOAD("pwin")'), (255, 'IF f == "0000000000000000" THEN GOTO 270')):
        if W.get(n) != want:
            bad.append(f'wproc line {n}: {W.get(n)!r}')
    for mine, theirs in (('Work', 'ProveBlock'), ('WorkParent', 'ProveParent')):
        if f4[mine].replace(f'Function {mine}(', 'Function X(').replace('wproc(', 'pproc(') != \
                fp[theirs].replace(f'Function {theirs}(', 'Function X('):
            bad.append(f'{mine} does not mirror gt_pool {theirs}')
    G = load(over, 'gtlib', 'gtlib_a4')
    A, B, Z = 'a1' * 8, 'b2' * 8, '0' * 16
    mbs = [(False, A, 151)] * 5 + [(False, B, 151)] * 3 + [(False, Z, 151), (True, A, 151)]
    try:
        got = G.audit_v34_credits(synth_block(151, mbs), 1, 151)
    except ValueError as ex:
        return False, bad + [f'a valid synthetic block refused: {ex}']
    if got != {A: 5, B: 3}:
        bad.append(f'audit_v34_credits {got}, want A 5 B 3 (final and zero tag skipped)')
    if G.audit_v34_credits(synth_block(151, mbs, ntx=200), 200, 151) != {A: 5, B: 3}:
        bad.append('the 2-byte varint path differs')
    for why, args in (('another height', (synth_block(151, mbs), 1, 152)), ('wrong tx count', (synth_block(151, mbs), 2, 151)),
                      ('wrong miniblock count', (synth_block(151, mbs), 1, 151, 9)),
                      ('a miniblock of another height', (synth_block(151, mbs[:-1] + [(True, A, 150)]), 1, 151))):
        try:
            G.audit_v34_credits(*args)
            bad.append(f'audit_v34_credits accepted {why}')
        except ValueError:
            pass
    return not bad, bad or 'isfinal / hexh = gt_pool; wproc keeps every pproc check; Work/WorkParent mirror Prove*; the parse counts 5 + 3'


# ───────────────────────────── A5 ─────────────────────────────
def a5(over):
    bad = []
    AI = load(over, 'ai', 'auditor_identity_a5')
    tag = 'c3' * 8
    v33 = {'owner': '02' + '11' * 32, 'w2_' + tag: 9}
    if AI.audit_work_weight(v33, tag, 900) is not None:
        bad.append('v3.3 storage gave audit-work weight')
    v34 = {'ver': 34, 'pwin': 400, f'w2_{tag}': 3, f'w1_{tag}': 2, f'w0_{tag}': 50}
    w = AI.audit_work_weight(v34, tag, 900)
    if not w or w['credits'] != 5 or w['lock_factor'] != 1.0 or w['weight'] != 5.0:
        bad.append(f'v3.4 weight {w}, want credits 5 (epochs 1, 2), lock factor 1')
    if AI.audit_work_weight(dict(v34, **{f'w2_{tag}': 0, f'w1_{tag}': 0}), tag, 900) is not None:
        bad.append('credits older than the window counted')
    key = '02' + 'ab' * 32
    t = AI.tag_of(key)
    av = {'ver': 34, 'pwin': 400, 'owner': '02' + '11' * 32, 'a0_n': 1, 'a0_0_who': key, 'a0_start': 900, f'w2_{t}': 4}
    doc = AI.identity(av, {}, [0], {})
    row = doc['rounds'][0]['auditors'][-1]
    if row['source'] != 'audit-work' or row['credits'] != 4 or row['weight'] != 4.0:
        bad.append(f"identity row {row['source']} {row['credits']} {row['weight']}")
    if AI.check(doc):
        bad.append(f'identity record fails its own check: {AI.check(doc)}')
    return not bad, bad or 'v3.3 none; v3.4 epochs e, e-1 at lock factor 1; a non-member gets source audit-work'


# ───────────────────────────── A6 ─────────────────────────────
def a6(over):
    bad = []
    G = load(over, 'gtlib', 'gtlib_a6')
    if G.AUDIT_SRC.get('3.3') != 'gt_audit.bas' or not (ROOT / 'gametheory/contracts' / G.AUDIT_SRC.get('3.4', 'x')).exists() \
            or G.AUDIT_SRC.get('3.4') != 'r34/gt_audit_v34.bas':
        bad.append(f'AUDIT_SRC {G.AUDIT_SRC}')
    src = text(over, 'cycle')
    if "CONTRACTS['audit'] = gtlib.AUDIT_SRC[a.audit_version]" not in src:
        bad.append('gt_cycle does not install the audit source by version')
    C = load(over, 'cycle', 'gt_cycle_a6')
    for argv, why in ((['--network', 'mainnet', '--audit-pw', '1'], '--audit-pw without 3.4'),
                      (['--network', 'mainnet', '--audit-version', '3.4', '--audit-pw', '1000001'], 'pw above the bound'),
                      (['--network', 'mainnet', '--audit-version', '3.4', '--audit-pw', '3601', '--audit-work-depth', '800'], 'pw above pwin * (mcount - 1)')):
        with contextlib.redirect_stdout(io.StringIO()):
            rc = C.main(argv)
        if rc != 2:
            bad.append(f'{why}: main returned {rc}, want 2 (refused before anything runs)')
    if C.CONTRACTS.get('audit') not in ('gt_audit.bas', 'r34/gt_audit_v34.bas'):
        bad.append('CONTRACTS audit is not a known source')
    tg = 'd4' * 8
    v = {'pwin': 400, 'a0_pw': 3, 'a0_start': 900, f'w2_{tg}': 1, f'w1_{tg}': 2, f'w0_{tg}': 99}
    if G.audit_v34_gate(v, 0, tg) != (3, 3, True) or G.audit_v34_gate(dict(v, **{f'w1_{tg}': 1}), 0, tg)[2]:
        bad.append('audit_v34_gate is not wcred over e and e-1')
    if not G.audit_v34_gate({'a0_pw': 0, 'a0_start': 0}, 0, tg)[2]:
        bad.append('pw 0 does not admit')
    if G.audit_version({}) != 33 or G.audit_version({'ver': 34}) != 34:
        bad.append('audit_version')
    return not bad, bad or 'version -> source; bad --audit-pw refused with exit 2; gate = wcred'


# ───────────────────────────── A7 ─────────────────────────────
def a7(over):
    bad = []
    raw = text(over, 'rec')
    rec = json.loads(raw)
    AV = load(over, 'av', 'audit_verify_a7')
    if rec.get('kind') != 'gt_audit_v34_sim_preflight' or not (0 < int(rec.get('install_storage_gas', 0)) <= 15000):
        bad.append(f"kind / install storage gas {rec.get('install_storage_gas')}")
    st = rec['storage']
    if int(st.get('ver', 0)) != 34:
        bad.append('storage ver is not 34')
    P = rec['params']
    truth = AV.sc_str(rec.get('truth_hex'))
    burned = 0
    for a in range(int(st['na'])):
        p = f'a{a}_'
        b, n = int(st[p + 'bounty']), int(st[p + 'n'])
        if int(st[p + 'gs']) != b // P['maxn'] or int(st[p + 'efee']) != b // P['maxn'] + P['efee']:
            bad.append(f'round {a}: efee {st[p + "efee"]} gs {st[p + "gs"]}')
        burned += n * int(st[p + 'efee']) + int(st[p + 'forf']) + (int(st[p + 'rem']) if int(st[p + 'mode']) != 0 else 0)
        verdict, facts = AV.classify(AV.read_round(st, a), truth)
        if verdict != rec['expect'].get(str(a)):
            bad.append(f'round {a}: verdict {verdict}, expected {rec["expect"].get(str(a))}')
        if verdict != 'UNVERIFIABLE' and not facts.get('contract_consistent'):
            bad.append(f'round {a}: contract counts inconsistent with the revealed answers')
    if burned != int(st['burned']) or int(rec['sc_balance']) != burned:
        bad.append(f"burned {st['burned']} / SC balance {rec['sc_balance']} != recomputed {burned}")
    cr = rec['credits_by_label']
    for r in rec['rounds']:
        pw = int(st.get(f"a{r['round']}_pw", 0))
        j = 0
        for en in r['plan']:
            if en['gate'] == 'in':
                if int(st.get(f"a{r['round']}_{j}_wc", 0)) < pw or en['wc'] < pw:
                    bad.append(f"round {r['round']} {en['label']}: admitted with wc below pw {pw}")
                j += 1
            elif cr.get(en['label'], 0) >= pw:
                bad.append(f"round {r['round']} {en['label']}: refused with credits >= pw")
    if HEX64.search(raw) or KEY66.search(raw) or ADDR.search(raw):
        bad.append('a 64-hex digest, 66-hex key or address in the record')
    return not bad, bad or f"{st['na']} rounds: fees, verdicts, burn identity {burned}, gate entries and privacy hold"


# ───────────────────────────── A8 ─────────────────────────────
def a8(over):
    bad = []
    md = text(over, 'md')
    rec = json.loads(text(over, 'rec'))
    for need in ('e_r = gs + efee', 'THE TRADE-OFF', 'R3 / RR2-02', 'R4 / RR2-03', 'STATED LIMITS (DECIDED',
                 'There is NO carry', 'counts of KEYS', 'LOCK FACTOR (DECIDED)', f"{int(rec['install_storage_gas']):,}"):
        if need not in md:
            bad.append(f'sidecar lacks {need!r}')
    cap = text(over, 'cap')
    m = re.search(r'"r34/gt_audit_v34\.bas":\s*(\d+)', cap)
    if not m or int(m.group(1)) > 15000:
        bad.append('no install target <= 15,000 for r34/gt_audit_v34.bas')
    if '"../gametheory/contracts/r34/*.bas"' not in cap:
        bad.append('the cap test does not install the r34 sources')
    return not bad, bad or 'sidecar states fee, trade-off, R3/R4 decided, no carry, keys counted, lock factor, gas; cap target 15,000'


# ───────────────────────────── A9 ─────────────────────────────
def a9(over):
    bad = []
    tests = re.findall(r'(?m)^func (Test\w+)\(t \*testing\.T\)', text(over, 'gotest'))
    fbv = text(over, 'fbv')
    for t in tests:
        if not re.search(rf'\b{t}\b', fbv):
            bad.append(f'{t} not in NEW_TESTS')
    areas = json.loads(text(over, 'areas'))
    me = 'harness/kat/test_gt_audit_v34_r34.py'
    hits = []

    def walk(o, pth):
        if isinstance(o, dict):
            for k, v in o.items():
                walk(v, pth + [k])
        elif isinstance(o, list):
            if me in o:
                hits.append(pth[-1])
            for v in o:
                walk(v, pth)
    walk(areas, [])
    if 'kat_files' not in hits or 'code_paths' not in hits:
        bad.append(f'areas.json lists the KAT under {hits}')
    return not bad and len(tests) >= 10, bad or f'{len(tests)} Go tests registered; KAT in {sorted(set(hits))}'


# ───────────────────────────── A10 ─────────────────────────────
class _FakeCycle:
    """the parts of gt_cycle.Cycle that audit_setup_v34 / audit_work touch, over an in-memory v3.4 storage."""
    def __init__(self, G, ver=34, pw0=0, want='3.4', pw=0, H=1000, lie=0, proven=()):
        from types import SimpleNamespace
        self.G, self.a = G, SimpleNamespace(audit_version=want, audit_pw=pw)
        self.names, self.calls, self.bh_of, self.H, self.lie = ['m1', 'm2', 'm3'], [], {}, H, lie
        self.st = {'ver': ver, 'pw': pw0, 'pwin': 400, 'mcount': 10}
        if ver < 34:
            self.st = {}
        for h in proven:
            self.st[f'pr{h}'] = 1
        self.blocks = {h: synth_block(h, [(False, 'a1' * 8, h)] * 4 + [(False, 'b2' * 8, h)] * 5 + [(True, 'a1' * 8, h)])
                       for h in range(H - 20, H + 1)}

    def vars(self, key):
        return dict(self.st), 0

    def ev(self, *a, **k):
        pass

    def daemon(self, m, p):
        return {'blob': self.blocks[p['height']], 'block_header': {'txcount': 1}}

    def call(self, n, key, entry, args=()):
        self.calls.append((entry, {x['name']: x['value'] for x in args}))
        txid = f'tx{len(self.calls)}'
        d = self.calls[-1][1]
        if entry == 'SetWork':
            self.st['pw'] = int(d['pw'])
        elif entry == 'Anchor':
            self.bh_of[txid] = self.H
            self.st[f'b{self.H}'] = 'id'
        elif entry in ('Work', 'WorkParent'):
            h = int(d['h'])
            self.st[f'pr{h}'] = 1
            for t, c in self.G.audit_v34_credits(d['hx'], int(d['ntx']), h).items():
                k = f'w{h // 400}_{t}'
                self.st[k] = int(self.st.get(k, 0)) + c + self.lie
        return txid


def a10(over):
    bad = []
    G = load(over, 'gtlib', 'gtlib_a10')
    C = load(over, 'cycle', 'gt_cycle_a10')
    C.gtlib = G
    for ver, want in ((33, '3.4'), (34, '3.3')):
        f = _FakeCycle(G, ver=ver, want=want)
        try:
            C.Cycle.audit_setup_v34(f)
            bad.append(f'a run holding ver {ver} accepted as --audit-version {want}')
        except RuntimeError:
            pass
    f = _FakeCycle(G, pw0=0, pw=3)
    C.Cycle.audit_setup_v34(f)
    if [e for e, _ in f.calls] != ['SetWork'] or f.st['pw'] != 3:
        bad.append(f'SetWork not sent once for pw 3: {f.calls}')
    f = _FakeCycle(G, pw0=3, pw=3)
    C.Cycle.audit_setup_v34(f)
    if f.calls:
        bad.append('SetWork re-sent with the stored pw already 3')
    f = _FakeCycle(G, H=1000)
    got = C.Cycle.audit_work(f, 4)
    seq = [(e, d.get('h')) for e, d in f.calls]
    if seq != [('Anchor', None), ('Work', 1000), ('WorkParent', 999), ('WorkParent', 998), ('WorkParent', 997), ('WorkParent', 996)]:
        bad.append(f'proof sequence {seq}')
    if got != {'a1' * 8: 20, 'b2' * 8: 25}:
        bad.append(f'credits added {got}')
    f = _FakeCycle(G, H=1000, proven=(998,))
    C.Cycle.audit_work(f, 8)
    if [d.get('h') for e, d in f.calls if e != 'Anchor'] != [1000, 999]:
        bad.append('audit_work does not stop at a proven block')
    f = _FakeCycle(G, H=1000, lie=1)
    try:
        C.Cycle.audit_work(f, 2)
        bad.append('stored credits that differ from the parse were accepted')
    except RuntimeError:
        pass
    return not bad, bad or 'version mismatch refused; SetWork only when needed; Anchor/Work/WorkParent order; stop at proven; credit drift caught'


# ───────────────────────────── A11 ─────────────────────────────
AUD1_VEC = ('5d242a65185c1e3a4513cadc67dd6b615fd02d573da26954bf932af591faee2f')   # = TestR34CAuditR1AnswerBoundToDeployment


def a11(over):
    bad = []
    f = funcs(text(over, 'v34'))
    W, M, P = lines(f['SetWork']), lines(f['SetMcount']), lines(f['wproc'])
    if W.get(30) != 'IF pw > LOAD("pwin") * (LOAD("mcount") - 1) THEN GOTO 900' or min(n for n, x in W.items() if x.startswith('STORE')) < 30:
        bad.append(f'SetWork bound {W.get(30)!r}')
    if M.get(45) != 'IF LOAD("pw") != 0 THEN GOTO 900' or min(n for n, x in M.items() if x.startswith('STORE')) < 45:
        bad.append('SetMcount not refused while pw != 0 (before its STORE)')
    if P.get(235) != 'IF SUBSTR(v, 1, 1) != "1" THEN GOTO 900' or not (P.get(230, '').startswith('LET v =') and 'isfinal' in P.get(240, '')):
        bad.append('wproc 235 version-nibble guard missing or not between the version read and isfinal')
    fin = set(re.findall(r'IF v == "([0-9a-f]{2})" THEN GOTO 100', f['isfinal']))
    want = {f'{b:02x}' for b in range(256) if b & 0x0f == 1 and b & 0x20}
    if fin != want:
        bad.append(f'isfinal {sorted(fin)} != version-1 bytes with bit 0x20 {sorted(want)}')
    fb = funcs(text(over, 'beacon'))
    if f.get('Transfer') != fb.get('Transfer') or not fb.get('Transfer'):
        bad.append('Transfer differs from gt_beacon.bas')
    acc = '\n'.join(x for x in (f.get('Accept') or '').split('\n') if not re.match(r'^(32|34|41|42|44|46) ', x))
    if acc != fb.get('Accept') or not fb.get('Accept'):
        bad.append('Accept is not gt_beacon.bas plus exactly the AUD2-01 lines 32, 34, 42, 44, 46 and the AUD3-02 line 41')
    G = load(over, 'gtlib', 'gtlib_a11')
    d, sc1, sc2 = hashlib.sha256(b'aud1-04-digest').hexdigest(), 'ab' * 32, 'cd' * 32
    try:
        if G.audit_answer_v34(d, sc1, 7) != AUD1_VEC:
            bad.append('audit_answer_v34 differs from the Go vector')
        if len({G.audit_answer_v34(d, sc1, 7), G.audit_answer_v34(d, sc2, 7), G.audit_answer_v34(d, sc1, 8), d}) != 4:
            bad.append('the binding does not separate deployments / rounds / the digest')
    except (AttributeError, ValueError) as ex:
        bad.append(f'audit_answer_v34: {type(ex).__name__}')
    for sc in (None, '', 'ab' * 31, 'AB' * 32):
        try:
            G.audit_answer_v34(d, sc, 0)
            if sc != 'AB' * 32:
                bad.append(f'audit_answer_v34 accepted SCID {sc!r}')
        except ValueError:
            pass
    if (G.audit_pw_max(), G.audit_pw_max(400, 5), G.audit_pw_max(400, 1)) != (3600, 1600, 0):
        bad.append('audit_pw_max is not pwin * (mcount - 1)')
    A = 'a1' * 8
    mbs = [(False, A, 151)] * 9 + [(True, A, 151)]
    blk = bytearray.fromhex(synth_block(151, mbs))
    q = len(blk) - 32 - 1 - 48 * 10 - 1
    blk[q + 1 + 48 * 2] = 0x02
    try:
        G.audit_v34_credits(blk.hex(), 1, 151)
        bad.append('audit_v34_credits accepted a version-2 miniblock')
    except ValueError:
        pass
    C = load(over, 'cycle', 'gt_cycle_a11')
    C.gtlib = G
    try:
        if C.audit_binder(33, None, 0)(d) != d or C.audit_binder(34, sc1, 7)(d) != AUD1_VEC:
            bad.append('audit_binder: v3.3 must be the digest, v3.4 the bound answer')
        try:
            C.audit_binder(34, None, 0)
            bad.append('audit_binder on v3.4 without the SCID')
        except ValueError:
            pass
    except AttributeError:
        bad.append('gt_cycle has no audit_binder')
    src = text(over, 'cycle')
    for need in ("bind = audit_binder(gtlib.audit_version(v0), self.run.state['scids'].get('audit'), ar)",
                 "ans_s = dict(ans_s, answer=bind(ans_s['answer']))", "a_n = planted if n in part else bind(got['answer'])",
                 "self.verify_round(v, ar, task, lo, hi, kw, AT, node_rpc, floor, bind)", "(bind or (lambda x: x))(got['answer'])"):
        if need not in src:
            bad.append(f'gt_cycle audit_round lacks {need[:48]!r}')
    for st, pw in (({'mcount': 10}, 3601), ({'mcount': 5}, 1601)):
        fc = _FakeCycle(G, pw=pw)
        fc.st.update(st)
        try:
            C.Cycle.audit_setup_v34(fc)
            bad.append(f'audit_setup_v34 accepted pw {pw} at mcount {st["mcount"]}')
        except RuntimeError:
            pass
    AV = load(over, 'av', 'audit_verify_a11')
    AV.truth_for = lambda r, rpc, floor, sc=None: (d, None)
    hx = lambda x: x.encode().hex()

    def store(ver, ans):
        v = {'a0_task': 1, 'a0_from': 1, 'a0_upto': 2, 'a0_st': 1, 'a0_mode': 1, 'a0_sa': hx(ans), 'a0_n': 1, 'a0_0_v': 1,
             'a0_0_ans': hx(ans), 'a0_nr': 1, 'a0_nw': 1, 'a0_nd': 0, 'a0_bounty': 10, 'a0_efee': 1}
        if ver:
            v['ver'] = ver
        return v
    b0 = G.audit_answer_v34(d, sc1, 0)
    for v, sc, want in ((store(34, b0), sc1, 'VERIFIED'), (store(34, b0), None, 'UNVERIFIABLE'), (store(34, d), sc1, 'COLLUDED-WRONG'),
                        (store(None, d), None, 'VERIFIED')):
        got = AV.verify(v, [0], None, scid=sc)['rounds'][0]['verdict']
        if got != want:
            bad.append(f'audit_verify ver {v.get("ver", 33)} scid {bool(sc)}: {got}, want {want}')
    md = text(over, 'md')
    for k, st in (('AUD1-01', 'FIXED'), ('AUD1-02', 'ACCEPTED'), ('AUD1-03', 'ACCEPTED'), ('AUD1-04', 'FIXED'), ('AUD1-05', 'ACCEPTED'),
                  ('AUD1-06', 'ACCEPTED'), ('AUD1-07', 'FIXED'), ('AUD1-08', 'FIXED'), ('AUD1-09', 'ACCEPTED')):
        if not re.search(rf'(?m)^\| {k} [^|]*\| {st}', md):
            bad.append(f'sidecar table lacks {k} {st}')
    for need in ('-(gs + efee)', 'ANSWER BINDING', 'SIZING pw', '19,289', 'pwin * (mcount - 1) = 3,600'):
        if need not in md:
            bad.append(f'sidecar lacks {need!r}')
    tests = re.findall(r'(?m)^func (Test\w+)\(t \*testing\.T\)', text(over, 'aud1'))
    fbv = text(over, 'fbv')
    miss = [t for t in tests if not re.search(rf'\b{t}\b', fbv)]
    if len(tests) != 9 or miss:
        bad.append(f'aud1 tests {len(tests)}, not in NEW_TESTS {miss}')
    return not bad, bad or 'SetWork / SetMcount bound, version-nibble guard, isfinal = bit 0x20, Transfer = gt_beacon, Accept = gt_beacon + AUD2-01, answer binding end to end, sidecar 9 rows, 9 tests registered'


# ───────────────────────────── A12 ─────────────────────────────
def a12(over):
    bad = []
    f = funcs(text(over, 'v34'))
    E, I, P, A, S, WC = (lines(f[k]) for k in ('Enter', 'Initialize', 'Post', 'Accept', 'SetParams', 'wcred'))
    if E.get(50) != 'IF EXISTS("ow" + SIGNER()) == 1 THEN GOTO 900' or any('LOAD("owner")' in x for x in E.values()):
        bad.append('AUD2-01: Enter does not refuse every ow<key> (or still reads the current owner)')
    for need in ('STORE("ow" + SIGNER(), 1)', 'STORE("o0", SIGNER())', 'STORE("no", 1)'):
        if need not in I.values():
            bad.append(f'AUD2-01: Initialize lacks {need}')
    if 'STORE(p + "own", SIGNER())' not in P.values():
        bad.append('AUD2-04: Post does not record p+own')
    win = 'IF BLOCK_HEIGHT() <= LOAD("a" + ITOA(LOAD("na") - 1) + "_start") + LOAD("commitw") + LOAD("revealw") + LOAD("revealw") THEN GOTO 900'
    st = [n for n, x in A.items() if x.startswith('STORE(')]
    if A.get(32) != 'IF LOAD("na") == 0 THEN GOTO 40' or A.get(34) != win or not st or min(st) < 34:
        bad.append('AUD2-01: Accept is not refused while the newest round is open (before any STORE)')
    for need in ('STORE("ow" + SIGNER(), 1)', 'STORE("o" + ITOA(LOAD("no")), SIGNER())', 'STORE("no", LOAD("no") + 1)'):
        if need not in A.values():
            bad.append(f'AUD2-01: Accept lacks {need}')
    if (E.get(131), E.get(133), E.get(135)) != ('IF EXISTS("t" + f) == 0 THEN GOTO 135', 'IF LOAD("t" + f) != SIGNER() THEN GOTO 900',
                                                'STORE("t" + f, SIGNER())'):
        bad.append('AUD2-02: Enter does not bind t<tag> to one key')
    if any('SIGNER()' in x for x in WC.values()):
        bad.append('AUD2-02: wcred computes its own tag (the registry and the credits must use one tag)')
    if S.get(30) != 'IF bond == 0 || commitw < 10 || revealw < 10 THEN GOTO 900':
        bad.append(f'AUD2-05: SetParams 30 {S.get(30)!r}')
    AI = load(over, 'ai', 'auditor_identity_a12')
    old, new, pend, x1 = '02' + '11' * 32, '03' + '22' * 32, '02' + '33' * 32, '02' + '44' * 32
    to = AI.tag_of(old)
    base = {'ver': 34, 'pwin': 400, 'owner': new, 'na': 1, 'a0_start': 1200, 'a0_n': 1, 'a0_0_who': old, f'w2_{to}': 50}
    hist = dict(base, no=2, o0=old, o1=new, a0_own=old)
    d = AI.identity(hist, {}, [0], {})
    r = d['rounds'][0]
    if r['weight_external'] != 0 or r['independently_audited'] or not all(x['ours'] for x in r['auditors']):
        bad.append(f"AUD2-04: a former owner (o0) read as external {r['weight_external']}")
    if r['auditors'][0]['role'] != 'sponsor' or d['summary']['owner_history'] != 'on-chain':
        bad.append('AUD2-04: the sponsor row is not a0_own or the history is not on-chain')
    for case, av in (('o<k> history only', dict(base, no=2, o0=old, o1=new)), ('a0_own only', dict(base, no=1, o0=new, a0_own=old))):
        if AI.identity(av, {}, [0], {})['rounds'][0]['weight_external'] != 0:
            bad.append(f'AUD2-04: a former owner known by {case} read as external')
    d = AI.identity(base, {}, [0], {})
    r = d['rounds'][0]
    if r['verdict'] != 'UNVERIFIABLE' or r['independently_audited'] or AI.check(d):
        bad.append(f"AUD2-04: v3.4 without owner history reads {r['verdict']} / {r['independently_audited']}")
    d = AI.identity(base, {}, [0], {}, owner_history=[old])
    if d['rounds'][0]['weight_external'] != 0 or d['summary']['owner_history'] != 'supplied':
        bad.append('AUD2-04: --owner-history not applied')
    d = AI.identity(dict(base, no=1, o0=new, pend=old), {}, [0], {})
    if d['rounds'][0]['weight_external'] != 0:
        bad.append('AUD2-04: a pending owner read as external')
    d = AI.identity(dict(base, no=1, o0=new, a0_0_who=x1, **{f'w2_{AI.tag_of(x1)}': 7}), {}, [0], {})
    r = d['rounds'][0]
    if r['weight_external'] != 7 or not r['independently_audited'] or AI.check(d):
        bad.append(f"AUD2-04: an outside auditor with history on chain must stay external ({r['weight_external']})")
    forged = json.loads(json.dumps(AI.identity(base, {}, [0], {})))
    forged['rounds'][0]['independently_audited'] = True
    if not AI.check(forged):
        bad.append('AUD2-04: check accepts an UNVERIFIABLE round shown as independently audited')
    real = AI.tag_of
    try:                                                    # AUD2-02 on a 1-hex tag map (colliding synthetic keys)
        AI.tag_of = lambda k: 'cc' * 8 if k in (x1, pend) else real(k)
        t = 'cc' * 8
        col = dict(base, no=2, o0=old, o1=new, a0_n=2, a0_0_who=x1, a0_1_who=pend, **{f'w2_{t}': 9})
        rr = AI.identity(dict(col, **{f't{t}': x1}), {}, [0], {})['rounds'][0]['auditors']
        ws = sorted((x['source'], x['weight']) for x in rr if x['role'] == 'auditor')
        if ws != [('audit-work', 9.0), ('tag-collision', 0.0)]:
            bad.append(f'AUD2-02: registry t<tag>: rows {ws}, want the registered key 9 and the other 0')
        rr = AI.identity(col, {}, [0], {})['rounds'][0]['auditors']
        if sorted(x['source'] for x in rr if x['role'] == 'auditor') != ['tag-collision', 'tag-collision']:
            bad.append('AUD2-02: two keys of one tag without a registry are not both weight 0')
    finally:
        AI.tag_of = real
    C = load(over, 'cycle', 'gt_cycle_a12')
    if C.audit_windows_ok({'commitw': 1, 'revealw': 1})[0] or C.audit_windows_ok({'commitw': 20, 'revealw': 9})[0] \
            or not C.audit_windows_ok({'commitw': 10, 'revealw': 10})[0] or C.audit_windows_ok({'commitw': 10, 'revealw': 10}, 9)[0]:
        bad.append('AUD2-05: audit_windows_ok is not max(10, margin + 2)')
    if (C.audit_work_reach(8), C.audit_work_reach(0), C.audit_work_reach(799)) != (81, 9, 7200):
        bad.append('AUD2-03: audit_work_reach is not 9 x (depth + 1)')
    for argv, why in ((['--network', 'mainnet', '--audit-version', '3.4', '--audit-pw', '82'], 'pw above the reach of depth 8'),
                      (['--network', 'mainnet', '--audit-version', '3.4', '--audit-work-depth', '801'], 'depth above two epochs')):
        with contextlib.redirect_stdout(io.StringIO()):
            rc = C.main(argv)
        if rc != 2:
            bad.append(f'AUD2-03 {why}: main returned {rc}, want 2')
    if "wok, wwhy = audit_windows_ok(v, (self.run.state.get('windows') or {}).get('margin', ENTER_MARGIN))" not in text(over, 'cycle'):
        bad.append('AUD2-05: the audit round does not check the stored windows before Enter')
    md = text(over, 'md')
    for row in ('| AUD2-01 owner rotation makes the sponsor a paid entrant | FIXED', '| AUD2-02 colliding tags share one credit balance | FIXED',
                '| AUD2-03 proof chain cost not stated | ACCEPTED', '| AUD2-04 a former owner counted as external | FIXED',
                '| AUD2-05 one-block windows | FIXED', 'PROOF COST AND THE CHAIN REQUIREMENT (AUD2-03, ACCEPTED'):
        if row not in md:
            bad.append(f'sidecar lacks {row[:40]!r}')
    tests = re.findall(r'(?m)^func (Test\w+)\(t \*testing\.T\)', text(over, 'aud2'))
    fbv = text(over, 'fbv')
    for tn in tests:
        if not re.search(rf'\b{tn}\b', fbv):
            bad.append(f'{tn} not in NEW_TESTS')
    if len(tests) != 4:
        bad.append(f'aud2 has {len(tests)} tests, want 4')
    return not bad, bad or 'ow / o<k> / own / Accept window, t<tag> registry, window minimums; identity: former / pending owner ours, UNVERIFIABLE without history, tag-collision 0; cycle guards; sidecar 5 rows; 4 tests registered'


# ───────────────────────────── A13 ─────────────────────────────
AUD3_GAS = {'work_storage': '1,447', 'enter': '627,000 /\n317', 'settle': '3,507,400 / 514'}   # TestR34V34GasBudget, r34d


def a13(over):
    bad = []
    f = funcs(text(over, 'v34'))
    S, A = lines(f['SetParams']), lines(f['Accept'])
    sst = min(n for n, x in S.items() if x.startswith('STORE'))
    if S.get(35) != 'IF bond > 1000000000000 || commitw > 100000 || revealw > 100000 THEN GOTO 900' \
            or S.get(36) != 'IF commitw + revealw + revealw > 100000 THEN GOTO 900' or sst < 36:
        bad.append(f'AUD3-05: SetParams 35/36 {S.get(35)!r} {S.get(36)!r}')
    if A.get(41) != 'IF EXISTS("ow" + SIGNER()) == 1 THEN GOTO 50' or not A.get(40, '').startswith('STORE("owner"') \
            or not A.get(50, '').startswith('DELETE("pend")') or [n for n in A if 41 < n < 50] != [42, 44, 46]:
        bad.append('AUD3-02: Accept 41 does not skip exactly the ow / o<k> / no lines for a known key')
    C = load(over, 'cycle', 'gt_cycle_a13')
    if C.AUDIT_MAX_LOCK != 100000:
        bad.append(f'AUD3-05: AUDIT_MAX_LOCK {C.AUDIT_MAX_LOCK} != the contract bound 100,000')
    for cw, rw, want in ((60000, 20000, True), (60000, 20001, False), (33334, 33334, False), (10, 10, True), (1000000, 1000000, False)):
        if C.audit_windows_ok({'commitw': cw, 'revealw': rw})[0] != want:
            bad.append(f'AUD3-05: audit_windows_ok {cw}/{rw} != {want}')
    setup = re.search(r"(?s)if todo\.get\('audit'\):\n(.*?)self\.call\(m, 'audit', 'SetParams'", text(over, 'cycle'))
    if not setup or "int(u['commitw']) + 2 * int(u['revealw']) > AUDIT_MAX_LOCK" not in setup.group(1) or 'raise' not in setup.group(1):
        bad.append('AUD3-05: setup sends a SetParams the v3.4 bound refuses')
    for e in ('Anchor', 'Work', 'WorkParent', 'Settle', 'Withdraw', 'Reveal', 'RevealSponsor', 'Reclaim', 'Accept', 'SetWork'):
        if not C.audit_value_refused('audit', e, 1):
            bad.append(f'AUD3-04: {e} with DERO allowed')
    for k, e, d in (('audit', 'Post', 5), ('audit', 'Enter', 5), ('audit', 'Anchor', 0), ('prize', 'Fund', 5)):
        if C.audit_value_refused(k, e, d):
            bad.append(f'AUD3-04: {k}.{e} with {d} refused')
    try:
        C.Cycle.call(object(), 'm1', 'audit', 'Anchor', (), 7)
        bad.append('AUD3-04: Cycle.call sent an Anchor with DERO')
    except RuntimeError as ex:
        if 'takes no DERO' not in str(ex):
            bad.append(f'AUD3-04: Cycle.call raised {ex}')
    except AttributeError:
        bad.append('AUD3-04: Cycle.call reached the build before the value check')
    G = load(over, 'gtlib', 'gtlib_a13')
    sv = {'a0_task': '1', 'a0_from': '10', 'a0_upto': '20', 'a0_sa': 'ab' * 32, 'a1_task': '2', 'a1_from': '30', 'a1_upto': '40'}
    if G.audit_revealed_triples(sv) != {(1, 10, 20), (2, 30, 40)}:      # r34d R4D-02: a posted round counts
        bad.append('AUD3-01: audit_revealed_triples')
    cyc = text(over, 'cycle')
    i_chk, i_post = cyc.find('in self.v33_revealed():   # r34c AUD3-01'), cyc.find("self.call(sp, 'audit', 'Post'")
    if not 0 < i_chk < i_post:
        bad.append('AUD3-01: the audit round does not refuse a v3.3-revealed triple before Post')
    md = text(over, 'md')
    gs = re.search(r'gated Enter ([0-9,]+ /\s*[0-9,]+); Settle at maxn 32 ([0-9,]+ / [0-9,]+)\)', md)
    ws = re.search(r'compute 3,715,600 = 37\.2 %, storage ([0-9,]+); gated Enter', md)
    if not gs or not ws or re.sub(r'\s+', ' ', gs.group(1)) != re.sub(r'\s+', ' ', AUD3_GAS['enter']) or gs.group(2) != AUD3_GAS['settle'] \
            or ws.group(1) != AUD3_GAS['work_storage']:
        bad.append(f"AUD3-03: sidecar gas sentence {gs.groups() if gs else None} / {ws.group(1) if ws else None} != measured {AUD3_GAS}")
    if 'v34SidecarGasCheck(t, g, w.gas[v34File+":Enter"], w.gas[v34File+":Settle"])' not in text(over, 'gotest'):
        bad.append('AUD3-03: TestR34V34GasBudget does not check the sidecar')
    for row in ('| AUD3-01 a v3.3 raw digest answers a later v3.4 round | ACCEPTED (contract, DVM limit) / FIXED (tooling)',
                '| AUD3-02 Transfer to self duplicates the owner history | FIXED', '| AUD3-03 sidecar gas figure out of date | FIXED',
                '| AUD3-04 anonymous value-carrying calls that revert lose the value | ACCEPTED (DVM limit',
                '| AUD3-05 windows lock a bond for up to 3,000,000 blocks | FIXED',
                'CALLER VALUE (AUD3-04, ACCEPTED, DVM limit)', 'MAXIMUM BOND LOCK (AUD3-05, FIXED)',
                'V3.3 RAW DIGESTS (AUD3-01'):
        if row not in md:
            bad.append(f'sidecar lacks {row[:50]!r}')
    tests = re.findall(r'(?m)^func (Test\w+)\(t \*testing\.T\)', text(over, 'aud3'))
    fbv = text(over, 'fbv')
    for tn in tests:
        if not re.search(rf'\b{tn}\b', fbv):
            bad.append(f'{tn} not in NEW_TESTS')
    if len(tests) != 4:
        bad.append(f'aud3 has {len(tests)} tests, want 4')
    return not bad, bad or 'SetParams lock bound 100,000 (= AUDIT_MAX_LOCK, setup + Enter guards); Accept 41; value guard + call order; v3.3 triple check before Post; sidecar gas = measured, sections + 5 rows; 4 tests registered'


R4D_PREFIXES = ('afca64cdafff', 'dea5d6bea280', '83414abe8c38')
R4D_SNAPSHOT = {  # read-only DERO.GetSC at height 7,930,647 (2026-11-20): every posted round of each raw-digest gt_audit
    'afca64cdafff': [(1, 7909764, 7909793), (2, 7909819, 7909848), (1, 7910493, 7910522), (2, 7910554, 7910583),
                     (1, 7911278, 7911307), (2, 7911335, 7911364)],
    'dea5d6bea280': [(3, 7919879, 7919879)],
    '83414abe8c38': [(1, 7927073, 7927102), (2, 7927150, 7927179), (3, 7928555, 7928555), (1, 7928604, 7928633),
                     (3, 7930393, 7930393), (1, 7930443, 7930472)]}


def _r4d_guard(C, G, runs, named=''):
    """v33_revealed on a fake Cycle over a temp GT_HOME holding `runs` = {run: (network, scid, stringkeys)}."""
    import types
    with tempfile.TemporaryDirectory() as td:
        for run, (net, sc, _) in runs.items():
            d = Path(td) / 'runs' / run
            d.mkdir(parents=True)
            (d / 'state.json').write_text(json.dumps({'network': net, 'scids': {'audit': sc}}))
        svs = {sc: sv for (_, sc, sv) in runs.values()}
        G.GT_HOME, C.gtlib = Path(td), G
        fake = types.SimpleNamespace(a=types.SimpleNamespace(network='mainnet', audit_v33_run=named),
                                     daemon=lambda m, prm: {'stringkeys': svs[prm['scid']]})
        try:
            return C.Cycle.v33_revealed(fake), None
        except RuntimeError as ex:
            return None, str(ex)


def a14(over):
    bad = []
    G = load(over, 'gtlib', 'gtlib_a14')
    C = load(over, 'cycle', 'gt_cycle_a14')
    dumps = json.loads(text(over, 'dumps'))
    for name in ('auditor_ans', 'in_flight', 'late_reveal'):
        if G.audit_revealed_triples(dumps.get(name)) != {(1, 150, 199)}:
            bad.append(f'R4D-01/02/04: dump {name} not refused')
    if 'a0_sa' in dumps.get('auditor_ans', {}) or 'a0_0_ans' not in dumps.get('auditor_ans', {}) \
            or any(k in dumps.get(n, {}) for n in ('in_flight', 'late_reveal') for k in ('a0_sa', 'a0_0_ans')):
        bad.append('R4D: dump premises (no a0_sa; a0_0_ans only in the mode-2 dump) not held')
    if G.audit_revealed_triples({'na': 0, 'owner': 'ab'}) != set():
        bad.append('R4D: a deployment with no round yields a triple')
    if tuple(getattr(G, 'RAW_DIGEST_AUDITS_MAINNET', ())) != R4D_PREFIXES:
        bad.append(f"R4D-03: RAW_DIGEST_AUDITS_MAINNET {getattr(G, 'RAW_DIGEST_AUDITS_MAINNET', None)}")

    def sv_of(trs):
        sv = {'na': len(trs)}
        for k, (t, lo, hi) in enumerate(trs):
            sv.update({f'a{k}_task': t, f'a{k}_from': lo, f'a{k}_upto': hi, f'a{k}_st': 1})
        return sv
    runs = {f'raw{i}': ('mainnet', pre + '0' * 52, sv_of(R4D_SNAPSHOT[pre])) for i, pre in enumerate(R4D_PREFIXES)}
    v34 = dict(sv_of([(4, 1, 2)]), ver=34)
    runs['v34run'] = ('mainnet', 'f' * 64, v34)
    runs['simrun'] = ('sim', 'e' * 64, sv_of([(5, 1, 2)]))
    want = {x for v in R4D_SNAPSHOT.values() for x in v}
    got, err = _r4d_guard(C, G, runs)
    if got != want:
        bad.append(f'R4D-03: mainnet guard without --audit-v33-run read {len(got or ())} triples, want {len(want)} ({err})')
    part = {k: v for k, v in runs.items() if k != 'raw0'}
    got, err = _r4d_guard(C, G, part)
    if got is not None or 'afca64cdafff' not in (err or ''):
        bad.append(f'R4D-03: a missing raw-digest deployment not refused ({got}, {err})')
    md = text(over, 'md')
    flat = re.sub(r'\s+', ' ', md)
    for pre, trs in R4D_SNAPSHOT.items():
        if pre not in md:
            bad.append(f'R4D-03: sidecar lacks {pre}')
        for t in trs:
            if f'({t[0]}, {t[1]:,}, {t[2]:,})'.replace(',', '') not in flat.replace(',', ''):
                bad.append(f'R4D-05: sidecar snapshot lacks {t}')
    for row in ('a dated snapshot, NOT exhaustive', 'height 7,930,647', 'ACCEPTED R4D-04 residual',
                '| R4D-01 guard misses a v3.3 digest revealed only by an auditor (sponsor withheld) | FIXED',
                '| R4D-02 guard misses a v3.3 round posted but not yet revealed | FIXED',
                '| R4D-03 older raw-digest deployments not read | FIXED',
                '| R4D-04 digests in reverted reveal arguments | FIXED (posted rounds) / ACCEPTED residual',
                '| R4D-05 triple list behind the chain | FIXED'):
        if row not in md:
            bad.append(f'sidecar lacks {row[:50]!r}')
    go = text(over, 'aud4')
    tests = re.findall(r'(?m)^func (Test\w+)\(t \*testing\.T\)', go)
    fbv = text(over, 'fbv')
    for tn in tests:
        if not re.search(rf'\b{tn}\b', fbv):
            bad.append(f'{tn} not in NEW_TESTS')
    if len(tests) != 3 or len(re.findall(r'(?m)^\tr4dCheckDump\(t, w, sc33, "(auditor_ans|in_flight|late_reveal)"', go)) != 3:
        bad.append(f'aud4: {len(tests)} tests / the three dump checks not all present')
    return not bad, bad or 'three raw-digest dumps refused (every posted triple); mainnet guard reads all 3 raw-digest deployments (13 triples), skips v3.4, refuses a missing one; sidecar R4D rows + dated snapshot; 3 aud4 tests registered'


# ───────────────────────────── A15 ─────────────────────────────
def a15(over):
    bad = []
    md = text(over, 'md')
    s = ' '.join(md.split())
    num = lambda x: int(x.replace(',', ''))
    pct = lambda v: f'{100 * v / 20000:.1f}'
    m = re.search(r'ntx 127 storage ([0-9,]+), ntx 128 ([0-9,]+), ntx 280 \(maxtx\) ([0-9,]+) of 20,000 \(([0-9,]+) headroom', s)
    h = re.search(r'height, coinbase version / source / dest / type\) ([0-9,]+) \(([0-9,]+) headroom\)', s)
    w = re.search(r'WORST CASE \(R2D-01\) \([^)]*\): ([0-9,]+) of 20,000 \(([0-9,]+) headroom, ([0-9.]+) %\)', s)
    r = re.search(r'\| AUD1-05 Work at maxtx uses ([0-9.]+) % storage \(([0-9.]+) % worst case, R2D-01\)', s)
    if not (m and h and w and r):
        bad.append('R2D-01: a Work storage sentence is missing')
    else:
        n280, n280h, worst = num(m[3]), num(h[1]), num(w[1])
        if num(m[4]) != 20000 - n280 or num(h[2]) != 20000 - n280h or num(w[2]) != 20000 - worst:
            bad.append('R2D-01: a stated headroom is not 20,000 - storage')
        if w[3] != pct(worst) or r[1] != pct(n280) or r[2] != pct(worst):
            bad.append('R2D-01: a stated percentage is not storage / 200')
        if not n280 < n280h < worst < 20000:
            bad.append(f'R2D-01: the worst case {worst} is not above the sequence figures {n280} / {n280h}')
    for stale in ('19,293', '19,419', '9,516', '9,564', '8,632', '1,435', '96.5 %'):
        if stale in md:
            bad.append(f'R2D-01: stale figure {stale} in the sidecar')
    for gone in ('work from the last (s mod pwin) + pwin blocks', 'ported verbatim apart from storage:'):
        if gone in s:
            bad.append(f'R2D-02/03: old sentence {gone[:40]!r} still in the sidecar')
    for need in ('read AT THE ENTER, not at the Post', 'ACCEPTED R2D-02', 'work can be bought after the round is public',
                 'pproc 150 (the epoch grace, ACCEPTED R2D-03)', 'TestR34DAuditR2LateProofBounded',
                 'TestR34DAuditR2GateCountsCommitWindowWork', 'TestR34DAuditR2SidecarWorkFigures',
                 '| R2D-01 Work storage figures stale, maxtx worst case not the worst | FIXED',
                 '| R2D-02 the PoW gate counts work mined after the Post, inside the commit window | ACCEPTED',
                 '| R2D-03 wproc drops pproc 150 (epoch grace) | ACCEPTED'):
        if need not in s:
            bad.append(f'sidecar lacks {need[:50]!r}')
    f = funcs(text(over, 'v34'))
    E, WC, WP = lines(f['Enter']), lines(f['wcred']), f['wproc']
    if E.get(70) != 'IF BLOCK_HEIGHT() > LOAD(p + "start") + LOAD("commitw") THEN GOTO 900':
        bad.append('R2D-02 bound: Enter 70 does not close at start + commitw')
    if (WC.get(40), WC.get(50), WC.get(70)) != ('LET e = h / LOAD("pwin")', 'LET c = wget(e, f)', 'LET c = c + wget(e - 1, f)') or \
            sum('wget(' in x for x in WC.values()) != 2:
        bad.append('R2D-02/03 bound: wcred does not read exactly epochs e and e - 1')
    if 'grace' in WP or 'grace' in text(over, 'v34'):
        bad.append('R2D-03: v3.4 has a grace check the sidecar says is dropped')
    go = text(over, 'aud5')
    tests = re.findall(r'(?m)^func (Test\w+)\(t \*testing\.T\)', go)
    fbv = text(over, 'fbv')
    for tn in tests:
        if not re.search(rf'\b{tn}\b', fbv):
            bad.append(f'{tn} not in NEW_TESTS')
    if len(tests) != 3 or '\tif err := r2dSidecarWork(md, m); err != nil {' not in go:
        bad.append(f'aud5: {len(tests)} tests / the sidecar figure check not called')
    return not bad, bad or 'Work figures self-consistent, worst case stated, stale figures gone; Enter-time window and dropped grace stated; Enter 70 / wcred e, e-1 bounds; R2D rows; 3 aud5 tests registered'



# ───────────────────────────── A16 ─────────────────────────────
def a16(over):
    bad = []
    s = ' '.join(text(over, 'md').split())
    for gone in ("burns floor(b / nr) of the matchers' pool", 'reachable only by proving a whole epoch'):
        if gone in s:
            bad.append(f'R3D: old sentence {gone[:40]!r} still in the sidecar')
    for need in ("One junk revealer sets disp = 1 on an agreed round; the matchers' pool shrinks by ceil(b / nr) and Settle burns floor(b / nr) + (b mod nr)",
                 'b 100,001 nr 4: share 25,000, 25,001 burned;',
                 "reachable only with 400 proven blocks (9 credits each) inside epochs e - 1 and e of the round's start",
                 '200 blocks of epoch 2 plus 200 of epoch 3 admit at pw 3,600 a round posted at 1,500',
                 '| R3D-01 junk-dissent burn stated as floor(b / nr); the code burns floor(b / nr) + (b mod nr) (restated by E2-01) | FIXED',
                 '| R3D-02 pw 3,600 stated as reachable only by a whole proven epoch | FIXED',
                 'TestR34DAuditR3JunkBurnIsCeil', 'TestR34DAuditR3PwMaxWithoutWholeEpoch'):
        if need not in s:
            bad.append(f'sidecar lacks {need[:50]!r}')
    # the measured figures follow from the formula the code runs
    b, nr, m = 100001, 4, 3
    share = (b * m // nr) // m
    if (share, b - share * m) != (25000, 25001) or b - share * m != b // nr + b % nr or b - b * m // nr != -(-b // nr):
        bad.append('R3D-01: the stated b 100,001 figures do not follow from Settle 174 / 176 / 320')
    if "burns floor(b / nr) of the matchers' pool" in text(over, 'mech'):
        bad.append('R3D-01: mechanisms.json still states floor(b / nr)')
    f = funcs(text(over, 'v34'))
    ST, WC = lines(f['Settle']), lines(f['wcred'])
    if (ST.get(174), ST.get(176), ST.get(320)) != ('LET pool = b * m / nr', 'LET share = pool / m', 'LET rem = b - share * m'):
        bad.append('R3D-01: Settle 174 / 176 / 320 are not the lines the sidecar describes')
    if (WC.get(50), WC.get(70)) != ('LET c = wget(e, f)', 'LET c = c + wget(e - 1, f)'):
        bad.append('R3D-02: wcred 50 / 70 do not read epochs e and e - 1')
    go = text(over, 'gotest')
    if 'for _, b := range []uint64{apFund, apFund + 1, apFund + 2, apFund + 3} {' not in go or 'rem != b/nr+b%nr' not in go \
            or 'b-pool != (b+nr-1)/nr' not in go or 'burn of floor(b/nr) per' in go or 'the burn of ceil(b/nr)' in go:
        bad.append('R3D-01: TestR34V34DisputeSpoofBounded does not run b 100,000 .. 100,003 against floor(b/nr) + (b mod nr)')
    g6 = text(over, 'aud6')
    tests = re.findall(r'(?m)^func (Test\w+)\(t \*testing\.T\)', g6)
    fbv = text(over, 'fbv')
    for tn in tests:
        if not re.search(rf'\b{tn}\b', fbv):
            bad.append(f'{tn} not in NEW_TESTS')
    if len(tests) != 2 or g6.count('if err := r3dSidecar(r2dMD(t)); err != nil {') != 2:
        bad.append(f'aud6: {len(tests)} tests / the sidecar check not called by both')
    return not bad, bad or 'ceil(b / nr) pool shrink + floor + mod burn and the e - 1 / e 400-block reach stated, old sentences gone; Settle 174/176/320, wcred 50/70 match; b 100,000..100,003 in the spoof test; 2 aud6 tests registered'


# ───────────────────────────── A17 ─────────────────────────────
def a17(over):
    bad = []
    src = text(over, 'cycle')
    g = re.search(r"ap\.add_argument\('--audit-work-depth',.*?help=((?:'[^']*'\s*)+)\)", src, re.S)
    hlp = ''.join(re.findall(r"'([^']*)'", g[1])) if g else ''
    s = ' '.join(text(over, 'md').split())
    hm = re.search(r'~1,300-1,500 storage gas at small ntx \(measured: first WorkParent ([0-9,]+), a 9-tag Work ([0-9,]+)\), '
                   r'up to ([0-9,]+) at ntx 280 \(fresh-state worst\); see gt_audit_v34\.md PROOF COST', hlp)
    first = re.search(r'costs 6 proofs, [0-9,]+ storage; each proof 1,300\.\.1,500 storage at small ntx, the first ([0-9,]+)', s)
    w9 = re.search(r'Work with 9 distinct tags: compute [0-9,]+ = [0-9.]+ %, storage ([0-9,]+); gated Enter', s)
    worst = re.search(r'WORST CASE \(R2D-01\) \([^)]*\): ([0-9,]+) of 20,000', s)
    if not hm:
        bad.append('R5D-01: the --audit-work-depth help sentence is missing')
    elif not (first and w9 and worst):
        bad.append('R5D-01: a sidecar figure sentence is missing')
    elif (hm[1], hm[2], hm[3]) != (first[1], w9[1], worst[1]):
        bad.append(f'R5D-01: help figures {hm[1]}/{hm[2]}/{hm[3]} differ from the sidecar {first[1]}/{w9[1]}/{worst[1]}')
    for stale in ('1,435', '1,451'):
        if stale in hlp:
            bad.append(f'R5D-01: stale figure {stale} in the help')
    if '| R5D-01 gt_cycle.py --audit-work-depth help gave the pre-R2D-01 per-proof storage | FIXED' not in s or \
            'TestR34EAuditR5CycleHelpWorkFigures, KAT A17' not in s:
        bad.append('sidecar lacks the R5D-01 row')
    go = text(over, 'aud7')
    tests = re.findall(r'(?m)^func (Test\w+)\(t \*testing\.T\)', go)
    fbv = text(over, 'fbv')
    for tn in tests:
        if not re.search(rf'\b{tn}\b', fbv):
            bad.append(f'{tn} not in NEW_TESTS')
    if len(tests) != 2 or '\tif err := r5dCycleHelp(src, m.first, w9, m.worst); err != nil {' not in go:
        bad.append(f'aud7: {len(tests)} tests / the help check not called')
    return not bad, bad or 'help figures = sidecar first WorkParent / 9-tag Work / ntx-280 worst, stale 1,435-1,451 gone; R5D row; 2 aud7 tests registered'


# ───────────────────────────── A18 ─────────────────────────────
E2_GONE = ("and burns ceil(b / nr) of the matchers' pool", '25,001 burned = ceil(b / nr)',
           'its parent is then reached by anchoring a later block afresh', 'so every block of <= 280 txs is provable',
           'Mitigation: a keeper')
E2_NEED = ("the matchers' pool shrinks by ceil(b / nr) and Settle burns floor(b / nr) + (b mod nr), up to nr - 2 atomic units above ceil(b / nr)",
           'the burn equals ceil(b / nr) only when b mod nr <= 1',
           'b 100,002 nr 4: pool 75,001 (shrinks by 25,001 = ceil), 25,002 burned; b 100,003 nr 4: pool 75,002, 25,003 burned',
           'BLOCK ABOVE maxtx CUTS THE CHAIN (E2-02, ACCEPTED, DVM limit)',
           'So a block with more than 280 txs is unprovable, and so is every block before it back to the newest block that executed its own Anchor; no later Anchor reaches them',
           'REQUIREMENT whenever pw > 0: a keeper sends `Anchor()` in every block of epochs e - 1 and e',
           'Keeper (REQUIRED whenever pw > 0, E2-02)',
           '| E2-01 junk-dissent burn stated as ceil(b / nr); Settle burns floor(b / nr) + (b mod nr), the pool shrinks by ceil(b / nr) | FIXED',
           '| E2-02 a block above maxtx was said to leave its parent reachable by a later Anchor | ACCEPTED',
           'ACCEPTED E2-02:', 'TestR34EAuditE2JunkBurnFloorPlusMod', 'TestR34EAuditE2OverMaxTxCutsChain')


class _CutCycle(_FakeCycle):
    """_FakeCycle whose block `big` carries `ntx` txs; events are kept."""
    def __init__(self, G, big, ntx, **k):
        super().__init__(G, **k)
        self.big, self.bigntx, self.evs = big, ntx, []
        self.blocks[big] = synth_block(big, [(False, 'a1' * 8, big)] * 4 + [(False, 'b2' * 8, big)] * 5 + [(True, 'a1' * 8, big)], ntx=ntx)

    def ev(self, *a, **k):
        self.evs.append((a[0] if a else None, k))

    def daemon(self, m, p):
        h = p['height']
        return {'blob': self.blocks[h], 'block_header': {'txcount': self.bigntx if h == self.big else 1}}


def a18(over):
    bad = []
    s = ' '.join(text(over, 'md').split())
    for gone in E2_GONE:
        if gone in s:
            bad.append(f'E2: false sentence {gone[:45]!r} still in the sidecar')
    for need in E2_NEED:
        if need not in s:
            bad.append(f'sidecar lacks {need[:55]!r}')
    # E2-01: Settle 174 / 176 / 320 arithmetic with m = nr - 1 for every b and nr in range
    for nr in range(2, 34):
        m = nr - 1
        for b in range(100000, 100000 + 2 * nr):
            pool = b * m // nr
            rem = b - (pool // m) * m
            ceil = -(-b // nr)
            if rem != b // nr + b % nr or b - pool != ceil or rem - ceil > max(0, nr - 2) or (rem == ceil) != (b % nr <= 1):
                bad.append(f'E2-01: identity fails at b {b} nr {nr}')
                break
    if (100002 - 100002 * 3 // 4, 100002 - (100002 * 3 // 4 // 3) * 3, 100003 * 3 // 4, 100003 - (100003 * 3 // 4 // 3) * 3) != (25001, 25002, 75002, 25003):
        bad.append('E2-01: stated b 100,002 / 100,003 figures do not follow from Settle')
    # E2-02: the lines the cut statement describes
    f = funcs(text(over, 'v34'))
    WP, AN, WK, WG = lines(f['wproc']), lines(f['Anchor']), lines(f['Work']), lines(f['WorkParent'])
    if WP.get(30) != 'IF ntx > LOAD("maxtx") THEN GOTO 900' or WP.get(170) != 'STORE("tip" + ITOA(h), SUBSTR(b, q - 32, 32))':
        bad.append('E2-02: wproc 30 / 170 are not the maxtx refusal / the only tip write')
    if AN.get(20) != 'STORE("b" + ITOA(BLOCK_HEIGHT()), BLID())' or len([x for x in AN.values() if 'STORE' in x]) != 1:
        bad.append('E2-02: Anchor 20 does not store b<BLOCK_HEIGHT()> only')
    if WK.get(30) != 'IF EXISTS("b" + ITOA(h)) == 0 THEN GOTO 900' or WG.get(20) != 'IF EXISTS("tip" + ITOA(h + 1)) == 0 THEN GOTO 900':
        bad.append('E2-02: Work 30 / WorkParent 20 are not the b<h> / tip<h+1> requirements')
    if 'STORE("tip"' in text(over, 'v34').replace(f['wproc'], ''):
        bad.append('E2-02: tip<h> written outside wproc')
    # E2-02 tooling: the playbook stops the chain at a block above maxtx
    G = load(over, 'gtlib', 'gtlib_a18')
    C = load(over, 'cycle', 'gt_cycle_a18')
    C.gtlib = G
    if getattr(C, 'AUDIT_MAXTX', None) != 280 or not C.audit_work_cut_ok(280) or C.audit_work_cut_ok(281):
        bad.append('E2-02: audit_work_cut_ok / AUDIT_MAXTX is not the wproc 30 bound 280')
    f8 = _CutCycle(G, big=997, ntx=281, H=1000)
    f8.st['maxtx'] = 280
    try:
        C.Cycle.audit_work(f8, 8)
        seq = [(e, d.get('h')) for e, d in f8.calls]
        if seq != [('Anchor', None), ('Work', 1000), ('WorkParent', 999), ('WorkParent', 998)]:
            bad.append(f'E2-02: audit_work did not stop at the 281-tx block 997: {seq}')
        cuts = [k for e, k in f8.evs if e == 'audit_work_cut']
        if len(cuts) != 1 or cuts[0].get('h') != 997 or getattr(f8, 'audit_cut', None) != 997:
            bad.append(f'E2-02: no audit_work_cut event / audit_cut for 997: {cuts}')
    except (ValueError, RuntimeError) as ex:
        bad.append(f'E2-02: audit_work built a proof for the 281-tx block ({type(ex).__name__}: {ex})')
    f9 = _CutCycle(G, big=997, ntx=280, H=1000)
    C.Cycle.audit_work(f9, 4)
    if [d.get('h') for e, d in f9.calls if e != 'Anchor'] != [1000, 999, 998, 997, 996] or getattr(f9, 'audit_cut', 0) is not None:
        bad.append('E2-02: a 280-tx block cut the chain')
    src = text(over, 'cycle')
    if not re.search(r"if shut and getattr\(self, 'audit_cut', None\) is not None:.*?\n\s+self\.ev\('audit_gate_cut',", src):
        bad.append('E2-02: the Enter path does not warn audit_gate_cut when the chain was cut')
    if '{100002, 25002}, {100003, 25003}' not in text(over, 'aud6'):
        bad.append('E2-01: TestR34DAuditR3JunkBurnIsCeil does not run b 100,002 / 100,003')
    if "makes Settle burn floor(b / nr) + (b mod nr)" not in text(over, 'mech') or "burns ceil(b / nr) of the matchers' pool" in text(over, 'mech'):
        bad.append('E2-01: mechanisms.json does not state floor + mod')
    go = text(over, 'aud8')
    tests = re.findall(r'(?m)^func (Test\w+)\(t \*testing\.T\)', go)
    fbv = text(over, 'fbv')
    for tn in tests:
        if not re.search(rf'\b{tn}\b', fbv):
            bad.append(f'{tn} not in NEW_TESTS')
    if len(tests) != 2 or go.count('if err := e2Sidecar(r2dMD(t)); err != nil {') != 2:
        bad.append(f'aud8: {len(tests)} tests / the sidecar check not called by both')
    return not bad, bad or 'floor + mod burn / ceil pool shrink stated (identity checked nr 2..33), maxtx chain cut + keeper requirement stated, false sentences gone; wproc 30/170, Anchor 20, Work 30, WorkParent 20 match; audit_work stops at a 281-tx block, 280 passes; gate-cut warning; 2 aud8 tests registered'



KATS = [('A1', a1), ('A2', a2), ('A3', a3), ('A4', a4), ('A5', a5), ('A6', a6), ('A7', a7), ('A8', a8), ('A9', a9), ('A10', a10), ('A11', a11), ('A12', a12), ('A13', a13), ('A14', a14), ('A15', a15), ('A16', a16), ('A17', a17), ('A18', a18)]
MUTATIONS = [  # (KAT, file key, old, new, what)
    ('A1', 'v34', '174 LET pool = b * m / nr\n', '174 LET pool = b\n', 'Settle pays the matchers the whole bounty'),
    ('A1', 'v34', '50 IF LOAD(p + "st") != 1 THEN GOTO 900\n60 IF j >= LOAD(p + "n") THEN GOTO 900\n', '60 IF j >= LOAD(p + "n") THEN GOTO 900\n', 'Withdraw before Settle'),
    ('A1', 'v34', '// gt_audit v3.4', '/* gt_audit v3.4 */\n// gt_audit v3.4', 'a /* */ comment back in v3.4'),
    ('A2', 'v34', '165 LET e = DEROVALUE() / LOAD("maxn")\n', '165 LET e = (DEROVALUE() + LOAD("maxn") - 1) / LOAD("maxn")\n', 'ceil back in efee_r (RA1-03)'),
    ('A2', 'v34', '177 STORE(p + "efee", e + LOAD("efee"))\n', '177 STORE(p + "efee", e)\n', 'no slot price (RA2-01 reopened)'),
    ('A2', 'gtlib', '        return int(bounty) // int(maxn) + int(efee)\n    return max(', '        return max(int(efee), (int(bounty) + int(maxn) - 1) // int(maxn))\n    return max(', 'gtlib keeps the v3.3 fee for v3.4'),
    ('A2', 'sizing', '    if int(ver) >= 34:\n        return int(bounty) // int(maxn) + int(efee)\n', '', 'sizing ignores ver'),
    ('A2', 'econsim', '    if int(ver) >= 34:\n        return int(bounty) // int(maxn) + int(efee)\n', '', 'econsim ignores ver'),
    ('A2', 'av', '        if int(ver) >= 34:                  # gt_audit v3.4', '        if False:                  # gt_audit v3.4', 'bounty_floor ignores ver'),
    ('A3', 'v34', '129 IF c < LOAD(p + "pw") THEN GOTO 900\n', '', 'the gate never refuses'),
    ('A3', 'v34', '126 IF LOAD(p + "pw") == 0 THEN GOTO 140\n', '126 IF LOAD("pw") == 0 THEN GOTO 140\n', 'Enter reads the global pw'),
    ('A3', 'v34', '179 STORE(p + "pw", LOAD("pw"))\n', '', 'no per-round snapshot'),
    ('A3', 'v34', 'Function SetWork(pw Uint64) Uint64\n10 IF LOAD("owner") != SIGNER() THEN GOTO 900\n', 'Function SetWork(pw Uint64) Uint64\n', 'anyone can SetWork'),
    ('A3', 'v34', '82 STORE("pw", 0)\n', '82 STORE("pw", 1)\n', 'the gate on by default'),
    ('A3', 'v34', '70 LET c = c + wget(e - 1, f)\n', '70 LET c = c\n', 'only the start epoch counts'),
    ('A4', 'v34', '240 IF isfinal(v) == 1 THEN GOTO 270\n', '', 'final miniblocks credited'),
    ('A4', 'v34', '225 IF HEX(SUBSTR(b, off + 3, 5)) != H THEN GOTO 900\n', '', 'height field not checked'),
    ('A4', 'v34', '40 IF SHA3256(b) != id THEN GOTO 900\n50 LET m = LOAD("mcount")\n', '50 LET m = LOAD("mcount")\n', 'block bytes not bound to the anchor'),
    ('A4', 'v34', '40 IF EXISTS("pr" + ITOA(h)) == 1 THEN GOTO 900\n50 IF wproc(h, HEXDECODE(hx), ntx, LOAD("b"', '50 IF wproc(h, HEXDECODE(hx), ntx, LOAD("b"', 'a block proven twice'),
    ('A4', 'gtlib', '        if x[0] in (0x21, 0x31, 0x61, 0x71, 0xa1, 0xb1, 0xe1, 0xf1):\n            continue\n', '', 'the helper counts finals'),
    ('A4', 'gtlib', "        if int.from_bytes(x[3:8], 'big') != int(h):\n", "        if False:\n", 'the helper skips the height check'),
    ('A5', 'ai', "    return {'credits': c, 'W': None, 'lock_factor': 1.0, 'lock': 'gt_audit v3.4 credits (no stake on chain)',\n            'weight': float(c),",
     "    return {'credits': c, 'W': None, 'lock_factor': 2.0, 'lock': 'gt_audit v3.4 credits (no stake on chain)',\n            'weight': float(2 * c),", 'an unproven lock factor 2'),
    ('A5', 'ai', "    if int(av.get('ver', 33) or 33) < 34:\n        return None\n", '', 'v3.3 storage read as v3.4'),
    ('A5', 'ai', "    es = [x for x in (e - 1, e) if x >= 0]\n", "    es = [x for x in range(0, e + 1)]\n", 'every past epoch counted'),
    ('A6', 'cycle', "    if a.audit_pw and gtlib.AUDIT_VER[a.audit_version] < 34:", "    if False:", '--audit-pw accepted on v3.3'),   # R36 GT-B162 anchor
    ('A6', 'cycle', "    if not 0 <= a.audit_pw <= gtlib.audit_pw_max() or", "    if False or", 'pw bound not checked'),
    ('A6', 'cycle', "    CONTRACTS['audit'] = gtlib.AUDIT_SRC[a.audit_version]", "    pass", 'v3.4 never installed'),
    ('A6', 'gtlib', "    c = int(v.get(f'w{e}_{tag}', 0) or 0) + (int(v.get(f'w{e - 1}_{tag}', 0) or 0) if e > 0 else 0)",
     "    c = int(v.get(f'w{e}_{tag}', 0) or 0)", 'the gate helper drops e-1'),
    ('A7', 'rec', '"a2_nd": 1', '"a2_nd": 0', 'contract dissent count tampered'),
    ('A7', 'rec', '"burned": 39750', '"burned": 39751', 'burn identity tampered'),
    ('A7', 'rec', '"a2_efee": 1975', '"a2_efee": 1875', 'a round fee tampered'),
    ('A7', 'rec', '"m5": 1', '"m5": 3', 'a refused entrant shown with enough credits'),
    ('A8', 'md', 'R4 / RR2-03 censorship', 'censorship', 'R4 limit not stated'),
    ('A8', 'md', 'LOCK FACTOR (DECIDED)', 'LOCK FACTOR', 'lock factor decision not stated'),
    ('A8', 'cap', '"r34/gt_audit_v34.bas": 15000', '"r34/gt_audit_v34.bas": 25000', 'install target above 15,000'),
    ('A9', 'fbv', '|TestR34V34SquatPriced', '', 'a v3.4 Go test not registered'),
    ('A10', 'cycle', "        if ver != gtlib.AUDIT_VER.get(want):", "        if False:", 'a v3.3 run played as v3.4'),   # R36 GT-B162 anchor
    ('A10', 'cycle', "        if ver >= 34 and int(v.get('pw', 0) or 0) != pw:\n", "        if ver >= 34:\n", 'SetWork re-sent every run'),
    ('A10', 'cycle', "            if f'pr{h}' in v:\n                break\n", "", 'already proven blocks re-proven'),
    ('A10', 'cycle', "                if int(v.get(f'w{h // pwin}_{t}', 0) or 0) != before[t] + c:\n", "                if False:\n", 'credit drift not checked'),
    ('A10', 'cycle', "'Work' if h == H else 'WorkParent'", "'WorkParent'", 'the anchor block sent to WorkParent'),
    ('A11', 'v34', '30 IF pw > LOAD("pwin") * (LOAD("mcount") - 1) THEN GOTO 900\n', '30 IF pw > 1000000 THEN GOTO 900\n', 'AUD1-01 SetWork bound back to 1,000,000'),
    ('A11', 'v34', '45 IF LOAD("pw") != 0 THEN GOTO 900\n', '', 'AUD1-01 SetMcount under a set gate'),
    ('A11', 'v34', '235 IF SUBSTR(v, 1, 1) != "1" THEN GOTO 900\n', '', 'AUD1-07 version nibble not checked'),
    ('A11', 'v34', '80 IF v == "f1" THEN GOTO 100\n', '80 IF v == "f0" THEN GOTO 100\n', 'AUD1-07 isfinal list wrong'),
    ('A11', 'v34', '30 IF LOAD("pend") != SIGNER() THEN GOTO 900\n', '', 'AUD1-08 anyone accepts the ownership'),
    ('A11', 'gtlib', "    return hashlib.sha256(f'{digest}:{sc}:{int(a)}'.encode()).hexdigest()", "    return hashlib.sha256(f'{digest}:{int(a)}'.encode()).hexdigest()", 'AUD1-04 binding drops the SCID'),
    ('A11', 'gtlib', "        if x[0] & 0x0f != 1:", "        if False:", 'AUD1-07 helper skips the version'),
    ('A11', 'gtlib', '    return int(pwin) * (int(mcount) - 1)', '    return 1000000', 'AUD1-01 helper bound'),
    ('A11', 'cycle', "            a_n = planted if n in part else bind(got['answer'])", "            a_n = planted if n in part else got['answer']", 'AUD1-04 auditors commit the raw digest'),
    ('A11', 'cycle', "    if int(ver) < 34:\n        return lambda x: x\n    gtlib.audit_answer_v34", "    if True:\n        return lambda x: x\n    gtlib.audit_answer_v34", 'AUD1-04 binder never binds'),
    ('A11', 'cycle', "        if ver >= 34 and pw > gtlib.audit_pw_max(", "        if False and pw > gtlib.audit_pw_max(", 'AUD1-01 setup ignores the stored bound'),
    ('A11', 'av', "    if truth is None or int(ver) < 34:", "    if True:", 'AUD1-04 verifier compares the unbound digest'),
    ('A11', 'md', '| AUD1-03 wrong sponsor: honest loss gs + efee | ACCEPTED', '| AUD1-03 wrong sponsor: honest loss gs + efee | OPEN', 'sidecar status dropped'),
    ('A11', 'fbv', '|TestR34CAuditR1MiniblockVersion', '', 'an aud1 Go test not registered'),
    ('A12', 'v34', '50 IF EXISTS("ow" + SIGNER()) == 1 THEN GOTO 900\n', '50 IF SIGNER() == LOAD("owner") THEN GOTO 900\n', 'AUD2-01 Enter reads the current owner again'),
    ('A12', 'v34', '34 IF BLOCK_HEIGHT() <= LOAD("a" + ITOA(LOAD("na") - 1)', '34 IF BLOCK_HEIGHT() <= 0 + LOAD("a" + ITOA(LOAD("na") - 1)', 'AUD2-01 Accept window check weakened'),
    ('A12', 'v34', '42 STORE("ow" + SIGNER(), 1)\n', '', 'AUD2-01 a new owner not registered'),
    ('A12', 'v34', '44 STORE("o" + ITOA(LOAD("no")), SIGNER())\n', '', 'AUD2-04 owner history not kept'),
    ('A12', 'v34', '218 STORE(p + "own", SIGNER())\n', '', 'AUD2-04 round sponsor not recorded'),
    ('A12', 'v34', '133 IF LOAD("t" + f) != SIGNER() THEN GOTO 900\n', '', 'AUD2-02 a second key of a tag admitted'),
    ('A12', 'v34', '30 IF bond == 0 || commitw < 10 || revealw < 10 THEN GOTO 900\n', '30 IF bond == 0 || commitw == 0 || revealw == 0 THEN GOTO 900\n', 'AUD2-05 one-block windows back'),
    ('A12', 'ai', "    for k in range(int(av.get('no', 0) or 0)):\n", "    for k in range(0):\n", 'AUD2-04 owner history ignored'),
    ('A12', 'ai', "        how = 'supplied' if ex else 'missing'", "        how = 'on-chain'", 'AUD2-04 missing history classified'),
    ('A12', 'ai', "            col = aw is not None and collided(t, k)\n", "            col = False\n", 'AUD2-02 shared-tag credits weighted'),
    ('A12', 'ai', "            ours = t in ours_tags or t == owner_tag or t in side_tags\n", "            ours = t in ours_tags or t == owner_tag\n", 'AUD2-04 sponsor-side keys external'),
    ('A12', 'ai', "        if isinstance(av.get(f'a{a}_own'), str):\n            ks.add", "        if False:\n            ks.add", 'AUD2-04 round sponsors ignored'),
    ('A12', 'ai', "(r['weight_external'] > 0 and r.get('verdict') != 'UNVERIFIABLE')", "(r['weight_external'] > 0)", 'AUD2-04 check ignores the verdict'),
    ('A12', 'cycle', '    if cw < need or rw < need:\n', '    if False:\n', 'AUD2-05 short windows entered'),
    ('A12', 'cycle', '    if a.audit_pw > audit_work_reach(a.audit_work_depth):\n', '    if False:\n', 'AUD2-03 pw beyond the proven depth'),
    ('A12', 'cycle', 'not 0 <= a.audit_work_depth <= 800', 'not 0 <= a.audit_work_depth <= 100000', 'AUD2-03 depth unbounded'),
    ('A12', 'md', '| AUD2-03 proof chain cost not stated | ACCEPTED', '| AUD2-03 proof chain cost not stated | OPEN', 'AUD2-03 status dropped'),
    ('A12', 'fbv', '|TestR34CAuditR2WindowMinimums', '', 'an aud2 Go test not registered'),
    ('A13', 'v34', '36 IF commitw + revealw + revealw > 100000 THEN GOTO 900\n', '', 'AUD3-05 no bond-lock sum'),
    ('A13', 'v34', '35 IF bond > 1000000000000 || commitw > 100000 || revealw > 100000 THEN GOTO 900\n',
     '35 IF bond > 1000000000000 || commitw > 1000000 || revealw > 1000000 THEN GOTO 900\n', 'AUD3-05 windows back to 1,000,000 (sum can wrap)'),
    ('A13', 'v34', '41 IF EXISTS("ow" + SIGNER()) == 1 THEN GOTO 50\n', '', 'AUD3-02 a known key appended again'),
    ('A13', 'cycle', '    if cw + 2 * rw > AUDIT_MAX_LOCK:', '    if False:', 'AUD3-05 Enter ignores the bond lock'),
    ('A13', 'cycle', "AUDIT_MAX_LOCK = 100000", "AUDIT_MAX_LOCK = 3000000", 'AUD3-05 tooling bound differs from the contract'),
    ('A13', 'cycle', "            if int(u['commitw']) + 2 * int(u['revealw']) > AUDIT_MAX_LOCK:", "            if False:", 'AUD3-05 setup sends a refused SetParams'),
    ('A13', 'cycle', "    if key == 'audit' and int(dero or 0) != 0 and entry not in AUDIT_VALUE_ENTRIES:", "    if False:", 'AUD3-04 value guard off'),
    ('A13', 'cycle', "AUDIT_VALUE_ENTRIES = {'Post', 'Enter'}", "AUDIT_VALUE_ENTRIES = {'Post', 'Enter', 'Anchor'}", 'AUD3-04 Anchor may carry DERO'),
    ('A13', 'cycle', "        if why:\n            raise RuntimeError(why)\n        scid = self.run.state['scids'][key]", "        scid = self.run.state['scids'][key]", 'AUD3-04 call ignores the guard'),
    ('A13', 'cycle', 'in self.v33_revealed():   # r34c AUD3-01', 'in set():   # r34c AUD3-01', 'AUD3-01 v3.3 triples not checked before Post'),
    ('A13', 'md', 'gated Enter 627,000 /', 'gated Enter 598,800 /', 'AUD3-03 stale gas figure back'),
    ('A13', 'md', '| AUD3-04 anonymous value-carrying calls that revert lose the value | ACCEPTED', '| AUD3-04 anonymous value-carrying calls that revert lose the value | OPEN', 'AUD3-04 status dropped'),
    ('A13', 'gotest', '\tv34SidecarGasCheck(t, g, w.gas[v34File+":Enter"], w.gas[v34File+":Settle"])', '', 'AUD3-03 sidecar not checked by the Go test'),
    ('A13', 'fbv', '|TestR34CAuditR3WindowLockBound', '', 'an aud3 Go test not registered'),
    ('A14', 'gtlib', "        if k.startswith('a') and k.endswith('_task') and k[1:-5].isdigit():\n            p = k[:-4]\n",
     "        if k.startswith('a') and k.endswith('_sa') and k[1:-3].isdigit() and str(sv[k]):\n            p = k[:-2]\n", 'R4D-01 guard keyed on a<k>_sa again'),
    ('A14', 'gtlib', "            p = k[:-4]\n", "            p = k[:-4]\n            if p + 'sa' not in sv and not any(x.startswith(p) and x.endswith('_ans') for x in sv):\n                continue\n", 'R4D-02/04 only revealed rounds counted'),
    ('A14', 'gtlib', "RAW_DIGEST_AUDITS_MAINNET = ('afca64cdafff', ", "RAW_DIGEST_AUDITS_MAINNET = (", 'R4D-03 r32a deployment dropped'),
    ('A14', 'cycle', "            runs = sorted(set(runs) | set(gtlib.audit_runs(gtlib.GT_HOME / 'runs', 'mainnet')))\n", "            runs = runs\n", 'R4D-03 only --audit-v33-run read'),
    ('A14', 'cycle', "        miss = [x for x in gtlib.RAW_DIGEST_AUDITS_MAINNET if x not in seen] if main else []\n", "        miss = []\n", 'R4D-03 missing deployment allowed'),
    ('A14', 'cycle', "            if gtlib.audit_version(sv) >= 34:\n                continue\n", "", 'v3.4 deployments counted as raw-digest'),
    ('A14', 'md', '(3, 7930393, 7930393), (1, 7930443, 7930472). None may', '(3, 7930393, 7930393). None may', 'R4D-05 snapshot behind the chain again'),
    ('A14', 'md', 'a dated snapshot, NOT exhaustive', 'a snapshot', 'R4D-05 snapshot not marked dated / non-exhaustive'),
    ('A14', 'fbv', '|TestR34DAuditR1V33LateRevealNoStorage', '', 'an aud4 Go test not registered'),
    ('A14', 'aud4', '\tr4dCheckDump(t, w, sc33, "late_reveal"', '\t// r4dCheckDump(t, w, sc33, "late_reveal"', 'R4D-04 dump not checked against the fixture'),
    ('A14', 'dumps', '"a0_0_ans": ', '"a0_sa": "00", "a0_0_ans": ', 'fixture premise broken (a0_sa planted)'),
    ('A15', 'md', '19,289 of 20,000 (711', '19,289 of 20,000 (707', 'R2D-01 headroom inconsistent'),
    ('A15', 'md', '19,415 (585 headroom)', '19,419 (581 headroom)', 'R2D-01 stale header +63 figure back'),
    ('A15', 'md', '8,608 storage', '8,632 storage', 'R2D-01 stale chain figure back'),
    ('A15', 'md', 'uses 96.4 % storage', 'uses 96.5 % storage', 'R2D-01 AUD1-05 row percentage stale'),
    ('A15', 'md', 'WORST CASE (R2D-01)', 'CASE (R2D-01)', 'R2D-01 worst case dropped'),
    ('A15', 'md', 'read AT THE ENTER, not at\nthe Post', 'read at the Post', 'R2D-02 window stated at Post again'),
    ('A15', 'md', '| R2D-02 the PoW gate counts work mined after the Post, inside the commit window | ACCEPTED', '| R2D-02 the PoW gate counts work mined after the Post, inside the commit window | OPEN', 'R2D-02 status dropped'),
    ('A15', 'md', 'pproc 150 (the epoch grace, ACCEPTED R2D-03)', 'pproc 150', 'R2D-03 limit not stated'),
    ('A15', 'v34', '70 IF BLOCK_HEIGHT() > LOAD(p + "start") + LOAD("commitw") THEN GOTO 900\n80 IF DEROVALUE() != LOAD("bond") + LOAD(p + "efee")', '80 IF DEROVALUE() != LOAD("bond") + LOAD(p + "efee")', 'R2D-02 bound: Enter never closes'),
    ('A15', 'v34', '70 LET c = c + wget(e - 1, f)\n', '70 LET c = c + wget(e - 1, f) + wget(e - 2, f)\n', 'R2D-03 bound: wcred reads an older epoch'),
    ('A15', 'fbv', '|TestR34DAuditR2LateProofBounded', '', 'an aud5 Go test not registered'),
    ('A15', 'aud5', '\tif err := r2dSidecarWork(md, m); err != nil {', '\tif err := error(nil); err != nil {', 'R2D-01 Go test no longer checks the sidecar'),
    ('A16', 'md', 'and Settle burns floor(b / nr) + (b mod nr), up to', "and Settle burns floor(b / nr) of the matchers' pool, up to", 'R3D-01 floor wording back'),
    ('A16', 'md', 'share 25,000, 25,001 burned;', 'share 25,000, 25,000 burned;', 'R3D-01 measured figure wrong'),
    ('A16', 'md', 'the SetWork bound 3,600 is\nreachable only with 400 proven blocks', 'the SetWork bound 3,600 is\nreachable only by proving a whole epoch. Or with 400 proven blocks', 'R3D-02 whole-epoch claim back'),
    ('A16', 'md', '| R3D-02 pw 3,600 stated as reachable only by a whole proven epoch | FIXED', '| R3D-02 pw 3,600 stated as reachable only by a whole proven epoch | OPEN', 'R3D-02 status dropped'),
    ('A16', 'mech', "makes Settle burn floor(b / nr) + (b mod nr) (E2-01);", "burns floor(b / nr) of the matchers' pool;", 'R3D-01 mechanisms.json floor back'),
    ('A16', 'v34', '320 LET rem = b - share * m\n', '320 LET rem = b / nr\n', 'R3D-01 Settle burn changed under the statement'),
    ('A16', 'v34', '70 LET c = c + wget(e - 1, f)\n', '70 LET c = c\n', 'R3D-02 wcred drops e - 1 under the statement'),
    ('A16', 'gotest', 'for _, b := range []uint64{apFund, apFund + 1, apFund + 2, apFund + 3} {', 'for _, b := range []uint64{apFund} {', 'R3D-01 b 100,001..100,003 dropped from the spoof test'),
    ('A16', 'fbv', '|TestR34DAuditR3PwMaxWithoutWholeEpoch', '', 'an aud6 Go test not registered'),
    ('A16', 'aud6', '\tif err := r3dSidecar(r2dMD(t)); err != nil {\n\t\tt.Fatalf("R3D sidecar: %v", err)\n\t}\n\tt.Logf("R3D-01', '\tt.Logf("R3D-01', 'R3D-01 Go test no longer checks the sidecar'),
    ('A17', 'cycle', "each step is one tx of ~1,300-1,500 storage gas at small ntx (measured: '", "each step is one tx of ~1,435-1,451 storage gas, AUD2-03 (measured: '", 'R5D-01 stale help range back'),
    ('A17', 'cycle', "'first WorkParent 1,431, a 9-tag Work 1,447)", "'first WorkParent 1,435, a 9-tag Work 1,451)", 'R5D-01 stale help figures back'),
    ('A17', 'cycle', 'up to 19,440 at ntx 280', 'up to 19,289 at ntx 280', 'R5D-01 help ntx-280 figure not the worst case'),
    ('A17', 'md', 'storage 1,447; gated Enter', 'storage 1,451; gated Enter', 'R5D-01 sidecar 9-tag Work drifts from the help'),
    ('A17', 'md', '| R5D-01 gt_cycle.py --audit-work-depth help gave the pre-R2D-01 per-proof storage | FIXED', '| R5D-01 gt_cycle.py --audit-work-depth help gave the pre-R2D-01 per-proof storage | OPEN', 'R5D-01 status dropped'),
    ('A17', 'fbv', '|TestR34EAuditR5CycleHelpWorkFigures', '', 'an aud7 Go test not registered'),
    ('A17', 'aud7', '\tif err := r5dCycleHelp(src, m.first, w9, m.worst); err != nil {', '\tif err := error(nil); err != nil {', 'R5D-01 Go test no longer checks the help'),
    ('A18', 'md', 'REQUIREMENT whenever', 'Mitigation whenever', 'E2-02 keeper demoted to a mitigation'),
    ('A18', 'md', 'stale figures planted back are refused).', 'stale figures planted back are refused); its parent is then reached by anchoring a later block afresh.', 'E2-02 false later-Anchor sentence back'),
    ('A18', 'md', '25,002 burned;', '25,001 burned;', 'E2-01 b 100,002 burn stated as ceil'),
    ('A18', 'md', 'and Settle burns floor(b / nr) + (b mod nr), up to', 'and Settle burns ceil(b / nr), up to', 'E2-01 burn stated as ceil again'),
    ('A18', 'md', '| ACCEPTED (stated, DVM limit; keeper REQUIRED', '| OPEN (stated, DVM limit; keeper REQUIRED', 'E2-02 status dropped'),
    ('A18', 'v34', '30 IF ntx > LOAD("maxtx") THEN GOTO 900\n', '30 IF ntx > LOAD("maxtx") + 1 THEN GOTO 900\n', 'E2-02 wproc maxtx bound changed under the statement'),
    ('A18', 'v34', '20 STORE("b" + ITOA(BLOCK_HEIGHT()), BLID())\n', '20 STORE("b" + ITOA(BLOCK_HEIGHT() - 1), BLID())\n', 'E2-02 Anchor height changed under the statement'),
    ('A18', 'cycle', "if not audit_work_cut_ok(ntx, v.get('maxtx', AUDIT_MAXTX) or AUDIT_MAXTX):", 'if False:', 'E2-02 audit_work proves through a 281-tx block'),
    ('A18', 'cycle', 'return 0 <= int(ntx) <= int(maxtx)', 'return 0 <= int(ntx) < int(maxtx)', 'E2-02 cut_ok refuses a 280-tx block'),
    ('A18', 'cycle', "self.ev('audit_gate_cut', round=ar", "self.ev('audit_gate_x', round=ar", 'E2-02 Enter-path cut warning dropped'),
    ('A18', 'aud6', '{100002, 25002}, {100003, 25003}', '{100001, 25001}', 'E2-01 b mod nr >= 2 cases dropped'),
    ('A18', 'fbv', '|TestR34EAuditE2OverMaxTxCutsChain', '', 'an aud8 Go test not registered'),
    ('A18', 'aud8', '\tif err := e2Sidecar(r2dMD(t)); err != nil {\n\t\tt.Fatalf("E2 sidecar: %v", err)\n\t}\n\tt.Logf("E2-01', '\tt.Logf("E2-01', 'E2-01 Go test no longer checks the sidecar'),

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
        print(f'\nr34 gt_audit v3.4 KATs: {len(KATS) - fails}/{len(KATS)} ok · mutations not run (a KAT failed)')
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
    print(f'\nr34 gt_audit v3.4 KATs: {len(KATS)}/{len(KATS)} ok · mutations proved {len(MUTATIONS) - missed}/{len(MUTATIONS)}')
    return 4 if missed else 0


if __name__ == '__main__':
    sys.exit(main())
