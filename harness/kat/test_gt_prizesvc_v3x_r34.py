#!/usr/bin/env python3
"""R34 closure KATs (GT-B48, GT-B49): gt_prize v3.2 and gt_service v3.1, statically over their sources, the live
sources they derive from, their sidecars, the version-flagged helpers and the DVM sim pre-flight records. Pure: no
node, no wallet, nothing sent. Sources: gametheory/contracts/r34/gt_prize_v32.bas (+ .md), gametheory/contracts/r34/
gt_service_v31.bas (+ .md), the live gametheory/contracts/gt_prize.bas and gt_service.bas, dvm/r34_install_cap_test.go,
playbooks/gt_cycle.py, playbooks/gtlib.py, harness/gametheory/econsim.py, and the records
harness/runtime/gt_prize_v32_sim_preflight_20261120.json / gt_service_v31_sim_preflight_20261120.json (written by
dvm/r34c_prize_v32_test.go TestR34cPrizeV32SimPreflight and dvm/r34c_service_v31_test.go TestR34cSvcV31SimPreflight).

  Q1 the live sources are the deployed code: gt_prize.bas and gt_service.bas are byte-identical to the base commit
     (2ca8e2a9), so no closure edit touched the on-chain code
  Q2 only the named functions changed: every function of v3.2 other than Initialize, SetParams, Freeze, Fund, Enter,
     Draw, SweepAsset (and the new SetDelay, RefundFund) is byte-identical to the live gt_prize.bas; every function of
     v3.1 other than Initialize, SetMAT, Notarize, RefundSponsor, ClaimRebate, Sweep, SweepAsset (and the new SetMinW,
     epool) is byte-identical to the live gt_service.bas (audit round 1 adds Freeze, epopen, Commit, settle; round 2
     adds the service SetParams)
  Q3 prize strict cap (RA2-L2): Draw pays MIN(prize, MIN(rbond, maxn * fee) - 1); Freeze refuses a cap below 2
  Q4 prize minmat (RA2-L1): SetParams refuses minmat 0 and minmat above 10^12
  Q5 prize entry delay (RA-2): Freeze and Draw store rs = BLOCK_HEIGHT() + dly; Enter refuses BLOCK_HEIGHT() < rs;
     SetDelay is owner-only, pre-Freeze, <= 1000
  Q6 prize refund (RA2-I2 b): a no-reveal Draw reserves fk<r> into rf<r> and lowers the carry by it; RefundFund pays
     SIGNER() its own f<r>:<signer> after zeroing it, only for a drawn no-reveal round (rf<r> exists); Fund records
     only a known signer
  Q7 asset guards (RA2-I2 c, RA-4, RA2-SV-03, RA2-SV-04): in both contracts SweepAsset refuses the mat asset only after
     Freeze and always refuses DERO; the service SweepAsset calls nomat(); the service SetMAT refuses the zero id
  Q8 service tie (RA2-SV-01): Notarize refuses a strictly later commit, takes a strictly earlier one, and on an equal
     height by another signer stores by<doc> = "" and tie<doc> = 1 (the line-by-line order is checked)
  Q9 service minw (RA2-SV-02): epool(e) is P below minw and P - S otherwise is REFUSED (P - S below minw, P at or
     above); ClaimRebate and Sweep use epool; RefundSponsor allows W < minw; SetMinW refuses 0
  Q10 install cap: dvm/r34_install_cap_test.go targets both new sources at <= 18,500 and installs r34/*.bas
  Q11 helpers in step: gt_cycle.contract_files maps the defaults to the live files and v3.2 / v3.1 to the new files;
     version_conflict refuses reusing an SCID installed from another version; econsim m3_withholding(version='3.2')
     pays cap - 1 (strict) while the default is unchanged; m2_rebate_share(minw) withholds the known sponsorship below
     minw; gtlib.service_commit_v3 commits the mainnet form of a deto1 address (RA2-SV-05)
  Q12 the pre-flight records: every prize round paid MIN(prize, cap - 1), refused the opening-block Enter and opened
     the next round at draw height + dly; every service epoch refunded the sponsor exactly when W < minw; no 64-hex
     id, no address, no local path
  Q13 sidecars: every comment line of the live headers is in the sidecar verbatim, in order, and each sidecar names
     every finding of its row (+ the AUD1-* findings of the independent audit round 1)
  Q14 independent audit round 1 (dvm/r34c_audit_prizesvc_r1_test.go): service Commit refuses a non-lower-case-hex h
     (S3) and parks f - r in T<e> (never the treasury directly); settle(e) at the last claim / the Sweep sends T<e> to
     "burned" when epool > F<e> (a subsidy was shared) else to the treasury (S1); Freeze refuses minw < 5 boosted fees
     (S2); prize Fund needs Freeze (P1) and is refused after the commit phase (P3); gt_cycle m3_round draws a fresh
     (num, salt) per wallet per Enter (P2 client rule) and funds before the Withdraws; m2_epoch has service_commits
  Q15 independent audit round 2 (dvm/r34c_audit_prizesvc_r2_test.go): service settle burns MIN(T<e>, epool - F<e>)
     and returns the rest of T<e> to the treasury (S1); Commit 255 skips the ml lock for an unboosted Commit and
     SetParams 37 bounds minmat <= 10^12 (S3); prize SetParams 35 bounds commitw, revealw <= 10^5 (P2); every SC call
     and install of gt_cycle is sent with ringsize 2 (P1 client rule: an anonymous revert destroys the deposit), checked
     statically (one wallet 'transfer' site, two send sites, no 'scinvoke') and by driving Cycle.call with a stub
     wallet; both sidecars state the AUD2 limits
  Q16 independent audit round 3 (dvm/r34d_audit_prizesvc_r3_test.go): service Freeze 19 refuses a setting whose
     lowest capture price minw / wmax * (fee - fee * rho / 100) is below one fee (S1; rho 100 never freezes); in both
     contracts StakeMAT stores no ml and UnstakeMAT 15 skips the lock when ml does not exist, the service Commit 260
     creates ml on the first boosted Commit and the prize Enter 170 stores it (S2); gt_call_plan p_mat_unlocked treats
     a missing ml as unlocked (driven); gt_cycle m3_round reveals at reveal_after(...) and m2_epoch waits
     max(chs) + REORG_DEPTH + 1 before Notarize (C1 client rule, as IG5); both sidecars name AUD3-S1/S2/C1
  Q17 independent audit round 4 (dvm/r34d_audit_prizesvc_r4_test.go): prize Initialize 40 stores a default revealw
     >= 11 and SetParams 30 refuses revealw < 11 (P2); gt_cycle.prize_windows (driven) takes commitw / revealw from the
     STORED keys over the plan and raises on a stored revealw < 11 or a missing window, and m3_round uses it before
     any Enter (P2 client); prize Enter 165 skips the ml lock when w == a, between 160 and 170 (P1); m2_epoch makes a
     fresh doc per Commit (S2 client rule); the service sidecar invariant has burned and T<e> (S1) and states AUD4-S2;
     both sidecars name the AUD4 findings and their tests
  Q18 independent audit round 5 (dvm/r34d_audit_prizesvc_r5_test.go): service Commit 182/195 records each payer's own
     rebate parts f<e>:<signer>; ClaimRebate 80 shares only the subsidy part epool - F<e> by boosted weight and 94 adds
     the own part (S1: a boost never moves another payer's rebate part, so an owner's wash nets 0); econsim
     m2_rebate_share(minw=...) and gtlib.rebate_claimable (ver 31) mirror it (driven), the v3 rules unchanged; TestR34cPrizeV32Gas makes the last
     entry win and asserts the limit (P1); the prize sidecar states the 7,120,000 worst case; the service sidecar names
     AUD5-S1 and no longer states the unqualified owner-included rule
  Q19 independent audit round 6 (dvm/r34e_audit_prizesvc_r6_test.go): service settle burns ALL of T<e> when the
     payers shared a subsidy (epool > F<e>) and returns 0 to the treasury, else returns T<e> (S1: the owner's marginal
     f - r is non-recoverable in a subsidised epoch); Sponsor 20 refuses less than one fee before any STORE (the
     restated dust bound); the random model sums all of T<e>; the regression asserts the stated bound S - n * (f - r)
     and the no-owner-edge comparison; the pre-flight record's subsidised epoch paid the treasury 0; the sidecar names
     AUD6-S1, its tests and the stated limit, and no longer states the MIN(T, epool - F) burn as the rule
  Q20 AUD7-S1 (info, sidecar only): the service sidecar states the measured contested-doc count of
     TestR34cSvcV31Random ("14 and 13 contested docs, seeds 34 / 3401"), not the stale "16-18", names AUD7-S1, and
     the random test pins the stated count to the measured one (it reads the sidecar and fails on a mismatch)

Each KAT has planted defects (MUTATIONS) that must be caught by an assertion; a crash does not count.
  python3 -I harness/kat/test_gt_prizesvc_v3x_r34.py      exit 0 PASS · 3 a KAT failed · 4 a mutation survived
"""
import hashlib, importlib.util, json, re, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BASE = '2ca8e2a9'
PATHS = {'pz': 'gametheory/contracts/r34/gt_prize_v32.bas', 'sv': 'gametheory/contracts/r34/gt_service_v31.bas',
         'pzl': 'gametheory/contracts/gt_prize.bas', 'svl': 'gametheory/contracts/gt_service.bas',
         'pzmd': 'gametheory/contracts/r34/gt_prize_v32.md', 'svmd': 'gametheory/contracts/r34/gt_service_v31.md',
         'cap': 'dvm/r34_install_cap_test.go', 'cycle': 'playbooks/gt_cycle.py', 'econ': 'harness/gametheory/econsim.py',
         'gtlib': 'playbooks/gtlib.py', 'plan': 'playbooks/gt_call_plan.py', 'gas': 'dvm/r34c_prize_v32_test.go',
         'pzrec': 'harness/runtime/gt_prize_v32_sim_preflight_20261120.json',
         'svrec': 'harness/runtime/gt_service_v31_sim_preflight_20261120.json',
         'svtest': 'dvm/r34c_service_v31_test.go', 'r6': 'dvm/r34e_audit_prizesvc_r6_test.go'}


def text(over, key):
    return Path(over.get(key) or ROOT / PATHS[key]).read_text()


def load(over, key, name):
    sys.path.insert(0, str(ROOT / 'playbooks'))
    sys.path.insert(0, str(ROOT / 'harness' / 'gametheory'))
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


def has(body, stmt):
    return any(v == stmt for v in lines(body).values())


def line_of(body, stmt):
    for k, v in lines(body).items():
        if v == stmt:
            return k
    return None


def q1(over):
    bad = []
    for k in ('pzl', 'svl'):
        base = subprocess.run(['git', '-C', str(ROOT), 'show', f'{BASE}:{PATHS[k]}'], capture_output=True, text=True, timeout=30)
        if base.returncode != 0:
            return False, f'git show {BASE}:{PATHS[k]} failed'
        if hashlib.sha256(text(over, k).encode()).hexdigest() != hashlib.sha256(base.stdout.encode()).hexdigest():
            bad.append(f'{PATHS[k]} differs from {BASE}')
    return not bad, bad or 'gt_prize.bas and gt_service.bas byte-identical to the base (the deployed code)'


CHANGED = {'pz': ({'Initialize', 'SetParams', 'Freeze', 'Fund', 'Enter', 'Draw', 'SweepAsset', 'StakeMAT', 'UnstakeMAT'},
                  {'SetDelay', 'RefundFund'}),
           'sv': ({'Initialize', 'SetMAT', 'Notarize', 'RefundSponsor', 'ClaimRebate', 'Sweep', 'SweepAsset', 'Freeze', 'epopen',
                   'Commit', 'SetParams', 'StakeMAT', 'UnstakeMAT', 'Sponsor'}, {'SetMinW', 'epool', 'settle'})}
# audit round 1: + Freeze, epopen, Commit, settle; round 2: + SetParams; round 3 (AUD3-S2): + StakeMAT, UnstakeMAT (both);
# audit round 6 (AUD6-S1, closure round 3): + the service Sponsor (line 20: at least one fee)


def q2(over):
    bad = []
    for new, live in (('pz', 'pzl'), ('sv', 'svl')):
        fn, fl = functions(text(over, new)), functions(text(over, live))
        changed, added = CHANGED[new]
        if set(fn) != set(fl) | added:
            bad.append(f'{new}: functions {sorted(set(fn) ^ (set(fl) | added))} added or missing')
        for f, body in fl.items():
            if f in changed:
                if fn.get(f) == body:
                    bad.append(f'{new}: {f} listed as changed but identical')
                continue
            if fn.get(f) != body:
                bad.append(f'{new}: {f} differs from the live source')
    return not bad, bad or 'only the named functions differ from the live sources'


def q3(over):
    f = functions(text(over, 'pz'))
    ok = has(f['Draw'], 'LET paid = MIN(prize, MIN(LOAD("rbond"), LOAD("maxn") * LOAD("fee")) - 1)') and \
        has(f['Freeze'], 'IF MIN(LOAD("rbond"), LOAD("maxn") * LOAD("fee")) < 2 THEN GOTO 900')
    return ok, 'Draw pays cap - 1; Freeze refuses a cap below 2' if ok else 'strict cap or its Freeze guard missing'


def q4(over):
    ok = has(functions(text(over, 'pz'))['SetParams'], 'IF minmat == 0 || minmat > 1000000000000 THEN GOTO 900')
    return ok, 'SetParams bounds minmat to 1..10^12' if ok else 'minmat unbounded'


def q5(over):
    f = functions(text(over, 'pz'))
    sd = lines(f['SetDelay'])
    ok = has(f['Freeze'], 'STORE("rs", BLOCK_HEIGHT() + LOAD("dly"))') and has(f['Draw'], 'STORE("rs", BLOCK_HEIGHT() + LOAD("dly"))') \
        and has(f['Enter'], 'IF BLOCK_HEIGHT() < LOAD("rs") THEN GOTO 900') and has(f['Initialize'], 'STORE("dly", 1)') \
        and sd.get(10) == 'IF LOAD("owner") != SIGNER() THEN GOTO 900' and sd.get(20) == 'IF LOAD("frozen") != 0 THEN GOTO 900' \
        and has(f['SetDelay'], 'IF dly > 1000 THEN GOTO 900')
    return ok, 'rs = height + dly at Freeze and Draw; Enter waits for rs; SetDelay guarded' if ok else 'entry delay incomplete'


def q6(over):
    f = functions(text(over, 'pz'))
    d, rf, fu = lines(f['Draw']), lines(f['RefundFund']), lines(f['Fund'])
    bad = []
    if not (d.get(170) == 'IF tw != 0 THEN GOTO 180' and d.get(172) == 'STORE("rf" + ITOA(r), LOAD("fk" + ITOA(r)))'
            and d.get(174) == 'LET prize = prize - LOAD("fk" + ITOA(r))' and d.get(176) == 'GOTO 400'):
        bad.append('the no-reveal Draw does not reserve fk<r>')
    if not has(f['Draw'], 'STORE("fk" + ITOA(r + 1), 0)'):
        bad.append('fk of the next round not opened')
    sends = [k for k, v in rf.items() if 'SEND_DERO_TO_ADDRESS' in v]
    zero = line_of(f['RefundFund'], 'STORE(k, 0)')
    if sends != [110] or rf[110] != 'SEND_DERO_TO_ADDRESS(SIGNER(), a)' or zero is None or zero > 110:
        bad.append('RefundFund does not pay SIGNER() after zeroing its part')
    if rf.get(40) != 'IF EXISTS("rf" + ITOA(r)) == 0 THEN GOTO 900' or 'owner' in f['RefundFund']:
        bad.append('RefundFund not limited to a drawn no-reveal round, or reads owner')
    if fu.get(22) != 'IF IS_ADDRESS_VALID(SIGNER()) == 0 THEN GOTO 30':
        bad.append('Fund records anonymous funders')
    return not bad, bad or 'no-reveal round -> rf<r> = fk<r>; RefundFund pays the funder its own part once'


def q7(over):
    bad = []
    zero = 'HEXDECODE("0000000000000000000000000000000000000000000000000000000000000000")'
    p = lines(functions(text(over, 'pz'))['SweepAsset'])
    if p.get(65) != 'IF s != LOAD("mat") THEN GOTO 70' or p.get(67) != 'IF LOAD("frozen") != 0 THEN GOTO 900' or \
            p.get(60) != f'IF s == {zero} THEN GOTO 900':
        bad.append('prize SweepAsset: mat after Freeze or DERO sweepable')
    s = functions(text(over, 'sv'))
    sl = lines(s['SweepAsset'])
    if sl.get(60) != 'IF a != LOAD("mat") THEN GOTO 70' or sl.get(65) != 'IF LOAD("frozen") != 0 THEN GOTO 900' or \
            sl.get(70) != f'IF a == {zero} THEN GOTO 900':
        bad.append('service SweepAsset: mat after Freeze or DERO sweepable')
    if sl.get(35) != 'IF nomat() != 0 THEN GOTO 900':
        bad.append('service SweepAsset without nomat()')
    if lines(s['SetMAT']).get(35) != f'IF HEXDECODE(scidhex) == {zero} THEN GOTO 900':
        bad.append('service SetMAT accepts the zero id')
    return not bad, bad or 'mat sweepable only before Freeze, DERO never; nomat() and the zero-id guard present'


def q8(over):
    n = lines(functions(text(over, 'sv'))['Notarize'])
    want = {120: 'IF LOAD("d" + doc) < c THEN GOTO 900', 125: 'IF LOAD("d" + doc) == c THEN GOTO 200',
            150: 'STORE("d" + doc, c)', 160: 'STORE("by" + doc, SIGNER())', 200: 'IF LOAD("by" + doc) == SIGNER() THEN GOTO 900',
            210: 'STORE("tie" + doc, 1)', 220: 'STORE("by" + doc, "")', 230: 'RETURN 0', 135: 'STORE("tie" + doc, 0)'}
    bad = [f'{k}: {n.get(k)!r}' for k, v in want.items() if n.get(k) != v]
    order = sorted(n)
    if order.index(125) < order.index(120) or order.index(230) > order.index(max(order)):
        bad.append('line order')
    return not bad, bad or 'later refused, earlier wins, equal by another signer -> contested'


def q9(over):
    s = functions(text(over, 'sv'))
    ep = lines(s['epool'])
    bad = []
    if ep != {10: 'IF LOAD("W" + ITOA(e)) >= LOAD("minw") THEN GOTO 30', 20: 'RETURN LOAD("P" + ITOA(e)) - LOAD("S" + ITOA(e))',
              30: 'RETURN LOAD("P" + ITOA(e))'}:
        bad.append(f'epool {ep}')
    if lines(s['ClaimRebate']).get(80) != 'LET pp = epool(e) - LOAD("F" + ITOA(e))':   # AUD5-S1: the subsidy part of epool
        bad.append('ClaimRebate pool not epool')
    sw = lines(s['Sweep'])
    if sw.get(100) != 'STORE("treasury", LOAD("treasury") + epool(e) - LOAD("Q" + ITOA(e)) + settle(e))' or sw.get(110) != 'STORE("Q" + ITOA(e), epool(e))':
        bad.append('Sweep moves the sponsor part')
    if lines(s['RefundSponsor']).get(60) != 'IF LOAD("W" + ITOA(e)) >= LOAD("minw") THEN GOTO 900':
        bad.append('RefundSponsor not tied to minw')
    if not has(s['SetMinW'], 'IF minw == 0 || minw > 10000000000000 THEN GOTO 900') or not has(s['Initialize'], 'STORE("minw", 10000)'):
        bad.append('SetMinW bounds / default')
    return not bad, bad or 'subsidy pays only at W >= minw; refunds below; Sweep keeps S'


def q10(over):
    c = text(over, 'cap')
    m = re.search(r'var r34InstallTarget = map\[string\]uint64\{(.*?)\}', c, re.S)
    tg = dict((k, int(v)) for k, v in re.findall(r'"([^"]+)":\s*(\d+)', m.group(1))) if m else {}
    bad = [k for k in ('r34/gt_prize_v32.bas', 'r34/gt_service_v31.bas') if tg.get(k, 10 ** 9) > 18500]
    if '"../gametheory/contracts/r34/*.bas"' not in c:
        bad.append('r34 sources not globbed')
    return not bad, bad or 'both new sources install-capped at <= 18,500'


def q11(over):
    C = load(over, 'cycle', 'cycle_q11')
    E = load(over, 'econ', 'econ_q11')
    G = load(over, 'gtlib', 'gtlib_q11')
    bad = []
    d = C.contract_files()
    if d['prize'] != 'gt_prize.bas' or d['service'] != 'gt_service.bas':
        bad.append(f'defaults {d}')
    n = C.contract_files('v3.2', 'v3.1')
    if n['prize'] != 'r34/gt_prize_v32.bas' or n['service'] != 'r34/gt_service_v31.bas' or n['attest'] != 'gt_attest.bas':
        bad.append(f'new versions {n}')
    if C.version_conflict({}, 'prize', 'gt_prize.bas') is not None or C.version_conflict({}, 'prize', 'r34/gt_prize_v32.bas') is None \
            or C.version_conflict({'prize': 'r34/gt_prize_v32.bas'}, 'prize', 'r34/gt_prize_v32.bas') is not None:
        bad.append('version_conflict')
    p = dict(E.M3_DEFAULTS)
    a, b = E.m3_withholding(p, 50000, 2, 0), E.m3_withholding(p, 50000, 2, 0, version='3.2')
    if a['paid'] != 10000 or b['paid'] != 9999 or not b['revealer_safe'] or not (b['paid'] < p['rbond']):
        bad.append(f'm3_withholding {a} {b}')
    pf = dict(p, fee=100)
    if E.m3_withholding(pf, 50000, 2, 0, version='3.2')['paid'] != 3199:
        bad.append('fill cap')
    sp = {'rho': 50, 'boost': 100}
    if E.m2_rebate_share(sp, [1000], [False], sponsor=1000000) != [1000500] or \
            E.m2_rebate_share(sp, [1000], [False], sponsor=1000000, minw=10000, known_sponsor=1000000) != [500] or \
            E.m2_rebate_share(sp, [1000] * 10, [False] * 10, sponsor=1000000, minw=10000, known_sponsor=1000000) != [100500] * 10:
        bad.append('m2_rebate_share minw')
    payload = [(7 * i + 3) % 32 for i in range(53)]           # a synthetic key-sized payload, no real wallet

    def enc(hrp, data):
        pm = G._b32_polymod(G._b32_hrp(hrp) + data + [0] * 6) ^ 1
        return hrp + '1' + ''.join(G._B32[c] for c in data + [(pm >> 5 * (5 - i)) & 31 for i in range(6)])
    t_, m_ = enc('deto', payload), enc('dero', payload)
    if G.service_commit_v3('doc', t_, 's') != G.service_commit_v3('doc', m_, 's') or \
            G.service_commit_v3('doc', t_, 's') != hashlib.sha256(f'doc:{m_}:s'.encode()).hexdigest():
        bad.append('service_commit_v3 does not use the mainnet form')
    return not bad, bad or 'version flags, conflict guard, econsim v3.2 / minw models, mainnet-form commit'


def q12(over):
    bad = []
    pr, sr = json.loads(text(over, 'pzrec')), json.loads(text(over, 'svrec'))
    if pr.get('kind') != 'gt_prize_v32_sim_preflight' or not pr.get('rounds'):
        bad.append('prize record kind / rounds')
    capv = min(10000, 32 * 1000) - 1
    for r in pr.get('rounds', []):
        if r['paid'] != min(r['prize'], capv) or r['carried'] != r['prize'] - r['paid']:
            bad.append(f'round {r["round"]}: paid {r["paid"]} of {r["prize"]}')
        if r['enter_in_opening_block_refused'] is not True or r['rs'] != r['opened_at'] + pr['dly'] or r['next_rs'] != r['draw_height'] + pr['dly']:
            bad.append(f'round {r["round"]}: entry delay')
        if r['entrants'] < 2 or r['tw'] == 0:
            bad.append(f'round {r["round"]}: not a game')
    if sr.get('kind') != 'gt_service_v31_sim_preflight' or len(sr.get('epochs', [])) < 2:
        bad.append('service record kind / epochs')
    if {e['W'] < e['minw'] for e in sr.get('epochs', [])} != {True, False}:
        bad.append('both sides of minw not exercised')
    for e in sr.get('epochs', []):
        if (e.get('burned', 0) > 0) != (e['W'] >= e['minw']):   # AUD1-S1: a subsidised epoch burns its treasury share
            bad.append(f'epoch minw {e["minw"]}: burned {e.get("burned")} at W {e["W"]}')
        if e['sponsor_refunded'] != (e['W'] < e['minw']) or e['docs'] < 2:
            bad.append(f'epoch minw {e["minw"]}: refunded {e["sponsor_refunded"]} at W {e["W"]}')
    for k in ('pzrec', 'svrec'):
        t = text(over, k)
        if re.search(r'[0-9a-f]{64}', t) or re.search(r'de[rt]o1[0-9a-z]{20,}', t) or '/Users/' in t or '/private/' in t:
            bad.append(f'{k}: a full id, an address or a local path')
    for k in ('install_storage_gas',):
        if not (0 < pr.get(k, 0) <= 18500 and 0 < sr.get(k, 0) <= 18500):
            bad.append('install storage gas missing or above the target')
    return not bad, bad or f'{len(pr["rounds"])} prize rounds and {len(sr["epochs"])} service epochs replay the v3.2 / v3.1 rules'


def q13(over):
    bad = []
    for live, md, words in (('pzl', 'pzmd', ('RA2-L1', 'RA-4', 'RA2-L2', 'RA-2', 'RA2-I1', 'RA2-I2', 'AUD1-P1', 'AUD1-P2', 'AUD1-P3')),
                            ('svl', 'svmd', ('RA2-SV-01', 'RA-1', 'RA2-SV-02', 'RA2-SV-03', 'RA2-SV-04', 'RA-4', 'RA-5', 'RA2-SV-05',
                                             'AUD1-S1', 'AUD1-S2', 'AUD1-S3', 'AUD1-S4'))):
        src, side = text(over, live), text(over, md)
        com = [l for l in src.split('\n') if l.strip().startswith(('/*', '//')) or (l.startswith('   ') and not re.match(r'\s*\d+ ', l))]
        com = [l for l in com if l.strip()]
        pos = 0
        for l in com:
            i = side.find(l, pos)
            if i < 0:
                bad.append(f'{md}: missing comment line {l[:50]!r}')
                break
            pos = i + len(l)
        bad += [f'{md}: no {w}' for w in words if w not in side]
    return not bad, bad or 'every live comment line is in its sidecar in order; every finding named'


def q14(over):
    """R34 independent audit round 1 (AUD1-*): the fixed lines and the client rules."""
    bad = []
    s = functions(text(over, 'sv'))
    c = lines(s['Commit'])
    if c.get(75) != 'IF HEX(HEXDECODE(h)) != h THEN GOTO 900' or 75 not in c or sorted(c).index(75) > sorted(c).index(80):
        bad.append('S3: Commit accepts a non-lower-case-hex h')
    if 'treasury' in s['Commit'] or c.get(250) != 'STORE("T" + ITOA(e), LOAD("T" + ITOA(e)) + f - r)' or \
            c.get(245) != 'STORE("F" + ITOA(e), LOAD("F" + ITOA(e)) + r)':
        bad.append('S1: Commit credits the fee to the treasury directly')
    st = lines(s['settle'])
    if st != {5: 'DIM t as Uint64', 10: 'LET t = LOAD("T" + ITOA(e))', 20: 'IF epool(e) > LOAD("F" + ITOA(e)) THEN GOTO 40',
              30: 'RETURN t', 40: 'STORE("burned", LOAD("burned") + t)', 50: 'RETURN 0'}:   # AUD6-S1: burn ALL of T when subsidised
        bad.append(f'S1: settle {st}')
    if lines(s['ClaimRebate']).get(99) != 'STORE("treasury", LOAD("treasury") + epool(e) - LOAD("Q" + ITOA(e)) + settle(e))' or \
            lines(s['Sweep']).get(100) != 'STORE("treasury", LOAD("treasury") + epool(e) - LOAD("Q" + ITOA(e)) + settle(e))':
        bad.append('S1: an epoch settles without settle()')
    if sum(v.count('settle(') for k, v in s.items() if k != 'settle') != 2:
        bad.append('S1: settle called other than once per settling path')
    if not (has(s['epopen'], 'STORE("T" + ITOA(e), 0)') and has(s['epopen'], 'STORE("F" + ITOA(e), 0)') and has(s['Initialize'], 'STORE("burned", 0)')):
        bad.append('S1: T/F/burned not opened')
    if 'burned' in s['WithdrawTreasury'] or any('"burned"' in v and 'SEND' in v for v in s.values()):
        bad.append('S1: burned spendable')
    if lines(s['Freeze']).get(18) != 'IF LOAD("minw") < 5 * LOAD("fee") * (100 + LOAD("boost")) / 100 THEN GOTO 900':
        bad.append('S2: Freeze does not tie minw to 5 boosted fees')
    f = lines(functions(text(over, 'pz'))['Fund'])
    if f.get(12) != 'IF LOAD("frozen") == 0 THEN GOTO 900':
        bad.append('P1: Fund accepted before Freeze')
    if f.get(14) != 'IF BLOCK_HEIGHT() > LOAD("rs") + LOAD("commitw") THEN GOTO 900':
        bad.append('P3: Fund accepted after the commit phase')
    cy = text(over, 'cycle')
    m = re.search(r"(?s)def m3_round\(self\):.*?\n    def ", cy)
    body = m.group(0) if m else ''
    if not re.search(r"\n        for n in self\.names:\n            num, salt = int\.from_bytes\(os\.urandom\(7\), 'big'\), gtlib\.new_password\(\)\n", body):
        bad.append('P2 client rule: (num, salt) not drawn fresh per wallet per Enter')
    if "if v32 and self.height() > rs + z['commitw']:" not in body or body.find("'Fund'") > body.find('self.flush_withdraws()'):
        bad.append('P1/P3: gt_cycle funds after the Withdraws or past the window')
    m2 = re.search(r"(?s)def m2_epoch\(self\):.*?\n    def ", cy)
    if not m2 or "self.plan.get('service_commits', 1)" not in m2.group(0):
        bad.append('S2: m2_epoch cannot reach minw (no service_commits)')
    return not bad, bad or 'AUD1 S1 burn-on-subsidy settle, S2 minw >= 5 boosted fees, S3 hex h, P1 Fund needs Freeze, P3 Fund window, P2 fresh-salt rule'


def q15(over):
    """R34 independent audit round 2 (AUD2-*): the fixed lines, the ringsize-2 client rule, the stated limits."""
    import types
    bad = []
    s = functions(text(over, 'sv'))
    sp = lines(s['Sponsor'])   # AUD2-S1 dust grief, restated by AUD6-S1: bounded by a one-fee floor, before any STORE
    if sp.get(20) != 'IF DEROVALUE() < LOAD("fee") THEN GOTO 900' or \
            min(k for k, v in sp.items() if v.startswith('STORE(')) < 20:
        bad.append('S1: Sponsor accepts less than one fee (dust grief)')
    c = lines(s['Commit'])
    if c.get(255) != 'IF w == f THEN GOTO 290' or 250 not in c or c.get(260) != 'IF EXISTS("ml" + SIGNER()) == 0 THEN GOTO 280':
        bad.append('S3: an unboosted Commit locks the stake')
    if lines(s['SetParams']).get(37) != 'IF minmat > 1000000000000 THEN GOTO 900':
        bad.append('S3: service minmat unbounded above')
    if lines(functions(text(over, 'pz'))['SetParams']).get(35) != \
            'IF rbond > 1000000000000 || commitw > 100000 || revealw > 100000 || boost > 1000 THEN GOTO 900':
        bad.append('P2: prize windows above 10^5')
    cy = text(over, 'cycle')
    if cy.count("'transfer'") != 1 or "self.wallet(n, 'transfer', q)" not in cy or 'scinvoke' in cy:
        bad.append('P1: a wallet transfer outside Cycle.send')
    sends = re.findall(r'self\.send\(([^\n]*)', cy)
    if len(sends) != 2 or "'ringsize': 2" not in sends[1] or "self.send(n, p, f'{key}.{entry}')" not in cy:
        bad.append(f'P1: send sites {len(sends)}')
    rs = re.findall(r"'ringsize':\s*(\w+)", cy)
    if rs != ['2', '2']:
        bad.append(f'P1: ringsize values {rs}')
    C = load(over, 'cycle', 'cycle_q15')
    got = []
    stub = types.SimpleNamespace(run=types.SimpleNamespace(state={'scids': {'prize': 'ab' * 32}}), gas_cache={},
                                 gas_estimate=lambda n, sc, p: {'gasstorage': 0}, other=lambda n: 'peer', balance=lambda n: 0,
                                 send=lambda n, p, what: got.append(p) or 'cd' * 32, confirm_wait=lambda n, t: None,
                                 fee_of=lambda n, t: 0, bh_of={}, fees=[], ev=lambda *a, **k: None, _unresolved=[])
    try:
        C.Cycle.call(stub, 'm1', 'prize', 'Enter', [C.arg_s('commit', '0' * 64)], dero=12000)
        C.Cycle.call(stub, 'm1', 'prize', 'Draw')
    except Exception as ex:  # noqa: BLE001
        bad.append(f'P1: Cycle.call not drivable: {type(ex).__name__}')
    if len(got) != 2 or any(p.get('ringsize') != 2 for p in got) or got[0]['transfers'][0].get('burn') != 12000:
        bad.append(f'P1: SC calls sent with ringsize {[p.get("ringsize") for p in got]}')
    pmd, smd = text(over, 'pzmd'), text(over, 'svmd')
    for w in ('AUD2-P1', 'AUD2-P2', '201,001', '- AUD2-P1 anonymous call: the header\'s "no participant loses principal" holds for signed calls only'):
        if w not in pmd:
            bad.append(f'prize sidecar: no {w}')
    for w in ('AUD2-S1', 'AUD2-S3', 'AUD2-P1', '- AUD2-P1 anonymous call:', 'the part burned is all of T<e>'):
        if w not in smd:
            bad.append(f'service sidecar: no {w}')
    return not bad, bad or 'AUD2 S1 Sponsor >= one fee (AUD6-S1 restatement), S3 no lock unboosted + minmat <= 10^12, P2 windows <= 10^5, P1 ringsize 2 on every SC send'


FREEZE19 = ('IF LOAD("minw") / (LOAD("fee") * (100 + LOAD("boost")) / 100) * (LOAD("fee") - LOAD("fee") * LOAD("rho") / 100)'
            ' < LOAD("fee") THEN GOTO 900')
UNLOCK15 = 'IF EXISTS("ml" + SIGNER()) == 0 THEN GOTO 30'


def q16(over):
    """R34 independent audit round 3 (AUD3-*): the fixed lines, the call-plan predicate, the client order, the sidecars."""
    bad = []
    s, z = functions(text(over, 'sv')), functions(text(over, 'pz'))
    fz = lines(s['Freeze'])
    if fz.get(19) != FREEZE19 or sorted(fz).index(19) > sorted(fz).index(20):
        bad.append('S1: Freeze does not price a capture at >= one fee (rho ignored)')
    for name, f in (('sv', s), ('pz', z)):
        if '"ml"' in f['StakeMAT']:
            bad.append(f'S2 {name}: StakeMAT stores a lock')
        u = lines(f['UnstakeMAT'])
        if u.get(15) != UNLOCK15 or not (sorted(u).index(15) < sorted(u).index(20)) or 30 not in u:
            bad.append(f'S2 {name}: UnstakeMAT does not skip a missing lock')
    c = lines(s['Commit'])
    if c.get(260) != 'IF EXISTS("ml" + SIGNER()) == 0 THEN GOTO 280' or c.get(280) != 'STORE("ml" + SIGNER(), e)':
        bad.append('S2 sv: a boosted Commit does not create the lock')
    if lines(z['Enter']).get(170) != 'STORE("ml" + SIGNER(), r)':
        bad.append('S2 pz: a boosted Enter does not lock')
    P = load(over, 'plan', 'plan_q16')
    key = b'\x01' * 33
    ms, ml = 'ms' + P._k(key), 'ml' + P._k(key)
    free = P.p_mat_unlocked({ms: 100, 'rd': 0}, 0, {}, key)[0]
    held = P.p_mat_unlocked({ms: 100, ml: 0, 'rd': 0}, 0, {}, key)[0]
    after = P.p_mat_unlocked({ms: 100, ml: 0, 'rd': 1}, 0, {}, key)[0]
    if not (free and not held and after):
        bad.append(f'S2 plan: p_mat_unlocked free {free} held {held} after {after}')
    cy = text(over, 'cycle')
    m3 = re.search(r"(?s)def m3_round\(self\):.*?\n    def ", cy)
    m2 = re.search(r"(?s)def m2_epoch\(self\):.*?\n    def ", cy)
    m3, m2 = (m3.group(0) if m3 else ''), (m2.group(0) if m2 else '')
    if not (0 < m3.find("self.wait_height(reveal_after(rs + z['commitw'], z['revealw']))") < m3.find("'prize', 'Reveal'")):
        bad.append('C1: m3_round reveals before the deadline is STABLE_LIMIT deep')
    if not (0 < m2.find('self.wait_height(max(chs) + REORG_DEPTH + 1)') < m2.find("'service', 'Notarize'")):
        bad.append('C1: m2_epoch notarizes before every Commit is STABLE_LIMIT deep')
    pmd, smd = text(over, 'pzmd'), text(over, 'svmd')
    for w in ('| AUD3-S2 (info)', '| AUD3-C1 (low, PLAUSIBLE)', 'TestR34dAud3PrizeStakeNoLockWithoutEnter', 'ml<signer> (only after a boosted Enter'):
        if w not in pmd:
            bad.append(f'prize sidecar: no {w!r}')
    for w in ('| AUD3-S1 (low)', '| AUD3-S2 (info)', '| AUD3-C1 (low, PLAUSIBLE)', 'TestR34dAud3SvcRhoPricedCapture',
              'Freeze 19 refuses a setting', 'unboosted Commit and StakeMAT itself lock nothing'):
        if w not in smd:
            bad.append(f'service sidecar: no {w!r}')
    return not bad, bad or 'AUD3 S1 Freeze prices a capture at >= one fee, S2 no StakeMAT lock (both), plan predicate, C1 client order, sidecars'


def q17(over):
    """R34 independent audit round 4 (AUD4-*): the fixed lines, the stored-window helper (driven), client order, sidecars."""
    bad = []
    z = functions(text(over, 'pz'))
    m = re.fullmatch(r'STORE\("revealw", (\d+)\)', lines(z['Initialize']).get(40, ''))
    if not m or int(m.group(1)) < 11:
        bad.append(f'P2: Initialize 40 default revealw {lines(z["Initialize"]).get(40)!r} below 11')
    sp = lines(z['SetParams']).get(30, '')
    if 'revealw < 11 ||' not in sp:
        bad.append(f'P2: SetParams 30 does not refuse revealw < 11: {sp!r}')
    e = lines(z['Enter'])
    if e.get(165) != 'IF w == a THEN GOTO 180' or not (sorted(e).index(160) < sorted(e).index(165) < sorted(e).index(170)):
        bad.append('P1: Enter locks the stake when the boost adds no weight')
    C = load(over, 'cycle', 'cycle_q17')
    plan = {'rbond': 10000, 'commitw': 20, 'revealw': 20, 'maxn': 32}
    got = C.prize_windows(plan, {'commitw': 30, 'revealw': 25})
    if (got.get('commitw'), got.get('revealw'), got.get('rbond')) != (30, 25, 10000) or plan['revealw'] != 20:
        bad.append(f'P2 client: stored windows do not override the plan: {got}')
    for sk in ({'commitw': 20, 'revealw': 10}, {'commitw': 20}, {}):
        try:
            C.prize_windows(plan, sk)
            bad.append(f'P2 client: stored {sk} accepted')
        except ValueError:
            pass
    cy = text(over, 'cycle')
    m3 = re.search(r"(?s)def m3_round\(self\):.*?\n    def ", cy)
    m2 = re.search(r"(?s)def m2_epoch\(self\):.*?\n    def ", cy)
    m3, m2 = (m3.group(0) if m3 else ''), (m2.group(0) if m2 else '')
    if not (0 < m3.find("z = prize_windows(self.P['prize'], v)") < m3.find("'prize', 'Enter'")) or "z = self.P['prize']" in m3:
        bad.append('P2 client: m3_round acts on the plan windows, not the stored ones')
    if not (0 < m2.find("gtlib.commit_num(time.time_ns(), f'{n}:{i}')[:32]") < m2.find("'service', 'Commit'")):
        bad.append('S2 client: m2_epoch does not make a fresh doc per Commit')
    pmd, smd = text(over, 'pzmd'), text(over, 'svmd')
    for w in ('| AUD4-P1 (info)', '| AUD4-P2 (low, PLAUSIBLE)', 'TestR34dAud4PrizeUnboostedEnterNoLock', 'TestR34dAud4PrizeRevealwFloor',
              'Enter 165: `IF w == a THEN GOTO 180`', 'SetParams 30: `revealw < 11` refused'):
        if w not in pmd:
            bad.append(f'prize sidecar: no {w!r}')
    for w in ('| AUD4-S1 (info)', '| AUD4-S2 (info, ACCEPTED)', 'TestR34dAud4SvcSidecarInvariant', 'TestR34dAud4SvcCrossDeploymentBounded',
              'DERO held == treasury + burned +\nevery unsettled T<e>', '- AUD4-S2 cross-deployment authorship (ACCEPTED)'):
        if w not in smd:
            bad.append(f'service sidecar: no {w!r}')
    return not bad, bad or 'AUD4 P2 revealw >= 11 (default and SetParams) + stored-window client, P1 no lock unboosted, S1 invariant, S2 stated + fresh doc'



def q18(over):
    """R34 independent audit round 5 (AUD5-*): the own-rebate-part rule (lines + econsim, driven), the gas test, sidecars."""
    bad = []
    s = functions(text(over, 'sv'))
    c, cr = lines(s['Commit']), lines(s['ClaimRebate'])
    if c.get(182) != 'STORE("f" + k, 0)' or c.get(195) != 'STORE("f" + k, LOAD("f" + k) + r)' or \
            not (sorted(c).index(170) < sorted(c).index(182) < sorted(c).index(195) < sorted(c).index(230)):
        bad.append('S1: Commit does not record the payer\'s own rebate parts f<e>:<signer>')
    if cr.get(80) != 'LET pp = epool(e) - LOAD("F" + ITOA(e))' or cr.get(94) != 'LET pay = pay + LOAD("f" + k)' or \
            not (sorted(cr).index(93) < sorted(cr).index(94) < sorted(cr).index(95)):
        bad.append('S1: ClaimRebate shares more than the subsidy part by boosted weight, or omits the own part')
    E = load(over, 'econ', 'econ_q18')
    sp = {'rho': 50, 'boost': 100}
    got = E.m2_rebate_share(sp, [1000] * 9 + [10000], [False] * 9 + [True], minw=10000)
    if got != [500] * 9 + [5000]:
        bad.append(f'S1 econsim: an unsubsidised boosted payer moves others\' rebate parts {got}')
    got = E.m2_rebate_share(sp, [1000] * 10, [False] * 9 + [True], sponsor=1000000, minw=10000, known_sponsor=1000000)
    if got != [91409] * 9 + [182318]:
        bad.append(f'S1 econsim: the subsidy is not shared by boosted weight {got}')
    if E.m2_rebate_share(sp, [1000] * 9 + [10000], [False] * 9 + [True]) == [500] * 9 + [5000]:
        bad.append('S1 econsim: the v3 rule (minw=None) changed')
    G = load(over, 'gtlib', 'gtlib_q18')
    key = bytes([2]) + bytes(range(1, 33))
    k = '13:' + G.go_render(key)
    v31 = {'epoch': 100, 'ver': 31, 'minw': 10000, 'W13': 20000, 'P13': 5000, 'F13': 5000, 'S13': 0,
           f'w{k}': 20000 * 2 // 3, f'f{k}': 2500}     # an unsubsidised epoch: the boosted owner's own parts only
    ok31, _, pay31 = G.rebate_claimable(v31, 13, key, 1401)
    sub = dict(v31, P13=1005000, S13=1000000)            # a known 1,000,000 at W >= minw: own + 1,000,000 * w / W
    _, _, pays = G.rebate_claimable(sub, 13, key, 1401)
    _, _, pay3 = G.rebate_claimable({kk: vv for kk, vv in v31.items() if kk != 'ver'}, 13, key, 1401)
    if not ok31 or pay31 != 2500 or pays != 2500 + 1000000 * (20000 * 2 // 3) // 20000 or pay3 != 5000 * (20000 * 2 // 3) // 20000:
        bad.append(f'S1 client: gtlib.rebate_claimable v3.1 pay {pay31} / {pays} (v3 rule {pay3})')
    g = text(over, 'gas')
    m = re.search(r'(?s)func TestR34cPrizeV32Gas\(.*?\n}\n', g)
    body = m.group(0) if m else ''
    if 'nums[63] = 63500' not in body or 'w.readU(pz, "win0") != 63' not in body or 'g[0] >= vComputeLimit' not in body:
        bad.append('P1: TestR34cPrizeV32Gas does not measure the worst case (last entry wins) or assert the limit')
    pmd, smd = text(over, 'pzmd'), text(over, 'svmd')
    for w in ('| AUD5-P1 (info)', 'Draw worst case (64 revealed, winner j = 63) 7,120,000 compute (71.2 %)', 'TestR34dAud5PrizeDrawWorstGas'):
        if w not in pmd:
            bad.append(f'prize sidecar: no {w!r}')
    if '3,325,800 compute (33.3 %)' in pmd:
        bad.append('prize sidecar: the near-best-case Draw gas is still stated as the 64-entry figure')
    for w in ('| AUD5-S1 (low)', 'TestR34dAud5SvcOwnerBoostWashBounded', 'TestR34dAud5SvcSubsidyStillBoosted',
              'only the subsidy part', 'own rebate parts'):
        if w not in smd:
            bad.append(f'service sidecar: no {w!r}')
    if 'holds for EVERY party, the owner included: the f - r part of a subsidised epoch' in smd:
        bad.append('service sidecar: the unqualified owner-included statement is back')
    return not bad, bad or 'AUD5 S1 own rebate part + subsidy-only boost (lines, econsim driven), P1 worst-case gas test + restated sidecar'


def q19(over):
    """R34 independent audit round 6 (AUD6-S1): burn all of T in a subsidised epoch, the one-fee Sponsor floor."""
    bad = []
    s = functions(text(over, 'sv'))
    st = lines(s['settle'])
    if st.get(20) != 'IF epool(e) > LOAD("F" + ITOA(e)) THEN GOTO 40' or st.get(30) != 'RETURN t' or \
            st.get(40) != 'STORE("burned", LOAD("burned") + t)' or st.get(50) != 'RETURN 0' or len(st) != 6:
        bad.append(f'S1: settle does not burn all of T<e> in a subsidised epoch {st}')
    sp = lines(s['Sponsor'])
    if sp.get(20) != 'IF DEROVALUE() < LOAD("fee") THEN GOTO 900' or 'DEROVALUE() == 0' in s['Sponsor'] or \
            min(k for k, v in sp.items() if v.startswith('STORE(')) < 20:
        bad.append('S1: Sponsor accepts less than one fee, or checks it after a STORE')
    rt = text(over, 'svtest')
    if 'bm += w.readU(r.sc, fmt.Sprintf("T%d", e))' not in rt or 'if x > T {' in rt:
        bad.append('S1: the random model does not burn all of T<e>')
    if 'uint64(250+rng.Intn(4751))' not in rt or '(err == nil) != (amt >= 250)' not in rt:
        bad.append('S1: the random test does not check the Sponsor floor')
    r6 = text(over, 'r6')
    for w in ('if extra > stated {', 'stated := int64(sub) - int64(n)*int64(1000-r)', 'o.honestEach != rv.honestEach',
              'base.honestEach != want', 'o.burned != o.T', 'w.mustFail(sv.sc, "Sponsor", "grief", 999, nil'):
        if w not in r6:
            bad.append(f'S1 regression: no {w!r}')
    sr = json.loads(text(over, 'svrec'))
    for e in sr.get('epochs', []):
        if e['W'] >= e['minw'] and (e.get('treasury') != 0 or e.get('burned', 0) <= 0):
            bad.append(f'S1 pre-flight: a subsidised epoch paid the treasury {e.get("treasury")} (burned {e.get("burned")})')
        if e.get('held_end') != e.get('treasury', 0) + e.get('burned', 0):
            bad.append(f'S1 pre-flight: held {e.get("held_end")} != treasury + burned')
    smd = text(over, 'svmd')
    for w in ('| AUD6-S1 (low)', 'TestR34eAud6SvcOwnerSubsidisedWashBounded', 'TestR34eAud6SvcSponsorFloorGriefBounded',
              '- AUD6-S1 one-fee sponsorship (ACCEPTED)', 'the part burned is all of T<e>'):
        if w not in smd:
            bad.append(f'service sidecar: no {w!r}')
    if 'the f - r part of its fees is\n  burned up to the subsidy shared' in smd or 'net MAX(0, S - T)' in smd.split('## Independent audit round 6')[-1]:
        bad.append('service sidecar: the MIN(T, subsidy) owner statement is still stated as the rule')
    return not bad, bad or 'AUD6 S1 subsidised epoch burns all of T, Sponsor >= one fee, model + regression + record + sidecar'



def q20(over):
    """R34 independent audit round 7 (AUD7-S1): the stated contested-doc count is the measured one and is pinned."""
    bad = []
    raw = text(over, 'svmd')
    smd = ' '.join(raw.split())
    i = raw.find('Invariants (TestR34cSvcV31Random')
    inv = ' '.join(raw[i:].split('\n\n')[0].split()) if i >= 0 else ''
    if '16-18 contested' in inv or '(14 and 13 contested docs, seeds 34 / 3401;' not in inv:
        bad.append(f'service sidecar Invariants paragraph: not the measured 14 / 13 contested docs {inv[-200:]!r}')
    if '| AUD7-S1 (info)' not in smd:
        bad.append("service sidecar: no '| AUD7-S1 (info)'")
    rt = text(over, 'svtest')
    for w in ('contested[seed] = ties', 'inv = inv[i:]', 'strings.Fields(inv)', 'os.ReadFile("../gametheory/contracts/r34/gt_service_v31.md")',
              'want := fmt.Sprintf("(%d and %d contested docs, seeds 34 / 3401;", contested[34], contested[3401])',
              'if !strings.Contains(strings.Join(strings.Fields(inv), " "), want) {'):
        if w not in rt:
            bad.append(f'AUD7-S1 pin: no {w!r} in the random test')
    return not bad, bad or 'AUD7-S1 sidecar states the measured 14 / 13 contested docs, pinned by TestR34cSvcV31Random'

KATS = [('Q1', q1), ('Q2', q2), ('Q3', q3), ('Q4', q4), ('Q5', q5), ('Q6', q6), ('Q7', q7), ('Q8', q8), ('Q9', q9),
        ('Q10', q10), ('Q11', q11), ('Q12', q12), ('Q13', q13), ('Q14', q14), ('Q15', q15), ('Q16', q16), ('Q17', q17),
        ('Q18', q18), ('Q19', q19), ('Q20', q20)]
MUTATIONS = [  # (KAT, file key, old, new, what)
    ('Q1', 'pzl', '300 LET paid = MIN(prize, MIN(LOAD("rbond"), LOAD("maxn") * LOAD("fee")))\n', '300 LET paid = prize\n', 'the live source edited'),
    ('Q1', 'svl', '120 IF LOAD("d" + doc) <= c THEN GOTO 900\n', '120 IF LOAD("d" + doc) < c THEN GOTO 900\n', 'the live service edited'),
    ('Q2', 'pz', '110 IF HEX(SHA256(ITOA(num) + ":" + salt + ":" + ADDRESS_STRING(SIGNER()))) != LOAD("h" + q) THEN GOTO 900\n', '110 IF HEX(SHA256(ITOA(num) + ":" + salt)) != LOAD("h" + q) THEN GOTO 900\n', 'an unlisted function changed (Reveal loses P3)'),
    ('Q2', 'sv', '10 IF EXISTS("ms" + a) == 0 THEN GOTO 40\n', '10 IF EXISTS("ms" + a) == 1 THEN GOTO 40\n', 'boosted() changed'),
    ('Q3', 'pz', 'LOAD("maxn") * LOAD("fee")) - 1)\n', 'LOAD("maxn") * LOAD("fee")))\n', 'the v3.1 cap back (net 0)'),
    ('Q3', 'pz', '18 IF MIN(LOAD("rbond"), LOAD("maxn") * LOAD("fee")) < 2 THEN GOTO 900\n', '', 'a cap of 1 frozen (pays 0)'),
    ('Q4', 'pz', '37 IF minmat == 0 || minmat > 1000000000000 THEN GOTO 900\n', '', 'minmat 0 accepted'),
    ('Q5', 'pz', '65 IF BLOCK_HEIGHT() < LOAD("rs") THEN GOTO 900\n', '', 'Enter in the opening block'),
    ('Q5', 'pz', '420 STORE("rs", BLOCK_HEIGHT() + LOAD("dly"))\n', '420 STORE("rs", BLOCK_HEIGHT())\n', 'Draw opens the round in its own block'),
    ('Q5', 'pz', '30 IF dly > 1000 THEN GOTO 900\n', '', 'SetDelay unbounded'),
    ('Q6', 'pz', '174 LET prize = prize - LOAD("fk" + ITOA(r))\n', '', 'refundable funds also carried (paid twice)'),
    ('Q6', 'pz', '110 SEND_DERO_TO_ADDRESS(SIGNER(), a)\n', '110 SEND_DERO_TO_ADDRESS(LOAD("owner"), a)\n', 'refund paid to the owner'),
    ('Q6', 'pz', '90 STORE(k, 0)\n100 STORE("rf"', '100 STORE("rf"', 'refund not zeroed (repeatable)'),
    ('Q6', 'pz', '22 IF IS_ADDRESS_VALID(SIGNER()) == 0 THEN GOTO 30\n', '', 'anonymous funds recorded as refundable'),
    ('Q7', 'pz', '67 IF LOAD("frozen") != 0 THEN GOTO 900\n', '', 'prize: staked MAT sweepable after Freeze'),
    ('Q7', 'sv', '65 IF LOAD("frozen") != 0 THEN GOTO 900\n', '', 'service: staked MAT sweepable after Freeze'),
    ('Q7', 'sv', '35 IF nomat() != 0 THEN GOTO 900\n40 IF STRLEN(scidhex) != 64 THEN GOTO 900\n50 LET a', '40 IF STRLEN(scidhex) != 64 THEN GOTO 900\n50 LET a', 'service SweepAsset without nomat (RA2-SV-03)'),
    ('Q7', 'sv', '35 IF HEXDECODE(scidhex) == HEXDECODE("0000000000000000000000000000000000000000000000000000000000000000") THEN GOTO 900\n40 STORE("mat"', '40 STORE("mat"', 'zero id accepted (RA2-SV-04)'),
    ('Q8', 'sv', '120 IF LOAD("d" + doc) < c THEN GOTO 900\n', '120 IF LOAD("d" + doc) <= c THEN GOTO 900\n', 'the v3 reveal-order rule back'),
    ('Q8', 'sv', '220 STORE("by" + doc, "")\n', '220 STORE("by" + doc, SIGNER())\n', 'a tie names the last revealer'),
    ('Q9', 'sv', '20 RETURN LOAD("P" + ITOA(e)) - LOAD("S" + ITOA(e))\n', '20 RETURN LOAD("P" + ITOA(e))\n', 'the subsidy paid below minw'),
    ('Q9', 'sv', '80 LET pp = epool(e) - LOAD("F" + ITOA(e))\n', '80 LET pp = LOAD("P" + ITOA(e)) - LOAD("F" + ITOA(e))\n', 'ClaimRebate ignores minw'),
    ('Q9', 'sv', '110 STORE("Q" + ITOA(e), epool(e))\n', '110 STORE("Q" + ITOA(e), LOAD("P" + ITOA(e)))\n', 'Sweep takes the sponsor part'),
    ('Q9', 'sv', '60 IF LOAD("W" + ITOA(e)) >= LOAD("minw") THEN GOTO 900\n', '60 IF LOAD("W" + ITOA(e)) != 0 THEN GOTO 900\n', 'refund only at W 0 (v3)'),
    ('Q10', 'cap', '"r34/gt_prize_v32.bas": 18500', '"r34/gt_prize_v32.bas": 25000', 'the v3.2 target above 18,500'),
    ('Q10', 'cap', '"r34/gt_service_v31.bas": 18500}', '}', 'v3.1 has no install target'),
    ('Q11', 'cycle', "PRIZE_VERSIONS = {'v3.1': 'gt_prize.bas', 'v3.2': 'r34/gt_prize_v32.bas'}", "PRIZE_VERSIONS = {'v3.1': 'r34/gt_prize_v32.bas', 'v3.2': 'r34/gt_prize_v32.bas'}", 'the default changed to the new contract'),
    ('Q11', 'cycle', '    return had if had != f else None\n', '    return None\n', 'an SCID reused across versions'),
    ('Q11', 'econ', "        paid = min(prize, min(rev, p['maxn'] * p.get('fee', M3_DEFAULTS['fee'])) - 1)\n", "        paid = min(prize, rev, p['maxn'] * p.get('fee', M3_DEFAULTS['fee']))\n", 'econsim v3.2 without the strict cap'),
    ('Q11', 'econ', '    if minw is not None and W < minw:\n        P -= known_sponsor\n', '', 'econsim ignores minw'),
    ('Q11', 'gtlib', "    return hashlib.sha256(f'{doc}:{mainnet_form(address)}:{salt}'.encode()).hexdigest()", "    return hashlib.sha256(f'{doc}:{address}:{salt}'.encode()).hexdigest()", 'a deto1 commit (RA2-SV-05)'),
    ('Q12', 'pzrec', '"paid": 9999,\n   "prize": 10000,', '"paid": 10000,\n   "prize": 10000,', 'a v3.1-cap payout recorded'),
    ('Q12', 'pzrec', '"enter_in_opening_block_refused": true,\n   "entrants": 2,\n   "next_rs": 164', '"enter_in_opening_block_refused": false,\n   "entrants": 2,\n   "next_rs": 164', 'an opening-block Enter accepted'),
    ('Q12', 'svrec', '"sponsor_refunded": true', '"sponsor_refunded": false', 'a below-minw sponsor kept out'),
    ('Q13', 'svmd', '- RA2-SV-05 client rule', '- client rule', 'a finding not named in the sidecar'),
    ('Q12', 'svrec', '"burned": 5000', '"burned": 0', 'a subsidised epoch paid its treasury share to the owner'),
    ('Q14', 'sv', '75 IF HEX(HEXDECODE(h)) != h THEN GOTO 900\n', '', 'AUD1-S3: upper-case h accepted'),
    ('Q14', 'sv', '250 STORE("T" + ITOA(e), LOAD("T" + ITOA(e)) + f - r)\n', '250 STORE("treasury", LOAD("treasury") + f - r)\n', 'AUD1-S1: fees straight to the treasury'),
    ('Q14', 'sv', '20 IF epool(e) > LOAD("F" + ITOA(e)) THEN GOTO 40\n', '20 IF epool(e) < LOAD("F" + ITOA(e)) THEN GOTO 40\n', 'AUD1-S1: settle burns the wrong epochs'),
    ('Q15', 'sv', '20 IF DEROVALUE() < LOAD("fee") THEN GOTO 900\n', '20 IF DEROVALUE() == 0 THEN GOTO 900\n', 'AUD2-S1/AUD6-S1: a 1-atomic sponsorship accepted again'),
    ('Q15', 'sv', '20 IF DEROVALUE() < LOAD("fee") THEN GOTO 900\n30 LET e = BLOCK_HEIGHT() / LOAD("epoch")\n40 IF roll(e) != 0 THEN GOTO 900\n70 STORE("P" + ITOA(e), LOAD("P" + ITOA(e)) + DEROVALUE())\n',
     '30 LET e = BLOCK_HEIGHT() / LOAD("epoch")\n40 IF roll(e) != 0 THEN GOTO 900\n70 STORE("P" + ITOA(e), LOAD("P" + ITOA(e)) + DEROVALUE())\n80 IF DEROVALUE() < LOAD("fee") THEN GOTO 900\n', 'AUD6-S1: the floor checked after the pool STORE'),
    ('Q15', 'sv', '255 IF w == f THEN GOTO 290\n', '', 'AUD2-S3: an unboosted Commit locks the stake'),
    ('Q15', 'sv', '37 IF minmat > 1000000000000 THEN GOTO 900\n', '', 'AUD2-S3: service minmat unbounded'),
    ('Q15', 'pz', 'commitw > 100000 || revealw > 100000', 'commitw > 1000000 || revealw > 1000000', 'AUD2-P2: the 10^6 windows back'),
    ('Q15', 'cycle', "p = {'scid': scid, 'ringsize': 2, 'sc_rpc'", "p = {'scid': scid, 'ringsize': 16, 'sc_rpc'", 'AUD2-P1: SC calls sent anonymously (ring 16)'),
    ('Q15', 'cycle', "p = {'scid': scid, 'ringsize': 2, 'sc_rpc'", "p = {'scid': scid, 'sc_rpc'", 'AUD2-P1: SC calls without a ring size (wallet default)'),
    ('Q15', 'cycle', "'ringsize': 2, 'transfers': []}, f'{key}.install')", "'transfers': []}, f'{key}.install')", 'AUD2-P1: install without ring size 2'),
    ('Q15', 'pzmd', '- AUD2-P1 anonymous call', '- anonymous call', 'AUD2-P1 not stated in the prize sidecar'),
    ('Q15', 'svmd', 'the part burned is all of T<e>', 'the part burned is MIN(T<e>, epool(e) - F<e>)', 'the AUD2-S1 MIN rule stated again in the service sidecar'),
    ('Q15', 'svmd', '- AUD2-P1 anonymous call:', '- anonymous call:', 'AUD2-P1 not stated in the service sidecar'),
    ('Q14', 'sv', 'LOAD("Q" + ITOA(e)) + settle(e))\n110', 'LOAD("Q" + ITOA(e)))\n110', 'AUD1-S1: Sweep does not settle T'),
    ('Q14', 'sv', '18 IF LOAD("minw") < 5 * LOAD("fee") * (100 + LOAD("boost")) / 100 THEN GOTO 900\n', '', 'AUD1-S2: minw unrelated to fee'),
    ('Q14', 'sv', '18 IF LOAD("minw") < 5 * LOAD("fee")', '18 IF LOAD("minw") < 1 * LOAD("fee")', 'AUD1-S2: one Commit reaches minw'),
    ('Q14', 'pz', '12 IF LOAD("frozen") == 0 THEN GOTO 900\n14', '14', 'AUD1-P1: Fund before Freeze'),
    ('Q14', 'pz', '14 IF BLOCK_HEIGHT() > LOAD("rs") + LOAD("commitw") THEN GOTO 900\n', '', 'AUD1-P3: Fund in the reveal phase'),
    ('Q14', 'cycle', "        for n in self.names:\n            num, salt = int.from_bytes(os.urandom(7), 'big'), gtlib.new_password()\n", "        num, salt = int.from_bytes(os.urandom(7), 'big'), gtlib.new_password()\n        for n in self.names:\n", 'AUD1-P2: one (num, salt) reused by every wallet'),
    ('Q14', 'cycle', "        k = max(1, int(self.plan.get('service_commits', 1)))\n", "        k = 1\n", 'AUD1-S2: m2_epoch fixed at one commit'),
    ('Q13', 'pzmd', '   Gas bound: at most maxn (<= 64) entries per round (the draw loop is O(n)).\n', '', 'a header line dropped from the prize sidecar'),
    ('Q13', 'svmd', '// R34 SV-01: commit to a document (fee and rebate weight here); see the header for h\n', '', 'a comment line dropped from the sidecar'),
    ('Q16', 'sv', '19 ' + FREEZE19 + '\n', '', 'AUD3-S1: Freeze ignores rho again'),
    ('Q16', 'sv', '* LOAD("rho") / 100) < LOAD("fee") THEN GOTO 900', '* LOAD("rho") / 100) < 0 THEN GOTO 900', 'AUD3-S1: a zero capture price accepted'),
    ('Q16', 'sv', '90 STORE("ms" + SIGNER(), s + v)\n', '90 STORE("ms" + SIGNER(), s + v)\n100 STORE("ml" + SIGNER(), BLOCK_HEIGHT() / LOAD("epoch"))\n', 'AUD3-S2: service StakeMAT locks again'),
    ('Q16', 'pz', '90 STORE("ms" + SIGNER(), s + v)\n', '90 STORE("ms" + SIGNER(), s + v)\n100 STORE("ml" + SIGNER(), LOAD("rd"))\n', 'AUD3-S2: prize StakeMAT locks again'),
    ('Q16', 'sv', '15 ' + UNLOCK15 + '\n', '', 'AUD3-S2: service UnstakeMAT LOADs a missing ml'),
    ('Q16', 'pz', '15 ' + UNLOCK15 + '\n', '', 'AUD3-S2: prize UnstakeMAT LOADs a missing ml'),
    ('Q16', 'sv', '260 IF EXISTS("ml" + SIGNER()) == 0 THEN GOTO 280\n', '260 IF EXISTS("ml" + SIGNER()) == 0 THEN GOTO 290\n', 'AUD3-S2: a first boosted Commit sets no lock'),
    ('Q16', 'plan', "    if 'ml' + _k(key) not in v:\n        return (s > 0, f'MAT staked {s}, no boosted Enter lock')\n", '', 'AUD3-S2: the plan treats a missing ml as round 0'),
    ('Q16', 'cycle', '            self.wait_height(max(chs) + REORG_DEPTH + 1)\n', '            pass\n', 'AUD3-C1: Notarize right after the Commit'),
    ('Q16', 'svmd', '| AUD3-S1 (low)', '| (low)', 'AUD3-S1 not named in the service sidecar'),
    ('Q17', 'pz', '40 STORE("revealw", 20)\n', '40 STORE("revealw", 10)\n', 'AUD4-P2: the default revealw 10 back'),
    ('Q17', 'pz', 'commitw == 0 || revealw < 11 ||', 'commitw == 0 || revealw == 0 ||', 'AUD4-P2: SetParams accepts revealw 1'),
    ('Q17', 'pz', '165 IF w == a THEN GOTO 180\n', '', 'AUD4-P1: an unboosted Enter locks the stake'),
    ('Q17', 'cycle', '    reveal_after(0, rw)\n    return dict(plan', '    return dict(plan', 'AUD4-P2: a stored revealw 10 accepted by the client'),
    ('Q17', 'cycle', '    return dict(plan, commitw=cw, revealw=rw)\n', '    return dict(plan)\n', 'AUD4-P2: the plan windows override the stored ones'),
    ('Q17', 'cycle', "            z = prize_windows(self.P['prize'], v)", "            z = self.P['prize']; prize_windows(self.P['prize'], v)", 'AUD4-P2: m3_round acts on the plan windows'),
    ('Q17', 'cycle', "gtlib.commit_num(time.time_ns(), f'{n}:{i}')[:32]", "'fixed-doc'", 'AUD4-S2: m2_epoch reuses one doc'),
    ('Q17', 'svmd', 'DERO held == treasury + burned +\nevery unsettled T<e>', 'DERO held == treasury +\nevery epoch', 'AUD4-S1: the wrong invariant back'),
    ('Q17', 'pzmd', '| AUD4-P1 (info)', '| (info)', 'AUD4-P1 not named in the prize sidecar'),
    ('Q17', 'svmd', '- AUD4-S2 cross-deployment authorship (ACCEPTED)', '- cross-deployment authorship', 'AUD4-S2 not stated in the service sidecar'),
    ('Q18', 'sv', '80 LET pp = epool(e) - LOAD("F" + ITOA(e))\n', '80 LET pp = epool(e)\n', 'AUD5-S1: the whole pool shared by boosted weight again'),
    ('Q18', 'sv', '94 LET pay = pay + LOAD("f" + k)\n', '', 'AUD5-S1: the own rebate part not paid'),
    ('Q18', 'sv', '195 STORE("f" + k, LOAD("f" + k) + r)\n', '195 STORE("f" + k, LOAD("f" + k) + w * LOAD("rho") / 100)\n', 'AUD5-S1: the own part credited by boosted weight'),
    ('Q18', 'econ', '        return [o + x * wi // W if W else 0 for o, wi in zip(own, w)]\n', '', 'AUD5-S1: econsim v3.1 shares the whole pool by weight'),
    ('Q18', 'econ', '        x = P - sum(own)\n', '        x = P\n', 'AUD5-S1: econsim pays the own part twice'),
    ('Q18', 'gas', '	nums[63] = 63500 // sd', '	nums[62] = 63500 // sd', 'AUD5-P1: the gas test picks a near-best case again'),
    ('Q18', 'pzmd', 'Draw worst case (64 revealed, winner j = 63) 7,120,000 compute (71.2 %)', 'Draw at 64 entries 3,325,800 compute (33.3 %)', 'AUD5-P1: the understated Draw gas back'),
    ('Q18', 'svmd', '| AUD5-S1 (low)', '| (low)', 'AUD5-S1 not named in the service sidecar'),
    ('Q18', 'gtlib', "    if int(v.get('ver', 0) or 0) == 31:\n", "    if False:\n", 'AUD5-S1 client: rebate_claimable predicts v3.1 claims with the v3 rule'),
    ('Q18', 'gtlib', "            int(v.get(f'f{k}', 0) or 0)\n", "            0\n", 'AUD5-S1 client: the own rebate part not predicted'),
    ('Q19', 'sv', '40 STORE("burned", LOAD("burned") + t)\n50 RETURN 0\n', '40 LET x = epool(e) - LOAD("F" + ITOA(e))\n50 IF x <= t THEN GOTO 70\n60 LET x = t\n70 STORE("burned", LOAD("burned") + x)\n80 RETURN t - x\n', 'AUD6-S1: the MIN(T, epool - F) burn back (owner f - r recoverable)'),
    ('Q19', 'sv', '40 STORE("burned", LOAD("burned") + t)\n50 RETURN 0\n', '40 STORE("burned", LOAD("burned") + t)\n50 RETURN t\n', 'AUD6-S1: a subsidised epoch also credits T to the treasury'),
    ('Q19', 'sv', '20 IF DEROVALUE() < LOAD("fee") THEN GOTO 900\n', '20 IF DEROVALUE() == 0 THEN GOTO 900\n', 'AUD6-S1: dust sponsorship accepted'),
    ('Q19', 'svtest', '				bm += w.readU(r.sc, fmt.Sprintf("T%d", e))\n', '				x, T := pool-F, w.readU(r.sc, fmt.Sprintf("T%d", e))\n				if x > T {\n					x = T\n				}\n				bm += x\n', 'AUD6-S1: the random model back to MIN'),
    ('Q19', 'r6', '					if extra > stated {\n', '					if extra > stated+1000000 {\n', 'AUD6-S1: the regression no longer asserts the stated bound'),
    ('Q19', 'svrec', '"burned": 5000,', '"burned": 1000,', 'AUD6-S1: the pre-flight record from the MIN rule (burned 1,000)'),
    ('Q19', 'svrec', '"sponsor_refunded": false,\n   "treasury": 0', '"sponsor_refunded": false,\n   "treasury": 4000', 'AUD6-S1: the subsidised pre-flight epoch paid the treasury'),
    ('Q19', 'svmd', '| AUD6-S1 (low)', '| (low)', 'AUD6-S1 not named in the service sidecar'),
    ('Q19', 'svmd', '- AUD6-S1 one-fee sponsorship (ACCEPTED)', '- one-fee sponsorship', 'the AUD6-S1 stated limit not stated'),
    ('Q20', 'svmd', '(14 and 13 contested\ndocs', '(16-18 contested\ndocs', 'AUD7-S1: the stale 16-18 count back'),
    ('Q20', 'svmd', '(14 and 13 contested\ndocs', '(14 and 12 contested\ndocs', 'AUD7-S1: the round-2 count stated'),
    ('Q20', 'svmd', '| AUD7-S1 (info)', '| (info)', 'AUD7-S1 not named in the service sidecar'),
    ('Q20', 'svtest', '		contested[seed] = ties\n', '', 'AUD7-S1: the random test no longer records the measured count'),
    ('Q20', 'svtest', '		inv = inv[i:]\n', '', 'AUD7-S1: the pin reads the whole sidecar (the table row satisfies it)'),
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
        print(f'\nr34 prize v3.2 / service v3.1 KATs: {len(KATS) - fails}/{len(KATS)} ok · mutations not run (a KAT failed)')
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
    print(f'\nr34 prize v3.2 / service v3.1 KATs: {len(KATS)}/{len(KATS)} ok · mutations proved {len(MUTATIONS) - missed}/{len(MUTATIONS)}')
    return 4 if missed else 0


if __name__ == '__main__':
    sys.exit(main())
