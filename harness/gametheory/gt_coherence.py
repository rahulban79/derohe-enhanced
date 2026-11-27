#!/usr/bin/env python3
"""gt_coherence.py — R34 WS1 (child rft §4 goal 6, §6 step G; D-GT-47/48, GT-B66/B84/B85): the R32–R34 objectives
O1..O9, the nine rules R1..R9 that keep them coherent and the KPIs K1..K5 as ONE machine-checked record.

  objectives  O1..O9 on four branches (A miners/hashrate, B security, C supply, D fairness/honesty) + the cross-links
  matrix      all 36 pairs Oi-Oj with a verdict: C complementary · N neutral · T tension. Every T names the rule
              R1..R9 that resolves it and the record fields that prove the rule holds NOW (a check of this tool, a
              field of a mainnet record). A field whose record is missing is UNMEASURED, never true and never 0.
  checks      OC1..OC8 (the KAT harness/kat/test_gt_objective_coherence_r34.py plants one defect and one mutation each):
                OC1 every 'value to miners' KPI counts only fees + external payouts (internal prize/bounty moves = 0):
                    the static definition AND the K1 block of the WS2 record (it must declare 'counts' and/or
                    'components' inside fees + external payouts, components sum to its value, ours + external = value);
                    no K1 record is PENDING (UNMEASURED, never proven); a refused K1 is rendered REFUSED, not its figure
                OC2 no APR / yield / rate string next to a lock figure (NO-GO N5, ALT-N5-a): APR/APY/yield/interest,
                    'N % annually / monthly / each year / a month', 'earn(s) N %', 'returns N %', 'N % return'
                OC3 gt_pool (every version in gametheory/contracts): burn only on Register / Fund / penalty paths, never
                    reached from Claim or Unlock; Unlock sends the stake s in full
                OC4 every lock, value and auditor KPI carries the ours / external split (R5) and the split adds up:
                    ours + external = value (K1..K3), external = value (K4, K5 count outside identities only)
                OC5 the econsim lock gates (names '[lock_*]' / '[o9_*]', WS4) exist and PASS
                OC6 no operator Lock in a playbook path without the R4 guard, and the pool record: operator stake = 0
                    while external members are credited (WS5). Enforcement, not text (parsed with ast over
                    playbooks/**/*.py and harness/gametheory/**/*.py): every call with a 'Lock' literal argument sits in
                    the body of an `if` whose test calls a guard (r4_lock_allowed / r4_gate / r4), or after an earlier
                    `if not <guard result>: raise|return|continue|break` in the same function; a comment never counts
                OC7 no page / rft / mirror string claims an emission, total_supply, plain 'supply' (say circulating) or
                    inflation reduction, or deflation, from locks or burns; a negation counts only when it governs the
                    claim verb (within its clause), never anywhere in the sentence; quoted speech ("...") is skipped
                OC8 no hashrate-gain claim (a hashrate + a rise word + a % figure) without the WS2 detectability >= its
                    threshold; a fact verb (measured, observed, rose, grew, ...) is a claim whatever the hedges; without
                    one only a bound / modal hedge (cap, bound, at most, would, could, only if, UNMEASURED) exempts it
              A check whose input is not yet in the tree (OC5 without lock gates, OC6 without the guard) is PENDING with
              the missing piece named: the KAT passes, G37 does not.
  KPIs        K1 recurring value to miners (% of the block reward; fees + external payouts) · K2 DERO locked in our
              contracts (circulating supply held, NOT emission) · K3 burned per day against one day's emission · K4
              external auditors · K5 external participation; each with ours / external and an honest baseline read
              from a record or an rft line. Records read (all optional; a missing one renders UNMEASURED):
                harness/runtime/gt_omv_mainnet.json              WS2  kpis.K1, detectability, threshold
                harness/runtime/gt_audit_verify_mainnet.json     WS3  ok (independent re-check of headers/emission)
                harness/runtime/gt_auditor_identity_mainnet.json WS3  ok, kpis.K4
                harness/runtime/gt_supply_lock_mainnet.json      WS4  kpis.K2, kpis.K3, transfer_bound.ok
                harness/runtime/gt_pool_mainnet_*.json (newest)  WS5  r4.ok (else derived: credits vs our tags + stakes)
                harness/runtime/gt_external_mainnet.json         K5 and the K4 baseline (audit v3 accounts)
                harness/runtime/gt_status_mainnet.json           K2/K3 baselines (locked_stakes, burned), pool cap
                harness/runtime/gt_reward_static.json            the block reward and block time (K3 baseline)
              A record's KPI block: "kpis": {"K<n>": {"value": number, "unit": str, "ours": number|"UNMEASURED",
              "external": number|"UNMEASURED"}}.

  python3 -I harness/gametheory/gt_coherence.py           print the matrix, checks and KPIs (writes nothing)
  python3 -I harness/gametheory/gt_coherence.py --write   + harness/runtime/gt_objectives_mainnet.json (step G record)
  python3 -I harness/gametheory/gt_coherence.py --check   the committed record is current and private (KIT check)
exit 0 coherent (every T proven, every check PASS) · 6 sound but evidence UNMEASURED / PENDING · 4 a check FAILED or
the record would carry a private value · 3 (--check) the committed record is stale or missing
"""
import ast, datetime, glob, json, re, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
RT = 'harness/runtime'
OBJ_REL = f'{RT}/gt_objectives_mainnet.json'
UNM = 'UNMEASURED'
REC = {
    'omv': f'{RT}/gt_omv_mainnet.json',
    'audit_verify': f'{RT}/gt_audit_verify_mainnet.json',
    'auditor_identity': f'{RT}/gt_auditor_identity_mainnet.json',
    'supply_lock': f'{RT}/gt_supply_lock_mainnet.json',
    'external': f'{RT}/gt_external_mainnet.json',
    'status': f'{RT}/gt_status_mainnet.json',
    'reward': f'{RT}/gt_reward_static.json',
}
POOL_GLOB = f'{RT}/gt_pool_mainnet_*.json'
RFT = 'artifacts/dero-game-theory-rft.md'

# ───────────────────────────── the objective map ─────────────────────────────
BRANCHES = {'A': 'miners and hashrate', 'B': 'security', 'C': 'supply', 'D': 'fairness and honest accounting'}
OBJECTIVES = {   # id: (tree node, title, round, source in the child rft)
    'O1': ('A1', 'verified mining pool: more miners mine with the suite', 'R33', '§2 item 11(3)'),
    'O2': ('A2', 'real value to miners (fees + external payouts) is the only hashrate lever', 'R32a', '§4 goals 3 and 5'),
    'O3': ('A3', 'outside wallets and miners join the games', 'R33/R34', '§2 item 15; D-GT-45'),
    'O4': ('B1', 'the audit bounty pays for detection of bad blocks and emission', 'R32a/R33', '§2 item 10'),
    'O5': ('C1', 'burns remove DERO from circulation permanently', 'R33', '§2 item 11(1)'),
    'O6': ('D1', 'more DERO in the contracts earns more, the democratic basis kept (boost <= 2x, cap 30 %)', 'R33', '§2 item 11(4)'),
    'O7': ('D2', 'honest accounting: internal moves count 0, payoffs sum to minus the fees', 'R32a', '§4 goal 5'),
    'O8': ('B2', 'auditor independence: costly identity, collusion detected', 'R34', 'the user, 2026-11-20'),
    'O9': ('C2', 'lock-up incentives hold circulating supply for longer (standing)', 'R34+', '§4 goal 6; the user, 2026-11-20'),
}
EXTRA_NODES = {   # tree nodes that are limits / instruments, not objectives
    'B3': 'limit: consensus, peer and range-proof problems are detected, not prevented',
    'B4': 'the supply invariant (emission auditor): balance-tree diff = published deltas + formula coinbase',
}
LINKS = (('C2', 'B4', 'locked balances are inside the supply invariant the emission auditor checks'),
         ('B2', 'C', 'a locked bond is the cost of an auditor identity'),
         ('A2', 'C2', 'a lock earns only through the credit boost on proven work, paid from real inflow'),
         ('R4', 'A3', 'R4 protects outsiders: operator stake 0 while external members are credited'))
RULES = {
    'R1': ('real value only', 'every value-to-miners figure counts fees + external payouts; internal prize and bounty moves count 0', ('OC1',)),
    'R2': ('lock rewards from real inflow, bounded', 'a lock earns only the credit boost on proven work, paid from fees and sponsor funds and bounded by them (WS4 transfer bound); never promised new money, no APR or yield (N5)', ('OC2', 'OC5')),
    'R3': ('burn on inflow only', 'gt_pool burns on Register / Fund / penalty paths only; Claim and Unlock never burn; Unlock returns the stake in full', ('OC3',)),
    'R4': ('operator stands aside', 'operator stake = 0 while external members are credited; boost <= 2x and 30 % per-member cap on proven-work credits', ('OC6',)),
    'R5': ('ours / external split', 'every lock, value and auditor figure carries the ours / external split', ('OC4',)),
    'R6': ('detection, not prevention', 'the audit bounty pays for detection; an independent re-check of headers and emission is recorded (WS3 verify)', ('OC9',)),
    'R7': ('costly, independent auditors', 'auditor identity costs a bond or lock, and collusion is detected (WS3 identity record)', ('OC10',)),
    'R8': ('circulating, not emission', 'locks hold circulating supply for their duration and burns remove it; neither changes the emission schedule or total_supply (consensus, D-21)', ('OC7',)),
    'R9': ('measured, not assumed', 'a hashrate effect is claimed only with the WS2 detectability >= its threshold; a missing record is UNMEASURED', ('OC8',)),
}
# the 36 pairs: verdict, why, and for a T the rule and its proof (('check', 'OCn') | ('field', record key, dotted path))
PAIRS = {
    'O1-O2': ('C', 'the pool pays verified miners from fees and sponsor inflow'),
    'O1-O3': ('C', 'an open pool is the outsiders\' entry point'),
    'O1-O4': ('C', 'pool block proofs are header checks the audit can reuse'),
    'O1-O5': ('T', 'the 20 % burn takes from the pots the pool pays', 'R3', (('check', 'OC3'),)),
    'O1-O6': ('T', 'the stake boost could let a large member take the pool', 'R4', (('field', 'status', 'contracts.pool.params.cap', 'cap<=30'),)),
    'O1-O7': ('C', 'every pool epoch is re-audited from chain data'),
    'O1-O8': ('N', 'independent'),
    'O1-O9': ('C', 'the lock boost rewards proven pool work'),
    'O2-O3': ('T', 'value to miners is real only when outsiders join, so it cannot be measured before', 'R9', (('check', 'OC8'),)),
    'O2-O4': ('N', 'independent'),
    'O2-O5': ('T', 'a burn is not value to miners', 'R1', (('check', 'OC1'),)),
    'O2-O6': ('N', 'independent'),
    'O2-O7': ('C', 'counting only fees and external payouts is the honest count'),
    'O2-O8': ('N', 'independent'),
    'O2-O9': ('T', 'locked coins pay miners nothing; a lock reward must not be counted as miner value', 'R1', (('check', 'OC1'),)),
    'O3-O4': ('C', 'outside auditors make detection independent'),
    'O3-O5': ('N', 'independent'),
    'O3-O6': ('T', 'stake weight favours the operator\'s large wallets over newcomers', 'R4', (('field', 'pool', 'r4.ok', 'true'), ('check', 'OC6'))),
    'O3-O7': ('T', 'our own activity can be mistaken for adoption', 'R5', (('check', 'OC4'),)),
    'O3-O8': ('C', 'outside auditors are the independent identities'),
    'O3-O9': ('C', 'a bounded lock boost is open to outsiders on the same terms'),
    'O4-O5': ('N', 'independent'),
    'O4-O6': ('N', 'independent'),
    'O4-O7': ('C', 'the audit and the chain audit check the same numbers'),
    'O4-O8': ('T', 'a paid detector can be faked by colluding or Sybil auditors', 'R6/R7',
              (('field', 'audit_verify', 'ok', 'true'), ('field', 'auditor_identity', 'ok', 'true'), ('check', 'OC9'), ('check', 'OC10'))),
    'O4-O9': ('C', 'locked balances stay inside the supply invariant the audit checks'),
    'O5-O6': ('N', 'independent'),
    'O5-O7': ('C', 'the burned balance is auditable (balance >= burned)'),
    'O5-O8': ('N', 'independent'),
    'O5-O9': ('T', 'both are called supply reduction; only burns are permanent and neither changes emission', 'R8', (('check', 'OC7'),)),
    'O6-O7': ('C', 'the boost is computed from proven credits the re-audit recomputes'),
    'O6-O8': ('T', 'stake-weighted auditors drift to the largest holder', 'R7', (('field', 'auditor_identity', 'ok', 'true'), ('check', 'OC10'))),
    'O6-O9': ('T', 'longer locks favour the largest holder, the operator first', 'R4', (('field', 'pool', 'r4.ok', 'true'), ('check', 'OC6'))),
    'O7-O8': ('C', 'auditors check the honest accounting'),
    'O7-O9': ('T', 'a lock reward paid by moving our own coins would look like value', 'R2',
              (('field', 'supply_lock', 'transfer_bound.ok', 'true'), ('check', 'OC2'), ('check', 'OC5'))),
    'O8-O9': ('C', 'a locked bond makes an auditor identity costly'),
}
KPI_DEFS = {   # kind decides the checks: value_to_miners (OC1), lock / value / auditor need the split (OC4)
    'K1': {'name': 'recurring value to miners', 'kind': 'value_to_miners', 'unit': '% of the block reward', 'counts': ('fees', 'external_payouts'),
           'record': 'omv', 'objective': 'O2', 'value_is': 'sum'},
    'K2': {'name': 'DERO locked in our contracts (circulating supply held)', 'kind': 'lock', 'unit': 'atomic', 'record': 'supply_lock', 'objective': 'O9', 'value_is': 'sum'},
    'K3': {'name': 'burned-held to date against one day\'s emission (a stock; the rate is K3.rate)', 'kind': 'value', 'unit': '% of one day\'s emission', 'record': 'supply_lock', 'objective': 'O5', 'value_is': 'sum'},
    'K4': {'name': 'external auditors', 'kind': 'auditor', 'unit': 'identities', 'record': 'auditor_identity', 'objective': 'O8', 'value_is': 'external'},
    'K5': {'name': 'external participation', 'kind': 'value', 'unit': 'outside account(s)', 'record': 'external', 'objective': 'O3', 'value_is': 'external'},
}
SPLIT_TOL = 1e-3   # absolute tolerance of ours + external = value (the figures are rounded to 4 places)
MINER_VALUE_COUNTS = ('fees', 'external_payouts')
SPLIT_KINDS = ('lock', 'value', 'auditor', 'value_to_miners')
LIMITS = (('detection-not-prevention', 'The audit bounty pays for DETECTION. It cannot prevent a consensus, peer or range-proof problem, and a bounty alone does not stop auditor collusion or fake auditor identities (R6, R7).'),
          ('range-proof-invisibility', 'A value created through the disclosed range-proof defect is invisible to a balance check: only its observable effects (the supply invariant) can be checked, and this tool carries no exploit content.'),
          ('circulating-not-emission', 'A lock holds CIRCULATING supply for its duration; a burn removes it for good. Neither changes the emission schedule or total_supply, which consensus fixes (D-21).'))
LOCK_GATE_RX = re.compile(r'^\[(?:lock|o9)_[a-z0-9_]+\]')
R4_GUARDS = ('r4_lock_allowed', 'r4_gate', 'r4')   # the R4 guard functions (gtlib, pool_v4, the cycle playbook's method)


# ───────────────────────────── reading ─────────────────────────────
def load(rel, root=ROOT):
    p = Path(root) / rel
    try:
        return json.loads(p.read_text())
    except (OSError, ValueError):
        return None


def newest_pool(root=ROOT):
    fs = sorted(glob.glob(str(Path(root) / POOL_GLOB)))
    return (str(Path(fs[-1]).relative_to(Path(root).resolve())) if fs else None), (load(str(Path(fs[-1]).relative_to(Path(root).resolve())), root) if fs else None)


def dig(rec, path):
    """the value at a dotted path, or UNM when the record or any step is missing. Pure."""
    if rec is None:
        return UNM
    cur = rec
    for k in path.split('.'):
        if isinstance(cur, dict) and k in cur:
            cur = cur[k]
        else:
            return UNM
    return cur


def holds(value, pred):
    """True / False / UNM for a proof field. Pure."""
    if value == UNM:
        return UNM
    if pred == 'true':
        return value is True
    m = re.fullmatch(r'(\w+)<=(\d+)', pred)
    if m:
        return isinstance(value, (int, float)) and value <= int(m.group(2))
    return False


# ───────────────────────────── the checks OC1..OC8 ─────────────────────────────
def res(problems, pending=None):
    return {'ok': None if pending and not problems else not problems, 'problems': problems, 'pending': pending}


def miner_value(components):
    """value to miners = fees + external payouts; every other component (internal prizes, bounties) counts 0. Pure."""
    return sum(v for k, v in (components or {}).items() if k in MINER_VALUE_COUNTS and isinstance(v, (int, float)))


def isnum(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def k1_record_problems(blk):
    """the K1 block of the WS2 record proves R1 only if it says what it counts and its numbers add up. Pure."""
    probs = []
    v = blk.get('value')
    if not isnum(v):
        return [f'K1 record value {v!r} is not a number']
    counts, comps = blk.get('counts'), blk.get('components')
    if counts is None and comps is None:
        probs.append("K1 record declares neither 'counts' nor 'components' (what it counts is unproven)")
    if counts is not None:
        bad = [c for c in (counts if isinstance(counts, (list, tuple)) else [counts]) if c not in MINER_VALUE_COUNTS]
        if bad or not isinstance(counts, (list, tuple)):
            probs.append(f'K1 record counts {bad or counts!r} as value to miners (only fees + external payouts count)')
    if comps is not None:
        if not isinstance(comps, dict) or not all(isnum(x) for x in comps.values()):
            probs.append(f'K1 record components {comps!r} are not numbers')
        else:
            bad = [c for c, x in comps.items() if c not in MINER_VALUE_COUNTS and x]
            if bad:
                probs.append(f'K1 record components count {bad} as value to miners')
            if abs(miner_value(comps) - v) > SPLIT_TOL:
                probs.append(f'K1 record value {v} != fees + external payouts {miner_value(comps)}')
    o, x = blk.get('ours'), blk.get('external')
    if not (isnum(o) and isnum(x)):
        probs.append(f'K1 record without a numeric ours / external split ({o!r}, {x!r})')
    elif abs(o + x - v) > SPLIT_TOL:
        probs.append(f'K1 record split ours {o} + external {x} != value {v}')
    return probs


def oc1(kpi_defs, sample=None, k1_rec=None):
    """kpi_defs: the static definitions; k1_rec: the WS2 record's kpis.K1 block (None = no record: PENDING)."""
    probs = []
    for k, d in kpi_defs.items():
        if d.get('kind') == 'value_to_miners':
            extra = [c for c in d.get('counts', ()) if c not in MINER_VALUE_COUNTS]
            if extra:
                probs.append(f'{k} counts {extra} as value to miners (only fees + external payouts count)')
    s = sample or {'fees': 84, 'external_payouts': 0, 'internal_prizes': 5000, 'internal_bounties': 24000}
    want = s.get('fees', 0) + s.get('external_payouts', 0)
    if miner_value(s) != want:
        probs.append(f'miner_value counts internal moves ({miner_value(s)} != {want})')
    if isinstance(k1_rec, dict):
        probs += k1_record_problems(k1_rec)
        return res(probs)
    return res(probs, pending=f'no K1 block in {REC["omv"]} yet (WS2): the value-to-miners figure is UNMEASURED')


LOCK_WORD = re.compile(r'\b(?:lock(?:ed|s|ing|-up|up)?|stake[sd]?|staking|lockh)\b', re.I)
PCT = r'\d+(?:[.,]\d+)?\s*%'
PERIOD = r'(?:year|yr|annum|month|week|day|epoch|block)'
RATE_WORD = re.compile(r'\b(?:APR|APY)\b|\byields?\b|\binterest\b|per annum|\bp\.a\.|annuali[sz]ed|rate of return|return rate|'
                       r'%\s*(?:/|per|a|an|each|every)\s*' + PERIOD + r's?\b|'
                       r'%\s*(?:annually|yearly|monthly|weekly|daily)\b|\b(?:annually|yearly|monthly|weekly)\b[^.]{0,20}' + PCT + r'|'
                       r'\b(?:earn\w*|returns?|returning|pays?|paying|gains?)\b[^.%]{0,24}' + PCT + r'(?!\s*(?:of|cap|burn))|'
                       + PCT + r'\s*(?:return|gain|profit|reward rate)\b', re.I)
NEG = re.compile(r'\b(?:no|never|not|without|nor|refuse[sd]?|forbid(?:s|den)?|bans?)\b[^.]{0,24}$', re.I)
NEG_AFTER = re.compile(r'^\S*[^.]{0,24}\b(?:NO-GO|is refused|are refused|forbidden|banned)\b')


def sentences(text):
    t = re.sub(r'<script\b.*?</script>|<style\b.*?</style>', ' ', text, flags=re.S | re.I)
    t = re.sub(r'</?(?:td|th|tr|li|p|br|div|h\d|figcaption|caption|title|desc|text|section|table|dt|dd)\b[^>]*>', '\n', t, flags=re.I)
    t = re.sub(r'<[^>]+>', ' ', t)
    t = t.replace('&amp;', '&').replace('&#x27;', "'").replace('&quot;', '"').replace('&lt;', '<').replace('&gt;', '>')
    return [s.strip() for s in re.split(r'(?<=[.!?;])\s+|\n|\s\|\s|·', t) if s.strip()]


def oc2(texts):
    probs = []
    for name, t in texts.items():
        for s in sentences(t):
            if not (LOCK_WORD.search(s) and re.search(r'\d', s)):
                continue
            for m in RATE_WORD.finditer(s):
                if NEG.search(s[:m.start()]) or NEG_AFTER.search(s[m.end():]):
                    continue
                probs.append(f'{name}: a rate word "{m.group(0)}" next to a lock figure: {s[:120]}')
                break
    return res(probs)


FUNC_RX = re.compile(r'^Function\s+(\w+)\s*\((.*?)\)\s*\w*\s*$(.*?)^End Function', re.M | re.S)


def bas_funcs(text):
    code = re.sub(r'/\*.*?\*/', '', text, flags=re.S)
    code = re.sub(r'//[^\n]*', '', code)
    return {m.group(1): m.group(3) for m in FUNC_RX.finditer(code)}


def oc3(bas_texts):
    """bas_texts {label: gt_pool source}: burn (STORE("burned", ...)) reachable only from Register / Fund / a penalty
    path; never from Claim or Unlock; Unlock sends exactly the stake variable loaded from s_<tag>."""
    probs = []
    for name, text in bas_texts.items():
        fs = bas_funcs(text)
        if 'Unlock' not in fs or 'Claim' not in fs:
            probs.append(f'{name}: no Claim / Unlock entrypoint')
            continue
        burns = {f for f, b in fs.items() if re.search(r'STORE\("burned"', b)}
        calls = {f: {g for g in fs if g != f and re.search(r'\b' + re.escape(g) + r'\s*\(', b)} for f, b in fs.items()}
        reach = set(burns)
        while True:
            more = {f for f, cs in calls.items() if cs & reach} - reach
            if not more:
                break
            reach |= more
        public = {f for f in reach if f[:1].isupper()}
        bad = sorted(f for f in public if f not in ('Register', 'Fund', 'Initialize') and not re.search(r'penal|slash', f, re.I))
        if bad:
            probs.append(f'{name}: burn reachable from {bad}')
        for f in ('Claim', 'Unlock'):
            if f in reach:
                probs.append(f'{name}: {f} reaches the burn')
        ub = fs['Unlock']
        sends = re.findall(r'SEND_DERO_TO_ADDRESS\(\s*SIGNER\(\)\s*,\s*([^)]*?)\s*\)', ub)
        lets = re.findall(r'LET\s+(\w+)\s*=\s*(.+)', ub)
        if len(sends) != 1:
            probs.append(f'{name}: Unlock sends {len(sends)} times')
        else:
            v = sends[0].strip()
            src = [rhs.strip() for lhs, rhs in lets if lhs == v]
            if not (re.fullmatch(r'\w+', v) and len(src) == 1 and re.fullmatch(r'LOAD\("s_"\s*\+\s*\w+\)', src[0])):
                probs.append(f'{name}: Unlock does not send the stake s in full (sends {v!r} = {src})')
    return res(probs)


def split_problem(k, part, blk):
    """ours + external = value (value_is 'sum') or external = value ('external'), when all three are numbers. Pure."""
    v, o, x = blk.get('value'), blk.get('ours'), blk.get('external')
    how = KPI_DEFS.get(k, {}).get('value_is', 'sum')
    if how == 'sum' and isnum(v) and isnum(o) and isnum(x) and abs(o + x - v) > SPLIT_TOL:
        return f'{k} {part}: ours {o} + external {x} != value {v}'
    if how == 'external' and isnum(v) and isnum(x) and abs(x - v) > SPLIT_TOL:
        return f'{k} {part}: external {x} != value {v} (it counts outside identities)'
    if how == 'sum' and isnum(v) and (isnum(o) != isnum(x)) and isnum(o if isnum(o) else x) and (o if isnum(o) else x) - v > SPLIT_TOL:
        return f'{k} {part}: one side {o if isnum(o) else x} exceeds the value {v}'
    return None


def oc4(kpis):
    probs = []
    for k, v in kpis.items():
        if KPI_DEFS.get(k, {}).get('kind') in SPLIT_KINDS:
            for part in ('value', 'baseline'):
                blk = v.get(part) or {}
                for side in ('ours', 'external'):
                    if side not in blk:
                        probs.append(f'{k} {part} has no {side} split')
                sp = split_problem(k, part, blk)
                if sp:
                    probs.append(sp)
    return res(probs)


def refuse(K, checks):
    """a KPI value that OC1 / OC4 refused is not rendered: its value, ours and external become UNMEASURED and
    'refused' names the failing check (the page shows REFUSED, never the figure). Mutates K."""
    for oc in ('OC1', 'OC4'):
        for pr in checks[oc]['problems']:
            m = re.match(r'(K\d) (?:value|record)\b', pr)
            if not (m and m.group(1) in K):
                continue
            k = m.group(1)
            if True:
                blk = K[k]['value']
                if 'refused' not in blk:
                    blk['refused'] = {'check': oc, 'figure': {s: blk.get(s) for s in ('value', 'ours', 'external')}, 'why': []}
                    blk.update(value=UNM, ours=UNM, external=UNM)
                blk['refused']['why'].append(pr[:160])


def oc5(checks):
    gates = [c for c in (checks or []) if LOCK_GATE_RX.match(str(c.get('check', '')))]
    if not gates:
        return res([], pending='no econsim lock gate ([lock_*] / [o9_*]) in this tree yet (WS4)')
    bad = [c['check'][:60] for c in gates if not c.get('ok')]
    return res([f'econsim lock gate fails: {b}' for b in bad])


def _guard_call(node):
    """True when the expression contains a call of an R4 guard function (name or attribute). Pure."""
    for n in ast.walk(node):
        if isinstance(n, ast.Call):
            f = n.func
            nm = f.id if isinstance(f, ast.Name) else (f.attr if isinstance(f, ast.Attribute) else None)
            if nm in R4_GUARDS:
                return True
    return False


def _names(node):
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _exits(body):
    return bool(body) and isinstance(body[-1], (ast.Raise, ast.Return, ast.Continue, ast.Break))


def _is_lock_call(n):
    return isinstance(n, ast.Call) and any(isinstance(a, ast.Constant) and a.value == 'Lock' for a in n.args)


def lock_guard_report(src):
    """(unguarded line numbers, parse error) for one source: a 'Lock' call is guarded when (a) an enclosing `if` test
    (positive branch) calls a guard, or (b) earlier in the same function an `if` whose test calls a guard or uses a
    name assigned from a guard call exits (raise / return / continue / break) in its body. Pure."""
    try:
        tree = ast.parse(src)
    except SyntaxError as x:
        return [], f'does not parse ({x.msg} line {x.lineno})'
    parent = {}
    for n in ast.walk(tree):
        for c in ast.iter_child_nodes(n):
            parent[c] = n
    bad = []
    for call in [n for n in ast.walk(tree) if _is_lock_call(n)]:
        ok, cur, fn = False, call, None
        while cur in parent:
            par = parent[cur]
            if isinstance(par, ast.If) and cur in par.body and _guard_call(par.test):
                ok = True
            if isinstance(par, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fn = par
                break
            cur = par
        if not ok and fn is not None:
            gnames = set()
            for st in ast.walk(fn):
                if isinstance(st, ast.Assign) and _guard_call(st.value) and st.lineno < call.lineno:
                    for t in st.targets:
                        gnames |= _names(t)
            for st in ast.walk(fn):
                if (isinstance(st, ast.If) and st.lineno < call.lineno and _exits(st.body)
                        and not any(call is d for d in ast.walk(st))
                        and (_guard_call(st.test) or (_names(st.test) & gnames))):
                    ok = True
                    break
        if not ok:
            bad.append(call.lineno)
    return bad, None


def oc6(playbooks, r4):
    """playbooks {name: source}: every pool 'Lock' call is gated by an R4 guard (lock_guard_report); r4 the pool
    record's R4 block: no operator stake while external members are credited."""
    probs, unguarded = [], []
    for name, src in playbooks.items():
        lines, err = lock_guard_report(src)
        if err:
            probs.append(f'{name}: {err} (its Lock calls cannot be checked)')
        unguarded += [f'{name}:{ln}' for ln in lines]
    if isinstance(r4, dict) and r4.get('external_credited_members', 0) and r4.get('operator_stake_atomic', 0):
        probs.append(f"operator stake {r4['operator_stake_atomic']} while {r4['external_credited_members']} external member(s) are credited")
    if isinstance(r4, dict) and r4.get('ok') is False and not probs:
        probs.append('the pool record says R4 does not hold')
    pend = f'Lock call(s) not gated by an R4 guard ({"/".join(R4_GUARDS)}): {unguarded} (WS5)' if unguarded else None
    return res(probs, pending=pend)


# ───────────────────────────── R35 GT-B143 (R35-GT18): PROVEN / VACUOUS, R6 / R7 checks, attainment ─────────────────
# A rule that holds with ZERO exercised instances (no stake, no external member, every auditor weight 0, no transfer)
# proves nothing: its tension is VACUOUS, counted apart from PROVEN, and G37 reports it (PENDING, never PASS).
def _verified_rounds(av):
    """R6 instances: VERIFIED audit rounds re-checked on >= 2 distinct nodes (0 when the nodes are not distinct). Pure."""
    if not isinstance(av, dict):
        return UNM
    n = (av.get('summary') or {}).get('VERIFIED')
    d = av.get('verifier_nodes_distinct')
    if not isnum(n) or not isnum(d):
        return UNM
    return int(n) if d >= 2 else 0


def _weighted_auditors(ai):
    """R7 instances: auditor identities (role auditor) with weight > 0 over every round of the record. Pure."""
    if not isinstance(ai, dict):
        return UNM
    return sum(1 for r in ai.get('rounds') or [] for a in r.get('auditors') or []
               if a.get('role') == 'auditor' and isnum(a.get('weight')) and a['weight'] > 0)


def _staked_members(status):
    stakes = dig(status, 'contracts.pool.stakes')
    if not isinstance(stakes, list):
        return UNM
    return sum(1 for x in stakes if isnum(x.get('stake')) and x['stake'] > 0)


def _transfers(sl):
    tb = dig(sl, 'transfer_bound')
    if not isinstance(tb, dict):
        return UNM
    if isnum(tb.get('exercised')):
        return int(tb['exercised'])
    m = tb.get('max_share_transfer')
    return 1 if isnum(m) and m > 0 else 0


def exercised(name, path, recs, r4):
    """the number of exercised instances behind one field proof, UNM when unknown, None when the proof is not an
    instance count (a parameter bound with no stake is still a count: 0 staked members). Pure."""
    if name == 'pool' and path == 'r4.ok':
        v = (r4 or {}).get('external_credited_members')
        return int(v) if isnum(v) else UNM
    if name == 'status' and path == 'contracts.pool.params.cap':
        return _staked_members(recs.get('status'))
    if name == 'supply_lock' and path == 'transfer_bound.ok':
        return _transfers(recs.get('supply_lock'))
    if name == 'audit_verify' and path == 'ok':
        return _verified_rounds(recs.get('audit_verify'))
    if name == 'auditor_identity' and path == 'ok':
        return _weighted_auditors(recs.get('auditor_identity'))
    return None


def oc9(av):
    """R6: an independent re-check is recorded and fails closed: audit_verify ok, >= 2 distinct verifier nodes that
    agree on the chain; exercised = VERIFIED rounds on those nodes (0 = VACUOUS)."""
    if not isinstance(av, dict):
        return res([], pending='no audit_verify record (WS3)')
    probs = []
    if av.get('ok') is not True:
        probs.append('audit_verify ok is not true')
    d = av.get('verifier_nodes_distinct')
    if not isnum(d) or d < 2:
        probs.append(f'verifier_nodes_distinct {d} < 2 (one node is not an independent re-check)')
    if av.get('verifier_chain_agree') is False:
        probs.append('the verifier nodes disagree on the chain')
    r = res(probs)
    r['exercised'] = _verified_rounds(av)
    return r


def _cluster_score(root):
    import importlib.util
    for f in (Path(root) / 'harness/gametheory/audit_cluster.py', HERE / 'audit_cluster.py'):
        if f.is_file():
            spec = importlib.util.spec_from_file_location(f'audit_cluster_oc10_{abs(hash(str(f)))}', f)
            m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(m)
            return m.score
    return None


def cluster_controls(score):
    """(negative ok, positive ok): independent signers entering and revealing at spread offsets must NOT cluster; two
    signers entering in the same block and revealing at the same delay every round MUST. Pure given score."""
    rounds_n, rounds_p = [], []
    for r in range(6):
        st = 1000 * (r + 1)
        rounds_n.append({'round': r, 'start': st, 'W': 20, 'R': 20,
                         'enter': {s: (st + (r * 7 + i * 5 + i * i) % 20, None) for i, s in enumerate(('n1', 'n2', 'n3'))},
                         'reveal': {s: (r * 3 + i * 6) % 20 for i, s in enumerate(('n1', 'n2', 'n3'))}, 'salt': {}})
        rounds_p.append({'round': r, 'start': st, 'W': 20, 'R': 20, 'enter': {'p1': (st + r, None), 'p2': (st + r, None)},
                         'reveal': {'p1': r % 20, 'p2': r % 20}, 'salt': {}})
    neg = score(rounds_n)
    pos = score(rounds_p)
    return not neg['clusters'], any(set(c['members']) == {'p1', 'p2'} for c in pos['clusters'])


def oc10(ai, status, score=None):
    """R7: the identity record passes, it reads the LIVE pool generation, and the collusion detector passes both
    controls (independent signers do not cluster, twins do); exercised = auditors with weight > 0 (0 = VACUOUS)."""
    if not isinstance(ai, dict):
        return res([], pending='no auditor_identity record (WS3)')
    probs, pend = [], None
    if ai.get('ok') is not True:
        probs.append('auditor_identity ok is not true')
    if score is None:
        probs.append('audit_cluster.score is not available: the collusion detector cannot be controlled')
    else:
        neg, pos = cluster_controls(score)
        if not neg:
            probs.append('negative control: independent signers were clustered (false positive)')
        if not pos:
            probs.append('positive control: same-block twins were not clustered (the detector misses one operator)')
    pv, live = ai.get('pool_version'), dig(status, 'contracts.pool.version')
    if isnum(live) and pv != live:
        pend = f'auditor_identity reads pool v{pv}, the live pool is v{live}: re-run auditor_identity on the live generation'
    r = res(probs, pending=pend)
    r['exercised'] = _weighted_auditors(ai)
    return r


ROUNDS = ('R32', 'R32A', 'R33', 'R34', 'R35', 'R36', 'R37', 'R38')   # upper case: _round_index normalises
NEEDS_USER = 'child rft §8.5 Needs the user'
# per objective: the target (text), its measured value from the evaluation, MET / PARTIAL, and the user decision that
# blocks it. Every value is read from the evaluation (records); a missing one is UNMEASURED.
TARGETS = {
    'O1': ('>= 1 external member credited by the live pool', lambda E: E['r4'].get('external_credited_members', UNM), 1,
           None, f'GT-B19 outside participation ({NEEDS_USER})'),
    'O2': ('K1 external > 0 and a hashrate effect measured (detectability >= threshold)',
           lambda E: E['kpis']['K1']['value'].get('external', UNM), 1e-9, lambda E: E.get('_detect_ok') is True, None),
    'O3': ('K5 external >= 2 outside accounts (more than the first one)', lambda E: E['kpis']['K5']['value'].get('external', UNM), 2,
           None, f'GT-B19 outside participation ({NEEDS_USER})'),
    'O4': ('>= 1 VERIFIED audit round re-checked on >= 2 distinct nodes (OC9)', lambda E: _o4(E), 1, None, None),
    'O5': ('burned-held > 0 (supply_lock K3.burned_held, atomic)', lambda E: E['_burned_held'], 1, None, None),
    'O6': ('>= 1 member with stake > 0 while R4 holds', lambda E: E['_staked'], 1, None, f'a first real lock, a mainnet spend ({NEEDS_USER})'),
    'O7': ('OC1 and OC4 PASS (fees + external payouts only; ours / external split)',
           lambda E: int(E['checks']['OC1']['ok'] is True and E['checks']['OC4']['ok'] is True), 1, None, None),
    'O8': ('K4 external >= 1 auditor identity with weight > 0', lambda E: E['kpis']['K4']['value'].get('external', UNM), 1,
           None, f'GT-B19 outside participation ({NEEDS_USER})'),
    'O9': ('K2 > 0 for >= 1 epoch with transfer_bound exercised (0 < max_share_transfer <= 0.171573)', lambda E: _o9(E), 1, None,
           f'a first real lock, a mainnet spend ({NEEDS_USER})'),
}


def _o4(E):
    """O4's value: OC9's exercised rounds only while OC9 itself PASSES (a failed re-check, e.g. ok false or the
    verifier nodes disagreeing, attains nothing: 0); UNMEASURED without a record. Pure."""
    c = E['checks']['OC9']
    if c['ok'] is None:
        return UNM
    return c.get('exercised', UNM) if c['ok'] is True else 0


def _o9(E):
    k2, tr = E['kpis']['K2']['value'].get('value', UNM), E['_transfers']
    return min(k2, tr) if isnum(k2) and isnum(tr) else UNM


def _round_index(r):
    r = str(r or '').upper().split('/')[0].rstrip('+')
    return ROUNDS.index(r) if r in ROUNDS else None


def decided_rows(root, oid):
    """the D-GT decision rows (child rft §0.4) that name objective `oid`. Pure apart from the read."""
    p = Path(root) / RFT
    if not p.is_file():
        return []
    rx = re.compile(r'\b' + re.escape(oid) + r'\b')
    return [m.group(1) for line in p.read_text().split('\n') if (m := re.match(r'^\| (D-GT-\d+) \|', line)) and rx.search(line)]


def attainment(E, cur, root=ROOT):
    """per objective: target, value, status MET / PARTIAL / UNMET / BLOCKED-ON-USER / UNMEASURED, rounds_open (the
    objective's first round through the current one while not MET) and the D-GT rows that name it. Pure given E."""
    out = {}
    ci = _round_index(cur)
    for o, (text, fn, need, extra, blocked) in TARGETS.items():
        try:
            v = fn(E)
        except (KeyError, TypeError, AttributeError):
            v = UNM
        if not isnum(v):
            st = 'UNMEASURED'
        elif v >= need and (extra is None or extra(E)):
            st = 'MET'
        elif v > 0:
            st = 'PARTIAL'
        else:
            st = 'BLOCKED-ON-USER' if blocked else 'UNMET'
        si = _round_index(OBJECTIVES[o][2])
        ro = (ci - si + 1) if st != 'MET' and ci is not None and si is not None else 0
        out[o] = {'target': text, 'value': v, 'need': need, 'status': st, 'rounds_open': ro, 'blocked_by': blocked if st == 'BLOCKED-ON-USER' else None,
                  'decided_by': decided_rows(root, o)}
    return out


def attainment_problems(att):
    """the attainment gate: an objective UNMET (not blocked on the user) for >= 2 rounds with no D-GT row naming it. Pure."""
    return [f"{o} UNMET for {a['rounds_open']} rounds with no D-GT decision naming it ({a['target']})"
            for o, a in att.items() if a['status'] == 'UNMET' and a['rounds_open'] >= 2 and not a['decided_by']]


REDUCE = r'(?:reduc\w*|lower\w*|cut\w*|shrink\w*|decreas\w*|cuts?|remov\w*|destroy\w*|contract\w*|deplet\w*|lessen\w*|fix\w*|solv\w*|curb\w*)'
SUPPLY = (r'(?:emission|total[_ ]supply|issuance|inflation|money supply|coin supply|max(?:imum)? supply|'
          r'(?<!circulating )(?<!circulating_)(?<!float and )\bsupply)')
LB = r'(?:lock\w*|burn\w*|stak\w*)'
EMIT_RX = (re.compile(r'\b' + LB + r'\b[^.;]{0,120}?\b(?P<v>' + REDUCE + r')\b[^.;]{0,40}?' + SUPPLY, re.I),
           re.compile(r'\b(?P<v>' + REDUCE + r')\b[^.;]{0,40}?' + SUPPLY + r'\b[^.;]{0,80}\b(?:by|through|via|with|from)\b[^.;]{0,40}\b' + LB, re.I),
           re.compile(SUPPLY + r'\b[^.;]{0,30}\b(?:is |are |gets |will be |was )?(?P<v>' + REDUCE + r')\b[^.;]{0,60}\b' + LB, re.I),
           re.compile(r'\b' + LB + r'\b[^.;]{0,80}?\b(?P<v>(?:make|makes|made|making|turn\w*|render\w*|is|are|become\w*|keeps?)\b[^.;]{0,30}?\b(?:deflationary|disinflationary|deflat(?:e|es|ing)))\b', re.I),
           re.compile(r'\b(?P<v>deflat(?:e|es|ing))\b[^.;]{0,30}\b(?:DERO|the coin|the supply|supply)\b', re.I))
NEG_EMIT = re.compile(r"\b(?:not|never|neither|nor|no|cannot|can't|without|doesn't|don't|won't|isn't|aren't|does not|do not|will not)\b", re.I)
UNCHANGED_AFTER = re.compile(r"^[^.;,]{0,30}\b(?:unchanged|stays the same|is fixed by consensus)\b", re.I)
QUOTED = re.compile(r'"[^"\n]{0,600}"|\u201c[^\u201d\n]{0,600}\u201d')


def negated_at(s, m):
    """the negation governs the claim: a negation word within the same clause just before the claim verb (no comma,
    semicolon or 'and'/'but' between), or 'unchanged' right after the match. Pure."""
    st = m.start('v') if m.groupdict().get('v') is not None else m.start()
    clause = re.split(r'[,;:]|\b(?:and|but|while|whereas)\b', s[:st])[-1]
    return bool(NEG_EMIT.search(clause[-40:])) or bool(UNCHANGED_AFTER.search(s[m.end():]))


def oc7(texts):
    probs = []
    for name, t in texts.items():
        # r34 integration: a page escapes quotes (&quot; / &#34;); unescape them first so quoted speech is skipped there too
        for s in sentences(QUOTED.sub(' ', t.replace('&quot;', '"').replace('&#34;', '"'))):
            for rx in EMIT_RX:
                hit = next((m for m in rx.finditer(s) if not negated_at(s, m)), None)
                if hit:
                    probs.append(f'{name}: claims an emission / total_supply / supply reduction or deflation: {s[:120]}')
                    break
    return res(probs)


HR_CLAIM = re.compile(r'\bhashrate\b', re.I)
HR_UP = re.compile(r'\b(?:gain\w*|increas\w*|rise|rises|rising|rose|risen|raised?|rais\w*|add\w*|grew|grow\w*|boost\w*|lift\w*|'
                   r'up|jump\w*|climb\w*|improv\w*|doubl\w*)\b|\+\s*\d', re.I)
HR_FACT = re.compile(r'\b(?:measured|observed|achieved|delivered|saw|seen|recorded|confirmed|showed|shows|rose|risen|grew|grown|'
                     r'increased|gained|raised|added|jumped|climbed|improved|doubled|went up)\b|\bhashrate\s*(?:of\s*)?\+\s*\d', re.I)
HR_NOFACT = re.compile(r"\b(?:not|never|cannot|can't|no|un|nothing|yet to|before it is|until it is|until they are)\b[^.;]{0,30}?"
                       r"\b(?:be |been |is |are |yet )?(?:measured|observed|seen|recorded|confirmed)\b|\bunmeasured\b", re.I)
HR_HEDGE = re.compile(r"\b(?:bound\w*|caps?|capped|at most|up to|would|could|might|may|can|ceiling|only if|UNMEASURED|expected|"
                      r"estimat\w*|potential\w*|hypothes\w*|predict\w*|target\w*|goal|objective|needs?|requires?|costs?)\b", re.I)
HR_PCT = re.compile(r'\d\s*%(?![^.;]{0,30}\battack)|\d\s*percent', re.I)


def hr_claim(s):
    """a hashrate-gain claim: a fact verb is a claim whatever else the sentence says; without one, only a bound /
    modal hedge exempts it (an unhedged 'hashrate +N %' is a claim). Pure."""
    if not (HR_CLAIM.search(s) and HR_UP.search(s) and HR_PCT.search(s)):
        return False
    if HR_FACT.search(HR_NOFACT.sub(' ', s)):
        return True
    return not (HR_HEDGE.search(s) or HR_NOFACT.search(s))


def oc8(texts, omv):
    claims = []
    for name, t in texts.items():
        for s in sentences(t):
            if hr_claim(s):
                claims.append(f'{name}: {s[:120]}')
    if not claims:
        return res([])
    d, th = dig(omv, 'detectability'), dig(omv, 'threshold')
    if isinstance(d, (int, float)) and isinstance(th, (int, float)) and d >= th:
        return res([])
    return res([f'a measured-hashrate claim without detectability >= threshold ({d} vs {th}): {c}' for c in claims[:3]])


# ───────────────────────────── inputs from the tree ─────────────────────────────
def text_inputs(root=ROOT):
    out = {}
    for rel in (RFT, 'artifacts/dero-enhanced-game-theory.html', 'memory-mirror/dero-game-theory-rft.md',
                'memory-mirror/dero-lock-supply-objective.md', 'memory-mirror/dero-omv-value-to-miners.md',
                'memory-mirror/dero-audit-integrity-r34.md', 'memory-mirror/dero-objective-coherence.md',
                'gametheory/contracts/README.md'):
        p = Path(root) / rel
        if p.is_file():
            out[rel] = p.read_text(errors='ignore')
    return out


def pool_sources(root=ROOT):
    fs = sorted(glob.glob(str(Path(root) / 'gametheory/contracts/**/gt_pool*.bas'), recursive=True))
    return {str(Path(f).relative_to(Path(root).resolve())): Path(f).read_text() for f in fs}


LOCK_SCAN = ('playbooks/**/*.py', 'harness/gametheory/**/*.py')


def playbook_sources(root=ROOT):
    """every Python file that could send a pool Lock: the playbooks and the game-theory harness (recursively)."""
    fs = sorted({f for g in LOCK_SCAN for f in glob.glob(str(Path(root) / g), recursive=True)})
    rr = Path(root).resolve()
    return {str(Path(f).resolve().relative_to(rr)): Path(f).read_text(errors='ignore') for f in fs
            if '__pycache__' not in f and Path(f).name != 'gt_coherence.py'}


def econsim_checks(root=ROOT):
    import importlib.util
    spec = importlib.util.spec_from_file_location(f'econsim_oc5_{abs(hash(str(root)))}', Path(root) / 'harness/gametheory/econsim.py')
    e = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(Path(root) / 'harness/gametheory'))
    spec.loader.exec_module(e)
    return e.analyse(32)['checks']


def r4_block(pool_rel, pool, status):
    """the R4 evidence: the pool record's own 'r4' block (WS5) when present, else derived from the record's credited
    tags vs our tags and the status snapshot's stakes of our wallets. Counts only (no tag leaves this function)."""
    if isinstance(pool, dict) and isinstance(pool.get('r4'), dict) and 'ok' in pool['r4']:
        b = dict(pool['r4'])
        b['source'] = f'{pool_rel} r4'
        return b
    if pool is None or status is None:
        return {'ok': UNM, 'source': 'no pool record or status snapshot'}
    ours = {str(v) for v in (pool.get('tags') or {}).values()}
    credited = set((pool.get('audit') or {}).get('credits') or {})
    ext = len([t for t in credited if t not in ours])
    stakes = dig(status, 'contracts.pool.stakes')
    if stakes == UNM:
        return {'ok': UNM, 'source': 'status snapshot without pool stakes'}
    op = sum(int(s.get('stake') or 0) for s in stakes)
    return {'ok': not (ext and op), 'operator_stake_atomic': op, 'external_credited_members': ext,
            'source': f'derived: {pool_rel} audit.credits vs tags; {REC["status"]} contracts.pool.stakes'}


def num(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else UNM


def kpi_from(rec, k):
    b = dig(rec, f'kpis.{k}')
    if not isinstance(b, dict):
        return {'value': UNM, 'ours': UNM, 'external': UNM, 'unit': KPI_DEFS[k]['unit']}
    return {'value': num(b.get('value')), 'ours': num(b.get('ours')), 'external': num(b.get('external')),
            'unit': b.get('unit') or KPI_DEFS[k]['unit']}


def rft_line(root, rx):
    p = Path(root) / RFT
    if not p.is_file():
        return None
    for i, l in enumerate(p.read_text().split('\n'), 1):
        if re.search(rx, l):
            return i
    return None


BASE_REL = f'{RT}/gt_baselines_mainnet.json'   # R35 GT-B145: round-start K1..K5 baselines, frozen once per round
_BPD = {}


def blocks_per_day(root=ROOT):
    """econsim.BLOCKS_PER_DAY of `root` (else of this module's tree): the ONE day length every K figure uses."""
    for f in (Path(root) / 'harness/gametheory/econsim.py', HERE / 'econsim.py'):
        if f.is_file():
            if str(f) not in _BPD:
                m = re.search(r'^BLOCK_S\s*=\s*([0-9.]+)', f.read_text(), re.M)
                _BPD[str(f)] = round(86400 / float(m.group(1)), 1) if m else UNM
            return _BPD[str(f)]
    return UNM


def frozen_entry(root=ROOT, rnd=None):
    """the frozen baselines of round `rnd` (default: the current round), {} when none. Pure apart from the read."""
    try:
        rnd = rnd or current_round(root)
    except Exception:  # noqa: BLE001 — a tree without a round registry has no frozen baseline
        return {}
    b = load(BASE_REL, root) or {}
    e = (b.get('rounds') or {}).get(rnd) if rnd else None
    return e if isinstance(e, dict) else {}


def k3_rate(sl, anchor, bpd):
    """K3r: burned-held change per day between the frozen round-start anchor and the supply_lock record, only over a
    window of >= 1 day (blocks_per_day blocks); else UNMEASURED with the span and why. Pure."""
    h, b = num(dig(sl, 'height')), num(dig(sl, 'K3.burned_held'))
    out = {'unit': 'atomic per day', 'from_height': UNM, 'to_height': h, 'window_blocks': UNM, 'per_day': UNM,
           'source': 'frozen K3.rate_anchor -> gt_supply_lock_mainnet.json K3.burned_held'}
    if not isinstance(anchor, dict) or UNM in (h, b, bpd) or not isnum(anchor.get('height')) or not isnum(anchor.get('burned_held_atomic')):
        out['why'] = 'no frozen rate anchor or no supply_lock height / burned_held'
        return out
    w = h - anchor['height']
    out.update(from_height=anchor['height'], window_blocks=w)
    if w < bpd:
        out['why'] = f'window {w} blocks < one day ({bpd} blocks)'
        return out
    out['per_day'] = round((b - anchor['burned_held_atomic']) / (w / bpd), 1)
    return out


def freeze_baselines(ev, root=ROOT, rnd=None, now=None):
    """write the current round's K1..K5 baselines once (refused when the round is already frozen). Returns (ok, why)."""
    rnd = rnd or current_round(root)
    if not rnd:
        return False, 'no current round'
    b = load(BASE_REL, root) or {'_doc': 'R35 GT-B145: round-start K1..K5 baselines, frozen ONCE per round by '
                                          'gt_coherence.py --freeze-baselines and never recomputed', 'rounds': {}}
    if rnd in (b.get('rounds') or {}):
        return False, f'round {rnd} is already frozen at {b["rounds"][rnd].get("frozen_at")}'
    sl = load(REC['supply_lock'], root) or {}
    e = {'frozen_at': (now or datetime.datetime.now().astimezone()).isoformat(timespec='seconds'),
         'status_height': dig(load(REC['status'], root), 'height')}
    for k, v in ev['kpis'].items():
        bl = {x: y for x, y in v['baseline'].items() if x not in ('frozen', 'frozen_at')}
        e[k] = {'baseline': bl}
    e['K3']['rate_anchor'] = {'height': sl.get('height'), 'burned_held_atomic': (sl.get('K3') or {}).get('burned_held'),
                              'source': REC['supply_lock']}
    b.setdefault('rounds', {})[rnd] = e
    (Path(root) / BASE_REL).write_text(json.dumps(b, indent=1, sort_keys=True) + '\n')
    return True, f'froze {rnd} at {e["frozen_at"]}'


def kpis(R, root=ROOT):
    """K1..K5: the measured value (from its record, else UNMEASURED) and the honest baseline with its sources."""
    out = {}
    st, ext, rw = R['status'], R['external'], R['reward']
    # K1 baseline: the R32a ladder (child rft §4 goal 5): recurring fees 0.27 % of the block reward, all paid by our wallets
    ln = rft_line(root, r'recurring fees 84 per block, 0\.27 %')
    out['K1'] = {'value': kpi_from(R['omv'], 'K1'),
                 'baseline': {'value': 0.27 if ln else UNM, 'ours': 0.27 if ln else UNM, 'external': UNM, 'unit': '% of the block reward',
                              'source': [f'{RFT}:{ln}' if ln else 'rft line missing'], 'note': 'recurring game fees of the R32a ladder; no outside-miner payout measured'}}
    locked = num(dig(st, 'contracts.pool.decomposition.locked_stakes'))
    pv = dig(st, 'contracts.pool.version')            # R35 GT-B145: the generation the baseline really reads
    gen = f'v{pv}' if isnum(pv) else 'unknown-generation'
    out['K2'] = {'value': kpi_from(R['supply_lock'], 'K2'),
                 'baseline': {'value': locked, 'ours': locked, 'external': (0 if locked == 0 else UNM), 'unit': 'atomic',
                              'source': [f"{REC['status']} locked_stakes (contracts.pool.version {pv})"],
                              'note': f'the {gen} pool holds {locked} atomic of stake' + (' (total 0, so ours 0 and external 0)' if locked == 0 else '')}}
    burned = num(dig(st, 'contracts.pool.decomposition.burned'))
    reward = num(dig(rw, 'reward_at.7504640'))
    bpd = blocks_per_day(root)                         # R35 GT-B145: ONE day length, econsim.BLOCKS_PER_DAY (measured)
    day = round(reward * bpd, 1) if UNM not in (reward, bpd) else UNM
    poolg = next((c for c in (ext or {}).get('contracts', []) if c.get('contract') == 'pool' and str(c.get('generation', '')).startswith(gen + ' ')), None)
    ext_in = dig(poolg, 'totals.external.dero_in') if poolg else UNM
    pct = round(100 * burned / day, 4) if UNM not in (burned, day) and day else UNM
    out['K3'] = {'value': kpi_from(R['supply_lock'], 'K3'),
                 'baseline': {'value': pct, 'ours': pct if ext_in == 0 else UNM, 'external': 0 if ext_in == 0 else UNM, 'unit': '% of one day\'s emission',
                              'burned_to_date_atomic': burned, 'day_emission_atomic': day, 'blocks_per_day': bpd,
                              'source': [f"{REC['status']} burned (contracts.pool.version {pv})", f"{REC['reward']} 7504640",
                                         'harness/gametheory/econsim.py BLOCKS_PER_DAY (measured; the one day length)',
                                         f"{REC['external']} contracts (pool {gen} external dero_in)"],
                              'note': f'burned to date in the {gen} pool against one measured day of emission: a stock, not a daily rate'}}
    out['K3']['value']['rate'] = k3_rate(R.get('supply_lock'), frozen_entry(root).get('K3', {}).get('rate_anchor'), bpd)
    aud3 = next((c for c in (ext or {}).get('contracts', []) if c.get('contract') == 'audit' and str(c.get('generation', '')).startswith('v3')), None)
    out['K4'] = {'value': kpi_from(R['auditor_identity'], 'K4'),
                 'baseline': {'value': num(dig(aud3, 'totals.external.accounts')) if aud3 else UNM,
                              'ours': num(dig(aud3, 'totals.ours.accounts')) if aud3 else UNM,
                              'external': num(dig(aud3, 'totals.external.accounts')) if aud3 else UNM, 'unit': 'identities',
                              'source': [f"{REC['external']} contracts (audit v3 accounts)"], 'note': 'every auditor of the v3 audit rounds is ours'}}
    s = (ext or {}).get('summary') or {}
    k5 = {'value': num(s.get('externals')), 'ours': num(dig(ext, 'ours.keys_resolved')), 'external': num(s.get('externals')), 'unit': 'outside account(s)',
          'claims': num(s.get('external_claims')), 'mat': num(s.get('external_mat'))}
    out['K5'] = {'value': k5, 'baseline': dict(k5, source=[f"{REC['external']} externals", f"{REC['external']} external_claims", f"{REC['external']} external_mat"],
                                                note='the first outside account in our contracts (an outside miner with its own node)')}
    out['K5']['value']['source'] = [f"{REC['external']} summary"] if ext else []
    fz = frozen_entry(root)
    for k in out:                                      # R35 GT-B145: a frozen round-start baseline wins over the live one
        if isinstance(fz.get(k), dict) and isinstance(fz[k].get('baseline'), dict):
            out[k]['baseline'] = dict(fz[k]['baseline'], frozen=True, frozen_at=fz.get('frozen_at'))
        else:
            out[k]['baseline']['frozen'] = False
        bv, vv = out[k]['baseline'].get('value'), out[k]['value'].get('value')
        out[k]['trend'] = round(vv - bv, 4) if isnum(bv) and isnum(vv) else UNM
    for k in out:
        out[k]['name'], out[k]['kind'], out[k]['objective'] = KPI_DEFS[k]['name'], KPI_DEFS[k]['kind'], KPI_DEFS[k]['objective']
        out[k]['record'] = REC[KPI_DEFS[k]['record']] if R.get(KPI_DEFS[k]['record']) is not None else f"{REC[KPI_DEFS[k]['record']]} (missing)"
    return out


def evaluate(root=ROOT, inputs=None):
    """the whole evaluation; `inputs` overrides any of: records (dict name->rec|None), texts, pool_bas, playbooks,
    econsim (checks list), kpi_defs. Pure given its inputs."""
    root = Path(root)
    I = dict(inputs or {})
    R = I.get('records')
    if R is None:
        R = {k: load(v, root) for k, v in REC.items()}
        R['pool_rel'], R['pool'] = newest_pool(root)
    texts = I['texts'] if 'texts' in I else text_inputs(root)
    r4 = r4_block(R.get('pool_rel'), R.get('pool'), R.get('status'))
    K = kpis(R, root)
    k1b = dig(R.get('omv'), 'kpis.K1')
    checks = {'OC1': oc1(I.get('kpi_defs', KPI_DEFS), k1_rec=k1b if isinstance(k1b, dict) else None),
              'OC2': oc2(texts),
              'OC3': oc3(I['pool_bas'] if 'pool_bas' in I else pool_sources(root)),
              'OC4': oc4(K),
              'OC5': oc5(I['econsim'] if 'econsim' in I else econsim_checks(root)),
              'OC6': oc6(I['playbooks'] if 'playbooks' in I else playbook_sources(root), r4),
              'OC7': oc7(texts),
              'OC8': oc8(texts, R.get('omv')),
              'OC9': oc9(R.get('audit_verify')),
              'OC10': oc10(R.get('auditor_identity'), R.get('status'), I['cluster_score'] if 'cluster_score' in I else _cluster_score(root))}
    refuse(K, checks)
    recs = dict(R, pool=dict(R.get('pool') or {}, r4=r4) if R.get('pool') is not None else None)
    pairs, n_t, proven, vacuous = {}, 0, 0, 0
    for p, spec in PAIRS.items():
        e = {'v': spec[0], 'why': spec[1]}
        if spec[0] == 'T':
            n_t += 1
            e['rule'] = spec[2]
            ev = []
            for pr in spec[3]:
                if pr[0] == 'check':
                    c = checks[pr[1]]
                    ev.append({'proof': f'check {pr[1]}', 'holds': UNM if c['ok'] is None else c['ok'], 'exercised': c.get('exercised')})
                else:
                    rel = R.get('pool_rel') if pr[1] == 'pool' else REC[pr[1]]
                    ev.append({'proof': f'{rel or POOL_GLOB} {pr[2]}', 'holds': holds(dig(recs.get(pr[1]), pr[2]), pr[3]),
                               'exercised': exercised(pr[1], pr[2], recs, r4)})
            e['evidence'] = ev
            hs = [x['holds'] for x in ev]
            e['holds'] = False if False in hs else (UNM if UNM in hs else True)
            # R35 GT-B143: PROVEN only when every instance-count proof has >= 1 exercised instance
            vac = [x['proof'] for x in ev if x['holds'] is True and x.get('exercised') is not None and x['exercised'] != UNM and x['exercised'] <= 0]
            e['state'] = ('FAILED' if e['holds'] is False else 'UNMEASURED' if e['holds'] == UNM else 'VACUOUS' if vac else 'PROVEN')
            if vac:
                e['vacuous_proofs'] = vac
            proven += e['state'] == 'PROVEN'
            vacuous += e['state'] == 'VACUOUS'
        pairs[p] = e
    failed = [k for k, c in checks.items() if c['ok'] is False] + [p for p, e in pairs.items() if e.get('holds') is False]
    pending = [k for k, c in checks.items() if c['ok'] is None] + [p for p, e in pairs.items() if e.get('holds') == UNM]
    vac_l = [p for p, e in pairs.items() if e.get('state') == 'VACUOUS']
    E = {'r4': r4, 'kpis': K, 'checks': checks, '_staked': _staked_members(R.get('status')), '_transfers': _transfers(R.get('supply_lock')),
         '_burned_held': num(dig(R.get('supply_lock'), 'K3.burned_held')),
         '_detect_ok': (isnum(dig(R.get('omv'), 'detectability')) and isnum(dig(R.get('omv'), 'threshold'))
                        and dig(R.get('omv'), 'detectability') >= dig(R.get('omv'), 'threshold'))}
    try:
        cur = I['round'] if 'round' in I else current_round(root)
    except Exception:  # noqa: BLE001 — a tree without a round registry: rounds_open is 0
        cur = None
    att = attainment(E, cur, root)
    return {'objectives': {o: {'node': v[0], 'title': v[1], 'round': v[2], 'source': v[3]} for o, v in OBJECTIVES.items()},
            'branches': BRANCHES, 'extra_nodes': EXTRA_NODES, 'links': [list(l) for l in LINKS],
            'rules': {r: {'name': v[0], 'text': v[1], 'checks': list(v[2])} for r, v in RULES.items()},
            'pairs': pairs, 'checks': checks, 'kpis': K, 'r4': r4,
            'limits': {k: v for k, v in LIMITS},
            'attainment': att,
            'summary': {'pairs': len(pairs), 'tensions': n_t, 'tensions_proven': proven, 'tensions_vacuous': vacuous, 'vacuous': vac_l,
                        'failed': failed, 'pending': pending, 'attainment_problems': attainment_problems(att),
                        'verdict': 'FAIL' if failed else ('PENDING' if pending or vac_l else 'PASS')},
            'records_present': {k: R.get(k) is not None for k in REC} | {'pool': R.get('pool') is not None}}


def structure_problems(ev):
    """the matrix is complete and consistent: 36 pairs over O1..O9, every T with a rule R1..R9 and >= 1 proof. Pure."""
    probs = []
    ids = sorted(OBJECTIVES)
    want = {f'{a}-{b}' for i, a in enumerate(ids) for b in ids[i + 1:]}
    if set(ev['pairs']) != want:
        probs.append(f'pairs {len(ev["pairs"])} != the 36 of O1..O9 (missing {sorted(want - set(ev["pairs"]))[:3]})')
    for p, e in ev['pairs'].items():
        if e['v'] not in ('C', 'N', 'T'):
            probs.append(f'{p}: verdict {e["v"]}')
        if e['v'] == 'T':
            rs = e.get('rule', '').split('/')
            if not rs or any(r not in RULES for r in rs) or not e.get('evidence'):
                probs.append(f'{p}: a tension without a known rule and its proof')
    if set(ev['kpis']) != set(KPI_DEFS):
        probs.append('KPIs are not K1..K5')
    for k, v in ev['kpis'].items():
        if str(v.get('record', '')).endswith('(missing)'):
            for side in ('value', 'ours', 'external'):
                x = (v.get('value') or {}).get(side)
                if x != UNM:
                    probs.append(f'{k} value.{side}: its record is missing but it shows {x!r}, not UNMEASURED')
    return probs


def private_problems(text):
    probs = []
    if re.search(r'/Users/|/home/\w|/private/(?:tmp|var)', text):
        probs.append('a local path')
    if re.search(r'\b(?:dero|deto)1[0-9a-z]{50,}', text):
        probs.append('a wallet address')
    if re.search(r'(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])', text):
        probs.append('a full 64-hex id')
    if re.search(r'(?<![0-9a-fA-F])[0-9a-f]{16}(?![0-9a-fA-F])', text):
        probs.append('a full 16-hex member tag')
    try:
        sys.path.insert(0, str(HERE))
        import banguard
        if banguard.banned_file().exists() and banguard.scan_text(text):
            probs.append('a banned address')
    except Exception:  # noqa: BLE001 — a public clone has no ban list
        pass
    return probs


def _round_info(root):
    """R35 B372 (HT-13): kit/roundtracks.round_info of `root`'s registry (the one current-round lookup), loaded from
    `root`'s harness/kit/ or this module's own harness/kit/ (a KAT copy); None when neither has the kit."""
    import importlib.util
    for f in (Path(root) / 'harness/kit/roundtracks.py', Path(HERE.parent) / 'kit/roundtracks.py'):
        if f.is_file():
            spec = importlib.util.spec_from_file_location(f'roundtracks_for_{__name__}_{abs(hash(str(f)))}', f)
            m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(m)
            return m.round_info(root=root)
    return None


def current_round(root=ROOT):
    """the current round id, None when none. R35 B372 (HT-13): an adapter over kit/roundtracks.round_info."""
    info = _round_info(root)
    return (info['id'] or None) if info else None


def record(ev, root=ROOT, now=None):
    now = now or datetime.datetime.now().astimezone()
    r = dict(ev)
    r['step_G'] = {'round': current_round(root), 'ran_at': now.isoformat(timespec='seconds'),
                   'tool': 'harness/gametheory/gt_coherence.py --write', 'gate': 'G37 (harness/gametheory/gt_gate.py --g37)'}
    r['_doc'] = ('R34 WS1 objective coherence record (child rft §4 goal 6, §6 step G): every later round regenerates it '
                 'before the page is published; UNMEASURED = the record is missing, never 0.')
    return r


def dumps(r):
    return json.dumps(r, indent=1, sort_keys=True, default=str) + '\n'


def comparable(r):
    r = json.loads(json.dumps(r, default=str))
    r.pop('step_G', None)
    return r


def main(argv):
    if {'-h', '--help'} & set(argv):
        print(__doc__)
        return 0
    ev = evaluate(ROOT)
    if '--freeze-baselines' in argv:                   # R35 GT-B145: once per round, then re-evaluate against it
        ok, why = freeze_baselines(ev, ROOT)
        print(f'gt_coherence --freeze-baselines: {why}')
        if not ok:
            return 3
        ev = evaluate(ROOT)
    sp = structure_problems(ev)
    s = ev['summary']
    for k, c in ev['checks'].items():
        print(f"{k} {'PASS' if c['ok'] else ('PENDING' if c['ok'] is None else 'FAIL')}" + (f" {c['problems'][:2]}" if c['problems'] else '') + (f" ({c['pending']})" if c['pending'] else ''))
    for p, e in ev['pairs'].items():
        if e['v'] == 'T':
            print(f"{p} T -> {e['rule']}: {e.get('state', e['holds'])} " + ', '.join(f"{x['proof']}={x['holds']}" + (f" (exercised {x['exercised']})" if x.get('exercised') is not None else '') for x in e['evidence']))
    for k, v in ev['kpis'].items():
        print(f"{k} {v['name']}: value {v['value']['value']} (ours {v['value']['ours']}, external {v['value']['external']}) · baseline {v['baseline']['value']}")
    for o, a in ev['attainment'].items():
        print(f"{o} {a['status']}: value {a['value']} (target {a['target']}; rounds open {a['rounds_open']}; decided by {a['decided_by'] or 'none'})")
    if s['attainment_problems']:
        print(f"gt_coherence: attainment gate: {s['attainment_problems']}")
    print(f"gt_coherence: {s['pairs']} pairs, {s['tensions']} tensions, {s['tensions_proven']} proven, {s['tensions_vacuous']} vacuous · {s['verdict']}"
          + (f" · structure {sp}" if sp else ''))
    out = dumps(record(ev))
    pp = private_problems(out)
    if pp or sp:
        print(f'gt_coherence: refused: {pp + sp}')
        return 4
    if '--check' in argv:
        cur = load(OBJ_REL)
        if cur is None:
            print(f'gt_coherence --check: {OBJ_REL} missing (run --write)')
            return 3
        stale = comparable(cur) != comparable(json.loads(out))
        rnd = (cur.get('step_G') or {}).get('round')
        if stale or rnd != current_round():
            print(f'gt_coherence --check: STALE (record round {rnd}, current {current_round()}; content differs: {stale})')
            return 3
        print('gt_coherence --check: current')
    if '--write' in argv:
        (ROOT / OBJ_REL).write_text(out)
        print(f'gt_coherence: wrote {OBJ_REL}')
    return 4 if s['failed'] else (6 if s['pending'] else 0)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
