#!/usr/bin/env python3
"""disclosure_track.py — r24: the Foundation-disclosure track, re-tested every round (artifacts/dero-rft.md §0.5).

On 2026-10-20 the DERO Foundation published a range-proof soundness defect (harness/external/derofoundation-press-
20261020.txt). Round 8 audited it (harness/model/raw/forensics.json, ARCHITECTURE §25); R23/R23b re-tested the HF3
half (soundness page, G22). Until r24 nothing re-tested those verdicts when the tree moved: an anchor could drift or
vanish and the page kept drawing the R8 verdict. This tool makes the audit a per-round instrument.

Input: harness/loop/disclosure_track.json — per claim, one entry per round {round, verdict, state, why, anchors},
plus the round's new facts and the potential fixes (FORK-REQUIRED designs vs NODE-LOCAL measures, each with status).

  evaluate()   L1 every anchor {file, line, quote} is re-read: OK (the quote is on that line), DRIFT (it is on one
                  other line: reported with the new line, the claim must be re-read), MISSING / NOFILE / SHORT (FAIL:
                  the claim must be re-tested before it can render).
               L2 a verdict or state that differs from the claim's previous round must carry a `why` and at least one
                  resolving anchor outside harness/external (the EXT-under-audit rule: the advisory proves only that
                  it was said). The first entry of a claim must carry one too.
               L3 every claim has an entry for the track's current round (re-tested this round, or FAIL).
               L4 vocabularies: verdict, state, fact status, fix kind/status/feasible; a FORK-REQUIRED design must say
                  it needs a coordinated fork; an implemented NODE-LOCAL measure must cite where it is implemented.
                  r26 (FQ5, rft §0.8.2): a fact may be an INTERPRETATION (an argument from source, not a measurement);
                  it needs at least two resolving non-EXT anchors and a `refuted_if` text (what would overturn it).
               L6 every row of harness/model/raw/press.json is mapped in press_map to a track claim or to
                  "NOT-TESTED: <reason>" (r24: forensics and press number their claims differently, and five press
                  claims had no verdict row; a new Foundation claim cannot slip in untested).
               L5 no exploit content: every text of the track (and of the rendered pages with --pages) is linted
                  against EXPLOIT_PATTERNS (parameter choices for the proof's free scalar, forging procedures, step
                  lists). A match FAILS. The legacy R8 rows are linted too and reported as `legacy_lint` (they are
                  regenerated from a git-excluded audit transcript, so they are flagged for the round lead, not
                  rewritten here).
               L7 r30 (B228, G24 lag): current_round is at or after the newest MEASURED round of harness/round.json (the
                  track said R26 while R27, R28, R28d and R29 were measured, and G24 still passed: it trusted its own
                  current_round).
               L9 r35 (R35-P3): `classes` books every consensus-level class for disclosure (REQUIRED_CLASSES: range
                  proof, DVM-S1, DVM HEX amplification, registration identity), each with a due_state in CLASS_DUE, an
                  owner, a guard text, its finding ids and a resolving non-EXT anchor; a due-user-send class names
                  due_by and notify 'push'. A missing class FAILS. r36 (B398): nine required classes; a wallet or
                  sync class books consensus false with its scope (CLASS_SCOPES); `published` names the public note.
                  r36 (L7, node-local mitigations): every class carries a `mitigations` list (one entry per sub-fact:
                  fact, measure, status implemented | not-possible); an implemented entry names implemented_in (a file
                  of the tree), its test and at least one resolving non-EXT anchor; a not-possible entry says why
                  (>= 40 chars). A class without the list, or an entry short of these, FAILS.
               L8 r30 (B228, FX<->BD): a NODE-LOCAL fix that an rft §7 BD row restates ('FX-N4: …' is BD5) agrees with
                  that row's lead class: a BD lead IMPLEMENTED or closed with the fix not implemented FAILS (FX-N4 read
                  feasible-not-implemented while BD5 said IMPLEMENTED since R25), and so does an implemented fix whose
                  BD row is still OPEN.
  emit_model() harness/model/raw/disclosure.json: one row per claim (history), per R24 fact and per fix, each with its
               anchors, for gen_deroarch's press section (no anchor, no row: its resolver drops an unanchored row).
  --live       read-only RPC on 127.0.0.1:10102 (Content-Type: application/json, B38): GetInfo, GetEmissionAudit,
               GetMonetaryIntegrity, and one GET of /metrics (same port). Recomputes CalcSupply(height) from the tree's
               own constant lines and checks (S0) GetInfo.total_supply == CalcSupply(h) / 100000 — an IDENTITY: the
               published supply is the formula, so it would read the same on an inflated chain (forensics OPERATOR
               TAKEAWAY); (S1, r35 B337) the emission the auditor proved CREDITED (issued_emission) == the formula
               recomputed here over [segment_from, segment_to] (exactly when every height is verified, <= otherwise);
               (S2) the auditor's formula_supply == CalcSupply(segment_to), FAIL when segment_to is missing;
               (S3) GetMonetaryIntegrity.emission agrees with GetEmissionAudit on every shared field and both carry
               REQUIRED_SHARED (CI24-1: the r23c integrity RPC published issued 0 / false while the auditor said true);
               (S4) the HF3 exemption window is closed; (S5, B337) the auditor is healthy: enabled, audited > 0,
               alerts 0, consistent, issued = formula, payees_explained = payees, gaps 0; (S6, B339) the auditor's
               /metrics families (verified_heights, errors_total, blocks_total{verdict}, alerts, consistent) are
               exported: absent is not 0. Writes harness/runtime/disclosure_live_<ts>.txt with the denominators.
  --census N   read-only: the proofs of the transactions in the last N blocks, decoded here (transaction.go /
               proof_generate.go layout) and checked for scalar canonicality (every proof scalar < bn256.Order, read
               from cryptography/bn256/constants.go) and shape (IP rounds 7, |f| = 2·log2(ring)). Writes
               harness/runtime/disclosure_census_<ts>.json. A census can show NON-canonical encodings; it can NOT
               show a defective-witness proof (same shape, same encoding rules: forensics C1/C3).

  python3 -I harness/intel/disclosure_track.py [--check] [--emit-model] [--live] [--census N] [--pages] [--json OUT]
                                              [--rev REV [--rev-strict]] [--rebase-lines]
Exit 0 ok · 3 a check failed (also: a --live cross-check FAIL, a --census scalar >= Order) · 2 bad input.
"""
import argparse, datetime, hashlib, json, re, subprocess, sys, urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
HARNESS = HERE.parent
ROOT = HARNESS.parent
TRACK = HARNESS / 'loop/disclosure_track.json'
MODEL = HARNESS / 'model/raw/disclosure.json'
RUNTIME = HARNESS / 'runtime'
RPC = 'http://127.0.0.1:10102/json_rpc'

VERDICTS = ('CONFIRMED', 'PARTLY-CONFIRMED', 'REFUTED', 'CANNOT-DETERMINE-LOCALLY', 'NOT-TESTED', 'pending')
STATES = ('open', 'fixed-node-local', 'closed-by-design', 'report-only', 'upstream', 'pending')
FACT_STATUS = ('CONFIRMED', 'MEASURED', 'PLAUSIBLE', 'INTERPRETATION', 'pending')
INTERP_MIN_ANCHORS = 2   # r26 (FQ5): an INTERPRETATION fact argues from source, so it needs two own anchors and a refuted_if
FIX_KINDS = ('FORK-REQUIRED', 'NODE-LOCAL')
FIX_STATUS = ('design', 'implemented', 'implemented-earlier', 'feasible-not-implemented', 'infeasible', 'pending')
ANCHOR_OK = ('OK', 'DRIFT', 'OK-AT-HEAD', 'OK-AT-SEED')
# r35 (R35-P3, GT35-05/DVM35-01/CPT35-01): every consensus-level class booked for disclosure, each with a due state.
# L9: the required classes must be present (four in r35, nine since r36); a class whose send is the user's carries due_by and notify 'push'.
CLASS_DUE = ('due-user-send', 'sent', 'acknowledged', 'disclosed-upstream', 'closed')
# r36 (D-56, B398): plus the five classes the R36 disclosure sweep booked from the rfts' disclosure lists
REQUIRED_CLASSES = ('CL-RANGEPROOF', 'CL-DVM-S1', 'CL-DVM-HEX', 'CL-REG-IDENTITY', 'CL-DECODE-CANON', 'CL-DVM-GAS',
                    'CL-SC-STATE', 'CL-WALLET-PROOF', 'CL-STATEROOT', 'CL-PARITY-BIND')
# r36 (D-56, B398): the non-consensus scopes a disclosure class may name (consensus false): an upstream wallet / proof
# format, or node sync. `published` (optional) names the class's public note, which must exist in the tree.
CLASS_SCOPES = ('wallet', 'sync')
# r36 (L7): the status of one node-local mitigation entry of a class
MITIGATION_STATUS = ('implemented', 'not-possible')
REGISTRY = HARNESS / 'round.json'


def round_heads(track, root=ROOT):
    """r26 B116: {track round id: git revision} where an EARLIER round's anchors are re-read when they drift in the
    worktree. Each round's head comes from the track's own `round_heads` (explicit), else the round registry's
    head_after (else merge_commit) for that round; 'pending' and absent heads give no entry. Pure on the files."""
    out = {}
    try:
        reg = json.loads((Path(root) / 'harness/round.json').read_text(encoding='utf-8'))
    except (OSError, ValueError):
        reg = {}
    for r in reg.get('rounds') or []:
        rid = str(r.get('id') or '')
        for k in ('head_after', 'merge_commit'):
            v = str(r.get(k) or '')
            if re.fullmatch(r'[0-9a-f]{7,40}', v):
                out['R' + rid[1:] if rid[:1] == 'r' else rid] = v
                break
    out.update({k: v for k, v in (track.get('round_heads') or {}).items() if v})
    return out


def seed_of(track):
    """r28: (rev, rounds) of the track's `seeded_at` {rev, rounds, why}: the tree at which the history of the rounds
    before the track was written down; (None, ()) when absent or malformed. Pure."""
    sa = track.get('seeded_at') if isinstance(track, dict) else None
    if not isinstance(sa, dict) or not re.fullmatch(r'[0-9a-f]{7,40}', str(sa.get('rev') or '')):
        return None, ()
    rr = sa.get('rounds')
    return sa['rev'], tuple(x for x in rr if isinstance(x, str)) if isinstance(rr, list) else ()


EXTERNAL = 'harness/external/'
MIN_QUOTE = 12

# Exploit-content lint (dero-rft §5: no exploit content for the range-proof defect or any inflation technique). The
# patterns target PROCEDURAL or PARAMETRIC text (a value choice for the free scalar, a construction procedure, a step
# list), not the defensive vocabulary the audit needs ("μ is in no preimage", "what must be bound"). Each one is proved
# by a KAT (harness/kat/test_disclosure_track_r24.py DT4).
EXPLOIT_PATTERNS = [
    ('free-scalar choice', r'\b(choos\w*|pick\w*|select\w*|solv\w*|tun\w*|adjust\w*)\s+(the\s+|a\s+)?(proof\.)?(mu|μ|blinding scalar)\b'),
    ('free-scalar formula', r'(?<![\w.])(proof\.)?(mu|μ)\s*(:=|=|←)\s*\S'),
    ('forging procedure', r'\b(how\s+to|steps?\s+to|in\s+order\s+to|we\s+can|you\s+can|one\s+can|attackers?\s+can|prover\s+can)\s+'
                          r'(forge|build|construct|craft|make)\s+(a|an|the)?\s*(\w+\s+)?(proof|transfer|witness|transaction)s?\b'),
    ('witness recipe', r'\b(adversarial|malicious|bad|invalid)\s+witness\s+(construction|recipe|generation|for)\b'),
    ('step list', r'\bstep\s*\d+\s*[:.)]\s*[^.]{0,80}\b(mu|μ|witness|out-of-range|bits?|that|t̂)\b'),
    ('out-of-range recipe', r'\bout[- ]of[- ]range\s+(bits?|values?|amounts?)\b[^.]{0,50}\b(then|so that|and set|encode|commit)\b'),
    ('exploit artefact', r'\b(here\s+is|below\s+is|the\s+following|attached|a\s+working|our)\s+(proof[- ]of[- ]concept|PoC|exploit)\b'
                         r'|\bexploit\s+(code|script|recipe|steps|procedure)\b'),
    ('inflation recipe', r'\b(how\s+to|in\s+order\s+to)\s+(mint|inflate|create)\b[^.]{0,40}\b(coins?|DERO|supply|value)\b'),
]
_EXPLOIT = [(n, re.compile(p, re.I)) for n, p in EXPLOIT_PATTERNS]

TYPO = str.maketrans({'‘': "'", '’': "'", '“': '"', '”': '"', '–': '-', '—': '-', ' ': ' ', '…': '...'})


def norm(s):
    """gen_deroarch.norm: whitespace runs and typographic quotes, nothing else"""
    return re.sub(r'\s+', ' ', str(s or '').translate(TYPO)).strip()


# ───────────────────────────── anchors ─────────────────────────────
_LC = {}
REV_FALLBACK = True     # --rev: files absent at rev are read from the worktree (--rev-strict turns it off)


def file_lines(rel, root=ROOT, rev=None):
    """the file's lines from disk (rev None) or from `git show rev:rel` (a later round re-reads at its own head)"""
    key = (str(root), rel, rev)
    if key not in _LC:
        try:
            if rev:
                out = subprocess.run(['git', 'show', f'{rev}:{rel}'], cwd=root, capture_output=True, timeout=30)
                _LC[key] = out.stdout.decode(errors='replace').splitlines() if out.returncode == 0 else None
                if _LC[key] is None and REV_FALLBACK and (root / rel).is_file():
                    # a file this patch adds (or a runtime capture) is not at rev: read it from the worktree, as the
                    # rebased tree will hold it
                    _LC[key] = (root / rel).read_text(errors='replace').splitlines()
            else:
                p = Path(rel).expanduser() if rel.startswith('~') else (Path(rel) if Path(rel).is_absolute() else root / rel)
                _LC[key] = p.read_text(errors='replace').splitlines()
        except (OSError, subprocess.SubprocessError):
            _LC[key] = None
    return _LC[key]


def resolve(a, root=ROOT, rev=None):
    """{file, line, quote} -> status OK | DRIFT (on one other line) | MULTI (not on its line, on several) | MISSING |
    NOFILE | SHORT, with the line(s) where the quote is now"""
    rel, q, line = str(a.get('file') or ''), norm(a.get('quote')), a.get('line')
    out = {'file': rel, 'line': line, 'quote': a.get('quote')}
    if len(q) < MIN_QUOTE:
        return {**out, 'status': 'SHORT'}
    ls = file_lines(rel, root, rev)
    if ls is None:
        return {**out, 'status': 'NOFILE'}
    hits = [i + 1 for i, l in enumerate(ls) if q in norm(l)]
    if not hits:
        return {**out, 'status': 'MISSING'}
    if isinstance(line, int) and line in hits:
        return {**out, 'status': 'OK', 'now': line}
    if len(hits) == 1:
        return {**out, 'status': 'DRIFT', 'now': hits[0]}
    return {**out, 'status': 'MULTI', 'now': hits[:5]}


def is_external(a):
    return str(a.get('file') or '').startswith(EXTERNAL)


# ───────────────────────────── lint ─────────────────────────────
def texts(o, path=''):
    """every string inside o, with its JSON path. An anchor's `quote` is skipped: it must resolve verbatim to a line of
    the tree (L1), so it cannot carry text the track invented — and the honest prover's own lines (e.g. the line that
    computes the blinding response) would otherwise read as a formula"""
    if isinstance(o, str):
        yield path, o
    elif isinstance(o, dict):
        for k, v in o.items():
            if k == 'quote' and 'file' in o:
                continue
            yield from texts(v, f'{path}.{k}' if path else str(k))
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from texts(v, f'{path}[{i}]')


def lint_text(s):
    return [n for n, rx in _EXPLOIT if rx.search(str(s))]


def lint(o, where):
    hits = []
    for p, s in texts(o):
        for n in lint_text(s):
            hits.append({'where': f'{where}:{p}', 'pattern': n, 'text': s[:160]})
    return hits


# ───────────────────────────── evaluate ─────────────────────────────
def round_index(track):
    return {r: i for i, r in enumerate(track.get('rounds') or [])}


def newest_measured(reg):
    """r30 (B228): the track label ('R29', 'R28d') of the newest round whose registry status is measured or shipped;
    None when the registry has none. Pure."""
    ms = [r.get('id') for r in (reg or {}).get('rounds') or [] if r.get('status') in ('measured', 'shipped')]
    return ('R' + ms[-1][1:]) if ms and str(ms[-1])[:1] == 'r' else None


def read_registry(root=ROOT):
    try:
        return json.loads((Path(root) / 'harness/round.json').read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return None


def lag_problems(track, reg):
    """r30 (B228, L7): ['…'] when the track's current_round is before the registry's newest measured round (or that
    round is not in the track at all). Pure."""
    nm, cur, ri = newest_measured(reg), track.get('current_round'), round_index(track)
    if not nm:
        return []
    if nm not in ri:
        return [f'G24 lag: the newest measured round {nm} (harness/round.json) is not in the track rounds {track.get("rounds")}: book it (live record or pending live)']
    if cur in ri and nm in ri and ri[cur] < ri[nm]:
        return [f'G24 lag: current_round {cur} is before the newest measured round {nm} (harness/round.json): re-test and book the rounds since']
    return []


FX_BD_RX = re.compile(r'^\s*(FX-N\d+)\b')


def bd_leads(root=ROOT):
    """r30 (B228): {fix id: (BD id, lead class)} from the rft §7 BD rows whose item cell starts with a NODE-LOCAL fix
    id ('FX-N4: relay/mempool policy …' is BD5); {} when the rft or backlog_truth is unreadable."""
    try:
        import importlib.util as _u
        spec = _u.spec_from_file_location('bt_for_dt', str(Path(root) / 'harness/intel/backlog_truth.py'))
        bt = _u.module_from_spec(spec)
        spec.loader.exec_module(bt)
        rows = bt.backlog_rows((Path(root) / 'artifacts/dero-rft.md').read_text(encoding='utf-8'))
    except (OSError, ValueError, AttributeError, ImportError, SyntaxError):
        return {}
    out = {}
    for i, r in rows.items():
        m = FX_BD_RX.match(re.sub(r'[`*]', '', (r.get('cells') or ['', ''])[1]))
        if i.startswith('BD') and m:
            out[m.group(1)] = (i, bt.lead_class(r.get('status')))
    return out


def fx_bd_problems(track, bd):
    """r30 (B228, L8): ['…'] for every NODE-LOCAL fix whose status disagrees with its BD row's lead class. Pure."""
    out = []
    for x in track.get('fixes') or []:
        if x.get('kind') != 'NODE-LOCAL' or x.get('id') not in (bd or {}):
            continue
        rid, cls = bd[x['id']]
        impl = x.get('status') in ('implemented', 'implemented-earlier')
        if cls in ('implemented', 'closed') and not impl:
            out.append(f'fix {x["id"]}: status {x.get("status")} while rft §7 {rid} leads {cls.upper()} (FX<->BD cross-check)')
        if impl and cls not in ('implemented', 'closed'):
            out.append(f'fix {x["id"]}: implemented while rft §7 {rid} still leads {cls.upper()} (FX<->BD cross-check)')
    return out


def evaluate(track, root=ROOT, rev=None, legacy=None, pages=None, registry=None, bd=None, round_checks=False):
    why, drift, bad, resolved = [], [], [], []
    ri = round_index(track)
    cur = track.get('current_round')
    if cur not in ri:
        why.append(f'current_round {cur!r} is not in rounds {track.get("rounds")}')
    # r30 (B228): L7/L8 judge the committed track against the tree's registry and rft (G24 and the CLI pass
    # round_checks=True); a forged track in a KAT is judged against the registry / BD map it passes, if any
    if round_checks or registry is not None:
        why += lag_problems(track, read_registry(root) if registry is None else registry)
    if round_checks or bd is not None:
        why += fx_bd_problems(track, bd_leads(root) if bd is None else bd)
    heads = round_heads(track, root)

    def anchors_of(where, anchors, rnd=None):
        rs = []
        for a in anchors or []:
            r = resolve(a, root, rev)
            # r26 B116: an EARLIER round's anchor that drifted in the tree being read is re-read at that round's head:
            # if its quote is on its cited line there, it is OK-AT-HEAD (true when that round was closed), not drift.
            # --rebase-lines never moves it (history keeps the line it cited), so before this it drifted for ever
            # (NF24-5, R26 Part A). A quote MISSING from the tree is still a re-test, whatever the head says.
            if r['status'] == 'DRIFT' and rnd and cur in ri and ri.get(rnd, ri[cur]) < ri[cur] and heads.get(rnd):
                h = resolve(a, root, heads[rnd])
                if h['status'] == 'OK':
                    r = {**r, 'status': 'OK-AT-HEAD', 'head': heads[rnd]}
            # r28 (backlog-sweep, the R23 X-SUPPLY drift emission_audit.go:578 -> :580): the history of the rounds
            # BEFORE the track existed (R8, R23, R23b) was written at the seed tree, so its lines are that tree's lines,
            # not their round's (R23's quote was on line 392 at R23's head and on 578 at the seed). Such an anchor that
            # drifts and is not OK at its round's head is re-read at `seeded_at.rev`: OK there = OK-AT-SEED. A MISSING
            # quote is still a re-test, and a round outside seeded_at.rounds never gets this reading.
            seed = seed_of(track)
            if r['status'] == 'DRIFT' and rnd and rnd in seed[1] and seed[0]:
                if resolve(a, root, seed[0])['status'] == 'OK':
                    r = {**r, 'status': 'OK-AT-SEED', 'head': seed[0]}
            r['where'] = where
            rs.append(r)
            resolved.append(r)
            if r['status'] == 'DRIFT':
                drift.append(r)
            elif r['status'] not in ANCHOR_OK:
                bad.append(r)
        return rs

    claims = track.get('claims') or []
    seen = set()
    for c in claims:
        cid = c.get('id')
        if not cid or cid in seen:
            why.append(f'claim id {cid!r} missing or repeated')
            continue
        seen.add(cid)
        hist = c.get('history') or []
        if not hist:
            why.append(f'{cid}: no history')
            continue
        order = [ri.get(h.get('round'), -1) for h in hist]
        if order != sorted(order) or len(set(order)) != len(order) or -1 in order:
            why.append(f'{cid}: history rounds {[h.get("round") for h in hist]} not in track order / unknown / repeated')
        prev = None
        for h in hist:
            tag = f'{cid}@{h.get("round")}'
            if h.get('verdict') not in VERDICTS:
                why.append(f'{tag}: verdict {h.get("verdict")!r} not in {VERDICTS}')
            if h.get('state') not in STATES:
                why.append(f'{tag}: state {h.get("state")!r} not in {STATES}')
            rs = anchors_of(tag, h.get('anchors'), h.get('round'))
            own = [r for r in rs if r['status'] in ANCHOR_OK and not is_external(r)]
            changed = prev is None or (h.get('verdict'), h.get('state')) != (prev.get('verdict'), prev.get('state'))
            if changed and h.get('verdict') != 'pending':
                if not own:
                    why.append(f'{tag}: verdict/state {"set" if prev is None else "changed"} '
                               f'({(prev or {}).get("verdict")}/{(prev or {}).get("state")} -> {h.get("verdict")}/{h.get("state")}) '
                               f'without a resolving non-EXT anchor')
                if len(norm(h.get('why'))) < 20:
                    why.append(f'{tag}: verdict/state changed without a why')
            prev = h
        if cur in ri and not any(h.get('round') == cur for h in hist):
            why.append(f'{cid}: not re-tested in the current round {cur}')
    for f in track.get('facts') or []:
        tag = f'fact {f.get("id")}'
        if f.get('status') not in FACT_STATUS:
            why.append(f'{tag}: status {f.get("status")!r} not in {FACT_STATUS}')
        rs = anchors_of(tag, f.get('anchors'), f.get('round'))
        own = [r for r in rs if r['status'] in ANCHOR_OK and not is_external(r)]
        if f.get('status') != 'pending' and not own:
            why.append(f'{tag}: {f.get("status")} without a resolving non-EXT anchor')
        if f.get('status') == 'INTERPRETATION':
            if len({(r['file'], r['line']) for r in own}) < INTERP_MIN_ANCHORS:
                why.append(f'{tag}: an INTERPRETATION needs at least {INTERP_MIN_ANCHORS} resolving non-EXT anchors')
            if len(norm(f.get('refuted_if'))) < 20:
                why.append(f'{tag}: an INTERPRETATION must say what would refute it (refuted_if)')
        for cl in f.get('claims') or []:
            if cl not in seen:
                why.append(f'{tag}: names unknown claim {cl}')
    for x in track.get('fixes') or []:
        tag = f'fix {x.get("id")}'
        if x.get('kind') not in FIX_KINDS:
            why.append(f'{tag}: kind {x.get("kind")!r} not in {FIX_KINDS}')
        if x.get('status') not in FIX_STATUS:
            why.append(f'{tag}: status {x.get("status")!r} not in {FIX_STATUS}')
        if x.get('feasible') not in (True, False, 'pending'):
            why.append(f'{tag}: feasible must be true, false or "pending"')
        if x.get('kind') == 'FORK-REQUIRED':
            if 'coordinated' not in norm(x.get('design')).lower() and 'coordinated' not in norm(x.get('compat')).lower():
                why.append(f'{tag}: a FORK-REQUIRED design must state that it needs a coordinated fork')
            if x.get('status') in ('implemented', 'implemented-earlier'):
                why.append(f'{tag}: a FORK-REQUIRED change cannot be implemented node-locally')
        rs = anchors_of(tag, x.get('anchors'))
        if not [r for r in rs if r['status'] in ANCHOR_OK]:
            why.append(f'{tag}: no resolving anchor')
        if x.get('status') in ('implemented', 'implemented-earlier') and not x.get('implemented_in'):
            why.append(f'{tag}: implemented without implemented_in (the file that implements it)')
        if x.get('status') == 'infeasible' and x.get('feasible') is not False:
            why.append(f'{tag}: status infeasible but feasible is {x.get("feasible")!r}')
        for cl in x.get('claims') or []:
            if cl not in seen:
                why.append(f'{tag}: names unknown claim {cl}')
    cls_seen = set()
    for x in track.get('classes') or []:
        tag = f'class {x.get("id")}'
        if not x.get('id') or x['id'] in cls_seen:
            why.append(f'{tag}: id missing or repeated')
            continue
        cls_seen.add(x['id'])
        # r36 (D-56, B398): a wallet or sync class is booked too, but only with consensus False AND its named scope
        if x.get('consensus') is not True and not (x.get('consensus') is False and x.get('scope') in CLASS_SCOPES):
            why.append(f'{tag}: a disclosure class is consensus-level (consensus true) or names its scope {CLASS_SCOPES} '
                       'with consensus false')
        if x.get('due_state') not in CLASS_DUE:
            why.append(f'{tag}: due_state {x.get("due_state")!r} not in {CLASS_DUE}')
        if not norm(x.get('owner')):
            why.append(f'{tag}: no owner')
        if x.get('due_state') == 'due-user-send':
            if not re.fullmatch(r'R\d+\w*', str(x.get('due_by') or '')):
                why.append(f'{tag}: due-user-send without due_by (a round id)')
            if x.get('notify') != 'push':
                why.append(f'{tag}: due-user-send must be push-notified (notify "push")')
        if len(norm(x.get('guard'))) < 20:
            why.append(f'{tag}: no guard text (the defensive measure or the fork rule that closes the class)')
        if not x.get('findings'):
            why.append(f'{tag}: names no finding')
        rs = anchors_of(tag, x.get('anchors'))
        if not [r for r in rs if r['status'] in ANCHOR_OK and not is_external(r)]:
            why.append(f'{tag}: no resolving non-EXT anchor')
        # r36 (B398): `published` names the class's public note; one of the class's own anchors must resolve in it
        if x.get('published') and not [r for r in rs if r['status'] in ANCHOR_OK and str(r.get('file')) == str(x['published'])]:
            why.append(f'{tag}: published note {x["published"]} has no resolving anchor of this class')
        # r36 (D-57, B399): the send lifecycle. 'sent' is set only on the user's report and names its date; a class the
        # Foundation answered ('acknowledged', 'closed') carries the reply as the user reported it; 'closed' says why
        if x.get('due_state') in ('sent', 'acknowledged', 'closed'):
            if not re.fullmatch(r'\d{4}-\d{2}-\d{2}', str(x.get('sent_at') or '')):
                why.append(f'{tag}: {x["due_state"]} without sent_at (the date the user reported the send, YYYY-MM-DD)')
        if x.get('due_state') in ('acknowledged', 'closed'):
            rsp = [r for r in x.get('responses') or [] if isinstance(r, dict)]
            if not rsp:
                why.append(f'{tag}: {x["due_state"]} without responses (the Foundation reply as the user reported it)')
            for r in rsp:
                if (not re.fullmatch(r'\d{4}-\d{2}-\d{2}', str(r.get('at') or '')) or r.get('by') != 'user-report'
                        or len(norm(r.get('summary'))) < 20):
                    why.append(f'{tag}: a response needs at (YYYY-MM-DD), by "user-report" and a summary (>= 20 chars)')
        if x.get('due_state') == 'closed' and len(norm(x.get('closed_why'))) < 20:
            why.append(f'{tag}: closed without closed_why')
        # r36 (L7): the node-local mitigations of the class, one entry per sub-fact
        mits = x.get('mitigations')
        if not isinstance(mits, list) or not mits:
            why.append(f'{tag}: no mitigations list (each sub-fact: the node-local measure, or why none is possible)')
            mits = []
        for k, m in enumerate(mits):
            mt = f'{tag}: mitigation {k}'
            if not isinstance(m, dict) or len(norm(m.get('fact'))) < 10 or not norm(m.get('measure')):
                why.append(f'{mt}: needs fact and measure')
                continue
            if m.get('status') not in MITIGATION_STATUS:
                why.append(f'{mt}: status {m.get("status")!r} not in {MITIGATION_STATUS}')
            mrs = anchors_of(mt, m.get('anchors'))
            if m.get('status') == 'implemented':
                if not m.get('implemented_in') or file_lines(str(m['implemented_in']), root, rev) is None:
                    why.append(f'{mt}: implemented without implemented_in (a file of the tree)')
                if len(norm(m.get('test'))) < 10:
                    why.append(f'{mt}: implemented without its test')
                if not [r for r in mrs if r['status'] in ANCHOR_OK and not is_external(r)]:
                    why.append(f'{mt}: implemented without a resolving non-EXT anchor')
            elif m.get('status') == 'not-possible' and len(norm(m.get('why'))) < 40:
                why.append(f'{mt}: not-possible without why (>= 40 chars: the exact reason no node-local measure covers it)')
        for cl in x.get('claims') or []:
            if cl not in seen:
                why.append(f'{tag}: names unknown claim {cl}')
    # like L7/L8, the required set judges the committed track (the CLI and G24 pass round_checks=True); a forged track
    # in a KAT that books classes is judged too
    for need in REQUIRED_CLASSES if (round_checks or 'classes' in track) else ():
        if need not in cls_seen:
            why.append(f'disclosure class {need} is not booked (L9: every consensus-level class has a due state)')
    pm = track.get('press_map') or {}
    for pid, tgt in pm.items():
        if not (tgt in seen or str(tgt).startswith('NOT-TESTED:')):
            why.append(f'press_map {pid} -> {tgt!r}: neither a track claim nor "NOT-TESTED: <reason>"')
    for r in ((legacy or {}).get('press') or {}).get('rows') or []:
        if r.get('id') not in pm:
            why.append(f'press row {r.get("id")} has no press_map entry: a new Foundation claim must be mapped (L6)')
    for r in bad:
        why.append(f'anchor {r["status"]} {r["file"]}:{r["line"]} ({r["where"]}): re-test the claim')
    hits = lint(track, 'track')
    for k, v in (pages or {}).items():
        for n in lint_text(v):
            hits.append({'where': f'page:{k}', 'pattern': n, 'text': ''})
    for h in hits:
        why.append(f'exploit-like content ({h["pattern"]}) at {h["where"]}')
    leg = []
    for k, doc in (legacy or {}).items():
        for r in (doc or {}).get('rows') or []:
            for p, s in texts({kk: vv for kk, vv in r.items() if kk in ('title', 'claim', 'reasoning', 'what', 'said')}):
                for n in lint_text(s):
                    leg.append({'where': f'{k}:{r.get("id")}.{p}', 'pattern': n})
    st = {}
    for r in resolved:
        st[r['status']] = st.get(r['status'], 0) + 1
    return {'ok': not why, 'why': why, 'rev': rev or 'worktree', 'current_round': cur, 'claims': len(claims),
            'classes': {x.get('id'): x.get('due_state') for x in track.get('classes') or [] if isinstance(x, dict)},
            'awaiting_send': [x.get('id') for x in track.get('classes') or [] if isinstance(x, dict) and x.get('due_state') == 'due-user-send'],
            'awaiting_reply': [x.get('id') for x in track.get('classes') or [] if isinstance(x, dict) and x.get('due_state') == 'sent'],
            'facts': len(track.get('facts') or []), 'fixes': len(track.get('fixes') or []),
            'anchors': len(resolved), 'anchor_status': st,
            'drift': [{k: r[k] for k in ('where', 'file', 'line', 'now')} for r in drift],
            'bad': [{k: r.get(k) for k in ('where', 'file', 'line', 'status', 'now')} for r in bad],
            'lint_hits': hits, 'legacy_lint': leg}


def rebase_lines(track, rep_drift):
    """--rebase-lines: move the line of a DRIFTed anchor to where its quote is now, for the CURRENT round's entries,
    facts and the fixes only. Earlier rounds keep the line they cited; r26 B116: evaluate() re-reads such an anchor at
    its round's head (round_heads), so it is OK-AT-HEAD instead of drifting for ever. Never
    touches a MISSING anchor: a vanished quote means re-test, not renumber. Returns the number of lines moved."""
    cur, moved = track.get('current_round'), 0
    groups = [h.get('anchors') or [] for c in track.get('claims') or [] for h in c.get('history') or [] if h.get('round') == cur]
    groups += [f.get('anchors') or [] for f in track.get('facts') or [] if f.get('round') == cur]
    groups += [x.get('anchors') or [] for x in track.get('fixes') or []]
    # r36 (L7): the disclosure classes and their mitigations describe the tree as it is now, like the fixes
    groups += [x.get('anchors') or [] for x in track.get('classes') or [] if isinstance(x, dict)]
    groups += [m.get('anchors') or [] for x in track.get('classes') or [] if isinstance(x, dict)
               for m in x.get('mitigations') or [] if isinstance(m, dict)]
    for anchors in groups:
        for a in anchors:
            r = resolve(a)
            if r['status'] == 'DRIFT':
                a['line'] = r['now']
                moved += 1
    return moved


def latest(c):
    return (c.get('history') or [{}])[-1]


# ───────────────────────────── model rows for gen_deroarch ─────────────────────────────
def page_class(rel, root=ROOT):
    """the src-arch class of a path (prep_corpus.class_of): harness code and loop files have none, so the page's resolver
    would count them as unresolved anchors; the model carries only anchors the page can class (the track keeps all)"""
    sys.path.insert(0, str(root / 'harness'))
    try:                       # no fallback: a harness without prep_corpus cannot class anything, and must say so
        from prep_corpus import class_of
        return class_of(root / rel)
    finally:
        sys.path.pop(0)


def _ev(anchors, root=ROOT):
    return [{'file': a['file'], 'quote': a['quote'], 'line': a.get('line')} for a in anchors or []
            if a.get('file') and page_class(a['file'], root)]


def emit_model(track, root=ROOT):
    rows = []
    rounds = track.get('rounds') or []
    for c in track.get('claims') or []:
        lt = latest(c)
        hist = {h['round']: {'verdict': h.get('verdict'), 'state': h.get('state'), 'why': h.get('why', '')}
                for h in c.get('history') or []}
        rows.append({'id': f'dt-claim-{c["id"].lower()}', 'section': 'disclosure', 'kind': 'track-claim',
                     'class': 'SRC', 'title': f'{c["id"]} — {c.get("title", "")}', 'claim': lt.get('why', ''),
                     'press_ids': c.get('press') or [], 'track_id': c['id'], 'history': hist, 'rounds': rounds,
                     'verdict_now': lt.get('verdict'), 'state_now': lt.get('state'),
                     'evidence': _ev(lt.get('anchors'), root)})
    for f in track.get('facts') or []:
        rows.append({'id': f'dt-fact-{f["id"].lower()}', 'section': 'disclosure', 'kind': 'track-fact', 'class': 'SRC',
                     'title': f'{f["id"]} — {f.get("title", "")}', 'claim': f.get('text', ''),
                     'round': f.get('round'), 'status': f.get('status'), 'claims': f.get('claims') or [],
                     'all_anchors': bool(f.get('all_anchors')), 'evidence': _ev(f.get('anchors'), root),
                     **({'refuted_if': f['refuted_if']} if f.get('refuted_if') else {})})
    for x in track.get('fixes') or []:
        rows.append({'id': f'dt-fix-{x["id"].lower()}', 'section': 'disclosure', 'kind': 'track-fix', 'class': 'SRC',
                     'title': f'{x["id"]} — {x.get("title", "")}', 'claim': x.get('design', ''),
                     'fix_kind': x.get('kind'), 'status': x.get('status'), 'feasible': x.get('feasible'),
                     'verify': x.get('verify', ''), 'compat': x.get('compat', ''), 'claims': x.get('claims') or [],
                     'implemented_in': x.get('implemented_in', ''), 'evidence': _ev(x.get('anchors'), root)})
    return {'key': 'disclosure', 'generated_by': 'harness/intel/disclosure_track.py --emit-model',
            'track_sha': hashlib.sha256(json.dumps(track, sort_keys=True).encode()).hexdigest()[:16],
            'rows': rows, 'unverified': []}


def model_current(track, model_doc, root=ROOT):
    return bool(model_doc) and model_doc == emit_model(track, root)


# ───────────────────────────── live, read-only ─────────────────────────────
def rpc(method, params=None, url=RPC, timeout=15):
    body = {'jsonrpc': '2.0', 'id': 1, 'method': method}
    if params is not None:
        body['params'] = params
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        d = json.loads(r.read().decode())
    if 'error' in d and d['error']:
        raise RuntimeError(f'{method}: {d["error"]}')
    return d.get('result')


def _const(rel, rx, root=ROOT, rev=None):
    for i, l in enumerate(file_lines(rel, root, rev) or []):
        m = re.search(rx, l)
        if m:
            return m, i + 1
    raise LookupError(f'{rel}: no line matches {rx}')


def supply_formula(root=ROOT, rev=None):
    """CalcSupply as the tree states it, read from its own lines (a refactor that moves them fails loudly, not silently):
    PREMINE + the hard-coded claim credit + sum over halving epochs of CalcBlockReward(epoch start) x blocks"""
    pm, lp = _const('config/config.go', r'const PREMINE uint64 = (\d+)', root, rev)
    bt, lb = _const('config/config.go', r'const BLOCK_TIME = uint64\((\d+)\)', root, rev)
    cr, lc = _const('blockchain/supply.go', r'supply \+= (\d+)$', root, rev)
    ri, lr = _const('blockchain/transaction_execute.go', r'const RewardReductionInterval = (\d+) \* (\d+) / config\.BLOCK_TIME', root, rev)
    br, lbr = _const('blockchain/transaction_execute.go', r'const BaseReward = \((\d+) \* (\d+) \* config\.BLOCK_TIME\) / (\d+)', root, rev)
    _const('blockchain/transaction_execute.go', r'return BaseReward >> \(\(height \+ RewardReductionInterval\) / RewardReductionInterval\)', root, rev)
    T = int(bt.group(1))
    RRI = int(ri.group(1)) * int(ri.group(2)) // T
    BASE = (int(br.group(1)) * int(br.group(2)) * T) // int(br.group(3))
    PRE, CRED = int(pm.group(1)), int(cr.group(1))

    def reward(h):
        return BASE >> ((h + RRI) // RRI)

    def calc(height):
        s, rem, ep = PRE + CRED, height, 0
        while rem > 0:
            n = min(RRI, rem)
            s += reward(ep) * n
            rem -= n
            ep += RRI
        return s
    src = {'PREMINE': f'config/config.go:{lp}', 'BLOCK_TIME': f'config/config.go:{lb}', 'credit': f'blockchain/supply.go:{lc}',
           'RewardReductionInterval': f'blockchain/transaction_execute.go:{lr}', 'BaseReward': f'blockchain/transaction_execute.go:{lbr}'}
    return calc, {'PREMINE': PRE, 'credit': CRED, 'RRI': RRI, 'BaseReward': BASE, 'src': src}


SHARED_EMISSION = ('enabled', 'status', 'audited', 'alerts', 'segment_from', 'segment_to', 'observed_emission',
                   'formula_emission', 'emission_consistent', 'formula_supply', 'issued_emission',
                   'issued_matches_formula', 'payees', 'payees_verified', 'payees_explained', 'burns', 'gaps', 'reorgs')


# r35 (rft §7 B337, FX35-02): fields both emission RPCs must CARRY (S3 judges presence as well as equality: two RPCs
# that both drop a field agree vacuously) and the auditor-health conditions S5 requires
REQUIRED_SHARED = ('enabled', 'audited', 'alerts', 'segment_from', 'segment_to', 'emission_consistent', 'issued_emission',
                   'issued_matches_formula', 'payees', 'payees_explained', 'gaps')
# r35 (B339, FX35-04): the /metrics families of the emission auditor (cmd/derod/rpc/emission_audit.go); a family that
# is not exported is ABSENT, never 0
EMISSION_PROM = ('dero_emission_audit_alerts_total', 'dero_emission_audit_consistent',
                 'dero_emission_audit_verified_heights', 'dero_emission_audit_errors_total',
                 'dero_emission_audit_blocks_total')
_PROM_RX = re.compile(r'^(dero_emission_audit_[a-z_]+)(\{verdict="([^"]*)"\})?\s+(\S+)\s*$')


def parse_emission_prom(text):
    """{family: value} and {'blocks_total_by_verdict': {verdict: n}} from derod /metrics text; a family that is not in
    the text is not in the result (absent is not 0). Pure."""
    out, by = {}, {}
    for l in (text or '').splitlines():
        m = _PROM_RX.match(l)
        if not m:
            continue
        try:
            v = float(m.group(4))
        except ValueError:
            continue
        v = int(v) if v.is_integer() else v
        if m.group(3) is not None:
            by[m.group(3)] = v
            out[m.group(1)] = out.get(m.group(1), 0) + v
        else:
            out[m.group(1)] = v
    if by:
        out['blocks_total_by_verdict'] = dict(sorted(by.items()))
    return out


def _int(x):
    return x if isinstance(x, int) and not isinstance(x, bool) else None


def live_checks(info, audit, integ, calc, prom=None):
    """(checks, ok) — pure; the KAT feeds forged readings.
    r35 (B337, FX35-02): S0 is the published-supply IDENTITY (GetInfo.total_supply is CalcSupply: it reads the same on
    an inflated chain, so it proves only that this build's formula is the tree's); S1 is the falsifiable one: the
    emission the auditor saw CREDITED (issued_emission, the coinbase payouts it proved in the balance tree) against the
    formula recomputed HERE from the tree's own constants over the audited segment. S2 FAILS when segment_to is
    missing (it used to be skipped), S3 needs the core fields present in both RPCs, S5 is the auditor's health (enabled,
    audited > 0, alerts 0, consistent, issued = formula, every payee explained, no gaps) and S6 (B339) needs the
    auditor's /metrics families exported (absent is not 0)."""
    out = []
    audit, info = audit or {}, info or {}
    h = int(info.get('height') or 0)
    want = calc(h) // 100000
    out.append(('S0 GetInfo.total_supply is the formula (identity: cannot detect inflation)', info.get('total_supply') == want,
                f'height {h}: total_supply {info.get("total_supply")} vs CalcSupply(h)/100000 = {want}'))
    sf, st = _int(audit.get('segment_from')), _int(audit.get('segment_to'))
    vh, uh, iss = _int(audit.get('verified_heights')), _int(audit.get('unverified_heights')), _int(audit.get('issued_emission'))
    if sf and st and st >= sf and vh is not None and uh is not None and iss is not None:
        hf, span = calc(st) - calc(sf - 1), st - sf + 1
        full = uh == 0 and vh == span
        s1 = (iss == hf) if full else (vh + uh == span and iss <= hf)
        out.append(('S1 credited emission == formula recomputed here over the audited segment', s1,
                    f'segment {sf}..{st} ({span} heights, verified {vh}, unverified {uh}): issued_emission {iss} vs '
                    f'CalcSupply({st}) - CalcSupply({sf - 1}) = {hf}' + ('' if full else ' (partial: issued <= formula)')))
    else:
        out.append(('S1 credited emission == formula recomputed here over the audited segment', False,
                    f'cannot judge: segment_from {audit.get("segment_from")}, segment_to {audit.get("segment_to")}, '
                    f'verified_heights {audit.get("verified_heights")}, unverified_heights {audit.get("unverified_heights")}, '
                    f'issued_emission {audit.get("issued_emission")} (absent is not 0)'))
    if st:
        out.append(('S2 auditor formula_supply == CalcSupply(segment_to)', audit.get('formula_supply') == calc(st),
                    f'segment_to {st}: formula_supply {audit.get("formula_supply")} vs {calc(st)}'))
    else:
        out.append(('S2 auditor formula_supply == CalcSupply(segment_to)', False,
                    f'segment_to missing ({audit.get("segment_to")!r}): the auditor published no segment'))
    em = (integ or {}).get('emission') or {}
    diff = [k for k in SHARED_EMISSION if k in audit and k in em and audit[k] != em[k]]
    miss = [k for k in SHARED_EMISSION if k in audit and k not in em]
    need = [k for k in REQUIRED_SHARED if k not in audit or k not in em]
    out.append(('S3 GetMonetaryIntegrity.emission agrees with GetEmissionAudit', not diff and not miss and not need,
                ('disagree: ' + ', '.join(f'{k} audit={audit[k]} integrity={em[k]}' for k in diff)
                 + (f'; integrity lacks {miss}' if miss else '') + (f'; required field(s) absent {need}' if need else ''))
                if (diff or miss or need) else f'{len([k for k in SHARED_EMISSION if k in audit])} shared fields equal'))
    hx = (integ or {}).get('hf3_exemption') or {}
    out.append(('S4 HF3 exemption window closed', hx.get('window_closed') is True and hx.get('all_below_hf3') is True,
                f'entries {hx.get("entries")}, heights {hx.get("min_height")}..{hx.get("max_height")} < hf3 '
                f'{hx.get("hf3_height")}, last_includable {hx.get("last_includable_height")}, chain {hx.get("chain_height")}, '
                f'window_closed {hx.get("window_closed")}'))
    sick = []
    if audit.get('enabled') is not True:
        sick.append(f'enabled {audit.get("enabled")}')
    if not (_int(audit.get('audited')) or 0) > 0:
        sick.append(f'audited {audit.get("audited")}')
    if _int(audit.get('alerts')) != 0:
        sick.append(f'alerts {audit.get("alerts")}')
    if audit.get('emission_consistent') is not True:
        sick.append(f'emission_consistent {audit.get("emission_consistent")}')
    if audit.get('issued_matches_formula') is not True:
        sick.append(f'issued_matches_formula {audit.get("issued_matches_formula")}')
    if _int(audit.get('payees')) is None or audit.get('payees_explained') != audit.get('payees'):
        sick.append(f'payees_explained {audit.get("payees_explained")} of payees {audit.get("payees")}')
    if _int(audit.get('gaps')) != 0:
        sick.append(f'gaps {audit.get("gaps")}')
    out.append(('S5 emission auditor healthy', not sick,
                '; '.join(sick) if sick else f'enabled, audited {audit.get("audited")}, alerts 0, consistent, issued = formula, '
                f'payees_explained {audit.get("payees_explained")} = payees, gaps 0'))
    pr = prom if isinstance(prom, dict) else {}
    absent = [k for k in EMISSION_PROM if k not in pr]
    out.append(('S6 emission auditor /metrics exported (absent is not 0)', prom is not None and not absent,
                'no /metrics reading' if prom is None else (f'absent: {absent}' if absent else
                f'alerts {pr["dero_emission_audit_alerts_total"]} of {pr["dero_emission_audit_blocks_total"]} audited '
                f'(verified_heights {pr["dero_emission_audit_verified_heights"]}, errors {pr["dero_emission_audit_errors_total"]}, '
                f'by verdict {pr.get("blocks_total_by_verdict")})')))
    return out, all(ok for _, ok, _ in out)


def fetch_metrics(url=RPC.replace('/json_rpc', '/metrics'), timeout=15):
    """derod /metrics, one read-only GET (the same port as the RPC)."""
    with urllib.request.urlopen(urllib.request.Request(url, method='GET'), timeout=timeout) as r:
        return r.read().decode(errors='replace')


def run_live(root=ROOT, get=rpc, metrics=fetch_metrics):
    calc, consts = supply_formula(root)
    when = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    info, audit, integ = get('DERO.GetInfo'), get('DERO.GetEmissionAudit'), get('DERO.GetMonetaryIntegrity')
    try:
        prom = parse_emission_prom(metrics())
    except Exception:                                                # noqa: BLE001 — no reading: S6 FAILS, said so
        prom = None
    checks, ok = live_checks(info, audit, integ, calc, prom)
    sf, st = audit.get('segment_from'), audit.get('segment_to')
    em = (integ or {}).get('emission') or {}
    hx = (integ or {}).get('hf3_exemption') or {}
    lines = [f'disclosure_track live read {when} (read-only RPC 127.0.0.1:10102, Content-Type: application/json)',
             f'getinfo.version {info.get("version")}', f'getinfo.height {info.get("height")}',
             f'getinfo.total_supply {info.get("total_supply")}',
             f'calcsupply.recomputed {calc(int(info.get("height") or 0))} (consts {json.dumps(consts["src"], sort_keys=True)})']
    lines += [f'audit.{k} {audit.get(k)}' for k in SHARED_EMISSION if k in audit]
    # r35 (B339): the denominators, so 'alerts 0' is read against what was audited (absent is printed as absent)
    lines += [f'audit.{k} {audit[k] if k in audit else "absent"}' for k in ('verified_heights', 'unverified_heights',
                                                                           'deep_rewinds', 'last_error')]
    vd = audit.get('verdicts')
    lines += ([f'audit.verdicts.{k} {v}' for k, v in sorted(vd.items())] if isinstance(vd, dict) else ['audit.verdicts absent'])
    if isinstance(sf, int) and isinstance(st, int) and st >= sf:
        lines.append(f'independent.formula_emission {calc(st) - calc(sf - 1)} (CalcSupply({st}) - CalcSupply({sf - 1}), '
                     f'recomputed here)')
    if prom is None:
        lines.append('metrics.emission unreadable')
    else:
        lines += [f'metrics.{k} {prom[k] if k in prom else "absent"}' for k in EMISSION_PROM]
        lines += [f'metrics.dero_emission_audit_blocks_total{{verdict="{k}"}} {v}'
                  for k, v in (prom.get('blocks_total_by_verdict') or {}).items()]
    lines += [f'integrity.emission.{k} {em.get(k)}' for k in SHARED_EMISSION if k in em]
    lines += [f'integrity.hf3_exemption.{k} {hx.get(k)}' for k in ('entries', 'min_height', 'max_height', 'hf3_height',
                                                                   'all_below_hf3', 'tx_parity_true', 'parity_true',
                                                                   'last_includable_height', 'window_closed', 'digest')]
    lines += [f'check {"PASS" if c_ok else "FAIL"} {n}: {d}' for n, c_ok, d in checks]
    RUNTIME.mkdir(exist_ok=True)
    out = RUNTIME / f'disclosure_live_{when}.txt'
    out.write_text('\n'.join(lines) + '\n')
    return {'file': str(out.relative_to(ROOT)), 'ok': ok, 'checks': checks, 'consts': consts}


# ───────────────────────────── proof-scalar census, read-only ─────────────────────────────
def bn256_order(root=ROOT, rev=None):
    m, ln = _const('cryptography/bn256/constants.go', r'var Order = bigFromBase10\("(\d+)"\)', root, rev)
    return int(m.group(1)), f'cryptography/bn256/constants.go:{ln}'


def payload_limit(root=ROOT, rev=None):
    m, ln = _const('transaction/transaction.go', r'const PAYLOAD_LIMIT = 1 \+ (\d+)', root, rev)
    return 1 + int(m.group(1)), f'transaction/transaction.go:{ln}'


class Rd:
    def __init__(self, b):
        self.b, self.i = b, 0

    def take(self, n):
        if self.i + n > len(self.b):
            raise ValueError('short read')
        s = self.b[self.i:self.i + n]
        self.i += n
        return s

    def uvarint(self):
        x = s = 0
        while True:
            c = self.take(1)[0]
            x |= (c & 0x7f) << s
            if c < 0x80:
                return x
            s += 7
            if s > 63:
                raise ValueError('uvarint overflow')


def tx_types(root=ROOT, rev=None):
    """the TransactionType iota order, read from transaction/transaction.go (r24: a typed tuple had BURN_TX and NORMAL
    swapped, which labelled 58 mainnet NORMAL transfers as BURN_TX — the order is the tree's, never re-typed)"""
    _, ln = _const('transaction/transaction.go', r'^\s*PREMINE\s+TransactionType = iota', root, rev)
    names = []
    for l in (file_lines('transaction/transaction.go', root, rev) or [])[ln - 1:ln + 12]:
        m = re.match(r'\s*([A-Z_]+)\b', l)
        if not m or m.group(1) == ')':
            break
        names.append(m.group(1))
    return tuple(names), f'transaction/transaction.go:{ln}'


TX_TYPES = ('PREMINE', 'REGISTRATION', 'COINBASE', 'NORMAL', 'BURN_TX', 'SC_TX')   # transaction.go:33-38; tx_types() re-reads


def parse_tx_proofs(raw, plimit=145, types=TX_TYPES):
    """the scalar fields and shape of each payload proof of one serialized tx (transaction.go Deserialize,
    protocol_structures.go Statement.Deserialize, proof_generate.go Proof.Deserialize, proof_innerproduct.go
    InnerProduct.Deserialize). Returns {type, payloads: [{ring, m, ip_rounds, scalars: {name: int}}]} or raises."""
    r = Rd(raw)
    if r.uvarint() != 1:
        raise ValueError('version != 1')
    r.uvarint(); r.uvarint()
    tt = r.uvarint()
    if tt >= len(types):
        raise ValueError(f'type {tt}')
    t = types[tt]
    if t in ('PREMINE', 'SC_TX'):
        r.uvarint()
    if t in ('PREMINE', 'COINBASE', 'REGISTRATION'):
        r.take(33)
    if t == 'REGISTRATION':
        r.take(64)
    if t not in ('BURN_TX', 'NORMAL', 'SC_TX'):
        return {'type': t, 'payloads': []}
    r.uvarint(); r.take(32)
    n = r.uvarint()
    rings = []
    for _ in range(n):
        r.uvarint(); r.take(32); r.take(1); r.take(plimit)          # burn, scid, rpctype, rpcpayload
        lg = r.take(1)[0]
        ring = 1 << lg
        if ring > 128:
            raise ValueError('ring too large')
        bpp = r.take(1)[0]
        r.uvarint(); r.take(33)                                      # fees, D
        r.take(ring * bpp)                                           # pointers
        r.take(33 * ring)                                            # C
        r.take(32)                                                   # roothash
        rings.append((ring, bpp))
    if t == 'SC_TX':
        r.take(r.uvarint())
    pays = []
    for ring, bpp in rings:
        m = ring.bit_length() - 1                                    # GetPowerof2(len(pointers)/bpp) = log2(ring)
        r.take(4 * 33)
        r.take(8 * 33 * m)
        r.take(33)                                                   # u
        sc = {f'f[{j}]': int.from_bytes(r.take(32), 'big') for j in range(2 * m)}
        sc['z_A'] = int.from_bytes(r.take(32), 'big')
        r.take(2 * 33)                                               # T_1, T_2
        for k in ('that', 'mu', 'c', 's_sk', 's_r', 's_b', 's_tau'):
            sc[k] = int.from_bytes(r.take(32), 'big')
        sc['ip.a'] = int.from_bytes(r.take(32), 'big')
        sc['ip.b'] = int.from_bytes(r.take(32), 'big')
        r.take(7 * 2 * 33)                                           # 7 IP rounds, L and R
        pays.append({'ring': ring, 'm': m, 'ip_rounds': 7, 'scalars': sc})
    if r.i != len(raw):
        raise ValueError(f'{len(raw) - r.i} trailing bytes')
    return {'type': t, 'payloads': pays}


def census_of(txs, order, plimit=145, types=TX_TYPES):
    """pure: {txs, payloads, scalars, noncanonical: [{txid, payload, field}], parse_errors, types}"""
    out = {'txs': 0, 'payloads': 0, 'scalars': 0, 'noncanonical': [], 'parse_errors': [], 'types': {}}
    for txid, raw in txs:
        try:
            p = parse_tx_proofs(raw, plimit, types)
        except (ValueError, IndexError) as e:
            out['parse_errors'].append({'txid': txid, 'why': str(e)})
            continue
        out['txs'] += 1
        out['types'][p['type']] = out['types'].get(p['type'], 0) + 1
        for i, pl in enumerate(p['payloads']):
            out['payloads'] += 1
            for k, v in pl['scalars'].items():
                out['scalars'] += 1
                if v >= order:
                    out['noncanonical'].append({'txid': txid, 'payload': i, 'field': k})
    return out


def run_census(blocks, root=ROOT, get=rpc):
    order, osrc = bn256_order(root)
    info = get('DERO.GetInfo')
    top = int(info['height'])
    txids, heights = [], 0
    for h in range(top, max(0, top - blocks), -1):
        b = get('DERO.GetBlock', {'height': h})
        heights += 1
        for t in json.loads(b.get('json') or '{}').get('tx_hashes') or []:
            txids.append(t)
    txs = []
    for i in range(0, len(txids), 16):
        res = get('DERO.GetTransaction', {'txs_hashes': txids[i:i + 16]})
        hexes = res.get('txs_as_hex') or [t.get('as_hex') or '' for t in res.get('txs') or []]   # rpc/daemon_rpc.go:204
        for tid, hx in zip(txids[i:i + 16], hexes):
            if hx:
                txs.append((tid, bytes.fromhex(hx)))
    plimit, psrc = payload_limit(root)
    types, tsrc = tx_types(root)
    c = census_of(txs, order, plimit, types)
    when = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    doc = {'captured': when, 'source': 'read-only RPC 127.0.0.1:10102 (GetBlock, GetTransaction)', 'tip': top,
           'blocks': heights, 'tx_hashes': len(txids), 'bodies': len(txs), 'order_src': osrc,
           'payload_limit_src': psrc, 'tx_types_src': tsrc, 'tx_types': list(types), **c}
    RUNTIME.mkdir(exist_ok=True)
    out = RUNTIME / f'disclosure_census_{when}.json'
    out.write_text(json.dumps(doc, indent=1) + '\n')
    return {'file': str(out.relative_to(ROOT)), **doc}


def snapshot_doc(track, rep, legacy, when):
    """the round record: one key per line (indent 1), so a page row can anchor on a line of it"""
    cur = track.get('current_round')
    cl = track.get('claims') or []
    pm = track.get('press_map') or {}
    prow = [r.get('id') for r in ((legacy or {}).get('press') or {}).get('rows') or []]
    by_v = {}
    for c in cl:
        v = latest(c).get('verdict')
        by_v[v] = by_v.get(v, 0) + 1
    return {'captured': when, 'tool': 'harness/intel/disclosure_track.py', 'rev': rep['rev'], 'current_round': cur,
            'verdict': 'PASS' if rep['ok'] else 'FAIL',
            'claims_retested': f"{sum(1 for c in cl if any(h.get('round') == cur for h in c.get('history') or []))}/{len(cl)}",
            'latest_verdicts': by_v,
            'anchors_resolved': f"{sum(v for k, v in rep['anchor_status'].items() if k in ANCHOR_OK)}/{rep['anchors']}",
            'anchors_drifted': len(rep['drift']), 'anchors_bad': len(rep['bad']),
            'drift': [f"{d['file']}:{d['line']} -> :{d['now']} ({d['where']})" for d in rep['drift']],
            'bad': [f"{b['status']} {b['file']}:{b['line']} ({b['where']})" for b in rep['bad']],
            'press_rows_mapped': f"{sum(1 for i in prow if i in pm)}/{len(prow)}",
            'press_not_tested': sorted(k for k, v in pm.items() if str(v).startswith('NOT-TESTED:')),
            'exploit_lint_hits': len(rep['lint_hits']), 'legacy_lint_hits': len(rep['legacy_lint']),
            'legacy_lint_rows': sorted({h['where'].split('.')[0] for h in rep['legacy_lint']}),
            'facts': len(track.get('facts') or []),
            'fixes_fork_required': sum(1 for x in track.get('fixes') or [] if x.get('kind') == 'FORK-REQUIRED'),
            'fixes_node_local_implemented': sum(1 for x in track.get('fixes') or [] if x.get('kind') == 'NODE-LOCAL'
                                                and str(x.get('status', '')).startswith('implemented')),
            'fixes_infeasible': sum(1 for x in track.get('fixes') or [] if x.get('status') == 'infeasible'),
            'model_current': rep.get('model_current'), 'why': rep['why']}


def write_snapshot(track, rep, legacy):
    when = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    RUNTIME.mkdir(exist_ok=True)
    out = RUNTIME / f'disclosure_track_{when}.json'
    out.write_text(json.dumps(snapshot_doc(track, rep, legacy, when), indent=1, ensure_ascii=False) + '\n')
    return str(out.relative_to(ROOT))


# ───────────────────────────── main ─────────────────────────────
SECTION_MARK = ('<!--disclosure-track:begin-->', '<!--disclosure-track:end-->')


def page_sections(root=ROOT):
    """the rendered disclosure-track sections (between SECTION_MARK) of the src-arch page and the newest ledger"""
    out = {}
    for p in [root / 'artifacts/dero-src-arch.html'] + sorted((root / 'artifacts').glob('dero-r1-r*.html')):
        try:
            t = p.read_text(errors='replace')
        except OSError:
            continue
        for k, m in enumerate(re.finditer(re.escape(SECTION_MARK[0]) + r'(.*?)' + re.escape(SECTION_MARK[1]), t, re.S)):
            out[f'{p.name}#{k}'] = re.sub(r'<[^>]+>', ' ', html_unescape(m.group(1)))
    return out


def html_unescape(s):
    import html
    return html.unescape(s)


def load(root=ROOT):
    track = json.loads((root / 'harness/loop/disclosure_track.json').read_text())
    legacy = {}
    for k in ('press', 'forensics'):
        try:
            legacy[k] = json.loads((root / f'harness/model/raw/{k}.json').read_text())
        except (OSError, json.JSONDecodeError):
            legacy[k] = None
    return track, legacy


# ───────────────────────────── r34 WS3: MEASURED facts from the audit sentinel ─────────────────────────────
# r34 WS3 (GT-B74/GT-B75): sentinel_fact() / flows_fact() build a MEASURED fact from a sentinel response or from a
# task-2/5 audit digest cross-checked against GetEmissionAudit (the supply invariant's observable effects only: totals,
# mismatches, notable flows; never a proof construction, L5 lints the text), anchored on the tool lines that computed
# it; add_fact() appends it to the track once (by id); --add-fact FILE writes the fact of a task-2/5 output.
def code_anchor(rel, quote, root=ROOT):
    """{file, line, quote} of the first line of `rel` holding `quote` (raises when absent: a fact is never written with
    an anchor L1 would fail). Pure apart from the read."""
    q = norm(quote)
    for i, l in enumerate(file_lines(rel, root) or []):
        if q in norm(l):
            return {'file': rel, 'line': i + 1, 'quote': quote}
    raise ValueError(f'anchor quote not in {rel}')


def flows_fact(task_out, round_id, record_rel=None, root=ROOT):
    """a MEASURED fact from a sentinel_tasks task-5 output (or audit_tasks task 2): the plaintext totals of the range
    and the cross-check against the emission auditor's checkpoints. Effects only. Pure apart from anchor reads."""
    s = task_out.get('summary') or {}
    cc = s.get('cross_check') or {}
    lo, hi = int(task_out.get('from') or 0), int(task_out.get('upto') or 0)
    if int(task_out.get('task') or 0) == 2:
        text = (f"Heights {lo:,}-{hi:,}: every header reward equals the formula reward re-derived from the tree's constants "
                f"({s.get('blocks')} blocks, {s.get('mismatches')} mismatches, total {s.get('total_reward')}).")
        anchors = [code_anchor('harness/gametheory/audit_tasks.py', 'def emission_answer(blocks, c):', root)]
    else:
        flags = s.get('flags') or []
        text = (f"Heights {lo:,}-{hi:,} ({s.get('blocks')} blocks), read from stock RPC: base reward {s.get('base')}, fees {s.get('fees')}, "
                f"SC deposits {s.get('deposits')}, SC payouts {s.get('payouts')}, registrations {s.get('registrations')}; against the "
                f"emission auditor's checkpoint differences: {cc.get('pairs', 0)} checkpoint pair(s) over {cc.get('overlap_heights', 0)} "
                f"heights, {len(cc.get('mismatches') or [])} mismatch(es); flows flagged: "
                + (', '.join(f'{g} {t}' for g, t in flags) if flags else 'none (no single flow >= 100 ppm of formula supply, '
                   'no public sum above formula supply)') + '. A range-proof-class value created inside encrypted balances '
                'is invisible to these plaintext totals (the emission auditor\'s own stated limit).')
        anchors = [code_anchor('harness/gametheory/sentinel_tasks.py', 'def cross_check(rows, checkpoints):', root),
                   code_anchor('harness/gametheory/sentinel_tasks.py', 'def flag(summary, formula_supply):', root)]
    ok = not (cc.get('mismatches') or any(g == 'FAIL' for g, _ in s.get('flags') or []))
    fid = f"WS3-T{task_out.get('task')}-{lo}-{hi}"
    return {'id': fid, 'round': round_id, 'title': f"Audit task {task_out.get('task')} over {lo:,}-{hi:,}: "
            + ('the plaintext flows match the emission auditor' if ok else 'a plaintext-flow check FAILED'),
            'text': text, 'status': 'MEASURED', 'anchors': anchors, 'claims': ['X-SUPPLY'],
            **({'record': record_rel} if record_rel else {})}


def sentinel_fact(triggers, record_rel, round_id, root=ROOT):
    """a MEASURED fact from a sentinel response: which checks fired, on which range, and that the defined response ran.
    Pure apart from anchor reads."""
    srcs = sorted({str(t.get('source')) for t in triggers or []})
    rng = sorted({(t.get('from'), t.get('upto')) for t in triggers or [] if t.get('from') is not None})
    text = (f"The audit sentinel raised {len(triggers or [])} alarm(s) ({', '.join(srcs) or 'none'}) over "
            + (', '.join(f'{a}-{b}' for a, b in rng) or 'no range') + '; the defined response re-derived the range on a second '
            'node, captured consensus_intel and peer_intel, ran the live supply cross-checks and notified the operator; '
            f'record {record_rel}.')
    h = hashlib.sha256(json.dumps(triggers, sort_keys=True, default=str).encode()).hexdigest()[:8]
    return {'id': f'WS3-SR-{h}', 'round': round_id, 'title': 'Audit sentinel alarm and response', 'text': text,
            'status': 'MEASURED', 'claims': ['X-SUPPLY'], 'record': record_rel,
            'anchors': [code_anchor('playbooks/sentinel_respond.py', 'def triggers(verify=None, cycle=None, task=None):', root)]}


def add_fact(fact, track_path=TRACK):
    """append `fact` to the track's facts once (same id: replaced). The text is linted (L5) first. Returns the path."""
    hits = lint(fact, f"fact {fact['id']}")
    if hits:
        raise ValueError(f'L5 lint: {hits[0]}')
    p = Path(track_path)
    track = json.loads(p.read_text())
    track['facts'] = [f for f in track.get('facts') or [] if f.get('id') != fact['id']] + [fact]
    p.write_text(json.dumps(track, indent=1, ensure_ascii=False) + '\n')
    return p


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--check', action='store_true', help='also FAIL when harness/model/raw/disclosure.json is stale')
    ap.add_argument('--emit-model', action='store_true', help='write harness/model/raw/disclosure.json')
    ap.add_argument('--rev', default=None, help='re-read anchors at this git revision instead of the worktree')
    ap.add_argument('--live', action='store_true', help='read-only RPC supply/integrity cross-checks')
    ap.add_argument('--census', type=int, default=0, help='proof-scalar census over the last N blocks (read-only RPC)')
    ap.add_argument('--pages', action='store_true', help='lint the rendered disclosure sections of the pages')
    ap.add_argument('--json', default=None, help='write the full report here')
    ap.add_argument('--snapshot', action='store_true', help='write harness/runtime/disclosure_track_<ts>.json (the round record)')
    ap.add_argument('--rev-strict', action='store_true', help='with --rev: a file absent at rev is NOFILE (no worktree fallback)')
    ap.add_argument('--add-fact', default=None, metavar='FILE', help='r34 WS3: a sentinel_tasks task-2/5 output; its MEASURED fact '
                    'is written to the track (current round)')
    ap.add_argument('--rebase-lines', action='store_true',
                    help="move DRIFTed lines of the current round's entries, facts and fixes to their new line (writes the track)")
    a = ap.parse_args(argv)
    global REV_FALLBACK
    REV_FALLBACK = not a.rev_strict
    try:
        track, legacy = load()
    except (OSError, json.JSONDecodeError) as e:
        print(f'disclosure_track: cannot read the track: {e}')
        return 2
    if a.add_fact:
        try:
            f = flows_fact(json.loads(Path(a.add_fact).read_text()), track.get('current_round'), record_rel=None)
            add_fact(f, TRACK)
        except (OSError, ValueError, KeyError) as e:
            print(f'disclosure_track: --add-fact refused: {e}')
            return 2
        print(f"fact {f['id']} ({f['status']}) written to {TRACK.relative_to(ROOT)}")
        track, legacy = load()
    if a.rebase_lines:
        n = rebase_lines(track, None)
        TRACK.write_text(json.dumps(track, indent=1, ensure_ascii=False) + '\n')
        print(f'rebase-lines: {n} anchor line(s) moved in {TRACK.relative_to(ROOT)}')
    rep = evaluate(track, rev=a.rev, legacy=legacy, pages=page_sections() if a.pages else None, round_checks=True)
    if a.emit_model:
        MODEL.write_text(json.dumps(emit_model(track), indent=1, ensure_ascii=False) + '\n')
    try:
        cur = json.loads(MODEL.read_text())
    except (OSError, json.JSONDecodeError):
        cur = None
    rep['model_current'] = model_current(track, cur)
    if a.check and not rep['model_current']:
        rep['ok'] = False
        rep['why'].append('harness/model/raw/disclosure.json is stale: run disclosure_track.py --emit-model')
    if a.live:
        try:
            rep['live'] = run_live()
        except Exception as e:                                       # noqa: BLE001 — report, do not hide
            rep['live'] = {'ok': None, 'error': f'{type(e).__name__}: {e}'}
    if a.census:
        try:
            rep['census'] = run_census(a.census)
        except Exception as e:                                       # noqa: BLE001
            rep['census'] = {'error': f'{type(e).__name__}: {e}'}
    # r24 (verifier): a live cross-check that FAILS, or a census that counts a scalar >= Order, is a failed check (exit
    # 3, as the docstring says); before this an inflated GetInfo.total_supply (S1) printed FAIL and still exited 0.
    # An unreadable node (ok None) is not a reading: it is printed, and the exit code is unchanged.
    lv = rep.get('live') or {}
    if lv.get('ok') is False:
        rep['ok'] = False
        rep['why'].append('live cross-check ' + ', '.join(n.split()[0] for n, c, _ in lv.get('checks') or [] if not c)
                          + f" FAIL ({lv.get('file')})")
    nc = len((rep.get('census') or {}).get('noncanonical') or [])
    if nc:
        rep['ok'] = False
        rep['why'].append(f"census: {nc} proof scalar(s) >= bn256.Order ({(rep.get('census') or {}).get('file')})")
    if a.json:
        Path(a.json).write_text(json.dumps(rep, indent=1, default=str) + '\n')
    if a.snapshot:
        rep['snapshot'] = write_snapshot(track, rep, legacy)
    print(f"disclosure track {'PASS' if rep['ok'] else 'FAIL'} ({rep['rev']}): {rep['claims']} claims, {rep['facts']} facts, "
          f"{rep['fixes']} fixes; anchors {rep['anchors']} {rep['anchor_status']}; drift {len(rep['drift'])}; "
          f"lint {len(rep['lint_hits'])}; legacy lint {len(rep['legacy_lint'])}; model {'current' if rep['model_current'] else 'STALE'}; "
          f"classes {' '.join(f'{k}={v}' for k, v in (rep.get('classes') or {}).items()) or 'none'}")
    for d in rep['drift']:
        print(f"  DRIFT {d['file']}:{d['line']} -> :{d['now']} ({d['where']})")
    for w in rep['why']:
        print(f'  FAIL {w}')
    for l in rep['legacy_lint']:      # the pattern and the row only: the flagged text is not re-printed
        print(f"  legacy {l['pattern']} at {l['where']} (flagged for the round lead: dero-rft §7 BD8)")
    if 'live' in rep:
        lv = rep['live']
        if lv.get('error'):
            print(f"  live: could not read: {lv['error']}")
        else:
            print(f"  live {lv['file']}")
            for n, ok, d in lv['checks']:
                print(f"    {'PASS' if ok else 'FAIL'} {n}: {d}")
    if 'census' in rep:
        c = rep['census']
        print(f"  census: {c.get('error') or str({k: c.get(k) for k in ('file', 'blocks', 'tx_hashes', 'bodies', 'txs', 'payloads', 'scalars', 'types')}) + ' noncanonical ' + str(len(c.get('noncanonical') or [])) + ' parse_errors ' + str(len(c.get('parse_errors') or []))}")
    return 0 if rep['ok'] else 3


if __name__ == '__main__':
    sys.exit(main())
