#!/usr/bin/env python3
"""miner_value.py — the value our games actually send to OUTSIDE miner keys (R34 WS2, K1 = OMV; the user 2026-11-20:
"the fees are the only real value the games send to miners ... this can't be measured until outsiders take part").

Answers concern 1 with a measurement instead of a sentence:
  OMV_fee     per game call: the consensus split (blockchain/transaction_execute.go:127-145) pays every miniblock of the
              block the tx is VALID in (DERO.GetTransaction valid_block, then DERO.GetBlock of that hash) share =
              fee // n, and the integrator (the final miniblock, header slot 9 of a 10-miniblock block) also gets the
              leftover fee - n * share. OMV_fee = sum fee * (outside miniblocks / n) + the leftover when the integrator is
              outside. "Outside" = a miniblock key that is none of OURS. Every slot is classified: ours, an external
              player label (gt_external_mainnet.json labels: the key's 12-hex sha256 id), other outside, unknown (the
              header could not resolve the key: reported as the attribution band, never counted as outside).
  ours        the pool contracts' tag_<tag> values for the recorded tags of m1..m5, every game contract's owner, and the
              operator miner key(s) named in the private terms file (key "operator-miner": addresses; outside every
              repository). The record says whether the operator key was configured.
  bh          a call's block is resolved at READ time: the full txid comes from the private run events (or, for the
              txid-prefix-only rows: proofs and the R32 cycle, from the tx_hashes of the blocks around the event time),
              then DERO.GetTransaction gives block_height and valid_block. No recorder change is needed.
  OMV_payout  DERO the contracts paid to external labels beyond their own deposits (claim bond back = 0 value; a won
              prize, an audit share above the bond, a challenger share) from gt_external_mainnet.json. MAT minted to an
              external is listed with DERO value 0: MAT gets no DERO value until the GT-B60 watcher coverage c is near 1
              (H9 deferred).
  per day     OMV/day over the run's own block span and OMV/R_day with R_day = header reward (30,750) x the measured
              blocks/day of that span; split ours vs every external label.
  bound       free entry (econsim.hashrate_gain): dH/H <= OMV/R_day while the games run. Any MEASURED hashrate claim must
              clear the detection threshold: n = (2 CV / delta)^2 windows, CV = the coefficient of variation of the
              network hashrate (difficulty / block time) over non-overlapping consensus_series windows; claim_ok() is
              the gate WS1 OC8/G37 calls so no page or rft text can claim a measured gain below that threshold.
  H6          per outside label: its miniblocks per 1,000 blocks before and after its first action, an exact
              conditional Poisson test against the share of all keys (control), and the smallest detectable ratio.
  dose        the dose-response log keyed by announced escrowed sponsor budget (gt_sponsor records).
No key, address, full txid or full SCID is written to the record; the block cache (per height: hash, slot ids, tx
hashes) is PRIVATE (default <GT_HOME>/../gt-private/omv_cache.json, never in a repository).

  python3 -I harness/gametheory/miner_value.py [--rpc URL] [--gt-home DIR] [--cache FILE] [--terms FILE] [--out FILE]
  python3 -I harness/gametheory/miner_value.py --check [--out FILE]
  python3 -I harness/gametheory/miner_value.py --claim "hashrate +0.4 % measured over 3 windows"
exit 0 written / PASS / claim allowed · 2 node unreachable and no previous record · 3 --check failed or claim refused ·
1 error.
"""
import argparse, bisect, datetime, glob, html, json, math, os, re, statistics, sys, time
from pathlib import Path
_KIT = str(Path(__file__).resolve().parents[1] / 'kit')
if _KIT not in sys.path:
    sys.path.append(_KIT)
import privkit  # noqa: E402  (R35 B375 FX-GT-11: the shared privacy recogniser)

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gt_external as gx  # noqa: E402

ROOT = gx.ROOT
RT = gx.RT
OUT = RT / 'gt_omv_mainnet.json'
EXT = RT / 'gt_external_mainnet.json'
SERIES = RT / 'consensus_series.jsonl'
SIZING = RT / 'gt_sizing_last.json'
BASE_REWARD = 30750                    # header 'reward' at the R32-R34 heights (blockchain.CalcBlockReward); measured per block
TERMS = Path(os.environ.get('DERO_PUB_TERMS') or (Path.home() / 'derohe-persist' / 'pub_private_terms.json'))
RESPONSE_W = 1000                      # blocks before / after an outsider's first action (H6)
ALPHA = 0.05
SCAN_BACK, SCAN_FWD = 60, 12           # blocks scanned around a prefix-only call's estimated height
V3_CYCLE_RECORD = 'gt_cycle_mainnet_20261119T191800.json'     # the R34 v3 game cycle (rft §13 2026-11-19 15:10-19:18)
ROUNDS = (('r32a', 'R32a'), ('r32', 'R32'), ('r33', 'R33'), ('r34', 'R34'))


# ───────────────────────────── pure: attribution ─────────────────────────────
def round_of(run):
    for p, r in ROUNDS:
        if str(run).startswith(p):
            return r
    return '?'


def side_of(slot_id, ours, labels):
    """the side of one header slot: 'unknown' (unresolved), 'ours', an external label, or 'outside'. slot_id is the
    12-hex key id (gx.kid) or 'unknown'. Pure."""
    if slot_id in (None, 'unknown'):
        return 'unknown'
    if slot_id in ours:
        return 'ours'
    return labels.get(slot_id, 'outside')


def fee_split(fee, sides):
    """{side: atomic} of one fee over the block's miniblock sides (the consensus split): every slot fee // n, the LAST
    slot (the integrator, header slot 9) also the leftover. The parts sum to the fee exactly. Pure."""
    fee, n = int(fee or 0), len(sides)
    if n == 0:
        return {'unknown': fee}
    share = fee // n
    out = {}
    for s in sides:
        out[s] = out.get(s, 0) + share
    out[sides[-1]] = out[sides[-1]] + fee - share * n
    return out


def outside_part(split):
    """the OMV of a split: every side that is neither ours nor unknown. Pure."""
    return sum(v for k, v in split.items() if k not in ('ours', 'unknown'))


def merge(a, b):
    out = dict(a)
    for k, v in b.items():
        out[k] = out.get(k, 0) + v
    return out


def aggregate(calls):
    """per-set totals of resolved calls [{fee, split, install, bh}]. Pure."""
    t = {'calls': len(calls), 'fees': 0, 'fees_recurring': 0, 'omv_fee': 0, 'omv_fee_recurring': 0, 'split': {},
         'split_recurring': {}, 'resolved': 0}
    for c in calls:
        if c.get('split') is None:
            continue
        t['resolved'] += 1
        t['fees'] += c['fee']
        t['split'] = merge(t['split'], c['split'])
        o = outside_part(c['split'])
        t['omv_fee'] += o
        if not c.get('install'):
            t['fees_recurring'] += c['fee']
            t['omv_fee_recurring'] += o
            t['split_recurring'] = merge(t['split_recurring'], c['split'])
    t['unresolved'] = t['calls'] - t['resolved']
    t['omv_share'] = round(t['omv_fee'] / t['fees'], 4) if t['fees'] else None
    t['omv_share_recurring'] = round(t['omv_fee_recurring'] / t['fees_recurring'], 4) if t['fees_recurring'] else None
    u = t['split'].get('unknown', 0)
    t['attribution_band'] = round(u / t['fees'], 4) if t['fees'] else None      # the share the headers could not attribute
    return t


def per_day(omv, blocks, seconds, reward=BASE_REWARD):
    """(OMV/day, blocks/day, R_day, OMV/R_day) over a measured span. Pure."""
    if not seconds or seconds <= 0 or not blocks:
        return None
    days = seconds / 86400.0
    bpd = blocks / days
    r_day = reward * bpd
    od = omv / days
    return {'days': round(days, 4), 'blocks_per_day': round(bpd, 1), 'R_day': round(r_day), 'omv_per_day': round(od, 1),
            'omv_over_R_day': round(od / r_day, 6), 'bound_dH_over_H': round(od / r_day, 6)}


def union_seconds(spans):
    """total seconds covered by a union of [t0, t1] spans. Pure."""
    tot, cur = 0, None
    for a, b in sorted(spans):
        if cur is None or a > cur[1]:
            if cur:
                tot += cur[1] - cur[0]
            cur = [a, b]
        else:
            cur[1] = max(cur[1], b)
    if cur:
        tot += cur[1] - cur[0]
    return tot


def payout_omv(ext):
    """OMV_payout per external label from the gt_external record: DERO paid beyond the external's own deposit on SETTLED
    actions (never negative per action), and the MAT minted to it (DERO value 0, H9 deferred). Pure."""
    out = {}
    for e in (ext or {}).get('externals', []):
        p = out.setdefault(e['label'], {'dero_beyond_deposits': 0, 'settled_actions': 0, 'open_actions': 0, 'mat': 0,
                                        'mat_by_scid': {}, 'mat_dero_value': 0})
        for a in e.get('actions', []):
            p['mat'] += int(a.get('mat') or 0)           # gross count over SCIDs; per SCID below (AUD-ATT4-R1-01)
            if a.get('mat'):
                k = a.get('scid') or '?'
                p['mat_by_scid'][k] = p['mat_by_scid'].get(k, 0) + int(a['mat'])
            if a.get('settled') is False or a.get('dero_out') is None:
                p['open_actions'] += 1
                continue
            p['settled_actions'] += 1
            p['dero_beyond_deposits'] += max(0, int(a.get('dero_out') or 0) - int(a.get('dero_in') or 0))
    return out


# ───────────────────────────── pure: detectability and the claim gate ─────────────────────────────
def nw_windows(rows):
    """non-overlapping (window_height_last, NW) of the consensus series: NW = difficulty_mean / block_time_mean_s, one row
    per window_blocks of height (the first row of each). Pure."""
    rows = sorted((r for r in rows if r.get('difficulty_mean') and r.get('block_time_mean_s') and r.get('window_height_last')),
                  key=lambda r: r['window_height_last'])
    out, last = [], None
    for r in rows:
        wb = int(r.get('window_blocks') or 3000)
        if last is None or r['window_height_last'] - last >= wb:
            out.append((int(r['window_height_last']), r['difficulty_mean'] / r['block_time_mean_s'], wb))
            last = r['window_height_last']
    return out


def cv_of(values):
    if len(values) < 3:
        return None
    m = statistics.fmean(values)
    return statistics.stdev(values) / m if m else None


def detect_n(cv, delta):
    """windows needed to detect a relative change delta at ~2 sigma: n = (2 CV / delta)^2. Pure."""
    if not cv or not delta or delta <= 0:
        return None
    return (2.0 * cv / delta) ** 2


def delta_min(cv, n):
    """the smallest relative change n windows can detect: 2 CV / sqrt(n). Pure."""
    if not cv or not n or n <= 0:
        return None
    return 2.0 * cv / math.sqrt(n)


# R36 GT-B147 (R35-GT22 item 2): a measured hashrate gain is a TWO-sample statement (the mean of the n windows after a
# change against the mean of the m windows before it), and consecutive consensus windows are autocorrelated (the
# difficulty adjusts slowly). 2 CV / sqrt(n) is the one-sample threshold with independent windows: it understates the
# noise of a difference twice over. The claim gate now uses
#     delta_min_2s = 2 CV sqrt(1/n + 1/m) sqrt((1 + r1) / (1 - r1)),   m = windows - n (the baseline), r1 = the lag-1
# autocorrelation of the NW series (clamped to [0, AR1_MAX]: a negative r1 never shrinks the threshold, r1 near 1 means
# no information). A record without r1 refuses every measured claim (fail closed).
AR1_MAX = 0.95


def ar1(values):
    """the lag-1 autocorrelation of a series (None below 4 values or with zero variance). Pure."""
    n = len(values)
    if n < 4:
        return None
    m = statistics.fmean(values)
    den = sum((v - m) ** 2 for v in values)
    if den <= 0:
        return None
    return sum((values[i] - m) * (values[i + 1] - m) for i in range(n - 1)) / den


def delta_min_2s(cv, n, m, r1):
    """the two-sample, AR(1)-adjusted detection threshold of a relative change over n windows against m baseline
    windows (see above); None when any input is missing or m < 1. Pure."""
    if not cv or not n or n <= 0 or m is None or m < 1 or r1 is None:
        return None
    r = min(AR1_MAX, max(0.0, float(r1)))
    return 2.0 * cv * math.sqrt(1.0 / n + 1.0 / m) * math.sqrt((1.0 + r) / (1.0 - r))


# ───────────────────────────── pure: the hashrate-claim gate (fail closed) ─────────────────────────────
# R34 WS2 verifier fix B1: the gate is FAIL CLOSED. A sentence that mentions the hashrate (in any word order) and states
# a % figure is a hashrate sentence; each sentence is put in exactly one class, and a sentence the gate cannot place in
# an allowed class is REFUSED:
#   measured  a past / observed change verb (measured, observed, rose, went up, gained, increased, ...) anywhere in the
#             sentence, hedge or bound words notwithstanding ('rose 0.4 % (could be noise)' is still a measured claim):
#             allowed only with a stated window count <= the record's windows AND every figure >= 2 CV / sqrt(windows)
#             AND <= the OMV bound;
#   bound     a bound / projection word (at most, up to, bound, cap, ceiling, would, could, about, ~, ...) and no
#             measured verb: allowed only when every figure is <= the record's fee bound (fee_bound_max: the largest
#             per-round share of the block reward the games' fees were, computed from the record's own rounds);
#   fee share every figure is 'N % of the block reward' and the sentence names fees: a fee measurement, not a gain;
#   none      no figure is left after the non-gain figures are set aside (a 50/51 % attack threshold; a requirement
#             '+1 % hashrate needs ...'): allowed;
#   anything else (an unqualified 'the games add 4 % hashrate', 'hashrate +0.4 %') is refused.
HASH_RX = re.compile(r'hash\s*-?\s*rate|hash\s*power', re.I)
PCT_RX = re.compile(r'(?<![\w.])([+-]?\d+(?:[.,]\d+)?)(?:\s*(?:-|–|—|to)\s*(\d+(?:\.\d+)?))?\s*(?:%|percent\b|per\s*cent\b)', re.I)
MEASURED_WORDS = re.compile(r'\b(measured|measuring|observed|observing|we saw|saw|seen|rose|risen|increased|grew|grown|went up|gone up|'
                            r'came up|was up|is up|were up|jumped|climbed|gained|improved|boosted|doubled|tripled|added|raised|'
                            r'gain of|rise of|increase of|lift of|uplift)\b', re.I)
BOUND_WORDS = re.compile(r'(\b(bound|bounds|bounded|at most|up to|no more than|not more than|cap|caps|capped|capping|ceiling|'
                         r'upper limit|maximum|max|would|could|might|may|if outside|only if|at about|about|approximately|'
                         r'around|roughly)\b|<=|≤|≈|~)', re.I)
ATTACK_AFTER = re.compile(r'^\s*(?:%|percent|per\s*cent)?\s*(?:or\s+selfish|attack|majority|of\s+the\s+network\s+to\s+attack)', re.I)
NEEDS_AFTER = re.compile(r'^\s*(?:%|percent|per\s*cent)\s*(?:of\s+)?(?:more\s+)?(?:hash\s*-?\s*rate\s+)?(?:needs|requires|would\s+need|costs)\b', re.I)
FEE_SHARE_AFTER = re.compile(r'^\s*(?:%|percent|per\s*cent)\s*of\s+(?:the\s+)?(?:block\s+)?reward', re.I)
# 'measured' as the adjective of the fee input ('bounded by measured fees') is not a measured hashrate change; only
# that exact phrase is set aside, every other measured / observed verb still makes the sentence a measured claim
MEASURED_INPUT = re.compile(r'\bmeasured\s+(?:fees?|fee\s+shares?|outside\s+value|value)\b', re.I)
WINDOWS_RX = re.compile(r'(\d[\d,]*)\s*(?:non-overlapping\s+)?(?:consensus\s+)?windows?', re.I)
CLAIM_RULE = ('claim_ok(figure), fail closed: a hashrate sentence with a % figure (any word order) is measured (a past or '
              'observed change verb, whatever hedge it carries: needs stated windows <= the record windows, every figure '
              '>= 2 CV / sqrt(windows) and <= the OMV bound), else a bound or projection (every figure <= fee_bound_max), '
              'else a fee share of the block reward, else no gain figure (a 50/51 % attack threshold or a requirement); '
              'any other hashrate % sentence is refused')
CLAIM_RULE_2S = ('R36 GT-B147: a measured figure must be >= 2 CV sqrt(1/n + 1/m) sqrt((1 + r1) / (1 - r1)) with n the stated '
                 'windows, m = record windows - n the baseline (>= 1) and r1 the lag-1 autocorrelation clamped to [0, 0.95]; '
                 'a record without r1 refuses every measured claim')
CLAIM_RX = re.compile(r'(?=.*(?:' + HASH_RX.pattern + r'))(?=.*' + PCT_RX.pattern + r')', re.I | re.S)   # kept for callers


def _figures(text):
    """[(value fraction, kind)] of every % figure of a sentence; kind 'attack' / 'need' / 'fee_share' / 'figure'. A
    range 'a-b %' gives both ends. Pure."""
    out = []
    for m in PCT_RX.finditer(text):
        lo = abs(float(m.group(1).replace(',', '.')))
        vals = [lo] + ([abs(float(m.group(2)))] if m.group(2) else [])
        tail = text[m.end(2) if m.group(2) else m.end(1):]
        if any(v in (50.0, 51.0) for v in vals) and ATTACK_AFTER.search(tail):
            kind = 'attack'
        elif NEEDS_AFTER.search(tail):
            kind = 'need'
        elif FEE_SHARE_AFTER.search(tail):
            kind = 'fee_share'
        else:
            kind = 'figure'
        out += [(v / 100.0, kind) for v in vals]
    return out


def parse_claim(text):
    """{'kind', 'figures', 'windows', 'delta', 'measured'} of one sentence, or None when it does not mention the hashrate
    or states no % figure. kind: 'measured' | 'bound' | 'fee_share' | 'none' | 'unrecognised' (see the class table
    above). delta = the largest figure. Pure."""
    s = str(text)
    if not HASH_RX.search(s):
        return None
    figs = _figures(s)
    if not figs:
        return None
    gain = [v for v, k in figs if k not in ('attack', 'need')]
    w = [int(x.replace(',', '')) for x in WINDOWS_RX.findall(s)]
    measured = bool(MEASURED_WORDS.search(MEASURED_INPUT.sub(' ', s)))
    if measured and gain:
        kind = 'measured'
    elif not gain:
        kind = 'none'
    elif BOUND_WORDS.search(s):
        kind = 'bound'
    elif all(k == 'fee_share' for v, k in figs if k not in ('attack', 'need')) and re.search(r'\bfees?\b', s, re.I):
        kind = 'fee_share'
    else:
        kind = 'unrecognised'
    return {'kind': kind, 'figures': gain, 'windows': max(w) if w else None, 'delta': max(gain) if gain else 0.0,
            'measured': kind == 'measured'}


def claim_ok(figure, rec=None):
    """the hashrate-claim gate (WS1 OC8/G37), FAIL CLOSED. figure: a sentence, a number (a measured relative gain,
    windows unknown) or {'delta' | 'figures', 'measured' | 'kind', 'windows'}. rec: the OMV record (default: the committed
    one). Returns (ok, reason). Pure but for reading the default record."""
    if isinstance(figure, str):
        f = parse_claim(figure)
        if f is None:
            return True, 'no hashrate % figure'
    elif isinstance(figure, (int, float)):
        f = {'kind': 'measured', 'figures': [abs(float(figure))], 'windows': None}
    else:
        f = dict(figure)
        f.setdefault('kind', 'measured' if f.get('measured', True) else 'bound')
        f.setdefault('figures', [abs(float(f.get('delta') or 0))])
    if rec is None:
        rec = json.loads(OUT.read_text()) if OUT.exists() else {}
    gate = (rec or {}).get('claim_gate') or {}
    figs = [abs(float(x)) for x in f.get('figures') or []]
    kind = f.get('kind')
    if kind == 'none':
        return True, 'no gain figure (an attack threshold or a requirement)'
    if kind == 'fee_share':
        return True, 'a fee share of the block reward, not a hashrate gain'
    if kind == 'bound':
        fb = gate.get('fee_bound_max')
        if fb is None:
            return False, 'hashrate bound refused: no fee bound in the record'
        if max(figs) > fb + 1e-12:
            return False, (f'hashrate bound refused: {max(figs):.4%} is above the fee bound {fb:.4%} (the games\' fees cap '
                           'any gain; a larger stated bound is not evidence-based)')
        return True, f'a bound within the fee bound {fb:.4%}'
    if kind != 'measured':
        return False, ('hashrate % sentence refused: neither a measured gain with windows, nor a bound within the fee bound, '
                       'nor a fee share (the gate fails closed)')
    cv, bound = gate.get('cv'), gate.get('omv_bound')
    have = gate.get('windows', ((rec or {}).get('detect') or {}).get('windows'))
    if cv is None:
        return False, 'measured hashrate claim refused: no CV in the record (detection threshold unknown)'
    if not f.get('windows'):
        return False, 'measured hashrate claim refused: it states no number of measured windows'
    if not have:
        return False, 'measured hashrate claim refused: the record states no measured windows'
    if f['windows'] >= have:
        return False, (f'measured hashrate claim refused: it states {f["windows"]} windows but the record has only {have}, '
                       'and a measured change needs at least one baseline window besides them (two-sample, R36 GT-B147)')
    r1 = gate.get('ar1')
    if r1 is None:
        return False, ('measured hashrate claim refused: the record has no lag-1 autocorrelation (ar1) of the windows, so '
                       'the two-sample threshold is unknown (fail closed, R36 GT-B147)')
    dmin = delta_min_2s(cv, f['windows'], have - f['windows'], r1)
    if dmin is None:
        return False, 'measured hashrate claim refused: the two-sample threshold cannot be computed (fail closed)'
    if min(figs) < dmin:
        return False, (f'measured hashrate claim refused: {min(figs):.4%} is below the two-sample AR(1) detection threshold '
                       f'{dmin:.4%} of {f["windows"]} window(s) against {have - f["windows"]} baseline (CV {cv:.4f}, r1 {r1:.3f})')
    if bound is None:
        return False, 'measured hashrate claim refused: no OMV bound in the record'
    if max(figs) > bound:
        return False, (f'measured hashrate claim refused: {max(figs):.4%} exceeds the OMV bound {bound:.6%} '
                       '(the games routed too little outside value to cause it)')
    return True, 'above the detection threshold and within the OMV bound'


def split_sentences(text):
    """the statements of a text: HTML tags and table cells separate statements, markdown emphasis is dropped, entities
    are decoded; then split at . ; ! ? (not inside a decimal) and newlines. Pure."""
    t = re.sub(r'<(script|style)\b.*?</\1>', '\n', str(text), flags=re.I | re.S)
    t = re.sub(r'<[^>]+>', '\n', t)
    t = html.unescape(t).replace('**', '').replace('`', '')
    return [s.strip() for s in re.split(r'(?<=[.;!?])(?!\d)\s*|\n|\|', t) if s and s.strip()]


def scan_text(text, rec=None):
    """[(sentence, ok, reason)] for every statement of `text` that mentions the hashrate and states a % figure; WS1 OC8
    refuses a page or rft text with any False row. Pure but for claim_ok's default record."""
    out = []
    for s in split_sentences(text):
        if parse_claim(s) is not None:
            ok, why = claim_ok(s, rec)
            out.append((s[:200], ok, why))
    return out


def claim_gate_of(rounds, detect, base_reward=BASE_REWARD):
    """the record's claim_gate from its own rounds and detect sections (so a committed record is re-derivable and
    check() can refuse a gate the code would not write). Pure."""
    bounds = [x['per_day']['bound_dH_over_H'] for x in rounds.values() if x.get('per_day')]
    fb = [x['fees'] / max(1, x['blocks']) / base_reward for x in rounds.values()]
    g = {'cv': detect.get('cv'), 'omv_bound': max(bounds) if bounds else None, 'fee_bound_max': round(max(fb), 6) if fb else None,
         'windows': detect.get('windows'), 'rule': CLAIM_RULE}
    if 'ar1' in detect:                     # R36 GT-B147: the two-sample AR(1) threshold's input (absent in older records)
        g['ar1'] = detect['ar1']
        g['rule_two_sample'] = CLAIM_RULE_2S
    return g


def detect_ar1(values, delta=None):
    """R36 GT-B147: {'ar1', 'delta_min_2s_half', 'n_windows_needed_2s'} of the NW series: r1, the two-sample AR(1)
    threshold of a change over half the windows against the other half (the record's best case), and the windows
    needed ON EACH SIDE (equal before / after) to detect `delta`: 2 (2 CV / delta)^2 (1 + r) / (1 - r). Pure."""
    r1 = ar1(values)
    cv = cv_of(values)
    n = len(values) // 2
    half = delta_min_2s(cv, n, len(values) - n, r1) if r1 is not None and n >= 1 else None
    need = None
    if r1 is not None and cv and delta and delta > 0:
        r = min(AR1_MAX, max(0.0, r1))
        need = math.ceil(2.0 * (2.0 * cv / delta) ** 2 * (1.0 + r) / (1.0 - r))
    return {'ar1': None if r1 is None else round(r1, 4), 'delta_min_2s_half': None if half is None else round(half, 5),
            'n_windows_needed_2s': need, 'rule_two_sample': CLAIM_RULE_2S}


# ───────────────────────────── pure: H6 per-outsider response ─────────────────────────────
def _binom_pmf(k, n, p):
    if p <= 0:
        return 1.0 if k == 0 else 0.0
    if p >= 1:
        return 1.0 if k == n else 0.0
    return math.exp(math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1) + k * math.log(p) + (n - k) * math.log(1 - p))


def poisson_ratio_test(k_b, n_b, k_a, n_a):
    """exact conditional test of equal rates: given k_b + k_a, k_a ~ Binomial(k_b + k_a, n_a / (n_a + n_b)) where n_b, n_a
    are the exposures (all keys' miniblocks: the control). Two-sided p (sum of outcomes no more likely). Pure."""
    t = k_b + k_a
    if t == 0 or n_a + n_b == 0:
        return 1.0
    p = n_a / (n_a + n_b)
    obs = _binom_pmf(k_a, t, p)
    return min(1.0, sum(q for q in (_binom_pmf(i, t, p) for i in range(t + 1)) if q <= obs * (1 + 1e-9)))


def min_detectable_ratio(k_b, n_b, n_a, alpha=ALPHA):
    """the smallest rate ratio rho > 1 whose expected after-count (rho x k_b x n_a / n_b) the exact test rejects at alpha;
    None when nothing up to x100 is detectable. Pure."""
    if not k_b or not n_b or not n_a:
        return None
    rho = 1.0
    while rho < 100:
        rho = round(rho + 0.01, 2)
        ka = round(rho * k_b * n_a / n_b)
        if poisson_ratio_test(k_b, n_b, ka, n_a) < alpha:
            return rho
    return None


# R36 GT-B147 (R35-GT22 item 1): min_detectable_ratio is the ratio whose EXPECTED after-count the test rejects: about
# 50 % power, and only upwards. The power statement is now rho_80 in BOTH directions: the smallest rho > 1 and the
# largest rho < 1 at which the exact conditional test rejects with probability >= POWER (0.8), the after-count drawn
# Poisson(rho x k_b x n_a / n_b) with k_b the observed before-count (conditional on it). And the H6 rows are a FAMILY
# (one per outside label): significance is judged on Holm-adjusted p (p_holm), never on a row's raw p.
POWER = 0.8


def _rejects(k_b, n_b, n_a, alpha, memo):
    def f(k_a):
        if k_a not in memo:
            memo[k_a] = poisson_ratio_test(k_b, n_b, k_a, n_a) < alpha
        return memo[k_a]
    return f


def power_at(k_b, n_b, n_a, rho, alpha=ALPHA, memo=None):
    """P(the exact conditional test rejects) when the after rate is rho x the before rate: k_a ~ Poisson(rho k_b n_a /
    n_b), summed over mu +/- (12 sqrt(mu) + 30) in log space (no underflow at large mu). Pure."""
    rej = _rejects(k_b, n_b, n_a, alpha, {} if memo is None else memo)
    mu = rho * k_b * n_a / n_b
    if mu <= 0:
        return 1.0 if rej(0) else 0.0
    w = 12 * math.sqrt(mu) + 30
    tot = 0.0
    for k in range(max(0, int(mu - w)), int(mu + w) + 1):
        if rej(k):
            tot += math.exp(k * math.log(mu) - mu - math.lgamma(k + 1))
    return min(1.0, tot)


def rho_80(k_b, n_b, n_a, alpha=ALPHA, power=POWER):
    """{'up': the smallest rho in (1, 100] with power >= `power`, 'down': the largest rho in [0, 1) with it} (None when
    none; 2-decimal grid by bisection, power monotone in |log rho| here). Pure."""
    if not k_b or not n_b or not n_a:
        return {'up': None, 'down': None}
    memo = {}
    pw = lambda r: power_at(k_b, n_b, n_a, r, alpha, memo)       # noqa: E731
    up = None
    if pw(100.0) >= power:
        lo, hi = 1.0, 100.0
        while hi - lo > 0.005:
            mid = (lo + hi) / 2
            (hi, lo) = (mid, lo) if pw(mid) >= power else (hi, mid)
        up = math.ceil(hi * 100 - 1e-9) / 100
    down = None
    if pw(0.0) >= power:
        lo, hi = 0.0, 1.0
        while hi - lo > 0.005:
            mid = (lo + hi) / 2
            (lo, hi) = (mid, hi) if pw(mid) >= power else (lo, mid)
        down = math.floor(lo * 100 + 1e-9) / 100
    return {'up': up, 'down': down}


def holm_rows(rows, alpha=ALPHA):
    """Holm step-down over the H6 family: sets p_holm and significant (= p_holm < alpha) on every row with a p_value.
    Pure (edits the rows)."""
    idx = [i for i, r in enumerate(rows) if r.get('p_value') is not None]
    order = sorted(idx, key=lambda i: rows[i]['p_value'])
    run = 0.0
    for rank, i in enumerate(order):
        run = max(run, min(1.0, (len(idx) - rank) * rows[i]['p_value']))
        rows[i]['p_holm'] = round(run, 4)
        rows[i]['significant'] = run < alpha
    return rows


def response(label, first_h, before, after):
    """H6 row: before/after = {'blocks', 'k' (the label's miniblocks), 'all' (every key's miniblocks)}. Pure.
    R36 GT-B147: rho_80 both ways; 'significant' is set from the family's Holm p by holm_rows (a lone row: p_holm = p)."""
    rb = 1000.0 * before['k'] / before['blocks'] if before['blocks'] else None
    ra = 1000.0 * after['k'] / after['blocks'] if after['blocks'] else None
    p = poisson_ratio_test(before['k'], before['all'], after['k'], after['all'])
    mdr = min_detectable_ratio(before['k'], before['all'], after['all'])
    r80 = rho_80(before['k'], before['all'], after['all'])
    sb = before['k'] / before['all'] if before['all'] else None
    sa = after['k'] / after['all'] if after['all'] else None
    if r80['up'] or r80['down'] is not None:
        note = (f'with {before["k"]}/{after["k"]} miniblocks a change inside x{r80["down"]}..x{r80["up"]} is not detectable '
                f'with {POWER:.0%} power at alpha {ALPHA} (x{mdr} is the ~50 % power ratio)')
    else:
        note = f'with {before["k"]}/{after["k"]} miniblocks no change up to x100 is detectable with {POWER:.0%} power'
    return {'label': label, 'first_action_h': first_h, 'before': before, 'after': after,
            'mb_per_1000_blocks': {'before': None if rb is None else round(rb, 2), 'after': None if ra is None else round(ra, 2)},
            'share_of_all_keys': {'before': None if sb is None else round(sb, 5), 'after': None if sa is None else round(sa, 5)},
            'p_value': round(p, 4), 'p_holm': round(p, 4), 'significant': p < ALPHA, 'min_detectable_ratio': mdr,
            'rho_80': r80, 'power': POWER, 'power_note': note}


def restat(prev, series_rows):
    """R36 GT-B147: the statistics of a committed OMV record re-derived OFFLINE (no RPC): detect from the consensus
    series (CV, windows, ar1), the claim gate from the record's own rounds, every H6 row from its stored counts (rho_80,
    Holm). Calls, blocks and splits are kept as read. Pure."""
    rec = json.loads(json.dumps(prev))
    win = nw_windows(series_rows)
    cv = cv_of([w[1] for w in win])
    det = dict(rec.get('detect') or {})
    det.update(windows=len(win), cv=None if cv is None else round(cv, 5),
               delta_min_over_all_windows=None if cv is None else round(delta_min(cv, len(win)), 5))
    if det.get('delta') and cv:
        old_n, old_days = det.get('n_windows_needed'), det.get('days_needed')
        det['n_windows_needed'] = round(detect_n(cv, det['delta']))
        if old_n and old_days:                      # days scale with n at the record's own window length and block rate
            det['days_needed'] = round(old_days * det['n_windows_needed'] / old_n, 1)
    det.update(detect_ar1([w[1] for w in win], det.get('delta')))
    rec['detect'] = det
    rec['claim_gate'] = claim_gate_of(rec.get('rounds') or {}, det)
    rows = [response(r['label'], r['first_action_h'], r['before'], r['after']) for r in rec.get('response') or []]
    rec['response'] = holm_rows(rows)
    rec['restat'] = {'at': time.strftime('%Y-%m-%dT%H:%M:%S%z'), 'by': 'miner_value.restat (offline, R36 GT-B147)',
                     'series_rows': len(series_rows)}
    return rec


# ───────────────────────────── pure: GT-B60 rule (delegated to gt_external) ─────────────────────────────
def b60_rows(ext):
    """the GT-B60 decision of every outside claim in the gt_external record (gx.b60_rule). Pure."""
    rows = []
    for e in (ext or {}).get('externals', []):
        for a in e.get('actions', []):
            if a.get('role') != 'claim' or 'chain' not in a:
                continue
            d = gx.b60_rule(a.get('k'), a['chain'], a.get('ver'))
            rows.append({'label': e['label'], 'contract': a.get('contract'), 'scid': a.get('scid'), 'claim': f'c{a.get("claim")}',
                         'k': a.get('k'), 'normal': a['chain'].get('normal'), 'final': a['chain'].get('final'),
                         'status': a.get('status_name'), 'decision': d['decision'], 'challenge': d['challenge']})
    return rows


# ───────────────────────────── reading ─────────────────────────────
def rpc(url, method, params=None):
    return gx.rpc(url, method, params)


def iso_ts(s):
    try:
        return datetime.datetime.fromisoformat(str(s)).timestamp()
    except ValueError:
        return None


def load_calls(dirs):
    """[{run, round, src, kind, entry, fee, fee_source, prefix, bh_record, install}] of every recorded mainnet call,
    deduplicated by (run, txid prefix); the record order keeps the first."""
    seen, out = set(), []
    pats = (('cycle', 'gt_cycle_mainnet_2*.json'), ('pool', 'gt_pool_mainnet_2*.json'), ('pool_close', 'gt_pool_close_mainnet_2*.json'),
            # R34f GT-B69: the sponsor run's tips and escrow calls (its record says miner_value measures the tips' split)
            ('sponsor', 'gt_sponsor_mainnet_2*.json'))
    for kind, pat in pats:
        for f in gx.records(dirs, pat):
            try:
                r = json.loads(f.read_text())
            except (OSError, ValueError):
                continue
            run = r.get('run') or '?'
            for c in (r.get('calls') or []) + (r.get('proofs') or []):
                p = str(c.get('txid_prefix') or '')[:12]
                if not re.fullmatch(r'[0-9a-f]{12}', p) or (run, p) in seen:
                    continue
                seen.add((run, p))
                fee = c.get('fee')
                src = 'wallet entry'
                if fee is None:
                    fee, src = c.get('fees_set'), 'fees set in the tx'
                out.append({'run': run, 'round': round_of(run), 'src': f.name, 'kind': kind, 'entry': c.get('entry'),
                            'fee': int(fee or 0), 'fee_source': src if fee is not None else 'none', 'prefix': p,
                            'bh_record': c.get('bh'), 'install': c.get('entry') == 'install'})
    return out


def private_txids(gt_home):
    """{(run, prefix): (full txid, event ts)} from the private run events (mainnet, not dry runs) and every run state's
    SCIDs (an install's txid is its SCID)."""
    out = {}
    for f in glob.glob(str(Path(gt_home) / 'runs' / '*' / 'events.jsonl')):
        run_dir = Path(f).parent.name
        try:
            lines = Path(f).read_text().splitlines()
        except OSError:
            continue
        for l in lines:
            try:
                e = json.loads(l)
            except ValueError:
                continue
            if e.get('dry_run') or e.get('network') not in (None, 'mainnet'):
                continue
            run = e.get('run') or run_dir
            t = str(e.get('txid') or '')
            p = str(e.get('txid_prefix') or t[:12])[:12]
            if not p:
                continue
            full = t if re.fullmatch(r'[0-9a-f]{64}', t) else None
            k = (run, p)
            old = out.get(k)
            if old is None or (old[0] is None and full):
                out[k] = (full, iso_ts(e.get('ts')), e.get('h'))
    for f in glob.glob(str(Path(gt_home) / 'runs' / '*' / 'state.json')):
        try:
            s = json.loads(Path(f).read_text())
        except (OSError, ValueError):
            continue
        if s.get('network') != 'mainnet':
            continue
        run = s.get('run_id') or Path(f).parent.name
        for sc in (s.get('scids') or {}).values():
            if re.fullmatch(r'[0-9a-f]{64}', str(sc)):
                k = (run, sc[:12])
                if out.get(k, (None,))[0] is None:
                    out[k] = (sc, (out.get(k) or (None, None, None))[1], None)
    return out


class Chain:
    """read-only block / tx access with a private cache: per height {hash, ts, reward, side, slots (key ids), tx (full
    hashes)}; per hash -> height."""

    def __init__(self, url, cache_path, floor=None):
        self.url, self.path = url, Path(cache_path) if cache_path else None
        # R34 GT-B88: the node's own read floor (max(PRUNED_FLOOR, its GetInfo prunedheight), node_floor_of); None = the
        # static gx.PRUNED (a caller that read no GetInfo). No block under it is ever asked for.
        self.floor = floor
        self.c = {'blocks': {}, 'by_hash': {}, 'tx': {}}
        if self.path and self.path.exists():
            try:
                self.c = json.loads(self.path.read_text())
            except ValueError:
                pass
        self.calls = 0

    def save(self):
        if not self.path:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(self.path.parent, 0o700)
        tmp = self.path.with_suffix('.tmp')
        tmp.write_text(json.dumps(self.c))
        os.chmod(tmp, 0o600)
        tmp.replace(self.path)

    def _ingest(self, r):
        h = r['block_header']
        j = json.loads(r.get('json') or '{}')
        slots = [gx.kid(k) if (k := gx.addr_key(a)) else 'unknown' for a in (h.get('miners') or [])]
        b = {'hash': h['hash'], 'height': int(h['height']), 'ts': int(h.get('timestamp', 0)) / 1000.0,
             'reward': int(h.get('reward', 0)), 'side': bool(h.get('sideblock')), 'slots': slots,
             'tx': list(j.get('tx_hashes') or [])}
        self.c['by_hash'][b['hash']] = b
        if not b['side']:
            self.c['blocks'][str(b['height'])] = b['hash']
        return b

    def lo(self):
        """the lowest height this chain may read (R34 GT-B88)"""
        return gx.PRUNED if self.floor is None else max(gx.PRUNED, int(self.floor))

    def block(self, height):
        hh = self.c['blocks'].get(str(height))
        if hh and hh in self.c['by_hash']:
            return self.c['by_hash'][hh]
        gx._gtl().floor_check(self.url, height, floor=self.lo())     # R34 GT-B88: refused before the read
        self.calls += 1
        return self._ingest(rpc(self.url, 'DERO.GetBlock', {'height': int(height)}))

    def block_hash(self, hsh):
        if hsh in self.c['by_hash']:
            return self.c['by_hash'][hsh]
        self.calls += 1
        return self._ingest(rpc(self.url, 'DERO.GetBlock', {'hash': hsh}))

    def txs(self, full):
        """{txid: {block_height, valid_block, in_pool, ignored}} (cached once a tx has a valid block)."""
        todo = [t for t in full if t not in self.c['tx']]
        for i in range(0, len(todo), 20):
            part = todo[i:i + 20]
            self.calls += 1
            r = rpc(self.url, 'DERO.GetTransaction', {'txs_hashes': part})
            for t, x in zip(part, r.get('txs') or []):
                v = {'block_height': int(x.get('block_height') or 0), 'valid_block': x.get('valid_block') or '',
                     'in_pool': bool(x.get('in_pool')), 'ignored': bool(x.get('ignored'))}
                if v['valid_block']:
                    self.c['tx'][t] = v
                else:
                    self.c.setdefault('tx_unresolved', {})[t] = v
        return {t: self.c['tx'].get(t) or self.c.get('tx_unresolved', {}).get(t) for t in full}

    def height_at(self, ts, tip):
        """the first height whose block timestamp is >= ts (binary search on headers)."""
        lo, hi = self.lo(), tip
        while lo < hi:
            mid = (lo + hi) // 2
            if self.block(mid)['ts'] < ts:
                lo = mid + 1
            else:
                hi = mid
        return lo


def operator_keys(terms_path):
    """the operator miner key ids from the private terms file (key 'operator-miner': addresses), never written."""
    try:
        d = json.loads(Path(terms_path).read_text())
    except (OSError, ValueError):
        return set(), False
    ks = {gx.kid(k) for a in (d.get('operator-miner') or []) if (k := gx.addr_key(a))}
    return ks, bool(ks)


def our_keys(url, gt_home, dirs, terms_path):
    inv, _ = gx.inventory(gt_home, dirs)
    tags = gx.our_tags(dirs, gt_home)
    ours, wallets = set(), set()
    for c in inv:
        sv = rpc(url, 'DERO.GetSC', {'scid': c['scid'], 'code': False, 'variables': True}).get('stringkeys') or {}
        o = str(sv.get('owner', ''))
        if gx.KEY_RX.fullmatch(o):
            ours.add(gx.kid(o))
        if c['name'] == 'pool':
            for w, t in tags.items():
                v = str(sv.get(f'tag_{t}', ''))
                if gx.KEY_RX.fullmatch(v):
                    ours.add(gx.kid(v))
                    wallets.add(w)
    op, configured = operator_keys(terms_path)
    return ours | op, sorted(wallets), len(tags), configured


def floor_of(chain):
    """R34 GT-B88: the chain's read floor (Chain.lo()), gx.PRUNED for a chain object without one (a KAT fake)."""
    return chain.lo() if hasattr(chain, 'lo') else gx.PRUNED


def node_floor_of(info, url='node'):
    """R34 GT-B88: max(PRUNED_FLOOR, the node's GetInfo prunedheight) via gtlib.node_floor (GetInfo already read)."""
    return gx._gtl().node_floor(url, rpc=lambda hp, m, p=None: info)


def resolve(chain, calls, priv, tip):
    """fills c['txid'], c['bh'], c['valid_block'], c['how'] for every call; prefix-only calls are found in the tx_hashes
    of the blocks around their event time (interpolated from the run's resolved calls, else a header search)."""
    for c in calls:
        full, ts, _ = priv.get((c['run'], c['prefix']), (None, None, None))
        c['txid'], c['ts'] = full, ts
        c['how'] = 'event txid' if full else None
    info = chain.txs([c['txid'] for c in calls if c['txid']])
    for c in calls:
        if c['txid'] and (info.get(c['txid']) or {}).get('valid_block'):
            c['bh'], c['valid_block'] = info[c['txid']]['block_height'], info[c['txid']]['valid_block']
    by_run = {}
    for c in calls:
        if c.get('bh') and c.get('ts'):
            by_run.setdefault(c['run'], []).append((c['ts'], c['bh']))
    for v in by_run.values():
        v.sort()
    for c in calls:
        if c.get('bh') or not c.get('ts'):
            continue
        pts = by_run.get(c['run'])
        if pts and pts[0][0] - 3600 <= c['ts'] <= pts[-1][0] + 3600:
            i = bisect.bisect_left([p[0] for p in pts], c['ts'])
            a, b = pts[max(0, i - 1)], pts[min(len(pts) - 1, i)]
            est = a[1] if b[0] == a[0] else int(a[1] + (b[1] - a[1]) * (c['ts'] - a[0]) / (b[0] - a[0]))
        else:
            est = chain.height_at(c['ts'], tip)
        found = None
        for h in range(max(floor_of(chain), est - SCAN_BACK), min(tip, est + SCAN_FWD) + 1):
            for t in chain.block(h)['tx']:
                if t.startswith(c['prefix']):
                    found = t
                    break
            if found:
                break
        if found:
            x = chain.txs([found])[found] or {}
            if x.get('valid_block'):
                c['txid'], c['bh'], c['valid_block'], c['how'] = found, x['block_height'], x['valid_block'], 'block scan'
    return calls


def attribute(chain, calls, ours, labels):
    for c in calls:
        if not c.get('valid_block'):
            c['split'] = None
            continue
        b = chain.block_hash(c['valid_block'])
        c['split'] = fee_split(c['fee'], [side_of(s, ours, labels) for s in b['slots']])
        c['block_ts'], c['sideblock'] = b['ts'], b['side']
    return calls


def window_counts(chain, kid_, lo, hi):
    """{'blocks', 'k', 'all'} of one key id over heights [lo, hi]."""
    k = allmb = 0
    for h in range(lo, hi + 1):
        s = chain.block(h)['slots']
        allmb += len(s)
        k += sum(1 for x in s if x == kid_)
    return {'blocks': hi - lo + 1, 'k': k, 'all': allmb}


def sponsor_dose(dirs):
    """the dose-response log: one row per gt_sponsor mainnet record (announced escrowed budget, announce height)."""
    rows = []
    for f in gx.records(dirs, 'gt_sponsor_mainnet_2*.json'):
        try:
            r = json.loads(f.read_text())
        except (OSError, ValueError):
            continue
        rows.append({'record': f.name, 'announced_h': r.get('announced_h'), 'escrowed_atomic': r.get('escrowed_atomic'),
                     'tips_atomic': r.get('tips_atomic'), 'label': 'sponsor (never organic)'})
    return sorted(rows, key=lambda x: x['announced_h'] or 0)


def build(a, prev):
    info = rpc(a.rpc, 'DERO.GetInfo')
    tip = int(info['height'])
    dirs = gx.record_dirs(a.gt_home)
    ext = json.loads(EXT.read_text()) if EXT.exists() else {}
    labels = dict(ext.get('labels') or {})
    ours, wallets, ntags, op_conf = our_keys(a.rpc, a.gt_home, dirs, a.terms)
    if len(wallets) < ntags:
        raise RuntimeError(f'our keys: {len(wallets)} of {ntags} wallets resolved from the pool tags')
    chain = Chain(a.rpc, a.cache, floor=node_floor_of(info, a.rpc))     # R34 GT-B88: this node's floor
    calls = load_calls(dirs)
    priv = private_txids(a.gt_home)
    try:
        resolve(chain, calls, priv, tip)
        attribute(chain, calls, ours, labels)
    finally:
        chain.save()
    runs = []
    for src in sorted({c['src'] for c in calls}, key=lambda r: min(c.get('bh') or 10 ** 9 for c in calls if c['src'] == r)):
        cs = [c for c in calls if c['src'] == src]       # one row per record (a run may write several: cycle + turnstile)
        run = cs[0]['run']
        t = aggregate(cs)
        hs = [c['bh'] for c in cs if c.get('bh')]
        ts = [c['block_ts'] for c in cs if c.get('block_ts')]
        t.update(run=run, round=round_of(run), record=src,
                 bh_in_record=sum(1 for c in cs if c.get('bh_record')), bh_after=sum(1 for c in cs if c.get('bh')),
                 resolved_by={k: sum(1 for c in cs if c.get('how') == k) for k in ('event txid', 'block scan')},
                 from_h=min(hs) if hs else None, upto_h=max(hs) if hs else None,
                 t0=min(ts) if ts else None, span_s=(max(ts) - min(ts)) if len(ts) > 1 else 0, sideblock_calls=sum(1 for c in cs if c.get('sideblock')))
        t['per_day'] = per_day(t['omv_fee'], (t['upto_h'] - t['from_h'] + 1) if hs else 0, t['span_s'])
        runs.append(t)
    rounds = {}
    for r in ('R32', 'R32a', 'R33', 'R34'):
        cs = [c for c in calls if c['round'] == r]
        if not cs:
            continue
        t = aggregate(cs)
        # the round's games-running time = the union of its records' own spans (a ladder's gaps between steps and an
        # overlap of two records are not counted twice); blocks = the union of their height ranges
        rr = [x for x in runs if x['round'] == r and x['from_h'] is not None]
        sec = union_seconds([(x['t0'], x['t0'] + x['span_s']) for x in rr])
        blocks = union_seconds([(x['from_h'], x['upto_h'] + 1) for x in rr])
        t['per_day'] = per_day(t['omv_fee'], blocks, sec)
        t['blocks'] = blocks
        t['runs'] = sorted({c['run'] for c in cs})
        rounds[r] = t
    total = aggregate(calls)
    v3 = next((x for x in runs if x['record'] == V3_CYCLE_RECORD), None)
    pool = [c for c in calls if c['kind'] == 'pool']
    pool_bh = {'calls': len(pool), 'with_bh_in_record': sum(1 for c in pool if c.get('bh_record')),
               'with_bh_after_resolution': sum(1 for c in pool if c.get('bh')),
               'pct_after': round(100.0 * sum(1 for c in pool if c.get('bh')) / len(pool), 2) if pool else None}
    pay = payout_omv(ext)
    # detectability
    rows = [json.loads(l) for l in SERIES.read_text().splitlines() if l.strip()] if SERIES.exists() else []
    win = nw_windows(rows)
    cv = cv_of([w[1] for w in win])
    bounds = [x['per_day']['bound_dH_over_H'] for x in rounds.values() if x.get('per_day')]
    omv_bound = max(bounds) if bounds else None
    wb = int(statistics.median([w[2] for w in win])) if win else 3000
    bpd = statistics.median([x['per_day']['blocks_per_day'] for x in runs if x.get('per_day')] or [4659.5])
    nneed = detect_n(cv, omv_bound)
    detect = {'source': 'harness/runtime/consensus_series.jsonl (consensus_intel captures): NW = difficulty_mean / block_time_mean_s',
              'windows': len(win), 'window_blocks': wb, 'cv': None if cv is None else round(cv, 5),
              'delta': omv_bound, 'n_windows_needed': None if nneed is None else round(nneed),
              'days_needed': None if nneed is None else round(nneed * wb / bpd, 1),
              'delta_min_over_all_windows': None if cv is None else round(delta_min(cv, len(win)), 5),
              'rule': 'n = (2 CV / delta)^2; a measured hashrate gain below 2 CV / sqrt(n) is refused (claim_ok)'}
    detect.update(detect_ar1([w[1] for w in win], omv_bound))
    # the fee bound of rft §4 goal 5, from this record: the largest per-round share of the block reward the games' fees were
    # (as if every fee reached a responding outside miner); a stated bound above it is refused (claim_gate_of)
    gate = claim_gate_of(rounds, detect)
    # H6: every external label's before / after miniblock rate
    resp, below = [], []
    for e in ext.get('externals', []):
        h1 = e.get('first_height')
        if not h1:
            continue
        lo_b, hi_b = max(chain.lo(), h1 - RESPONSE_W), h1 - 1
        lo_a, hi_a = h1, min(tip - 1, h1 + RESPONSE_W - 1)
        if hi_a < lo_a:
            continue
        if lo_a < chain.lo():          # R34 GT-B88: the response window lies under this node's floor: not read here
            below.append(e['label'])
            continue
        old = next((x for x in (prev or {}).get('response', []) if x['label'] == e['label'] and x['first_action_h'] == h1
                    and x['after']['blocks'] == hi_a - lo_a + 1), None)
        if old:
            resp.append(old)
            continue
        try:
            resp.append(response(e['label'], h1, window_counts(chain, e['id'], lo_b, hi_b), window_counts(chain, e['id'], lo_a, hi_a)))
        finally:
            chain.save()
    rec = {'measured_at': time.strftime('%Y-%m-%dT%H:%M:%S%z'), 'network': 'mainnet', 'height': tip,
           'sources': {'calls': 'harness/runtime/gt_cycle_mainnet_*, gt_pool_mainnet_*, gt_pool_close_mainnet_*, gt_sponsor_mainnet_* (+ record outbox)',
                       'txids': 'private run events and run states (never written)', 'blocks': 'DERO.GetTransaction valid_block, DERO.GetBlock miners (read-only)',
                       'labels': 'harness/runtime/gt_external_mainnet.json', 'split': 'blockchain/transaction_execute.go:127-145'},
           'ours': {'wallets': wallets, 'keys': len(ours), 'operator_key_configured': op_conf,
                    'note': '' if op_conf else 'no operator-miner key in the private terms file: an operator miniblock would count as outside (OMV overstated by at most its share)'},
           'rpc_calls': chain.calls, 'total': total, 'rounds': rounds, 'runs': runs,
           'v3_cycle': None if v3 is None else {'run': v3['run'], 'record': v3['record'], 'omv_share_recurring': v3['omv_share_recurring'],
                                                 'omv_share': v3['omv_share'], 'attribution_band': v3['attribution_band'],
                                                 'fees_recurring': v3['fees_recurring'], 'omv_fee_recurring': v3['omv_fee_recurring']},
           'pool_bh': pool_bh, 'payout': {'by_label': pay, 'omv_payout_total': sum(p['dero_beyond_deposits'] for p in pay.values()),
                                          'mat_external': sum(p['mat'] for p in pay.values()), 'mat_dero_value': 0,
                                          'h9': 'MAT carries no DERO value until the GT-B60 watcher coverage c is measured near 1'},
           'detect': detect, 'claim_gate': gate, 'response': holm_rows(resp), 'b60': b60_rows(ext), 'dose_response': sponsor_dose(dirs),
           'read_floor': chain.lo(), 'response_below_floor': below,       # R34 GT-B88: the node floor and what it kept out
           'note': 'OMV is real DERO paid to outside miner keys by the consensus split of our calls\' fees; prizes and bounties '
                   'between our own wallets are not OMV. ΔH/H <= OMV/R_day is a free-entry BOUND, not a measured gain.'}
    return rec


def check(rec):
    bad = []
    blob = json.dumps(rec)
    if privkit.HEX_KEY_RX.search(blob) or privkit.ADDR_RX.search(blob) or '/Users/' in blob:
        bad.append('a full id or key, an address or a local path in the record')
    for name, t in [('total', rec.get('total') or {})] + [(r['run'], r) for r in rec.get('runs', [])]:
        if sum((t.get('split') or {}).values()) != t.get('fees'):
            bad.append(f'{name}: the split does not sum to the fees')
        if t.get('omv_fee') != outside_part(t.get('split') or {}):
            bad.append(f'{name}: OMV != the outside part of the split')
        if any(not (k in ('ours', 'unknown', 'outside') or re.fullmatch(r'external #\d+', k)) for k in (t.get('split') or {})):
            bad.append(f'{name}: a split side that is not ours / unknown / outside / an external label')
    pay = (rec.get('payout') or {})
    if pay.get('mat_dero_value') != 0:
        bad.append('MAT valued in DERO before the watcher coverage is measured (H9 deferred)')
    if any(p.get('dero_beyond_deposits', 0) < 0 for p in (pay.get('by_label') or {}).values()):
        bad.append('a negative payout')
    g = rec.get('claim_gate') or {}
    if 'cv' not in g or 'omv_bound' not in g:
        bad.append('no claim gate')
    elif rec.get('rounds') is not None and rec.get('detect') is not None:
        # B1: the committed gate must be what THIS code derives from the record's own rounds and detect sections (the
        # rule text included), so a record cannot state a guarantee the code does not enforce
        want = claim_gate_of(rec['rounds'], rec['detect'])
        diff = sorted(k for k in set(want) | set(g) if want.get(k) != g.get(k))
        if diff:
            bad.append(f'claim_gate is not what claim_gate_of derives from the record ({",".join(diff)})')
    for row in rec.get('b60', []):
        if row.get('challenge') and row.get('decision') != 'over-claim':
            bad.append(f'{row.get("claim")}: a challenge on a claim that is not a definite over-claim')
    return bad


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--rpc', default='http://127.0.0.1:10102/json_rpc')
    ap.add_argument('--gt-home', default=os.environ.get('GT_HOME', str(Path.home() / 'derohe-persist' / 'gt-sim')))
    ap.add_argument('--cache', default=None, help='private block cache (default <GT_HOME>/../gt-private/omv_cache.json)')
    ap.add_argument('--terms', default=str(TERMS))
    ap.add_argument('--out', default=str(OUT))
    ap.add_argument('--check', action='store_true')
    ap.add_argument('--claim', default=None, help='test one hashrate sentence against the claim gate')
    ap.add_argument('--restat', action='store_true', help='R36 GT-B147: re-derive the statistics of the committed record '
                    'offline (consensus series + stored counts; no RPC) and write --out')
    a = ap.parse_args(argv)
    out = Path(a.out)
    a.cache = a.cache or str(Path(a.gt_home).parent / 'gt-private' / 'omv_cache.json')
    prev = json.loads(out.read_text()) if out.exists() else None
    if a.claim is not None:
        ok, why = claim_ok(a.claim, prev or {})
        print(('allowed: ' if ok else 'REFUSED: ') + why)
        return 0 if ok else 3
    if a.restat:
        src = OUT if prev is None else out
        base = prev if prev is not None else (json.loads(OUT.read_text()) if OUT.exists() else None)
        if base is None:
            print('no record to re-derive'); return 3
        rows = [json.loads(l) for l in SERIES.read_text().splitlines() if l.strip()] if SERIES.exists() else []
        rec = restat(base, rows)
        bad = check(rec)
        if bad:
            print('FAIL ' + '; '.join(bad)); return 3
        out.write_text(json.dumps(rec, indent=1) + '\n')
        d = rec['detect']
        print(f"restat {src.name} -> {out.name}: windows {d['windows']}, cv {d['cv']}, ar1 {d.get('ar1')}, "
              f"two-sample half-split threshold {d.get('delta_min_2s_half')}, H6 rows {len(rec['response'])}")
        return 0
    if a.check:
        if prev is None:
            print('no record'); return 3
        bad = check(prev)
        print('ok' if not bad else 'FAIL ' + '; '.join(bad)); return 3 if bad else 0
    try:
        rec = build(a, prev)
    except (OSError, RuntimeError) as e:
        if prev is not None:
            print(f'node unreachable or refused ({e}); previous record kept ({prev.get("measured_at")})'); return 0
        print(f'node unreachable or refused ({e}); no previous record'); return 2
    bad = check(rec)
    if bad:
        print('FAIL ' + '; '.join(bad)); return 3
    tmp = out.with_suffix('.tmp')
    tmp.write_text(json.dumps(rec, indent=1) + '\n')
    tmp.replace(out)
    t = rec['total']
    v3 = rec.get('v3_cycle') or {}
    print(f"written {out.name}: height {rec['height']}, {t['calls']} calls ({t['unresolved']} unresolved), fees {t['fees']}, "
          f"OMV_fee {t['omv_fee']} ({t['omv_share']}), v3 recurring share {v3.get('omv_share_recurring')}, pool bh "
          f"{rec['pool_bh']['pct_after']} %, OMV_payout {rec['payout']['omv_payout_total']}, rpc calls {rec['rpc_calls']}")
    return 0


if __name__ == '__main__':
    sys.exit(main())
