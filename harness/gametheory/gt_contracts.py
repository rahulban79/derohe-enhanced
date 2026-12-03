#!/usr/bin/env python3
"""gt_contracts.py — the joiner-facing card of every game contract we run on mainnet (R34 GT-B65, D-GT-46; the user
2026-11-20: "all relevant info ... useful for users/readers (the people who want to join this game-theory) should be
part of the dero-enhanced-game-theory.html/pdf in highly visualized way").

For each LIVE contract (every R34 / R34e install of gt_attest, gt_service, gt_prize, gt_audit, gt_pool, gt_beacon) and
the RETIRED R33 v2 pool (short form) it records, read-only and from live storage, the run records and the sources:
  identity      contract, generation, mechanism (gametheory/mechanisms.json), SCID prefix (12 hex), installed by (the
                gt wallet label of the owner key), install height / time (DERO.GetTransaction of the install tx = the
                SCID, DERO.GetBlock header timestamp), install fee (our run record or event), code bytes (DERO.GetSC
                code) against the per-tx storage-gas cap (config/config.go MAX_STORAGE_GAS_ATOMIC_UNITS; install storage
                gas >= code bytes), frozen flag, key count, version
  params        every frozen parameter in storage with its meaning (the MEANING table below names what each key does
                in the contract source; the value is the storage value)
  source        (R34e) the gametheory/contracts/**/gt_<name>*.bas file whose bytes equal the on-chain code (DERO.GetSC
                code, the gtlib.code_guard rule), its sha12 (code_sha12) and the run that installed it; --check re-hashes
                the file. Two live generations of one contract (v3 of r34-mainnet-v3, v4 of r34e-*) are two cards
  join          the steps a joining player takes: entrypoint (checked to exist in that source file), the
                deposit rule quoted from the source line `IF DEROVALUE() ...` and evaluated with the stored params, what
                comes back, the risk
  totals        DERO held, burned, treasury, MAT minted ours / external, rounds / claims / entries counted
  entries       every claim (attest: k, bond, range, claimed at, window end, status, minted, chain check of normal and
                final miniblocks, GT-B60), every prize / audit entry, every notarised document, every pool member
  timeline      every action with a height: our recorded calls (bh) and the storage actions of every player
  claim_rule    (attest, R34 WS2) the GT-B60 rule a joiner, challenger and juror apply (README §10a); each claim's chain
                check carries its b60 decision
  sponsor_prize_ev (prize, R34 WS2) per-entrant EV of the sponsor-only round now funded (econsim.m3_entry_ev with the v3
                paid cap MIN(prize, rbond, maxn x fee), at 2 / 5 / maxn equal entrants)
Players are labels: ours = the gt wallet name (m1..m5, from the pool tag_<tag> values and the owner), outsiders = the
label of harness/runtime/gt_external_mainnet.json (run gt_external.py first). No key, address or full id is written.

  python3 -I harness/gametheory/gt_contracts.py [--rpc URL] [--gt-home DIR] [--out FILE] [--check]
exit 0 written (or the node unreachable and the previous record kept) or --check PASS · 2 unreachable and no record ·
3 --check failed · 1 error.
"""
import argparse, hashlib, json, os, re, sys, time
from pathlib import Path
_KIT = str(Path(__file__).resolve().parents[1] / 'kit')
if _KIT not in sys.path:
    sys.path.append(_KIT)
import privkit  # noqa: E402  (R35 B375 FX-GT-11: the shared privacy recogniser)

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gt_external as gx  # noqa: E402

ROOT = gx.ROOT
RT = gx.RT
OUT = RT / 'gt_contracts_mainnet.json'
EXT = RT / 'gt_external_mainnet.json'
CDIR = ROOT / 'gametheory' / 'contracts'
# R34e: two live generations side by side (outside players still use v3). A run without a state.json, or whose state
# has no SCID yet (the pool install in progress), is simply absent from gx.inventory: nothing to show, nothing breaks.
# R36 GT-B141 (2026-11-29): the v5 pool is live and v4 retired (GT-B141:retire-v4); before this the v5 pool had no card,
# so supply_lock read its stk / lkb as None and failed the regen. Retired pools keep a card (status 'retired').
LIVE_RUNS = ('r34-mainnet-v3', 'r34-pool-mainnet-1', 'r34e-mainnet-v4', 'r36-pool-mainnet-v5')
RETIRED_RUNS = ('r33-pool-mainnet-1', 'r34e-pool-mainnet-v4')

# what each stored parameter does, as the contract source uses it (documentation; the VALUES come from storage)
MEANING = {
    'attest': {'bond': 'claim bond per claimed miniblock (atomic): a claim of k posts k x bond', 'reward': 'MAT minted per miniblock of an accepted claim',
               'window': 'blocks after a claim during which anyone may challenge it', 'commitw': 'blocks for jurors to commit a vote',
               'revealw': 'blocks for jurors to reveal', 'maxmb': 'most miniblocks one block can hold for a claim (k <= blocks x maxmb)',
               'maxspan': 'longest claim range in blocks', 'slash': '% of a bond or juror escrow forfeited on a tie, an undecided or an incoherent vote',
               'minstake': 'least juror stake (atomic)', 'maxstake': 'largest stake one vote can weigh', 'maxch': 'most challengers per claim',
               'maxrc': 'most ReClaim generations before the range restarts',
               'minfrom': '(v4) lowest from height a Claim may name (the cutover: ranges older generations attested stay out)',
               'maxage': '(v4) oldest upto a Claim may name, in blocks before the claim', 'maxcb': '(v4) largest challenge bond of one claim (atomic): k x bond <= maxcb',
               'm1rule': '(v4) the GT-B60 claim rule, stated in storage at install'},
    'service': {'fee': 'fee per Commit (atomic)', 'rho': '% of each fee put into the epoch rebate pot', 'boost': 'extra rebate weight % for a MAT staker',
                'epoch': 'epoch length in blocks', 'minmat': 'least MAT stake for the boost', 'rw': 'blocks after a Commit to Notarize it',
                'minw': '(v3.1) least epoch weight for the full pot: below it the sponsor share is held back'},
    'prize': {'rbond': 'reveal bond (atomic), back only if the entrant reveals', 'fee': 'entry fee (atomic, kept)', 'minp': 'least principal (atomic)',
              'commitw': 'blocks to enter after a round starts', 'revealw': 'blocks to reveal', 'maxn': 'most entrants per round',
              'boost': 'extra draw weight % for a MAT staker', 'minmat': 'least MAT stake for the boost',
              'dly': '(v3.2) blocks between Freeze (or a Draw) and the next round start'},
    'audit': {'bond': 'auditor bond (atomic)', 'efee': 'per-round entry fee (atomic, burned)', 'commitw': 'blocks to enter', 'revealw': 'blocks to reveal',
              'maxn': 'most auditors per round', 'pw': '(v3.4) least verified work credits an auditor needs to Enter (0 = no work gate)',
              'pwin': '(v3.4) blocks per work window', 'mcount': '(v3.4) miniblocks per block counted', 'maxtx': '(v3.4) most transactions per proven block'},
    'pool': {'fee': 'entry fee to Register (atomic)', 'beta': '% of every inflow burned', 'epochlen': 'epoch length in blocks', 'grace': 'blocks after an epoch before claims open',
             'S': 'stake for the full boost (atomic)', 'cap': '% of an epoch pot one member may claim', 'pfee': 'prover fee per paying proof (atomic)',
             'lockh': 'blocks a stake stays locked', 'mcount': 'miniblocks per block counted', 'M': 'epochs an inflow is spread over',
             'K': 'epochs a proof may reach back', 'pcap': '% of an epoch\'s inflows prover fees may take', 'maxtx': 'most transactions per proven block'},
    'beacon': {'ver': 'contract version', 'nent': 'published entries', 'nsub': 'subscribers'},
}

# how a player joins: (step, actor, entrypoint, what comes back, the risk); the deposit is read from the source
JOIN = {
    'attest': [('claim the miniblocks you mined', 'miner', 'Claim', 'the bond back plus reward MAT per miniblock if nobody challenges within the window',
                'a challenge that the jurors uphold costs half the bond; a tie or no vote forfeits slash % (burned)'),
               ('challenge a wrong claim', 'anyone', 'Challenge', 'your bond back plus a share of the claimant\'s bond if the jurors reject the claim',
                'if the claim is upheld the claimant takes half the challengers\' bonds'),
               ('vote as a juror', 'juror (stakes DERO)', 'Stake', 'a share of the losers\' pot when you vote with the outcome', 'slash % of the escrow if you vote against the outcome or do not reveal'),
               ('settle after the window', 'anyone', 'Finalize', 'pays out the claim', 'none (no deposit)')],
    'service': [('commit to a document hash', 'user', 'Commit', 'a share of the epoch rebate pot (rho % of the fees)', 'the fee minus the rebate'),
                ('notarize the document', 'user', 'Notarize', 'the earliest commit wins the document\'s timestamp', 'none (no deposit)'),
                ('claim the rebate after the epoch', 'user', 'ClaimRebate', 'your weight share of the epoch pot', 'a rebate not claimed before the window ends is swept')],
    'prize': [('enter a round with a hidden number', 'player', 'Enter', 'your principal back after the draw (no-loss)', 'the entry fee'),
              ('reveal your number', 'player', 'Reveal', 'the reveal bond back with the principal', 'not revealing forfeits the reveal bond'),
              ('draw the winner', 'anyone', 'Draw', 'the winner takes the round prize', 'none (no deposit)'),
              ('withdraw', 'player', 'Withdraw', 'principal (+ reveal bond, + prize if you won)', 'none')],
    'audit': [('enter an audit round', 'auditor', 'Enter', 'your bond back and a share of the bounty if your answer matches the sponsor\'s', 'the entry fee is burned; a wrong answer earns nothing'),
              ('reveal your answer', 'auditor', 'Reveal', 'counts your answer', 'an unrevealed entry earns nothing'),
              ('settle the round', 'anyone', 'Settle', 'computes every credit', 'none (no deposit)'),
              ('withdraw your credit', 'auditor', 'Withdraw', 'bond + share', 'none')],
    'pool': [('register (once)', 'miner', 'Register', 'membership: your 8-byte game tag is the first bytes of SHA3-256 of your key', 'the entry fee (beta % burned, the rest feeds the pots)'),
             ('mine with your game tag', 'miner', None, 'tagged miniblocks that a proof can credit to you', 'none (ordinary mining)'),
             ('prove blocks (anyone)', 'prover', 'ProveBlock', 'the prover fee for a proof that credits work', 'the tx fee of a proof that credits nothing'),
             ('lock a stake (optional)', 'miner', 'Lock', 'up to the boost on your work weight after one epoch; Unlock after lockh', 'none burned; locked for lockh blocks'),
             ('claim your share of each epoch', 'miner', 'Claim', 'pot x your weight / total weight, at most cap %', 'unclaimed shares roll over to later epochs')],
    'beacon': [('read the published figures', 'anyone', None, 'pool SCID, epoch summary, census (GetSC, free)', 'none'),
               ('subscribe (optional)', 'anyone', 'Subscribe', 'a subscription mark', 'none (no deposit)')],
}
MECH = {'attest': 'gt_attest.bas', 'service': 'gt_service.bas', 'prize': 'gt_prize.bas', 'audit': 'gt_audit.bas', 'pool': 'gt_pool.bas', 'beacon': 'gt_beacon.bas'}
STATUS_PILL = {0: 'open', 1: 'challenged', 2: 'finalized', 3: 'rejected', 4: 'undecided'}

# R34 WS2 (GT-B60, gametheory/contracts/README.md "M1 claim rule"): the rule a joiner, a challenger and a juror apply
CLAIM_RULE = [
    'GT-B60 rule (settled R34c): k = the NORMAL miniblocks of your key in [from, upto] (header slots 0..8 of a '
    '10-miniblock block, DERO.GetBlock miners); the final slot 9 is the integrator (the assembling node), not a '
    'miner, and does not count, so claim at most normal + final is never right: claim normal',
    'k <= normal: never challenged; on v3 (no rule stated at claim time) normal < k <= normal + final is a final-band '
    'over-claim, reported and grandfathered (never challenged); on v4 (storage m1rule) every k > normal (+ unresolved '
    'slots) is an over-claim, challenged inside the window',
    'the watcher (playbooks/gt_watch.py) checks every outside claim every <= 100 blocks; MAT has no DERO value until its '
    'coverage is measured near 1 (H9 deferred)',
]


def prize_ev_lines(params, prize, boosted=False, sizes=(2, 5), cap_less=0):
    """the per-entrant EV lines of a SPONSOR-ONLY prize round (econsim.m3_entry_ev): the round pays paid = MIN(prize, rbond,
    maxn x fee) (gt_prize v3 P1/P2 cap) to one revealed entrant drawn by weight; every entrant pays the entry fee (burned)
    and gets principal + reveal bond back. n equal entrants at the minimum principal (one boosted by MAT when boosted).
    Returns [{n, paid, ev_atomic, line}]. Pure but for importing econsim."""
    import econsim  # noqa: E402
    rb, fee, minp, maxn = (int(params.get(k) or 0) for k in ('rbond', 'fee', 'minp', 'maxn'))
    p = {'boost': int(params.get('boost') or 0)}
    paid = max(0, min(int(prize or 0), min(rb, maxn * fee) - int(cap_less or 0)))     # v3.2: MIN(rbond, maxn x fee) - 1
    out = []
    for n in [x for x in sizes if x <= max(1, maxn)] + ([maxn] if maxn and maxn not in sizes else []):
        ev = econsim.m3_entry_ev(p, minp, (n - 1) * minp, paid, boosted, fee_cost=fee)
        out.append({'n': n, 'paid': paid, 'ev_atomic': ev,
                    'line': f'{n} entrants, prize paid {paid}: EV per entrant {ev:+} atomic (share of the paid prize minus the '
                            f'{fee} entry fee; principal and reveal bond come back; tx fees not included)'})
    return out


def iv(v):
    return gx.iv(v)


def sha12(b):
    return hashlib.sha256(b).hexdigest()[:12]


def source_for(name, code, cdir=CDIR):
    """(repo-relative path, sha12) of the gametheory/contracts/**/gt_<name>*.bas file whose bytes equal the on-chain code
    (DERO.GetSC code) byte for byte, as playbooks/gtlib.code_guard compares (no strip), or (None, sha12 of the code) when
    no file does. Byte-identical archives tie: the shallowest path wins, then the name (the live top-level file before its
    r34/ archive). Pure apart from reading the files."""
    b = code.encode('utf-8', 'surrogateescape') if isinstance(code, str) else b''
    hits = sorted((len(f.relative_to(cdir).parts), str(f.relative_to(cdir))) for f in Path(cdir).rglob(f'gt_{name}*.bas')
                  if f.is_file() and b and f.read_bytes() == b)
    return ((f'gametheory/contracts/{hits[0][1]}', sha12(b)) if hits else (None, sha12(b)))


def paid_cap_less(src):
    """the constant a prize source subtracts from the v3 payout cap: Draw `LET paid = MIN(prize, MIN(LOAD("rbond"),
    LOAD("maxn") * LOAD("fee")) [- c])` gives c (0 on v3, 1 on v3.2), None if the source has no such line. Pure."""
    m = re.search(r'LET paid = MIN\(prize, MIN\(LOAD\("rbond"\), LOAD\("maxn"\) \* LOAD\("fee"\)\)(?: - (\d+))?\)\s*$', src, re.M)
    return None if not m else int(m.group(1) or 0)


def funcs(src):
    """{public entrypoint: [source lines]} of a DVM-BASIC source. Pure."""
    out, cur = {}, None
    for l in src.splitlines():
        m = re.match(r'^Function (\w+)\(', l)
        if m:
            cur = m.group(1) if m.group(1)[0].isupper() else None
            if cur:
                out[cur] = []
            continue
        if l.startswith('End Function'):
            cur = None
        elif cur:
            out[cur].append(l.strip())
    return out


def deposit(lines, params):
    """(rule text, evaluated amount or None) of the first `IF DEROVALUE() != X` / `< X` guard of an entrypoint: local LET
    variables are substituted, LOAD("x") and LOAD(p + "x") become the stored parameter x; an expression that still names
    an argument (k) stays symbolic with the numbers filled in. Pure."""
    lets = {}
    for l in lines:
        m = re.match(r'\d+ LET (\w+) = (.+)$', l)
        if m and m.group(1) not in lets and not m.group(2).lstrip().startswith('"'):     # string keys (p, q) stay
            lets[m.group(1)] = m.group(2)
    for l in lines:
        m = re.search(r'IF DEROVALUE\(\) (!=|<|==) (.+?) THEN GOTO', l)
        if not m:
            continue
        op, expr = m.group(1), m.group(2)
        expr, _, extra = expr.partition(' || ')
        xm = re.fullmatch(r'DEROVALUE\(\) > LOAD\("(\w+)"\)', extra.strip()) if extra else None
        cap_txt = f', at most {params.get(xm.group(1), xm.group(1))}' if xm else ''
        if op == '!=' and expr.strip() == '0':
            continue
        if op == '==' and expr.strip() == '0':
            return 'any amount above 0', None
        for _ in range(3):
            expr = re.sub(r'\b([a-z]\w*)\b(?!\s*\()', lambda x: '(' + lets[x.group(1)] + ')' if x.group(1) in lets else x.group(0), expr)
        e = re.sub(r'LOAD\((?:p \+ )?"(\w+)"\)', lambda x: str(params.get(x.group(1), x.group(1))), expr)
        val = None
        if re.fullmatch(r'[\d\s+*()]+', e):
            val = eval(e, {'__builtins__': {}})                       # digits, + and * only
        txt = e.replace('*', '×').replace('(', '').replace(')', '')
        if txt.strip() == 'cb':
            txt = "the claim's challenge bond cb (= its claim bond)"
        return ('exactly ' if op == '!=' else 'at least ') + txt + cap_txt, val
    return 'no deposit', 0


def str_param(v):
    """a stored string parameter as a reader sees it: derod returns a string value hex-encoded (v4 attest m1rule), so
    printable UTF-8 text is decoded (at most 160 characters); anything else stays its first 16 characters. Pure."""
    v = str(v)
    try:
        t = bytes.fromhex(v).decode('utf-8')
    except ValueError:
        return v[:16]
    return t[:160] if t and t.isprintable() else v[:16]


def chain_params(name, sv):
    keys = MEANING.get(name, {})
    return {k: {'value': iv(sv[k]) if iv(sv[k]) is not None else str_param(sv[k]), 'meaning': keys[k]} for k in keys if k in sv}


def who(v, ours, own, labels):
    if v in ours:
        return ours[v], 'ours'
    if v in own:
        return 'owner', 'ours'
    return labels.get(gx.kid(v), 'unlabelled'), 'external'


def entries(name, sv, ours, own, labels):
    rows = []
    if name == 'attest':
        win = iv(sv.get('window')) or 0
        for i in range(iv(sv.get('nc')) or 0):
            p = f'c{i}'
            v = str(sv.get(p + 'm', ''))
            if not gx.KEY_RX.fullmatch(v):
                continue
            lab, side = who(v, ours, own, labels)
            s = iv(sv.get(p + 's'))
            h = iv(sv.get(p + 'h'))
            rows.append({'id': p, 'player': lab, 'side': side, 'k': iv(sv.get(p + 'k')), 'bond': iv(sv.get(p + 'b')),
                         'from_h': iv(sv.get(p + 'f')), 'upto_h': iv(sv.get(p + 'u')), 'height': h, 'window_end': (h or 0) + win,
                         'challengers': iv(sv.get(p + 'nx')) or 0, 'status': STATUS_PILL.get(s, str(s)),
                         'minted': (iv(sv.get(p + 'k')) or 0) * (iv(sv.get('reward')) or 0) if s == 2 else 0, '_key': v})
    elif name == 'prize':
        for k in sorted(sv, key=lambda x: [int(n) for n in re.findall(r'\d+', x)]):
            m = re.fullmatch(r'p(\d+)_(\d+)', k)
            if not m or not gx.KEY_RX.fullmatch(str(sv[k])):
                continue
            r, j = m.groups()
            lab, side = who(str(sv[k]), ours, own, labels)
            q = f'{r}_{j}'
            rows.append({'id': f'round {r} entry {j}', 'player': lab, 'side': side, 'amount': iv(sv.get('a' + q)), 'weight': iv(sv.get('t' + q)),
                         'revealed': iv(sv.get('v' + q)) == 1, 'withdrawn': iv(sv.get('x' + q)) == 1,
                         'winner': iv(sv.get('win' + r)) == int(j) and f'drawn{r}' in sv, 'round_prize': iv(sv.get('prize' + r)), 'height': None})
    elif name == 'audit':
        for k in sorted(sv, key=lambda x: [int(n) for n in re.findall(r'\d+', x)]):
            m = re.fullmatch(r'a(\d+)_(\d+)_who', k)
            if not m or not gx.KEY_RX.fullmatch(str(sv[k])):
                continue
            r, j = m.groups()
            lab, side = who(str(sv[k]), ours, own, labels)
            q = f'a{r}_{j}_'
            rows.append({'id': f'round {r} entry {j}', 'player': lab, 'side': side, 'credit': iv(sv.get(q + 'cr')), 'revealed': iv(sv.get(q + 'v')) == 1,
                         'withdrawn': iv(sv.get(q + 'x')) == 1, 'bounty': iv(sv.get(f'a{r}_bounty')), 'range': [iv(sv.get(f'a{r}_from')), iv(sv.get(f'a{r}_upto'))],
                         'height': iv(sv.get(f'a{r}_start'))})
    elif name == 'service':
        for k in sorted(sv):
            if not k.startswith('by') or not gx.KEY_RX.fullmatch(str(sv[k])):
                continue
            lab, side = who(str(sv[k]), ours, own, labels)
            rows.append({'id': f'doc {k[2:10]}', 'player': lab, 'side': side, 'height': iv(sv.get('d' + k[2:]))})
        rows.sort(key=lambda r: r['height'] or 0)
    elif name == 'pool':
        for k in sorted(sv):
            if not k.startswith('tag_') or not gx.KEY_RX.fullmatch(str(sv[k])):
                continue
            t = k[4:]
            lab, side = who(str(sv[k]), ours, own, labels)
            rows.append({'id': f'member {lab}', 'player': lab, 'side': side, 'stake': iv(sv.get('s_' + t)) or 0,
                         'credits': sum(iv(v) or 0 for kk, v in sv.items() if re.fullmatch(r'w\d+_' + re.escape(t), kk)),
                         'claimed': sum(iv(v) or 0 for kk, v in sv.items() if re.fullmatch(r'c\d+_' + re.escape(t), kk)),
                         'height': iv(sv.get('since_' + t)) or None, 'unlock_h': iv(sv.get('ul_' + t))})     # ul_: v4 only
    elif name == 'beacon':
        for k in sorted(sv):
            m = re.fullmatch(r'h_(\w+)', k)
            if m:
                e = m.group(1)
                rr = sv.get('r_' + e, '')
                try:
                    rr = bytes.fromhex(str(rr)).decode()[:24]
                except ValueError:
                    rr = ''
                lab, side = who(str(sv.get('owner')), ours, own, labels)
                rows.append({'id': f'entry {e}', 'player': lab, 'side': side, 'height': iv(sv[k]), 'range': rr})
    return rows


def totals(name, sv, rows, balance):
    t = {'dero_held': balance, 'burned': iv(sv.get('burned')), 'treasury': iv(sv.get('treasury')), 'minted': iv(sv.get('minted')),
         'count_ours': sum(1 for r in rows if r['side'] == 'ours'), 'count_external': sum(1 for r in rows if r['side'] == 'external')}
    if name == 'attest':
        t['mat_ours'] = sum(r['minted'] for r in rows if r['side'] == 'ours')
        t['mat_external'] = sum(r['minted'] for r in rows if r['side'] == 'external')
        t['unit'] = 'claims'
    else:
        t['unit'] = {'prize': 'entries', 'audit': 'entries', 'service': 'documents', 'pool': 'members', 'beacon': 'published entries'}.get(name, 'entries')
    if name == 'prize':
        t['rounds'] = sum(1 for k in sv if re.fullmatch(r'n\d+', k))
    if name == 'audit':
        t['rounds'] = iv(sv.get('na'))
    if name == 'pool':
        t['epochs_with_proofs'] = sum(1 for k in sv if re.fullmatch(r'TW\d+', k))
        if 'stk' in sv or 'lkb' in sv:      # R34e: the v4 lock counters (supply_lock records mode checks stk == sum s)
            t['stk'], t['lkb'] = iv(sv.get('stk')), iv(sv.get('lkb'))
    return t


def build(a, prev):
    info = gx.rpc(a.rpc, 'DERO.GetInfo')
    h = int(info['height'])
    dirs = gx.record_dirs(a.gt_home)
    inv, run_scids = gx.inventory(a.gt_home, dirs)
    ext = json.loads(EXT.read_text()) if EXT.exists() else {}
    labels = {k: v for k, v in (ext.get('labels') or {}).items()}
    tags = gx.our_tags(dirs, a.gt_home)
    cap = int(re.search(r'MAX_STORAGE_GAS_ATOMIC_UNITS = (\d+)', (ROOT / 'config/config.go').read_text()).group(1))
    mech = {m.get('contract'): m for m in json.loads((ROOT / 'gametheory/mechanisms.json').read_text())['mechanisms'] if m.get('contract')}
    # install facts we recorded: cycle record install calls (fee, who) and run events (kind installed)
    inst = {}
    for f in gx.records(dirs, 'gt_cycle_mainnet_2*.json'):
        for c in json.loads(f.read_text()).get('calls', []):
            if c.get('entry') == 'install':
                inst[c.get('txid_prefix', '')[:12]] = {'fee': c.get('fee'), 'who': c.get('who')}
    for f in Path(a.gt_home).glob('runs/*/events.jsonl'):
        if f.parent.name not in LIVE_RUNS + RETIRED_RUNS:
            continue
        for l in f.read_text().splitlines():
            try:
                e = json.loads(l)
            except ValueError:
                continue
            if e.get('kind') == 'installed' and e.get('network') == 'mainnet' and not e.get('dry_run'):
                inst.setdefault(str(e.get('scid_prefix', ''))[:12], {'fee': e.get('fee'), 'who': None})
    sel = [c for c in inv if c['run'] in LIVE_RUNS] + [c for c in inv if c['run'] in RETIRED_RUNS and c['name'] == 'pool']
    raw = []
    for c in sel:
        r = gx.rpc(a.rpc, 'DERO.GetSC', {'scid': c['scid'], 'code': True, 'variables': True})
        raw.append((c, r.get('stringkeys') or {}, int(r.get('balance', 0)), r.get('code') or ''))
    ours = {}
    for c, sv, _, _ in raw:
        if c['name'] == 'pool':
            for w, t in tags.items():
                v = str(sv.get(f'tag_{t}', ''))
                if gx.KEY_RX.fullmatch(v):
                    ours[v] = w
    calls = {}
    for f in gx.records(dirs, 'gt_cycle_mainnet_2*.json') + gx.records(dirs, 'gt_pool_mainnet_2*.json') + gx.records(dirs, 'gt_pool_close_mainnet_2*.json'):
        r = json.loads(f.read_text())
        sc = run_scids.get(r.get('run')) or {}
        for x in (r.get('calls') or []) + (r.get('proofs') or []):
            s = sc.get(x.get('sc'))
            if s and x.get('bh'):
                calls.setdefault(s, []).append({'height': x['bh'], 'action': x.get('entry'), 'player': x.get('who'), 'side': 'ours'})
    old = {(x['scid'], x['id'], x['from_h'], x['upto_h']): x for x in (prev or {}).get('chain_checks', [])}
    checks = []
    out = []
    for c, sv, bal, code in raw:
        n = c['name']
        cb = len(code.encode('utf-8', 'surrogateescape'))
        srel, csha = source_for(n, code)      # the file that run actually installed (on-chain code == file bytes)
        own = {str(sv.get('owner'))} if gx.KEY_RX.fullmatch(str(sv.get('owner', ''))) else set()
        rows = entries(n, sv, ours, own, labels)
        if n == 'attest':
            for rr in rows:
                key = (c['scid'][:12], rr['id'], rr['from_h'], rr['upto_h'])
                if key in old and 'unknown' in old[key]:      # R34 WS2: a check without unresolved slots is rescanned
                    cc = {k: old[key].get(k, 0) for k in ('normal', 'final', 'unknown', 'blocks')}
                else:
                    cc = gx.chain_counts(lambda hh: gx.rpc(a.rpc, 'DERO.GetBlock', {'height': hh})['block_header'].get('miners') or [],
                                         rr['_key'], rr['from_h'], rr['upto_h'])
                rr['chain'] = dict(cc, verdict=gx.verdict(rr['k'], cc), b60=gx.b60_rule(rr['k'], cc, iv(sv.get('ver')))['decision'])
                checks.append(dict(scid=c['scid'][:12], id=rr['id'], from_h=rr['from_h'], upto_h=rr['upto_h'], **cc))
        for rr in rows:
            rr.pop('_key', None)
        params = {k: iv(v) for k, v in sv.items() if iv(v) is not None and k in MEANING.get(n, {})}
        if srel is None:      # no repo file is the installed code: the card cannot quote the code it runs (check() refuses)
            src = ''
        else:
            src = (ROOT / srel).read_text()
        fs = funcs(src)
        join = []
        for st, actor, ep, back, risk in JOIN.get(n, []):
            if ep is not None and ep not in fs and srel is not None:
                raise RuntimeError(f'{srel}: entrypoint {ep} not in the source')
            rule, val = deposit(fs.get(ep, []), params) if ep else ('no call', 0)
            join.append({'step': st, 'actor': actor, 'entrypoint': ep, 'send_rule': rule, 'send_atomic': val, 'back': back, 'risk': risk})
        t = totals(n, sv, rows, bal)
        ins = inst.get(c['scid'][:12], {})
        try:
            tx = gx.rpc(a.rpc, 'DERO.GetTransaction', {'txs_hashes': [c['scid']]})['txs'][0]
            ih = int(tx.get('block_height', 0)) or None
        except (OSError, RuntimeError, KeyError, IndexError, ValueError):
            ih = None
        its = None
        if ih:
            try:
                its = int(gx.rpc(a.rpc, 'DERO.GetBlock', {'height': ih})['block_header']['timestamp']) // 1000
            except (OSError, RuntimeError, KeyError, ValueError):
                its = None
        m = mech.get(MECH[n], {})
        acts = [dict(x) for x in calls.get(c['scid'], [])]
        for rr in rows:
            if rr.get('height'):
                acts.append({'height': rr['height'], 'action': {'attest': 'Claim', 'service': 'Commit (doc)', 'pool': 'Lock', 'beacon': 'Publish',
                                                                 'audit': 'Post (round start)', 'prize': 'Enter'}.get(n, n), 'player': rr['player'], 'side': rr['side']})
        seen, tl = set(), []
        for x in sorted(acts, key=lambda x: x['height']):
            k = (x['height'], x['action'], x['player'])
            if k not in seen:
                seen.add(k)
                tl.append(x)
        out.append({'contract': n, 'generation': gx.generation(c['run']), 'status': 'live' if c['run'] in LIVE_RUNS else 'retired',
                    'mechanism': {'id': m.get('id'), 'name': m.get('name')}, 'scid': c['scid'][:12],
                    'installed_by': ours.get(str(sv.get('owner')), 'unknown'), 'install': {'height': ih, 'time_utc': time.strftime('%Y-%m-%d %H:%M', time.gmtime(its)) if its else None,
                                                                                        'fee': ins.get('fee'), 'tx_prefix': c['scid'][:12]},
                    'code_bytes': cb, 'storage_cap': cap, 'storage_pct_lower_bound': round(100 * cb / cap, 1),
                    'frozen': iv(sv.get('frozen')) == 1 if 'frozen' in sv else None, 'installed': cb > 0, 'keys': len(sv), 'version': iv(sv.get('ver')),
                    'params': chain_params(n, sv), 'join': join, 'totals': t, 'entries': rows, 'timeline': tl,
                    'claim_rule': CLAIM_RULE if n == 'attest' else None,
                    'sponsor_prize_ev': (prize_ev_lines(params, iv(sv.get('prize' + str(iv(sv.get('rd')) or 0))) or 0,
                                                        cap_less=paid_cap_less(src))
                                         if n == 'prize' and c['run'] in LIVE_RUNS and paid_cap_less(src) is not None else None),
                    'run': c['run'], 'source': srel, 'code_sha12': csha,
                    'source_check': ('on-chain code == file bytes (DERO.GetSC code, gtlib.code_guard rule)' if srel
                                     else 'no repo file equals the on-chain code')})
    return {'measured_at': time.strftime('%Y-%m-%dT%H:%M:%S%z'), 'network': 'mainnet', 'height': h,
            'sources': {'storage': 'DERO.GetSC (code + variables), DERO.GetTransaction / GetBlock of the install tx, DERO.GetBlock (claim ranges, once)',
                        'labels': 'harness/runtime/gt_external_mainnet.json', 'sources': 'gametheory/contracts/*.bas, gametheory/mechanisms.json, config/config.go',
                        'install_fees': 'our run records and run events'},
            'contracts': out, 'chain_checks': checks}


def check(rec):
    bad = []
    if not rec.get('contracts'):
        bad.append('no contract')
    blob = json.dumps(rec)
    if privkit.HEX_KEY_RX.search(blob) or privkit.ADDR_RX.search(blob) or '/Users/' in blob:
        bad.append('a full id or key, an address or a local path in the record')
    seen = set()
    for c in rec.get('contracts', []):
        sid = (c['contract'], str(c.get('generation', '')).split(' ')[0])
        if sid in seen:
            bad.append(f'{c["contract"]} {c.get("generation")}: two cards with the same id (generation label)')
        seen.add(sid)
        if 'code_sha12' in c:      # R34e records on: the card names the file the run installed, re-verified here
            src = c.get('source')
            f = ROOT / src if isinstance(src, str) and src.startswith('gametheory/contracts/') and src.endswith('.bas') else None
            if f is None or not f.is_file():
                bad.append(f'{c["contract"]} {c.get("generation")}: no repo source equals the on-chain code')
            elif sha12(f.read_bytes()) != c['code_sha12']:
                bad.append(f'{c["contract"]} {c.get("generation")}: {src} is not the installed code (sha12 differs)')
            elif not re.fullmatch(rf'gt_{re.escape(c["contract"])}[\w]*\.bas', f.name):
                bad.append(f'{c["contract"]} {c.get("generation")}: {src} is another contract\'s file')
        if c['contract'] == 'attest' and c['totals'].get('minted') != c['totals'].get('mat_ours', 0) + c['totals'].get('mat_external', 0):
            bad.append(f'{c["contract"]} {c["generation"]}: minted != ours + external')
        if any(r['side'] not in ('ours', 'external') for r in c['entries']):
            bad.append('an entry without a side')
        if not c['join']:
            bad.append(f'{c["contract"]}: no join steps')
        if 'claim_rule' in c and c['contract'] == 'attest' and c.get('status') == 'live' and not c['claim_rule']:   # R34 WS2 records on
            bad.append('attest: the join card has no GT-B60 claim rule')
    return bad


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--rpc', default='http://127.0.0.1:10102/json_rpc')
    ap.add_argument('--gt-home', default=os.environ.get('GT_HOME', str(Path.home() / 'derohe-persist' / 'gt-sim')))
    ap.add_argument('--out', default=str(OUT))
    ap.add_argument('--check', action='store_true')
    a = ap.parse_args(argv)
    out = Path(a.out)
    prev = json.loads(out.read_text()) if out.exists() else None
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
    print(f"written {out.name}: height {rec['height']}, " + ', '.join(f"{c['contract']} {c['generation']} ({c['status']}, {len(c['entries'])} {c['totals']['unit']})" for c in rec['contracts']))
    return 0


if __name__ == '__main__':
    sys.exit(main())
