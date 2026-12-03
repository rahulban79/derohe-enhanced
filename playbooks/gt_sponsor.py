#!/usr/bin/env python3
"""gt_sponsor.py — real value to OUTSIDE miners only through channels with a delivery guarantee (R34 WS2; the user
2026-11-20, concern 1). Labelled SPONSOR, never organic (NO-GO N3); every amount comes from one declared budget
(harness/gametheory/sizing.py r8_plan: fee reserve first, then the declared split, bounties, locks).

  part 1 TIPS     a tip schedule published on gt_beacon: n calls Publish("tip", v, from, upto), one per block, each sent
                  with fees = its storage fee + T. The consensus split pays a tx's whole fee to the miniblocks of the
                  block it is valid in (blockchain/transaction_execute.go:127-145; an SC call's fee is fully counted,
                  :436), so the tip reaches whoever mines that block: delivery is guaranteed by consensus, no contract
                  holds it. T / R <= 0.1 per block (R = the block reward, 30,750 atomic), spread over n blocks
                  (econsim n4b_variance: the spread cuts each miner's income variance by n). The Publish value states the
                  schedule and the previous tip txid prefixes, so anyone can re-derive every tip from the chain;
                  miner_value.py measures its OMV split by miniblock keys.
  part 2 ESCROW   pre-funding published BEFORE outsiders act: pool Fund(e) for e .. e+epochs-1 (<= the pool's K
                  epochs ahead; beta % burned, the rest spread to members by verified work) and one SPONSOR-ONLY prize
                  round Fund on the v3 gt_prize (principal + reveal bond back to every entrant; the paid prize is capped
                  MIN(prize, rbond, maxn x fee)). The money sits in the contracts first: N5-safe (no promise, no later
                  entrant pays an earlier one). Precondition: the prize's stored "mat" is the v3 gt_attest SCID (the
                  MAT boost the join card states).
  preflight       (D-GT-5, required before any mainnet run) the plan's checks plus the DVM execution of the same
                  Publish / Fund calls on the current contract sources (go test ./dvm -run TestR34SponsorPreflight):
                  harness/runtime/gt_sponsor_preflight_sim.json, keyed by the plan's sha256 prefix.

  budget          (R34 GT-B69) the ONE declared budget the mainnet run spends: harness/runtime/gt_sponsor_budget_r34.json,
                  a plan (the fields below) plus "status" and "declared" {by, at, words}. It is committed as a TEMPLATE
                  (status "template", every amount null); the main session fills it from the user's declaration
                  (status "declared", declared.by "user", declared.at, the user's words). plan / preflight / dryrun /
                  run read it by default (--plan overrides for plan and preflight only); run refuses anything but a
                  declared budget, and refuses a preflight of another text (plan_sha)
  dryrun          (R34 GT-B69) read-only on mainnet: GetInfo, the last block header (R) and GetSC of the live beacon,
                  pool, prize and attest (the run states name them): checks the plan against the LIVE parameters
                  (epochlen, K, the escrow epochs at the live height, T / R with the live R, the prize's mat = the
                  attest SCID, the beacon owner = the first wallet's pool-tag key, the sponsor wallet's balance in the
                  committed gt_status record against budget + fee reserve) and writes
                  harness/runtime/gt_sponsor_dryrun_mainnet.json (12-hex prefixes only); sends nothing

  python3 -I playbooks/gt_sponsor.py plan [--plan PLAN.json | --budget FILE]
  python3 -I playbooks/gt_sponsor.py preflight [--plan PLAN.json | --budget FILE] [--out FILE]
  python3 -I playbooks/gt_sponsor.py dryrun --network mainnet [--budget FILE] [--out FILE]
  python3 -I playbooks/gt_sponsor.py dryrun --network mainnet --second-rpc http://127.0.0.1:20102/json_rpc --out SCRATCH
                  R34 GT-B90: the live reads on node 1 (--rpc) and node 2 (--second-rpc) at ONE pinned topoheight
                  (pool_audit.shared_read_at: min(tips) - 8, refused below the max of both node floors or when the
                  nodes name different blocks there); the record states both nodes' read point and the differing
                  field names (TWO_NODE_FIELDS); any difference refuses the dry run (exit 3)
  python3 -I playbooks/gt_sponsor.py run --network mainnet [--budget FILE] --wallets m1,m2 --mainnet-confirm
  python3 -I playbooks/gt_sponsor.py --check [--out FILE]                  the preflight record check (KIT / pipeline)
  python3 -I playbooks/gt_sponsor.py --check-budget [--budget FILE]        the budget file: a template or a valid declaration
PLAN.json = the R8 plan (budget_atomic, planned_calls, split {tips, pool_fund, prize_fund}, audit, locks_atomic) plus
  "sponsor": {"tip_T": T, "tip_blocks": n, "pool_epochs": m}; split.tips must equal n x T.
exit 0 ok · 3 a check failed / the plan is refused · 5 a user action is required (mainnet without --mainnet-confirm) ·
1 error.
"""
import argparse, hashlib, json, os, re, subprocess, sys, tempfile, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / 'harness' / 'gametheory'))
import sizing  # noqa: E402

ROOT = HERE.parent
RT = ROOT / 'harness' / 'runtime'
PREFLIGHT = RT / 'gt_sponsor_preflight_sim.json'
BLOCK_REWARD = 30750                   # atomic per block at the R34 heights (DERO.GetBlock header reward)
TIP_RATIO_MAX = 0.10
POOL_EPOCHLEN, POOL_K = 400, 8         # gt_pool.bas Initialize (epochlen, K)
KEY_MAX, VALUE_MAX = 32, 512           # gt_beacon.bas Publish limits
PREV_KEEP = 24                         # previous tip txid prefixes carried in a Publish value (8 hex each)
LIVE = {'beacon': 'r34-pool-mainnet-1', 'pool': 'r34-pool-mainnet-1', 'prize': 'r34-mainnet-v3', 'attest': 'r34-mainnet-v3'}
BUDGET = RT / 'gt_sponsor_budget_r34.json'                        # R34 GT-B69: the declared budget (a template until filled)
DRYRUN = RT / 'gt_sponsor_dryrun_mainnet.json'
PLAN_FIELDS = ('budget_atomic', 'planned_calls', 'split', 'audit', 'locks_atomic', 'sponsor')
PRUNED = 7498540


# ───────────────────────────── pure ─────────────────────────────
def plan_sha(text):
    return hashlib.sha256(text.encode()).hexdigest()[:12]


def tip_ok(T, R=BLOCK_REWARD):
    """T / R <= 0.1 per block (one tip per block). Pure."""
    return T > 0 and T / R <= TIP_RATIO_MAX


def tip_value(i, n, T, start, prev):
    """the Publish value of tip i of n: the schedule and the previous tip txid prefixes (newest last, oldest dropped
    until it fits 512 bytes). Pure."""
    keep = list(prev)[-PREV_KEEP:]
    while True:
        v = (f'sponsor tip {i}/{n}: fee T={T} atomic in this call, one call per block from {start}; paid by the consensus '
             f'split to the miners of the block; label sponsor (not organic); prev={",".join(keep) or "-"}')
        if len(v.encode()) <= VALUE_MAX or not keep:
            return v
        keep = keep[1:]


def tip_schedule(T, n, start):
    """[{i, k, target_h, from}] one tip per block from start (target heights distinct). Pure."""
    return [{'i': i + 1, 'k': 'tip', 'target_h': start + i, 'from': start} for i in range(n)]


def escrow_schedule(height, pool_total, epochs, prize_total, epochlen=POOL_EPOCHLEN, K=POOL_K):
    """pool Fund(e) for e = cur .. cur + epochs - 1 (each <= cur + K, gt_pool Fund line 25), equal parts (the remainder to
    the first), and the one prize Fund. Pure."""
    cur = height // epochlen
    epochs = max(0, int(epochs))
    if epochs > K + 1:
        raise ValueError(f'pool Fund reaches at most K = {K} epochs ahead')
    part = pool_total // epochs if epochs else 0
    pool = [{'e': cur + j, 'amount': part + (pool_total - part * epochs if j == 0 else 0)} for j in range(epochs)]
    return {'pool': pool, 'prize': int(prize_total), 'cur_epoch': cur}


def escrow_value(esc, height):
    """the beacon 'escrow' entry: what is pre-funded, published before outsiders act (no return promised). Pure."""
    p = ' '.join(f'e{x["e"]}:{x["amount"]}' for x in esc['pool'])
    return (f'sponsor escrow at {height}: pool Fund {p} (beta 20 % burned, rest to members by verified work); sponsor-only '
            f'prize round {esc["prize"]} atomic (capped per round, principal back); label sponsor (not organic)')[:VALUE_MAX]


def mat_ok(prize_sv, attest_scid):
    """the prize's stored "mat" is the attest SCID (GetSC renders the 32 raw bytes as 64 hex). Pure."""
    v = str((prize_sv or {}).get('mat', '')).lower()
    return bool(re.fullmatch(r'[0-9a-f]{64}', v)) and v == str(attest_scid).lower()


def run_calls(plan):
    """the number of calls cmd_run sends for this plan: 1 escrow Publish + pool_epochs pool Fund + 1 prize Fund (if
    split.prize_fund > 0) + tip_blocks tip Publish (verifier fix B2: the fee reserve must cover THESE calls). Pure."""
    sp = plan.get('sponsor') or {}
    return 1 + int(sp.get('pool_epochs') or 0) + (1 if int((plan.get('split') or {}).get('prize_fund') or 0) > 0 else 0) + int(sp.get('tip_blocks') or 0)


def checks(plan, r8, start=7930000):
    """the preflight checks of a plan (pure): R8 ok; split.tips == n x T; T / R <= 0.1; one tip per block (distinct
    heights); every key and value fits gt_beacon; the escrow fits K and the split; the sponsor label."""
    sp = plan.get('sponsor') or {}
    T, n, m = int(sp.get('tip_T') or 0), int(sp.get('tip_blocks') or 0), int(sp.get('pool_epochs') or 0)
    sch = tip_schedule(T, n, start)
    vals = [tip_value(x['i'], n, T, start, ['ab' * 4] * (x['i'] - 1)) for x in sch]
    split = plan.get('split') or {}
    try:
        esc = escrow_schedule(start, int(split.get('pool_fund') or 0), m, int(split.get('prize_fund') or 0))
        esc_ok = sum(x['amount'] for x in esc['pool']) == int(split.get('pool_fund') or 0)
    except ValueError:
        esc, esc_ok = None, False
    try:
        pc = int(plan.get('planned_calls'))
    except (TypeError, ValueError):
        pc = -1
    c = {'r8_ok': bool(r8.get('ok')), 'tips_equal_split': n * T == int(split.get('tips') or -1),
         'calls_cover_run': pc >= run_calls(plan) + sizing.AUDIT_CALLS_SPONSOR * int((plan.get('audit') or {}).get('rounds', 0) or 0),
         'tip_ratio_ok': tip_ok(T), 'tip_ratio': round(T / BLOCK_REWARD, 4) if T else None,
         'one_tip_per_block': len({x['target_h'] for x in sch}) == n and n > 0,
         'values_fit': all(len(v.encode()) <= VALUE_MAX for v in vals) and len('tip') <= KEY_MAX and len('escrow') <= KEY_MAX,
         'escrow_fits': esc_ok and m <= POOL_K + 1, 'sponsor_label': all('label sponsor' in v for v in vals)}
    return c, sch, vals, esc


def preflight_check(rec):
    bad = []
    blob = json.dumps(rec)
    if re.search(r'(?<![0-9a-f])(?:[0-9a-f]{64}|[0-9a-f]{66})(?![0-9a-f])', blob) or re.search(r'\bde[rt]o1[0-9a-z]{50,}', blob) or '/Users/' in blob:
        bad.append('a full id or key, an address or a local path in the record')
    c = rec.get('checks') or {}
    if not c or not all(v for k, v in c.items() if k != 'tip_ratio'):
        bad.append('a preflight check failed: ' + ','.join(k for k, v in c.items() if k != 'tip_ratio' and not v))
    if (c.get('tip_ratio') or 1) > TIP_RATIO_MAX:
        bad.append('T / R above 0.1')
    if not rec.get('dvm', {}).get('ok'):
        bad.append('the DVM execution did not pass')
    if rec.get('ok') is not True:
        bad.append('ok is not true')
    return bad


def budget_problems(b):
    """R34 GT-B69: [why] a budget document is not a usable declaration; a template is reported as such. Pure."""
    if not isinstance(b, dict):
        return ['not a JSON object']
    if b.get('status') == 'template':
        return ['a template: the main session fills it from the user\'s declaration (status "declared")']
    bad = []
    if b.get('status') != 'declared':
        bad.append(f'status {b.get("status")!r} is not "declared"')
    d = b.get('declared') or {}
    if d.get('by') != 'user' or not d.get('at') or not d.get('words'):
        bad.append('declared.by must be "user" with declared.at and the user\'s words (a budget is the user\'s decision)')
    for k in PLAN_FIELDS:
        if b.get(k) is None:
            bad.append(f'{k} is not set')
    sp, split = b.get('sponsor') or {}, b.get('split') or {}
    if any(not isinstance(sp.get(k), int) or sp.get(k) < 0 for k in ('tip_T', 'tip_blocks', 'pool_epochs')):
        bad.append('sponsor.tip_T / tip_blocks / pool_epochs must be integers >= 0')
    if any(not isinstance(split.get(k), int) or split.get(k) < 0 for k in ('tips', 'pool_fund', 'prize_fund')):
        bad.append('split.tips / pool_fund / prize_fund must be integers >= 0')
    if isinstance(b.get('budget_atomic'), int) and all(isinstance(split.get(k), int) for k in ('tips', 'pool_fund', 'prize_fund')) \
            and sum(split[k] for k in ('tips', 'pool_fund', 'prize_fund')) > b['budget_atomic']:
        bad.append('the split exceeds budget_atomic')
    return bad


def plan_path(a):
    """the plan the command reads: --plan, else the declared budget file. Pure."""
    return Path(a.plan) if getattr(a, 'plan', None) else Path(getattr(a, 'budget', None) or BUDGET)


def dryrun_checks(plan, r8, live):
    """R34 GT-B69: the plan against the LIVE mainnet parameters (pure). live = {height, R, pool: sv, prize: sv, attest_scid,
    beacon: sv, owner_key (the first wallet's pool-tag key), wallet_balance, balance_height}."""
    sp, split = plan.get('sponsor') or {}, plan.get('split') or {}
    pool = live.get('pool') or {}
    L, K = int(pool.get('epochlen') or 0), int(pool.get('K') or 0)
    c = {'height_ok': int(live['height']) >= max(PRUNED, int(live.get('floor') or 0)),   # R34 GT-B88: the node's own floor
         'pool_epochlen_ok': L == POOL_EPOCHLEN, 'pool_K_ok': K == POOL_K,
         'tip_ratio_live_ok': tip_ok(int(sp.get('tip_T') or 0), int(live.get('R') or BLOCK_REWARD)),
         'block_reward_matches': int(live.get('R') or 0) == BLOCK_REWARD,
         'mat_is_attest': mat_ok(live.get('prize'), live.get('attest_scid')),
         'beacon_owner_is_sponsor': bool(live.get('owner_key')) and str((live.get('beacon') or {}).get('owner', '')).lower() == str(live.get('owner_key')).lower(),
         'r8_ok': bool(r8.get('ok'))}
    try:
        esc = escrow_schedule(int(live['height']), int(split.get('pool_fund') or 0), int(sp.get('pool_epochs') or 0),
                              int(split.get('prize_fund') or 0), L or POOL_EPOCHLEN, K)   # the LIVE K (Fund line 25)
        c['escrow_fits_live_K'] = True
    except ValueError:
        esc, c['escrow_fits_live_K'] = None, False
    need = int(plan.get('budget_atomic') or 0)
    c['sponsor_funds_ok'] = live.get('wallet_balance') is not None and int(live['wallet_balance']) >= need
    return c, esc


def _rpc(url, method, params=None):
    import urllib.request
    body = {'jsonrpc': '2.0', 'id': 1, 'method': method}
    if params:                                            # derod refuses params on a method that takes none (-32602)
        body['params'] = params
    req = urllib.request.Request(url, json.dumps(body).encode(),
                                 {'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=30) as r:
        d = json.loads(r.read())
    if 'error' in d:
        raise RuntimeError(f'{method}: {d["error"]}')
    return d['result']


def live_params(a, home, url=None, read_at=None, call=None):
    """read-only mainnet reads for dryrun: GetInfo, GetLastBlockHeader, GetSC x 4 (variables only). R34 GT-B88: the
    height is checked against the node's own floor (max(PRUNED, its GetInfo prunedheight)). R34 GT-B90: read_at
    ({'topoheight', 'height'}, pool_audit.shared_read_at) pins every chain read to that point: the header there gives R
    and GetSC reads at that topoheight. call(url, method, params) replaces the RPC (KAT)."""
    url = url or a.rpc
    rpc = call or _rpc
    info = rpc(url, 'DERO.GetInfo', None)
    floor = max(PRUNED, int(info.get('prunedheight') or 0))
    h = int(read_at['height']) if read_at else int(info['height'])
    if h < floor:
        raise RuntimeError(f'node height {h} below the node floor {floor}')
    if read_at:
        R = int(rpc(url, 'DERO.GetBlockHeaderByTopoHeight', {'topoheight': int(read_at['topoheight'])})['block_header']['reward'])
    else:
        R = int(rpc(url, 'DERO.GetLastBlockHeader', None)['block_header']['reward'])
    pin = {'topoheight': int(read_at['topoheight'])} if read_at else {}
    scids = {k: json.loads((home / 'runs' / rid / 'state.json').read_text())['scids'][k] for k, rid in LIVE.items()}
    sv = {k: (rpc(url, 'DERO.GetSC', {'scid': scids[k], 'code': False, 'variables': True, **pin}).get('stringkeys') or {})
          for k in ('beacon', 'pool', 'prize')}
    import gtlib  # noqa: E402
    tags = {}
    recs = [json.loads(f.read_text()) for f in sorted(RT.glob('gt_pool_mainnet_2*.json'))]
    for r in recs:      # R34g-P3-F4: labels in the record, full tags from the private run states (pool_ids)
        tags = gtlib.load_pool_ids().resolve(r, 'mainnet', home=home, records=recs).get('tags') or tags
    names = [x for x in a.wallets.split(',') if x]
    owner_key = str(sv['pool'].get(f'tag_{tags.get(names[0], "")}', '')) if names else ''
    st = json.loads((RT / 'gt_status_mainnet.json').read_text())
    bal = next((w.get('balance') for w in st.get('wallets', []) if w.get('wallet') == (names[0] if names else None)), None)
    return {'height': h, 'R': R, 'pool': sv['pool'], 'prize': sv['prize'], 'beacon': sv['beacon'], 'attest_scid': scids['attest'],
            'owner_key': owner_key, 'wallet_balance': bal, 'balance_height': st.get('height'),
            'scids12': {k: v[:12] for k, v in scids.items()}, 'floor': floor}


TWO_NODE_FIELDS = ('height', 'R', 'pool', 'prize', 'beacon', 'owner_key')    # the chain reads; the rest is local files


def _pa():
    """harness/gametheory/pool_audit.py (R34 GT-B87 shared_read_at / field_diff), on sys.path above"""
    import pool_audit
    return pool_audit


def live_two(a, home, call=None, settle=None):
    """R34 GT-B90: the dry-run's chain reads on node 1 (a.rpc) and node 2 (a.second_rpc) at ONE pinned topoheight
    (pool_audit.shared_read_at: refused below the max of both node floors, or when the nodes name different blocks
    there). -> (node 1's live parameters, the two-node block: read_at, node fingerprints, fields, match, the differing
    field NAMES only (a value may hold a key)). call(url, method, params) replaces the RPC (KAT)."""
    call = call or _rpc
    PA = _pa()
    at = PA.shared_read_at([a.rpc, a.second_rpc], call, settle=PA.SETTLE if settle is None else settle)
    vals = [live_params(a, home, url=u, read_at=at, call=call) for u in (a.rpc, a.second_rpc)]
    d = PA.field_diff({k: vals[0].get(k) for k in TWO_NODE_FIELDS}, {k: vals[1].get(k) for k in TWO_NODE_FIELDS})
    return vals[0], {'read_at': {k: at[k] for k in ('topoheight', 'height', 'floor', 'block12')}, 'nodes': at['nodes'],
                     'fields': list(TWO_NODE_FIELDS), 'match': not d, 'diff_n': len(d),
                     'diff_fields': sorted({str(x['field']).split('.')[0].split('[')[0] for x in d})}   # top-level names only


# ───────────────────────────── commands ─────────────────────────────
def load_plan(path):
    text = Path(path).read_text()
    plan = json.loads(text)
    if 'status' in plan:                                  # R34 GT-B69: a budget file must be a declaration to be planned
        bad = budget_problems(plan)
        if bad:
            raise ValueError(f'{Path(path).name}: ' + '; '.join(bad))
    gas, _, probs = sizing.load_gas()   # r34 close GT-B58: the versioned census (sizing.load_gas)
    if probs and not plan.get('fee_per_call_atomic'):
        # verifier fix: a stale census contributes no gas, so fee_per_call would price every call at 60 atomic
        raise SystemExit(f'gt_sponsor: the versioned gas census is stale ({probs[0]}); re-run the gt_pipeline debug '
                         'stage or give fee_per_call_atomic in the plan; nothing done')
    floor = (plan.get('audit') or {}).get('per_task_floor_atomic')
    r8 = sizing.r8_plan(plan['budget_atomic'], plan['planned_calls'], plan.get('fee_per_call_atomic') or sizing.fee_per_call(gas),
                        plan.get('split'), (plan.get('audit') or {}).get('rounds', 0), (plan.get('audit') or {}).get('auditors', 4),
                        floor, plan.get('locks_atomic', 0), sponsor=plan.get('sponsor') or {})
    return plan, text, r8


def cmd_plan(a):
    plan, text, r8 = load_plan(plan_path(a))
    c, sch, vals, esc = checks(plan, r8)
    print(json.dumps({'plan_sha': plan_sha(text), 'r8': r8, 'checks': c, 'tips': len(sch), 'escrow': esc}, indent=1))
    return 0 if all(v for k, v in c.items() if k != 'tip_ratio') else 3


def cmd_preflight(a):
    plan, text, r8 = load_plan(plan_path(a))
    start = 7930000
    c, sch, vals, esc = checks(plan, r8, start)
    dvm = {'ok': False}
    if esc is not None and all(v for k, v in c.items() if k != 'tip_ratio'):
        tips = [{'h': x['target_h'], 'k': x['k'], 'v': v, 'from': start - 10, 'upto': x['target_h'] - 1} for x, v in zip(sch, vals)]
        hp = sch[-1]['target_h'] + 1
        scn = {'tips': tips, 'pool_fund': [{'h': hp, 'e': x['e'], 'amount': x['amount']} for x in esc['pool']],
               'prize_fund': {'h': hp + 1, 'amount': esc['prize']}}
        with tempfile.TemporaryDirectory(prefix='gtsponsor-pf-') as d:
            fi, fo = Path(d) / 'in.json', Path(d) / 'out.json'
            fi.write_text(json.dumps(scn))
            env = dict(os.environ, GT_SPONSOR_PREFLIGHT_IN=str(fi), GT_SPONSOR_PREFLIGHT_OUT=str(fo))
            p = subprocess.run(['nice', '-n', '15', 'go', 'test', './dvm', '-run', '^TestR34SponsorPreflight$', '-count=1'], cwd=ROOT,
                               env=env, capture_output=True, text=True, timeout=1200)
            res = json.loads(fo.read_text()) if fo.exists() else {}
        dvm = {'ok': p.returncode == 0 and res.get('published') == len(tips) and res.get('mat_is_attest') is True
               and res.get('pool_inS') == plan['split']['pool_fund'] and res.get('prize_funded', 0) == plan['split']['prize_fund'],
               'published': res.get('published'), 'history_versions': res.get('history_versions'), 'pool_inS': res.get('pool_inS'),
               'prize_funded': res.get('prize_funded'), 'mat_is_attest': res.get('mat_is_attest'),
               'source': 'dvm/r34_ws2_drill_test.go TestR34SponsorPreflight on gametheory/contracts/*.bas (v3)'}
        if p.returncode != 0:
            print(p.stdout[-1500:] + p.stderr[-800:])
    rec = {'measured_at': time.strftime('%Y-%m-%dT%H:%M:%S%z'), 'network': 'sim (DVM world)', 'plan_sha': plan_sha(text),
           'label': 'sponsor (never organic)', 'r8': {k: r8.get(k) for k in ('ok', 'refused', 'tiers', 'burned', 'locked', 'split')},
           'tip': {'T': plan['sponsor']['tip_T'], 'blocks': plan['sponsor']['tip_blocks'], 'R': BLOCK_REWARD},
           'escrow': esc, 'checks': c, 'dvm': dvm}
    rec['ok'] = not [b for b in preflight_check(dict(rec, ok=True))]
    out = Path(a.out) if a.out else PREFLIGHT
    out.write_text(json.dumps(rec, indent=1) + '\n')
    print(f"preflight {'PASS' if rec['ok'] else 'FAIL'}: T/R {c['tip_ratio']}, tips {len(sch)}, DVM {dvm.get('ok')}, plan {rec['plan_sha']}")
    return 0 if rec['ok'] else 3


def cmd_dryrun(a):
    """R34 GT-B69: read-only on mainnet; nothing is sent (no wallet is opened)."""
    import gtlib  # noqa: E402
    plan, text, r8 = load_plan(Path(a.budget or BUDGET))
    two = None
    if getattr(a, 'second_rpc', None):                    # R34 GT-B90: both nodes at one pinned topoheight
        if not a.out or Path(a.out).resolve() == DRYRUN.resolve():
            print('dryrun: --second-rpc needs --out <scratch file> (the two-node record never replaces the dry-run record)'); return 1
        try:
            live, two = live_two(a, gtlib.GT_HOME)
        except (OSError, RuntimeError, KeyError, ValueError) as e:   # BelowFloor / NodeMismatch are RuntimeErrors
            print(f'dryrun: refused or unreadable on two nodes ({type(e).__name__}: {e})'); return 3
    else:
        try:
            live = live_params(a, gtlib.GT_HOME)
        except (OSError, RuntimeError, KeyError, ValueError) as e:
            print(f'dryrun: the live parameters could not be read ({type(e).__name__}: {e})'); return 1
    c, esc = dryrun_checks(plan, r8, live)
    if two is not None:
        c['two_nodes_match'] = bool(two['match'])          # a difference refuses the dry run
    rec = {'measured_at': time.strftime('%Y-%m-%dT%H:%M:%S%z'), 'network': 'mainnet (read-only dry run: nothing sent)',
           'plan_sha': plan_sha(text), 'height': live['height'], 'R': live['R'], 'scids': live['scids12'],
           'pool': {k: live['pool'].get(k) for k in ('epochlen', 'K', 'beta', 'fee')}, 'balance_record_height': live['balance_height'],
           'escrow_at_height': esc, 'calls': run_calls(plan), 'planned_calls': plan.get('planned_calls'),
           'checks': c, 'ok': all(c.values()),
           'reads': 'DERO.GetInfo, DERO.GetLastBlockHeader, DERO.GetSC x 3 (variables), the run states and the committed gt_status / gt_pool records'}
    if two is not None:
        rec['two_node'] = two
        rec['reads'] = ('DERO.GetInfo, DERO.GetBlockHeaderByTopoHeight (the pinned point), DERO.GetSC x 3 (variables, at '
                        'the pinned topoheight) on both nodes; the run states and the committed gt_status / gt_pool records')
    blob = json.dumps(rec)
    if re.search(r'(?<![0-9a-f])(?:[0-9a-f]{64}|[0-9a-f]{66})(?![0-9a-f])', blob) or '/Users/' in blob:
        print('dryrun: refused, a full id or a local path would be written'); return 3
    out = Path(a.out) if a.out else DRYRUN
    out.write_text(json.dumps(rec, indent=1) + '\n')
    print(f"dryrun {'PASS' if rec['ok'] else 'FAIL'} at height {live['height']}: " + ', '.join(f'{k} {v}' for k, v in c.items()))
    return 0 if rec['ok'] else 3


def cmd_run(a):
    """R34 GT-B93: the whole sponsor run is one send sequence (gtlib.send_sequence): no failover read inside it."""
    import gtlib  # noqa: E402
    with gtlib.send_sequence('gt_sponsor.run'):
        return _cmd_run(a)


def _cmd_run(a):
    import gtlib  # noqa: E402
    import gt_cycle  # noqa: E402
    plan, text, r8 = load_plan(Path(a.budget or BUDGET))
    if a.network == 'mainnet' and budget_problems(plan):      # R34 GT-B69: mainnet spends only a DECLARED budget
        print('refused: ' + '; '.join(budget_problems(plan))); return 3
    pf = json.loads(Path(a.preflight).read_text()) if Path(a.preflight).exists() else {}
    if pf.get('plan_sha') != plan_sha(text) or preflight_check(pf):
        print('refused: no passing sim pre-flight of THIS plan (D-GT-5): run `gt_sponsor.py preflight --plan` first'); return 3
    c, _, _, _ = checks(plan, r8)
    if not all(v for k, v in c.items() if k != 'tip_ratio'):
        print('refused: a plan check failed ' + json.dumps(c)); return 3
    gtlib.preflight_equivalent('sponsor', a.network, extra={'plan_sha': plan_sha(text)})   # R36 GT-B136: a fresh sim pre-flight of THIS plan
    ns = argparse.Namespace(network=a.network, run_id=a.run_id or f'r34-sponsor-{a.network}', wallets=a.wallets, fast=False,
                            mainnet_confirm=a.mainnet_confirm, plan=None, fast_confirm=False)
    cyc = gt_cycle.Cycle(ns)
    run = cyc.run
    home = gtlib.GT_HOME
    for key, rid in LIVE.items():
        if key not in run.state['scids'] and a.network != 'mainnet':
            print(f'refused: the {a.network} run {run.id} has no {key} SCID (the mainnet SCIDs are never borrowed)'); return 3
        if key not in run.state['scids']:
            s = json.loads((home / 'runs' / rid / 'state.json').read_text())
            run.state['scids'][key] = s['scids'][key]
    run.save()
    if not run.user_action_gate('sponsor tips + escrow (spends DERO)', f'gt_sponsor.py run --network {a.network} --budget {Path(a.budget or BUDGET).name} --mainnet-confirm'):
        return 5
    cyc.serve()
    try:
        m = cyc.names[0]
        pv, _ = cyc.vars('prize')
        if not mat_ok(pv, run.state['scids']['attest']):
            print("refused: the prize's mat is not the v3 gt_attest SCID"); return 3
        bv, _ = cyc.vars('beacon')
        if str(bv.get('owner')) != gtlib.address_key(cyc.addr[m]).hex():
            print(f'refused: {m} is not the beacon owner (Publish is owner-only)'); return 3

        budget_calls, sent = int(plan['planned_calls']), []

        def call_fee(entry, key, args, dero=0, extra=0):
            if len(sent) >= budget_calls:                        # B2: never send a call the fee reserve was not sized for
                raise RuntimeError(f'refused: call {len(sent) + 1} exceeds planned_calls {budget_calls} (tier 1 fee reserve)')
            sent.append(entry)
            scid = run.state['scids'][key]
            p = {'scid': scid, 'ringsize': 2, 'sc_rpc': [gtlib.arg_s('entrypoint', entry), *args], 'transfers': []}
            if dero:
                p['transfers'].append({'scid': '0' * 64, 'burn': int(dero), 'destination': cyc.other(m)})
            est = cyc.gas_estimate(m, scid, p) or {}
            p['fees'] = gt_cycle.storage_fee(est.get('gasstorage', 0)) + int(extra)
            txid = cyc.send(m, p, f'{key}.{entry}')
            rec = {'who': m, 'sc': key, 'entry': entry, 'deposit': dero, 'tip': int(extra), 'fees_set': p['fees'],
                   'txid_prefix': txid[:12], 'bh': cyc.bh_of.get(txid), 'fee': cyc.fee_of(m, txid)}
            cyc.fees.append(rec)
            run.event('sc_call', txid=txid, **rec)
            return txid, rec

        sp = plan['sponsor']
        h = cyc.height()
        esc = escrow_schedule(h, plan['split']['pool_fund'], sp['pool_epochs'], plan['split']['prize_fund'])
        calls = []
        _, r = call_fee('Publish', 'beacon', [gtlib.arg_s('k', 'escrow'), gtlib.arg_s('v', escrow_value(esc, h)), gtlib.arg_u('from', h - 1), gtlib.arg_u('upto', h - 1)])
        calls.append(r)
        announced = r['bh']
        for x in esc['pool']:
            calls.append(call_fee('Fund', 'pool', [gtlib.arg_u('e', x['e'])], dero=x['amount'])[1])
        if esc['prize']:
            calls.append(call_fee('Fund', 'prize', [], dero=esc['prize'])[1])
        prev, start = [], cyc.height()
        for i in range(1, sp['tip_blocks'] + 1):
            hh = cyc.height()
            txid, r = call_fee('Publish', 'beacon', [gtlib.arg_s('k', 'tip'), gtlib.arg_s('v', tip_value(i, sp['tip_blocks'], sp['tip_T'], start, prev)),
                                                     gtlib.arg_u('from', start - 1), gtlib.arg_u('upto', hh - 1)], extra=sp['tip_T'])
            prev.append(txid[:8])
            calls.append(r)
            cyc.wait_height(cyc.height() + 1)                    # one tip per block
        out = {'measured_at': time.strftime('%Y-%m-%dT%H:%M:%S%z'), 'network': a.network, 'run': run.id, 'plan_sha': plan_sha(text),
               'label': 'sponsor (never organic)', 'announced_h': announced, 'escrowed_atomic': plan['split']['pool_fund'] + plan['split']['prize_fund'],
               'tips_atomic': sp['tip_T'] * sp['tip_blocks'], 'tip': {'T': sp['tip_T'], 'blocks': sp['tip_blocks']}, 'escrow': esc,
               'calls': calls, 'fees_total_atomic': sum(int(c.get('fee') or c.get('fees_set') or 0) for c in calls),
               'omv': 'measure with harness/gametheory/miner_value.py (tips are the calls with tip > 0)'}
        text_out = json.dumps(out, indent=1) + '\n'
        name = f'harness/runtime/gt_sponsor_{a.network}_{time.strftime("%Y%m%dT%H%M%S")}.json'
        if a.network == 'mainnet':
            gtlib.write_record(name, text_out)
        else:
            (ROOT / name).write_text(text_out)
        print(f'sponsor run written {name}: escrow {out["escrowed_atomic"]}, tips {out["tips_atomic"]}, {len(calls)} calls')
        return 0
    finally:
        # R34f GT-B69 (2026-11-22 07:30): the mainnet sponsor run exited rc 0 and left cycle-wallet-m1/m2 serving
        # (no proc_stopped event); gt_pool_cycle stops its wallets at the end, this run never did. Every exit path
        # (done, refused, raised) now stops the wallets it started (gtlib.stop_proc: pid + binary checked, ours only)
        for n in cyc.names:
            gtlib.stop_proc(run, f'cycle-wallet-{n}')


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('cmd', nargs='?', choices=['plan', 'preflight', 'dryrun', 'run'])
    ap.add_argument('--plan', default=None)
    ap.add_argument('--budget', default=None, help=f'R34 GT-B69: the declared budget file (default {BUDGET.relative_to(ROOT)})')
    ap.add_argument('--rpc', default='http://127.0.0.1:10102/json_rpc', help='dryrun: the node\'s read-only RPC')
    ap.add_argument('--second-rpc', default=None, help='R34 GT-B90 (dryrun): node 2 (http://127.0.0.1:20102/json_rpc): both '
                    'nodes at one pinned topoheight; needs --out <scratch file>; exit 3 on any difference')
    ap.add_argument('--network', choices=['sim', 'testnet', 'mainnet'], default='mainnet')   # R35 GT-B134: + testnet
    ap.add_argument('--run-id', default=None)
    ap.add_argument('--wallets', default='m1,m2', help='the beacon owner (sponsor) first')
    ap.add_argument('--mainnet-confirm', action='store_true')
    ap.add_argument('--preflight', default=str(PREFLIGHT))
    ap.add_argument('--out', default=None)
    ap.add_argument('--check', action='store_true')
    ap.add_argument('--check-budget', action='store_true')
    a = ap.parse_args(argv)
    if a.check_budget:
        p = Path(a.budget or BUDGET)
        try:
            bad = budget_problems(json.loads(p.read_text()))
        except (OSError, ValueError) as e:
            print(f'budget unreadable: {e}'); return 3
        tmpl = bad[:1] and bad[0].startswith('a template')
        print('template (not declared yet: the mainnet run refuses it)' if tmpl else 'declared budget ok' if not bad else 'FAIL ' + '; '.join(bad))
        return 0 if tmpl or not bad else 3
    if a.check:
        p = Path(a.out) if a.out else PREFLIGHT
        if not p.exists():
            print('no record'); return 3
        bad = preflight_check(json.loads(p.read_text()))
        print('ok' if not bad else 'FAIL ' + '; '.join(bad)); return 3 if bad else 0
    if not a.cmd:
        ap.error('a command is required')
    try:
        return {'plan': cmd_plan, 'preflight': cmd_preflight, 'dryrun': cmd_dryrun, 'run': cmd_run}[a.cmd](a)
    except ValueError as e:
        print(f'refused: {e}'); return 3


if __name__ == '__main__':
    sys.exit(main())
