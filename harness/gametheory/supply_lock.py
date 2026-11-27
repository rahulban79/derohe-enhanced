#!/usr/bin/env python3
"""supply_lock.py — R34 WS4 (D-GT-48, GT-B76): the locked / burned-held / temporary DERO of every game contract we run on
mainnet, ours vs external, in CIRCULATING-supply terms only (the user 2026-11-20: "incentives to lock-up dero in smart
contracts for longer time-frames - which helps in reducing dero coin supply and helps the inflation issue").

What a lock and a burn do, and do not do (stated in every record):
  * the emission schedule is consensus (blockchain.CalcSupply, D-21): GetInfo total_supply is the FORMULA and never
    drops, whatever a contract holds (cmd/derod/rpc/r25_rpcrobust.go TOTAL_SUPPLY_BASIS);
  * LOCKED DERO (gt_pool s_<tag>, v4 also ul_<tag>/stk/lkb) is out of the circulating float until its unlock, then it
    comes back;
  * BURNED-HELD DERO (a contract's `burned` counter) stays in the contract balance for ever: no entrypoint spends it and
    SweepAsset refuses the DERO asset (checked from the contract source, `burn_rule`);
  * TEMPORARY DERO (pots, bonds, treasury, prize principal in a round) is in a contract now and leaves by the rules.
  circulating (ours-adjusted) = formula - burned-held - locked, over THESE contracts only.

Per contract (classes sum to the balance exactly; identities to the atomic unit):
  every     burned <= balance; locked + burned_held + temporary == balance
  gt_pool   balance == burned + sum P<e> + sum s_<tag>
  v3+       inF + inS == burned + sum P<e> + outP + outC
  v4        stk == sum s_<tag>; lkb >= sum s x (ul - since) over open locks (pool_audit.v4_lock_identities; lkb is the
            cumulative sum of Lock increments in the landed gt_pool_v4.bas, Unlock does not lower it)
KPIs: K2 locked (ours / external), lock-DERO-blocks (elapsed, committed remaining), locked / formula supply;
      K3 burned-held / one day of emission (30,750 x econsim.BLOCKS_PER_DAY, the one shared blocks/day), burned-held /
      formula supply, and the burn rate since the previous record (R35 GT-B145: only over a window of >= one day,
      burn_rate_window_blocks states the span; a shorter window leaves burn_rate_per_day None).
The record also carries econsim's lock_leverage table and supply bound (WS5 picks gt_pool v4's S and tiers from them),
the outside share of pool members (econsim.OUTSIDE_MEMBER_SHARE must agree), and the SCID list as count + sha256 prefix
(the same digest gt_cycle.turnstile_record keeps; --export-scids writes the full list to an operator file OUTSIDE the
repository for the audit task-3 turnstile, `--audit-scids @FILE`).

Modes:
  --from-records   (default) the committed records at one height: harness/runtime/gt_external_mainnet.json (balances
                   of all our contracts), gt_contracts_mainnet.json (burned / treasury / stakes), gt_status_mainnet.json
                   (the live pool's storage decomposition and provenance). Writes the record into the tree.
  --live           read-only RPC: DERO.GetInfo, then DERO.GetSC (variables, at that topoheight) for every SCID our
                   mainnet run states name (gt_external.inventory: all 16 today + v4 when installed). The record goes
                   to the record outbox (harness/kit/recordfence.write_record), ingested at the next regen.
  --check          re-derives every class, identity, total and KPI of the record from its own raw fields (no RPC).

  python3 -I harness/gametheory/supply_lock.py [--from-records | --live [--rpc URL] [--gt-home DIR]
                                               [--export-scids FILE]] [--out FILE] [--check]
  python3 -I harness/gametheory/supply_lock.py --live --second-rpc http://127.0.0.1:20102/json_rpc --out <scratch file>
                   R34 GT-B90: node 1 and node 2 at ONE pinned topoheight (min tips - 8, refused below the max of both
                   node floors); the record holds both nodes' values and the field diff; exit 3 on any difference.
                   R34 GT-B88: every live read is refused under the node floor (gtlib.node_floor).
exit 0 written / PASS · 2 bad input or node unreachable · 3 --check (or the build's own check) failed.
"""
import argparse, hashlib, json, os, re, sys, time, urllib.request
from pathlib import Path
_KIT = str(Path(__file__).resolve().parents[1] / 'kit')
if _KIT not in sys.path:
    sys.path.append(_KIT)
import privkit  # noqa: E402  (R35 B375 FX-GT-11: the shared privacy recogniser)

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
RT = ROOT / 'harness' / 'runtime'
REL_OUT = 'harness/runtime/gt_supply_lock_mainnet.json'
OUT = ROOT / REL_OUT
ATOMIC = 100000
CIRC_LABEL = ('formula total_supply never drops: burned-held DERO stays in contract balances, unspendable, and locked '
              'DERO returns at its unlock; this adjusts the formula for our game contracts only (ours-adjusted)')
APR_RX = re.compile(r'(?i)\b(?:apr|apy)\b|annual percentage|per annum|%\s*(?:a|per)\s*year|guaranteed\s+(?:return|yield)')
PRIV_RX = privkit.PRIV_RX
SRC = {'v3 (R34)': 'gametheory/contracts/gt_{n}.bas', 'v2 (R33)': 'gametheory/contracts/r33/gt_{n}.bas'}


def iv(x):
    try:
        return int(x)
    except (TypeError, ValueError):
        return None


def _imp(name, sub='harness/gametheory'):
    p = str(ROOT / sub)
    if p not in sys.path:
        sys.path.insert(0, p)
    return __import__(name)


# ───────────────────────────── pure parts ─────────────────────────────
def supply_basis_text(root=ROOT):
    """GetInfo's total_supply_basis as the node source states it (r25 BD6)."""
    t = (Path(root) / 'cmd/derod/rpc/r25_rpcrobust.go').read_text()
    m = re.search(r'const TOTAL_SUPPLY_BASIS = "([^"]+)"', t)
    if not m:
        raise LookupError('TOTAL_SUPPLY_BASIS not found in cmd/derod/rpc/r25_rpcrobust.go')
    return m.group(1)


def burn_rule(text):
    """from a contract's DVM-BASIC source: is its `burned` counter unspendable? Four source facts, all needed: it is
    stored, it never decreases (no STORE("burned", LOAD("burned") - ...)), no SEND_DERO_TO_ADDRESS sends it, and no
    sweep can take DERO (SweepAsset refuses the zero asset, or the contract has no SweepAsset: the R33 pool). Pure."""
    has = 'STORE("burned"' in text
    dec = bool(re.search(r'STORE\("burned",\s*LOAD\("burned"\)\s*-', text))
    sent = bool(re.search(r'SEND_DERO_TO_ADDRESS\(.*LOAD\("burned"\)', text))      # per line (. stops at a newline)
    sw = text.split('Function SweepAsset', 1)
    sweep_ok = len(sw) == 1 or bool(re.search(r'== HEXDECODE\("0{64}"\) THEN GOTO 900', sw[1].split('End Function', 1)[0]))
    return {'counter': has, 'never_decreases': not dec, 'never_sent': not sent, 'sweep_refuses_dero': sweep_ok,
            'sweep_entrypoint': len(sw) == 2,
            'unspendable': has and not dec and not sent and sweep_ok}


def reduce_storage(sv, balance):
    """the raw fields this tool needs from a contract's GetSC stringkeys. Pure."""
    s = {k[2:]: int(x) for k, x in sv.items() if re.fullmatch(r's_[0-9a-f]{16}', k)}
    out = {'balance': int(balance), 'burned_key': iv(sv.get('burned')), 'treasury': iv(sv.get('treasury')),
           'ver': iv(sv.get('ver')), 'pool': any(k.startswith('tag_') for k in sv) and 'epochlen' in sv}
    if out['pool']:
        out['pots'] = sum(int(x) for k, x in sv.items() if re.fullmatch(r'P\d+', k))
        out['stakes'] = {t: {'s': v, 'since': iv(sv.get(f'since_{t}')) or 0, 'ul': iv(sv.get(f'ul_{t}'))} for t, v in s.items()}
        out['lockh'] = iv(sv.get('lockh'))
        out['members'] = sorted(k[4:] for k in sv if re.fullmatch(r'tag_[0-9a-f]{16}', k))
        if (out['ver'] or 2) >= 3:
            out['prov'] = {k: iv(sv.get(k)) or 0 for k in ('inF', 'inS', 'outP', 'outC')}
        if (out['ver'] or 2) >= 4:
            out['stk'], out['lkb'] = iv(sv.get('stk')), iv(sv.get('lkb'))
    return out


def classify(raw, height, ours_tags, rule, external_net_in=0):
    """one contract row: classes, sides, identities. raw from reduce_storage (or the records' equivalent);
    ours_tags = our 16-hex pool tags; rule = burn_rule of its source (None: no source, balance must be 0 or the burned
    counter is treated as temporary); external_net_in = what outside accounts put in minus took out (storage-recorded,
    gt_external). Pure."""
    bal = raw['balance']
    probs, ids = [], []
    bk = raw.get('burned_key') or 0
    unsp = bool(rule and rule['unspendable'])
    if raw.get('burned_key') is not None and not unsp:
        probs.append('a burned counter without an unspendable source rule: counted as temporary')
    burned = bk if unsp else 0
    if bk > bal:
        probs.append(f'burned {bk} > balance {bal}')
    st = raw.get('stakes') or {}
    locked = sum(x['s'] for x in st.values()) if raw.get('pool') else 0
    temp = bal - burned - locked
    ids.append({'id': 'classes', 'text': 'locked + burned_held + temporary == balance', 'lhs': locked + burned + temp, 'rhs': bal,
                'ok': temp >= 0 and locked + burned + temp == bal})
    if raw.get('pool'):
        if raw.get('pots') is not None:
            ids.append({'id': 'pool_balance', 'text': 'balance == burned + sum P + sum s', 'lhs': bal,
                        'rhs': bk + raw['pots'] + locked, 'ok': bal == bk + raw['pots'] + locked})
        pv = raw.get('prov')
        if pv:
            ids.append({'id': 'provenance', 'text': 'inF + inS == burned + sum P + outP + outC', 'lhs': pv['inF'] + pv['inS'],
                        'rhs': bk + raw['pots'] + pv['outP'] + pv['outC'],
                        'ok': pv['inF'] + pv['inS'] == bk + raw['pots'] + pv['outP'] + pv['outC']})
        if (raw.get('ver') or 2) >= 4:
            want = sum(x['s'] * (x['ul'] - x['since']) for x in st.values() if x['s'] and x['ul'] is not None)
            ids.append({'id': 'v4_stk', 'text': 'stk == sum s', 'lhs': raw.get('stk'), 'rhs': locked, 'ok': raw.get('stk') == locked})
            ids.append({'id': 'v4_lkb', 'text': 'lkb >= sum s x (ul - since) (lkb is cumulative)', 'lhs': raw.get('lkb'), 'rhs': want,
                        'ok': raw.get('lkb') is not None and raw.get('lkb') >= want})
    ours_set = set(ours_tags or ())
    l_ours = sum(x['s'] for t, x in st.items() if t in ours_set)
    lockh = raw.get('lockh') or 0
    elapsed = sum(x['s'] * max(0, height - x['since']) for x in st.values() if x['s'])
    remain = sum(x['s'] * max(0, (x['ul'] if x['ul'] is not None else x['since'] + lockh) - height) for x in st.values() if x['s'])
    ext = max(0, min(int(external_net_in or 0), bal - l_ours))
    ext_locked = locked - l_ours
    ext_burn_ub = min(burned, max(0, ext - ext_locked))
    members = raw.get('members') or []
    return {'classes': {'locked': locked, 'burned_held': burned, 'temporary': temp},
            'sides': {'locked': {'ours': l_ours, 'external': ext_locked},
                      'burned_held': {'external_upper_bound': ext_burn_ub, 'ours_at_least': burned - ext_burn_ub},
                      'temporary': {'external_upper_bound': max(0, min(temp, ext - ext_locked)),
                                    'ours_at_least': temp - max(0, min(temp, ext - ext_locked))}},
            'lock': {'open_locks': sum(1 for x in st.values() if x['s']), 'lock_dero_blocks_elapsed': elapsed,
                     'committed_remaining_dero_blocks': remain},
            'members': {'n': len(members), 'external': sum(1 for t in members if t not in ours_set)} if raw.get('pool') else None,
            'identities': ids, 'problems': probs + [f"identity {i['id']}: {i['lhs']} vs {i['rhs']}" for i in ids if not i['ok']],
            'storage': {k: raw.get(k) for k in ('balance', 'burned_key', 'treasury', 'ver', 'pots', 'prov', 'stk', 'lkb', 'lockh')
                        if raw.get(k) is not None} | ({'sum_stakes': locked} if raw.get('pool') else {}),
            'burn_rule': rule}


def kpis(rows, height, calc, econsim, prev=None):
    """totals and K2 / K3 / circulating from the rows; calc = CalcSupply. Pure."""
    tot = {c: sum(r['classes'][c] for r in rows) for c in ('locked', 'burned_held', 'temporary')}
    F = calc(height)
    reward = calc(height + 1) - calc(height)
    day = reward * econsim.BLOCKS_PER_DAY
    lo = sum(r['sides']['locked']['ours'] for r in rows)
    k2 = {'locked': tot['locked'], 'locked_ours': lo, 'locked_external': tot['locked'] - lo,
          'lock_dero_blocks_elapsed': sum(r['lock']['lock_dero_blocks_elapsed'] for r in rows),
          'committed_remaining_dero_blocks': sum(r['lock']['committed_remaining_dero_blocks'] for r in rows),
          'locked_over_formula_supply': tot['locked'] / F}
    k3 = {'burned_held': tot['burned_held'], 'block_reward': reward, 'blocks_per_day': econsim.BLOCKS_PER_DAY,
          'daily_emission': day, 'burned_over_daily_emission': tot['burned_held'] / day,
          'burned_over_formula_supply': tot['burned_held'] / F, 'burn_rate_per_day': None, 'since_height': None}
    if prev and prev.get('height') and prev['height'] < height and (prev.get('totals') or {}).get('burned_held') is not None:
        # R35 GT-B145 (R35-GT20): a per-day rate only over a window of >= one day (econsim.BLOCKS_PER_DAY blocks);
        # a shorter window (the 41-block regen-to-regen span) keeps the rate None and states its span
        w = height - prev['height']
        k3['since_height'] = prev['height']
        k3['burn_rate_window_blocks'] = w
        if w >= econsim.BLOCKS_PER_DAY:
            k3['burn_rate_per_day'] = round((tot['burned_held'] - prev['totals']['burned_held']) / (w / econsim.BLOCKS_PER_DAY), 1)
        else:
            k3['burn_rate_note'] = f'window {w} blocks < one day ({econsim.BLOCKS_PER_DAY} blocks): no per-day rate'
    circ = {'formula_total_supply': F, 'minus_burned_held': tot['burned_held'], 'minus_locked': tot['locked'],
            'circulating_ours_adjusted': F - tot['burned_held'] - tot['locked'], 'label': CIRC_LABEL}
    return tot, k2, k3, circ


def scid_digest(ids):
    """count + the sha256 of the sorted, newline-joined list (gt_cycle.turnstile_record), 12 hex kept. Pure."""
    ids = sorted({str(s).strip().lower() for s in ids})
    return {'n': len(ids), 'scids_sha256_12': hashlib.sha256('\n'.join(ids).encode()).hexdigest()[:12]}


def assemble(rows, height, mode, supply, ours_tags, econsim, calc, prev=None, sources=None, scids=None):
    tot, k2, k3, circ = kpis(rows, height, calc, econsim, prev)
    pool_members = [r['members'] for r in rows if r.get('members') and r['status'] == 'live']
    n_mem = sum(m['n'] for m in pool_members)
    ext_mem = sum(m['external'] for m in pool_members)
    an = econsim.analyse(32)
    lockres = an['r34']['lock']
    rec = {'measured_at': time.strftime('%Y-%m-%dT%H:%M:%S%z'), 'network': 'mainnet', 'mode': mode, 'height': height,
           'supply': supply, 'contracts': rows, 'totals': tot, 'K2': k2, 'K3': k3, 'circulating': circ,
           'pool_members': {'n': n_mem, 'external': ext_mem, 'outside_share': (ext_mem / n_mem) if n_mem else 0.0,
                            'econsim_constant': econsim.OUTSIDE_MEMBER_SHARE},
           'scid_list': scids or scid_digest([]),
           'lock_leverage': lockres['leverage'], 'lock_supply_bound': lockres['supply_bound'],
           'econsim_lock_gates': {c['check'][1:c['check'].index(']')]: c['ok'] for c in an['checks']
                                  if c['check'].startswith('[lock_')},
           'sources': sources or {},
           'scope': 'circulating-supply terms only: no lock or burn changes the emission schedule (consensus, D-21)'}
    return rec


# ───────────────────────────── the record check ─────────────────────────────
def check(rec, root=ROOT):
    """every figure re-derived from the record's own raw fields. Returns a list of problems (empty = PASS)."""
    bad = []
    econsim = _imp('econsim')
    dt = _imp('disclosure_track', 'harness/intel')
    calc, _ = dt.supply_formula(root)
    h = rec.get('height')
    if not isinstance(h, int):
        return ['no height']
    rows = rec.get('contracts') or []
    if not rows:
        bad.append('no contract')
    for r in rows:
        s, c, name = r.get('storage') or {}, r.get('classes') or {}, f"{r.get('contract')} {r.get('generation')} {r.get('scid')}"
        bal, bk = s.get('balance'), s.get('burned_key') or 0
        unsp = bool((r.get('burn_rule') or {}).get('unspendable'))
        if c.get('burned_held') != (bk if unsp else 0):
            bad.append(f'{name}: burned_held {c.get("burned_held")} != the storage burned counter {bk if unsp else 0}')
        if c.get('locked') != s.get('sum_stakes', 0):
            bad.append(f'{name}: locked {c.get("locked")} != sum of stakes {s.get("sum_stakes", 0)}')
        if None in (bal, c.get('locked'), c.get('burned_held'), c.get('temporary')) or \
                c['locked'] + c['burned_held'] + c['temporary'] != bal or min(c['locked'], c['burned_held'], c['temporary']) < 0:
            bad.append(f'{name}: classes {c} do not sum to the balance {bal}')
        if bk > (bal or 0):
            bad.append(f'{name}: burned counter {bk} > balance {bal}')
        if 'pots' in s and bal != bk + s['pots'] + s.get('sum_stakes', 0):
            bad.append(f"{name}: balance {bal} != burned {bk} + pots {s['pots']} + stakes {s.get('sum_stakes', 0)}")
        pv = s.get('prov')
        if pv and 'pots' in s and pv['inF'] + pv['inS'] != bk + s['pots'] + pv['outP'] + pv['outC']:
            bad.append(f'{name}: provenance inF + inS {pv["inF"] + pv["inS"]} != burned + pots + outP + outC '
                       f'{bk + s["pots"] + pv["outP"] + pv["outC"]}')
        if (s.get('ver') or 2) >= 4 and s.get('stk') != s.get('sum_stakes'):
            bad.append(f'{name}: v4 stk {s.get("stk")} != sum s {s.get("sum_stakes")}')
        for i in r.get('identities') or []:
            lhs, rhs = i.get('lhs'), i.get('rhs')
            held = (isinstance(lhs, int) and isinstance(rhs, int) and lhs >= rhs) if i.get('id') == 'v4_lkb' else lhs == rhs
            if not i.get('ok') or not held:                # v4_lkb: lkb is cumulative (>=); every other identity is exact
                bad.append(f"{name}: identity {i.get('id')} {i.get('lhs')} vs {i.get('rhs')}")
    tot = {k: sum((r.get('classes') or {}).get(k, 0) for r in rows) for k in ('locked', 'burned_held', 'temporary')}
    if rec.get('totals') != tot:
        bad.append(f'totals {rec.get("totals")} != the per-contract sums {tot}')
    F = calc(h)
    reward = calc(h + 1) - calc(h)
    if reward != econsim.BLOCK_REWARD_MAINNET:
        bad.append(f'block reward at {h} is {reward}, econsim BLOCK_REWARD_MAINNET {econsim.BLOCK_REWARD_MAINNET}')
    k3 = rec.get('K3') or {}
    if k3.get('blocks_per_day') != econsim.BLOCKS_PER_DAY or k3.get('block_reward') != reward \
            or k3.get('daily_emission') != reward * econsim.BLOCKS_PER_DAY or k3.get('burned_held') != tot['burned_held'] \
            or abs((k3.get('burned_over_daily_emission') or -1) * reward * econsim.BLOCKS_PER_DAY - tot['burned_held']) > 1e-6:
        bad.append('K3 is not burned-held / (30,750 x econsim.BLOCKS_PER_DAY)')
    k2 = rec.get('K2') or {}
    if k2.get('locked') != tot['locked'] or abs((k2.get('locked_over_formula_supply') or 0) * F - tot['locked']) > 1e-3:
        bad.append('K2 locked does not match the rows / formula supply')
    ci = rec.get('circulating') or {}
    if ci.get('formula_total_supply') != F or ci.get('circulating_ours_adjusted') != F - tot['burned_held'] - tot['locked']:
        bad.append(f'circulating != CalcSupply({h}) - burned-held - locked')
    if 'formula total_supply never drops' not in str(ci.get('label')):
        bad.append("the circulating figure lacks its label 'formula total_supply never drops'")
    sp = rec.get('supply') or {}
    if sp.get('formula_atomic') != F:
        bad.append(f'supply.formula_atomic {sp.get("formula_atomic")} != CalcSupply({h}) {F}')
    if rec.get('mode') == 'live':
        if sp.get('total_supply_basis') != supply_basis_text(root):
            bad.append(f'GetInfo total_supply_basis {sp.get("total_supply_basis")!r} is not the formula basis')
        if sp.get('total_supply_whole') != F // ATOMIC:
            # R34 GT-B90: a pinned read below the tip has no GetInfo total_supply for its height (None, supply.pinned)
            if not (sp.get('total_supply_whole') is None and sp.get('pinned')):
                bad.append(f'GetInfo total_supply {sp.get("total_supply_whole")} != CalcSupply/100000 {F // ATOMIC}')
    elif sp.get('total_supply_basis') != 'recomputed: blockchain.CalcSupply(height) (harness/intel/disclosure_track.supply_formula)':
        bad.append(f'records-mode supply basis {sp.get("total_supply_basis")!r} is not the recomputed formula')
    pm = rec.get('pool_members') or {}
    if pm.get('n') and abs(pm.get('outside_share', 0) - econsim.OUTSIDE_MEMBER_SHARE) > 1e-9:
        bad.append(f"econsim OUTSIDE_MEMBER_SHARE {econsim.OUTSIDE_MEMBER_SHARE} is stale: the pool's outside member "
                   f"share is {pm.get('outside_share')}")
    if not ((rec.get('lock_leverage') or {}).get('rows')):
        bad.append('no lock_leverage table (WS5 needs it)')
    if not rec.get('econsim_lock_gates') or not all(rec['econsim_lock_gates'].values()):
        bad.append(f"econsim lock gates not all ok: {rec.get('econsim_lock_gates')}")
    blob = json.dumps(rec)
    if APR_RX.search(blob):
        bad.append(f'a promised-return figure (APR/APY-style text) in the record: {APR_RX.search(blob).group(0)!r}')
    if any(rx.search(blob) for rx in PRIV_RX) or '/Users/' in blob:
        bad.append('a full id or key, an address or a local path in the record')
    return bad


# ───────────────────────────── records mode ─────────────────────────────
def _gen_src(name, gen, ver):
    if name == 'pool':
        return 'gametheory/contracts/gt_pool.bas' if (ver or 2) >= 3 else 'gametheory/contracts/r33/gt_pool.bas'
    pat = SRC.get(gen)
    return pat.format(n=name) if pat else None


def _rule_for(name, gen, ver, root, src=None):
    """R34e: `src` = the file gt_contracts.py matched to the on-chain code (its card `source`) wins over the generation
    table, which knows no v4 (R34e) file."""
    rel = src if isinstance(src, str) and src.startswith('gametheory/contracts/') else _gen_src(name, gen, ver)
    if not rel or not (Path(root) / rel).exists():
        return None, rel
    return burn_rule((Path(root) / rel).read_text()), rel


def from_records(root=ROOT, prev=None):
    """the record from the committed records at one height (no RPC)."""
    rt = Path(root) / 'harness/runtime'
    ext = json.loads((rt / 'gt_external_mainnet.json').read_text())
    con = json.loads((rt / 'gt_contracts_mainnet.json').read_text())
    sts = json.loads((rt / 'gt_status_mainnet.json').read_text())
    hs = {ext.get('height'), con.get('height'), sts.get('height')}
    if len(hs) != 1:
        raise ValueError(f'the records are at different heights {sorted(hs)}: refresh them together')
    h = ext['height']
    tags = {}
    for f in sorted(rt.glob('gt_pool_mainnet_2*.json')):
        tags.update(json.loads(f.read_text()).get('tags') or {})
    ours = set(tags.values())
    by8 = {}
    for w, t in tags.items():
        by8[t[:8]] = t
    cby = {(c['contract'], c['scid']): c for c in con.get('contracts', [])}
    pool_live = (sts.get('contracts') or {}).get('pool') or {}
    rows, ids = [], []
    for c in ext['contracts']:
        name, gen, sc = c['contract'], c['generation'], c['scid']
        ids.append(sc)
        cc = cby.get((name, sc)) or {}
        tt = cc.get('totals') or {}
        ver = iv(cc.get('version'))
        raw = {'balance': int(c['balance']), 'burned_key': iv(tt.get('burned')), 'treasury': iv(tt.get('treasury')), 'ver': ver,
               'pool': name == 'pool'}
        src = 'gt_external_mainnet.json balance'
        if name == 'pool' and pool_live.get('scid') == sc:
            dec = pool_live['decomposition']
            raw.update(burned_key=dec['burned'], pots=dec['unclaimed_pots'], ver=pool_live.get('version'),
                       lockh=(pool_live.get('params') or {}).get('lockh'), prov=pool_live.get('provenance_totals'),
                       stakes={by8.get(s['tag'], s['tag']): {'s': s['stake'], 'since': s.get('since') or 0, 'ul': None}
                               for s in pool_live.get('stakes', [])},
                       members=[by8.get(s['tag'], s['tag']) for s in pool_live.get('stakes', [])])
            if (raw['ver'] or 2) >= 4:      # R34e step 2: the live pool is v4; its lock counters are on the card, ul from status
                raw.update(stk=iv(tt.get('stk')), lkb=iv(tt.get('lkb')))
                for s in pool_live.get('stakes', []):
                    x = raw['stakes'].get(by8.get(s['tag'], s['tag']))
                    if x is not None:
                        x['ul'] = iv(s.get('unlock_from'))
            if pool_live.get('balance') != raw['balance']:
                raise ValueError(f'pool balance {pool_live.get("balance")} (status) != {raw["balance"]} (external)')
            src = 'gt_status_mainnet.json pool storage decomposition + provenance'
        elif name == 'pool':
            ent = [e for e in cc.get('entries', []) if str(e.get('id', '')).startswith('member ')]
            raw.update(stakes={f'{e["player"]}': {'s': int(e.get('stake') or 0), 'since': 0, 'ul': None} for e in ent},
                       members=[tags.get(e['player'], e['player']) for e in ent], lockh=(cc.get('params') or {}).get('lockh', {}).get('value'))
            raw['stakes'] = {tags.get(k, k): v for k, v in raw['stakes'].items()}
            if (raw['ver'] or 2) >= 4:      # R34e: the v4 lock counters and each lock's since / unlock height, from the card
                raw.update(stk=iv(tt.get('stk')), lkb=iv(tt.get('lkb')))
                for e in ent:
                    x = raw['stakes'].get(tags.get(e['player'], e['player']))
                    if x is not None:
                        x.update(since=int(e.get('height') or 0), ul=iv(e.get('unlock_h')))
            src = 'gt_contracts_mainnet.json totals + member stakes (pots not in the records: no pool_balance identity)'
        elif cc:
            src = 'gt_contracts_mainnet.json totals'
        rule, rel = _rule_for(name, gen, raw['ver'], root, cc.get('source'))
        xt = (c.get('totals') or {}).get('external') or {}
        xin = (xt.get('dero_in') or 0) - (xt.get('dero_out') or 0)
        row = classify(raw, h, ours, rule, xin)
        row.update({'contract': name, 'generation': gen, 'scid': sc, 'status': cc.get('status') or ('retired' if 'R34' not in gen else 'live'),
                    'source': rel, 'read_from': src})
        rows.append(row)
    dt = _imp('disclosure_track', 'harness/intel')
    calc, consts = dt.supply_formula(root)
    supply = {'formula_atomic': calc(h), 'total_supply_whole': calc(h) // ATOMIC,
              'total_supply_basis': 'recomputed: blockchain.CalcSupply(height) (harness/intel/disclosure_track.supply_formula)',
              'formula_sources': consts['src']}
    econsim = _imp('econsim')
    srcs = {'balances': 'harness/runtime/gt_external_mainnet.json', 'contracts': 'harness/runtime/gt_contracts_mainnet.json',
            'pool_storage': 'harness/runtime/gt_status_mainnet.json', 'tags': 'harness/runtime/gt_pool_mainnet_*.json',
            'measured_at': ext.get('measured_at')}
    sd = dict(scid_digest([]), n=len(ids), scids_sha256_12=None,
              note='records keep 12-hex prefixes only: --live computes the digest of the full list and exports it')
    sd['prefixes'] = sorted(ids)
    return assemble(rows, h, 'records', supply, ours, econsim, calc, prev, srcs, sd)


# ───────────────────────────── live mode (read-only RPC) ─────────────────────────────
def rpc(url, method, params=None):
    body = {'jsonrpc': '2.0', 'id': 1, 'method': method}
    if params is not None:
        body['params'] = params
    req = urllib.request.Request(url, json.dumps(body).encode(), {'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=30) as r:
        j = json.load(r)
    if 'result' not in j:
        raise RuntimeError(f'{method}: {str(j.get("error"))[:160]}')
    return j['result']


def _pa():
    """harness/gametheory/pool_audit.py (R34 GT-B87 shared_read_at / field_diff / node_floor_of)"""
    return _imp('pool_audit')


def live(url, gt_home, root=ROOT, prev=None, get=None, extra_scids=(), read_at=None):
    """the record at the tip: GetInfo, then GetSC at that topoheight for every contract of our mainnet run states.
    get(method, params) replaces the RPC (KAT). Returns (record, full SCID list).
    R34 GT-B88: the read height is refused under the node floor (gtlib.node_floor; none on a testnet node).
    R34 GT-B90: read_at (pool_audit.shared_read_at) pins the read to that topoheight instead of the tip; GetInfo's
    total_supply is the tip's, so it is kept only when the tip IS the pinned height (else None, supply.pinned says
    why; the formula supply at the pinned height is recomputed as always)."""
    get = get or (lambda m, p=None: rpc(url, m, p))
    gx = _imp('gt_external')
    dirs = gx.record_dirs(gt_home)
    inv, _ = gx.inventory(gt_home, dirs)
    have = {c['scid'] for c in inv}
    for s in extra_scids:
        if re.fullmatch(r'[0-9a-f]{64}', s) and s not in have:
            inv.append({'name': 'extra', 'run': 'extra', 'scid': s, 'install_h': None})
    if not inv:
        raise RuntimeError('no mainnet contract in the run states')
    tags = gx.our_tags(dirs, gt_home)
    ours = set(tags.values())
    info = get('DERO.GetInfo')
    h, topo = int(info['height']), int(info['topoheight'])
    pinned = None
    if read_at is not None:
        pinned = {'topoheight': int(read_at['topoheight']), 'height': int(read_at['height']), 'tip_height': h}
        if h != pinned['height']:
            info = dict(info, total_supply=None)
        h, topo = pinned['height'], pinned['topoheight']
        floor = read_at.get('floor')
    else:
        floor = _pa().node_floor_of(info, url)
    if floor is not None:
        _pa()._gtl().floor_check(url, h, floor=floor)
    extn = {}
    try:
        er = json.loads((Path(root) / 'harness/runtime/gt_external_mainnet.json').read_text())
        for c in er.get('contracts', []):
            e = (c.get('totals') or {}).get('external') or {}
            extn[c['scid']] = (e.get('dero_in') or 0) - (e.get('dero_out') or 0)
    except (OSError, ValueError):
        pass
    csrc = {}
    try:          # R34e: the code-matched source per SCID prefix from the live-contract cards' record
        csrc = {c['scid']: c.get('source') for c in json.loads((Path(root) / 'harness/runtime/gt_contracts_mainnet.json').read_text()).get('contracts', [])}
    except (OSError, ValueError, KeyError, TypeError):
        pass
    rows = []
    for c in inv:
        r = get('DERO.GetSC', {'scid': c['scid'], 'code': False, 'variables': True, 'topoheight': topo})
        raw = reduce_storage(r.get('stringkeys') or {}, int(r.get('balance', 0)))
        gen = gx.generation(c['run'])
        rule, rel = _rule_for(c['name'], gen, raw['ver'], root, csrc.get(c['scid'][:12]))
        row = classify(raw, h, ours, rule, extn.get(c['scid'][:12], 0))
        row.update({'contract': c['name'], 'generation': gen, 'scid': c['scid'][:12],
                    'status': 'live' if 'R34' in gen else 'retired', 'source': rel,
                    'read_from': f'DERO.GetSC at topoheight {topo}'})
        rows.append(row)
    dt = _imp('disclosure_track', 'harness/intel')
    calc, consts = dt.supply_formula(root)
    supply = {'formula_atomic': calc(h), 'total_supply_whole': iv(info.get('total_supply')),
              'total_supply_basis': info.get('total_supply_basis'), 'formula_sources': consts['src'], 'topoheight': topo}
    if pinned:
        supply['pinned'] = dict(pinned, note='read at a pinned topoheight; GetInfo total_supply is the tip\'s, kept only '
                                             'when the tip is the pinned height')
    econsim = _imp('econsim')
    full = sorted(c['scid'] for c in inv)
    srcs = {'contracts': 'the mainnet run states (operator machine) + harness/runtime/gt_pool_mainnet_*.json',
            'rpc': 'DERO.GetInfo, DERO.GetSC (variables, one topoheight), read-only',
            'external_net_in': 'harness/runtime/gt_external_mainnet.json (storage-recorded outside amounts)'}
    return assemble(rows, h, 'live', supply, ours, econsim, calc, prev, srcs, scid_digest(full)), full


def live_two(url1, url2, gt_home, root=ROOT, prev=None, extra_scids=(), call=None, settle=None):
    """R34 GT-B90: the live record on node 1 and node 2 at ONE pinned topoheight (pool_audit.shared_read_at: refused
    below the max of both node floors, or when the nodes name different blocks there). One record: both nodes'
    records (values), their field diff (measured_at aside) and match. call(url, method, params) replaces the RPC."""
    call = call or rpc
    PA = _pa()
    at = PA.shared_read_at([url1, url2], call, settle=PA.SETTLE if settle is None else settle)
    outs = [live(u, gt_home, root, prev, get=lambda m, p=None, u=u: call(u, m, p), extra_scids=extra_scids, read_at=at)
            for u in (url1, url2)]
    vs = [o[0] for o in outs]
    d = PA.field_diff(vs[0], vs[1])
    return {'two_node': True, 'tool': 'supply_lock', 'read_at': {k: at[k] for k in ('topoheight', 'height', 'floor', 'block12')},
            'nodes': at['nodes'], 'values': vs, 'match': not d, 'diff_n': len(d), 'diff': d[:200],
            'checks': [check(v, root) for v in vs]}, outs[0][1]


def export_scids(path, ids, root=ROOT):
    """the full list for audit task 3 (@FILE), one SCID per line, only OUTSIDE the repository."""
    p = Path(path).resolve()
    try:
        p.relative_to(Path(root).resolve())
        raise ValueError(f'refused: {path} is inside the repository (SCIDs never enter a tracked file)')
    except ValueError as e:
        if 'refused' in str(e):
            raise
    ids = sorted({str(s).strip().lower() for s in ids})
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text('# supply_lock SCID list (sorted); sha256 of the newline-joined list starts ' +
                 scid_digest(ids)['scids_sha256_12'] + '\n' + '\n'.join(ids) + '\n')
    os.chmod(p, 0o600)
    return p


def summary(rec):
    """the compact form gt_status embeds. Pure."""
    return {'height': rec['height'], 'mode': rec['mode'], 'locked': rec['totals']['locked'],
            'burned_held': rec['totals']['burned_held'], 'temporary': rec['totals']['temporary'],
            'K2_locked_over_supply': rec['K2']['locked_over_formula_supply'],
            'K3_burned_over_daily_emission': rec['K3']['burned_over_daily_emission'],
            'K3_burned_over_supply': rec['K3']['burned_over_formula_supply'],
            'circulating_ours_adjusted': rec['circulating']['circulating_ours_adjusted'],
            'label': rec['circulating']['label'], 'contracts': len(rec['contracts']),
            'live_pool': next(({'scid': r['scid'], 'burned': r['classes']['burned_held'], 'locked': r['classes']['locked'],
                                'pots': r['storage'].get('pots')} for r in rec['contracts']
                               if r['contract'] == 'pool' and r.get('status') == 'live'
                               and str(r.get('read_from', '')).startswith('gt_status')), None)}   # R34e: the status pool (v4), not the first live


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group()
    g.add_argument('--from-records', action='store_true')
    g.add_argument('--live', action='store_true')
    ap.add_argument('--check', action='store_true')
    ap.add_argument('--rpc', default='http://127.0.0.1:10102/json_rpc')
    ap.add_argument('--gt-home', default=os.environ.get('GT_HOME', str(Path.home() / 'derohe-persist' / 'gt-sim')))
    ap.add_argument('--scids', default='', help='extra 64-hex SCIDs (comma list), e.g. a v4 pool not yet in a run state')
    ap.add_argument('--export-scids', default=None, help='--live: write the full SCID list here (outside the repository)')
    ap.add_argument('--second-rpc', default=None, help='R34 GT-B90 (--live): node 2 (http://127.0.0.1:20102/json_rpc): both '
                    'nodes at one pinned topoheight, one record with both values in --out (required); exit 3 on a difference')
    ap.add_argument('--out', default=None)
    a = ap.parse_args(argv)
    out = Path(a.out) if a.out else OUT
    if a.second_rpc:
        if not a.live or not a.out:
            print('supply_lock: --second-rpc needs --live and --out (the two-node record never replaces the record)'); return 2
        PA = _pa()
        try:
            r2, _full = live_two(a.rpc, a.second_rpc, a.gt_home, extra_scids=[s.strip().lower() for s in a.scids.split(',') if s.strip()])
        except (PA._gtl().BelowFloor, PA.NodeMismatch) as e:
            print(f'supply_lock: refused: {e}'); return 2
        except (OSError, RuntimeError, ValueError, KeyError) as e:
            print(f'supply_lock: {type(e).__name__}: {e}'); return 2
        out.write_text(json.dumps(r2, indent=1) + '\n')
        bad = [b for c in r2['checks'] for b in c]
        print(f"supply_lock (2 nodes) at topoheight {r2['read_at']['topoheight']} (height {r2['read_at']['height']}, floor "
              f"{r2['read_at']['floor']}): " + ('identical field by field' if r2['match'] else
                                                f"REFUSED: {r2['diff_n']} field(s) differ: {r2['diff'][:4]}")
              + (f" · check FAIL {bad[:3]}" if bad else '') + f' · written {out.name}')
        return 0 if r2['match'] and not bad else 3
    if a.check:
        if not out.exists():
            print('no record'); return 3
        bad = check(json.loads(out.read_text()))
        print('supply_lock check: ' + ('PASS' if not bad else 'FAIL ' + '; '.join(bad[:6]))); return 3 if bad else 0
    prev = json.loads(out.read_text()) if out.exists() else None
    try:
        if a.live:
            rec, full = live(a.rpc, a.gt_home, prev=prev, extra_scids=[s.strip().lower() for s in a.scids.split(',') if s.strip()])
        else:
            rec, full = from_records(prev=prev), None
    except (OSError, RuntimeError, ValueError, KeyError) as e:
        print(f'supply_lock: {type(e).__name__}: {e}'); return 2
    bad = check(rec)
    if bad:
        print('supply_lock: FAIL ' + '; '.join(bad[:6])); return 3
    text = json.dumps(rec, indent=1) + '\n'
    if a.live and not a.out:
        sys.path.insert(0, str(ROOT / 'harness/kit'))
        import recordfence  # noqa: E402
        dst = recordfence.write_record(REL_OUT, text)
    else:
        tmp = out.with_suffix('.tmp')
        tmp.write_text(text)
        tmp.replace(out)
        dst = out
    if a.live and a.export_scids:
        export_scids(a.export_scids, full)
    t, k2, k3 = rec['totals'], rec['K2'], rec['K3']
    print(f"supply_lock ({rec['mode']}) height {rec['height']}: {len(rec['contracts'])} contracts · locked {t['locked']} · "
          f"burned-held {t['burned_held']} ({k3['burned_over_formula_supply']:.2e} of the formula supply, "
          f"{k3['burned_over_daily_emission']:.2e} days of emission) · temporary {t['temporary']} · K2 locked/supply "
          f"{k2['locked_over_formula_supply']:.2e} · written {dst.name}")
    return 0


if __name__ == '__main__':
    sys.exit(main())
