#!/usr/bin/env python3
"""gt_status.py — a read-only snapshot of the game's wallets, mining and contracts on mainnet (R34, GT-B38; the user
2026-11-18: "have above info also as part of dero-enhanced-game-theory.html/pdf ... a proper section").

Reads, never writes the chain or a wallet:
  DERO.GetInfo, DERO.GetSC (variables) on the node's read-only RPC (Content-Type: application/json)
  harness/runtime/gt_pool_mainnet_*.json (newest)     the pool and beacon SCIDs and each wallet's 8-byte tag
  harness/runtime/gt_cycle_mainnet_*.json (newest)    the gt_audit v2 round's contract balance (its record)
  harness/runtime/gt_earn_mainnet.json                the earn job's measured rate
  <GT_HOME>/runs/<earn run>/events.jsonl              the newest earn_balances and earn_tick events (balances, credits,
                                                      the wallet being mined)
Writes harness/runtime/gt_status_mainnet.json. Identifiers are kept as prefixes (12 hex of a SCID, 8 of a tag): the page
gate GP3 refuses full 64-hex ids and full tags, and no wallet address is read or written.

Every DERO figure is atomic (1 DERO = 100,000). The pool contract's balance is decomposed from its own storage:
balance = locked stakes (s_<tag>) + unclaimed epoch pots (P<e>, every epoch that holds one: v3 spreads each inflow
over 8 epochs, so future epochs hold pots before any claim) + burned; `decomposition_ok` records whether it holds.
Rules read from gametheory/contracts/gt_pool.bas (v3) and gametheory/contracts/r33/gt_pool.bas (v2, the R33 mainnet
pool; `ver` tells them apart): Claim e in [(e+1)·L+grace, (e+5)·L+grace); Rollover e from (e+5)·L+grace; Unlock from
since+lockh. For v3 the inflow provenance (inF, inS, outP, outC; per epoch Ff, Fs, Fr, Fp, Fo) is reported and its
identity inF + inS = burned + pots + outP + outC is checked (`provenance_ok`).

r34 WS4 (D-GT-48): the supply_lock summary (harness/runtime/gt_supply_lock_mainnet.json: locked / burned-held /
temporary DERO, K2, K3, circulating ours-adjusted with its label) rides in the record as `supply_lock`; --check
requires its label and, at the same height, that its live-pool burned / locked / pots equal this record's decomposition.
--attach-supply-lock embeds the newest supply_lock summary into the EXISTING record without touching the node (the
pipeline step after supply_lock).

  python3 -I harness/gametheory/gt_status.py [--rpc URL] [--gt-home DIR] [--earn-run NAME] [--out FILE] [--check]
                                             [--attach-supply-lock]
  python3 -I harness/gametheory/gt_status.py --second-rpc http://127.0.0.1:20102/json_rpc --out <scratch file>
      R34 GT-B90: node 1 and node 2 at ONE pinned topoheight (min tips - 8; refused below the max of both node floors,
      gtlib.node_floor); the record holds both nodes' chain-read fields (height, contracts, pending_actions) and the
      field diff; exit 3 on any difference. R34 GT-B88: the single-node read is refused under its node floor too.
exit 0 written, or the node unreachable and the previous record kept (never overwritten with a partial one), or --check
PASS · 2 node unreachable and no previous record · 3 --check failed · 1 error.
"""
import argparse, glob, json, os, re, sys, time, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
RT = ROOT / 'harness' / 'runtime'
OUT = RT / 'gt_status_mainnet.json'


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


def newest(pattern):
    fs = sorted(glob.glob(str(RT / pattern)))
    return Path(fs[-1]) if fs else None


def last_events(path, kinds):
    out = {}
    if not path.exists():
        return out
    for line in path.open():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if e.get('kind') in kinds:
            out[e['kind']] = e
    return out


def iv(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


CREDIT_KEY = re.compile(r'^w(\d+)_([0-9a-f]{16})$')


def credited_miniblocks(sv, e):
    """R35 GT-B154: the miniblocks the pool credited to members in epoch e: the sum of every w<e>_<16-hex tag>
    (gt_pool credit() adds 1 per credited miniblock), over all members, not only the tags we know. Pure."""
    return sum(iv(v) or 0 for k, v in sv.items() if (lambda m: bool(m) and int(m.group(1)) == e)(CREDIT_KEY.match(k)))


def wallets_block(tagmap, wb, cc):
    """(rows, total) of the wallets table. R35 GT-B154: 'unknown' is never encoded as 0: a balance the wallet did not
    read (None, or absent) stays None and makes the balance total None, with the unknown wallets named. Pure."""
    rows = [{'wallet': w, 'tag': tagmap[w][:8], 'balance': wb.get(w), 'mined_credited': cc.get(w)} for w in sorted(tagmap)]
    unk = sorted(w for w in tagmap if wb.get(w) is None)
    tot = {'balance': None if unk else sum(int(wb[w]) for w in tagmap), 'mined_credited': sum(v for v in cc.values() if v),
           'balance_unknown': unk}
    return rows, tot


def pool_state(sv, balance, height, tagmap):
    L, grace, lockh = iv(sv.get('epochlen')), iv(sv.get('grace')), iv(sv.get('lockh'))
    ver = iv(sv.get('ver')) or 2
    epochs = sorted({int(k[3:]) for k in sv if k.startswith('P0_')} | {int(k[1:]) for k in sv if k[:1] == 'P' and k[1:].isdigit() and iv(sv[k])})
    eps = []
    for e in epochs:
        mem = []
        for w, t in tagmap.items():
            k = f'{e}_{t}'
            if f'w{k}' in sv or f'c{k}' in sv:
                mem.append({'wallet': w, 'tag': t[:8], 'credits': iv(sv.get(f'w{k}')) or 0, 'weight': iv(sv.get(f'W{k}')) or 0,
                            'claimed': iv(sv.get(f'c{k}')) or 0})
        left = iv(sv.get(f'P{e}')) or 0
        claim_from, claim_to = (e + 1) * L + grace, (e + 5) * L + grace
        prov = {x: iv(sv.get(f'{x}{e}')) or 0 for x in ('Ff', 'Fs', 'Fr', 'Fp', 'Fo')} if ver >= 3 else None
        eps.append({'epoch': e, 'start_height': e * L, 'end_height': (e + 1) * L - 1, 'P0': iv(sv.get(f'P0_{e}')), 'left': left,
                    'provenance': prov,
                    'total_weight': iv(sv.get(f'TW{e}')) or 0,
                    # R35 GT-B154 (R35-GT29): km<e> is the TOP key's count (census(): IF c <= km THEN skip, else km = c),
                    # not the members' miniblocks; the members' count is the credits w<e>_<tag> (credit(): +1 per
                    # credited miniblock). member_miniblocks keeps its page column and now holds the credited count.
                    'top_key_miniblocks': iv(sv.get(f'km{e}')) or 0,
                    'credited_miniblocks': credited_miniblocks(sv, e), 'member_miniblocks': credited_miniblocks(sv, e),
                    'census_miniblocks': iv(sv.get(f'kn{e}')) or 0, 'members': mem,
                    'claim_window': [claim_from, claim_to - 1],
                    'phase': 'claims open' if claim_from <= height < claim_to else (('rollover open' if left else 'closed (nothing left)') if height >= claim_to else 'running'),
                    'rollover_open': height >= claim_to and left > 0})
    stakes = []
    for w, t in tagmap.items():
        s, since = iv(sv.get(f's_{t}')) or 0, iv(sv.get(f'since_{t}')) or 0
        if f'tag_{t}' not in sv and f's_{t}' not in sv:
            continue
        # v4 has no lockh: Unlock opens at the committed tier end ul_<t> (R34d round 2: since + None raised on every v4
        # pool with a stake, so gt_pool_close could not decompose a v4 pool)
        uf = (iv(sv.get(f'ul_{t}')) or 0) if ver >= 4 else since + (lockh or 0)
        stakes.append({'wallet': w, 'tag': t[:8], 'stake': s, 'since': since if s else None,
                       'unlock_from': uf if s else None, 'withdrawable': bool(s) and height >= uf})
    locked = sum(x['stake'] for x in stakes)
    left = sum(x['left'] for x in eps)
    burned = iv(sv.get('burned')) or 0
    tot = {k: iv(sv.get(k)) or 0 for k in ('inF', 'inS', 'outP', 'outC')} if ver >= 3 else None
    # v4 (GT-B86, invariant I1): the make-whole escrow inM - outM is held by the pool beside stakes, pots and burned;
    # R34d audit round 2 R2-C: gt_pool_close deposits it before the Unlocks, so the decomposition must count it
    dec = {'locked_stakes': locked, 'unclaimed_pots': left, 'burned': burned}
    if ver >= 4:
        dec['escrow_held'] = (iv(sv.get('inM')) or 0) - (iv(sv.get('outM')) or 0)
    return {'balance': balance, 'version': ver, 'params': {k: iv(sv.get(k)) for k in ('epochlen', 'grace', 'cap', 'beta', 'fee', 'pfee', 'lockh', 'mcount', 'nm', 'S', 'M', 'K', 'pcap', 'maxtx')},
            'provenance_totals': tot,
            'provenance_ok': (tot['inF'] + tot['inS'] == burned + left + tot['outP'] + tot['outC']) if tot else None,
            'members_registered': iv(sv.get('nm')), 'epochs': eps, 'stakes': stakes,
            'decomposition': dec,
            'decomposition_ok': sum(dec.values()) == balance,
            'current_epoch': height // L, 'last_epoch_with_proofs': max((e for e in epochs if f'TW{e}' in sv), default=None),
            'blocks_since_last_epoch_end': (lambda le: height - ((le + 1) * L - 1) if le is not None else None)(max((e for e in epochs if f'TW{e}' in sv), default=None))}


def _pa():
    """harness/gametheory/pool_audit.py (R34 GT-B87 shared_read_at / field_diff / node_floor_of), loaded by path"""
    import importlib.util as _iu
    sp = _iu.spec_from_file_location('pool_audit_status', Path(__file__).resolve().parent / 'pool_audit.py')
    m = _iu.module_from_spec(sp)
    sp.loader.exec_module(m)
    return m


def build(a, get=None, read_at=None):
    """the status record. get(method, params) replaces the RPC (KAT). R34 GT-B88: the read height is refused under the
    node floor (gtlib.node_floor of this node; was a static 7,498,540 that a node-2 read would have passed). R34
    GT-B90: read_at (pool_audit.shared_read_at) pins every GetSC to that topoheight and the record's height to its
    height (stableheight / hashrate / averageblocktime50 stay GetInfo's tip values, `pinned` says so)."""
    get = get or (lambda m, p=None: rpc(a.rpc, m, p))
    info = get('DERO.GetInfo')
    h = int(info['height'])
    PA = _pa()
    if read_at is not None:
        h, topo, floor = int(read_at['height']), int(read_at['topoheight']), read_at.get('floor')
    else:
        topo, floor = None, PA.node_floor_of(info, a.rpc)
    if floor is not None:
        try:
            PA._gtl().floor_check(a.rpc, h, floor=floor)
        except PA._gtl().BelowFloor as ex:
            raise RuntimeError(str(ex))
    prec = newest('gt_pool_mainnet_2*.json')
    # R34g-P3-F4: the record holds 12-hex SCID prefixes and tag labels; the full values resolve from the private run
    # states (pool_ids.resolve, --gt-home); an unresolved SCID is refused (no GetSC with a prefix)
    import importlib.util as _iu
    sp = _iu.spec_from_file_location('pool_ids', ROOT / 'harness/gametheory/pool_ids.py')
    PI = _iu.module_from_spec(sp)
    sp.loader.exec_module(PI)
    pr = PI.resolve(json.loads(prec.read_text()), 'mainnet', home=getattr(a, 'gt_home', None))
    if any(k.startswith('scids.') for k in pr['_unresolved']):
        raise RuntimeError(f"pool record {prec.name}: {pr['_unresolved']} not in the private run states")
    tagmap = pr['tags']
    rec = {'measured_at': time.strftime('%Y-%m-%dT%H:%M:%S%z'), 'network': 'mainnet', 'height': h,
           'stableheight': int(info.get('stableheight', 0)), 'network_hashrate_hs': None,
           'sources': {'pool_record': str(prec.relative_to(ROOT))}}
    if topo is not None:
        rec['pinned'] = {'topoheight': topo, 'height': h, 'tip_height': int(info['height']),
                         'note': 'GetSC read at the pinned topoheight; stableheight, hashrate and averageblocktime50 are the tip\'s'}
    # derod's "NW" figure is the difficulty itself (blockchain/blockchain.go:1227 Get_Network_HashRate returns Get_Difficulty)
    if info.get('difficulty'):
        rec['network_hashrate_hs'] = int(info['difficulty'])
        rec['network_hashrate_source'] = 'DERO.GetInfo difficulty (= derod NW, blockchain/blockchain.go:1227)'
    rec['averageblocktime50'] = info.get('averageblocktime50')
    contracts = {}
    for name, scid in pr['scids'].items():
        q = {'scid': scid, 'code': False, 'variables': True}
        if topo is not None:
            q['topoheight'] = topo
        r = get('DERO.GetSC', q)
        sv = r.get('stringkeys', {}) or {}
        c = {'scid': scid[:12], 'balance': int(r.get('balance', 0)), 'keys': len(sv)}
        if name == 'pool':
            c.update(pool_state(sv, c['balance'], h, tagmap))
        contracts[name] = c
    crec = newest('gt_cycle_mainnet_2*.json')
    if crec:
        cr = json.loads(crec.read_text())
        inst = [x for x in cr.get('calls', []) if x.get('entry') == 'install' and x.get('sc') == 'audit']
        if inst and 'audit' in (cr.get('sc_balances_atomic') or {}):
            contracts['audit_v2'] = {'scid': inst[0].get('txid_prefix', '')[:12], 'balance': cr['sc_balances_atomic']['audit'],
                                     'balance_source': 'record ' + crec.name + ' (measured at the round\'s end)',
                                     'settled': bool((cr.get('results') or {}).get('audits'))}
            rec['sources']['audit_record'] = str(crec.relative_to(ROOT))
    rec['contracts'] = contracts
    # the wallets: the earn job's own events (balances via gt-wallet, credits from DERO.GetBlock miners)
    ev = Path(a.gt_home) / 'runs' / a.earn_run / 'events.jsonl'
    le = last_events(ev, ('earn_balances', 'earn_tick'))
    bal, tick = le.get('earn_balances', {}), le.get('earn_tick', {})
    erec = RT / 'gt_earn_mainnet.json'
    er = json.loads(erec.read_text()) if erec.exists() else {}
    age = None
    if tick.get('ts'):
        age = int(time.time() - time.mktime(time.strptime(tick['ts'][:19], '%Y-%m-%dT%H:%M:%S')))
    wb, cc = bal.get('wallet_balance') or {}, bal.get('chain_credited') or {}
    rec['wallets'], rec['wallets_total'] = wallets_block(tagmap, wb, cc)
    rec['wallets_measured_at'] = bal.get('ts')
    rec['mining'] = {'earn_job_running': age is not None and age < 600, 'last_tick': tick.get('ts'), 'last_tick_age_s': age,
                     'wallet': tick.get('mining'), 'tag': tagmap.get(tick.get('mining'), '')[:8] or None,
                     'measured_dero_per_day': er.get('measured_dero_per_day'), 'measured_hours': er.get('measured_hours'),
                     'rate_counter': er.get('rate_counter'),
                     'pool_credit': 'none until a block is proven in the pool (no proofs since the last epoch)'}
    rec['sources']['earn_record'] = 'harness/runtime/gt_earn_mainnet.json'
    rec['sources']['earn_events'] = 'the earn job events.jsonl (operator machine)'
    p = contracts.get('pool', {})
    pend = []
    for s in p.get('stakes', []):
        if s['withdrawable']:
            pend.append(f"{s['wallet']} stake {s['stake']} atomic is withdrawable (Unlock) since height {s['unlock_from']}")
    ro = [e for e in p.get('epochs', []) if e['rollover_open']]
    if ro:
        pend.append(f"unclaimed pots {sum(e['left'] for e in ro)} atomic of epochs {', '.join(str(e['epoch']) for e in ro)} await Rollover into a running epoch")
    rec['pending_actions'] = pend
    attach_supply_lock(rec)
    return rec


def attach_supply_lock(rec, path=None):
    """r34 WS4: embed the supply_lock summary (no RPC); returns True when one was attached."""
    sl = Path(path) if path else RT / 'gt_supply_lock_mainnet.json'
    if not sl.exists():
        return False
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import supply_lock
    rec['supply_lock'] = supply_lock.summary(json.loads(sl.read_text()))
    rec.setdefault('sources', {})['supply_lock'] = 'harness/runtime/gt_supply_lock_mainnet.json'
    return True


TWO_NODE_FIELDS = ('height', 'contracts', 'pending_actions')     # the chain-read fields; the rest is local files / time


def build_two(a, call=None, settle=None):
    """R34 GT-B90: the status on node 1 (a.rpc) and node 2 (a.second_rpc) at ONE pinned topoheight
    (pool_audit.shared_read_at: refused below the max of both node floors, or when the nodes name different blocks
    there). One record: node 1's status, both nodes' chain-read values (TWO_NODE_FIELDS), the field diff and match."""
    call = call or rpc
    PA = _pa()
    at = PA.shared_read_at([a.rpc, a.second_rpc], call, settle=PA.SETTLE if settle is None else settle)
    recs = [build(argparse.Namespace(**dict(vars(a), rpc=u)), get=lambda m, p=None, u=u: call(u, m, p), read_at=at)
            for u in (a.rpc, a.second_rpc)]
    vals = [{k: r.get(k) for k in TWO_NODE_FIELDS} for r in recs]
    d = PA.field_diff(vals[0], vals[1])
    return {'two_node': True, 'tool': 'gt_status', 'read_at': {k: at[k] for k in ('topoheight', 'height', 'floor', 'block12')},
            'nodes': at['nodes'], 'fields': list(TWO_NODE_FIELDS), 'values': vals, 'match': not d, 'diff_n': len(d),
            'diff': d[:200], 'status': recs[0], 'checks': [check(r) for r in recs]}


def proofs_gate(rec):
    """R36 GT-B141 (R35-GT16): (ok, why) of the proofs-freshness gate: while the earn job runs (it tag-mines for the
    pool), the pool must hold proofs of the current or the previous epoch (last_epoch_with_proofs >= current_epoch - 1);
    a tagged miner with no prover following earns nothing (idle since epoch 19,855 in R35). Not judged (ok) while the
    earn job is not running. A pool without a current_epoch fails closed. Pure."""
    p = (rec.get('contracts') or {}).get('pool') or {}
    running = bool((rec.get('mining') or {}).get('earn_job_running'))
    if not running:
        return True, 'earn job not running: the gate is not judged'
    cur, last = p.get('current_epoch'), p.get('last_epoch_with_proofs')
    if cur is None:
        return False, 'proofs gate: no current_epoch in the pool status'
    if last is None or int(last) < int(cur) - 1:
        return False, (f'proofs gate: the earn job tag-mines but the last epoch with proofs is {last} at current epoch '
                       f'{cur} (needs >= {int(cur) - 1}): start the proof follower (harness/gametheory/follower.py)')
    return True, f'proofs gate: last epoch with proofs {last} >= {int(cur) - 1}'


def check(rec, proofs=False):
    p = rec.get('contracts', {}).get('pool', {})
    bad = []
    if not p.get('decomposition_ok'):
        bad.append('pool balance != stakes + pots + burned')
    if p.get('provenance_ok') is False:
        bad.append('pool provenance: inF + inS != burned + pots + outP + outC')
    if any(w.get('balance') is None for w in rec.get('wallets', [])):
        bad.append('a wallet balance is missing')
    sl = rec.get('supply_lock')
    if sl is not None:
        if 'formula total_supply never drops' not in str(sl.get('label')):
            bad.append("supply_lock summary without its label 'formula total_supply never drops'")
        lp, dec = sl.get('live_pool') or {}, p.get('decomposition') or {}
        if sl.get('height') == rec.get('height') and lp and lp.get('scid') == p.get('scid') and \
                (lp.get('burned'), lp.get('locked'), lp.get('pots')) != (dec.get('burned'), dec.get('locked_stakes'), dec.get('unclaimed_pots')):
            bad.append(f'supply_lock live pool {lp} != the pool decomposition {dec} at the same height')
    blob = json.dumps(rec)
    import re
    if re.search(r'(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])', blob) or re.search(r'\bdero1[0-9a-z]{50,}', blob) or '/Users/' in blob:
        bad.append('a full id, an address or a local path in the record')
    if proofs:                                          # R36 GT-B141: --proofs-gate (the follower's gate)
        ok, why = proofs_gate(rec)
        if not ok:
            bad.append(why)
    return bad


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--rpc', default='http://127.0.0.1:10102/json_rpc')
    ap.add_argument('--gt-home', default=os.environ.get('GT_HOME', str(Path.home() / 'derohe-persist' / 'gt-sim')))
    ap.add_argument('--earn-run', default='r32-mainnet-earn')
    ap.add_argument('--out', default=str(OUT))
    ap.add_argument('--check', action='store_true')
    ap.add_argument('--proofs-gate', action='store_true', help='R36 GT-B141: with --check, also FAIL while the earn job runs '
                    'and the pool has no proofs of the current or previous epoch (last_epoch_with_proofs >= current - 1)')
    ap.add_argument('--attach-supply-lock', action='store_true')
    ap.add_argument('--second-rpc', default=None, help='R34 GT-B90: node 2 (http://127.0.0.1:20102/json_rpc): both nodes at '
                    'one pinned topoheight; the two-node record goes to --out (required, never the status record); exit 3 on a difference')
    a = ap.parse_args(argv)
    out = Path(a.out)
    if a.second_rpc:
        if Path(a.out).resolve() == OUT.resolve():
            print('--second-rpc needs --out <scratch file> (the two-node record never replaces the status record)'); return 1
        PA = _pa()
        try:
            r2 = build_two(a)
        except (OSError, RuntimeError, PA.NodeMismatch) as e:
            print(f'refused or unreachable: {e}'); return 2
        out.write_text(json.dumps(r2, indent=1) + '\n')
        bad = [b for c in r2['checks'] for b in c]
        print(f"gt_status (2 nodes) at topoheight {r2['read_at']['topoheight']} (height {r2['read_at']['height']}): "
              + ('identical field by field' if r2['match'] else f"REFUSED: {r2['diff_n']} field(s) differ: {r2['diff'][:4]}")
              + (f' · check FAIL {bad[:3]}' if bad else '') + f' · written {out.name}')
        return 0 if r2['match'] and not bad else 3
    if a.attach_supply_lock:
        if not out.exists():
            print('no record'); return 3
        rec = json.loads(out.read_text())
        if not attach_supply_lock(rec):
            print('no supply_lock record'); return 3
        bad = check(rec)
        if bad:
            print('FAIL ' + '; '.join(bad)); return 3
        tmp = out.with_suffix('.tmp')
        tmp.write_text(json.dumps(rec, indent=1) + '\n')
        tmp.replace(out)
        print(f"supply_lock summary attached to {out.name}: {rec['supply_lock']}"); return 0
    if a.check:
        if not out.exists():
            print('no record'); return 3
        bad = check(json.loads(out.read_text()), proofs=a.proofs_gate)
        print('ok' if not bad else 'FAIL ' + '; '.join(bad)); return 3 if bad else 0
    try:
        rec = build(a)
    except (OSError, RuntimeError) as e:
        if out.exists():                         # the page keeps the previous snapshot, dated; the pipeline goes on
            print(f'node unreachable or refused ({e}); previous record kept ({json.loads(out.read_text()).get("measured_at")})'); return 0
        print(f'node unreachable or refused ({e}); no previous record'); return 2
    bad = check(rec)
    if bad:
        print('FAIL ' + '; '.join(bad)); return 3
    tmp = out.with_suffix('.tmp')
    tmp.write_text(json.dumps(rec, indent=1) + '\n')
    tmp.replace(out)
    p = rec['contracts']['pool']
    print(f"written {out.name}: height {rec['height']}, pool {p['balance']} = {p['decomposition']}, wallets {rec['wallets_total']}, "
          f"mining {rec['mining']['wallet']}, pending {len(rec['pending_actions'])}")
    return 0


if __name__ == '__main__':
    sys.exit(main())
