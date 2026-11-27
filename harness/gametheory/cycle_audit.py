#!/usr/bin/env python3
"""r32 run-9: audit one mainnet game-theory cycle record against the chain (read-only RPC 10102) and the earn log.

Why: the first full mainnet cycle (2026-11-15 08:58-10:26) was recorded by a cycle build that (a) counted a drawn
round as a settled game even when only one wallet had entered (rounds 3-5: m2's Enter missed the commit window), and
(b) reported payoffs that include the mining credited to the same wallets during the cycle. This tool re-derives both
from evidence, without trusting the record's own verdict:
  entrants per round  DERO.GetSC(prize).n<r>                       (the contract's own counter)
  mined in the window the earn log's chain_credited at the last tick before cycle_start and the first after the record
  net game payoff     payoff_atomic - mined                         (a closed game sums to -fees; the check is printed)
  game_settled        gt_cycle.game_settled(rounds + entrants, players)

usage: python3 -I harness/gametheory/cycle_audit.py --record harness/runtime/gt_cycle_mainnet_<ts>.json [--write]
                                                  [--daemon 127.0.0.1:20102]   (R34 GT-B92: the chain side on node 2;
       its window is refused under that node's floor, gtlib.node_floor, R34 GT-B88)
       python3 -I harness/gametheory/cycle_audit.py --record <outbox>/harness/runtime/gt_cycle_sim_<ts>.json   (r34: a sim
       record is audited against the sim daemon of gtlib.NETWORKS, its wallets opened with --testnet; no earn log needed)
  without --write it prints the audit and writes nothing (lesson 14: a live job never rewrites tracked records);
  --write stores harness/runtime/gt_cycle_audit_mainnet.json, which G36 requires for game_settled.

r34c GT-B53: the prize counters are read with keysprefix 'n' in pages (harness/gametheory/sc_node_read.py read_vars)
instead of one unbounded dump of the whole contract, and `installed` must be true (an unknown SCID answers status OK
with an empty contract). The audit also carries `node_counters`: the node's own per-SCID call, error and revert
counts for every contract of the run (sc_scid_* on the daemon's /metrics, glue/dvmobs/scid_r34.go). These are counted
by the node since it started; they are not inferred from balances. `--no-metrics` leaves them out; an unreachable
/metrics is recorded as an error, it does not fail the audit.
"""
import argparse, json, sys, types, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent


def _lib():
    """the playbook modules, imported on use (r32 pipeline run 8, TK1: --help runs in a sandboxed clone without them)"""
    sys.path.insert(0, str(ROOT / 'playbooks'))
    import gt_cycle, gtlib  # noqa: E401
    return gt_cycle, gtlib

OUT = ROOT / 'harness/runtime/gt_cycle_audit_mainnet.json'
SUM_TOL = 100   # atomic: mining ticks are one minute apart, so the window edges may differ by a fraction of a share


class _ReadCounts(list):
    """R34 GT-B93: the rpc_read log of this audit, counted per method@node (the counts survive rpc_read's log trim)"""

    def __init__(self):
        super().__init__()
        self.counts = {}

    def append(self, e):
        k = f"{e.get('method')}@{e.get('node')}"
        self.counts[k] = self.counts.get(k, 0) + 1
        super().append(e)


READS = _ReadCounts()


def read_provenance(counts, declared):
    """R35 GT-B132 (R35-GT7): which node answered the failover reads of one audit. counts: {'method@node': n} (the
    _ReadCounts tally; failed reads name node None); declared: the host:port the record names as its chain side.
    {'reads_by_node': {node: n}, 'reads_failed': n, 'nodes_answered': [...], 'mixed': bool, 'single_source': bool}:
    mixed is True when any read was answered by a node other than `declared` (node 1 failed for a while and node 2
    answered): the audit then mixes two nodes' views and is NOT proven single-source. Pure."""
    by, failed = {}, 0
    for k, n in (counts or {}).items():
        node = k.rsplit('@', 1)[-1] if '@' in k else None
        if node in (None, 'None'):
            failed += int(n)
            continue
        by[node] = by.get(node, 0) + int(n)
    mixed = any(nd != declared for nd in by)
    return {'reads_by_node': dict(sorted(by.items())), 'reads_failed': failed, 'nodes_answered': sorted(by),
            'mixed': mixed, 'single_source': bool(by) and not mixed}


def mixed_source(au):
    """True when a written audit is marked mixed-source (daemon.mixed), or its failover tally names a node other than
    its declared daemon.rpc (an audit written before R35 carries only the tally). Pure."""
    d = (au or {}).get('daemon') or {}
    if d.get('mixed') is True:
        return True
    fr = d.get('failover_reads')
    return bool(fr) and read_provenance(fr, d.get('rpc'))['mixed']


def rpc(m, p, network='mainnet', daemon=None, failover=False):
    """read-only JSON-RPC to the daemon of `network` (r34 pre-flight: was always the mainnet node, so a sim record was
    audited against mainnet state); R34 GT-B92: `daemon` (host:port, --daemon) reads another node of that network,
    e.g. node 2 (127.0.0.1:20102). R34 GT-B93: failover=True (mainnet, no --daemon) sends the four failover read
    methods through gtlib.rpc_read (node 1, then node 2 on an error; every call logged with the node that answered); an
    explicit daemon is never failed over (the re-read must come from THAT node)."""
    gtlib = _lib()[1]
    if failover and not daemon and network == 'mainnet' and m in gtlib.READ_FAILOVER_METHODS:
        return gtlib.rpc_read(m, p, log=READS)
    if daemon:      # R34 GT-B92: the given node of this network (the network table's entry is node 1 on mainnet)
        gtlib = types.SimpleNamespace(NETWORKS={network: {'daemon': daemon}})
    r = urllib.request.Request(f"http://{gtlib.NETWORKS[network]['daemon']}/json_rpc",
                               json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': m, 'params': p}).encode(),
                               {'Content-Type': 'application/json'})
    return json.load(urllib.request.urlopen(r, timeout=60))['result']


def mined_window(earn_rows, t_start, t_end):
    """mining credited per wallet between the last earn tick at/before t_start and the first at/after t_end. The earn
    counters (chain_credited) are cumulative SINCE EACH LAUNCH of the earn job: r32a (2026-11-15 23:09) restarted it
    mid-cycle and the single subtraction went wrong. Now consecutive ticks are summed; a counter that went DOWN marks a
    relaunch and that tick's value counts from 0 (credits between the old job's last tick and the relaunch's start are
    not seen: `resets` says how often that happened). r34 CRIT-06: a tick that names its launch (gt_earn since r34)
    marks a relaunch by a CHANGED launch id, exactly; the counter-drop rule stays for older ticks only (it misses a
    relaunch whose new counter already passed the old value). (None, None) when no tick bounds the window yet."""
    ticks = sorted((r for r in earn_rows if r.get('kind') == 'earn_tick' and isinstance(r.get('chain_credited'), dict)),
                   key=lambda r: r['ts'])
    a = [i for i, r in enumerate(ticks) if r['ts'] <= t_start]
    b = [i for i, r in enumerate(ticks) if r['ts'] >= t_end]
    if not a or not b:
        return None, None
    seg = ticks[a[-1]:b[0] + 1]
    mined, resets = {}, 0
    for p, q in zip(seg, seg[1:]):
        reset = any(int(q['chain_credited'].get(w, 0)) < int(p['chain_credited'].get(w, 0)) for w in p['chain_credited'])
        if p.get('launch') and q.get('launch'):          # r34 CRIT-06: launch ids decide exactly
            reset = launch_reset(p, q)
        resets += reset
        for w, v in q['chain_credited'].items():
            d = int(v) - (0 if reset else int(p['chain_credited'].get(w, 0)))
            mined[w] = mined.get(w, 0) + max(0, d)
    return mined, (seg[0]['height'], seg[-1]['height'], resets)


def launch_reset(p, q):
    """True when tick q starts a new count after tick p: a different launch id when both name one (r34), else the
    counter went down for some wallet (the pre-r34 rule). Pure."""
    if p.get('launch') and q.get('launch'):
        return p['launch'] != q['launch']
    return any(int(q['chain_credited'].get(w, 0)) < int(p['chain_credited'].get(w, 0)) for w in p['chain_credited'])


def chain_rate(earn_rows, counter=None):
    """r34 CRIT-06: the measured earn rate from the CHAIN-derived, fee-inclusive counter only: {'atomic': {wallet: sum},
    'hours', 'ticks', 'launches', 'counter'} over the earn_tick rows that name `counter` (default gtlib.EARN_COUNTER),
    summed per launch (each launch counts from 0). Ticks of the old reward // 10 counter (no `counter` field) are
    refused: None when no tick of this counter exists, so a caller never falls back to them. Pure."""
    want = counter or _lib()[1].EARN_COUNTER
    ticks = sorted((r for r in earn_rows if r.get('kind') == 'earn_tick' and r.get('counter') == want
                    and isinstance(r.get('chain_credited'), dict) and r.get('launch')), key=lambda r: r['ts'])
    if len(ticks) < 2:
        return None
    last = {}
    for t in ticks:
        last[t['launch']] = t                 # each launch's counter is cumulative from its own start
    atomic = {}
    for t in last.values():
        for w, v in t['chain_credited'].items():
            atomic[w] = atomic.get(w, 0) + int(v)
    import datetime as _dt
    first = {}
    for t in ticks:
        first.setdefault(t['launch'], t)
    secs = sum((_dt.datetime.fromisoformat(last[k]['ts']) - _dt.datetime.fromisoformat(first[k]['ts'])).total_seconds()
               for k in last)
    return {'atomic': atomic, 'hours': round(secs / 3600, 4), 'ticks': len(ticks), 'launches': len(last), 'counter': want}


def chain_floor(rpc_fn, network, daemon='node'):
    """R34 GT-B88: the read floor of the audited node on mainnet (gtlib.node_floor = max(PRUNED_FLOOR, its GetInfo
    prunedheight)); None on sim / testnet (no pruned floor there)."""
    if network != 'mainnet':
        return None
    return _lib()[1].node_floor(daemon, rpc=lambda hp, m, p=None: rpc_fn(m, p))


def chain_mined(rpc_fn, lo, hi, addrs, floor=None):
    """mining credited per wallet over heights [lo, hi] from the chain, by the consensus split: each normal miniblock
    is paid full_reward // len(miniblocks) with full_reward = base reward + the block's tx fees (process_miner_
    transaction; reward_intel.split RW13-RW18); the final share of a 10-miniblock block is the integrator's. r32a step 5:
    reward // 10 missed the fees of the blocks that carried our own SC calls (m1: 420 atomic over the window). The
    miners come from DERO.GetBlock, the fees from DERO.GetBlockHeadersRange (by topoheight, <= 100 per call).
    Addresses stay in memory. Pure apart from rpc_fn.
    R34 GT-B88: floor (chain_floor) refuses a window starting under the node floor (gtlib.BelowFloor), nothing read."""
    if floor is not None:
        _lib()[1].floor_check('the audited node', lo, floor=floor)
    by_addr = {a: w for w, a in addrs.items()}
    out = {w: 0 for w in addrs}
    blocks = [rpc_fn('DERO.GetBlock', {'height': h})['block_header'] for h in range(lo, hi + 1)]
    fees = {}
    topos = sorted(int(b.get('topoheight', 0)) for b in blocks)
    i = 0
    while i < len(topos):
        s, e = topos[i], min(topos[i] + 99, topos[-1])
        for hd in rpc_fn('DERO.GetBlockHeadersRange', {'start_topoheight': s, 'end_topoheight': e}).get('headers') or []:
            if hd.get('fees') is not None:          # r34 INF-P19: a null fee is unknown, never 0
                fees[int(hd.get('topoheight', -1))] = int(hd['fees'])
        while i < len(topos) and topos[i] <= e:
            i += 1
    unknown = 0
    for bh in blocks:
        ms = bh.get('miners') or []
        if not ms:
            continue
        if int(bh.get('topoheight', -1)) not in fees:      # r34 INF-P19: unknown, unless no miniblock is ours
            unknown += any(m in by_addr for m in (ms[:-1] if len(ms) == 10 else ms))
            continue
        share = (int(bh.get('reward', 0)) + fees.get(int(bh.get('topoheight', -1)), 0)) // len(ms)
        for m in (ms[:-1] if len(ms) == 10 else ms):
            if m in by_addr:
                out[by_addr[m]] += share
    if unknown:
        raise ValueError(f'chain_mined: the fees of {unknown} block(s) with our miniblocks are unknown (no header fee)')
    return out


def wallet_addresses(names, network='mainnet'):
    """{wallet: address} via `gt-wallet address` (its own ban guard runs; never printed or written). {} on any failure."""
    import os, subprocess
    gtlib = _lib()[1]
    out = {}
    for n in names:
        db, pf = gtlib.WALLETS / network / f'{n}.db', gtlib.WALLETS / network / f'{n}.pass'
        if not (db.exists() and pf.exists()):
            return {}
        flag = '--testnet' if gtlib.NETWORKS[network]['testnet'] else '--mainnet-confirm'     # r34: a sim wallet is a testnet one
        r = subprocess.run([str(gtlib.BIN / 'gt-wallet'), 'address', '--file', str(db), flag], capture_output=True,
                           text=True, env=dict(os.environ, GT_WALLET_PASSWORD=pf.read_text().strip()), timeout=300)
        if r.returncode != 0:
            return {}
        out[n] = json.loads(r.stdout.strip().splitlines()[-1])['address']
    return out


def audit_network(rec, given=None):
    """r34 pre-flight: the network a cycle record is audited on: the one given, else the record's own; a mismatch or
    an unknown network raises (a sim record is never audited against the mainnet node). Pure."""
    own = str(rec.get('network') or 'mainnet')
    net = given or own
    if net != own:
        raise SystemExit(f'the record was played on {own}, not {net}')
    if net not in ('sim', 'testnet', 'mainnet'):         # R35 GT-B134: + testnet
        raise SystemExit(f'unknown network {net}')
    return net


def chain_windows(rec, heights=None):
    """{wallet: (lo, hi)} the chain heights whose mining belongs in the cycle's payoff (r34 sim pre-flight). A balance
    read at wallet height h already holds block h's rewards, so the window is (start, end]: lo = start + 1. The R33 rule
    [start_height, end_height] counted the start block's miniblocks once more (sim fast cycle 2026-11-19: 7 miniblocks,
    43,050 atomic, exactly the sum-check gap). Per wallet from rec['wallet_heights'] (the wallet's own height at each
    balance read, r34) when present, else the daemon heights start_height / end_height, else the earn-log bounds. {} when
    nothing bounds it. Pure."""
    wh = rec.get('wallet_heights') or {}
    out = {}
    for w in rec.get('wallets') or []:
        lo = (wh.get('start') or {}).get(w) or rec.get('start_height') or (heights[0] if heights else None)
        hi = (wh.get('end') or {}).get(w) or rec.get('end_height') or (heights[1] if heights else None)
        if lo and hi:
            out[w] = (int(lo) + 1, int(hi))
    return out


def sc_kept(rec):
    """the DERO the played contracts kept over the cycle (end - start SC balances; v3 contracts hold what they burn, e.g.
    the gt_prize v3.1 entry fee, and a treasury), or None for a record without sc_balances_start_atomic (pre-r34: the sum
    check is then -fees alone). A contract absent at the start (installed by the cycle) started at 0. Pure."""
    st, en = rec.get('sc_balances_start_atomic'), rec.get('sc_balances_atomic')
    if st is None or en is None:
        return None
    return sum(int(v) for v in en.values()) - sum(int(st.get(k, 0)) for k in en)


def played(rec):
    """r34 WS3 (GT-B61): the contracts this cycle played = the contracts its recorded calls touched (an install
    included). A record without a calls list keeps the legacy rule (every end balance counts). The audit-only cycle of
    2026-11-20 (run r34-mainnet-v3, --contracts audit) recorded attest/prize/service with start 0 (never read) and their
    real end balances (an outsider's open bond on attest, our earlier prize/service balances), so 37,880 atomic it never
    touched were counted as kept. Pure."""
    en = rec.get('sc_balances_atomic') or {}
    if rec.get('calls') is None:
        return set(en)
    return {c.get('sc') for c in rec['calls'] if c.get('sc') in en}


def external_net(rec, flows):
    """r34 WS3 (GT-B61): the third-party DERO that stayed in the played contracts over the cycle window
    (start_height, end_height]: sum of dero_in at a height in the window minus dero_out with an out_height in the window
    (an outflow without a height is not counted: the contract still held it at the record's end, as the R34 v3 cycle
    showed, gap exactly the outside c3 bond 12,300). flows: [{contract, height, dero_in, dero_out, out_height}] already
    restricted to this run's contracts (main() matches the SCID prefixes). Pure."""
    lo, hi = int(rec.get('start_height') or 0), int(rec.get('end_height') or 0)
    pl = played(rec)
    tot = 0
    for f in flows or []:
        if f.get('contract') not in pl:
            continue
        if f.get('height') is not None and lo < int(f['height']) <= hi:
            tot += int(f.get('dero_in') or 0)
        if f.get('out_height') is not None and lo < int(f['out_height']) <= hi:
            tot -= int(f.get('dero_out') or 0)
    return tot


def kept_split(rec, flows=None):
    """(ours, all, external, not_played) of the contracts' kept DERO: all = end - start over the played contracts;
    ours = all - external_net. (None, None, 0, []) for a record without start balances. Pure."""
    st, en = rec.get('sc_balances_start_atomic'), rec.get('sc_balances_atomic')
    if st is None or en is None:
        return None, None, 0, []
    pl = played(rec)
    allk = sum(int(en[k]) - int(st.get(k, 0)) for k in en if k in pl)
    ext = external_net(rec, flows)
    return allk - ext, allk, ext, sorted(k for k in en if k not in pl)


def detection(rec):
    """r34 WS3: per audit round the node diversity its answers came from (gt_cycle records a fingerprint per auditor
    node: audit_tasks.node_fingerprint); a round is detection-capable only when nodes_distinct >= 2 (one node computing
    every answer cannot detect a fork, an eclipse or a corrupt state of that node). Pure."""
    sys.path.insert(0, str(ROOT / 'harness/gametheory'))
    import audit_tasks as AT  # noqa: E402
    out = []
    for x in (rec.get('results') or {}).get('audits') or []:
        d = x.get('detection')
        if isinstance(d, dict) and 'nodes_distinct' in d:
            # R34 GT-B102 (gt_cycle since r34h): the round's own entry; x['nodes'] holds the REVEALERS only (the sponsor is
            # sponsor_node) and chain_agree covers every node read, so it is taken as written, never recomputed here
            n = int(d.get('nodes_distinct') or 0)
            out.append({'audit_round': x.get('audit_round'), 'task': x.get('task'), 'nodes_distinct': n,
                        'chain_agree': d.get('chain_agree'), 'weak_distinct': d.get('weak_distinct'),
                        'detection_capable': bool(d.get('detection_capable')) and n >= 2 and d.get('chain_agree') is True,
                        'source': 'record detection entry'})
            continue
        fps = list((x.get('nodes') or {}).values())     # an older record (no detection entry): recomputed as before
        n = AT.nodes_distinct(fps)
        out.append({'audit_round': x.get('audit_round'), 'task': x.get('task'), 'nodes_distinct': n,
                    'chain_agree': AT.chain_agree(fps) if fps else None, 'detection_capable': n >= 2})
    return out


def audit(rec, cycle_events, earn_rows, prize_vars, chain=None, external=None):
    t_start = next((e['ts'] for e in reversed(cycle_events) if e.get('kind') == 'cycle_start' and e['ts'] <= rec['measured_at']), None)
    rounds = []
    for x in rec['results'].get('m3_rounds') or []:
        rounds.append(dict(x, entrants=int(prize_vars.get(f"n{x['round']}", 0))))
    players = len(rec['wallets'])
    mined, heights = mined_window(earn_rows, t_start or '', rec['measured_at'])
    src = 'earn-log'
    if chain is not None:          # chain(lo, hi) -> {wallet: atomic}: the headers decide, the earn ticks only bound it
        win = chain_windows(rec, heights)
        if win:
            got, mined = {}, {}
            for w, (lo, hi) in win.items():
                if (lo, hi) not in got:
                    got[(lo, hi)] = chain(lo, hi)
                mined[w] = got[(lo, hi)].get(w, 0)
            src = 'chain'
            heights = (min(x[0] for x in win.values()), max(x[1] for x in win.values()), heights[2] if heights else 0)
    net = {w: rec['payoff_atomic'][w] - mined.get(w, 0) for w in rec['wallets']} if mined is not None else None
    fees = int(rec['fees_total_atomic'])
    kept, kept_all, kept_ext, not_played = kept_split(rec, external)      # r34 WS3 GT-B61: ours only
    det = detection(rec)
    return {'record': rec.get('_path'), 'measured_at': rec['measured_at'], 'players': players, 'rounds': rounds,
            'genuine_rounds': [x['round'] for x in rounds if x['entrants'] >= players and x.get('drawn') == 1],
            'solo_rounds': [x['round'] for x in rounds if x['entrants'] < players],
            'game_settled': _lib()[0].game_settled(rounds, players),
            'payoff_atomic': rec['payoff_atomic'], 'mined_in_window_atomic': mined, 'window_heights': heights, 'mined_source': src,
            'net_game_payoff_atomic': net, 'fees_total_atomic': fees,
            'audit_rounds': len((rec.get('results') or {}).get('audits') or []), 'detection': det,
            'nodes_distinct': min((d['nodes_distinct'] for d in det), default=None),
            'sum_check': None if net is None else {'sum_net': sum(net.values()), 'minus_fees': -fees, 'sc_kept': kept,
                                                   'sc_kept_all': kept_all, 'sc_kept_external': kept_ext,
                                                   'not_played': not_played,
                                                   'ok': abs(sum(net.values()) + fees + (kept or 0)) <= SUM_TOL}}


def external_flows(network, rdir, runtime=None):
    """r34 WS3 (GT-B61): the outside accounts' actions on THIS run's contracts, from harness/runtime/gt_external_<net>.json
    (gt_external.py: contract, 12-hex SCID prefix, height, dero_in, dero_out), matched by the run state's SCID prefixes
    (private, in memory). [] when either is missing."""
    try:
        st = json.loads((Path(rdir) / 'state.json').read_text())
        ex = json.loads((Path(runtime or ROOT / 'harness/runtime') / f'gt_external_{network}.json').read_text())
    except (OSError, ValueError):
        return []
    pre = {str(v)[:12]: k for k, v in (st.get('scids') or {}).items()}
    out = []
    for e in ex.get('externals') or []:
        for x in e.get('actions') or []:
            if pre.get(str(x.get('scid'))[:12]) == x.get('contract'):
                out.append({'contract': x['contract'], 'height': x.get('height'), 'dero_in': x.get('dero_in'),
                            'dero_out': x.get('dero_out'), 'out_height': x.get('out_height')})
    return out


def _scread():
    """harness/gametheory/sc_node_read.py (r34c GT-B53), loaded by path: next to this file, else under the working
    directory or on sys.path (a KAT runs a mutated copy of this file from a temporary directory)"""
    import importlib.util as _iu
    here = Path(__file__).resolve().parent / 'sc_node_read.py'
    cands = [here, Path.cwd() / 'harness/gametheory/sc_node_read.py'] + [Path(x) / 'sc_node_read.py' for x in sys.path if x]
    sp = _iu.spec_from_file_location('sc_node_read', next((c for c in cands if c.is_file()), here))
    m = _iu.module_from_spec(sp)
    sp.loader.exec_module(m)
    return m


def node_counters_block(scr, metrics_url, scids, text=None):
    """r34c GT-B53: {label: {tracked, invoke_ok, invoke_error, reverts, reverts_by_reason}} from the node's /metrics, or
    {'error': ...} when it cannot be read. Labels only: no SCID enters the record."""
    try:
        got = scr.node_counters(metrics_url, scids, text=text)
    except OSError as ex:
        return {'error': f'/metrics unreadable: {type(ex).__name__}'}
    return {k: {'tracked': v['tracked'], 'invoke_ok': v['calls']['invoke']['ok'], 'invoke_error': v['calls']['invoke']['error'],
                'reverts': v['reverts_total'], 'reverts_by_reason': v['reverts']} for k, v in sorted(got.items())}


def g36_game(scid, net, out):
    """R34 GT-B121 (pipeline run 5l, 2026-11-23): the file G36 reads (OUT) holds the audit of a mainnet cycle that PLAYED
    the prize game. r33 3c keyed it on the run having a prize contract, so the five audit-only cycles of r34e-mainnet-v4
    (rounds 0, prize not played) overwrote the settled game's audit (20261121T010441, 5/5 genuine) and G36 failed."""
    np_ = (out.get('sum_check') or {}).get('not_played')
    played = isinstance(np_, list) and 'prize' not in np_       # no sum_check: not a proven game
    # R35 B390 (CR-5): a PLAYED cycle is G36's input only when its own audit proves it: settled (a round drawn with every
    # player entered), at least one genuine round, and payoffs that balance (sum_check.ok is True). An all-solo or
    # unbalanced newer cycle would otherwise overwrite the settled game's audit (the GT-B121 class); its per-record
    # audit is still written, and gt_gate.g36 still matches the file's record against the cycle's evidence.
    proven = out.get('game_settled') is True and isinstance(out.get('genuine_rounds'), list) \
        and bool(out.get('genuine_rounds')) and (out.get('sum_check') or {}).get('ok') is True
    return bool(scid) and net == 'mainnet' and bool(out.get('rounds')) and played and proven


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--record', required=True)
    ap.add_argument('--run', default=None, help='the cycle run (default: the record\'s own "run"; r32a: the pipeline passed none and the R32 run was read for a ladder record)')
    ap.add_argument('--earn-run', default='r32-mainnet-earn')
    ap.add_argument('--network', choices=['sim', 'testnet', 'mainnet'], default=None,
                    help='r34: the network the record was played on (default: the record\'s own "network")')
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--no-metrics', action='store_true', help='r34c: leave out the node\'s per-SCID /metrics counters')
    ap.add_argument('--daemon', default=None, help='R34 GT-B92: the node whose chain side is read (host:port; default the '
                    'network\'s daemon, node 1 on mainnet; node 2 = 127.0.0.1:20102, its floor 7,930,057 refuses older windows)')
    ap.add_argument('--pin', action='store_true', help='R35 GT-B132: read the network daemon only (no failover to node 2): '
                    'the pinned re-read that makes a mixed-source audit single-source again (--write allowed)')
    a = ap.parse_args(argv)
    gtlib = _lib()[1]
    if a.write and a.daemon:
        # R34 GT-B92: a re-read on another node is printed (redirect it to a scratch file), never written over the
        # node-1 audit G36 reads
        print('refused: --write with --daemon (the re-read is printed only; the written audit is the network daemon\'s)')
        return 2
    rp = Path(a.record)
    rec = json.loads((rp if rp.is_absolute() else ROOT / rp).read_text())
    rec['_path'] = str(rp) if not rp.is_absolute() else f'harness/runtime/{rp.name}'   # r34 INF-H4: an outbox record keeps its tree name
    net = audit_network(rec, a.network)
    rdir = gtlib.GT_HOME / 'runs' / (a.run or rec.get('run') or 'r32-mainnet-cycle')
    scid = json.loads((rdir / 'state.json').read_text())['scids'].get('prize')   # r33 3c: an audit-only run has no prize
    ev = [json.loads(l) for l in (rdir / 'events.jsonl').read_text().splitlines() if l.strip()]
    ef = gtlib.GT_HOME / 'runs' / a.earn_run / 'events.jsonl'
    # r34: a sim cycle has no earn job; the chain alone then decides the mined window
    earn = [json.loads(l) for l in ef.read_text().splitlines() if l.strip()] if ef.exists() else []
    daemon = a.daemon or gtlib.NETWORKS[net]['daemon']        # R34 GT-B92
    # R34 GT-B93: without --daemon the mainnet chain reads fail over to node 2 (gtlib.rpc_read, logged); --daemon pins
    # R35 GT-B132: --pin reads the network daemon only (a pinned re-read, single-source by construction)
    nrpc = (lambda m, p: rpc(m, p, net, daemon)) if (a.daemon or a.pin) else (lambda m, p: rpc(m, p, net, None, failover=True))   # noqa: E731
    floor = chain_floor(nrpc, net, daemon)              # R34 GT-B88
    pv = _scread().read_vars(nrpc, scid, prefixes=['n'], strict=True)['stringkeys'] if scid else {}   # r34c GT-B53
    addrs = wallet_addresses(rec['wallets'], net)
    chain = (lambda lo, hi: chain_mined(nrpc, lo, hi, addrs, floor=floor)) if addrs else None
    try:
        out = audit(rec, ev, earn, pv, chain=chain, external=external_flows(net, rdir))
    except gtlib.BelowFloor as ex:      # R34 GT-B88: the cycle's window lies under the audited node's floor
        print(f'refused: {ex}')
        return 2
    if not a.no_metrics:   # r34c GT-B53: the node's own per-SCID counters, keyed by contract label (no SCID in the record)
        scids = json.loads((rdir / 'state.json').read_text()).get('scids') or {}
        out['node_counters'] = node_counters_block(_scread(), f"http://{daemon}/metrics", scids)
    out['daemon'] = {'rpc': daemon, 'floor': floor}     # R34 GT-B92: the node the chain side was read on
    if READS.counts:                                    # R34 GT-B93: the node that answered every failover read
        out['daemon']['failover_reads'] = dict(READS.counts)
    # R35 GT-B132: per-node provenance of the reads; a read answered by another node than `rpc` marks the audit mixed
    # (G36 and audit_security_gate V5 then refuse it as single-source not proven until a --pin re-read is written)
    prov = read_provenance(READS.counts, daemon)
    out['daemon'].update({'mixed': prov['mixed'], 'reads_by_node': prov['reads_by_node'], 'reads_failed': prov['reads_failed'],
                          'pinned': bool(a.daemon or a.pin), 'single_source': bool(a.daemon or a.pin) or prov['single_source']})
    if prov['mixed']:
        print(f"WARNING: mixed-source audit: reads answered by {prov['nodes_answered']} while the record names {daemon}; "
              'G36/V5 refuse it until a pinned re-read (--pin --write)', file=sys.stderr)
    text = json.dumps(out, indent=1, sort_keys=True)
    if gtlib.banguard.scan_text(text):
        print('refused: the audit would carry a banned address')
        return 6
    print(text)
    if a.write:
        if g36_game(scid, net, out):     # r33 3c / r34 GT-B121: G36's file is a mainnet GAME cycle's audit only
            OUT.write_text(text + '\n')
        # r32a: one audit per record as well, so the page can show every ladder step (the file above is the newest)
        (ROOT / 'harness/runtime' / ('gt_cycle_audit_' + Path(rec['_path']).stem.replace('gt_cycle_', '') + '.json')).write_text(text + '\n')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
