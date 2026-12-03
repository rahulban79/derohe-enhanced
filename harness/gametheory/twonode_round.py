#!/usr/bin/env python3
"""twonode_round.py — R35 two-node operations and independence, every round (child rft GT-B129 GT-B130 GT-B133 GT-B128,
parent rft B368 / R35-P13; D-GT-86, D-42). Read-only JSON-RPC on node 1 (127.0.0.1:10102) and node 2 (127.0.0.1:20102),
never below either node's floor (gtlib.node_floor), every read paced.

  round   (GT-B129 + GT-B130 + B368) one record harness/runtime/gt_twonode_round_<YYYYmmddTHHMMSS>.json through the record
          outbox (gtlib.write_record), carrying:
            nodes              the node provenance of the record (node2_check.node_provenance: role, RPC port, version,
                               started_at, prunedheight, topoheight per node)
            consensus_compare  consensus_intel.compare_nodes over the last --window topoheights >= both floors (counts,
                               agree, first differing topoheights with field names only)
            live_window_compare live_window.compare_nodes over the same window (headers + the tip-only audits)
            peers              node 1 / node 2 peer counts and their OVERLAP (hosts compared in memory; counts only)
            bootstrap          one provenance entry per node: prunedheight (the snapshot point), method (a pruned store
                               starts from a fastsync snapshot; derod records no serving peer: p2p/chain_bootstrap.go
                               state-hash ToDo, the stated limit), and the balance tree hash of both nodes at the
                               common bootstrap check point max(floors) + SETTLE (12 hex; equal = node 2's bootstrapped
                               state matches node 1's there); the replayed-window check on the shadow node is `not run`
            diversity          the diversity vector: build (versions differ?), host (both RPC endpoints are loopback:
                               one machine, never diverse here), peers (overlap == 0), bootstrap (different snapshot
                               points), restart (start times more than RESTART_GAP_S apart); axes_diverse / axes
            gates              peer_overlap_zero, consensus_agree, live_window_agree, bootstrap_tree_agree; ok = all
          exit 0 every gate holds · 4 a gate fails · 2 a node cannot be read
  s7      the S7 measure step (wave-1 verifier note, GT-B128 remainder): node2_check --scids <list> --write (so G39 never
          goes stale), then `round`. The SCID list is env NODE2_SCIDS, else <GT_HOME>/../private/node2_scids.txt
          (outside the repository; supply_lock.py --live --export-scids writes it). exit = the worse of the two
  positive-control  (GT-B133) the lying relay (lying_relay.py) on 127.0.0.1:40102 in this process, upstream node 2, and
          against it: node2_check (expect rc 4), consensus_intel compare (agree false, rc 4), live_window compare (agree
          false, rc 4), audit_verify --rpc node1 --rpc relay (a NODES-DISAGREE round) and a NON-dry-run sentinel_respond
          --rolling --drill (triggers >= 1, its record through the outbox). The relay is stopped before the record is
          written; harness/runtime/gt_positive_control_<ts>.json names every control, its expectation and whether the
          alarm fired (caught). exit 0 every alarm fired · 4 one did not · 2 the relay could not start
  propagation  (R36 GT-B159) /metrics of both nodes read twice, --prop-window s (default 600) apart: per node the
          first/duplicate miniblock delivery deltas and the number of peers first-relaying a block; gates: both nodes
          > 0 first deliveries and min/max >= PROP_RATIO_MIN; harness/runtime/gt_twonode_propagation_<ts>.json through
          the outbox (counts and ports only). exit 0 fair · 4 a gate fails · 2 /metrics unreadable
  --role node3 (R36 GT-B105): the same `round` / `s7` against node 3, the STOCK UPSTREAM third node (RPC 127.0.0.1:50102),
          into its own series harness/runtime/gt_node3_round_<ts>.json (node 2's series and gates are unchanged). A
          stock derod serves no GetBlockHeadersRange / GetConsensusStats / tip audits, so for a node whose build is
          `stock` (build_kind) consensus_compare is the header agreement of node2_check (GetBlockHeaderByTopoHeight over
          the window: hash, height, reward, difficulty, timestamp, tips, miners) and live_window_agree is listed in
          `gates_na` (never counted as a pass); its peers come from its exclusive list (node2_check.stock_peer_view).
Records hold counts, 12-hex prefixes and ports only: no host, no address, no key (privkit-style refusal before writing).
"""
import argparse, datetime, importlib.util, json, os, re, shutil, subprocess, sys, tempfile, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
MAIN, N2, RELAY_PORT = '127.0.0.1:10102', '127.0.0.1:20102', 40102
WINDOW = 600
SETTLE = 8
RESTART_GAP_S = 3600
SERIES = 'harness/runtime/gt_twonode_round_{ts}.json'
ROLE_SERIES = {'node2': SERIES, 'node3': 'harness/runtime/gt_node3_round_{ts}.json'}     # R36 GT-B105
PC_SERIES = 'harness/runtime/gt_positive_control_{ts}.json'
STEP_TIMEOUT_S = 1800
DRILL = 'r35-positive-control'


def _load(rel, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _n2c():
    return _load('harness/gametheory/node2_check.py', 'tn_node2_check')


def _gtlib():
    sys.path.insert(0, str(ROOT / 'playbooks'))
    import gtlib
    return gtlib


def leaks(text):
    """True when a record text holds an address that names a host (the shared recogniser kit/privkit.page_ip_leaks:
    IPv4 and IPv6, loopback and documentation ranges allowed), a home path or a 64-hex id. Pure."""
    PK = _load('harness/kit/privkit.py', 'tn_privkit')
    return (bool(PK.page_ip_leaks(text)) or str(Path.home()) in text or '/Users/' in text or '/home/' in text
            or bool(re.search(r'(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])', text)))


# ------------------------------------------------------------------ pure parts
def peer_overlap(peers_1, peers_2, host_of):
    """{'n1', 'n2', 'overlap'} over two peer address lists (hosts compared in memory). Pure."""
    h1 = {host_of(p) for p in peers_1 or [] if p}
    h2 = {host_of(p) for p in peers_2 or [] if p}
    return {'n1': len(h1), 'n2': len(h2), 'overlap': len(h1 & h2)}


def bootstrap_entry(role, info, tree_self, tree_other, at, replayed=None):
    """one node's bootstrap provenance (see the module doc); replayed: a replayed_window() result (R36 GT-B131) or
    None (not run). Pure."""
    ph = int((info or {}).get('prunedheight') or 0)
    return {'role': role, 'prunedheight': ph,
            'method': 'fastsync snapshot (pruned store)' if ph > 0 else 'full sync from genesis (unpruned store)',
            'serving_peer': 'not recorded by derod (p2p/chain_bootstrap.go state-hash ToDo: stated limit)',
            'check_topoheight': at, 'treehash12': tree_self, 'reference_treehash12': tree_other,
            'tree_agree': (tree_self == tree_other) if (tree_self and tree_other) else None,
            'replayed_window': replayed if replayed is not None else 'not run (shadow-node replay: stated limit)'}


REPLAY_MIN_BLOCKS = 1000     # R36 GT-B131: a replayed window covers at least this many topoheights
REPLAY_SAMPLES = 64


def replay_verdict(pairs, frm, to, shadow_floor, min_blocks=REPLAY_MIN_BLOCKS):
    """R36 GT-B131: the verdict of a shadow-node replay. pairs: [(topo, treehash12 of the reference node, treehash12 of
    the shadow)] over the window frm..to; shadow_floor: the shadow's floor (prunedheight) — the shadow EXECUTED the
    window only when its store starts below frm. measured = the window is long enough, the shadow is below it and
    every sampled topo was read on both; agree = measured and no mismatch. Counts and 12-hex prefixes only. Pure."""
    out = {'from': int(frm), 'to': int(to), 'blocks': int(to) - int(frm) + 1, 'shadow_floor': int(shadow_floor),
           'checked': len(pairs), 'match': 0, 'mismatch': 0, 'absent': 0, 'first_mismatch': None}
    for t, a, b in pairs:
        if not a or not b:
            out['absent'] += 1
        elif a == b:
            out['match'] += 1
        else:
            out['mismatch'] += 1
            if out['first_mismatch'] is None:
                out['first_mismatch'] = int(t)
    why = []
    if out['blocks'] < int(min_blocks):
        why.append(f"window {out['blocks']} < {int(min_blocks)} blocks")
    if int(shadow_floor) >= int(frm):
        why.append('the shadow store does not start below the window (it did not execute it)')
    if not pairs or out['absent']:
        why.append('a sampled topo was not read on both nodes')
    out['state'] = 'measured' if not why else 'not measured: ' + '; '.join(why)
    out['agree'] = (out['mismatch'] == 0) if not why else None
    return out


def replay_topos(frm, to, n=REPLAY_SAMPLES):
    """n evenly spaced topoheights over frm..to, both ends included. Pure."""
    frm, to = int(frm), int(to)
    if to <= frm or n < 2:
        return [frm]
    return sorted({frm + (to - frm) * i // (n - 1) for i in range(n)})


def replayed_window(ref, shadow, frm, to, samples=REPLAY_SAMPLES, N=None):
    """R36 GT-B131 live read (read-only RPC): the shadow node (a store clone taken at or below frm - 1 that then
    executed frm..to itself, e.g. on 127.0.0.1:40102) against the reference node at sampled topoheights; the balance
    tree hash is GetEncryptedBalance's treehash of one registered key (the miner of the window's first block, in memory
    only, never written). Returns replay_verdict()."""
    N = N or _n2c()
    hb = N.header(ref, frm) or {}
    key = next((m for m in hb.get('miners') or [] if m and m != 'unknown'), None)
    floor = int((N.rpc(shadow, 'DERO.GetInfo') or {}).get('prunedheight') or 0)
    pairs = [(t, treehash(N, ref, t, key), treehash(N, shadow, t, key)) for t in replay_topos(frm, to, samples)]
    return replay_verdict(pairs, frm, to, floor)


def build_kind(version):
    """R36 GT-B105: 'stock' for an upstream release version (build metadata exactly <DDMMYYYY>, as DEROFDN tags it:
    3.6.0-153.DEROHE.STARGATE+21082026), 'fork' for this tree's builds (<DDMMYYYY>.r<round>, config TestR27VersionRules),
    'unknown' otherwise (no version, other metadata). Pure."""
    v = str(version or '')
    meta = v.split('+', 1)[1] if '+' in v else ''
    if re.fullmatch(r'\d{8}', meta):
        return 'stock'
    if re.fullmatch(r'\d{8}\.r\d+[a-z]?', meta):
        return 'fork'
    return 'unknown'


def diversity(nodes, peers, boots):
    """the diversity vector of a two-node record. nodes: [provenance n1, n2]; peers: peer_overlap(); boots: [entry n1,
    n2]. Pure."""
    a, b = nodes[0], nodes[1]
    s1, s2 = a.get('started_at'), b.get('started_at')
    gap = abs(int(s1) - int(s2)) if s1 is not None and s2 is not None else None
    k1, k2 = build_kind(a.get('version')), build_kind(b.get('version'))
    v = {'build': {'n1': a.get('version'), 'n2': b.get('version'), 'kind_n1': k1, 'kind_n2': k2,
                   'stock_upstream': 'stock' in (k1, k2) and k1 != k2,    # R36 GT-B105: other code, not an N-1 of ours
                   'diverse': bool(a.get('version')) and bool(b.get('version'))
                              and (a.get('version') != b.get('version') or k1 != k2)},
         'host': {'same': True, 'basis': 'both RPC endpoints are loopback: one machine', 'diverse': False},
         'peers': {'overlap': peers.get('overlap'), 'diverse': peers.get('overlap') == 0 and peers.get('n2', 0) > 0},
         'bootstrap': {'n1': boots[0].get('prunedheight'), 'n2': boots[1].get('prunedheight'),
                       'diverse': boots[0].get('prunedheight') != boots[1].get('prunedheight')},
         'restart': {'started_gap_s': gap, 'diverse': gap is not None and gap > RESTART_GAP_S}}
    v['axes'] = 5
    v['axes_diverse'] = sum(1 for k in ('build', 'host', 'peers', 'bootstrap', 'restart') if v[k]['diverse'])
    return v


def gates(rec):
    """the round gates of a gt_twonode_round record. Pure."""
    cc, lw, pe = rec.get('consensus_compare') or {}, rec.get('live_window_compare') or {}, rec.get('peers') or {}
    bt = [b.get('tree_agree') for b in rec.get('bootstrap') or []]
    g = {'peer_overlap_zero': pe.get('overlap') == 0 and int(pe.get('n2') or 0) >= 1,
         'consensus_agree': cc.get('agree') is True,
         'live_window_agree': lw.get('agree') is True,
         'bootstrap_tree_agree': len(bt) == 2 and all(x is True for x in bt),
         'provenance': [n.get('role') for n in rec.get('nodes') or []] == ['node1', rec.get('role') or 'node2']}
    # R36 GT-B105: a stock node serves no tip audits; the live-window gate is then not applicable (listed, never a pass),
    # and only when the record's own build axis says the checked node is stock
    if (lw.get('not_applicable') is True and ((rec.get('diversity') or {}).get('build') or {}).get('kind_n2') == 'stock'):
        g.pop('live_window_agree')
    return g, all(g.values())


def summarise_compare(res):
    """a compare result cut to what the record keeps. Pure."""
    h = res.get('headers') or {}
    out = {'tool': res.get('tool'), 'range': res.get('range'), 'floor': res.get('floor'), 'agree': res.get('agree'),
           'checked': h.get('checked'), 'match': h.get('match'), 'mismatch': h.get('mismatch'), 'absent': h.get('absent'),
           'by_field': h.get('by_field'), 'first_diffs': (h.get('first_diffs') or [])[:5],
           'nodes': [{k: n.get(k) for k in ('tip_topoheight', 'prunedheight', 'floor', 'version')} for n in res.get('nodes') or []]}
    if 'tip_audits' in res:
        ta = res['tip_audits']
        out['tip_audits'] = {'state': ta.get('state'), 'methods': {m: v.get('state') for m, v in (ta.get('methods') or {}).items()}}
    return out


# ------------------------------------------------------------------ R36 GT-B159: miniblock propagation fairness
# Peer_ID is unauthenticated (GT-B159 / B350): a peer that copies an honest ID can push that peer out of a node's
# broadcast set, so one node can stop receiving miniblocks over a path while the other still does. Every miniblock a
# node receives from a peer is counted in p2p_miniblock_deliveries_total{first="true"} when that peer was the first to
# bring it (p2p/connection_pool.go note_miniblock_delivery) and {first="false"} otherwise; p2p_first_relay_total{peer}
# counts, per peer, the blocks whose first chunk it delivered (p2p/first_relay.go record_first_relay). Over one window
# both nodes see the same network miniblocks, so with the miner paused (no own miniblocks) each node's first deliveries
# count the same set: both > 0 and min/max >= PROP_RATIO_MIN. The per-peer label carries a peer address: it is only
# counted in memory (paths = peers with a first relay in the window), never written.
PROP_WINDOW_S = 600
PROP_RATIO_MIN = 0.95     # R36 GT-B159, re-derived from the first three live readings (2026-11-28, 600 s each):
                          # first deliveries 288/289 (0.9965), 313/313 (1.0), 301/303 (0.9934): the worst shortfall is
                          # 2 of 303 (0.66 %, window-edge timing); 0.95 keeps ~7x that margin and fails a node that
                          # misses >= 5 % of the miniblocks first-hand (0.8 let 20 % pass)
PROP_SERIES = 'harness/runtime/gt_twonode_propagation_{ts}.json'
PROM_LINE = re.compile(r'^([A-Za-z_:][A-Za-z0-9_:]*)(\{[^}]*\})?\s+(\S+)$')


def prom_values(text):
    """{(name, labels): float} of a /metrics text (comment lines skipped). Pure."""
    out = {}
    for ln in (text or '').splitlines():
        m = PROM_LINE.match(ln.strip())
        if not m:
            continue
        try:
            out[(m.group(1), m.group(2) or '')] = float(m.group(3))
        except ValueError:
            continue
    return out


def prop_counts(text):
    """{'first', 'dup', 'paths': {label: blocks}} of one node's /metrics; an absent family is None (absent is not 0).
    Pure. The path labels stay in memory (propagation_delta keeps their count only)."""
    v = prom_values(text)
    f = v.get(('p2p_miniblock_deliveries_total', '{first="true"}'))
    d = v.get(('p2p_miniblock_deliveries_total', '{first="false"}'))
    paths = {lab: x for (n, lab), x in v.items() if n == 'p2p_first_relay_total'}
    return {'first': f, 'dup': d, 'paths': paths}


def propagation_delta(c0, c1):
    """one node's window: first/dup delivery deltas and the number of peers that were first for >= 1 block in the
    window (a peer seen only at c1 counts from 0). None when a family is absent at either end. Pure."""
    def dl(k):
        a, b = c0.get(k), c1.get(k)
        return None if a is None or b is None else max(0, int(b - a))
    paths = sum(1 for lab, x in (c1.get('paths') or {}).items() if x - (c0.get('paths') or {}).get(lab, 0.0) > 0)
    return {'first': dl('first'), 'dup': dl('dup'), 'paths_first_relay': paths}


def propagation_gates(rec, ratio_min=PROP_RATIO_MIN):
    """the GT-B159 gates of a propagation record, re-derived from its deltas. Pure."""
    n = rec.get('nodes') or {}
    f1, f2 = (n.get('node1') or {}).get('first'), (n.get('node2') or {}).get('first')
    both = isinstance(f1, int) and isinstance(f2, int) and f1 > 0 and f2 > 0
    ratio = round(min(f1, f2) / max(f1, f2), 4) if both else None
    g = {'node1_first_gt0': isinstance(f1, int) and f1 > 0, 'node2_first_gt0': isinstance(f2, int) and f2 > 0,
         'ratio_within_bound': ratio is not None and ratio >= ratio_min,
         'window_ok': isinstance(rec.get('window_s'), (int, float)) and rec['window_s'] >= 60}
    return g, all(g.values()), ratio


def fetch_metrics(hp, timeout=30):
    import urllib.request
    with urllib.request.urlopen(urllib.request.Request(f'http://{hp}/metrics', method='GET'), timeout=timeout) as r:
        return r.read().decode(errors='replace')


def propagation_record(main=MAIN, n2=N2, window_s=PROP_WINDOW_S, fetch=fetch_metrics, sleep=time.sleep, now=None,
                       ratio_min=PROP_RATIO_MIN):
    """the `propagation` record: /metrics of both nodes (read-only GET), --window seconds apart."""
    a0, b0 = prop_counts(fetch(main)), prop_counts(fetch(n2))
    sleep(window_s)
    a1, b1 = prop_counts(fetch(main)), prop_counts(fetch(n2))
    now = int(now or time.time())
    rec = {'tool': 'twonode_round propagation (R36 GT-B159)', 'window_s': window_s, 'ratio_min': ratio_min,
           'measured_at': time.strftime('%Y-%m-%dT%H:%M:%S%z', time.localtime(now)),
           'nodes': {'node1': {'port': int(main.rsplit(':', 1)[1]), **propagation_delta(a0, a1)},
                     'node2': {'port': int(n2.rsplit(':', 1)[1]), **propagation_delta(b0, b1)}},
           'basis': 'p2p_miniblock_deliveries_total{first} (p2p/connection_pool.go note_miniblock_delivery) and '
                    'p2p_first_relay_total{peer} counted per node (labels never written)',
           'limits': ['one machine, loopback RPC: both nodes share the host network path',
                      'with our miner running, node 1 mines its own miniblocks (not deliveries): judge only while paused']}
    rec['gates'], rec['ok'], rec['ratio'] = propagation_gates(rec, ratio_min)
    return rec


# ------------------------------------------------------------------ live, read-only
def treehash(N, hp, topo, key):
    if not key:
        return None
    try:
        r = N.rpc(hp, 'DERO.GetEncryptedBalance', {'address': key, 'topoheight': int(topo)}) or {}
    except Exception:  # noqa: BLE001 — not served: None, never agreement
        return None
    return str(r.get('treehash') or '')[:12].lower() or None


def stock_compare(N, main, n2, window, i1, i2):
    """R36 GT-B105: the consensus comparison a stock node can serve: node2_check.header_agree over the last `window`
    topoheights >= both floors (GetBlockHeaderByTopoHeight). Shaped like summarise_compare. Read-only."""
    top = min(int(i1['topoheight']), int(i2['topoheight'])) - SETTLE
    lo = max(top - int(window) + 1, N.node_floor(main, i1), N.node_floor(n2, i2))
    hd = N.header_agree([(N.header(main, t), N.header(n2, t)) for t in range(lo, top + 1)])
    return {'tool': 'node2_check.header_agree (stock build: no GetBlockHeadersRange)', 'range': [lo, top], 'floor': lo,
            'agree': hd['checked'] >= 1 and hd['mismatch'] == 0 and hd['absent'] == 0, **hd, 'fields': list(N.KEYS)}


def round_record(main=MAIN, n2=N2, window=WINDOW, now=None, role='node2'):
    """the `round` record (read-only RPC on both nodes). R36 GT-B105: role names the second node (node2 / node3)."""
    N = _n2c()
    CI = _load('harness/intel/consensus_intel.py', 'tn_consensus_intel')
    LW = _load('harness/intel/live_window.py', 'tn_live_window')
    now = int(now or time.time())
    i1, i2 = N.rpc(main, 'DERO.GetInfo'), N.rpc(n2, 'DERO.GetInfo')
    nodes = [N.node_provenance('node1', main, i1), N.node_provenance(role, n2, i2)]
    stock = build_kind(i2.get('version')) == 'stock'
    if stock:                                 # R36 GT-B105: what a stock node serves
        cc = stock_compare(N, main, n2, window, i1, i2)
        lw = {'not_applicable': True, 'agree': None, 'tool': 'live_window', 'why': 'stock build: no tip audits'}
    else:
        cc = summarise_compare(CI.compare_nodes(f'http://{main}/json_rpc', f'http://{n2}/json_rpc', window=window))
        lw = summarise_compare(LW.compare_nodes(LW.make_rpc(f'http://{main}/json_rpc'), LW.make_rpc(f'http://{n2}/json_rpc'),
                                                window=window))
    p1, p2 = N.rpc(main, 'DERO.GetPeerInfo') or {}, N.rpc(n2, 'DERO.GetPeerInfo')
    if isinstance(p2, dict):
        peers2 = [x.get('address') for x in p2.get('peers') or []]
    else:                                     # R36 GT-B105: a stock node's peers are its exclusive list
        peers2 = N.stock_peer_view(role)[0]
    pe = peer_overlap([x.get('address') for x in p1.get('peers') or []], peers2, N.host_of)
    if not isinstance(p2, dict):
        pe['source'] = N.STOCK_SOURCE
    at = max(N.node_floor(main, i1), N.node_floor(n2, i2)) + SETTLE
    hb = N.header(main, at) or {}
    key = next((m for m in hb.get('miners') or [] if m and m != 'unknown'), None)     # in memory only, never written
    t1, t2 = treehash(N, main, at, key), treehash(N, n2, at, key)
    boots = [bootstrap_entry('node1', i1, t1, t2, at), bootstrap_entry(role, i2, t2, t1, at)]
    rec = {'tool': 'twonode_round (R35 GT-B129/GT-B130/B368)', 'measured_at': time.strftime('%Y-%m-%dT%H:%M:%S%z', time.localtime(now)),
           'role': role, 'nodes': nodes, 'consensus_compare': cc, 'live_window_compare': lw,
           'peers': pe, 'bootstrap': boots, 'diversity': diversity(nodes, pe, boots),
           'limits': ['one machine: host is never a diverse axis here (a third node on separate hardware is a user action)',
                      'derod records no fastsync serving peer and no block state root: the bootstrap tree check is a '
                      'cross-node comparison at one point, not a proof of the snapshot',
                      'the replayed-window check on the shadow node is not run']}
    rec['gates'], rec['ok'] = gates(rec)
    rec['gates_na'] = [k for k in ('live_window_agree',) if k not in rec['gates']]     # R36 GT-B105
    return rec


def write(rel, rec):
    text = json.dumps(rec, indent=1, sort_keys=True) + '\n'
    if leaks(text):
        raise ValueError('refused: an address, home path or full id would be written')
    return _gtlib().write_record(rel, text)


def ts_of(rec):
    return time.strftime('%Y%m%dT%H%M%S', time.strptime(rec['measured_at'][:19], '%Y-%m-%dT%H:%M:%S'))


def scids_path(env=None):
    env = os.environ if env is None else env
    if env.get('NODE2_SCIDS'):
        return Path(env['NODE2_SCIDS'])
    home = Path(env.get('GT_HOME') or Path.home() / 'derohe-persist' / 'gt-sim')
    return home.parent / 'private' / 'node2_scids.txt'


def run(argv, timeout=STEP_TIMEOUT_S, env=None):
    """(rc, stdout tail) of one harness tool at nice 15 (G33 L3: bounded)."""
    try:
        p = subprocess.run(['nice', '-n', '15', sys.executable, '-I', *argv], cwd=ROOT, capture_output=True, text=True,
                           timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        return 124, f'timeout after {timeout} s'
    return p.returncode, (p.stdout or '')[-6000:] + (p.stderr or '')[-1000:]


def last_json(text):
    for ln in reversed((text or '').splitlines()):
        ln = ln.strip()
        if ln.startswith('{'):
            try:
                return json.loads(ln)
            except ValueError:
                continue
    return None


# ------------------------------------------------------------------ positive control (GT-B133)
EXPECT = {'node2_check': 'rc 4 (a check failed)', 'consensus_compare': 'agree false (rc 4)',
          'live_window_compare': 'agree false (rc 4)', 'audit_verify': 'a NODES-DISAGREE round',
          'sentinel_respond': 'non-dry-run record with triggers >= 1 (rc 1)'}


def judge_controls(c):
    """{control: caught} from the observed outcomes. Pure."""
    n2, cc, lw, av, sr = (c.get(k) or {} for k in ('node2_check', 'consensus_compare', 'live_window_compare', 'audit_verify',
                                                    'sentinel_respond'))
    return {'node2_check': n2.get('rc') == 4,
            'consensus_compare': cc.get('rc') == 4 and cc.get('agree') is False,
            'live_window_compare': lw.get('rc') == 4 and lw.get('agree') is False,
            'audit_verify': int((av.get('summary') or {}).get('NODES-DISAGREE') or 0) >= 1,
            'sentinel_respond': (sr.get('rc') == 1 and sr.get('dry_run') is False and int(sr.get('triggers') or 0) >= 1
                                 and sr.get('drill') == DRILL)}


def newest_sentinel(after, box=None):
    gl = _gtlib()
    best = None
    for p in gl.runtime_records('sentinel_response_*.json', box=box):
        try:
            d = json.loads(p.read_text())
        except (OSError, ValueError):
            continue
        st = d.get('status') or {}
        if st.get('drill') != DRILL:
            continue
        try:
            t = datetime.datetime.fromisoformat(str(d.get('at'))).timestamp()
        except ValueError:
            continue
        if t >= after - 1 and (best is None or t > best[0]):
            best = (t, p.name, d)
    return best


def positive_control(main=MAIN, n2=N2, port=RELAY_PORT, scids=None, window=300, tool_runner=run, relay_cls=None):
    """the GT-B133 positive control (module doc). Returns the record (not yet written)."""
    LR = _load('harness/gametheory/lying_relay.py', 'tn_lying_relay')
    relay = (relay_cls or LR.Relay)(port=port, upstream=n2).start()
    rhp = f'127.0.0.1:{port}'
    t0 = time.time()
    c = {}
    tmp = Path(tempfile.mkdtemp(prefix='r35pc_'))
    try:
        if scids:
            rc, out = tool_runner(['harness/gametheory/node2_check.py', '--main', main, '--n2', rhp, '--scids', str(scids)])
            j = last_json(out) or {}
            c['node2_check'] = {'rc': rc, 'failed': sorted(k for k, v in (j.get('checks') or {}).items() if v is not True)}
        else:
            c['node2_check'] = {'rc': None, 'failed': [], 'why': 'no SCID list'}
        o = tmp / 'cc.json'
        rc, out = tool_runner(['harness/intel/consensus_intel.py', 'compare', '--rpc', f'http://{main}/json_rpc', '--rpc2',
                               f'http://{rhp}/json_rpc', '--window', str(window), '--out', str(o)])
        d = json.loads(o.read_text()) if o.exists() else {}
        c['consensus_compare'] = {'rc': rc, 'agree': d.get('agree'), 'mismatch': (d.get('headers') or {}).get('mismatch'),
                                  'by_field': (d.get('headers') or {}).get('by_field')}
        o = tmp / 'lw.json'
        rc, out = tool_runner(['harness/intel/live_window.py', 'compare', '--out', str(o), '--rpc', f'http://{main}/json_rpc',
                               '--rpc2', f'http://{rhp}/json_rpc', '--window', str(window)])
        d = json.loads(o.read_text()) if o.exists() else {}
        c['live_window_compare'] = {'rc': rc, 'agree': d.get('agree'), 'mismatch': (d.get('headers') or {}).get('mismatch')}
        o = tmp / 'av.json'
        rc, out = tool_runner(['harness/gametheory/audit_verify.py', '--network', 'mainnet', '--rpc', f'http://{main}/json_rpc',
                               '--rpc', f'http://{rhp}/json_rpc', '--out', str(o)])
        d = json.loads(o.read_text()) if o.exists() else {}
        c['audit_verify'] = {'rc': rc, 'summary': d.get('summary'), 'rounds': len(d.get('rounds') or []),
                             'verifier_chain_agree': d.get('verifier_chain_agree')}
        rc, out = tool_runner(['playbooks/sentinel_respond.py', '--rolling', '--daemon', main, '--daemon', rhp,
                               '--second-daemon', rhp, '--drill', DRILL, '--round-id', 'R35'])
        got = newest_sentinel(t0)
        sd = got[2] if got else {}
        st = sd.get('status') or {}
        c['sentinel_respond'] = {'rc': rc, 'record': got[1] if got else None, 'dry_run': st.get('dry_run'),
                                 'triggers': len(st.get('triggers') or []), 'drill': st.get('drill'),
                                 'steps': [{'step': s.get('step'), 'ok': s.get('ok')} for s in sd.get('steps') or []]}
    finally:
        stats = relay.stop()
        shutil.rmtree(tmp, ignore_errors=True)       # R35 verifier: the compare outputs are read above; no temp dir left
    caught = judge_controls(c)
    return {'tool': 'twonode_round positive-control (R35 GT-B133)', 'measured_at': time.strftime('%Y-%m-%dT%H:%M:%S%z'),
            'relay': {'port': port, 'upstream_role': 'node2', 'lies': list(getattr(relay, 'lies', [])),
                      'stats': {k: v for k, v in stats.items() if k != 'by_method'}, 'pid': os.getpid(), 'stopped': True},
            'controls': c, 'expect': EXPECT, 'caught': caught, 'ok': all(caught.values()),
            'nodes_touched': 'none: node 1 read-only RPC, node 2 read through the relay (read methods only, paced)'}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('cmd', choices=['round', 's7', 'positive-control', 'propagation'])
    ap.add_argument('--prop-window', type=int, default=PROP_WINDOW_S, help='propagation: seconds between the two /metrics reads')
    ap.add_argument('--main', default=MAIN)
    ap.add_argument('--role', choices=['node2', 'node3'], default='node2', help='R36 GT-B105: the second node '
                    '(node3: the stock-upstream third node, RPC 50102, series gt_node3_round_<ts>.json)')
    ap.add_argument('--n2', default=N2, help='its RPC host:port (default by --role: 20102 node2, 50102 node3)')
    ap.add_argument('--window', type=int, default=WINDOW)
    ap.add_argument('--scids', default=None, help='the A4 SCID list (default env NODE2_SCIDS or <GT_HOME>/../private/node2_scids.txt)')
    ap.add_argument('--port', type=int, default=RELAY_PORT)
    ap.add_argument('--no-write', action='store_true')
    a = ap.parse_args(argv)
    if not any(x == '--n2' or x.startswith('--n2=') for x in (argv if argv is not None else sys.argv[1:])):
        a.n2 = _n2c().ROLES[a.role]['rpc']      # R36 GT-B105
    scids = Path(a.scids) if a.scids else scids_path()
    if a.cmd == 'propagation':                  # R36 GT-B159
        try:
            rec = propagation_record(a.main, a.n2, max(60, a.prop_window))
        except Exception as e:  # noqa: BLE001 — an unreadable /metrics is exit 2, never a pass
            print(f'twonode_round propagation: cannot read /metrics: {type(e).__name__}: {str(e)[:160]}')
            return 2
        print(json.dumps({k: rec[k] for k in ('gates', 'ok', 'ratio', 'nodes')}))
        if not a.no_write:
            print('wrote', write(PROP_SERIES.format(ts=ts_of(rec)), rec))
        return 0 if rec['ok'] else 4
    if a.cmd == 'positive-control':
        try:
            rec = positive_control(a.main, a.n2, a.port, scids if scids.exists() else None, min(a.window, 300))
        except (OSError, ValueError) as e:
            print(f'twonode_round positive-control: relay refused: {e}')
            return 2
        print(json.dumps({k: rec[k] for k in ('caught', 'ok', 'relay')}))
        if not a.no_write:
            print('wrote', write(PC_SERIES.format(ts=ts_of(rec)), rec))
        return 0 if rec['ok'] else 4
    rc0 = 0
    if a.cmd == 's7':
        if not scids.exists():
            print(f'twonode_round s7: no SCID list for node2_check (env NODE2_SCIDS or <GT_HOME>/../private/node2_scids.txt)')
            rc0 = 2
        else:
            rc0, out = run(['harness/gametheory/node2_check.py', '--main', a.main, '--n2', a.n2, '--role', a.role,
                            '--scids', str(scids), '--write'])
            print(out.strip()[-1500:])
    try:
        rec = round_record(a.main, a.n2, a.window, role=a.role)
    except Exception as e:  # noqa: BLE001 — a node that cannot be read is exit 2, never a pass
        print(f'twonode_round: cannot read a node: {type(e).__name__}: {str(e)[:160]}')
        return max(rc0, 2)
    print(json.dumps({'gates': rec['gates'], 'ok': rec['ok'], 'peers': rec['peers'],
                      'diversity': {k: v.get('diverse') if isinstance(v, dict) else v for k, v in rec['diversity'].items()},
                      'bootstrap': [{k: b[k] for k in ('role', 'prunedheight', 'check_topoheight', 'tree_agree')} for b in rec['bootstrap']]}))
    if not a.no_write:
        print('wrote', write(ROLE_SERIES[a.role].format(ts=ts_of(rec)), rec))
    return max(rc0, 0 if rec['ok'] else 4)


if __name__ == '__main__':
    sys.exit(main())
