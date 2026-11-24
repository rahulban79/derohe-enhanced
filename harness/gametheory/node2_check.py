#!/usr/bin/env python3
"""node2_check.py — r34 GT-B74 / D-GT-58: a second, independent derod on the SAME Mac and public IP, and the
two-node agreement check that makes an audit round detection-capable (nodes_distinct >= 2, cycle_audit.detection).

Why a recipe is needed (p2p/controller.go): a node refuses an incoming connection from an IP it is already connected
to, so a second node behind the same public IP reaches almost nobody while the first node holds most reachable peers.
The bootstrap that worked on mainnet (2026-11-20, measured: fastsync start 09:34:13, at tip 10:50:55):
  R1 node 2 gets its own datadir, --log-dir, rpc/p2p/getwork ports (20102 / 21011 / 20100) and a ban_list.json
     written BEFORE its first start that bans loopback, every LAN address of this Mac and this Mac's public IP, so it
     can never sync from node 1 (its state is its own)
  R2 node 1's operator hands over K peers with `ban <ip> 86400` in node 1's console (node 1 drops each within 5 s,
     connection_pool.go); node 1 keeps the rest (measured 37 -> 31 peers, still at the tip)
  R3 node 2 starts with --fastsync and exactly those K peers as exclusive nodes; it connects within seconds
  R4 undo: `exit` in node 2, then `unban <ip>` in node 1 for each (the 24 h bans also expire on their own)
No address of any kind is written by this tool or its record: counts only (peer IPs never leave the nodes).

  check (read-only RPC on both nodes; JSON-RPC with Content-Type application/json):
    A1 at_tip       node 2's tip block is younger than TIP_AGE_MAX s and its height within 2 of node 1's
    A2 headers      every topoheight both nodes serve (node 2's fastsync start .. tip - SETTLE) in a sample of >= 100
                    has the same hash, height, reward, difficulty, timestamp, tips and miners
    A3 supply       GetInfo total_supply is the same; the state tree hash is the same at one common topoheight
    A4 sc_state     every listed SCID has the same code, balance(s) and variables on both nodes
    A5 independent  node 2 has >= 1 peer, none on loopback/LAN, none shared with node 1's peer set; node 2 holds bans
    A6 distinct     audit_tasks.same_node(fp1, fp2) is False (two nodes, not two names of one node)
    A7 health       R34 GT-B94: node 2 judged by the rules of tools/nodehealth (judge(), main.go): DERO.GetSyncInfo
                    status "synced", the TIP BLOCK no older than --max-tip-age (180 s), >= --min-peers (1) handshaken
                    peers counting in + out (node 2 has outbound peers only), a chain fingerprint (when reported) on
                    the v3 chain; a node without GetSyncInfo (-32601) is read as GetInfo + GetLastBlockHeader and judged
                    on tip age and peers only. Read-only RPC 127.0.0.1:20102. The CLI always runs A7; a record
                    without a `health` block (live() called without health=) is judged on A1..A6 only.

  python3 -I harness/gametheory/node2_check.py --scids FILE [--write]   exit 0 PASS · 4 a check failed · 2 unreadable
                                                                       (or the --scids file refused)
R34 GT-B89 (D-GT-75): the A4 list is an explicit --scids FILE the CALLER writes OUTSIDE the repository (read_scids
refuses a path inside it, a line that is not a 64-hex SCID and an empty list). Writers: supply_lock.py --live
--export-scids FILE (every contract of our mainnet run states; the file is 0600, the record keeps only the count and
sha256 prefix) or the gt_cycle turnstile export; the conventional place is the private directory next to the run
states (<GT_HOME>/../private/, as gt_external's opset salts), never harness/runtime. A4 reads every listed contract on
both nodes at ONE topoheight. R34 GT-B88: no header under max(node floors) is asked (gtlib.node_floor).
"""
import argparse, ipaddress, json, re, sys, time, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
REC = 'harness/runtime/gt_node2_mainnet.json'
KEYS = ('hash', 'height', 'topoheight', 'reward', 'difficulty', 'timestamp', 'tips', 'miners')
SC_KEYS = ('code', 'balance', 'balances', 'stringkeys', 'uint64keys')
TIP_AGE_MAX = 90
HEIGHT_SLACK = 2
MIN_HEADERS = 100
SETTLE = 8


def header_agree(pairs):
    """{checked, match, mismatch, absent} over (header_1, header_2) pairs; a header either node cannot serve is absent,
    never a match. Pure."""
    out = {'checked': 0, 'match': 0, 'mismatch': 0, 'absent': 0}
    for a, b in pairs:
        out['checked'] += 1
        if a is None or b is None:
            out['absent'] += 1
        elif all(a.get(k) == b.get(k) for k in KEYS):
            out['match'] += 1
        else:
            out['mismatch'] += 1
    return out


def sc_agree(pairs):
    """{n, same, diff}: a contract one node cannot serve counts as diff. Pure."""
    same = sum(1 for a, b in pairs if a is not None and b is not None
               and all(a.get(k) == b.get(k) for k in SC_KEYS))
    return {'n': len(pairs), 'same': same, 'diff': len(pairs) - same}


def host_of(addr):
    """the host part of 'host:port' / '[v6]:port' / bare host. Pure."""
    s = str(addr or '').strip()
    if s.startswith('['):
        return s[1:s.find(']')] if ']' in s else s[1:]
    return s.rsplit(':', 1)[0] if s.count(':') == 1 else s


LOCAL_NETS = tuple(ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7'))


def is_local(host):
    """loopback, RFC 1918 / ULA (LAN) or link-local: an address of this Mac's own networks. ipaddress.is_private is
    NOT used: it also calls the documentation ranges (TEST-NET, 2001:db8::/32) private. Pure."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_link_local or any(ip.version == n.version and ip in n for n in LOCAL_NETS)


def independence(peers_1, peers_2, bans_2):
    """counts only: node 2's peers, node 1's, the overlap and node 2's local peers; bans_2 = node 2's ban count. Pure."""
    h1 = {host_of(p) for p in peers_1 or []}
    h2 = {host_of(p) for p in peers_2 or []}
    return {'n2_peers': len(h2), 'main_peers': len(h1), 'overlap': len(h1 & h2),
            'n2_local_peers': sum(1 for h in h2 if is_local(h)), 'n2_bans': int(bans_2 or 0)}


MAX_TIP_AGE = 180.0      # tools/nodehealth --max-tip-age default (10 block times)
MIN_PEERS = 1            # tools/nodehealth --min-peers default (in + out)


class RpcError(RuntimeError):
    def __init__(self, code, message):
        super().__init__(f'{code} {message}')
        self.code = code


HF3_HEIGHT = 7504640    # config.Mainnet.MAJOR_HF3_HEIGHT: the fork block the chain fingerprint is read at
UNKNOWN_PRUNED = 'unknown (no block stored at HF3 height)'   # cmd/derod/rpc/rpc_dero_explorer.go classify_fingerprint


def fork_side_ok(fpr, fork_ref):
    """R34 GT-B94 (2026-11-22, the first A7 run): node 2 is pruned to 7,930,057 > the HF3 height 7,504,640, so its own
    store cannot show the fork block and derod reports UNKNOWN_PRUNED. The fork side is then established by agreement:
    the node's block hash at a pinned height above its floor equals the reference node's (node 1) AND the reference's
    own fingerprint is v3. Only that one 'unknown' verdict is excused, only for a node pruned above HF3; anything else
    stays a problem. fork_ref = {'prunedheight', 'ref_fingerprint', 'height', 'same_block'} or None. Pure."""
    if not fpr or fpr.startswith('v3'):
        return True, None
    if fpr != UNKNOWN_PRUNED or not fork_ref:
        return False, None
    ok = (int(fork_ref.get('prunedheight') or 0) > HF3_HEIGHT and str(fork_ref.get('ref_fingerprint') or '').startswith('v3')
          and fork_ref.get('same_block') is True)
    return ok, (f"v3 by agreement with the reference node at height {fork_ref.get('height')} (pruned above HF3)" if ok else None)


def judge(si, source, max_tip_age=MAX_TIP_AGE, min_peers=MIN_PEERS, fork_ref=None):
    """tools/nodehealth judge(): the list of problems of one node's state (si: the GetSyncInfo fields). A fallback read
    (source != 'GetSyncInfo') is judged on tip age and peers only. Pure."""
    out = []
    if source == 'GetSyncInfo' and si.get('status') != 'synced':
        out.append(f"status {si.get('status')}: {si.get('reason', '')}")
    age = float(si.get('tip_age_seconds') or 0)
    if age > float(max_tip_age):
        out.append(f'tip block is {age:.0f} s old (limit {float(max_tip_age):.0f} s)')
    peers = int(si.get('peers_incoming') or 0) + int(si.get('peers_outgoing') or 0)
    if peers < int(min_peers):
        out.append(f'{peers} peers (limit {int(min_peers)})')
    fpr = str(si.get('chain_fingerprint') or '')
    if not fork_side_ok(fpr, fork_ref)[0]:
        out.append(f'chain fingerprint {fpr[:40]} (not the v3 upgraded chain)')
    return out


def health(call, now, max_tip_age=MAX_TIP_AGE, min_peers=MIN_PEERS, fork_ref=None):
    """R34 GT-B94 A7: tools/nodehealth read() + judge() in Python. call(method) -> result, raising RpcError (with the
    JSON-RPC code) on an error answer. GetSyncInfo first; on -32601 (no such method) GetInfo + GetLastBlockHeader with
    the tip age from the tip block's own timestamp (never GetInfo's averages). Counts and status only. Pure apart from
    call."""
    try:
        si, source = dict(call('DERO.GetSyncInfo') or {}), 'GetSyncInfo'
    except RpcError as e:
        if e.code != -32601:
            raise
        gi, lh = call('DERO.GetInfo') or {}, (call('DERO.GetLastBlockHeader') or {}).get('block_header') or {}
        si = {'status': 'unknown', 'reason': 'node has no DERO.GetSyncInfo', 'height': gi.get('height'),
              'topoheight': gi.get('topoheight'), 'peers_incoming': gi.get('incoming_connections_count', 0),
              'peers_outgoing': gi.get('outgoing_connections_count', 0),
              'tip_age_seconds': (float(now) * 1000 - float(lh.get('timestamp') or 0)) / 1000}
        source = 'GetInfo+GetLastBlockHeader'
    probs = judge(si, source, max_tip_age, min_peers, fork_ref)
    side = fork_side_ok(str(si.get('chain_fingerprint') or ''), fork_ref)[1]
    return {'source': source, 'fork_side': side or str(si.get('chain_fingerprint') or '')[:40] or None, 'status': si.get('status'), 'tip_age_s': round(float(si.get('tip_age_seconds') or 0), 1),
            'peers_in': int(si.get('peers_incoming') or 0), 'peers_out': int(si.get('peers_outgoing') or 0),
            'height': si.get('height'), 'max_tip_age': float(max_tip_age), 'min_peers': int(min_peers),
            'problems': probs, 'healthy': not probs}


def verdict(rec, same_node=None):
    """(ok, checks) for a node2_check record; same_node = audit_tasks.same_node (A6 is False without it). Pure."""
    t, h, s, sc, ind = rec.get('tip') or {}, rec.get('headers') or {}, rec.get('supply') or {}, \
        rec.get('sc') or {}, rec.get('independence') or {}
    fp = rec.get('fingerprints') or {}
    c = {
        'A1_at_tip': (t.get('n2_tip_age_s') is not None and t['n2_tip_age_s'] <= TIP_AGE_MAX
                      and abs(int(t.get('main_height', 0)) - int(t.get('n2_height', -10 ** 9))) <= HEIGHT_SLACK),
        'A2_headers': (h.get('mismatch') == 0 and h.get('absent') == 0 and int(h.get('match', 0)) >= MIN_HEADERS),
        'A3_supply': bool(s.get('supply_same')) and bool(s.get('treehash_same')),
        'A4_sc_state': int(sc.get('n', 0)) >= 1 and sc.get('diff') == 0,
        'A5_independent': (int(ind.get('n2_peers', 0)) >= 1 and ind.get('overlap') == 0
                           and ind.get('n2_local_peers') == 0 and int(ind.get('n2_bans', 0)) >= 1),
        'A6_distinct': bool(same_node) and bool(fp.get('main')) and bool(fp.get('n2'))
                       and not same_node(fp['main'], fp['n2']),
    }
    if 'health' in rec:                       # R34 GT-B94: the CLI always reads it
        hl = rec.get('health') or {}
        c['A7_health'] = hl.get('healthy') is True and not hl.get('problems')
    return all(c.values()), c


# ------------------------------------------------------------------ live, read-only
def rpc(hp, method, params=None, timeout=30):
    body = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': method, **({'params': params} if params else {})}).encode()
    req = urllib.request.Request(f'http://{hp}/json_rpc', body, {'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r).get('result')


def rpc_checked(hp, method, params=None, timeout=30):
    """rpc() that raises RpcError(code, message) on a JSON-RPC error answer (A7 needs the -32601 fallback)"""
    body = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': method, **({'params': params} if params else {})}).encode()
    req = urllib.request.Request(f'http://{hp}/json_rpc', body, {'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        d = json.load(r)
    if d.get('error'):
        raise RpcError(int(d['error'].get('code') or 0), str(d['error'].get('message') or '')[:120])
    return d.get('result')


def header(hp, topo):
    return (rpc(hp, 'DERO.GetBlockHeaderByTopoHeight', {'topoheight': int(topo)}) or {}).get('block_header')


def node_floor(hp, info=None):
    """R34 GT-B88: gtlib.node_floor(hp) = max(PRUNED_FLOOR, the node's GetInfo prunedheight) (info: GetInfo already read)"""
    sys.path.insert(0, str(ROOT / 'playbooks'))
    import gtlib
    return gtlib.node_floor(hp, rpc=(lambda h, m, p=None: info) if info is not None else (lambda h, m, p=None: rpc(h, m, p)))


def first_topo(hp, top, lo=0):
    """the lowest topoheight node hp serves (binary search; a fastsynced node starts at its bootstrap point). R34 GT-B88:
    the search starts at lo (the node floor: nothing under it is asked)."""
    lo, hi = max(0, int(lo)), top
    while lo < hi:
        m = (lo + hi) // 2
        if header(hp, m):
            hi = m
        else:
            lo = m + 1
    return lo


def _audit_tasks():
    import importlib.util as iu
    spec = iu.spec_from_file_location('audit_tasks', ROOT / 'harness/gametheory/audit_tasks.py')
    m = iu.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def fork_ref_of(main, n2):
    """R34 GT-B94: the reference for fork_side_ok: node 2's prunedheight, node 1's own chain fingerprint (GetSyncInfo),
    and whether both nodes store the same block at one pinned height above node 2's floor (+ SETTLE). Read-only."""
    i2 = rpc(n2, 'DERO.GetInfo')
    ph = int(i2.get('prunedheight') or 0)
    ref = rpc_checked(main, 'DERO.GetSyncInfo') or {}
    h = max(ph, node_floor(main, rpc(main, 'DERO.GetInfo'))) + SETTLE
    a, b = header(main, h) or {}, header(n2, h) or {}
    return {'prunedheight': ph, 'ref_fingerprint': str(ref.get('chain_fingerprint') or ''), 'height': h,
            'same_block': bool(a.get('hash')) and a.get('hash') == b.get('hash')}


def live(main, n2, scids, sample=300, now=None, health_of=None):
    """the record of A1..A6 (A7 too when health_of is given: health_of(now) -> the health() block of node 2)"""
    i1, i2 = rpc(main, 'DERO.GetInfo'), rpc(n2, 'DERO.GetInfo')
    now = int(now or time.time())
    tip2 = header(n2, int(i2['topoheight'])) or {}
    top = min(int(i1['topoheight']), int(i2['topoheight'])) - SETTLE
    floor = max(node_floor(main, i1), node_floor(n2, i2))     # R34 GT-B88: no read under either node's floor
    first = first_topo(n2, top, floor)
    step = max(1, (top - first) // sample)
    topos = sorted(set(list(range(first, top, step)) + list(range(max(first, top - 100), top + 1))))
    hd = header_agree([(header(main, t), header(n2, t)) for t in topos])
    th = None
    for _ in range(10):                        # the tree hash at ONE common topoheight
        a, b = rpc(main, 'DERO.GetInfo'), rpc(n2, 'DERO.GetInfo')
        if a['topoheight'] == b['topoheight']:
            th = a.get('treehash') == b.get('treehash')
            break
        time.sleep(3)
    # R34 GT-B89: A4 reads every listed contract on both nodes at ONE topoheight (top), so a call landing between the two
    # reads is not a difference
    p = {'code': True, 'variables': True, 'topoheight': int(top)}
    sc = sc_agree([(rpc(main, 'DERO.GetSC', dict(p, scid=s)), rpc(n2, 'DERO.GetSC', dict(p, scid=s))) for s in scids])
    pi1, pi2 = rpc(main, 'DERO.GetPeerInfo') or {}, rpc(n2, 'DERO.GetPeerInfo') or {}
    ind = independence([x.get('address') for x in pi1.get('peers') or []],
                       [x.get('address') for x in pi2.get('peers') or []], pi2.get('ban_count'))
    AT = _audit_tasks()
    up = max(0, top - SETTLE)
    fps = {k: AT.node_fingerprint(AT.RI.Rpc(url=f'http://{hp}/json_rpc'), up, now=now) for k, hp in (('main', main), ('n2', n2))}
    rec = {'measured_at': time.strftime('%Y-%m-%dT%H:%M:%S%z', time.localtime(now)), 'tool': 'node2_check',
           'tip': {'main_height': int(i1['height']), 'n2_height': int(i2['height']),
                   'n2_tip_age_s': max(0, now - int(tip2.get('timestamp') or 0) // 1000), 'n2_version': i2.get('version')},
           'headers': dict(hd, n2_first_topo=first, top=top, fields=list(KEYS)),
           'supply': {'supply_same': i1.get('total_supply') == i2.get('total_supply'), 'total_supply': i1.get('total_supply'),
                      'treehash_same': th},
           'sc': dict(sc, read_at_topoheight=int(top), list_sha256_12=__import__('hashlib').sha256('\n'.join(scids).encode()).hexdigest()[:12]),
           'independence': ind,
           'fingerprints': {k: {'ident': {kk: v['ident'][kk] for kk in ('started_at', 'prunedheight', 'network')},
                                'chain': {'hash_at_upto': v['chain']['hash_at_upto']}} for k, v in fps.items()}}
    if health_of is not None:                 # R34 GT-B94 A7
        try:
            rec['health'] = health_of(now)
        except Exception as e:  # noqa: BLE001 — an unreadable node is unhealthy, never a pass
            rec['health'] = {'healthy': False, 'problems': [f'unreadable: {type(e).__name__}']}
    ok, checks = verdict(rec, AT.same_node)
    rec['ok'], rec['checks'] = ok, checks
    return rec


def read_scids(path, root=ROOT):
    """R34 GT-B89: the A4 SCID list from the file the CALLER wrote, outside the repository (SCIDs never enter a tracked
    file): one 64-hex SCID per line, '#' lines are comments (the format supply_lock.export_scids writes). Refused
    (ValueError) when the path is inside the repository, a line is not a 64-hex SCID, or the list is empty."""
    p = Path(path).resolve()
    try:
        p.relative_to(Path(root).resolve())
        inside = True
    except ValueError:
        inside = False
    if inside:
        raise ValueError(f'refused: the SCID list {path} is inside the repository')
    out, bad = [], 0
    for ln in p.read_text().splitlines():
        x = ln.strip().lower()
        if not x or x.startswith('#'):
            continue
        if re.fullmatch(r'[0-9a-f]{64}', x):
            out.append(x)
        else:
            bad += 1
    if bad:
        raise ValueError(f'refused: {bad} line(s) of the SCID list are not 64-hex SCIDs')
    if not out:
        raise ValueError('refused: the SCID list is empty (A4 would check nothing)')
    return sorted(set(out))


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument('--main', default='127.0.0.1:10102')
    ap.add_argument('--n2', default='127.0.0.1:20102')
    ap.add_argument('--scids', required=True, help='file OUTSIDE the repository: one 64-hex SCID per line (# comments); '
                    'written by the caller, e.g. supply_lock.py --live --export-scids FILE')
    ap.add_argument('--write', action='store_true', help=f'write {REC} through the record outbox')
    ap.add_argument('--max-tip-age', type=float, default=MAX_TIP_AGE, help='A7 (tools/nodehealth --max-tip-age)')
    ap.add_argument('--min-peers', type=int, default=MIN_PEERS, help='A7 (tools/nodehealth --min-peers; in + out, node 2 '
                    'has outbound peers only)')
    a = ap.parse_args(argv)
    try:
        scids = read_scids(a.scids)
    except (OSError, ValueError) as e:
        print(f'node2_check: --scids: {e}')
        return 2
    try:
        rec = live(a.main, a.n2, scids, health_of=lambda now: health(lambda m: rpc_checked(a.n2, m), now,
                                                                     a.max_tip_age, a.min_peers, fork_ref_of(a.main, a.n2)))
    except Exception as e:  # noqa: BLE001 — a node that cannot be read is exit 2, never a pass
        print(f'node2_check: cannot read a node: {type(e).__name__}')
        return 2
    print(json.dumps({k: rec[k] for k in ('ok', 'checks', 'headers', 'supply', 'sc', 'independence', 'tip', 'health') if k in rec}))
    if a.write:
        sys.path.insert(0, str(ROOT / 'playbooks'))
        import gtlib
        print('wrote', gtlib.write_record(REC, json.dumps(rec, indent=1, sort_keys=True) + '\n'))
    return 0 if rec['ok'] else 4


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
