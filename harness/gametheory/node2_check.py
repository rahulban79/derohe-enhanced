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
  R1b node 3 (R36 GT-B105, the user's 2026-11-28 decision): the same recipe on a STOCK UPSTREAM derod (build
     diversity) with its own hand-over peers; rpc/p2p/getwork ports (50102 / 51011 / 50100), P2P and getwork off;
     checked with --role node3 (default RPC 127.0.0.1:50102, its own records gt_node3_mainnet[_<ts>].json). A stock
     derod serves no DERO.GetPeerInfo, so A5 / A8 read node 3's peers from its --add-exclusive-node list (its
     launchd plist, read-only: a node started with exclusive nodes connects to those only, p2p/controller.go) and its
     ban count from its own ban_list.json; `independence.source` names which was used. The prepared files and the
     user's commands live outside the repository (node3/USER_STEPS.md under the persist directory)
  R4 undo (R35 GT-B155, the launchd era: node 2 runs as the LaunchAgent io.dero.derod.node2 with KeepAlive and stdin
     /dev/null, so it has NO console and `exit` cannot be typed; a kill is restarted by launchd):
       stop     launchctl bootout gui/$(id -u)/io.dero.derod.node2        (SIGTERM, ExitTimeOut, saves peers/bans)
       restart  launchctl kickstart -k gui/$(id -u)/io.dero.derod.node2   (e.g. a new binary)
       start    launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/io.dero.derod.node2.plist
     then `unban <ip>` in node 1's console for each hand-over peer (node 1 is the terminal node: it has a console),
     and check the undo by counts: node 1's GetPeerInfo ban_count falls by the number unbanned (A8 held -> 0).
     The miner agent io.dero.miner stays DISABLED in launchd's override database while the miner track is paused
     (`launchctl print-disabled gui/$(id -u)` lists it as disabled), so its plist's RunAtLoad does not start it at login.
     Every launchctl command here is a USER action (tools/launchd-derod/README.md, section "Node 2"); this tool only
     reads RPC and node 1's ban_list.json.
No address of any kind is written by this tool or its record: counts only (peer IPs never leave the nodes).

  launchd (R36 GT-B155, the round-open check; read-only: `launchctl print gui/<uid>/<label>` and `launchctl
  print-disabled gui/<uid>` are the only launchctl verbs it runs, it never bootstraps, boots out, kicks or edits):
    L1 node2_running   the node-2 job io.dero.derod.node2 is loaded and its state is running
    L2 node2_plist     its plist path lies in ~/Library/LaunchAgents (WARN otherwise: launchd loads LaunchAgents at
                       login, so a plist bootstrapped from elsewhere is gone after a logout; moving it is a user action)
    L3 node2_console   stdin path /dev/null (no console under KeepAlive: undo is bootout, never `exit`)
    L4 miner_disabled  while the current round's miner track is paused (harness/round.json tracks.miner),
                       io.dero.miner is disabled in launchd's override database (its plist keeps RunAtLoad true)
  python3 -I harness/gametheory/node2_check.py --launchd    exit 0 PASS (warnings allowed) · 4 a check failed · 2 launchctl
  unreadable. It prints states and verdicts only (no path, no argv) and a PUSH-NOTIFY line for each user action.

  check (read-only RPC on both nodes; JSON-RPC with Content-Type application/json):
    A1 at_tip       node 2's tip block is younger than TIP_AGE_MAX s and its height within 2 of node 1's; R35 GT-B128:
                    node 1's own tip block too (the reference is proven at the tip, never assumed)
    A2 headers      every topoheight both nodes serve (node 2's fastsync start .. tip - SETTLE) in a sample of >= 100
                    has the same hash, height, reward, difficulty, timestamp, tips and miners
    A3 tree         R35 GT-B128: the balance tree hash (GetEncryptedBalance of a registered key, the miner of the lowest
                    pinned block; never written) is the same on both nodes at PINNED_N pinned topoheights (top,
                    top - PINNED_STEP, ...), each on or above both floors. total_supply is dropped: GetInfo computes it
                    from the height (CalcSupply), so it proves nothing. A record without `tree` (before R35) is judged
                    on its old supply + tip tree hash fields
    A4 sc_state     every listed SCID has the same code, balance(s) and variables on both nodes
    A5 independent  node 2 has >= 1 peer, none on loopback/LAN, none shared with node 1's peer set; node 2 holds bans
    A6 distinct     audit_tasks.same_node(fp1, fp2) is False (two nodes, not two names of one node)
    A7 health       R34 GT-B94: node 2 judged by the rules of tools/nodehealth (judge(), main.go): DERO.GetSyncInfo
                    status "synced", the TIP BLOCK no older than --max-tip-age (180 s), >= --min-peers (1) handshaken
                    peers counting in + out (node 2 has outbound peers only), a chain fingerprint (when reported) on
                    the v3 chain; a node without GetSyncInfo (-32601) is read as GetInfo + GetLastBlockHeader and judged
                    on tip age and peers only. Read-only RPC 127.0.0.1:20102. The CLI always runs A7; a record
                    without a `health` block (live() called without health=) is judged on A1..A6 only. R35 GT-B128:
                    live() with health_of also judges node 1 by the same rules (`health_main`); A7 needs both healthy
    A8 handover     R35 GT-B128: node 1's bans that hold node 2's peers (the R2 hand-over): FAIL when none is held
                    (expired: node 1 may reconnect to them), WARN (in `warnings`, still a pass) when the soonest
                    expires in < HANDOVER_WARN_S (48 h). Counts and seconds only. R35 GT-B130: node 1's saved
                    ban_list.json (read-only; --ban-list, default <home>/dero-data/mainnet/ban_list.json, env
                    DERO_NODE1_BANLIST) is read too (`handover.file`: held / min_remaining_s from the saved expiries,
                    exact-host and CIDR entries); the live GetPeerInfo bans decide A8 and the file decides only when
                    the node served no ban list. A WARN or FAIL prints a PUSH-NOTIFY line naming the renewal file
                    (private/r35_renew_handover_bans.txt under the persist directory; addresses never leave it)
    A9 own_port     R36 B365 (parent R35-B30): each configured RPC port answers DERO.GetInfo itself, on the expected
                    network (mainnet), and the two ports are two nodes: their identities (started_at bucket, prunedheight,
                    version) differ. A derod whose bad --rpc-bind fell back to the default port (fixed in R35 lifecycle,
                    0fdc3fce) would answer on the other node's port: both identities equal -> FAIL; a port that does not
                    answer -> FAIL. GetInfo carries no node-tag (rpc/daemon_rpc.go GetInfo_Result; the tag is a p2p
                    handshake field and private, privkit ARGV_PRIVATE_FLAGS), so the identity is the GetInfo provenance
  R35 GT-B130: the record also carries `nodes` (role, RPC port, version, started_at, prunedheight per node: the node
  provenance of every two-node record) and every RPC read is paced (MIN_INTERVAL_S: <= 16 requests per second)

  python3 -I harness/gametheory/node2_check.py --scids FILE [--write]   exit 0 PASS · 4 a check failed · 2 unreadable
                                                                       (or the --scids file refused)
  --write (R35 GT-B128) writes the timestamped series harness/runtime/gt_node2_mainnet_<YYYYmmddTHHMMSS>.json and the
  latest copy harness/runtime/gt_node2_mainnet.json through the record outbox; run_gates G39 reads the series.
R34 GT-B89 (D-GT-75): the A4 list is an explicit --scids FILE the CALLER writes OUTSIDE the repository (read_scids
refuses a path inside it, a line that is not a 64-hex SCID and an empty list). Writers: supply_lock.py --live
--export-scids FILE (every contract of our mainnet run states; the file is 0600, the record keeps only the count and
sha256 prefix) or the gt_cycle turnstile export; the conventional place is the private directory next to the run
states (<GT_HOME>/../private/, as gt_external's opset salts), never harness/runtime. A4 reads every listed contract on
both nodes at ONE topoheight. R34 GT-B88: no header under max(node floors) is asked (gtlib.node_floor).
"""
import argparse, ipaddress, json, os, re, sys, time, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
REC = 'harness/runtime/gt_node2_mainnet.json'
REC_SERIES = 'harness/runtime/gt_node2_mainnet_{ts}.json'     # R35 GT-B128: one record per run, never overwritten
# R36 GT-B105: the checked node's role -> default RPC, its ports (rpc, p2p, getwork; P2P and getwork are off on both),
# its records, and where a stock node's exclusive peers / own bans are read (paths under the home directory, built at
# run time; never written into a record)
ROLES = {'node2': {'rpc': '127.0.0.1:20102', 'ports': (20102, 21011, 20100), 'rec': REC, 'series': REC_SERIES,
                   'dir': ('derohe-persist', 'node2'), 'label': 'io.dero.derod.node2'},
         'node3': {'rpc': '127.0.0.1:50102', 'ports': (50102, 51011, 50100), 'rec': 'harness/runtime/gt_node3_mainnet.json',
                   'series': 'harness/runtime/gt_node3_mainnet_{ts}.json', 'dir': ('derohe-persist', 'node3'),
                   'label': 'io.dero.derod.node3'}}
STOCK_SOURCE = 'exclusive-list (stock build: no DERO.GetPeerInfo)'
PINNED_N = 3            # R35 GT-B128 A3: tree hash pinned topoheights
PINNED_STEP = 50
HANDOVER_WARN_S = 48 * 3600   # R35 GT-B128 A8
MIN_INTERVAL_S = 0.06         # R35: every RPC read paced (<= ~16 requests per second over both nodes)
RENEWAL_HINT = 'private/r35_renew_handover_bans.txt under the persist directory'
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


def exclusive_hosts(plist_text):
    """R36 GT-B105: the hosts of a launchd plist's --add-exclusive-node=<host:port> arguments (in memory only). Pure."""
    return sorted({host_of(m) for m in re.findall(r'--add-exclusive-node=([^<\s"]+)', str(plist_text or ''))})


def independence_stock(peers_1, excl_hosts, info_2, bans_2):
    """R36 GT-B105 A5 for a node that serves no GetPeerInfo (a stock build): its peers are its exclusive list, so the
    overlap is node 1's live peer hosts against that list; n2_peers is what the node itself reports connected (GetInfo
    in + out, 0 when it reports none) and never more than the list allows. Counts only. Pure."""
    h1 = {host_of(p) for p in peers_1 or []}
    ex = set(excl_hosts or [])
    i = info_2 or {}
    conn = int(i.get('incoming_connections_count') or 0) + int(i.get('outgoing_connections_count') or 0)
    return {'n2_peers': min(conn, len(ex)), 'main_peers': len(h1), 'overlap': len(h1 & ex),
            'n2_local_peers': sum(1 for h in ex if is_local(h)), 'n2_bans': int(bans_2 or 0),
            'exclusive': len(ex), 'source': STOCK_SOURCE}


def role_files(role, home=None):
    """R36 GT-B105: (plist candidates, own ban_list.json) of a role, under the home directory. Pure."""
    home = Path(home or Path.home())
    r = ROLES[role]
    d = home.joinpath(*r['dir'])
    return [home / 'Library' / 'LaunchAgents' / f"{r['label']}.plist", d / f"{r['label']}.plist"], \
        d / 'data' / 'mainnet' / 'ban_list.json'


def stock_peer_view(role, home=None):
    """R36 GT-B105: (exclusive hosts, own ban count) read from the role's plist (the installed LaunchAgents copy first)
    and its own ban_list.json; ([], 0) when unreadable (A5 then fails: no evidence is never a pass)."""
    plists, bans = role_files(role, home)
    ex = []
    for pl in plists:
        try:
            ex = exclusive_hosts(pl.read_text())
        except OSError:
            continue
        if ex:
            break
    try:
        nb = len(json.loads(bans.read_text()))
    except (OSError, ValueError, TypeError):
        nb = 0
    return ex, nb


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
    tr = rec.get('tree')
    c = {
        'A1_at_tip': (t.get('n2_tip_age_s') is not None and t['n2_tip_age_s'] <= TIP_AGE_MAX
                      and abs(int(t.get('main_height', 0)) - int(t.get('n2_height', -10 ** 9))) <= HEIGHT_SLACK
                      and ('main_tip_age_s' not in t or (t['main_tip_age_s'] is not None
                                                         and t['main_tip_age_s'] <= TIP_AGE_MAX))),
        'A2_headers': (h.get('mismatch') == 0 and h.get('absent') == 0 and int(h.get('match', 0)) >= MIN_HEADERS),
        'A3_supply': (bool(s.get('supply_same')) and bool(s.get('treehash_same'))) if tr is None else tree_ok(tr),
        'A4_sc_state': int(sc.get('n', 0)) >= 1 and sc.get('diff') == 0,
        'A5_independent': (int(ind.get('n2_peers', 0)) >= 1 and ind.get('overlap') == 0
                           and ind.get('n2_local_peers') == 0 and int(ind.get('n2_bans', 0)) >= 1),
        'A6_distinct': bool(same_node) and bool(fp.get('main')) and bool(fp.get('n2'))
                       and not same_node(fp['main'], fp['n2']),
    }
    if 'health' in rec:                       # R34 GT-B94: the CLI always reads it
        hl = rec.get('health') or {}
        c['A7_health'] = hl.get('healthy') is True and not hl.get('problems')
        if 'health_main' in rec:              # R35 GT-B128: node 1 by the same rules
            hm = rec.get('health_main') or {}
            c['A7_health'] = c['A7_health'] and hm.get('healthy') is True and not hm.get('problems')
    if 'handover' in rec:                     # R35 GT-B128 A8
        c['A8_handover'] = handover_ok(rec.get('handover'))[0]
    if 'own_port' in rec:                     # R36 B365 A9 (re-derived from the per-node fields, never its own ok)
        op = rec.get('own_port') or {}
        ns = op.get('nodes') or []
        c['A9_own_port'] = (len(ns) == 2 and all(n.get('answered') is True and n.get('network_ok') is True
                                                 and n.get('endpoint') == 'own' for n in ns) and op.get('distinct') is True)
    return all(c.values()), c


def tree_ok(tr):
    """R35 GT-B128 A3: True when PINNED_N tree hashes were read on BOTH nodes and every pair is equal (a hash a node
    did not report is a failure, never agreement). Pure."""
    pts = (tr or {}).get('pinned') or []
    return (len(pts) >= PINNED_N and all(x.get('main') and x.get('n2') for x in pts)
            and all(x['main'] == x['n2'] for x in pts))


def handover(bans_main, peers_2):
    """R35 GT-B128 A8: node 1's running bans (GetPeerInfo bans: address, remaining_seconds) that hold node 2's peers.
    -> {'n2_peers', 'held', 'min_remaining_s'}. Counts and seconds only. Pure."""
    h2 = {host_of(p) for p in peers_2 or [] if p}
    rem = [int(b.get('remaining_seconds') or 0) for b in bans_main or [] if isinstance(b, dict) and host_of(b.get('address')) in h2]
    rem = [r for r in rem if r > 0]
    return {'n2_peers': len(h2), 'held': len(rem), 'min_remaining_s': min(rem) if rem else None}


def handover_file(banmap, peers_2, now):
    """R35 GT-B130: node 1's SAVED bans (ban_list.json: {ip or CIDR: expiry epoch}) that hold node 2's peers ->
    {'n2_peers', 'held', 'min_remaining_s'} (an entry covers a peer when it is the peer's host or a network holding it).
    Counts and seconds only. Pure."""
    h2 = {host_of(p) for p in peers_2 or [] if p}
    rem = []
    for h in h2:
        best = None
        for k, exp in (banmap or {}).items():
            try:
                hit = str(k) == h or ('/' in str(k) and ipaddress.ip_address(h) in ipaddress.ip_network(str(k), strict=False))
            except ValueError:
                hit = False
            if hit and int(exp) - int(now) > 0:
                best = max(best or 0, int(exp) - int(now))
        if best:
            rem.append(best)
    return {'n2_peers': len(h2), 'held': len(rem), 'min_remaining_s': min(rem) if rem else None}


def read_banlist(path):
    """node 1's ban_list.json (read-only) as {key: expiry}, or None when it cannot be read."""
    try:
        d = json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return None
    return {str(k): int(v) for k, v in d.items() if isinstance(v, (int, float))} if isinstance(d, dict) else None


def banlist_path(arg=None):
    return Path(arg or os.environ.get('DERO_NODE1_BANLIST') or Path.home() / 'dero-data' / 'mainnet' / 'ban_list.json')


def node_provenance(role, hp, info):
    """R35 GT-B130: who answered: role, RPC port (no host), version, started_at (10 s bucket), prunedheight. Pure."""
    i = info or {}
    port = str(hp).rsplit(':', 1)[-1]
    return {'role': role, 'rpc_port': int(port) if port.isdigit() else None, 'version': str(i.get('version', ''))[:60],
            'started_at': (int(time.time()) - int(i.get('uptime') or 0)) // 10 * 10 if i.get('uptime') is not None else None,
            'prunedheight': int(i.get('prunedheight') or 0), 'topoheight': int(i.get('topoheight') or 0)}


EXPECT_NETWORK = 'mainnet'      # R36 B365 A9


def i_own(reads, hp):
    """R36 B365 A9: hp is read by exactly one role (a configuration naming one port twice is 'shared'). Pure."""
    return sum(1 for _, h, _ in reads if str(h) == str(hp)) == 1


def net_matches(info, expect_network=EXPECT_NETWORK):
    """R36 B365 A9: derod's GetInfo leaves `network` EMPTY on mainnet (cmd/derod/rpc/rpc_dero_getinfo.go sets it only to
    "Simulator", and `testnet` true off mainnet), so mainnet = testnet not true and network '' or 'mainnet'; any other
    expectation compares the name. Pure."""
    name = str(info.get('network') or '').lower()
    if expect_network.lower() == 'mainnet':
        return info.get('testnet') is not True and name in ('', 'mainnet')
    return name == expect_network.lower()


def own_ports(reads, expect_network=EXPECT_NETWORK):
    """R36 B365 A9: reads = [(role, host:port, GetInfo result or None)] -> {nodes: [{role, rpc_port, answered,
    network_ok}], distinct, ok}. Two roles must answer on their own ports, on expect_network, with different identities
    (node_provenance started_at / prunedheight / version). Counts and ports only. Pure."""
    nodes, ids = [], []
    for role, hp, info in reads:
        pv = node_provenance(role, hp, info) if isinstance(info, dict) else {'role': role, 'rpc_port': None}
        ans = isinstance(info, dict) and bool(info.get('version'))
        net = net_matches(info, expect_network) if ans else False
        nodes.append({'role': role, 'rpc_port': node_provenance(role, hp, {})['rpc_port'], 'answered': ans, 'network_ok': net,
                      'endpoint': 'own' if i_own(reads, hp) else 'shared'})
        ids.append((pv.get('started_at'), pv.get('prunedheight'), pv.get('version')) if ans else None)
    distinct = (len(ids) == 2 and None not in ids and ids[0] != ids[1] and len({str(hp) for _, hp, _ in reads}) == 2)
    ok = len(nodes) == 2 and all(n['answered'] and n['network_ok'] for n in nodes) and distinct
    return {'nodes': nodes, 'distinct': distinct, 'ok': ok}


def handover_ok(ho):
    """(ok, warning or None) of A8: FAIL when node 1 holds no ban on node 2's peers (expired), WARN < 48 h. R35
    GT-B130: when node 1 served no live ban list (`live` False), the saved file decides. Pure."""
    ho = ho or {}
    if ho.get('live') is False and isinstance(ho.get('file'), dict):
        ho = ho['file']
    if not int(ho.get('held') or 0) or ho.get('min_remaining_s') is None:
        return False, None
    if int(ho['min_remaining_s']) < HANDOVER_WARN_S:
        return True, f"A8 WARN: a hand-over ban expires in {int(ho['min_remaining_s']) / 3600:.1f} h (< 48 h): renew it"
    return True, None


# ------------------------------------------------------------------ live, read-only
_LAST = [0.0]
BANLIST = [None]              # R35 GT-B130: node 1's saved ban map for live() (main reads --ban-list into it)
ROLE = ['node2']              # R36 GT-B105: the checked node's role for live() (main sets it from --role)


def _pace():
    w = _LAST[0] + MIN_INTERVAL_S - time.monotonic()
    if w > 0:
        time.sleep(w)
    _LAST[0] = time.monotonic()


def rpc(hp, method, params=None, timeout=30):
    _pace()
    body = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': method, **({'params': params} if params else {})}).encode()
    req = urllib.request.Request(f'http://{hp}/json_rpc', body, {'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r).get('result')


def rpc_checked(hp, method, params=None, timeout=30):
    """rpc() that raises RpcError(code, message) on a JSON-RPC error answer (A7 needs the -32601 fallback)"""
    _pace()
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


def live(main, n2, scids, sample=300, now=None, health_of=None, banlist=None, role=None, stock_view=None):
    """the record of A1..A6 (A7 too when health_of is given: health_of(now) -> the health() block of node 2); banlist:
    node 1's saved ban map (read_banlist) for A8's `file` block (R35 GT-B130; default BANLIST[0], which main sets).
    R36 GT-B105: role names the checked node (node2 / node3); a node that serves no GetPeerInfo (stock) is read through
    stock_view() -> (exclusive hosts, own ban count) (default stock_peer_view(role))"""
    banlist = banlist if banlist is not None else BANLIST[0]
    role = role or ROLE[0]
    i1, i2 = rpc(main, 'DERO.GetInfo'), rpc(n2, 'DERO.GetInfo')
    now = int(now or time.time())
    tip2 = header(n2, int(i2['topoheight'])) or {}
    tip1 = header(main, int(i1['topoheight'])) or {}          # R35 GT-B128 A1: node 1's own tip block
    top = min(int(i1['topoheight']), int(i2['topoheight'])) - SETTLE
    floor = max(node_floor(main, i1), node_floor(n2, i2))     # R34 GT-B88: no read under either node's floor
    first = first_topo(n2, top, floor)
    step = max(1, (top - first) // sample)
    topos = sorted(set(list(range(first, top, step)) + list(range(max(first, top - 100), top + 1))))
    hd = header_agree([(header(main, t), header(n2, t)) for t in topos])
    tree = pinned_tree(main, n2, top, floor)   # R35 GT-B128 A3: tree hash at pinned topoheights (no supply, no sleep)
    # R34 GT-B89: A4 reads every listed contract on both nodes at ONE topoheight (top), so a call landing between the two
    # reads is not a difference
    p = {'code': True, 'variables': True, 'topoheight': int(top)}
    sc = sc_agree([(rpc(main, 'DERO.GetSC', dict(p, scid=s)), rpc(n2, 'DERO.GetSC', dict(p, scid=s))) for s in scids])
    pi1, pi2 = rpc(main, 'DERO.GetPeerInfo') or {}, rpc(n2, 'DERO.GetPeerInfo')
    if isinstance(pi2, dict):
        peers2 = [x.get('address') for x in pi2.get('peers') or []]
        ind = dict(independence([x.get('address') for x in pi1.get('peers') or []], peers2, pi2.get('ban_count')),
                   source='GetPeerInfo')
    else:                                     # R36 GT-B105: a stock build serves no GetPeerInfo
        ex, nb = (stock_view or (lambda: stock_peer_view(role)))()
        peers2 = list(ex)
        ind = independence_stock([x.get('address') for x in pi1.get('peers') or []], ex, i2, nb)
        pi2 = {}
    AT = _audit_tasks()
    up = max(0, top - SETTLE)
    fps = {k: AT.node_fingerprint(AT.RI.Rpc(url=f'http://{hp}/json_rpc'), up, now=now) for k, hp in (('main', main), ('n2', n2))}
    rec = {'measured_at': time.strftime('%Y-%m-%dT%H:%M:%S%z', time.localtime(now)), 'tool': 'node2_check',
           'tip': {'main_height': int(i1['height']), 'n2_height': int(i2['height']),
                   'n2_tip_age_s': max(0, now - int(tip2.get('timestamp') or 0) // 1000), 'n2_version': i2.get('version'),
                   'main_tip_age_s': max(0, now - int(tip1.get('timestamp') or 0) // 1000) if tip1.get('timestamp') else None},
           'headers': dict(hd, n2_first_topo=first, top=top, fields=list(KEYS)),
           'tree': tree,
           'sc': dict(sc, read_at_topoheight=int(top), list_sha256_12=__import__('hashlib').sha256('\n'.join(scids).encode()).hexdigest()[:12]),
           'independence': ind,
           'handover': dict(handover(pi1.get('bans'), peers2),
                            live=isinstance(pi1.get('bans'), list),
                            file=(handover_file(banlist, peers2, now) if banlist is not None else None)),
           'role': role,                                                            # R36 GT-B105
           'nodes': [node_provenance('node1', main, i1), node_provenance(role, n2, i2)],
           'own_port': own_ports([('node1', main, i1), (role, n2, i2)]),          # R36 B365 A9
           'fingerprints': {k: {'ident': {kk: v['ident'][kk] for kk in ('started_at', 'prunedheight', 'network')},
                                'chain': {'hash_at_upto': v['chain']['hash_at_upto']}} for k, v in fps.items()}}
    if health_of is not None:                 # R34 GT-B94 A7
        try:
            rec['health'] = health_of(now)
        except Exception as e:  # noqa: BLE001 — an unreadable node is unhealthy, never a pass
            rec['health'] = {'healthy': False, 'problems': [f'unreadable: {type(e).__name__}']}
        try:                                  # R35 GT-B128: node 1 by the same rules (v3 on its own store: no fork_ref)
            rec['health_main'] = health(lambda m: rpc_checked(main, m), now)
        except Exception as e:  # noqa: BLE001
            rec['health_main'] = {'healthy': False, 'problems': [f'unreadable: {type(e).__name__}']}
    ok, checks = verdict(rec, AT.same_node)
    rec['ok'], rec['checks'] = ok, checks
    w = handover_ok(rec['handover'])[1]
    rec['warnings'] = [w] if w else []
    return rec


def pinned_tree(main, n2, top, floor, n=PINNED_N, step=PINNED_STEP):
    """R35 GT-B128 A3: the balance tree hash (12 hex) on both nodes at n pinned topoheights top, top - step, ... (each
    >= floor). The key is the first resolved miner of the lowest pinned block's header on node 1 (registered at that
    height and above; in memory only). A hash a node does not serve is None (A3 fails). Read-only."""
    topos = [t for t in (int(top) - i * int(step) for i in range(int(n))) if t >= int(floor)]
    hb = (header(main, min(topos)) or {}) if topos else {}
    key = next((m for m in hb.get('miners') or [] if m and m != 'unknown'), None)

    def th(hp, t):
        if not key:
            return None
        try:
            r = rpc(hp, 'DERO.GetEncryptedBalance', {'address': key, 'topoheight': int(t)}) or {}
        except Exception:  # noqa: BLE001 — not served: None, never agreement
            return None
        return str(r.get('treehash') or '')[:12].lower() or None
    return {'pinned': [{'topoheight': t, 'main': th(main, t), 'n2': th(n2, t)} for t in topos], 'key': 'block miner' if key else None}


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


NODE2_LABEL = 'io.dero.derod.node2'
MINER_LABEL = 'io.dero.miner'


def _launchd_field(text, key):
    m = re.search(r'^\t' + re.escape(key) + r' = (.*)$', text or '', re.M)
    return m.group(1).strip() if m else None


def miner_track(root=ROOT):
    """the current round's miner track ('paused' / 'active' / None) from harness/round.json. Reads one file."""
    try:
        reg = json.loads((Path(root) / 'harness/round.json').read_text())
        cur = reg.get('current')
        return next((r.get('tracks') or {} for r in reg.get('rounds') or [] if r.get('id') == cur), {}).get('miner')
    except (OSError, ValueError):
        return None


def launchd_check(print_n2, print_disabled, home, miner='paused'):
    """R36 GT-B155 L1..L4 over the text of `launchctl print gui/<uid>/io.dero.derod.node2` (None: the service is not
    loaded) and `launchctl print-disabled gui/<uid>`. Returns {'checks', 'warnings', 'actions', 'ok'}: states and
    verdicts only, never a path. Pure."""
    checks, warns, actions = {}, [], []
    state = _launchd_field(print_n2, 'state') if print_n2 else None
    checks['node2_running'] = state == 'running'
    if not checks['node2_running']:
        actions.append(f'node 2 is not running under launchd ({state or "not loaded"}): the user bootstraps '
                       f'{NODE2_LABEL} (node2_check R4 start)')
    path = _launchd_field(print_n2, 'path') if print_n2 else None
    la = str(Path(home) / 'Library' / 'LaunchAgents') + '/'
    in_la = bool(path) and path.startswith(la) and '/' not in path[len(la):]
    checks['node2_plist'] = True                     # a WARN, not a failure
    if print_n2 and not in_la:
        warns.append('node2_plist: the loaded plist is outside ~/Library/LaunchAgents (not reloaded after a logout)')
        actions.append(f'move the {NODE2_LABEL} plist into ~/Library/LaunchAgents, then bootout + bootstrap it from there')
    stdin = _launchd_field(print_n2, 'stdin path') if print_n2 else None
    checks['node2_console'] = (stdin == '/dev/null') if print_n2 else False
    disabled = re.search(r'"' + re.escape(MINER_LABEL) + r'"\s*=>\s*(disabled|enabled|true|false)', print_disabled or '')
    miner_off = bool(disabled) and disabled.group(1) in ('disabled', 'true')
    if miner == 'paused':
        checks['miner_disabled'] = miner_off
        if not miner_off:
            actions.append(f'the miner track is paused but {MINER_LABEL} is not disabled in launchd: the user runs '
                           f'launchctl disable gui/<uid>/{MINER_LABEL}')
    else:
        checks['miner_disabled'] = True
    return {'checks': checks, 'warnings': warns, 'actions': actions, 'ok': all(checks.values()),
            'miner_track': miner, 'node2_state': state or 'not loaded', 'node2_plist_in_launchagents': in_la}


def launchctl_read(argv, run=None):
    """(rc, text) of one read-only launchctl verb (print / print-disabled only)."""
    if len(argv) < 2 or argv[0] != 'launchctl' or argv[1] not in ('print', 'print-disabled'):
        raise ValueError('refused: only launchctl print / print-disabled are run')
    import subprocess
    run = run or (lambda a: subprocess.run(a, capture_output=True, text=True, timeout=30))
    p = run(argv)
    return p.returncode, (p.stdout or '') + (p.stderr or '')


def launchd_main(run=None, home=None, uid=None, root=ROOT):
    uid = os.getuid() if uid is None else uid
    home = home or str(Path.home())
    try:
        rc_d, dis = launchctl_read(['launchctl', 'print-disabled', f'gui/{uid}'], run)
        rc_n, n2 = launchctl_read(['launchctl', 'print', f'gui/{uid}/{NODE2_LABEL}'], run)
    except Exception as e:  # noqa: BLE001 — unreadable is exit 2, never a pass
        print(f'node2_check --launchd: launchctl unreadable: {type(e).__name__}')
        return 2
    if rc_d != 0:
        print('node2_check --launchd: launchctl print-disabled failed')
        return 2
    res = launchd_check(n2 if rc_n == 0 else None, dis, home, miner_track(root))
    print(json.dumps({k: res[k] for k in ('ok', 'checks', 'warnings', 'miner_track', 'node2_state',
                                          'node2_plist_in_launchagents')}))
    for a in res['actions']:
        print(f'PUSH-NOTIFY: node2_check launchd: {a}')
    return 0 if res['ok'] else 4


def main(argv):
    if '--launchd' in argv:                  # R36 GT-B155: the read-only round-open launchd check (needs no --scids)
        return launchd_main()
    ap = argparse.ArgumentParser()
    ap.add_argument('--main', default='127.0.0.1:10102')
    ap.add_argument('--role', choices=sorted(ROLES), default='node2', help='R36 GT-B105: the node checked against node 1 '
                    '(node3: the stock-upstream third node, RPC 50102, its own records)')
    ap.add_argument('--n2', default='127.0.0.1:20102')
    # R36 GT-B105: without an explicit --n2, --role node3 reads node 3's port (ROLES); sync_mirror reads the line above
    ap.add_argument('--scids', required=True, help='file OUTSIDE the repository: one 64-hex SCID per line (# comments); '
                    'written by the caller, e.g. supply_lock.py --live --export-scids FILE')
    ap.add_argument('--write', action='store_true', help=f'write {REC} through the record outbox')
    ap.add_argument('--max-tip-age', type=float, default=MAX_TIP_AGE, help='A7 (tools/nodehealth --max-tip-age)')
    ap.add_argument('--min-peers', type=int, default=MIN_PEERS, help='A7 (tools/nodehealth --min-peers; in + out, node 2 '
                    'has outbound peers only)')
    ap.add_argument('--ban-list', default=None, help="R35 GT-B130: node 1's ban_list.json (read-only; default "
                    '<home>/dero-data/mainnet/ban_list.json or env DERO_NODE1_BANLIST)')
    a = ap.parse_args(argv)
    if not any(x == '--n2' or x.startswith('--n2=') for x in argv):
        a.n2 = ROLES[a.role]['rpc']
    ROLE[0] = a.role
    BANLIST[0] = read_banlist(banlist_path(a.ban_list))      # R35 GT-B130: live() reads it for A8's `file` block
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
    print(json.dumps({k: rec[k] for k in ('ok', 'checks', 'warnings', 'headers', 'tree', 'sc', 'independence', 'handover', 'tip',
                                          'health', 'health_main', 'nodes', 'own_port', 'role') if k in rec}))
    ok8, w8 = handover_ok(rec.get('handover'))
    if w8 or not ok8:                         # R35 GT-B130: the main session forwards this line (PushNotification)
        print(f"PUSH-NOTIFY: node2_check A8 {'WARN ' + w8 if ok8 else 'FAIL: node 1 holds no hand-over ban (expired)'}; "
              f'renew in node 1 console with the lines of {RENEWAL_HINT}')
    if a.write:
        sys.path.insert(0, str(ROOT / 'playbooks'))
        import gtlib
        text = json.dumps(rec, indent=1, sort_keys=True) + '\n'
        ts = time.strftime('%Y%m%dT%H%M%S', time.strptime(rec['measured_at'][:19], '%Y-%m-%dT%H:%M:%S'))
        r = ROLES[a.role]                     # R36 GT-B105: node 3 never overwrites node 2's records (G39 reads node 2's)
        print('wrote', gtlib.write_record(r['series'].format(ts=ts), text))      # R35 GT-B128: the series G39 reads
        print('wrote', gtlib.write_record(r['rec'], text))
    return 0 if rec['ok'] else 4


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
