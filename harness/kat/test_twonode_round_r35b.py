#!/usr/bin/env python3
"""test_twonode_round_r35b.py — KAT: R35 two-node operations and independence (child rft GT-B128 GT-B129 GT-B130
GT-B133 GT-B155, parent rft B368 B369 / R35-P13). Offline: every RPC answer, the chain and the records are fakes; one
loopback socket on a free ephemeral port (K3), stopped before the KAT ends; OUTBOX and GT_HOME point into a temp dir.

  K1  lying_relay.lie: a header hash at/above --lie-from changes in its FIRST hex digit (12-hex prefixes see it), one
      below stays; GetEncryptedBalance treehash and GetSC balance/stringkeys change; GetInfo passes unchanged
  K2  lying_relay refusals: a non-loopback bind, a node port, an upstream that is node 1; a write method is answered
      -32601 and never forwarded
  K3  the relay over a real loopback socket (fake upstream): the client reads the lie, the relay stops, the port closes
  K4  twonode_round pure parts: peer_overlap, bootstrap_entry, diversity (5 axes), gates (overlap 0, both compares,
      tree agree, provenance node1/node2), leaks (the shared privkit recogniser: a public IPv4 / IPv6 refused, loopback kept)
  K5  twonode_round.judge_controls: every alarm caught -> all True; each control's own failure -> that control False
  K6  node2_check A8 from node 1's ban_list.json: exact and CIDR entries, expired entries ignored; the file decides
      only when node 1 served no live ban list; node_provenance holds no host
  K7  sentinel_respond --drill: the record carries status.drill and the notify step writes notify/drill.jsonl (never
      the PUSH queue pending.jsonl); without --drill it writes pending.jsonl
  K8  pool_audit: node_of names node 2 by port 20102 (a _node2 record names node 2), stamp adds node + measured_at,
      pair_records ok only with roles node1/node2, the same epoch and identical results (node-local fields ignored)
  K9  twonode_gate over fixture records: all PASS; no positive-control record -> T5 FAIL; overlap 1 -> T2 FAIL; a
      dry-run sentinel record -> T5 FAIL; a _node2 record without its node -> T6 FAIL; no propagation record -> T7
      FAIL (R36 GT-B159)
  K10 peer_sampler: sample_node counts out/in, ex_out_banned, lost_to_ban; attribute marks node 2 the observer;
      refuse_dir refuses the repository; check_hp refuses the getwork port
  K11 the node-2 runbook (GT-B155): node2_check's R4 and tools/launchd-derod/README.md name bootout / kickstart -k /
      the LaunchAgents plist / the disabled miner agent; `exit` is no longer the undo
  K12 fix_build_verify S7 runs twonode_round s7 then twonode_gate right after audit_security_gate
  K13 twonode_round.positive_control offline: relay stopped once, temp dir removed, no drill record -> not caught
Planted defects (each must be caught): see MUTANTS.
  python3 -I harness/kat/test_twonode_round_r35b.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import atexit, contextlib, importlib.util, io, json, os, shutil, socket, sys, tempfile, time, types, urllib.request, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
TMP = Path(tempfile.mkdtemp(prefix='kat_twonode_r35b_'))
atexit.register(shutil.rmtree, TMP, ignore_errors=True)     # R35 verifier: no temp dir left behind
os.environ.update(GT_HOME=str(TMP / 'home' / 'gt-sim'), DERO_RECORD_OUTBOX=str(TMP / 'box'))
SRC = {'LR': ROOT / 'harness/gametheory/lying_relay.py', 'TR': ROOT / 'harness/gametheory/twonode_round.py',
       'N2': ROOT / 'harness/gametheory/node2_check.py', 'SR': ROOT / 'playbooks/sentinel_respond.py',
       'PA': ROOT / 'harness/gametheory/pool_audit.py', 'TG': ROOT / 'harness/kit/twonode_gate.py',
       'PS': ROOT / 'harness/intel/peer_sampler.py', 'FB': ROOT / 'harness/pipeline/fix_build_verify.py',
       'RD': ROOT / 'tools/launchd-derod/README.md'}
H64 = 'ab' * 32


def load(key, src=None):
    for sub in ('playbooks', 'harness/gametheory', 'harness/kit'):
        if str(ROOT / sub) not in sys.path:
            sys.path.insert(0, str(ROOT / sub))
    p = SRC[key]
    spec = importlib.util.spec_from_file_location(f'k35b_{key}_{uuid.uuid4().hex[:6]}', p)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(p)
    exec(compile(src if src is not None else p.read_text(), str(p), 'exec'), m.__dict__)
    return m


def mods(over=None):
    over = over or {}
    out = {k: load(k, over.get(k)) for k in ('LR', 'TR', 'N2', 'SR', 'PA', 'TG', 'PS')}
    out['FB'] = over.get('FB', SRC['FB'].read_text())
    out['RD'] = over.get('RD', SRC['RD'].read_text())
    out['N2src'] = over.get('N2', SRC['N2'].read_text())
    return out


def raises(fn):
    try:
        fn()
    except (ValueError, OSError):
        return True
    return False


def k1(M):
    LR = M['LR']
    hdrs = {'headers': [{'topoheight': 99, 'hash': 'c' * 64}, {'topoheight': 100, 'hash': 'c' * 64}, {'topoheight': 101, 'hash': '0' + 'c' * 63}]}
    m_rg = 'DERO.GetBlockHeadersRange'
    r, n = LR.lie(m_rg, hdrs, LR.LIES, 100)
    hs = [h['hash'] for h in r['headers']]
    a = (hs[0] == 'c' * 64 and hs[1][:12] != ('c' * 64)[:12] and hs[2][:12] != ('0' + 'c' * 63)[:12] and n == 2
         and hdrs['headers'][1]['hash'] == 'c' * 64)
    # the second argument of lie() is an ANSWER (a result), never request params: the names come from the module
    m_eb, m_sc, m_gi, m_gb = 'DERO.GetEncryptedBalance', 'DERO.GetSC', 'DERO.GetInfo', 'DERO.GetBlock'
    ans_eb, ans_sc = {'treehash': 'd' * 64}, {'balance': 5, 'stringkeys': {'x': '1'}}
    ans_gi, ans_gb = {'topoheight': 7, 'hash': 'e' * 64}, {'block_header': {'topoheight': 150, 'hash': 'f' * 64}}
    tb, nt = LR.lie(m_eb, ans_eb, LR.LIES)
    sc, ns = LR.lie(m_sc, ans_sc, LR.LIES)
    gi, ng = LR.lie(m_gi, ans_gi, LR.LIES)
    blk, nb = LR.lie(m_gb, ans_gb, ('hash',), 100)
    ok = (a and tb['treehash'][:12] != ('d' * 64)[:12] and nt == 1 and sc['balance'] == 6 and 'r35_lying_relay' in sc['stringkeys']
          and ns == 2 and gi == {'topoheight': 7, 'hash': 'e' * 64} and ng == 0 and blk['block_header']['hash'][0] != 'f' and nb == 1)
    return ok, (hs, n, nt, ns, ng, nb)


def k2(M):
    LR = M['LR']
    sent = []
    r = LR.Relay(port=47991, opener=lambda req: (sent.append(json.loads(req.data)), json.dumps({'result': {'topoheight': 1}}).encode())[1])
    w = r.answer({'id': 1, 'method': 'DERO.SendRawTransaction', 'params': {'tx_as_hex': '00'}})
    g = r.answer({'id': 2, 'method': 'DERO.GetInfo'})
    c = [raises(lambda: LR.check_bind('0.0.0.0', 47991)), raises(lambda: LR.check_bind('127.0.0.1', 20102)),
         raises(lambda: LR.check_bind('127.0.0.1', 10102)), raises(lambda: LR.check_upstream('127.0.0.1:10102')),
         raises(lambda: LR.check_upstream('192.0.2.1:20102')), not raises(lambda: LR.check_upstream('127.0.0.1:20102'))]
    ok = (all(c) and (w.get('error') or {}).get('code') == -32601 and [x['method'] for x in sent] == ['DERO.GetInfo']
          and g.get('result') == {'topoheight': 1} and r.stats['refused'] == 1)
    return ok, (c, w.get('error'), [x['method'] for x in sent])


def free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


def k3(M):
    LR = M['LR']
    port = free_port()
    up = lambda req: json.dumps({'jsonrpc': '2.0', 'id': 1, 'result': {'block_header': {'topoheight': 5, 'hash': 'a' * 64}}}).encode()  # noqa: E731
    r = LR.Relay(port=port, opener=up).start()
    try:
        body = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'DERO.GetBlockHeaderByTopoHeight', 'params': {'topoheight': 5}}).encode()
        got = json.loads(urllib.request.urlopen(urllib.request.Request(f'http://127.0.0.1:{port}/json_rpc', body,
                                                                       {'Content-Type': 'application/json'}), timeout=10).read())
    finally:
        st = r.stop()
    s = socket.socket()
    closed = s.connect_ex(('127.0.0.1', port)) != 0
    s.close()
    h = got['result']['block_header']['hash']
    return h[0] != 'a' and h[1:] == 'a' * 63 and st['altered_answers'] == 1 and closed, (h[:4], st['altered_answers'], closed)


def good_round(TR, n2=None):
    nodes = [{'role': 'node1', 'version': 'r34', 'started_at': 1000, 'prunedheight': 7498540},
             {'role': 'node2', 'version': 'r34', 'started_at': 1030, 'prunedheight': 7930057}]
    pe = {'n1': 30, 'n2': 6, 'overlap': 0}
    bt = [TR.bootstrap_entry('node1', {'prunedheight': 7498540}, 'aa' * 6, 'aa' * 6, 7930065),
          TR.bootstrap_entry('node2', {'prunedheight': 7930057}, 'aa' * 6, 'aa' * 6, 7930065)]
    rec = {'measured_at': '2026-11-25T12:00:00-0800', 'nodes': nodes, 'consensus_compare': {'agree': True},
           'live_window_compare': {'agree': True}, 'peers': pe, 'bootstrap': bt, 'diversity': TR.diversity(nodes, pe, bt)}
    rec['gates'], rec['ok'] = TR.gates(rec)
    return rec


def k4(M):
    TR, N2 = M['TR'], M['N2']
    po = TR.peer_overlap(['198.51.100.1:1', '198.51.100.2:2'], ['198.51.100.2:9', '203.0.113.5:1'], N2.host_of)
    rec = good_round(TR)
    dv = rec['diversity']
    bad = json.loads(json.dumps(rec))
    bad['peers']['overlap'] = 1
    nt = json.loads(json.dumps(rec))
    nt['bootstrap'][1]['tree_agree'] = False
    nc = json.loads(json.dumps(rec))
    nc['consensus_compare']['agree'] = False
    np_ = json.loads(json.dumps(rec))
    np_['nodes'][1]['role'] = 'node1'
    res = [TR.gates(x)[1] for x in (rec, bad, nt, nc, np_)]
    lk = [TR.leaks(json.dumps(rec)), TR.leaks('{"rpc": "127.0.0.1:20102"}'), TR.leaks('peer 8.8.4.4:11011'), TR.leaks('peer 2a00:1450::1')]
    ok = (po == {'n1': 2, 'n2': 2, 'overlap': 1} and rec['ok'] is True and res == [True, False, False, False, False]
          and dv['axes'] == 5 and dv['axes_diverse'] == 2 and dv['peers']['diverse'] and not dv['build']['diverse']
          and dv['bootstrap']['diverse'] and not dv['restart']['diverse'] and lk == [False, False, True, True])
    return ok, (po, res, dv['axes_diverse'], lk)


def good_controls(TR):
    return {'node2_check': {'rc': 4}, 'consensus_compare': {'rc': 4, 'agree': False}, 'live_window_compare': {'rc': 4, 'agree': False},
            'audit_verify': {'rc': 4, 'summary': {'NODES-DISAGREE': 2}},
            'sentinel_respond': {'rc': 1, 'dry_run': False, 'triggers': 2, 'drill': TR.DRILL, 'record': 'sentinel_response_20261125T200000.json'}}


def k5(M):
    TR = M['TR']
    c = good_controls(TR)
    base = TR.judge_controls(c)
    flips = []
    for k, ch in (('node2_check', {'rc': 0}), ('consensus_compare', {'agree': True}), ('live_window_compare', {'rc': 0}),
                  ('audit_verify', {'summary': {'VERIFIED': 3}}), ('sentinel_respond', {'dry_run': True}),
                  ('sentinel_respond', {'triggers': 0})):
        x = json.loads(json.dumps(c))
        x[k].update(ch)
        flips.append(TR.judge_controls(x)[k])
    return all(base.values()) and flips == [False] * 6, (base, flips)


def k6(M):
    N2 = M['N2']
    now = 1_000_000
    bm = {'198.51.100.7': now + 100 * 3600, '203.0.113.0/24': now + 10 * 3600, '192.0.2.9': now - 5}
    peers = ['198.51.100.7:11011', '203.0.113.44:10101', '192.0.2.9:10101']
    hf = N2.handover_file(bm, peers, now)
    ok1 = hf == {'n2_peers': 3, 'held': 2, 'min_remaining_s': 10 * 3600}
    live_none = {'held': 0, 'min_remaining_s': None, 'n2_peers': 3, 'live': False, 'file': hf}
    live_zero = {'held': 0, 'min_remaining_s': None, 'n2_peers': 3, 'live': True, 'file': hf}
    o1, w1 = N2.handover_ok(live_none)
    o2, _ = N2.handover_ok(live_zero)
    far = N2.handover_ok({'held': 6, 'min_remaining_s': 30 * 86400, 'live': True})
    prov = N2.node_provenance('node2', '127.0.0.1:20102', {'version': 'v', 'uptime': 50, 'prunedheight': 7, 'topoheight': 9})
    ok = (ok1 and o1 is True and w1 and 'WARN' in w1 and o2 is False and far == (True, None) and prov['rpc_port'] == 20102
          and '127.0.0.1' not in json.dumps(prov) and prov['role'] == 'node2')
    return ok, (hf, (o1, w1), o2, far, prov)


def k7(M):
    SR = M['SR']
    out = []
    for drill in ('r35-positive-control', None):
        nd = TMP / f'notify_{uuid.uuid4().hex[:6]}'
        a = types.SimpleNamespace(drill=drill, network='mainnet', dry_run=False, second_daemon='127.0.0.1:40102', height=10,
                                  round_id='R35', track=None, window=10, daemon=['127.0.0.1:10102'])
        r = SR.Responder(a, runner=lambda argv: (0, ''), notify_dir=nd, now=lambda: 1795600000)
        with contextlib.redirect_stdout(io.StringIO()) as so:
            r.notify('planted')
        doc, _ = r.respond([], agree=False, nodes=2)
        out.append((sorted(p.name for p in nd.iterdir()), doc['status'].get('drill'), so.getvalue().split(':')[0]))
    ok = out == [(['drill.jsonl'], 'r35-positive-control', 'DRILL-NOTIFY'), (['pending.jsonl'], None, 'PUSH-NOTIFY')]
    return ok, out


def k8(M):
    PA = M['PA']
    n2 = PA.node_of('127.0.0.1:20102', {'version': 'r34', 'prunedheight': 7930057, 'uptime': 10})
    n1 = PA.node_of('http://127.0.0.1:10102/json_rpc', {})
    a = PA.stamp({'epoch': 5, 'credits': {'t': 1}, 'read_at': {'topoheight': 1}}, '127.0.0.1:10102', {})
    b = PA.stamp({'epoch': 5, 'credits': {'t': 1}, 'read_at': {'topoheight': 2}}, '127.0.0.1:20102', {})
    p_ok = PA.pair_records(a, b)
    c = dict(b)
    c.pop('node')
    p_norole = PA.pair_records(a, c)
    d = dict(b, credits={'t': 2})
    p_diff = PA.pair_records(a, d)
    e = dict(b, epoch=6)
    p_ep = PA.pair_records(a, e)
    ok = (n2['role'] == 'node2' and n2['rpc_port'] == 20102 and n1['role'] == 'node1' and 'measured_at' in a
          and p_ok['ok'] and not p_norole['ok'] and not p_diff['ok'] and p_diff['diff_n'] == 1 and not p_ep['ok'])
    return ok, (n2['role'], n1['role'], p_ok['ok'], p_norole['roles'], p_diff['diff_n'], p_ep['ok'])


class FakeGG:
    START = None

    @staticmethod
    def _iso(s):
        import datetime
        try:
            d = datetime.datetime.fromisoformat(str(s))
        except (TypeError, ValueError):
            return None
        return d if d.tzinfo else None

    @staticmethod
    def round_start(root=None):
        return FakeGG._iso('2026-11-25T00:00:00-0800')


def fixture(M, root, pc=True, overlap=0, dry=False, node2_named=True, prop=True):
    TR = M['TR']
    rt = Path(root) / 'harness/runtime'
    rt.mkdir(parents=True, exist_ok=True)
    rec = good_round(TR)
    rec['peers']['overlap'] = overlap
    rec['gates'], rec['ok'] = TR.gates(rec)
    (rt / 'gt_twonode_round_20261125T120000.json').write_text(json.dumps(rec))
    if pc:
        c = good_controls(TR)
        (rt / 'gt_positive_control_20261125T120500.json').write_text(json.dumps(
            {'measured_at': '2026-11-25T12:05:00-0800', 'controls': c, 'caught': TR.judge_controls(c), 'relay': {'stopped': True}}))
        sdoc = {'schema': M['SR'].SCHEMA, 'at': '2026-11-25T20:04:00+00:00',
                'status': {'state': 'alarm', 'triggers': [{'source': 'rolling', 'why': 'x'}], 'dry_run': dry, 'drill': TR.DRILL},
                'steps': [{'step': s, 'ok': True} for s in ('rederive rolling', 'capture consensus_intel + peer_intel',
                                                            'disclosure_track --live', 'notify', 'disclosure_track fact', 'never pop')]}
        (rt / 'sentinel_response_20261125T200000.json').write_text(json.dumps(sdoc))
    PA = M['PA']
    (rt / 'gt_pool_reaudit_mainnet_e7.json').write_text(json.dumps(PA.stamp({'epoch': 7, 'credits': {'t': 1}}, '127.0.0.1:10102', {})))
    b = PA.stamp({'epoch': 7, 'credits': {'t': 1}}, '127.0.0.1:20102', {})
    if not node2_named:
        b.pop('node')
    (rt / 'gt_pool_reaudit_mainnet_e7_node2.json').write_text(json.dumps(b))
    if prop:                                    # R36 GT-B159: T7
        pr = {'measured_at': '2026-11-25T12:10:00-0800', 'window_s': 600, 'ratio_min': TR.PROP_RATIO_MIN,
              'nodes': {'node1': {'first': 300, 'dup': 900, 'paths_first_relay': 4}, 'node2': {'first': 290, 'dup': 200, 'paths_first_relay': 3}}}
        pr['gates'], pr['ok'], pr['ratio'] = TR.propagation_gates(pr)
        (rt / 'gt_twonode_propagation_20261125T121000.json').write_text(json.dumps(pr))


def k9(M):
    res = {}
    for name, kw in (('good', {}), ('nopc', {'pc': False}), ('overlap', {'overlap': 1}), ('dry', {'dry': True}),
                     ('unnamed', {'node2_named': False}), ('noprop', {'prop': False})):
        root = TMP / f'g_{name}_{uuid.uuid4().hex[:4]}'
        fixture(M, root, **kw)
        out = M['TG'].gate(root=root, box=TMP / 'emptybox', mods=(M['TR'], FakeGG, M['SR'], M['PA']))
        res[name] = sorted(r['id'] for r in out if not r['ok'])
    ok = res == {'good': [], 'nopc': ['T5'], 'overlap': ['T2'], 'dry': ['T5'], 'unnamed': ['T6'], 'noprop': ['T7']}
    return ok, res


def k10(M):
    PS = M['PS']
    salt = 's'
    pi1 = {'peers': [{'address': '198.51.100.1:1', 'incoming': False}, {'address': '198.51.100.2:1', 'incoming': False},
                     {'address': '203.0.113.9:5', 'incoming': True}], 'bans': [], 'ban_count': 0}
    r1, seen, prev = PS.sample_node({'white_peerlist_size': 3}, pi1, 'p2p_handshake_failures_total 10\n', salt, set(), set())
    pi2 = {'peers': [{'address': '198.51.100.1:1', 'incoming': False}], 'bans': [{'address': '198.51.100.2'}], 'ban_count': 1}
    r2, seen, prev = PS.sample_node({'white_peerlist_size': 3}, pi2, 'p2p_handshake_failures_total 40\n', salt, seen, prev)
    rows = [{'t': 0, 'at': 'a', 'nodes': {'node1': dict(r1), 'node2': dict(r1)}},
            {'t': 3600, 'at': 'b', 'nodes': {'node1': dict(r2), 'node2': dict(r2)}}]
    a1, a2 = PS.attribute(rows, 'node1'), PS.attribute(rows, 'node2')
    ok = (r1['out'] == 2 and r1['in'] == 1 and r2['out'] == 1 and r2['ex_out_banned'] == 1 and r2['lost_out'] == 1
          and r2['lost_to_ban'] == 1 and r2['hs_fail'] == 40.0 and a1['hs_fail_per_hour']['total'] == 30.0
          and 'bans took 1' in a1['cause'] and 'observer' in a2['cause'] and a2['floor_met'] is None
          and PS.refuse_dir(ROOT / 'harness') and not PS.refuse_dir(TMP / 'ps') and raises(lambda: PS.check_hp('127.0.0.1:10100'))
          and '198.51.100' not in json.dumps([r1, r2]))
    return ok, (r1['out'], r2['ex_out_banned'], r2['lost_to_ban'], a1['cause'][:60], a2['cause'][:20])


def k11(M):
    n2, rd = M['N2src'], M['RD']
    need_n2 = ('launchctl bootout gui/$(id -u)/io.dero.derod.node2', 'launchctl kickstart -k gui/$(id -u)/io.dero.derod.node2',
               '~/Library/LaunchAgents/io.dero.derod.node2.plist', 'io.dero.miner stays DISABLED')
    need_rd = ('## Node 2', 'launchctl bootout gui/$(id -u)/io.dero.derod.node2', 'launchctl kickstart -k gui/$(id -u)/io.dero.derod.node2',
               '~/Library/LaunchAgents/io.dero.derod.node2.plist', 'print-disabled', 'twonode_round.py positive-control')
    miss = [x for x in need_n2 if x not in n2] + [x for x in need_rd if x not in rd]
    stale = 'R4 undo: `exit` in node 2' in n2
    return not miss and not stale, (miss, stale)


def k12(M):
    fb = M['FB']
    a = fb.find("[sys.executable, 'harness/kit/audit_security_gate.py'],")
    b = fb.find("[sys.executable, 'harness/gametheory/twonode_round.py', 's7'],")
    c = fb.find("[sys.executable, 'harness/kit/twonode_gate.py'],")
    return 0 <= a < b < c, (a, b, c)


def k13(M):
    """R35 verifier: positive_control offline (fake relay, fake tool runner): the relay is stopped, the compare outputs
    in its temp dir are read and the temp dir is removed afterwards; with no drill sentinel record the sentinel control
    is not caught."""
    TR = M['TR']
    seen = {'dirs': [], 'stopped': 0}

    class FakeRelay:
        lies = ('hash',)

        def __init__(self, port, upstream):
            pass

        def start(self):
            return self

        def stop(self):
            seen['stopped'] += 1
            return {'requests': 3, 'by_method': {}}

    def runner(argv, timeout=None, env=None):
        if '--out' in argv:
            o = Path(argv[argv.index('--out') + 1])
            seen['dirs'].append(o.parent)
            o.write_text(json.dumps({'agree': False, 'headers': {'mismatch': 5}, 'summary': {'NODES-DISAGREE': 2}, 'rounds': [1, 2]}))
        return 4, ''
    rec = TR.positive_control(scids=None, tool_runner=runner, relay_cls=FakeRelay)
    c = rec['caught']
    gone = bool(seen['dirs']) and all(not d.exists() for d in seen['dirs'])
    ok = (gone and seen['stopped'] == 1 and c['consensus_compare'] and c['live_window_compare'] and c['audit_verify']
          and c['sentinel_respond'] is False and c['node2_check'] is False and rec['ok'] is False)
    for d in seen['dirs']:              # a mutant that keeps the dir must not leave it behind either
        shutil.rmtree(d, ignore_errors=True)
    return ok, (gone, seen['stopped'], c)


KATS = (('K1', k1), ('K2', k2), ('K3', k3), ('K4', k4), ('K5', k5), ('K6', k6), ('K7', k7), ('K8', k8), ('K9', k9),
        ('K10', k10), ('K11', k11), ('K12', k12), ('K13', k13))


def kats(M):
    out = []
    for k, fn in KATS:
        try:
            ok, d = fn(M)
        except Exception as e:  # noqa: BLE001 — a KAT that raises fails
            ok, d = False, f'raised {type(e).__name__}: {str(e)[:120]}'
        out.append((k, bool(ok), d))
    return out


MUTANTS = [
    ('LR', "    return ('0' if s[0] != '0' else '1') + s[1:]\n", "    return s[:-1] + ('0' if s[-1] != '0' else '1')\n",
     'the lie in the LAST hex digit (invisible to 12-hex prefixes)'),
    ('LR', "int(h.get('topoheight', -1) if h.get('topoheight') is not None else -1) >= int(lie_from)", "True",
     '--lie-from ignored'),
    ('LR', "        if method not in READ_METHODS:\n", "        if False:\n", 'a write method forwarded to node 2'),
    ('LR', "UPSTREAM_PORTS = frozenset({20102})", "UPSTREAM_PORTS = frozenset({20102, 10102})", 'the relay may lie about node 1'),
    ('TR', "    g = {'peer_overlap_zero': pe.get('overlap') == 0 and int(pe.get('n2') or 0) >= 1,",
     "    g = {'peer_overlap_zero': int(pe.get('n2') or 0) >= 1,", 'GT-B130: the peer-overlap == 0 gate dropped'),
    ('TR', "    return (bool(PK.page_ip_leaks(text)) or ", "    return (False or ", 'a record with a public address written'),
    ('TR', "            'sentinel_respond': (sr.get('rc') == 1 and sr.get('dry_run') is False and",
     "            'sentinel_respond': (sr.get('rc') == 1 and", 'GT-B133: a dry-run sentinel counted as caught'),
    ('N2', "    if ho.get('live') is False and isinstance(ho.get('file'), dict):\n        ho = ho['file']\n", "",
     'A8: the saved ban list never decides'),
    ('N2', "                hit = str(k) == h or ('/' in str(k) and ipaddress.ip_address(h) in ipaddress.ip_network(str(k), strict=False))",
     "                hit = str(k) == h", 'A8: a CIDR ban entry not counted'),
    ('SR', "        name = 'drill.jsonl' if drill else 'pending.jsonl'", "        name = 'pending.jsonl'",
     'GT-B133: a planted alarm pages the user'),
    ('PA', "            'ok': ra == 'node1' and rb == 'node2' and same_epoch and not d}", "            'ok': same_epoch and not d}",
     'GT-B129: a pair without node provenance passes'),
    ('PA', "NODE_ROLES = {10102: 'node1', 20102: 'node2', 40102: 'shadow'}", "NODE_ROLES = {10102: 'node1', 20102: 'node1', 40102: 'shadow'}",
     'GT-B129: a _node2 record named node 1'),
    ('TG', "        sr_ok = (isinstance(sdoc, dict) and not SR.check(sdoc) and st.get('dry_run') is False and st.get('drill') == TR.DRILL",
     "        sr_ok = (isinstance(sdoc, dict) and not SR.check(sdoc) and st.get('drill') == TR.DRILL",
     'KIT T5: a dry-run sentinel record accepted'),
    ('TG', "        add('T5', False, 'no positive-control record this round: run twonode_round.py positive-control')",
     "        add('T5', True, 'no positive-control record this round: run twonode_round.py positive-control')",
     'KIT T5: a round without a positive-control record passes'),
    ('PS', "    if node in OBSERVER:\n        a['cause'], a['floor_met'] = OBSERVER[node], None\n        return a\n", "",
     'B369: node 2 (exclusive peers) judged against the outgoing floor'),
    ('PS', "           'ex_out_banned': len(seen & banned),", "           'ex_out_banned': len(outs & banned),",
     'B369: banned ex-outgoing peers counted only while still outgoing'),
    ('N2', "     The miner agent io.dero.miner stays DISABLED", "     The miner agent io.dero.miner stays enabled",
     'GT-B155: the runbook no longer states the miner agent is disabled'),
    ('FB', "             [sys.executable, 'harness/gametheory/twonode_round.py', 's7'],\n", "",
     'GT-B128 remainder: S7 no longer runs node2_check --write'),
    ('TR', "        shutil.rmtree(tmp, ignore_errors=True)", "        pass",
     'R35 verifier: the positive-control temp dir left behind'),
]


def main():
    res = kats(mods())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:220]}")
    caught = 0
    for key, a, b, why in MUTANTS:
        src = SRC[key].read_text()
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(mods({key: src.replace(a, b)})))
        except Exception as e:  # noqa: BLE001
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r35b two-node round KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
