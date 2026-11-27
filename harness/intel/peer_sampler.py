#!/usr/bin/env python3
"""peer_sampler.py — R35 B369 / B330 (parent rft R35-B34, R35-P13): the 24 h outgoing-peer sampler with attribution.

Outgoing peers fell from a median of 14 (r24) to 6 (r34) in harness/runtime/peer_series.jsonl while handshake failures
rose 443 -> 1434; B330 asked for a 24 h sampler before any p2p change, and the drop was never attributed. This tool
samples node 1 and (as an independent observer on its own peer set) node 2 every --step seconds and records, per node,
COUNTS only:
  out / in            DERO.GetPeerInfo peers by their `incoming` flag (GetInfo's outgoing/incoming counts beside them)
  white / grey        GetInfo white_peerlist_size / grey_peerlist_size (the dial candidates)
  bans                GetPeerInfo ban_count; bans_by_source (ban_sources)
  hs_fail             /metrics p2p_handshake_failures_total and by kind (white / grey / unlisted): dial failures
  ex_out_banned       how many peers ever seen OUTGOING in this run are now in the node's ban list (hosts hashed
                      with a per-run salt kept in <dir>/salt, 0600, outside the repository: never written in a record)
  lost_out            outgoing peers of the previous sample that are gone now, and lost_to_ban (gone AND banned now)
Read-only: JSON-RPC POSTs of DERO.GetInfo / DERO.GetPeerInfo and GET /metrics on the loopback RPC ports 10102 / 20102
(Content-Type: application/json); 3 requests per node per sample (default step 300 s: 0.02 requests per second).

  python3 -I harness/intel/peer_sampler.py run   --dir D (--hours H | --until EPOCH | --resume) [--step 300]
  python3 -I harness/intel/peer_sampler.py start --dir D [--hours 24] [--step 300]   # detached, under kit/stallwatch.py
  python3 -I harness/intel/peer_sampler.py stop  --dir D                             # STOP file: the sampler ends
  python3 -I harness/intel/peer_sampler.py summary --dir D [--json]                 # the attribution (see attribute())
<D> must lie outside the repository (the salt lives there); the conventional place is
<home>/derohe-persist/peer_sampler/<round>.  summary prints per node: samples, hours covered, out median / min / max,
the share of samples with out >= OUT_FLOOR (8), the handshake-failure rate per hour by kind, white/grey medians, bans
and ex_out_banned, and a cause line naming only factors whose measured value supports them.
"""
import argparse, hashlib, json, os, secrets, statistics, sys, time, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
NODES = {'node1': '127.0.0.1:10102', 'node2': '127.0.0.1:20102'}
ALLOWED_PORTS = (10102, 20102)
OUT_FLOOR = 8
# node 2 dials ONLY its --add-exclusive-node peers (node2_check R3; its plist lists 6), so its outgoing count is capped
# by configuration: it is the independent OBSERVER of the network, and the floor and the cause line apply to node 1
OBSERVER = {'node2': 'observer: dials only its exclusive nodes (node2_check R3), so the outgoing floor does not apply'}
STEP = 300.0


def check_hp(hp):
    h, _, p = str(hp).rpartition(':')
    if h != '127.0.0.1' or not p.isdigit() or int(p) not in ALLOWED_PORTS:
        raise ValueError(f'refused: {hp} is not a loopback RPC port of node 1 / node 2 ({ALLOWED_PORTS})')
    return hp


def make_reader(hp, timeout=20):
    check_hp(hp)

    def call(method):
        req = urllib.request.Request(f'http://{hp}/json_rpc', json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': method}).encode(),
                                     {'Content-Type': 'application/json'})
        return json.loads(urllib.request.urlopen(req, timeout=timeout).read()).get('result') or {}

    def metrics():
        return urllib.request.urlopen(f'http://{hp}/metrics', timeout=timeout).read().decode()
    return call, metrics


def host_of(addr):
    s = str(addr or '').strip()
    if s.startswith('['):
        return s[1:s.find(']')] if ']' in s else s[1:]
    return s.rsplit(':', 1)[0] if s.count(':') == 1 else s


def pseud(salt, host):
    return hashlib.blake2b(f'{salt}|{host}'.encode(), digest_size=8).hexdigest()


def prom(text, names):
    """{series: value} of the metric lines whose name is in names (labels kept). Pure."""
    out = {}
    for ln in (text or '').splitlines():
        if not ln or ln[0] == '#':
            continue
        k, _, v = ln.rpartition(' ')
        if k.split('{', 1)[0] in names:
            try:
                out[k] = float(v)
            except ValueError:
                continue
    return out


def sample_node(info, pinfo, mtext, salt, seen_out, prev_out):
    """one node's sample (counts only) and the updated pseudonym sets. Pure. seen_out: every pseudonym seen outgoing
    in this run; prev_out: the previous sample's outgoing pseudonyms."""
    peers = pinfo.get('peers') or []
    outs = {pseud(salt, host_of(p.get('address'))) for p in peers if isinstance(p, dict) and p.get('incoming') is False}
    ins = sum(1 for p in peers if isinstance(p, dict) and p.get('incoming') is True)
    banned = {pseud(salt, host_of(b.get('address'))) for b in pinfo.get('bans') or [] if isinstance(b, dict)}
    seen = set(seen_out) | outs
    lost = set(prev_out) - outs
    m = prom(mtext, ('p2p_handshake_failures_total', 'p2p_handshake_failures_by_kind_total', 'p2p_inbound_handshake_failures_total',
                     'p2p_grey_quarantined_total', 'p2p_peer_outgoing_count'))
    rec = {'out': len(outs), 'in': ins, 'getinfo_out': info.get('outgoing_connections_count'),
           'getinfo_in': info.get('incoming_connections_count'),
           'white': info.get('white_peerlist_size'), 'grey': info.get('grey_peerlist_size'),
           'bans': pinfo.get('ban_count'), 'bans_by_source': pinfo.get('ban_sources'),
           'hs_fail': m.get('p2p_handshake_failures_total'),
           'hs_fail_kind': {k.split('kind="')[1].rstrip('"}'): v for k, v in m.items() if 'kind="' in k},
           'hs_fail_inbound': m.get('p2p_inbound_handshake_failures_total'), 'grey_quarantined': m.get('p2p_grey_quarantined_total'),
           'ex_out_banned': len(seen & banned), 'seen_out': len(seen), 'lost_out': len(lost), 'lost_to_ban': len(lost & banned),
           'topoheight': info.get('topoheight'), 'version': str(info.get('version', ''))[:60]}
    return rec, seen, outs


def load_salt(d):
    f = Path(d) / 'salt'
    if f.exists():
        return f.read_text().strip()
    s = secrets.token_hex(16)
    f.write_text(s + '\n')
    os.chmod(f, 0o600)
    return s


def refuse_dir(d):
    p = Path(d).resolve()
    try:
        p.relative_to(ROOT.resolve())
        return f'{d} is inside the repository (the salt must stay outside it)'
    except ValueError:
        pass
    if any(c in str(p) for c in (' ', "'", '"')):
        return f'{d} contains a space or quote (the stallwatch match reads the plain argv)'
    return None


def run(d, end, step=STEP, readers=None, sleep=time.sleep, now=time.time):
    """append one line per step to <d>/series.jsonl until `end` or a STOP file; progress.json counts samples."""
    d = Path(d)
    d.mkdir(parents=True, exist_ok=True)
    salt = load_salt(d)
    readers = readers or {k: make_reader(v) for k, v in NODES.items()}
    seen = {k: set() for k in readers}
    prev = {k: set() for k in readers}
    n = 0
    while now() < end and not (d / 'STOP').exists():
        t = now()
        line = {'t': int(t), 'at': time.strftime('%Y-%m-%dT%H:%M:%S%z', time.localtime(t)), 'nodes': {}}
        for k, (call, metrics) in readers.items():
            try:
                rec, seen[k], prev[k] = sample_node(call('DERO.GetInfo'), call('DERO.GetPeerInfo'), metrics(), salt, seen[k], prev[k])
            except Exception as e:  # noqa: BLE001 — an unreadable node is a reading ('error'), never a gap
                rec = {'error': type(e).__name__}
            line['nodes'][k] = rec
        with open(d / 'series.jsonl', 'a') as f:
            f.write(json.dumps(line, sort_keys=True) + '\n')
        n += 1
        tmp = d / 'progress.json.tmp'
        tmp.write_text(json.dumps({'pid': os.getpid(), 'samples': n, 'last': line['at'], 'end_epoch': end}) + '\n')
        os.replace(tmp, d / 'progress.json')
        nxt = t + step
        while now() < min(nxt, end) and not (d / 'STOP').exists():
            sleep(min(5.0, max(0.0, nxt - now())))
    (d / 'DONE').write_text(time.strftime('%Y-%m-%dT%H:%M:%S%z') + f' samples {n}\n')
    return n


def attribute(rows, node):
    """the attribution of one node's series (see the module doc). Pure."""
    xs = [r['nodes'][node] for r in rows if node in (r.get('nodes') or {}) and 'error' not in r['nodes'][node]]
    if not xs:
        return {'node': node, 'samples': 0}
    hours = (rows[-1]['t'] - rows[0]['t']) / 3600 if len(rows) > 1 else 0.0
    outs = [x['out'] for x in xs]
    med = lambda k: statistics.median([x[k] for x in xs if isinstance(x.get(k), (int, float))] or [0])   # noqa: E731
    kinds = sorted({k for x in xs for k in (x.get('hs_fail_kind') or {})})
    rate = {}
    for k in ['total'] + kinds:
        v = [(x.get('hs_fail') if k == 'total' else (x.get('hs_fail_kind') or {}).get(k)) for x in xs]
        v = [y for y in v if isinstance(y, (int, float))]
        rate[k] = round((v[-1] - v[0]) / hours, 1) if hours > 0 and len(v) > 1 and v[-1] >= v[0] else None
    a = {'node': node, 'samples': len(xs), 'hours': round(hours, 2), 'out_median': statistics.median(outs),
         'out_min': min(outs), 'out_max': max(outs), 'share_out_ge_floor': round(sum(o >= OUT_FLOOR for o in outs) / len(outs), 3),
         'in_median': med('in'), 'white_median': med('white'), 'grey_median': med('grey'), 'bans_last': xs[-1].get('bans'),
         'ex_out_banned_last': xs[-1].get('ex_out_banned'), 'seen_out_last': xs[-1].get('seen_out'),
         'lost_out_total': sum(x.get('lost_out') or 0 for x in xs), 'lost_to_ban_total': sum(x.get('lost_to_ban') or 0 for x in xs),
         'hs_fail_per_hour': rate}
    why = []
    if node in OBSERVER:
        a['cause'], a['floor_met'] = OBSERVER[node], None
        return a
    if a['share_out_ge_floor'] < 0.5:
        if (a['white_median'] or 0) < 2 * OUT_FLOOR:
            why.append(f"few dial candidates (white list median {a['white_median']} < {2 * OUT_FLOOR})")
        if (rate.get('total') or 0) > 0:
            why.append(f"dial failures {rate['total']}/h (by kind {({k: v for k, v in rate.items() if k != 'total'})})")
        if a['lost_to_ban_total'] or a['ex_out_banned_last']:
            why.append(f"bans took {a['lost_to_ban_total']} outgoing peers ({a['ex_out_banned_last']} ex-outgoing peers banned now)")
        a['cause'] = '; '.join(why) or 'no measured factor explains it (unexplained)'
    else:
        a['cause'] = f'outgoing >= {OUT_FLOOR} in {a["share_out_ge_floor"]:.0%} of samples: no drop to explain'
    a['floor_met'] = a['share_out_ge_floor'] >= 0.5 and hours >= 23.5
    return a


def read_rows(d):
    rows = []
    for ln in (Path(d) / 'series.jsonl').read_text().splitlines() if (Path(d) / 'series.jsonl').exists() else []:
        try:
            rows.append(json.loads(ln))
        except ValueError:
            continue
    return rows


def run_cmd(d, step, py=sys.executable):
    import shlex
    me = Path(__file__).resolve()
    return (f"cd {shlex.quote(str(me.parent.parent.parent))} && exec nice -n 15 {shlex.quote(py)} -I {shlex.quote(str(me))} "
            f"run --dir {shlex.quote(str(d))} --resume --step {step:g}")


def start(d, hours, step, stall_s=1800.0, popen=None, now=time.time):
    d = Path(d).resolve()
    why = refuse_dir(d)
    if why:
        print(f'refused: {why}', file=sys.stderr)
        return 2
    d.mkdir(parents=True, exist_ok=True)
    try:
        pid = json.loads((d / 'progress.json').read_text()).get('pid')
        os.kill(int(pid), 0)
        print(f'refused: a sampler is already running in {d} (pid {pid})', file=sys.stderr)
        return 2
    except (OSError, ValueError, TypeError, AttributeError):
        pass
    for x in ('STOP', 'DONE'):
        (d / x).unlink(missing_ok=True)
    end = now() + hours * 3600
    (d / 'plan.json').write_text(json.dumps({'end_epoch': end, 'step_s': step, 'hours': hours,
                                             'started': time.strftime('%Y-%m-%dT%H:%M:%S%z')}) + '\n')
    (d / 'CMD').write_text(run_cmd(d, step) + '\n')
    sw = ROOT / 'harness/kit/stallwatch.py'
    args = ['nice', '-n', '15', sys.executable, '-I', str(sw), '--match', f'peer_sampler.py run --dir {d} --resume',
            '--cmd-file', str(d / 'CMD'), '--progress', str(d / 'progress.json'), '--counter', 'samples',
            '--work', str(d / 'series.jsonl'), '--done', str(d / 'DONE'), '--stall-s', f'{stall_s:g}', '--log', str(d / 'stallwatch.log')]
    if popen is None:
        import subprocess
        popen = lambda argv: subprocess.Popen(argv, start_new_session=True, stdin=subprocess.DEVNULL,   # noqa: E731
                                              stdout=open(d / 'stallwatch.out', 'a'), stderr=subprocess.STDOUT)
    pr = popen(args)
    (d / 'stallwatch.pid').write_text(f'{pr.pid}\n')
    print(f'stallwatch pid {pr.pid}; end {time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(end))}; '
          f'collect: python3 -I {Path(__file__).resolve()} summary --dir {d}; stop: ... stop --dir {d}')
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('cmd', choices=['run', 'start', 'stop', 'summary'])
    ap.add_argument('--dir', required=True)
    ap.add_argument('--hours', type=float, default=24.0)
    ap.add_argument('--until', type=float, default=None)
    ap.add_argument('--resume', action='store_true')
    ap.add_argument('--step', type=float, default=STEP)
    ap.add_argument('--json', action='store_true')
    a = ap.parse_args(argv)
    d = Path(a.dir)
    if a.cmd == 'stop':
        d.mkdir(parents=True, exist_ok=True)
        (d / 'STOP').write_text(time.strftime('%Y-%m-%dT%H:%M:%S%z') + '\n')
        print(f'STOP written: the sampler ends within 5 s and writes DONE; stallwatch exits at its next check')
        return 0
    if a.cmd == 'summary':
        rows = read_rows(d)
        res = {'samples': len(rows), 'from': rows[0]['at'] if rows else None, 'to': rows[-1]['at'] if rows else None,
               'nodes': [attribute(rows, k) for k in NODES]}
        if a.json:
            print(json.dumps(res, indent=1, sort_keys=True))
        else:
            print(f"peer_sampler: {res['samples']} samples {res['from']} .. {res['to']}")
            for x in res['nodes']:
                print('  ' + json.dumps(x, sort_keys=True))
        return 0 if rows else 3
    why = refuse_dir(d)
    if why:
        print(f'refused: {why}', file=sys.stderr)
        return 2
    if a.cmd == 'start':
        return start(d, a.hours, a.step)
    if a.resume:
        try:
            end = float(json.loads((d / 'plan.json').read_text())['end_epoch'])
        except (OSError, ValueError, KeyError):
            print('no plan.json to resume', file=sys.stderr)
            return 2
    else:
        end = a.until if a.until else time.time() + a.hours * 3600
        d.mkdir(parents=True, exist_ok=True)
        (d / 'plan.json').write_text(json.dumps({'end_epoch': end, 'step_s': a.step}) + '\n')
    n = run(d, end, a.step)
    print(f'{n} samples -> {d}/series.jsonl')
    return 0


if __name__ == '__main__':
    sys.exit(main())
