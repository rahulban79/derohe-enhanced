#!/usr/bin/env python3
"""lying_relay.py — R35 GT-B133 (child rft D-GT-86, R35-GT8): the two-node POSITIVE CONTROL over real RPC.

The two-node alarm paths (node2_check rc 4, consensus_intel / live_window compare agree false, audit_verify
NODES-DISAGREE, sentinel_respond triggers >= 1) had fired only in process (audit_tasks.perturbed_rpc, D-NODE). This
relay is a real HTTP JSON-RPC endpoint on the shadow port 127.0.0.1:40102 that forwards READ methods to node 2's
read-only RPC (127.0.0.1:20102) and alters chosen answers, so every tool reads a lying "second node" over a socket
exactly as it reads node 2. Node 1 and node 2 are never touched: the relay sends node 2 only the read methods below,
paced at <= MAX_RATE requests per second, and binds loopback only.

  lies (--lie, comma list; default all):
    hash      every block header at topoheight >= --lie-from (default: 0, all) has its `hash` changed (first hex digit
              flipped): GetBlock, GetBlockHeaderByTopoHeight, GetBlockHeaderByHash, GetBlockHeadersRange,
              GetLastBlockHeader
    treehash  DERO.GetEncryptedBalance `treehash` changed (node2_check A3, audit_tasks treehash_at)
    sc        DERO.GetSC `balance` + 1 and one marker key added to `stringkeys` (node2_check A4, audit_verify storage)
  GetInfo, GetPeerInfo and GetSyncInfo pass through unchanged (floors and counts stay honest: the lie is in the chain
  data only). Every other method is refused with a JSON-RPC error (-32601: not relayed), so nothing that writes can pass.

  python3 -I harness/gametheory/lying_relay.py serve [--port 40102] [--upstream 127.0.0.1:20102] [--lie hash,treehash,sc]
                                                     [--lie-from TOPO] [--stats FILE] [--max-s 3600]
Library: lie(method, params, result, lies, lie_from) (pure), Relay (start()/stop() in process; the positive control
uses it), check_bind / check_upstream (the address refusals). Counts only in --stats: no address, no key.
"""
import argparse, json, signal, sys, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 40102                         # the shadow port (fix_build_verify SHADOW_RPC); never 10100-10102 / 20100-20102
UPSTREAM = '127.0.0.1:20102'         # node 2's read-only RPC
MAX_RATE = 20.0                      # upstream requests per second at most (one global pace)
FORBIDDEN_PORTS = frozenset({10100, 10101, 10102, 11011, 20100, 20101, 20102, 21011})
UPSTREAM_PORTS = frozenset({20102})  # the relay lies about node 2 only
LIES = ('hash', 'treehash', 'sc')
HEADER_METHODS = ('DERO.GetBlock', 'DERO.GetBlockHeaderByTopoHeight', 'DERO.GetBlockHeaderByHash',
                  'DERO.GetLastBlockHeader', 'DERO.GetBlockHeadersRange')
PASS_METHODS = ('DERO.GetInfo', 'DERO.GetPeerInfo', 'DERO.GetSyncInfo', 'DERO.GetHeight', 'DERO.GetBlockCount',
                'DERO.Ping', 'DERO.GetEmissionAudit', 'DERO.GetMonetaryIntegrity', 'DERO.GetTxPool', 'DERO.GetMiniBlocks')
READ_METHODS = frozenset(HEADER_METHODS + PASS_METHODS + ('DERO.GetEncryptedBalance', 'DERO.GetSC'))


def flip(s):
    """a hex string with its FIRST digit changed (never equal to the input): every reader that keeps a 12-hex prefix
    (audit_tasks fingerprints, compare hash12, tree hashes) sees the lie. Pure."""
    s = str(s or '')
    if not s:
        return '0'
    return ('0' if s[0] != '0' else '1') + s[1:]


def _lie_header(h, lie_from):
    if isinstance(h, dict) and h.get('hash') and int(h.get('topoheight', -1) if h.get('topoheight') is not None else -1) >= int(lie_from):
        h['hash'] = flip(h['hash'])
        return 1
    return 0


def lie(method, result, lies=LIES, lie_from=0):
    """(result', altered count) for one answer: see the module doc. The input is not modified. Pure."""
    if not isinstance(result, dict):
        return result, 0
    r = json.loads(json.dumps(result))
    n = 0
    if 'hash' in lies and method in HEADER_METHODS:
        if method == 'DERO.GetBlockHeadersRange':
            for h in r.get('headers') or []:
                n += _lie_header(h, lie_from)
        else:
            n += _lie_header(r.get('block_header'), lie_from)
    if 'treehash' in lies and method == 'DERO.GetEncryptedBalance' and r.get('treehash'):
        r['treehash'] = flip(r['treehash'])
        n += 1
    if 'sc' in lies and method == 'DERO.GetSC':
        if 'balance' in r:
            r['balance'] = int(r.get('balance') or 0) + 1
            n += 1
        if isinstance(r.get('stringkeys'), dict):
            r['stringkeys'] = dict(r['stringkeys'], r35_lying_relay='1')
            n += 1
    return r, n


def _hostport(hp):
    h, _, p = str(hp).rpartition(':')
    return h, int(p)


def check_bind(host, port):
    """refuse a non-loopback bind or a port of node 1 / node 2. Pure."""
    if host != '127.0.0.1':
        raise ValueError(f'refused: the relay binds 127.0.0.1 only (got {host})')
    if int(port) in FORBIDDEN_PORTS:
        raise ValueError(f'refused: port {port} belongs to node 1 or node 2')
    return host, int(port)


def check_upstream(hp):
    """refuse an upstream that is not node 2's loopback RPC (the relay never lies about node 1). Pure."""
    h, p = _hostport(hp)
    if h != '127.0.0.1' or p not in UPSTREAM_PORTS:
        raise ValueError(f'refused: the upstream must be node 2 (127.0.0.1:{sorted(UPSTREAM_PORTS)[0]})')
    return f'{h}:{p}'


class Pace:
    """one global pace: at most `rate` upstream calls per second (all threads)."""

    def __init__(self, rate=MAX_RATE):
        self.gap, self.next, self.lock = 1.0 / float(rate), 0.0, threading.Lock()

    def wait(self):
        with self.lock:
            now = time.monotonic()
            t = max(now, self.next)
            self.next = t + self.gap
        if t > now:
            time.sleep(t - now)


class Relay:
    """the relay server; start() runs it in a daemon thread, stop() shuts it down. stats: counts only."""

    def __init__(self, port=PORT, upstream=UPSTREAM, lies=LIES, lie_from=0, rate=MAX_RATE, opener=None):
        self.host, self.port = check_bind('127.0.0.1', port)
        self.upstream = check_upstream(upstream)
        self.lies, self.lie_from, self.pace = tuple(lies), int(lie_from), Pace(rate)
        self.stats = {'requests': 0, 'relayed': 0, 'refused': 0, 'altered_answers': 0, 'altered_fields': 0,
                      'by_method': {}, 'upstream_errors': 0}
        self.lock = threading.Lock()
        self.opener = opener or (lambda req: urllib.request.urlopen(req, timeout=30).read())
        self.srv = None
        self.thread = None

    def _count(self, **kv):
        with self.lock:
            for k, v in kv.items():
                if k == 'method':
                    self.stats['by_method'][v] = self.stats['by_method'].get(v, 0) + 1
                else:
                    self.stats[k] += v

    def answer(self, req):
        """one JSON-RPC request object -> the response object. Refuses every method not in READ_METHODS."""
        rid, method = req.get('id'), str(req.get('method') or '')
        self._count(requests=1, method=method)
        if method not in READ_METHODS:
            self._count(refused=1)
            return {'jsonrpc': '2.0', 'id': rid, 'error': {'code': -32601, 'message': f'lying_relay: {method} is not relayed'}}
        body = {'jsonrpc': '2.0', 'id': rid, 'method': method}
        if req.get('params') is not None:
            body['params'] = req['params']
        self.pace.wait()
        try:
            up = json.loads(self.opener(urllib.request.Request(f'http://{self.upstream}/json_rpc', json.dumps(body).encode(),
                                                               {'Content-Type': 'application/json'})))
        except Exception as e:  # noqa: BLE001 — an upstream failure is an error answer, never a made-up result
            self._count(upstream_errors=1)
            return {'jsonrpc': '2.0', 'id': rid, 'error': {'code': -32000, 'message': f'lying_relay: upstream {type(e).__name__}'}}
        self._count(relayed=1)
        if 'result' in up:
            r, n = lie(method, up['result'], self.lies, self.lie_from)
            if n:
                self._count(altered_answers=1, altered_fields=n)
            up['result'] = r
        return up

    def handler(self):
        relay = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):          # quiet: no request line (it holds nothing, but keep stderr clean)
                return

            def do_POST(self):
                if self.path.rstrip('/') != '/json_rpc':
                    self.send_error(404)
                    return
                try:
                    n = int(self.headers.get('Content-Length') or 0)
                    req = json.loads(self.rfile.read(n) or b'{}')
                except ValueError:
                    self.send_error(400)
                    return
                out = [relay.answer(x) for x in req] if isinstance(req, list) else relay.answer(req)
                b = json.dumps(out).encode()
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def do_GET(self):
                self.send_error(404)
        return H

    def start(self):
        self.srv = ThreadingHTTPServer((self.host, self.port), self.handler())
        self.srv.daemon_threads = True
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()
        return self

    def stop(self):
        if self.srv:
            self.srv.shutdown()
            self.srv.server_close()
            self.srv = None
        if self.thread:
            self.thread.join(timeout=10)
        return dict(self.stats)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('cmd', choices=['serve'])
    ap.add_argument('--port', type=int, default=PORT)
    ap.add_argument('--upstream', default=UPSTREAM)
    ap.add_argument('--lie', default=','.join(LIES))
    ap.add_argument('--lie-from', type=int, default=0)
    ap.add_argument('--stats', default=None, help='write the counts here at exit (JSON)')
    ap.add_argument('--max-s', type=float, default=3600.0, help='stop by itself after this many seconds')
    a = ap.parse_args(argv)
    lies = tuple(x for x in a.lie.split(',') if x)
    if set(lies) - set(LIES):
        print(f'lying_relay: unknown lie {sorted(set(lies) - set(LIES))}')
        return 2
    try:
        r = Relay(a.port, a.upstream, lies, a.lie_from).start()
    except (ValueError, OSError) as e:
        print(f'lying_relay: {e}')
        return 2
    print(f'lying_relay: serving 127.0.0.1:{a.port} -> node 2, lies {list(lies)} from topoheight {a.lie_from}', flush=True)
    done = threading.Event()
    for s in (signal.SIGTERM, signal.SIGINT):
        signal.signal(s, lambda *_: done.set())
    done.wait(a.max_s)
    st = r.stop()
    if a.stats:
        with open(a.stats, 'w') as f:
            json.dump(st, f, indent=1, sort_keys=True)
    print(f'lying_relay: stopped; {json.dumps({k: v for k, v in st.items() if k != "by_method"})}', flush=True)
    return 0


if __name__ == '__main__':
    sys.exit(main())
