#!/usr/bin/env python3
"""test_gt_cycle_audit_daemon_r34h.py — KAT: cycle_audit --daemon, the chain side of a cycle audit re-read on another
node (node 2), under that node's floor (R34 GT-B92 / GT-B88, D-GT-75, 2026-11-22; harness/gametheory/cycle_audit.py).
Offline: urlopen and the node are fakes, the run state and record sit in a temp GT_HOME; nothing is written to the tree.

  D1 rpc(m, p, 'mainnet', daemon='127.0.0.1:20102') asks node 2's URL; without daemon the network's (node 1)
  D2 main --daemon node 2: every chain read (GetInfo, GetSC, GetBlock, GetBlockHeadersRange) goes to node 2, /metrics
     is node 2's, the audit names {'rpc': node 2, 'floor': 7,930,057}
  D3 main --daemon node 2 with a cycle window from 7,929,000: refused (exit 2), no GetBlock
  D4 main --daemon with --write: refused (exit 2) before any read (the node-1 audit G36 reads is never overwritten)
Planted defects: rpc ignores daemon; main ignores --daemon; the window floor not passed; /metrics of node 1; the
--write refusal dropped.
  python3 -I harness/kat/test_gt_cycle_audit_daemon_r34h.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import contextlib, importlib.util, io, json, os, sys, tempfile, types, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/gametheory/cycle_audit.py'
TMP = Path(tempfile.mkdtemp(prefix='kat_cadaemon_'))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), DERO_RECORD_OUTBOX=str(TMP / 'box'))
N2 = '127.0.0.1:20102'


def load(src=None):
    for sub in ('playbooks', 'harness/gametheory'):
        if str(ROOT / sub) not in sys.path:
            sys.path.insert(0, str(ROOT / sub))
    spec = importlib.util.spec_from_file_location(f'kcad_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def world():
    sys.path.insert(0, str(ROOT / 'playbooks'))
    import gtlib
    rdir = gtlib.GT_HOME / 'runs' / 'kat-cycle'
    rdir.mkdir(parents=True, exist_ok=True)
    (rdir / 'state.json').write_text(json.dumps({'scids': {'prize': 'ab' * 32}}))
    (rdir / 'events.jsonl').write_text('')
    rec = TMP / f'gt_cycle_mainnet_{uuid.uuid4().hex[:6]}.json'
    rec.write_text(json.dumps({'network': 'mainnet', 'run': 'kat-cycle', 'wallets': ['m1'], 'measured_at': '2026-11-22T00:00:00'}))
    return rec


def wire(m, lo, log):
    def rpc(meth, p, network='mainnet', daemon=None):
        log.append((meth, daemon))
        if meth == 'DERO.GetInfo':
            return {'height': 7940000, 'topoheight': 7940000, 'prunedheight': 7930057 if daemon == N2 else 7498540}
        if meth == 'DERO.GetBlock':
            return {'block_header': {'height': p['height'], 'topoheight': p['height'], 'miners': [], 'reward': 0}}
        if meth == 'DERO.GetBlockHeadersRange':
            return {'headers': []}
        raise RuntimeError(meth)
    m.rpc = rpc
    m.wallet_addresses = lambda names, net: {'m1': 'kat-address'}
    m.external_flows = lambda net, rdir: None
    metrics = []
    m._scread = lambda: types.SimpleNamespace(read_vars=lambda call, scid, **k: (call('DERO.GetInfo', None), {'stringkeys': {}})[1],
                                              node_counters=lambda url, scids, text=None: (metrics.append(url), {})[1])
    m.audit = lambda rec, ev, earn, pv, chain=None, external=None: {'chain': chain(lo, lo + 2) if chain else None}
    m.OUT = TMP / 'gt_cycle_audit_mainnet.json'      # a mutant that lets --write through writes here, never the tree
    m.ROOT = TMP
    (TMP / 'harness/runtime').mkdir(parents=True, exist_ok=True)
    return metrics


def guard(fn):
    try:
        return fn()
    except Exception as ex:  # noqa: BLE001
        return False, f'CRASH {type(ex).__name__}: {ex}'


def kats(m):
    out = []

    def d1():
        urls = []
        real = m.urllib.request.urlopen

        class R(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False
        m.urllib.request.urlopen = lambda req, timeout=60: (urls.append(req.full_url), R(b'{"result": {"ok": 1}}'))[1]
        try:
            m.rpc('DERO.GetInfo', None, 'mainnet', daemon=N2)
            m.rpc('DERO.GetInfo', None, 'mainnet')
        finally:
            m.urllib.request.urlopen = real
        return urls == [f'http://{N2}/json_rpc', 'http://127.0.0.1:10102/json_rpc'], urls
    out.append(('D1',) + tuple(guard(d1)))

    def d2():
        log = []
        metrics = wire(m, 7931000, log)
        so = io.StringIO()
        with contextlib.redirect_stdout(so):
            rc = m.main(['--record', str(world()), '--daemon', N2])
        o = json.loads(so.getvalue())
        ok = (rc == 0 and log and all(d == N2 for _, d in log) and any(x == 'DERO.GetBlock' for x, _ in log)
              and metrics == [f'http://{N2}/metrics'] and o.get('daemon') == {'rpc': N2, 'floor': 7930057, 'mixed': False,   # R35 GT-B132
              'pinned': True, 'reads_by_node': {}, 'reads_failed': 0, 'single_source': True})
        return ok, (rc, sorted({d for _, d in log}), metrics, o.get('daemon'))
    out.append(('D2',) + tuple(guard(d2)))

    def d3():
        log = []
        wire(m, 7929000, log)
        with contextlib.redirect_stdout(io.StringIO()):
            rc = m.main(['--record', str(world()), '--daemon', N2, '--no-metrics'])
        return rc == 2 and not any(x == 'DERO.GetBlock' for x, _ in log), (rc, log)
    out.append(('D3',) + tuple(guard(d3)))

    def d4():
        log = []
        wire(m, 7931000, log)
        with contextlib.redirect_stdout(io.StringIO()):
            rc = m.main(['--record', str(world()), '--daemon', N2, '--write'])
        return rc == 2 and not log, (rc, log)
    out.append(('D4',) + tuple(guard(d4)))
    return out


MUTANTS = [
    ("    if daemon:      # R34 GT-B92: the given node of this network (the network table's entry is node 1 on mainnet)\n",
     "    if False:\n", 'rpc ignores daemon'),
    ("    daemon = a.daemon or gtlib.NETWORKS[net]['daemon']        # R34 GT-B92\n",
     "    daemon = gtlib.NETWORKS[net]['daemon']\n", 'main ignores --daemon'),
    ("chain_mined(nrpc, lo, hi, addrs, floor=floor)", "chain_mined(nrpc, lo, hi, addrs)", 'the window floor not passed'),
    ("node_counters_block(_scread(), f\"http://{daemon}/metrics\", scids)",
     "node_counters_block(_scread(), f\"http://{gtlib.NETWORKS[net]['daemon']}/metrics\", scids)", '/metrics of node 1'),
    ("    if a.write and a.daemon:\n", "    if False:\n", 'the --write refusal dropped'),
]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok is True else 'FAIL'} {k} {str(d)[:240] if d else ''}")
    src = SRC.read_text()
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            r = kats(load(src.replace(a, b)))
        except Exception as e:  # noqa: BLE001 — a crash is INVALID, not CAUGHT
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        bad = [(k, d) for k, ok, d in r if ok is not True]
        if bad and all(str(d).startswith('CRASH') for _, d in bad):
            print(f'  INVALID  {why}: crash {bad[0][1][:120]}')
            continue
        caught += bool(bad)
        print(f"  {'caught  ' if bad else 'SURVIVED'} {why}")
    good = all(ok is True for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34h cycle_audit --daemon KATs: {sum(ok is True for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
