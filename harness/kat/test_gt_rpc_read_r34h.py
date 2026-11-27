#!/usr/bin/env python3
"""test_gt_rpc_read_r34h.py — KAT: gtlib.rpc_read, the read-only failover node 1 -> node 2 (R34 GT-B93, D-GT-75,
2026-11-22; playbooks/gtlib.py rpc_read / send_sequence / READ_FAILOVER_METHODS). Offline: fake nodes; rpc_call is
exercised against a fake urlopen. Nothing is sent, nothing is written.

  R1 node 1 answers: its result, one log entry naming node 1, no failover, node 2 never asked
  R2 node 1 fails: node 2 answers; the log names node 2, failover true, tried [node 1, node 2]
  R3 each of GetInfo / GetSC / GetBlock / GetBlockHeaderByTopoHeight fails over; SendRawTransaction, GetGasEstimate,
     GetTransaction, GetEncryptedBalance and a wallet transfer are refused (ReadRefused) with no node asked
  R4 inside send_sequence (nested too) rpc_read is refused with no node asked; after the sequence it reads again
  R5 both nodes fail: RuntimeError naming both, a log entry ok false
  R6 the default nodes are node 1 (127.0.0.1:10102) then node 2 (127.0.0.1:20102)
  R7 rpc_call is unchanged: its signature, and on a failing host it retries that host only (no failover)
Planted defects: the allow-list dropped; the send-sequence guard dropped; the log names node 1 always; node 2 asked
first; a failed node returns None instead of failing over; the sequence flag never cleared; node 2 missing from the
defaults.
  python3 -I harness/kat/test_gt_rpc_read_r34h.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, inspect, io, sys, tempfile, types, urllib.error, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
GT = ROOT / 'playbooks/gtlib.py'
TMP = Path(tempfile.mkdtemp(prefix='kat_rpcread_'))


def load(src=None):
    sys.path.insert(0, str(GT.parent))
    spec = importlib.util.spec_from_file_location(f'gtlib_rr_{uuid.uuid4().hex[:6]}', GT)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(GT)
    exec(compile(src if src is not None else GT.read_text(), str(GT), 'exec'), m.__dict__)
    return m


def nodes(down=()):
    calls = []

    def rpc(hp, method, params=None):
        calls.append((hp, method))
        if hp in down:
            raise RuntimeError(f'{method} at {hp}: connection refused')
        return {'from': hp, 'method': method, 'testnet': False, 'network': ''}   # R35 GT-B132: a mainnet identity
    return rpc, calls


def guard(fn):
    try:
        return fn()
    except Exception as ex:  # noqa: BLE001
        return False, f'CRASH {type(ex).__name__}: {ex}'


def refused(m, fn):
    try:
        fn()
        return False
    except m.ReadRefused:
        return True


def kats(m):
    out = []
    A, B = 'n1:10102', 'n2:20102'

    def r1():
        rpc, calls = nodes()
        log = []
        r = m.rpc_read('DERO.GetInfo', None, nodes=[A, B], rpc=rpc, log=log)
        return (r['from'] == A and calls == [(A, 'DERO.GetInfo')] and len(log) == 1 and log[0]['node'] == A
                and log[0]['failover'] is False and log[0]['ok'] is True), (r, calls, log)
    out.append(('R1',) + tuple(guard(r1)))

    def r2():
        rpc, calls = nodes(down={A})
        log = []
        r = m.rpc_read('DERO.GetSC', {'scid': 'x'}, nodes=[A, B], rpc=rpc, log=log)
        return (r['from'] == B and log[-1]['node'] == B and log[-1]['failover'] is True and log[-1]['tried'] == [A, B]), (r, log)
    out.append(('R2',) + tuple(guard(r2)))

    def r3():
        fo = []
        for meth in ('DERO.GetInfo', 'DERO.GetSC', 'DERO.GetBlock', 'DERO.GetBlockHeaderByTopoHeight'):
            rpc, _ = nodes(down={A})
            fo.append(m.rpc_read(meth, {}, nodes=[A, B], rpc=rpc, log=[])['from'] == B)
        rf = []
        for meth in ('DERO.SendRawTransaction', 'DERO.GetGasEstimate', 'DERO.GetTransaction', 'DERO.GetEncryptedBalance', 'transfer'):
            rpc, calls = nodes()
            rf.append(refused(m, lambda meth=meth: m.rpc_read(meth, {}, nodes=[A, B], rpc=rpc, log=[])) and not calls)
        return all(fo) and all(rf), (fo, rf)
    out.append(('R3',) + tuple(guard(r3)))

    def r4():
        rpc, calls = nodes()
        with m.send_sequence('ProveBlock e1'):
            a = refused(m, lambda: m.rpc_read('DERO.GetInfo', None, nodes=[A, B], rpc=rpc, log=[]))
            with m.send_sequence('inner'):
                b = refused(m, lambda: m.rpc_read('DERO.GetSC', {}, nodes=[A, B], rpc=rpc, log=[]))
            c = refused(m, lambda: m.rpc_read('DERO.GetBlock', {}, nodes=[A, B], rpc=rpc, log=[]))
            inside = m.in_send_sequence()
        none_read = not calls
        after = m.rpc_read('DERO.GetInfo', None, nodes=[A, B], rpc=rpc, log=[])['from'] == A
        return a and b and c and none_read and after and inside == 'ProveBlock e1' and m.in_send_sequence() is None, \
            (a, b, c, none_read, after, inside)
    out.append(('R4',) + tuple(guard(r4)))

    def r5():
        rpc, _ = nodes(down={A, B})
        log = []
        try:
            m.rpc_read('DERO.GetInfo', None, nodes=[A, B], rpc=rpc, log=log)
            got = 'no error'
        except m.ReadRefused:
            got = 'refused'
        except RuntimeError as ex:
            got = str(ex)
        return A in got and B in got and log[-1]['ok'] is False and log[-1]['tried'] == [A, B], (got[:120], log)
    out.append(('R5',) + tuple(guard(r5)))

    def r6():
        return tuple(m.READ_NODES) == ('127.0.0.1:10102', '127.0.0.1:20102'), m.READ_NODES
    out.append(('R6',) + tuple(guard(r6)))

    def r7():
        sig = str(inspect.signature(m.rpc_call)) == '(hostport, method, params=None, timeout=30, retries=6, login=None)'
        urls = []

        def urlopen(req, timeout=30):
            urls.append(req.full_url)
            raise urllib.error.URLError('down')
        real_open, real_time = m.urllib.request.urlopen, m.time
        m.urllib.request.urlopen = urlopen
        m.time = types.SimpleNamespace(sleep=lambda s: None, time=lambda: 0.0)
        try:
            m.rpc_call('n1:10102', 'DERO.GetInfo', retries=3)
            err = False
        except RuntimeError:
            err = True
        finally:
            m.urllib.request.urlopen, m.time = real_open, real_time
        return sig and err and urls == ['http://n1:10102/json_rpc'] * 3, (sig, err, urls)
    out.append(('R7',) + tuple(guard(r7)))
    return out


MUTANTS = [
    ("    if method not in READ_FAILOVER_METHODS:\n        raise ReadRefused(", "    if False:\n        raise ReadRefused(",
     'the allow-list dropped'),
    ("    if seq is not None:\n        raise ReadRefused(", "    if False:\n        raise ReadRefused(", 'the send-sequence guard dropped'),
    ("        log.append({'ts': now(), 'method': method, 'node': hp, 'ok': True,", "        log.append({'ts': now(), 'method': method, 'node': nodes[0], 'ok': True,",
     'the log names node 1 always'),
    ("    nodes = list(nodes or READ_NODES)\n", "    nodes = list(reversed(nodes or READ_NODES))\n", 'node 2 asked first'),
    ("            last = e\n            continue\n        log.append(", "            last = e\n            return None\n        log.append(",
     'a failed node returns None instead of failing over'),
    ("        if _SEND_SEQ and _SEND_SEQ[-1] == self.label:\n            _SEND_SEQ.pop()\n",
     "        if _SEND_SEQ and _SEND_SEQ[-1] == self.label:\n            pass\n", 'the sequence flag never cleared'),
    ("READ_NODES = (NETWORKS['mainnet']['daemon'], NODE2_DAEMON)", "READ_NODES = (NETWORKS['mainnet']['daemon'],)",
     'node 2 missing from the defaults'),
]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok is True else 'FAIL'} {k} {str(d)[:240] if d else ''}")
    src = GT.read_text()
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
    print(f'r34h rpc_read failover KATs: {sum(ok is True for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
