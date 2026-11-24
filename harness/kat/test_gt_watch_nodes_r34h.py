#!/usr/bin/env python3
"""test_gt_watch_nodes_r34h.py — KAT: gt_watch reads the attest state on node 1 AND node 2 at one pinned topoheight
and alarms on any difference (R34 GT-B95, D-GT-75, 2026-11-22; playbooks/gt_watch.py daemons_of / nodes_agree / --daemon).
Offline: fake nodes behind gt_external.rpc, a temp GT_HOME and --out; nothing is sent, nothing is written to the tree.

  W1 daemons_of: mainnet default node 1 + node 2 (127.0.0.1:10102, 127.0.0.1:20102); sim its own daemon only; --daemon
     given: that list, order kept, duplicates dropped
  W2 two agreeing nodes: match, no alert, the attest GetSC on BOTH at T = min(tips) - 8
  W3 node 2's storage differs (a claim status and a claimant key): one 'node-disagreement' alert naming the fields,
     never a value (no 66-hex key in the alert)
  W4 node 2 unreachable, or naming another block at T: a 'node-unreadable' alert (never a silent pass)
  W5 check() accepts both alert kinds; one daemon gives no alert and match None
  W6 main --once (two fake daemons, node 2 differing): the record carries `nodes` (match false) and the
     node-disagreement alert, the poll is otherwise the usual one (no claim, nothing sent)
Planted defects: no node 2 by default; the GetSC unpinned; the diff fields dropped; an unreadable node passes
silently; the poll ignores the node alarm; check() refuses the node alerts.
  python3 -I harness/kat/test_gt_watch_nodes_r34h.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import argparse, contextlib, importlib.util, io, json, os, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'playbooks/gt_watch.py'
TMP = Path(tempfile.mkdtemp(prefix='kat_watchn_'))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), DERO_RECORD_OUTBOX=str(TMP / 'box'))
SC = 'e7' * 32
KEY = '02' + '5a' * 32
TIP = 7940008
T = TIP - 8


def load(src=None):
    for sub in ('playbooks', 'harness/gametheory'):
        if str(ROOT / sub) not in sys.path:
            sys.path.insert(0, str(ROOT / sub))
    spec = importlib.util.spec_from_file_location(f'kwn_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def attest(s=0, key=KEY):
    return {'nc': 1, 'c0m': key, 'c0k': 3, 'c0f': 7930100, 'c0u': 7930200, 'c0h': 7930300, 'c0s': s, 'window': 200}


class Node:
    def __init__(self, sv, tip=TIP, pruned=7930057, down=False, fork=False):
        self.sv, self.tip, self.pruned, self.down, self.fork, self.log = sv, tip, pruned, down, fork, []

    def __call__(self, method, p=None):
        p = p or {}
        self.log.append((method, p.get('topoheight')))
        if self.down:
            raise RuntimeError(f'{method}: connection refused')
        if method == 'DERO.GetInfo':
            return {'height': self.tip, 'topoheight': self.tip, 'prunedheight': self.pruned}
        if method == 'DERO.GetBlockHeaderByTopoHeight':
            return {'block_header': {'height': int(p['topoheight']), 'hash': ('9' if self.fork else '8') * 64}}
        if method == 'DERO.GetSC':
            return {'stringkeys': dict(self.sv), 'balance': 615}
        raise RuntimeError(method)

    def sc_topos(self):
        return [t for m, t in self.log if m == 'DERO.GetSC']


def caller(nodes):
    return lambda hp, m, p: nodes[hp](m, p)


def guard(fn):
    try:
        return fn()
    except Exception as ex:  # noqa: BLE001
        return False, f'CRASH {type(ex).__name__}: {ex}'


def kats(m):
    out = []
    sys.path.insert(0, str(ROOT / 'playbooks'))
    import gtlib

    def w1():
        A = lambda **k: argparse.Namespace(**dict({'daemon': None}, **k))
        d = (m.daemons_of(A(network='mainnet'), gtlib.NETWORKS), m.daemons_of(A(network='sim'), gtlib.NETWORKS),
             m.daemons_of(A(network='mainnet', daemon=['127.0.0.1:20102', '127.0.0.1:10102', '127.0.0.1:20102']), gtlib.NETWORKS))
        return d == (['127.0.0.1:10102', '127.0.0.1:20102'], ['127.0.0.1:47102'], ['127.0.0.1:20102', '127.0.0.1:10102']), d
    out.append(('W1',) + tuple(guard(w1)))

    def w2():
        n1, n2 = Node(attest()), Node(attest())
        info, al = m.nodes_agree(['a', 'b'], SC, caller({'a': n1, 'b': n2}))
        return (info['match'] is True and not al and n1.sc_topos() == [T] and n2.sc_topos() == [T]
                and info['read_at']['topoheight'] == T), (info, al, n1.sc_topos())
    out.append(('W2',) + tuple(guard(w2)))

    def w3():
        n1, n2 = Node(attest()), Node(attest(s=1, key='03' + '6b' * 32))
        info, al = m.nodes_agree(['a', 'b'], SC, caller({'a': n1, 'b': n2}))
        txt = json.dumps([info, al])
        ok = (info['match'] is False and len(al) == 1 and al[0]['kind'] == 'node-disagreement'
              and set(al[0]['fields']) == {'stringkeys.c0s', 'stringkeys.c0m'} and KEY not in txt and '6b' * 32 not in txt)
        return ok, (info, al)
    out.append(('W3',) + tuple(guard(w3)))

    def w4():
        k = []
        for n2 in (Node(attest(), down=True), Node(attest(), fork=True)):
            info, al = m.nodes_agree(['a', 'b'], SC, caller({'a': Node(attest()), 'b': n2}))
            k.append(([x['kind'] for x in al], info.get('match')))
        return k == [(['node-unreadable'], None), (['node-unreadable'], None)], k
    out.append(('W4',) + tuple(guard(w4)))

    def w5():
        info1, al1 = m.nodes_agree(['a'], SC, caller({'a': Node(attest())}))
        rec = {'every': 50, 'rows': [], 'coverage': None,
               'alerts': [{'claim': '*', 'kind': 'node-disagreement', 'n': 1, 'fields': ['stringkeys.c0s']},
                          {'claim': '*', 'kind': 'node-unreadable', 'n': 2, 'why': 'x'}]}
        return m.check(rec) == [] and not al1 and info1['match'] is None, (m.check(rec), al1, info1)
    out.append(('W5',) + tuple(guard(w5)))

    def w6():
        home = Path(gtlib.GT_HOME)
        st = home / 'runs' / 'r34-mainnet-v3'
        st.mkdir(parents=True, exist_ok=True)
        (st / 'state.json').write_text(json.dumps({'network': 'mainnet', 'scids': {'attest': SC}}))
        nodes = {'http://127.0.0.1:10102/json_rpc': Node(attest()), 'http://127.0.0.1:20102/json_rpc': Node(attest(s=2))}
        real = m.gx.rpc
        m.gx.rpc = lambda url, meth, params=None: nodes[url](meth, params)
        m.our_keys = lambda url, h: {KEY}
        o = TMP / f'w6_{uuid.uuid4().hex[:6]}.json'
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                rc = m.main(['--once', '--out', str(o), '--run-id', f'kat-watch-{uuid.uuid4().hex[:6]}'])
        finally:
            m.gx.rpc = real
        rec = json.loads(o.read_text()) if o.exists() else {}
        kinds = [x.get('kind') for x in rec.get('alerts') or []]
        ok = (rc == 0 and (rec.get('nodes') or {}).get('match') is False and kinds == ['node-disagreement']
              and rec.get('outside_claims') == 0 and rec.get('challenges_sent') == [])
        return ok, (rc, rec.get('nodes'), kinds)
    out.append(('W6',) + tuple(guard(w6)))
    return out


MUTANTS = [
    ("        ds = [networks[a.network]['daemon']] + ([NODE2_DAEMON] if a.network == 'mainnet' else [])\n",
     "        ds = [networks[a.network]['daemon']]\n", 'no node 2 by default'),
    ("            r = call(u, 'DERO.GetSC', {'scid': scid, 'code': False, 'variables': True, 'topoheight': int(at['topoheight'])}) or {}\n",
     "            r = call(u, 'DERO.GetSC', {'scid': scid, 'code': False, 'variables': True}) or {}\n", 'the GetSC unpinned'),
    ("        fields |= {d['field'] for d in PA.field_diff(reads[0], x)}\n", "        pass\n", 'the diff fields dropped'),
    ("                [{'claim': '*', 'kind': 'node-unreadable', 'n': len(urls), 'why': why}])\n", "                [])\n",
     'an unreadable node passes silently'),
    ("            al = al + nal\n", "            al = al\n", 'the poll ignores the node alarm'),
    ("            if x.get('kind') not in NODE_ALERTS:          # R34 GT-B95: the two-node alarms\n",
     "            if True:\n", 'check() refuses the node alerts'),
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
    print(f'r34h watcher two-node KATs: {sum(ok is True for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
