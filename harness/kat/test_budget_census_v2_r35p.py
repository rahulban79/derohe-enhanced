#!/usr/bin/env python3
"""test_budget_census_v2_r35p.py — KAT: budget-census v2 (R35 B351, R35-P8) in harness/intel/detectors.py. Every P2P
message handler gets three columns, size / rate / concurrency, and a handler that has a size or rate bound but no
per-connection concurrency cap is still a finding (p2p-no-concurrency-cap; B280's census counted the size bounds alone
as a budget, P2P-09). Offline: planted Go trees in a temp dir, plus a read-only pass over this repository's own p2p/.

  K1 a handler registered through light(...) with a size cap in its body: size and concurrency columns, no finding
  K2 a plain registration whose body has a size cap: budgeted, no concurrency -> exactly one p2p-no-concurrency-cap
  K3 heavy(...) registration: concurrency column; a handler with no bound at all stays p2p-no-budget (one finding)
  K4 rate column from a per-peer budget call (clip_inv_*); a Dummy-argument handler's size column says fixed-size
  K5 this repository: 8 P2P handlers, every one has a concurrency column, p2p_uncapped_concurrency 0, no p2p finding
Planted defects: light( no longer counts as a concurrency cap; the concurrency finding dropped; the uncapped count
  pinned to 0; the rate column dead; the Dummy fixed-size note dropped.
  python3 -I harness/kat/test_budget_census_v2_r35p.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import contextlib, importlib.util, io, json, shutil, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/intel/detectors.py'
TMP = Path(tempfile.mkdtemp(prefix='kat_bcv2_'))


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'kbc2_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def W(root, rel, text):
    p = Path(root) / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)


def fixture(handlers, bodies):
    """a tree with one p2p/controller.go set_handlers (handlers: (msg, args type, registration body)) and p2p/h.go."""
    r = TMP / uuid.uuid4().hex[:8]
    areas = [{'id': a, 'title': a, 'owner_dim': a, 'status': 'active', 'code_paths': cp, 'metrics': [], 'kat_files': [],
              'gates': [], 'gomut_prefixes': [], 'backlog': [], 'history': {}}
             for a, cp in (('security', ['p2p/controller.go']), ('syncp2p', ['p2p/']), ('rpcws', ['cmd/derod/rpc/']),
                           ('harness', ['harness/']))]
    W(r, 'harness/areas.json', json.dumps({'schema': 1, 'stale_rounds': 2, 'rounds': [{'id': 'r1'}], 'areas': areas}))
    W(r, 'harness/round.json', json.dumps({'current': 'r1', 'rounds': [{'id': 'r1', 'tracks': {}}]}))
    W(r, 'cmd/derod/rpc/websocket_server.go', 'package rpc\n')
    reg = ''.join(f'\tset_handler(o, "Peer.{m}", func(client *rpc2.Client, args {a}, reply *Dummy) error {{\n{b}\n\t}})\n'
                  for m, a, b in handlers)
    W(r, 'p2p/controller.go', 'package p2p\n\nfunc set_handlers(o interface{}) {\n' + reg + '}\n')
    W(r, 'p2p/h.go', 'package p2p\n\n' + '\n'.join(f'func (c *Connection) {m}(request {a}, response *Dummy) error {{\n{b}\n\treturn nil\n}}\n'
                                                 for m, a, b in bodies))
    return r


def census(m, root):
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        doc = m.run(root, 'budget-census', rev='fixture', allow=None)
    rows = {c['method']: c for c in doc['census'] if c['surface'] == 'p2p'}
    finds = sorted((f['kind'], ','.join(f.get('methods') or [])) for f in doc['findings'] if f.get('surface') == 'p2p')
    return rows, finds, doc['inputs']


def kats(m):
    out = []
    light_reg = '\t\tc := getc(client)\n\t\treturn light(c, LIGHT_X, func() error { return c.A(args, reply) })'
    plain = lambda n: f'\t\treturn getc(client).{n}(args, reply)'
    heavy_reg = '\t\tc := getc(client)\n\t\treturn heavy(c, "Peer.C", func() error { return c.C(args, reply) })'
    root = fixture([('A', 'AReq', light_reg), ('B', 'BReq', plain('B')), ('C', 'CReq', heavy_reg), ('D', 'DReq', plain('D')),
                    ('E', 'EReq', plain('E')), ('P', 'Dummy', '\t\tc := getc(client)\n\t\treturn light(c, LIGHT_P, func() error { return c.P(args, reply) })')],
                   [('A', 'AReq', '\tif len(request.Items) > MAX_ITEMS {\n\t\treturn nil\n\t}'),
                    ('B', 'BReq', '\tif len(request.Items) > MAX_ITEMS {\n\t\treturn nil\n\t}'),
                    ('C', 'CReq', ''), ('D', 'DReq', '\t_ = request'),
                    ('E', 'EReq', '\trequest.L = c.clip_inv_txs(request.L, now)'), ('P', 'Dummy', '')])
    try:
        rows, finds, inputs = census(m, root)
    except Exception as e:
        return [('K1', False, f'raised {type(e).__name__}: {e}')]
    a = rows.get('Peer.A', {})
    out.append(('K1', bool(a.get('size')) and bool(a.get('concurrency')) and a.get('state') == 'budgeted' and
                not any(x[1] == 'Peer.A' for x in finds), {'A': {k: a.get(k) for k in ('size', 'rate', 'concurrency', 'state')}}))
    b = rows.get('Peer.B', {})
    out.append(('K2', b.get('state') == 'budgeted' and not b.get('concurrency') and
                [x for x in finds if x[1] == 'Peer.B'] == [('p2p-no-concurrency-cap', 'Peer.B')], {'B': b.get('concurrency'), 'finds': finds}))
    c, d = rows.get('Peer.C', {}), rows.get('Peer.D', {})
    out.append(('K3', bool(c.get('concurrency')) and not any(x[1] == 'Peer.C' for x in finds) and
                [x for x in finds if x[1] == 'Peer.D'] == [('p2p-no-budget', 'Peer.D')], {'C': c.get('concurrency'), 'finds': finds}))
    e, p = rows.get('Peer.E', {}), rows.get('Peer.P', {})
    out.append(('K4', bool(e.get('rate')) and p.get('size') == ['fixed-size Dummy argument'] and inputs.get('p2p_uncapped_concurrency') == 3,
                {'E.rate': e.get('rate'), 'P.size': p.get('size'), 'uncapped': inputs.get('p2p_uncapped_concurrency')}))
    shutil.rmtree(root, ignore_errors=True)
    try:
        rows, finds, inputs = census(m, ROOT)
        conc = {k: bool(v.get('concurrency')) for k, v in rows.items()}
        out.append(('K5', len(rows) == 8 and all(conc.values()) and inputs.get('p2p_uncapped_concurrency') == 0 and finds == [],
                    {'handlers': len(rows), 'uncapped': inputs.get('p2p_uncapped_concurrency'), 'finds': finds,
                     'without': sorted(k for k, v in conc.items() if not v)}))
    except Exception as e:
        out.append(('K5', False, f'raised {type(e).__name__}: {e}'))
    return out


MUTANTS = [("P2P_CONC_REG_RX = re.compile(r'\\b(?:heavy|light)\\(')", "P2P_CONC_REG_RX = re.compile(r'\\b(?:heavy)\\(')",
            'light( no longer counts as a concurrency cap'),
           ("        if state == 'budgeted' and not cols['concurrency']:\n", "        if False:\n",
            'the p2p-no-concurrency-cap finding dropped'),
           ("'p2p_uncapped_concurrency': sum(1 for c in census if c['surface'] == 'p2p' and not c.get('concurrency')),",
            "'p2p_uncapped_concurrency': 0,", 'the uncapped count pinned to 0'),
           ("('rate', P2P_RATE_RX), ", "('rate', re.compile(r'(?!)')), ", 'the rate column dead'),
           ("        if fixed and not cols['size']:\n", "        if False:\n", 'the Dummy fixed-size note dropped')]


def main():
    try:
        res = kats(load())
        for k, ok, d in res:
            print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200]}")
        src = SRC.read_text()
        caught = 0
        for a, b, why in MUTANTS:
            if src.count(a) != 1:
                print(f'  MUTANT ANCHOR LOST ({src.count(a)}): {why}')
                continue
            try:
                dead = not all(ok for _, ok, _ in kats(load(src.replace(a, b))))
            except Exception as e:
                dead = True
                print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
            caught += dead
            print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
        good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
        print(f'r35p budget-census v2 KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
        return 0 if good else 1
    finally:
        shutil.rmtree(TMP, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())
