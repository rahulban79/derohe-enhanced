#!/usr/bin/env python3
"""test_live_window_compare_r34i.py — KAT: harness/intel/live_window.py compare, node 1 vs node 2 over heights >= both
node floors, and the tip-only audits compared only at one shared tip (R34 GT-B91, D-GT-75, 2026-11-22: live_window
read node 1 only; GetEmissionAudit / GetMonetaryIntegrity answer at the tip, so two nodes one block apart differ
without any fault). Offline: two fake nodes, a temp --out; nothing is written to the tree.

  W1 agreeing nodes: agree; range [hi - window + 1, hi] with hi = min(tips) - 8; both tip audits 'match'
  W2 node 2 with one header whose txcount differs and one it does not serve: mismatch 1, absent 1, by_field names
     txcount; first_diffs hold field names and 12-hex hash prefixes only (no full hash in the output)
  W3 tips differ (node 2 one block ahead), and a tip that moves between the reads: the audits are "not comparable
     (tips differ)", never compared (with different tips they are not even read); the headers still decide
  W4 GetEmissionAudit differs in one field at the same tip: state differ, the field NAME only, agree False
  W4b a per-process counter (audited, verdicts) that differs is node_local_differ context, not a difference
  W4c R35 D-47: GetMonetaryIntegrity whose finality.last (the last reorg THIS node saw) differs at one shared tip is
      node-local context (agree); a chain field (finality.final_violations) that differs next to it is still a difference
  W4e R36 B405: finality.deepest / deepest_heights / local_rewinds (since-start maxima of the reorgs THIS node saw) that
      differ at one shared tip are node-local context (agree); finality.final_violations next to them still differs
  W4d R35 D-48: audit segments that start at different heights (nodes restarted at different tips): the segment-scoped
      totals are segment_differ context (agree); with the SAME segment start a total that differs is a difference; a
      segment-independent field (formula_supply) that differs while the segments differ is still a difference
  W5 --start under node 2's floor (7,930,057): refused (gtlib.BelowFloor) before any header range is read
  W6 the CLI writes --out and exits 0 (agree) / 4 (a difference) / 2 (refused)
Planted defects: the lower floor; the node-local counters counted as differences; finality.last narrowed to its seq; node_local
exact-match only; segment totals never / always compared; every field segment-scoped; the floor check dropped; the audits compared at different tips; the after-read tip
check dropped; an absent header counted as a match; agree ignores the audits.
  python3 -I harness/kat/test_live_window_compare_r34i.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import contextlib, importlib.util, io, json, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/intel/live_window.py'
sys.path.insert(0, str(ROOT / 'playbooks'))
import gtlib  # noqa: E402

TIP = 7931000


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'klw_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


class Node:
    def __init__(self, pruned, tip=TIP, txdiff=(), absent=(), emission=None, tips=None, monetary=None):
        self.pruned, self.tip, self.txdiff, self.absent = pruned, tip, set(txdiff), set(absent)
        self.emission = emission or {}
        self.monetary = monetary
        self.tips = list(tips or [])           # successive GetInfo topoheights (then self.tip)
        self.asked = []

    def __call__(self, m, p=None):
        self.asked.append(m)
        if m == 'DERO.GetInfo':
            t = self.tips.pop(0) if self.tips else self.tip
            return {'height': t, 'topoheight': t, 'prunedheight': self.pruned, 'version': 'k'}
        if m == 'DERO.GetBlockHeadersRange':
            hs = []
            for t in range(p['start_topoheight'], p['end_topoheight'] + 1):
                if t in self.absent:
                    continue
                hs.append({'topoheight': t, 'height': t, 'hash': f'{t:064x}', 'txcount': 1 + (t in self.txdiff),
                           'fees': 0, 'reward': 30750, 'difficulty': '9', 'timestamp': t})
            return {'headers': hs}
        if m == 'DERO.GetEmissionAudit':
            return dict({'formula_supply': 100, 'blocks': 5, 'series': {'last': []}}, **self.emission)
        if m == 'DERO.GetMonetaryIntegrity':
            return self.monetary if self.monetary is not None else {'ok': True, 'checked': 7}
        return {'_err': f'no {m}'}


def kats(m):
    out = []
    hi = TIP - 8
    n1, n2 = Node(7498540), Node(7930057)
    r = m.compare_nodes(n1, n2, window=50, sleep=lambda s: None)
    t = r['tip_audits']
    out.append(('W1', r['agree'] and r['range'] == [hi - 49, hi] and r['headers']['match'] == 50 and t['comparable']
                and all(v['state'] == 'match' for v in t['methods'].values()), (r['range'], r['headers']['match'], t)))
    n2 = Node(7930057, txdiff={hi - 3}, absent={hi - 1})
    r = m.compare_nodes(Node(7498540), n2, window=50, sleep=lambda s: None)
    h, txt = r['headers'], json.dumps(r)
    out.append(('W2', h['mismatch'] == 1 and h['absent'] == 1 and h['by_field'].get('txcount') == 1 and not r['agree']
                and all(len(x) <= 12 for d in h['first_diffs'] for x in d['hash12']) and f'{hi - 3:064x}' not in txt,
                (h['mismatch'], h['absent'], h['by_field'])))
    a1, a2 = Node(7498540), Node(7930057, tip=TIP + 1)
    ra = m.compare_nodes(a1, a2, window=50, sleep=lambda s: None)
    no_read = not [x for x in a1.asked + a2.asked if x in m.TIP_METHODS]     # never read while the tips differ
    moved = Node(7930057, tips=[TIP, TIP, TIP + 1, TIP + 1, TIP + 1, TIP + 1, TIP + 1])   # same before, moved after
    rb = m.compare_nodes(Node(7498540), moved, window=50, sleep=lambda s: None)
    nc = lambda x: x['tip_audits']['comparable'] is False and x['tip_audits']['state'] == m.NOT_COMPARABLE   # noqa: E731
    out.append(('W3', nc(ra) and nc(rb) and ra['agree'] and rb['agree'] and no_read, (ra['tip_audits'], rb['tip_audits'], no_read)))
    r = m.compare_nodes(Node(7498540), Node(7930057, emission={'formula_supply': 101}), window=50, sleep=lambda s: None)
    e = r['tip_audits']['methods']['DERO.GetEmissionAudit']
    out.append(('W4', e['state'] == 'differ' and e['fields_differ'] == ['formula_supply'] and not r['agree']
                and '101' not in json.dumps(r['tip_audits']), e))
    r = m.compare_nodes(Node(7498540), Node(7930057, emission={'audited': 4866, 'verdicts': {'ok': 1}}), window=50,
                        sleep=lambda s: None)
    e = r['tip_audits']['methods']['DERO.GetEmissionAudit']
    out.append(('W4b', e['state'] == 'match' and r['agree'] and sorted(e['node_local_differ']) == ['audited', 'verdicts.ok'], e))
    last = lambda fork, h: {'seq': 5, 'fork_topoheight': fork, 'old_topoheight': fork, 'new_topoheight': fork + 1,  # noqa: E731
                            'lowest_replaced_height': fork, 'final_height_before': fork - 9, 'new_top_hash': h * 64, 'old_hashes': [h * 64]}
    mon = lambda fork, h, viol=0: {'ok': True, 'finality': {'final_violations': viol, 'last': last(fork, h)}}  # noqa: E731
    r = m.compare_nodes(Node(7498540, monetary=mon(7958407, 'a')), Node(7930057, monetary=mon(7958671, 'b')), window=50,
                        sleep=lambda s: None)
    g = r['tip_audits']['methods']['DERO.GetMonetaryIntegrity']
    rv = m.compare_nodes(Node(7498540, monetary=mon(7958407, 'a')), Node(7930057, monetary=mon(7958671, 'b', 1)), window=50,
                         sleep=lambda s: None)
    gv = rv['tip_audits']['methods']['DERO.GetMonetaryIntegrity']
    out.append(('W4c', g['state'] == 'match' and r['agree'] and len(g['node_local_differ']) == 7
                and gv['state'] == 'differ' and gv['fields_differ'] == ['finality.final_violations'] and not rv['agree'], (g, gv)))
    fin = lambda deep, viol=0: {'ok': True, 'finality': {'final_violations': viol, 'deepest': deep, 'deepest_heights': deep,  # noqa: E731
                                                        'local_rewinds': deep, 'window': 32}}
    re_ = m.compare_nodes(Node(7498540, monetary=fin(0)), Node(7930057, monetary=fin(1)), window=50, sleep=lambda s: None)
    rf = m.compare_nodes(Node(7498540, monetary=fin(0)), Node(7930057, monetary=fin(1, 1)), window=50, sleep=lambda s: None)
    ge, gf = (x['tip_audits']['methods']['DERO.GetMonetaryIntegrity'] for x in (re_, rf))
    out.append(('W4e', ge['state'] == 'match' and re_['agree']
                and sorted(ge['node_local_differ']) == ['finality.deepest', 'finality.deepest_heights', 'finality.local_rewinds']
                and gf['state'] == 'differ' and gf['fields_differ'] == ['finality.final_violations'] and not rf['agree'], (ge, gf)))
    seg = lambda frm, ver, extra=None: dict({'segment_from': frm, 'segment_to': 7960099, 'verified_heights': ver,  # noqa: E731
                                             'observed_emission': ver * 7, 'payees': ver * 3, 'emission_consistent': True}, **(extra or {}))
    run = lambda a, b: m.compare_nodes(Node(7498540, emission=a), Node(7930057, emission=b), window=50,  # noqa: E731
                                       sleep=lambda s: None)
    ra, rb, rc = run(seg(7959990, 110), seg(7959992, 108)), run(seg(7959990, 110), seg(7959990, 109)), \
        run(seg(7959990, 110), seg(7959992, 108, {'formula_supply': 101}))
    ea, eb, ec = (x['tip_audits']['methods']['DERO.GetEmissionAudit'] for x in (ra, rb, rc))
    out.append(('W4d', ea['state'] == 'match' and ra['agree'] and ea['segments'] == 'differ'
                and sorted(ea['segment_differ']) == ['observed_emission', 'payees', 'segment_from', 'verified_heights']
                and eb['state'] == 'differ' and eb['segments'] == 'same' and not rb['agree']
                and sorted(eb['fields_differ']) == ['observed_emission', 'payees', 'verified_heights']
                and ec['state'] == 'differ' and ec['fields_differ'] == ['formula_supply'] and not rc['agree'], (ea, eb, ec)))
    n2 = Node(7930057)
    try:
        m.compare_nodes(Node(7498540), n2, start=7929000, sleep=lambda s: None)
        w5 = 'read'
    except gtlib.BelowFloor:
        w5 = 'refused'
    out.append(('W5', w5 == 'refused' and 'DERO.GetBlockHeadersRange' not in n2.asked, (w5, n2.asked)))
    rcs = []
    with tempfile.TemporaryDirectory() as td:
        for nodes in ((Node(7498540), Node(7930057)), (Node(7498540), Node(7930057, txdiff={hi})), None):
            outp = Path(td) / f'c{len(rcs)}.json'
            fakes = {m.RPC_URL: nodes[0], m.RPC2_URL: nodes[1]} if nodes else {m.RPC_URL: Node(7498540), m.RPC2_URL: Node(7930057)}
            m.make_rpc = lambda url, timeout=15, f=fakes: f[url]
            args = ['compare', '--out', str(outp), '--window', '50'] + ([] if nodes else ['--start', '7929000'])
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc = m.main(args)
            rcs.append((rc, outp.exists()))
    out.append(('W6', rcs == [(0, True), (4, True), (2, False)], rcs))
    return out


MUTANTS = [
    ("    floor = max(f1, f2)\n    top = min(", "    floor = min(f1, f2)\n    top = min(", 'the lower floor'),
    ("    gl.floor_check('node 1 + node 2', lo, floor=floor)\n", "", 'the floor check dropped'),
    ("        if t1 is not None and t1 == t2:\n", "        if t1 is not None:\n", 'the audits compared at different tips'),
    ("            if _topo(rpc1) == t1 and _topo(rpc2) == t1:\n", "            if True:\n", 'the after-read tip check dropped'),
    ("            d = ['absent'] if a is None or b is None else", "            d = [] if a is None or b is None else",
     'an absent header counted as a match'),
    ("    tip_ok = not tips['comparable'] or all(", "    tip_ok = True or all(", 'agree ignores the tip audits'),
    ("                    chain_d = [k for k in d if not node_local(k) and k not in seg_d]\n", "                    chain_d = list(d)\n",
     'the node-local counters counted as differences'),
    ("'finality.replaced_total', 'finality.last',", "'finality.replaced_total', 'finality.last.seq',",
     'finality.last narrowed back to its seq (R35 run 13 S7, D-47)'),
    ("    return any(p == x or p.startswith(x + '.') for x in NODE_LOCAL)", "    return any(p == x for x in NODE_LOCAL)",
     'node_local matches exact paths only (no prefix)'),
    ("                    same_seg = segment_start(lx) == segment_start(ly)\n", "                    same_seg = False\n",
     'segment-scoped totals never compared (D-48)'),
    ("                    same_seg = segment_start(lx) == segment_start(ly)\n", "                    same_seg = True\n",
     'segment-scoped totals compared across different segments (D-48)'),
    ("    return p in SEGMENT_SCOPED\n", "    return True\n", 'every field treated as segment-scoped (D-48)'),
    ("              'finality.deepest', 'finality.deepest_heights', 'finality.local_rewinds')", "              )",
     'the since-start finality maxima counted as chain differences (R36 B405)'),
]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200] if d is not None else ''}")
    src = SRC.read_text()
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(load(src.replace(a, b))))
        except Exception as e:                 # a crash is INVALID, not CAUGHT
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34i live_window compare KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
