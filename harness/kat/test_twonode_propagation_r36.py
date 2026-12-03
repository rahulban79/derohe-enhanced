#!/usr/bin/env python3
"""test_twonode_propagation_r36.py — KAT: R36 GT-B159, the two-node miniblock propagation-fairness read
(harness/gametheory/twonode_round.py propagation) and its KIT check T7 (harness/kit/twonode_gate.py). Offline: the
/metrics texts are fakes (documentation-range peer addresses), the sleep is a no-op, records live in a temp dir.

  P1  prom_values / prop_counts read p2p_miniblock_deliveries_total{first="true"|"false"} and the per-peer
      p2p_first_relay_total family; an absent family is None, never 0
  P2  propagation_delta: first/dup deltas, paths = peers whose first-relay counter moved in the window (a peer that
      appears only in the second read counts from 0; a peer that did not move is not a path)
  P3  propagation_record over fake /metrics: both nodes deliver, ratio 0.95 -> ok; the record (JSON) holds no peer
      address and passes twonode_round.leaks
  P4  planted zero-delivery: node 2's first-delivery counter does not move -> node2_first_gt0 False, ok False
  P5  ratio below PROP_RATIO_MIN (node 2 gets 40 % of node 1's firsts) -> ratio_within_bound False
  P6  node 2's /metrics lacks the family (absent) -> first None, ok False (absent is not a pass)
  P7  twonode_gate T7: a good record newer than the round start PASSES; no record -> FAIL; a record older than the
      round start -> FAIL; a record claiming ok True with zero node-2 deliveries -> FAIL (re-derived); a record carrying
      its own ratio_min 0.1 with ratio 0.4 -> FAIL (the module bound decides)
  P9  the bound re-derived from the first three live readings (R36): PROP_RATIO_MIN 0.95, a 0.94 ratio FAILS, 0.96 PASSES
  P8  a window under 60 s -> window_ok False (two reads seconds apart prove nothing)
Planted defects: see MUTANTS (each anchor occurs exactly once in its module).
  python3 -I harness/kat/test_twonode_propagation_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, json, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
TRP = ROOT / 'harness/gametheory/twonode_round.py'
TGP = ROOT / 'harness/kit/twonode_gate.py'
TMP = Path(tempfile.mkdtemp(prefix='kat_prop36_'))


def load(path, src=None):
    spec = importlib.util.spec_from_file_location(f'kp36_{uuid.uuid4().hex[:6]}', path)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(path)
    exec(compile(src if src is not None else path.read_text(), str(path), 'exec'), m.__dict__)
    return m


def prom(first, dup, peers):
    t = ['# HELP p2p_miniblock_deliveries_total x', '# TYPE p2p_miniblock_deliveries_total counter']
    if first is not None:
        t.append(f'p2p_miniblock_deliveries_total{{first="true"}} {first}')
    if dup is not None:
        t.append(f'p2p_miniblock_deliveries_total{{first="false"}} {dup}')
    t += [f'p2p_first_relay_total{{peer="{p}"}} {n}' for p, n in peers.items()]
    t.append('p2p_first_relay_delay_seconds_count 12')
    return '\n'.join(t) + '\n'


class GG:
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
        return GG._iso('2026-11-28T00:00:00+00:00')


def rec_of(TR, reads):
    it = iter(reads)
    return TR.propagation_record('127.0.0.1:10102', '127.0.0.1:20102', 600, fetch=lambda hp: next(it), sleep=lambda s: None,
                                 now=1_764_300_000)


def kats(TR, TG):
    out = []
    c = TR.prop_counts(prom(10, 30, {'198.51.100.7:11011': 3}))
    ca = TR.prop_counts(prom(None, None, {}))
    out.append(('P1 parse / absent is None', c['first'] == 10 and c['dup'] == 30 and len(c['paths']) == 1
                and ca['first'] is None and ca['dup'] is None, (c, ca)))
    c0 = TR.prop_counts(prom(10, 30, {'198.51.100.7:1': 3, '198.51.100.8:1': 5}))
    c1 = TR.prop_counts(prom(25, 70, {'198.51.100.7:1': 4, '198.51.100.8:1': 5, '203.0.113.9:1': 1}))
    d = TR.propagation_delta(c0, c1)
    out.append(('P2 deltas / paths moved', d == {'first': 15, 'dup': 40, 'paths_first_relay': 2}, d))
    n1a, n2a = prom(100, 300, {'198.51.100.7:1': 2}), prom(80, 90, {'203.0.113.9:1': 1})
    n1b, n2b = prom(300, 900, {'198.51.100.7:1': 9}), prom(270, 300, {'203.0.113.9:1': 6})
    r = rec_of(TR, [n1a, n2a, n1b, n2b])
    txt = json.dumps(r)
    out.append(('P3 fair read -> ok, no address written', r['ok'] and r['ratio'] == 0.95 and '198.51.100' not in txt
                and '203.0.113' not in txt and not TR.leaks(txt), {k: r[k] for k in ('ok', 'ratio', 'nodes')}))
    r = rec_of(TR, [n1a, n2a, n1b, n2a])
    out.append(('P4 planted zero delivery -> FAIL', not r['ok'] and r['gates']['node2_first_gt0'] is False, r['gates']))
    r = rec_of(TR, [n1a, n2a, n1b, prom(160, 120, {})])
    out.append(('P5 ratio 0.4 -> FAIL', not r['ok'] and r['gates']['ratio_within_bound'] is False and r['ratio'] == 0.4, r['gates']))
    r = rec_of(TR, [n1a, prom(None, None, {}), n1b, prom(None, None, {})])
    out.append(('P6 absent family -> FAIL', not r['ok'] and r['nodes']['node2']['first'] is None, r['nodes']['node2']))
    good = rec_of(TR, [n1a, n2a, n1b, n2b])
    good['measured_at'] = '2026-11-28T10:00:00+0000'
    res = {}

    # T7 alone (the other T checks need their own records; twonode_gate.gate runs all): judge only T7's row
    def t7(doc):
        root = TMP / f'r_{uuid.uuid4().hex[:6]}'
        (root / 'harness/runtime').mkdir(parents=True)
        if doc is not None:
            (root / 'harness/runtime/gt_twonode_propagation_20261128T100000.json').write_text(json.dumps(doc))

        class PA:
            @staticmethod
            def pair_records(a, b):
                return {'ok': True, 'roles': [], 'match': True}
        rows = TG.gate(root=root, box=TMP / 'nobox', mods=(TR, GG, None, PA))
        return next(x for x in rows if x['id'] == 'T7')
    res['good'] = t7(good)['ok']
    res['none'] = t7(None)['ok']
    old = dict(good, measured_at='2026-11-27T10:00:00+0000')
    res['old'] = t7(old)['ok']
    liar = json.loads(json.dumps(good))
    liar['nodes']['node2']['first'] = 0
    liar['ok'] = True
    res['liar'] = t7(liar)['ok']
    low = json.loads(json.dumps(good))
    low['nodes']['node2']['first'] = int(low['nodes']['node1']['first'] * 0.4)
    low['ratio_min'] = 0.1
    res['low'] = t7(low)['ok']
    short = json.loads(json.dumps(good))
    short['window_s'] = 10
    g8, ok8, _ = TR.propagation_gates(short)
    out.append(('P8 a 10 s window -> FAIL', not ok8 and g8['window_ok'] is False, g8))
    out.append(('P7 T7 good/none/old/liar/low', res == {'good': True, 'none': False, 'old': False, 'liar': False, 'low': False}, res))
    # P9 (R36 GT-B159): the bound re-derived from the first three live readings is 0.95: 0.94 fails, 0.96 passes
    def at(r):
        d = json.loads(json.dumps(good)); d['nodes']['node1']['first'] = 1000; d['nodes']['node2']['first'] = int(round(1000 * r))
        return TR.propagation_gates(d)[1]
    out.append(('P9 the derived bound 0.95: 0.94 FAIL, 0.96 PASS', TR.PROP_RATIO_MIN == 0.95 and not at(0.94) and at(0.96),
                (TR.PROP_RATIO_MIN, at(0.94), at(0.96))))
    return out


MUTANTS = [
    (TRP, "PROP_RATIO_MIN = 0.95     # R36 GT-B159", "PROP_RATIO_MIN = 0.8     # R36 GT-B159", 'P9: the stated 0.8 bound back'),
    (TRP, "         'window_ok': isinstance(rec.get('window_s'), (int, float)) and rec['window_s'] >= 60}\n",
     "         'window_ok': True}\n", 'P8: a sub-minute window accepted'),
    (TRP, "    g = {'node1_first_gt0': isinstance(f1, int) and f1 > 0, 'node2_first_gt0': isinstance(f2, int) and f2 > 0,\n",
     "    g = {'node1_first_gt0': isinstance(f1, int) and f1 > 0, 'node2_first_gt0': isinstance(f2, int),\n",
     'P4: the node-2 zero-delivery gate dropped'),
    (TRP, "         'ratio_within_bound': ratio is not None and ratio >= ratio_min,\n", "         'ratio_within_bound': True,\n",
     'P5: the ratio bound dropped'),
    (TRP, "    f = v.get(('p2p_miniblock_deliveries_total', '{first=\"true\"}'))\n",
     "    f = v.get(('p2p_miniblock_deliveries_total', '{first=\"true\"}'), 0.0)\n", 'P6: an absent family read as 0'),
    (TRP, "    paths = sum(1 for lab, x in (c1.get('paths') or {}).items() if x - (c0.get('paths') or {}).get(lab, 0.0) > 0)\n",
     "    paths = sum(1 for lab, x in (c1.get('paths') or {}).items() if x > 0)\n", 'P2: a peer that did not move counted as a path'),
    (TRP, "        return None if a is None or b is None else max(0, int(b - a))\n", "        return None if a is None or b is None else int(b)\n",
     'P2: the lifetime counter taken for the window'),
    (TGP, "        g, ok, ratio = TR.propagation_gates(prop, TR.PROP_RATIO_MIN)\n",
     "        g, ok, ratio = TR.propagation_gates(prop, prop.get('ratio_min', 0))\n", 'P7: the record sets its own bound'),
    (TGP, "        add('T7', new and ok,\n", "        add('T7', ok,\n", 'P7: a pre-round record accepted'),
    (TGP, "        add('T7', False, 'no propagation record this round: run twonode_round.py propagation')\n",
     "        add('T7', True, 'no propagation record this round: run twonode_round.py propagation')\n", 'P7: no record passes'),
    (TGP, "        add('T7', new and ok,\n", "        add('T7', new and (prop.get('ok') is True or ok),\n", 'P7: the record\'s own ok trusted'),
]


def run(tr_src=None, tg_src=None):
    try:
        return kats(load(TRP, tr_src), load(TGP, tg_src))
    except Exception as e:                                           # noqa: BLE001
        return [('raised', False, f'{type(e).__name__}: {e}')]


def main():
    res = run()
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:240]}")
    caught = 0
    for path, a, b, why in MUTANTS:
        src = path.read_text()
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        m = src.replace(a, b)
        dead = not all(ok for _, ok, _ in (run(tr_src=m) if path == TRP else run(tg_src=m)))
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 two-node propagation KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
