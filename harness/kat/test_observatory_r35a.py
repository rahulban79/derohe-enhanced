#!/usr/bin/env python3
"""test_observatory_r35a.py — KATs: a consensus observatory that can say 'healthy' (R35 B341, B342, B385 D08;
harness/intel/consensus_intel.py). Offline: synthetic captures (the r24 KAT's synth()), forged series rows and capture
texts in a temp dir; no RPC, no node, nothing written in the repository.

  K1 B341 EXPECTED: a pool node taking 30 % of the finals makes D16 fire by design: graded EXPECTED, raw ANOMALY,
     reason and predicate recorded; the summary reads ANOMALY 0 (healthy), EXPECTED 1
  K2 B341 the predicate is evidence, not a waiver: with 1 in 7 finals unattributed (shares no longer zero-sum) the
     same capture keeps D16 ANOMALY; an OBSERVED detector is never turned EXPECTED
  K3 B341 the expected file cannot rot: an entry without a reason, with an unknown predicate or for an unregistered
     detector is a problem; expected_check refuses a record whose EXPECTED has no entry / a non-ANOMALY raw grade /
     a predicate that does not hold
  K4 B341 per-detector series map: a fresh ANOMALY on another detector (D08, a 12-block burst) changes the row's
     detector map (D08 NORMAL -> ANOMALY) while D16 stays EXPECTED; the capture text carries raw_grade and the summary
     line still matches coherence's regex
  K5 B341 (FX35-06) scopes: two captures of the SAME window from nodes with different uptimes (finality reorgs 2 vs
     97, observed 50 vs 1151) give identical window fields and different since-start fields; every row field has a
     scope; finality_reorgs is named finality_reorgs_since_start; reorgs per 1000 observed is derived
  K6 B342 coverage: forged rows (pre-R35 rows without window_height_first, a range row) -> the union, the gaps and the
     ratio; round_coverage fails on a gap inside the round and passes once a --start/--end backfill row covers it;
     capture_range clamps --end to the tip and refuses below the node floor
  K7 B341 history: detector lines re-parsed from consensus_capture_*.txt (EXPECTED with raw_grade included)
  K8 B385 (FX-PR-12) D08: with 30 small integrators (8 finals each, below MIN_N) the Bonferroni divisor is the
     number D08 tests (final >= 5), stated in the test text and used as the threshold; under the null D08 is NORMAL
Planted defects (exact replacements in consensus_intel.py) must each fail a KAT.

  python3 -I harness/kat/test_observatory_r35a.py     exit 0 all pass and every defect caught · 1 otherwise
"""
import copy, datetime, importlib.util, json, random, re, sys, tempfile, uuid
from pathlib import Path

HARNESS = Path(__file__).resolve().parent.parent
ROOT = HARNESS.parent
SRC = HARNESS / 'intel/consensus_intel.py'
TMP = Path(tempfile.mkdtemp(prefix='kat_obs35a_'))


def _load_file(path, name):
    sp = importlib.util.spec_from_file_location(f'{name}_{uuid.uuid4().hex[:6]}', path)
    m = importlib.util.module_from_spec(sp)
    sp.loader.exec_module(m)
    return m


K24 = _load_file(HARNESS / 'kat/test_consensus_intel_r24.py', 'k24')     # synth(), analyse(), grades()


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'ci35_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def G(doc):
    return {d['id']: d for d in doc['detectors']}


def k1(m):
    doc = K24.analyse(m, K24.synth(plant={'pool': True}))
    d = G(doc)['D16-final-vs-regular']
    s = doc['summary']
    ok = (d['grade'] == 'EXPECTED' and d.get('raw_grade') == 'ANOMALY' and (d.get('expected') or {}).get('predicate') == 'pooling-zero-sum'
          and len(str((d.get('expected') or {}).get('reason'))) > 40 and s.get('ANOMALY') == 0 and s.get('EXPECTED') == 1
          and doc['kpis'].get('detectors_expected') == 1 and not doc.get('expected_problems'))
    return ok, f"D16 {d['grade']} raw {d.get('raw_grade')} summary {s}"


def k2(m):
    cap = K24.synth(plant={'pool': True})
    c2 = copy.deepcopy(cap)
    for i, h in enumerate(c2['headers']):
        if i % 7 == 0:
            h['miners'][9] = 'unknown'
    d = G(K24.analyse(m, c2))['D16-final-vs-regular']
    fake = [{'id': 'D16-final-vs-regular', 'grade': 'OBSERVED', 'explained_all': True, 'zero_sum': True}]
    ents, _ = m.load_expected(ROOT)
    m.apply_expected(fake, ents)
    ok = d['grade'] == 'ANOMALY' and d.get('zero_sum') is False and fake[0]['grade'] == 'OBSERVED'
    return ok, f"unattributed: D16 {d['grade']} zero_sum {d.get('zero_sum')}; OBSERVED stays {fake[0]['grade']}"


def k3(m):
    root = TMP / uuid.uuid4().hex[:6]
    (root / 'harness/intel').mkdir(parents=True)
    f = root / m.EXPECTED_FILE
    f.write_text(json.dumps({'expected': [{'detector': 'D16-final-vs-regular', 'predicate': 'pooling-zero-sum', 'reason': ''},
                                          {'detector': 'D16-final-vs-regular', 'predicate': 'always', 'reason': 'x'},
                                          {'detector': 'D99-nope', 'predicate': 'pooling-zero-sum', 'reason': 'x'}]}))
    ok_e, bad = m.load_expected(root)
    good = TMP / uuid.uuid4().hex[:6]
    (good / 'harness/intel').mkdir(parents=True)
    (good / m.EXPECTED_FILE).write_text((ROOT / m.EXPECTED_FILE).read_text())
    rec = lambda **kw: {'detectors': [{'id': 'D16-final-vs-regular', 'grade': 'EXPECTED', 'raw_grade': 'ANOMALY', 'explained_all': True,
                                       'zero_sum': True, **kw}]}
    clean = m.expected_check(rec(), good)
    no_entry = m.expected_check({'detectors': [dict(rec()['detectors'][0], id='D04-ts-backward')]}, good)
    raw_obs = m.expected_check(rec(raw_grade='OBSERVED'), good)
    pred_no = m.expected_check(rec(zero_sum=False), good)
    ok = (not ok_e and len(bad) == 3 and clean == [] and len(no_entry) == 1 and len(raw_obs) == 1 and len(pred_no) == 1
          and 'does not hold' in pred_no[0])
    return ok, f'bad {bad}; clean {clean}; no-entry {no_entry}; raw {raw_obs}; pred {pred_no}'


def k4(m):
    h = K24.analyse(m, K24.synth(plant={'pool': True}))
    b = K24.synth(plant={'pool': True})
    for i in range(300, 312):                                # the pool capture with D08's 12-block burst on top
        b['headers'][i]['miners'][9] = 'm-aaaa0007'
    a = K24.analyse(m, b)
    r0, r1 = m.series_row(h, '20990101T000000Z', 'c0.txt'), m.series_row(a, '20990101T010000Z', 'c1.txt')
    txt = m.text_capture(h, '20990101T000000Z')
    ok = (r0['detectors']['D08-final-bursts']['g'] == 'NORMAL' and r1['detectors']['D08-final-bursts']['g'] == 'ANOMALY'
          and r0['detectors']['D16-final-vs-regular'] == {'g': 'EXPECTED', 'v': r0['detectors']['D16-final-vs-regular']['v'], 'raw': 'ANOMALY'}
          and r1['grades']['ANOMALY'] == 1 and r0['grades']['ANOMALY'] == 0 and len(r0['detectors']) == len(m.DETECTOR_IDS)
          and 'detector D16-final-vs-regular EXPECTED value=' in txt and ' raw_grade=ANOMALY rule=' in txt
          and re.search(r'^summary OBSERVED=(\d+) ANOMALY=(\d+) NORMAL=(\d+)', txt, re.M))
    return bool(ok), f"D08 {r0['detectors']['D08-final-bursts']} -> {r1['detectors']['D08-final-bursts']}; grades {r0['grades']} -> {r1['grades']}"


def k5(m):
    cap = K24.synth()
    c1, c2 = copy.deepcopy(cap), copy.deepcopy(cap)
    c1['finality'].update(reorgs=2, observed=50)
    c2['finality'].update(reorgs=97, observed=1151)
    r1 = m.series_row(K24.analyse(m, c1), 't1', 'a.txt')
    r2 = m.series_row(K24.analyse(m, c2), 't2', 'b.txt')
    win = [k for k, v in m.SERIES_SCOPE.items() if v == 'window' and k not in ('grades', 'detectors')]
    same_win = all(r1.get(k) == r2.get(k) for k in win)
    diff_ss = (r1['finality_reorgs_since_start'], r2['finality_reorgs_since_start']) == (2, 97) and \
        r1['reorgs_per_1000_observed_since_start'] == 40.0 and r2['reorgs_per_1000_observed_since_start'] == round(1000 * 97 / 1151, 3)
    scoped = all(k in r1['scope'] for k in r1 if k != 'scope') and r1['scope']['finality_reorgs_since_start'] == 'since-start' \
        and r1['scope']['finality_lifetime_reorgs'] == 'lifetime' and r1['scope']['window_blocks'] == 'window'
    ok = same_win and diff_ss and scoped and 'finality_reorgs' not in r1 and isinstance(r1.get('window_height_first'), int)
    return ok, (f"window equal {same_win}; since-start {r1['finality_reorgs_since_start']}/{r2['finality_reorgs_since_start']} "
                f"per1000 {r1['reorgs_per_1000_observed_since_start']}/{r2['reorgs_per_1000_observed_since_start']}; scoped {scoped}")


def k6(m):
    T = lambda h: (datetime.datetime(2026, 11, 25, tzinfo=datetime.timezone.utc) + datetime.timedelta(hours=h)).isoformat()
    old = {'captured': T(-30), 'window_blocks': 3000, 'window_height_last': 10_999}            # pre-R35: 8000..10999
    r1 = {'captured': T(2), 'window_blocks': 3000, 'window_height_first': 12_000, 'window_height_last': 14_999}
    r2 = {'captured': T(10), 'window_blocks': 3000, 'window_height_first': 14_000, 'window_height_last': 16_999}
    c = m.coverage([old, r1, r2])
    start = datetime.datetime(2026, 11, 25, tzinfo=datetime.timezone.utc)
    ok_a, d_a, g_a = m.round_coverage([old, r1, r2], start)
    fill = {'captured': T(11), 'mode': 'range', 'window_blocks': 1000, 'window_height_first': 11_000, 'window_height_last': 11_999}
    ok_b, d_b, g_b = m.round_coverage([old, r1, r2, fill], start)
    ok_c, d_c = m.g26_coverage(ROOT, start=start, rows=[old, r1, r2])
    none_ok, _, _ = m.round_coverage([old], start)
    gi = {'topoheight': 20_000}
    rng = [m.capture_range(gi, 3000), m.capture_range(gi, 3000, 11_000, 25_000, floor=10_000)]
    try:
        m.capture_range(gi, 3000, 9_999, 12_000, floor=10_000)
        refused = False
    except ValueError:
        refused = True
    ok = c['span'] == [8000, 16_999] and c['gaps'] == [[11_000, 11_999]] and c['covered'] == 8000 and c['ratio'] == round(8000 / 9000, 6)
    ok = (ok and not ok_a and g_a == [[11_000, 11_999]] and ok_b and not g_b and not ok_c and 'backfill: consensus_intel.py --start 11000 --end 11999' in d_c
          and not none_ok and rng == [(17_001, 20_000), (11_000, 20_000)] and refused)
    return ok, f"union {c}; round {ok_a} {g_a}; filled {ok_b}; g26c {d_c[-80:]}; ranges {rng}; floor refused {refused}"


def k7(m):
    rt = TMP / uuid.uuid4().hex[:6]
    rt.mkdir()
    (rt / 'consensus_capture_20990101T000000Z.txt').write_text(
        '# x\ndetector D04-ts-backward ANOMALY value=1 rule=None:None test=t\n'
        'detector D16-final-vs-regular EXPECTED value=30 raw_grade=ANOMALY rule=cmd/derod/rpc/blockheader.go:9 test=t\n'
        'detector D13-v2-remnant OBSERVED value="1 connected below v3" rule=p2p/common.go:1 test=t\nsummary OBSERVED=1 ANOMALY=1 NORMAL=0\n')
    h = m.detector_history(rt)
    dm = h[0]['detectors'] if h else {}
    ok = (len(h) == 1 and dm.get('D04-ts-backward') == {'g': 'ANOMALY', 'v': 1}
          and dm.get('D16-final-vs-regular') == {'g': 'EXPECTED', 'v': 30, 'raw': 'ANOMALY'}
          and dm.get('D13-v2-remnant', {}).get('g') == 'OBSERVED')
    return ok, f'{h}'


def k8(m):
    cap = K24.synth()
    rng = random.Random(5)
    small = [f'm-small{i:03d}' for i in range(30)]
    slots = rng.sample(range(len(cap['headers'])), 240)
    for j, i in enumerate(slots):
        cap['headers'][i]['miners'][9] = small[j % 30]
    doc = K24.analyse(m, cap)
    d = G(doc)['D08-final-bursts']
    parts = doc['participants']
    t08 = [p for p in parts if p['run_p'] is not None and p['final'] >= 5]
    tested = [p for p in parts if p['tested']]
    mt = re.search(r'< ([0-9.e+-]+) \(alpha ([0-9.]+) / (\d+) tested', d['test'])
    ok = (mt is not None and int(mt.group(3)) == len(t08) and len(t08) > len(tested)
          and abs(float(mt.group(1)) - 0.001 / len(t08)) < 0.005 * 0.001 / len(t08) and d['grade'] == 'NORMAL')
    return ok, f"D08 {d['grade']}; test '{d['test'][-70:]}'; D08 family {len(t08)} vs MIN_N family {len(tested)}"


KATS = [('K1', k1), ('K2', k2), ('K3', k3), ('K4', k4), ('K5', k5), ('K6', k6), ('K7', k7), ('K8', k8)]

MUTANTS = [
    ("            d['grade'] = 'EXPECTED'\n", "", 'EXPECTED never applied (D16 ANOMALY on every healthy capture)'),
    ("        if e and d['grade'] == 'ANOMALY' and EXPECTED_PREDICATES[e['predicate']](d):",
     "        if e and EXPECTED_PREDICATES[e['predicate']](d):", 'an OBSERVED grade can be expected away'),
    ("    'pooling-zero-sum': lambda d: d.get('explained_all') is True and d.get('zero_sum') is True,",
     "    'pooling-zero-sum': lambda d: True,", 'the predicate is a blanket waiver'),
    ("        if not isinstance(e, dict) or not str(e.get('reason') or '').strip():", "        if not isinstance(e, dict):",
     'an expected entry without a reason accepted'),
    ("        elif not EXPECTED_PREDICATES[e['predicate']](d):\n            out.append(", "        elif False:\n            out.append(",
     'g26 trusts the recorded EXPECTED'),
    ("    row['detectors'] = detector_map(doc)\n", "", 'the series keeps grade counts only'),
    ("'finality_reorgs_since_start': 'since-start', ", "'finality_reorgs_since_start': 'window', ", 'since-start reorgs labelled window'),
    ("SERIES_FROM_KPI = {'finality_reorgs_since_start': 'finality_reorgs', ", "SERIES_FROM_KPI = {",
     'since-start reorgs never read into the series'),
    ("            gaps.append([cur, min(a - 1, hi)])", "            pass", 'coverage never reports an inner gap'),
    ("        lo = hi - wb + 1", "        lo = hi", 'a pre-R35 row covers only its last height'),
    ("    if floor is not None and first < int(floor):", "    if False:", 'a range capture below the node floor accepted'),
    ("    last = min(top, int(end)) if end is not None else top", "    last = int(end) if end is not None else top", '--end not clamped to the tip'),
    ("    alpha_08 = ALPHA / max(1, len(t08))", "    alpha_08 = alpha_p", 'D08 divides alpha by the MIN_N family again'),
    ("    t08 = [p for p in parts if p['run_p'] is not None and p['final'] >= 5]",
     "    t08 = [p for p in parts if p['run_p'] is not None and p['final'] >= 5 and p['tested']]", 'D08 family = the MIN_N set'),
    ("                 + (f\" raw_grade={d['raw_grade']}\" if d.get('raw_grade') else '')\n", "", 'the capture text drops raw_grade'),
]


def kats(m):
    out = []
    for n, f in KATS:
        try:
            ok, d = f(m)
        except Exception as e:                                    # noqa: BLE001 — a raising KAT fails
            ok, d = False, f'{type(e).__name__}: {e}'
        out.append((n, bool(ok), d))
    return out


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:220]}")
    src = SRC.read_text()
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(load(src.replace(a, b))))
        except Exception as e:                                    # noqa: BLE001
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r35a consensus-observatory KATs: {sum(ok for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
