#!/usr/bin/env python3
"""KAT + mutation proofs for the R28 harness-measure group (rft §0.9, §6 S7 / steps 3a, 15, 20; §7 B20 B53 B133 B135
B148 B149, N28-02, N28-03). No network, no live file written: every registry, record and output is a temp file or a
read of the tracked tree.

  HS1  B149  harness/kit/roundlists.py: the tree's four round lists carry the open round (0 missing); a forged root
             without r28 in areas.json rounds, without 28 in gen_ledger LAST_CHOICES, without the planned R29 in
             mine_evolution ORDER is reported once per list; the pre-fix R27-measurement shape (registry current r27,
             areas.json rounds ending at r26) is reported as 'areas: r27 missing' (B149's own failure).
  HS2  N28-03 area_intel.staleness / stale_exempt: a metric of a paused track and a single-round record do not count
             toward stale-evidence (getworkops at r28: no finding); the same metrics with the track active are stale;
             an area with only AUTO metrics is no-metrics; harness/areas.json tags the three getwork flip metrics
             track 'miner' and r24_mutations single_round 'r24'.
  HS3  r28   tooling.checkpoint_age (a 10-min loop's sawtooth): 120 s (r27) -> 259 s (r28) is no regression and no
             alert; 1,300 s trips the alert (> 1200 s, the metric's own target).
  HS4  N28-02 area_intel.pin_round pins only unpinned fields; the registry pins every round before the current one
             (unpinned_rounds(r28) == []: before r28 r25, r26 and r27 were unpinned); r27 harness.kats is 26/26 with
             its dated correction (was 25/25); record() calls pin_round.
  HS5  B133  harness/kit/stepbudget.py: norm() folds run ids; step_secs() prefers the event's own secs, falls back to
             the gap, skips skipped steps; over() / wall_over(); the tree's STEP_BUDGETS.json flags the r26 record
             pipeline_20261105T090420 (frontend2 KAT 858 s, wall 1,904 s) and passes the r27 record
             pipeline_20261105T193623; fix_build_verify writes secs per S7 step and budget_report() into the project
             event (pending, never a crash, without the budget file).
  HS6  B135  live_window.scrub_prom masks every non-reserved IPv4 (loopback kept); poll() writes the masked text (a
             planted peer label never reaches the scrape file); metric_map of the masked text equals the raw one.
  HS7  B53   harness/pipeline/regen_round.py: the miner order equals the pipeline's S7 order; prep_corpus first,
             coverage after every miner, build after coverage, gen_index after build, coherence last; no step reads
             the live node (--capture/--live); the dry run runs nothing; apply() stops at the first failing step
             (exit 3) and returns 4 when coherence still drifts. r31 (B271b): the current round's ledger page is
             re-rendered as S7 does (gen_ledger.py --last <N> from harness/round.json 'current'; r28d -> 28; no page,
             no step), between retrofit and gen_index, and apply() runs it. r31 (Part B item 7): a stale or missing
             detector record puts detectors.py --all right after prep_corpus (before the miners; fresh records: no
             step); no step reads the node; a feed not built from the records on disk (a record stale, or newer than
             the feed's detectors[].generated_at, or no feed) makes apply() exit 5 naming area_intel.py --live.
  HS8  r28   live_window.event_lines: every PENDING_EVENTS id gets one line; zero deltas say 'no event in S s / N
             blocks (node uptime U s, k samples)'; a counter that rose says 'EVENT +n'; an absent counter is
             'pending (absent)'; B61 counts samples with topoheight != height; summarise() appends the lines.
  HS9  B135  harness/intel/privacy_audit.py classify(): the newest fresh file of a runtime family that leaks is a
             writer, an older one or a stale family historical, harness/kat/* fixture, anything else static; --dir
             exits 5 on a planted capture and 0 on a clean one, and never prints the address.
  HS10 B133  run_gates.TimedResults: wall seconds per gate (fake clock), summed per gate id; write_timing writes
             only with DERO_GATE_TIMING and returns the slowest first.
  HS11 B148  resource_intel.level: mds_stores 50,360 MB (2026-11-06 00:39) is a REDUCE reason naming the user's
             decision; 8,380 MB is not.
  HS12 B149  tooling_intel: r28_kpis on a forged root reports round_lists_missing, and targets() turns a missing
             round list and a writer leak into violations (an empty list and 0 leaks into none).

  python3 -I harness/kat/test_harness_measure_r28.py   # KATs, then each mutation (on a temp copy) must fail its KAT
Mutation independence (harness/kit/katmut.py): each mutation's reason starts with its defect id; OWNERS maps it to
the KAT(s) that own it. Exit 0 all ok · 3 a KAT failed · 4 a mutation was not proved (MISSED / WRONG-KAT / INVALID)
or was coupled (target 0).
"""
import contextlib, datetime, importlib.util, io, json, os, re, shutil, sys, tempfile
from pathlib import Path

HARNESS = Path(__file__).resolve().parent.parent
ROOT = HARNESS.parent
PATHS = {'rl': 'harness/kit/roundlists.py', 'ai': 'harness/intel/area_intel.py', 'areas': 'harness/areas.json',
         'sb': 'harness/kit/stepbudget.py', 'budgets': 'harness/loop/STEP_BUDGETS.json',
         'fbv': 'harness/pipeline/fix_build_verify.py', 'lw': 'harness/intel/live_window.py',
         'rg': 'harness/pipeline/regen_round.py', 'pa': 'harness/intel/privacy_audit.py', 'gates': 'harness/run_gates.py',
         'ri': 'harness/intel/resource_intel.py', 'ti': 'harness/intel/tooling_intel.py'}
R26_RECORD = 'harness/loop/runs/pipeline_20261105T090420.jsonl'
R27_RECORD = 'harness/loop/runs/pipeline_20261105T193623.jsonl'
LAN = '10.20.30.40'                       # a planted private-LAN address (not reserved: privkit treats it as a host)
PEER = '172.31.200.7'                     # a planted RFC 1918 peer address (verifier r28: no routable address in a tracked file)


def P(over, key):
    return Path(over.get(key) or (ROOT / PATHS[key]))


def load(over, key):
    """the module at PATHS[key] (or the mutant in `over`), imported under a fresh name; kit/ and intel/ of the real
    tree resolve the module's own sibling imports (privkit, roundtracks, gen_deroarch for run_gates)."""
    path = P(over, key)
    extra = [str(path.parent), str(HARNESS / 'kit'), str(HARNESS)]
    for m in ('privkit', 'roundtracks', 'gen_deroarch', 'prep_corpus', 'assetkit', 'connectorkit', 'textkit', 'diagramkit'):
        sys.modules.pop(m, None)
    sys.path[:0] = extra
    try:
        spec = importlib.util.spec_from_file_location(f'hs28_{key}_{abs(hash(str(path)))}_{len(sys.modules)}', path)
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
    finally:
        del sys.path[:len(extra)]
    return m


def forged_lists(over, drop_area=None, drop_ledger=None, drop_order=None, current=None, areas_upto=None):
    """a temp root holding the four round-list files of the tree (or mutants), optionally edited."""
    d = Path(tempfile.mkdtemp(prefix='hs28-rl-'))
    for rel in ('harness/round.json', 'harness/areas.json', 'artifacts/src/gen_ledger.py', 'harness/miners/mine_evolution.py'):
        (d / rel).parent.mkdir(parents=True, exist_ok=True)
        src = P(over, 'areas') if rel == 'harness/areas.json' else ROOT / rel
        shutil.copy2(src, d / rel)
    reg = json.loads((d / 'harness/round.json').read_text())
    if current:
        reg['current'] = current
        reg['rounds'] = [r for r in reg['rounds'] if r['id'] <= current]
        for r in reg['rounds']:
            if r['id'] == current:
                r['status'] = 'in-progress'
        (d / 'harness/round.json').write_text(json.dumps(reg))
    ar = json.loads((d / 'harness/areas.json').read_text())
    if drop_area:
        ar['rounds'] = [r for r in ar['rounds'] if r['id'] != drop_area]
    if areas_upto:
        ids = [r['id'] for r in ar['rounds']]
        ar['rounds'] = ar['rounds'][:ids.index(areas_upto) + 1]
    (d / 'harness/areas.json').write_text(json.dumps(ar))
    if drop_ledger:      # r29: drop the number wherever it sits in LAST_CHOICES (was: only as the last element)
        f = d / 'artifacts/src/gen_ledger.py'
        f.write_text(re.sub(rf'(LAST_CHOICES = \([^)]*?),\s*{drop_ledger}\b', r'\1', f.read_text(), count=1))
    if drop_order:
        f = d / 'harness/miners/mine_evolution.py'
        f.write_text(f.read_text().replace(f", '{drop_order}'", '', 1))
    return d


def open_round(over):
    """r29: the tree's open round, its ledger number and the registry's next planned label, read from the registry the
    KAT runs against, so HS1/HS12 hold in every round (r29 found HS1 pinned to 28 / R29 failing once r29 opened)."""
    RL = load(over, 'rl')
    L = RL.read_lists(ROOT)
    cur = L['current']
    m = re.fullmatch(r'r(\d+)[a-z]?', str(cur))
    order = L['registry']
    nxt = [r for r in L['planned'] if order.index(r) > order.index(cur)]
    return cur, int(m.group(1)), (RL.evolution_label(nxt[0]) if nxt else None)


def kat_hs1(over):
    RL = load(over, 'rl')
    bad = []
    real = RL.check(ROOT if 'areas' not in over else forged_lists(over))
    if real:
        bad.append(f'the tree misses {real}')
    cur, n, nxt = open_round(over)
    cases = [(dict(drop_area=cur), f'areas: {cur} missing'), (dict(drop_ledger=n), f'ledger: {n} missing'),
             (dict(current='r27', areas_upto='r26'), 'areas: r27 missing')]
    # r32a: while a SUB-round is current (r32a), its parent (r32) is measured and non-current, so dropping 32 is also
    # caught by the measured-rounds loop and the current-round check had no case of its own (mutation B149 MISSED).
    # Pin it with the parent as the current round: the loop skips the current round, only the current check fires.
    if re.fullmatch(r'r\d+[a-z]', str(cur)):
        cases.append((dict(drop_ledger=n, current=f'r{n}'), f'ledger: {n} missing from'))
    if nxt:
        cases.insert(2, (dict(drop_order=nxt), f'evolution: next planned {nxt} missing'))
    else:
        bad.append('the registry has no next planned round after the current one (B90)')
    for kw, want in cases:
        d = forged_lists(over, **kw)
        try:
            got = RL.check(d)
        finally:
            shutil.rmtree(d, ignore_errors=True)
        if not any(g.startswith(want) for g in got):
            bad.append(f'{kw}: want {want!r}, got {got}')
    return not bad, '; '.join(bad) or f'0 missing on the tree; {len(cases)} forged gaps each reported'


def kat_hs2(over):
    AI = load(over, 'ai')
    bad = []
    order = ['r23c', 'r24', 'r25', 'r26', 'r27', 'r28']
    mdefs = [{'id': 'flip', 'track': 'miner'}, {'id': 'r24m', 'single_round': 'r24'}]
    cards = [{'id': 'flip', 'last': {'round': 'r23c'}}, {'id': 'r24m', 'last': {'round': 'r24'}},
             {'id': 'kats', 'last': {'round': 'r28'}}]
    ns, f = AI.staleness(cards, mdefs, {'miner': 'paused'}, order, 'r28', 2)
    if f is not None or set(ns) != {'flip', 'r24m'}:
        bad.append(f'paused track: finding {f}, not_stale {sorted(ns)}')
    ns, f = AI.staleness(cards[:1] + cards[2:], [{'id': 'flip', 'track': 'miner'}], {'miner': 'active'}, order, 'r28', 2)
    if not f or f[0] != 'stale-evidence' or 'since r23c' not in f[2] or ns:
        bad.append(f'active track: want stale-evidence since r23c and no exemption, got {f} {ns}')
    ns, f = AI.staleness([{'id': 'kats', 'last': {'round': 'r28'}}], [], {}, order, 'r28', 2)
    if not f or f[0] != 'no-metrics':
        bad.append(f'AUTO only: want no-metrics, got {f}')
    reg = json.loads(P(over, 'areas').read_text())
    gw = {m['id']: m for a in reg['areas'] if a['id'] == 'getworkops' for m in a['metrics']}
    for mid in ('flip_delay_cond_ms', 'dead_jobs_per_flip', 'flip_l9_ms'):
        if gw.get(mid, {}).get('track') != 'miner':
            bad.append(f'getworkops.{mid} not track miner')
    if gw.get('r24_mutations', {}).get('single_round') != 'r24':
        bad.append('getworkops.r24_mutations not single_round r24')
    ns, f = AI.staleness([{'id': k, 'last': ({'round': 'r23c'} if k != 'flip_l9_ms' else {'round': 'r24'})} for k in gw],
                         list(gw.values()), {'miner': 'paused'}, order, 'r28', 2)
    if f is not None:
        bad.append(f'getworkops with the registry metrics still {f}')
    return not bad, '; '.join(bad) or 'paused-track / single-round metrics exempt; active track stale; getworkops tagged'


def kat_hs3(over):
    AI = load(over, 'ai')
    reg = json.loads(P(over, 'areas').read_text())
    m = next(m for a in reg['areas'] if a['id'] == 'tooling' for m in a['metrics'] if m['id'] == 'checkpoint_age')
    bad = []
    _, regress = AI.trend(120, 259, m.get('better', 'none'), float(m.get('noise_rel', 0.05)))
    if regress:
        bad.append('120 -> 259 s is booked as a regression')
    if AI.alert(m.get('alert_if'), 259):
        bad.append('259 s trips the alert')
    if not AI.alert(m.get('alert_if'), 1300):
        bad.append('1,300 s does not trip the alert')
    return not bad, '; '.join(bad) or 'sawtooth not a regression; > 1200 s alerts'



def r27_kats_chain_ok(h):
    """harness.kats@r27: 26/26 with its dated 25/25 correction (r28 N28-02), or a later value reached through a dated
    correction chain from 26/26 (r30 B230: 14 KATs registered to areas, dated `area_intel.py correct`). Pure."""
    cs = h.get('corrections', [])
    if not any(c.get('was') == '25/25' and c.get('date') for c in cs):
        return False
    if h.get('value') == '26/26':
        return True
    return any(c.get('was') == '26/26' and c.get('date') for c in cs)

def kat_hs4(over):
    AI = load(over, 'ai')
    bad = []
    reg = {'rounds': [{'id': 'r9', 'pipeline_full': 'pending', 'pipeline_project': 'p_old'}]}
    made = AI.pin_round(reg, 'r9', {'full': 'f1', 'project': 'p_new'})
    if reg['rounds'][0] != {'id': 'r9', 'pipeline_full': 'f1', 'pipeline_project': 'p_old'} or made != 'pipeline_full=f1':
        bad.append(f'pin_round {reg["rounds"][0]} made {made!r}')
    if AI.pin_round(reg, 'r9', {'full': 'f2', 'project': 'p2'}) != '':
        bad.append('a pinned round was re-pinned')
    areas = json.loads(P(over, 'areas').read_text())
    un = []                     # an unpinned field is allowed only where no record of the round exists (r22: none)
    for rid in AI.unpinned_rounds(areas, 'r28'):
        ent = next(r for r in areas['rounds'] if r['id'] == rid)
        found = AI.discover_round_records(ROOT, {'rounds': [{'id': rid}]}, rid)
        un += [f'{rid}.{k}={found[s]}' for k, s in (('pipeline_full', 'full'), ('pipeline_project', 'project'))
               if (not ent.get(k) or AI.is_pending(ent.get(k))) and found.get(s)]
    if un:
        bad.append(f'unpinned rounds before r28 with a record: {un}')
    h = next(a for a in areas['areas'] if a['id'] == 'harness')['history'].get('r27', {}).get('kats', {})
    if not r27_kats_chain_ok(h):
        bad.append(f"harness.kats@r27 {h.get('value')!r} without its dated 25/25 correction")
    # r30 merge self-check: a later value with no dated correction from 26/26 is refused
    if r27_kats_chain_ok({'value': '28/28', 'corrections': [{'date': '2026-11-06', 'was': '25/25'}]}):
        bad.append('r27_kats_chain_ok accepts a re-booked value without its dated correction')
    src = P(over, 'ai').read_text()
    body = src[src.index('def record(root, rid):'):src.index('# ───────────────────────────── r25 (B52): dated corrections')]
    if 'pin_round(reg, rid, discover_round_records(root, reg, rid))' not in body:
        bad.append('record() does not pin the round')
    return not bad, '; '.join(bad) or 'pins only unpinned fields; r25-r27 pinned; r27 kats corrected; record pins'


def kat_hs5(over):
    SB = load(over, 'sb')
    bad = []
    if SB.norm('harness/run_gates.py pipeline-20261105T193623') != 'harness/run_gates.py pipeline-<TS>':
        bad.append('norm keeps the run id')
    ev = [{'t': '2026-11-06T00:00:00-08:00', 'stage': 'project', 'status': 'START'},
          {'t': '2026-11-06T00:00:10-08:00', 'stage': 'project', 'status': 'INFO', 'step': 'a.py'},
          {'t': '2026-11-06T00:01:10-08:00', 'stage': 'project', 'status': 'INFO', 'step': 'b.py', 'secs': 5.0},
          {'t': '2026-11-06T00:01:11-08:00', 'stage': 'project', 'status': 'INFO', 'step': 'm.py', 'skipped': 'paused'},
          {'t': '2026-11-06T00:03:11-08:00', 'stage': 'project', 'status': 'INFO', 'step': 'c.py'}]
    st = SB.step_secs(ev)
    if st != [('a.py', 10.0), ('b.py', 5.0), ('c.py', 120.0)]:
        bad.append(f'step_secs {st}')
    doc = {'default_s': 60, 'project_wall_s': 100, 'steps': {'c.py': 200}}
    if SB.over(st, doc) != [] or SB.over([('d.py', 61.0)], doc) != [('d.py', 61.0, 60.0)]:
        bad.append(f'over {SB.over(st, doc)} / {SB.over([("d.py", 61.0)], doc)}')
    if SB.wall_over(st, doc) != (135.0, 100.0, True):
        bad.append(f'wall_over {SB.wall_over(st, doc)}')
    budgets = json.loads(P(over, 'budgets').read_text())
    r26 = SB.report([json.loads(l) for l in (ROOT / R26_RECORD).read_text().splitlines() if l.strip()], budgets)
    # r29 (B192): the r27 record is judged by the budgets its own round derived (the rule over the three r27 records,
    # stepbudget.derive), not by the r29 re-derivation from faster r28/r28d records (mine_coverage.py 75 s > 30 s there)
    r27_recs = [[json.loads(l) for l in (ROOT / f'harness/loop/runs/pipeline_{t}.jsonl').read_text().splitlines() if l.strip()]
                for t in ('20261105T163040', '20261105T190905', '20261105T193623')]
    r27 = SB.report(r27_recs[-1], SB.derive(r27_recs) if hasattr(SB, 'derive') else budgets)
    # r29 (B192): STEP_BUDGETS.json is re-derived from the r28/r28d records (wall 2,990 s), so the r26 wall (1,904 s) is
    # no longer over; the regression stays flagged at step level (frontend2 858 s > its row); the wall arithmetic is SB2
    if not any('test_forensics_frontend2_r26.py' in x for x in r26['over']):
        bad.append(f'the r26 regression record is not flagged {r26}')
    if r27['over'] or r27['wall_over']:
        bad.append(f'the r27 record is flagged {r27["over"]}')
    fsrc = P(over, 'fbv').read_text()
    for need in ("event('project', 'INFO', step=' '.join(st[1:3]), rc=rc, last=last, secs=secs)",
                 'failing=failing, over_budget=budget_report(_ev))'):
        if need not in fsrc:
            bad.append(f'fix_build_verify lacks {need[:60]!r}')
    m = re.search(r'\ndef budget_report\(.*?\n(?=\n\n)', fsrc, re.S)
    if m:
        ns = {'importlib': importlib, 'HARNESS': P(over, 'sb').parent.parent, 'ROOT': Path(tempfile.mkdtemp(prefix='hs28-nob-')),
              'OSError': OSError, 'ValueError': ValueError}
        exec(compile(re.search(r'\ndef _stepbudget\(.*?\n(?=\n\n)', fsrc, re.S).group(0) + m.group(0), 'fbv', 'exec'), ns)
        got = ns['budget_report'](ev)
        if not (isinstance(got, str) and got.startswith('pending')):
            bad.append(f'budget_report without a budget file: {got!r}')
    else:
        bad.append('fix_build_verify has no budget_report')
    return not bad, '; '.join(bad) or 'secs preferred; budgets flag r26 (858 s), pass r27; pipeline writes secs + over_budget'


def kat_hs6(over):
    LW = load(over, 'lw')
    bad = []
    raw = (f'p2p_first_relay_total{{peer="{PEER}"}} 3\np2p_first_relay_total{{peer="{LAN}"}} 2\n'
           'rpc_requests_total{addr="127.0.0.1"} 5\nblockchain_block_rejected_total{reason="other"} 0\n')
    s = LW.scrub_prom(raw)
    if PEER in s or LAN in s or '127.0.0.1' not in s:
        bad.append(f'scrub_prom kept a peer or lost loopback: {s!r}')
    if LW.metric_map(raw) != LW.metric_map(s):
        bad.append('the summary of the masked scrape differs')
    d = Path(tempfile.mkdtemp(prefix='hs28-lw-'))
    out = str(d / 's.jsonl')
    clock = iter([0, 0, 0, 0, 0, 100, 100, 100])
    try:
        LW.poll(out, 50, lambda m, p=None: {'uptime_seconds': 1}, metrics=lambda: raw, step=60, metrics_every=1,
                clock=lambda: next(clock, 100), sleep=lambda s: None)
        scr = (d / 's_metrics_000.prom').read_text()
        if PEER in scr or LAN in scr:
            bad.append('poll wrote a peer address into the scrape')
    except StopIteration:
        bad.append('poll clock ran out')
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return not bad, '; '.join(bad) or 'scrapes masked before they are written; summary unchanged'


FAKE_DETECTORS = '''import json
from pathlib import Path
DETECTORS = {'alpha': ('harness', 'B1', 'a'), 'beta': ('harness', 'B2', 'b')}
OUT_DIR = 'harness/runtime'


def stale_reasons(root, name, doc=None):
    p = Path(root) / OUT_DIR / f'detector_{name}.json'
    if not p.exists():
        return ['missing']
    return [] if json.loads(p.read_text()).get('fresh') else ['inputs changed']
'''


def kat_hs7(over):
    RG = load(over, 'rg')
    bad = []
    fsrc = P(over, 'fbv').read_text()
    m = re.search(r"for m in\s*\n?\s*\(([^)]*)\)\]", fsrc)
    s7 = tuple(x.strip(" '\n") for x in m.group(1).split(',')) if m else ()
    if tuple(RG.MINERS) != s7:
        bad.append(f'miner order {RG.MINERS} != S7 {s7}')
    steps = [' '.join(s) for s in RG.STEPS]
    idx = lambda pfx: next((i for i, s in enumerate(steps) if s.startswith(pfx)), None)
    miners = [i for i, s in enumerate(steps) if s.startswith('harness/miners/mine_') and 'coverage' not in s]
    cov, build, gi, coh = (idx('harness/miners/mine_coverage'), idx('harness/gen_deroarch.py build'),
                           idx('harness/gen_index.py'), idx('harness/intel/coherence.py'))
    if idx('harness/prep_corpus.py') != 0:
        bad.append('prep_corpus is not first')
    if None in (cov, build, gi, coh) or not (max(miners) < cov < build < gi < coh == len(steps) - 1):
        bad.append(f'order prep/miners/coverage/build/index/coherence broken: {steps}')
    wm, cm = idx('harness/kit/soundpage.py --write-measured'), idx('harness/kit/soundpage.py --check-measured')
    if wm is None or cm is None or not wm < cm:   # r31 (B329): a registry change must not leave the measured line stale
        bad.append(f'soundpage --write-measured is not before --check-measured: {wm} {cm}')
    if '--strict' not in steps[build or 0]:
        bad.append('build is not --strict')
    if any(f in s for s in steps for f in ('--capture', '--live')):
        bad.append('a step reads the live node')
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = RG.main([])
    if rc != 0 or 'dry run' not in buf.getvalue():
        bad.append(f'dry run rc {rc}')
    seq = []
    rc3, done3 = RG.apply(Path('.'), run=lambda a, c: (seq.append(a), 1 if 'mine_flows' in a[0] else 0)[1], log=lambda *x: None)
    if rc3 != 3 or not done3 or 'mine_flows' not in done3[-1][0]:
        bad.append(f'apply did not stop at the failing step (rc {rc3}, last {done3[-1:] if done3 else None})')
    rc4, _ = RG.apply(Path('.'), run=lambda a, c: 4 if a[0] == 'harness/intel/coherence.py' else 0, log=lambda *x: None)   # r34 WS1: not gt_coherence
    if rc4 != 4:
        bad.append(f'coherence drift returns {rc4} (want 4)')
    # r31 (B271b): the current round's ledger page is re-rendered as S7 does, the round read from harness/round.json
    with tempfile.TemporaryDirectory() as d:
        def forged(cur, page=True):
            r = Path(d) / cur
            (r / 'harness').mkdir(parents=True, exist_ok=True)
            (r / 'harness/round.json').write_text(json.dumps({'current': cur}))
            if page:
                n = re.sub(r'\D', '', cur)
                (r / 'artifacts').mkdir(exist_ok=True)
                (r / f'artifacts/dero-r1-r{n}.html').write_text('x')
            return r
        want = {'r31': [['artifacts/src/gen_ledger.py', '--last', '31', 'artifacts/dero-r1-r31.html']],
                'r28d': [['artifacts/src/gen_ledger.py', '--last', '28', 'artifacts/dero-r1-r28.html']]}
        for cur, w in want.items():
            got = RG.ledger_step(forged(cur))
            if got != w:
                bad.append(f'ledger_step {cur}: {got} (want {w})')
        if RG.ledger_step(forged('r40', page=False)) != []:
            bad.append('ledger_step without the round page is not []')
        # R36 B401: no page yet, but gen_ledger.py supports the round -> the step is emitted (it CREATES the page)
        r36 = forged('r36', page=False)
        (r36 / 'artifacts/src').mkdir(parents=True, exist_ok=True)
        (r36 / 'artifacts/src/gen_ledger.py').write_text('LAST_CHOICES = (21, 35, 36)\n')
        if RG.ledger_step(r36) != [['artifacts/src/gen_ledger.py', '--last', '36', 'artifacts/dero-r1-r36.html']]:
            bad.append(f'ledger_step r36 without a page but supported: {RG.ledger_step(r36)} (want the creating step)')
        (r36 / 'artifacts/src/gen_ledger.py').write_text('LAST_CHOICES = (21, 35)\n')
        if RG.ledger_step(r36) != []:
            bad.append('ledger_step r36 unsupported and without a page is not []')
        fst = [' '.join(s) for s in RG.steps(forged('r31'))]
        li = next((i for i, s in enumerate(fst) if s.startswith('artifacts/src/gen_ledger.py --last 31')), None)
        ri = next((i for i, s in enumerate(fst) if s.startswith('harness/kit/retrofit.py')), None)
        gi2 = next((i for i, s in enumerate(fst) if s.startswith('harness/gen_index.py')), None)
        if None in (li, ri, gi2) or not (ri < li < gi2):
            bad.append(f'the ledger re-render is not between retrofit and gen_index: {fst}')
        seen = []
        RG.apply(forged('r31'), run=lambda a, c: (seen.append(' '.join(a)), 0)[1], log=lambda *x: None)
        if not any(x.startswith('artifacts/src/gen_ledger.py --last 31') for x in seen):
            bad.append('apply() does not run the ledger re-render')
    # r31 (rft §8 R31 Part B item 7): stale detector records are re-run (on-disk, after prep_corpus, before the miners);
    # the area feed is area_intel's (it reads /metrics): a feed not built from the records on disk is named, exit 5
    with tempfile.TemporaryDirectory() as d:
        def forged_det(states, feed_gen, feed=True):
            r = Path(d) / f'det{len(list(Path(d).iterdir()))}'
            (r / 'harness/intel').mkdir(parents=True)
            (r / 'harness/runtime').mkdir(parents=True)
            (r / 'harness/round.json').write_text(json.dumps({'current': 'r31'}))
            (r / 'harness/intel/detectors.py').write_text(FAKE_DETECTORS)
            for n, (fresh, gen) in states.items():
                (r / f'harness/runtime/detector_{n}.json').write_text(json.dumps({'fresh': fresh, 'generated_at': gen}))
            if feed:
                (r / 'harness/runtime/area_proposals.json').write_text(json.dumps(
                    {'run_id': 'X', 'detectors': {n: {'generated_at': g} for n, g in feed_gen.items()}}))
            return r
        fresh = forged_det({'alpha': (True, 't1'), 'beta': (True, 't2')}, {'alpha': 't1', 'beta': 't2'})
        if RG.detector_step(fresh) != [] or RG.feed_stale(fresh) != []:
            bad.append(f'fresh detectors: step {RG.detector_step(fresh)}, feed {RG.feed_stale(fresh)}')
        rcf, _ = RG.apply(fresh, run=lambda a, c: 0, log=lambda *x: None)
        if rcf != 0:
            bad.append(f'a fresh feed exits {rcf} (want 0)')
        stale = forged_det({'alpha': (True, 't1'), 'beta': (False, 't2')}, {'alpha': 't1', 'beta': 't2'})
        st = [' '.join(x) for x in RG.steps(stale)]
        di = next((i for i, x in enumerate(st) if x == 'harness/intel/detectors.py --all'), None)
        m1 = next((i for i, x in enumerate(st) if x.startswith('harness/miners/mine_')), None)
        if di != 1 or m1 is None or not di < m1:
            bad.append(f'stale detectors: detectors.py --all at {di} (want 1, after prep_corpus, before the miners {m1})')
        if any(f in x for x in st for f in ('--capture', '--live')):
            bad.append('the stale-detector regeneration reads the live node')
        logs = []
        rcs, dn = RG.apply(stale, run=lambda a, c: 0, log=logs.append)
        if rcs != 5 or not any('area_intel.py --live' in x and 'STALE' in x for x in logs):
            bad.append(f'a stale detector record: apply rc {rcs} (want 5, naming area_intel.py --live): {logs[-1:]}')
        if not any(x[0] == 'harness/intel/detectors.py --all' for x in dn):
            bad.append('apply() does not run detectors.py --all on stale records')
        moved = forged_det({'alpha': (True, 't1'), 'beta': (True, 't9')}, {'alpha': 't1', 'beta': 't2'})
        fs = RG.feed_stale(moved)
        if RG.detector_step(moved) or not fs or not any('beta' in x for x in fs):
            bad.append(f'records newer than the feed: step {RG.detector_step(moved)}, feed {fs}')
        if RG.apply(moved, run=lambda a, c: 0, log=lambda *x: None)[0] != 5:
            bad.append('records newer than the feed exit 0')
        if not RG.feed_stale(forged_det({'alpha': (True, 't1'), 'beta': (True, 't2')}, {}, feed=False)):
            bad.append('a missing feed is not stale')
    return not bad, '; '.join(bad) or (f'{len(steps)} steps in S7 order; stops on failure; drift = 4; ledger re-render from round.json; '
                                       'stale detectors re-run after prep_corpus; a stale feed names area_intel --live, exit 5')


def rows_fixture(topo_off=0, inc=0):
    rows = []
    for i in range(4):
        h = 7863000 + i * 3
        rows.append({'t': f'T{i}', 'epoch': 1000.0 + 60 * i,
                     'cs': {'uptime_seconds': 500 + 60 * i, 'version': 'v'},
                     'sync': {'height': h, 'topoheight': h + (topo_off if i == 2 else 0), 'status': 'synced',
                              'lag_blocks': 0, 'tip_age_seconds': 5.0, 'peers_outgoing': 14, 'peers_incoming': inc},
                     'info': {}})
    return rows


PROM0 = ('p2p_sync_peer_holds_total 0\np2p_inbound_proven_lane_admits_total 0\np2p_inbound_proven_lane_refusals_total 0\n'
         'p2p_inbound_proven_quota_evictions_total 0\nblockchain_block_rejected_total{reason="other"} 0\n'
         'blockchain_block_rejected_total{reason="panic"} 0\nrpc_error_responses_total{code="-32031"} 0\n'
         'p2p_sync_relay_forgiven_total 0\np2p_sync_served_forgiven_total 0\np2p_sync_strike_decays_total 0\n'
         'p2p_sync_held_fallbacks_total 0\n')


def kat_hs8(over):
    LW = load(over, 'lw')
    bad = []
    L = LW.event_lines(rows_fixture(), [PROM0, PROM0])
    ids = [l.split()[1] for l in L]
    # r30: B61 left PENDING_EVENTS for INVARIANTS (topoheight == height is graded on every sample, rft §7 B61)
    if ids != [e[0] for e in LW.PENDING_EVENTS] or set(ids) != {'B47', 'B48', 'B57', 'B85', 'B99'}:
        bad.append(f'event ids {ids}')
    if not all('no event in 180 s / 9 blocks (node uptime 680 s, 4 samples)' in l for l in L):
        bad.append(f'zero-delta lines: {L[:2]}')
    p1 = PROM0.replace('blockchain_block_rejected_total{reason="panic"} 0', 'blockchain_block_rejected_total{reason="panic"} 2')
    L2 = dict((l.split()[1], l) for l in LW.event_lines(rows_fixture(topo_off=1, inc=1), [PROM0, p1]))
    if 'EVENT +2' not in L2.get('B57', ''):
        bad.append(f"B57 rise: {L2.get('B57')}")
    inv = [l for l in LW.invariant_lines(rows_fixture(topo_off=1, inc=1), []) if l.startswith('invariant B61')]
    if not inv or 'INVARIANT BROKEN in 1/4 samples' not in inv[0]:
        bad.append(f"B61: {inv}")
    # r30: inbound peers alone are context, not B48's event (the proven-lane counters are); r30 start graded it EVENT +28
    if 'EVENT' in L2.get('B48', '') or 'peers_incoming max 1 (context' not in L2.get('B48', ''):
        bad.append(f"B48 inbound: {L2.get('B48')}")
    L3 = dict((l.split()[1], l) for l in LW.event_lines(rows_fixture(), ['x 1\n', 'x 1\n']))
    if 'pending (absent)' not in L3.get('B47', ''):
        bad.append(f"absent counter: {L3.get('B47')}")
    S = LW.summarise(rows_fixture(), [PROM0, PROM0]) or []
    if not any(l.startswith('pending-event B99') for l in S):
        bad.append('summarise does not carry the event lines')
    return not bad, '; '.join(bad) or '6 events with denominators; rises and absences stated'


def kat_hs9(over):
    PA = load(over, 'pa')
    bad = []
    now = datetime.datetime(2026, 11, 6, 1, 0, 0)
    files = {'harness/runtime/logintel_20261103T092514.json': 9, 'harness/runtime/logintel_20261105T232944.json': 0,
             'harness/runtime/triage_20261105T235242.json': 2, 'harness/runtime/triage_20261101T140710.json': 4,
             'harness/runtime/derod_console_20261021.log': 3, 'harness/kat/test_x.py': 1, 'ARCHITECTURE.md': 5}
    c = PA.classify(files, now, 72)
    want = {'harness/runtime/logintel_20261103T092514.json': 'historical', 'harness/runtime/triage_20261105T235242.json': 'writer',
            'harness/runtime/triage_20261101T140710.json': 'historical', 'harness/runtime/derod_console_20261021.log': 'historical',
            'harness/kat/test_x.py': 'fixture', 'ARCHITECTURE.md': 'static'}
    got = {k: v[0] for k, v in c.items()}
    if got != want:
        bad.append(f'classify {got}')
    d = Path(tempfile.mkdtemp(prefix='hs28-pa-'))
    try:
        (d / 'a.prom').write_text(f'p2p_first_relay_total{{peer="{PEER}"}} 1\n')
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = PA.main(['--dir', str(d)])
        if rc != 5 or PEER in buf.getvalue():
            bad.append(f'--dir planted rc {rc} (printed the address: {PEER in buf.getvalue()})')
        (d / 'a.prom').write_text('p2p_first_relay_total{peer="<peer>"} 1\nx{addr="127.0.0.1"} 1\n')
        with contextlib.redirect_stdout(io.StringIO()):
            rc = PA.main(['--dir', str(d)])
        if rc != 0:
            bad.append(f'--dir clean rc {rc}')
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return not bad, '; '.join(bad) or 'writer / historical / fixture / static; --dir 5 planted, 0 clean, no address printed'


def kat_hs10(over):
    G = load(over, 'gates')
    bad = []
    t = iter([0.0, 2.0, 2.5, 10.0])
    r = G.TimedResults(clock=lambda: next(t))
    r.append(('G1 a', True, ''))
    r.append(('G2 b', True, ''))
    r.append(('G1 again', True, ''))
    if r.timing() != {'G1': 9.5, 'G2': 0.5} or len(r) != 3:
        bad.append(f'timing {r.timing()}')
    d = Path(tempfile.mkdtemp(prefix='hs28-gt-'))
    try:
        if G.write_timing(r, env={}) != [] or list(d.iterdir()):
            bad.append('timing written without DERO_GATE_TIMING')
        out = G.write_timing(r, env={'DERO_GATE_TIMING': str(d / 't.json')})
        if out[:1] != ['G1 9.5s'] or json.loads((d / 't.json').read_text()) != {'G1': 9.5, 'G2': 0.5}:
            bad.append(f'write_timing {out}')
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return not bad, '; '.join(bad) or 'per-gate seconds; opt-in file'


def kat_hs11(over):
    RI = load(over, 'ri')
    base = {'swap': {'total_mb': 6144.0, 'used_mb': 4502.0, 'free_mb': 1642.0}, 'memory_free_pct': 93,
            'procs': {'watch': {'fseventsd': 42.0, 'mds_stores': 50359.6}}, 'scratchpad': {'clone_trees': 10}}
    lv, why = RI.level(base)
    bad = []
    if lv != 'REDUCE' or not any('mds_stores' in w and "user's decision" in w for w in why):
        bad.append(f'50,360 MB: {lv} {why}')
    base['procs']['watch']['mds_stores'] = 8380.0
    lv, why = RI.level(base)
    if lv != 'OK' or any('mds_stores' in w for w in why):
        bad.append(f'8,380 MB: {lv} {why}')
    return not bad, '; '.join(bad) or 'mds_stores >= 16 GiB is REDUCE (report-only)'


def kat_hs12(over):
    TI = load(over, 'ti')
    bad = []
    cur = open_round(over)[0]
    d = forged_lists(over, drop_area=cur)
    try:
        (d / 'harness/kit').mkdir(parents=True, exist_ok=True)
        shutil.copy2(P(over, 'rl'), d / 'harness/kit/roundlists.py')
        k = TI.r28_kpis(d)
        if not any(cur in x for x in (k.get('round_lists_missing') or [])):
            bad.append(f"forged root: round_lists_missing {k.get('round_lists_missing')}")
    finally:
        shutil.rmtree(d, ignore_errors=True)
    v = TI.targets({'round_lists_missing': ['areas: r28 missing'], 'privacy_writer_leaks': 1})
    if not any('B149' in x for x in v) or not any('B135' in x for x in v):
        bad.append(f'targets {v}')
    if TI.targets({'round_lists_missing': [], 'privacy_writer_leaks': 0}):
        bad.append('a clean record has violations')
    return not bad, '; '.join(bad) or 'round lists and writer leaks are rule-2 targets'


KATS = [('HS1', kat_hs1), ('HS2', kat_hs2), ('HS3', kat_hs3), ('HS4', kat_hs4), ('HS5', kat_hs5), ('HS6', kat_hs6),
        ('HS7', kat_hs7), ('HS8', kat_hs8), ('HS9', kat_hs9), ('HS10', kat_hs10), ('HS11', kat_hs11), ('HS12', kat_hs12)]

# katmut (harness/kit/katmut.py, rft §0.9 rule 1): the reason starts with the defect id; OWNERS names the owning KATs
OWNERS = {'B149': ['HS1', 'HS12'], 'r28 N28-03': ['HS2'], 'r28 checkpoint': ['HS3'], 'r28 N28-02': ['HS4'], 'B133': ['HS5', 'HS10'],
          'B135': ['HS6', 'HS9', 'HS12'], 'B53': ['HS7'], 'B329': ['HS7'], 'B271b': ['HS7'], 'r31 regen-feed': ['HS7'], 'B401': ['HS7'], 'r28 events': ['HS8'], 'B148': ['HS11']}

_FE2 = json.loads((ROOT / 'harness/loop/STEP_BUDGETS.json').read_text())['steps']['harness/kat/test_forensics_frontend2_r26.py']
MUTATIONS = [
    ('rl', "        if rid not in L['areas']:", "        if False:", 'B149: a round missing from areas.json rounds passes'),
    ('rl', "    if n is not None and n not in L['ledger']:", "    if False:", 'B149: the ledger LAST_CHOICES check is gone'),
    ('rl', "    if nxt and evolution_label(nxt[0]) not in L['evolution']:", "    if False:", 'B149: the next planned round is not checked in ORDER'),
    ('rl', "        out = (out + vals) if aug else vals", "        out = vals", 'B149: an ORDER += extension is read as a reassignment'),
    ('ai', "    if t and (tracks or {}).get(t) == 'paused':", "    if t:", 'r28 N28-03: a track metric is exempt while the track is active'),
    ('ai', "    if m.get('single_round'):", "    if False:", 'r28 N28-03: a single-round record still counts as stale'),
    ('ai', "    if not defined and not_stale:\n        return not_stale, None\n", "", 'r28 N28-03: an all-exempt area is no-metrics'),
    ('areas', '"den": "getwork_final_flip_l9_seconds_count",\n      "scale": 1000\n     },\n     "track": "miner"',
     '"den": "getwork_final_flip_l9_seconds_count",\n      "scale": 1000\n     }', 'r28 N28-03: getworkops.flip_l9_ms untagged (stale again)'),
    ('areas', '"better": "none",\n     "noise_rel": 0.0,\n     "source": {\n      "kind": "tooling",\n      "field": "checkpoint_age_s"\n     },\n     "alert_if"',
     '"better": "lower",\n     "noise_rel": 0.0,\n     "source": {\n      "kind": "tooling",\n      "field": "checkpoint_age_s"\n     },\n     "alert_if"',
     'r28 checkpoint: checkpoint_age is lower-is-better again (the 120 -> 259 s high proposal)'),
    ('ai', "        if v and (not ent.get(k) or is_pending(ent.get(k))):", "        if v:", 'r28 N28-02: pin_round overwrites a pinned record'),
    ('ai', "    pinned = pin_round(reg, rid, discover_round_records(root, reg, rid))       # r28 N28-02 (B52 at record time)",
     "    pinned = ''", 'r28 N28-02: record no longer pins the round'),
    ('areas', '"pipeline_project": "pipeline_20261105T193623"', '"pipeline_project": "pending"', 'r28 N28-02: r27 unpinned again'),
    ('sb', "            if isinstance(o.get('secs'), (int, float)):", "            if False:", 'B133: the step\'s own secs are ignored'),
    ('sb', "and o.get('status') == 'INFO' and not o.get('skipped'):", "and o.get('status') == 'INFO':", 'B133: a skipped step is timed'),
    ('sb', "        if n > lim:", "        if n > lim * 10:", 'B133: an overrun is not reported'),
    # r30 (D-13 re-derive moved the row 320 -> 390): the mutation reads the row's current value, as SB3 reads the wall
    ('budgets', f'"harness/kat/test_forensics_frontend2_r26.py": {_FE2}', '"harness/kat/test_forensics_frontend2_r26.py": 900',
     'B133: the frontend2 budget hides the r26 regression'),
    ('fbv', "        event('project', 'INFO', step=' '.join(st[1:3]), rc=rc, last=last, secs=secs)",
     "        event('project', 'INFO', step=' '.join(st[1:3]), rc=rc, last=last)", 'B133: S7 no longer records step secs'),
    ('lw', "                f.write(scrub_prom(metrics()))           # r28 B135: no peer address reaches the raw scrape",
     "                f.write(metrics())", 'B135: the raw scrape keeps peer addresses'),
    ('lw', "    return privkit.mask(text or '')", "    return text or ''", 'B135: scrub_prom masks nothing'),
    ('rg', "          'areas', 'consensus', 'peers')\nHEAD_STEPS", "          'consensus', 'areas', 'peers')\nHEAD_STEPS", 'B53: the miner order differs from S7'),
    ('rg', "                 ['harness/miners/mine_triage.py'],             # on-disk inputs only (no --capture)",
     "                 ['harness/miners/mine_triage.py', '--capture'],", 'B53: the regeneration reads the live node'),
    ('rg', "(root / f'artifacts/dero-r1-r{m.group(1)}.html').exists() or ledger_supports(root, m.group(1))):",
     "(root / f'artifacts/dero-r1-r{m.group(1)}.html').exists()):", 'B401: a supported round without a page is never created (R36)'),
    ('rg', "    return HEAD_STEPS[:1] + detector_step(root) + HEAD_STEPS[1:] + ledger_step(root) + TAIL_STEPS",
     "    return HEAD_STEPS[:1] + detector_step(root) + HEAD_STEPS[1:] + TAIL_STEPS",
     'B271b: the regeneration drops the ledger re-render'),
    ('rg', "    return [['artifacts/src/gen_ledger.py', '--last', m.group(1), f'artifacts/dero-r1-r{m.group(1)}.html']]",
     "    return [['artifacts/src/gen_ledger.py', '--last', '30', 'artifacts/dero-r1-r30.html']]", 'B271b: the round is a literal, not round.json'),
    ('rg', "    return HEAD_STEPS[:1] + detector_step(root) + HEAD_STEPS[1:] + ledger_step(root) + TAIL_STEPS",
     "    return HEAD_STEPS[:1] + detector_step(root) + HEAD_STEPS[1:] + TAIL_STEPS[:-2] + ledger_step(root) + TAIL_STEPS[-2:]",
     'B271b: the ledger re-render runs after gen_index'),
    ('rg', "    for s in pre_steps(root) + steps(root):", "    for s in pre_steps(root) + STEPS:",   # r34: the pre steps (INF-H4/H12)
     'B271b: apply() runs the import-time steps, not the tree\'s'),
    ('rg', "        if rc not in OK_RC.get(s[0], (0,)):", "        if False:", 'B53: a failing step does not stop the regeneration'),
    ('rg', "    return [[DETECTORS, '--all']] if detector_stale(root, D) else []", "    return []",
     'r31 regen-feed: a stale detector record is not re-run'),
    ('rg', "    return HEAD_STEPS[:1] + detector_step(root) + HEAD_STEPS[1:] + ledger_step(root) + TAIL_STEPS",
     "    return HEAD_STEPS + detector_step(root) + ledger_step(root) + TAIL_STEPS", 'r31 regen-feed: the detectors re-run after the miners read the tree'),
    ('rg', "    return [[DETECTORS, '--all']] if detector_stale(root, D) else []",
     "    return [[DETECTORS, '--all'], ['harness/intel/area_intel.py', '--live']] if detector_stale(root, D) else []",
     'r31 regen-feed: the regeneration runs area_intel --live (reads the node)'),
    ('rg', "        if (seen.get(n) or {}).get('generated_at') != gen:", "        if False:",
     'r31 regen-feed: a record newer than the feed is not compared'),
    ('rg', "        return FEED_STALE, done", "        return 0, done", 'r31 regen-feed: a stale feed exits 0'),
    ('rg', "f'{\" ...\" if len(fs) > 3 else \"\"}): run {FEED_CMD} (it reads /metrics; this tool never does)')",
     "f'{\" ...\" if len(fs) > 3 else \"\"})')", 'r31 regen-feed: the stale-feed message does not name the command'),
    ('rg', "            ['harness/gen_index.py'],\n            ['harness/kit/soundpage.py', '--write-measured'],",
     "            ['harness/kit/soundpage.py', '--write-measured'],", 'B53: gen_index dropped (index stale after the build)'),
    ('rg', "            ['harness/kit/soundpage.py', '--write-measured'],  # r31 (B329): the measured line reads round.json; write it, then check\n",
     "", 'B329: regen_round only checks the measured line'),
    ('lw', "        elif delta > 0:", "        elif delta > 99:", 'r28 events: a counter that rose is reported as no event'),
    ('lw', "        if not seen:\n            verdict = 'pending (absent)'", "        if False:\n            verdict = 'pending (absent)'",
     'r28 events: an absent counter reads as no event'),
    ('lw', "    ne = sum(1 for h, t in pairs if h != t)", "    ne = 0", 'r28 events: B61 topoheight != height not counted (r30: an invariant)'),
    ('lw', "    L += event_lines(rows, prom)                             # r28: pending events with their denominators\n", "",
     'r28 events: the summary drops the event lines'),
    ('pa', "            out[rel] = ('writer' if newest[f] == rel and fresh else 'historical', n)",
     "            out[rel] = ('historical', n)", 'B135: a current writer leak is called historical'),
    ('pa', "    return 5 if bad else 0\n\n\nif __name__", "    return 0\n\n\nif __name__", 'B135: --dir passes a planted capture'),
    # r30 merge: re-anchored after B206 put the pdf branch first (`if .pdf` / `elif harness/kat/`)
    ('pa', "        elif str(rel).startswith('harness/kat/'):\n            out[rel] = ('fixture', n)\n        elif f:",
     "        elif f:", 'B135: KAT fixtures are not told apart'),
    ('gates', "        self.t0 = now\n        super().append(item)", "        super().append(item)", 'B133: gate timing accumulates from the start'),
    ('gates', "    if not dest or not hasattr(res, 'timing'):", "    if not hasattr(res, 'timing'):", 'B133: gate timing written without the opt-in'),
    ('ri', "    if mds is not None and mds >= REDUCE_MDS_STORES_MB:                       # r28 (B148)",
     "    if False:", 'B148: a 50 GB Spotlight index store is OK'),
    ('ti', "        k['round_lists_missing'] = RL.check(root) if RL else PENDING", "        k['round_lists_missing'] = []",
     'B149: tooling_intel does not read the round lists'),
    ('ti', "    if isinstance(k.get('round_lists_missing'), list) and k['round_lists_missing']:", "    if False:",
     'B149: a missing round list is not a target violation'),
    ('ti', "    if isinstance(k.get('privacy_writer_leaks'), int) and k['privacy_writer_leaks']:", "    if False:",
     'B135: a writer leak is not a target violation'),
]


def katmut():
    spec = importlib.util.spec_from_file_location('katmut_hs28', HARNESS / 'kit' / 'katmut.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def run_kats(over):
    res = []
    for name, fn in KATS:
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                ok, det = fn(over)
        except (Exception, SystemExit) as e:                      # noqa: BLE001 — a crash is a failure
            ok, det = False, f'{type(e).__name__}: {e}'
        res.append((name, ok, det))
    return res


def main(argv):
    if {'-h', '--help'} & set(argv):
        print(__doc__)
        return 0
    res = run_kats({})
    for name, ok, det in res:
        print(f"{'ok  ' if ok else 'FAIL'} {name} {det[:500]}")
    if not all(ok for _, ok, _ in res):
        print(f'\nr28 harness-measure KATs: {sum(o for _, o, _ in res)}/{len(KATS)} ok · mutations not run (a KAT failed)')
        return 3
    K = katmut()
    missed = coupled = 0
    for key, find, repl, why in MUTATIONS:
        src = ROOT / PATHS[key]
        text = src.read_text(encoding='utf-8')
        if text.count(find) != 1:
            print(f'  ??        {why}: find text occurs {text.count(find)} times')
            missed += 1
            continue
        with tempfile.TemporaryDirectory(prefix='hs28-mut-') as d:
            mut = Path(d) / PATHS[key]
            mut.parent.mkdir(parents=True, exist_ok=True)
            mut.write_text(text.replace(find, repl, 1), encoding='utf-8')
            try:
                if mut.suffix == '.py':
                    compile(mut.read_text(encoding='utf-8'), str(mut), 'exec')
                else:
                    json.loads(mut.read_text(encoding='utf-8'))
            except (SyntaxError, ValueError) as e:
                print(f'  INVALID   {why}: mutant does not load ({type(e).__name__})')
                missed += 1
                continue
            failed = [n for n, ok, _ in run_kats({key: mut}) if not ok]
        verdict, extra = K.classify(failed, OWNERS.get(K.defect_of(why), []))
        print(f'  {verdict:<9} {why}' + (f'  [{",".join(failed)}]' if failed else '')
              + (f'  coupled {extra}' if verdict == 'proved' and extra else ''))
        missed += verdict != 'proved'
        coupled += verdict == 'proved' and bool(extra)
    print('\n' + K.summary('r28 harness-measure KATs', len(KATS), len(MUTATIONS), missed, coupled))
    return 4 if missed or coupled else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
