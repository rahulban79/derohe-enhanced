#!/usr/bin/env python3
"""test_kpi_honesty_r35a.py — R35 (rft §7 B372: HT-05, HT-10, HT-11, HT-13, HT-14): every headline counter names its
population, the certifying record holds no ordering artefact, and one source per harness fact.

  KH1  HT-05: the pipeline's project event counts the KAT FILES of its own S7 (kat_file_fields: passed/run, a HUNG step
       counted as run and failed, a tree KAT file the stage never ran named in kat_files_missing and failing the stage)
       next to deroarch_kats/deroarch_mutations (verify_deroarch's own DK suite, still also 'kats'/'mutations')
  KH2  HT-05: tooling_intel reads kat_files from the event, derives it from the step events of an older record, and
       prefers deroarch_kats over kats
  KH3  HT-10: S7 syncs the memory mirror (mirrorsync --sync) once, BEFORE tooling_intel measures mirror_drift; the
       step is judged (exit 0 or 5 pass, 3 fails)
  KH4  HT-11: round_problems judges a done round's pipeline_full by its run record (a failure before S7, a run that
       never reached install, a project FAIL without a project-only PASS, a pipeline_project that is not a project-only
       PASS, a missing record: each an error; the D-GT-83 pair passes; a round before FULL_RUN_RULE_FROM is not
       re-judged); the committed registry is clean under the rule
  KH5  HT-13: kit/roundtracks.round_info is the one current-round lookup (sub-round ids, a non-string or missing
       'current'); the four other current_round() helpers are adapters over it (each reads the tree it is given and
       keeps its return shape) and none parses harness/round.json itself; mirrorsync's required entries are read
       from sync_mirror.REQUIRED_ENTRIES, not a literal copy
  KH6  HT-14: a memory index over the B193 target (8,875 B) is a §0.9 rule-2 violation

Offline: forged events, registries and temporary trees; no RPC, no live file written. Then each planted mutation (an
exact source replacement that undoes one fix; each anchor occurs exactly once) must fail a KAT.

  python3 -I harness/kat/test_kpi_honesty_r35a.py     # exit 0 all ok and every mutant caught · 1 otherwise
"""
import ast, contextlib, copy, io, json, re, shutil, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
H = ROOT / 'harness'
SRC = {'fbv': H / 'pipeline/fix_build_verify.py', 'ti': H / 'intel/tooling_intel.py', 'rt': H / 'kit/roundtracks.py',
       'gd': H / 'gen_deroarch.py', 'ai': H / 'intel/area_intel.py', 'rr': H / 'pipeline/regen_round.py',
       'gc': H / 'gametheory/gt_coherence.py', 'ms': H / 'kit/mirrorsync.py'}
_CACHE = {}


class NS:
    pass


def load(key, text):
    """the module `key` exec'd from `text` as if it lived at its real path (cached per text)"""
    ck = (key, hash(text))
    if ck in _CACHE:
        return _CACHE[ck]
    f = SRC[key]
    for p in (str(f.parent), str(H)):
        if p not in sys.path:
            sys.path.insert(0, p)
    g = {'__name__': f'r35a_kh_{key}_{abs(hash(text)) % 10 ** 8}', '__file__': str(f)}
    with contextlib.redirect_stdout(io.StringIO()):
        exec(compile(text, str(f), 'exec'), g)
    n = NS()
    n.__dict__.update(g)
    _CACHE[ck] = n
    return n


def kat_kh1(src):
    F = load('fbv', src['fbv'])
    T = load('ti', src['ti'])
    ev = [{'stage': 'project', 'status': 'INFO', 'step': 'harness/kat/test_a.py', 'rc': 0,
           'last': ['a KATs: 2/2 ok · mutations proved 3/4 · mutations coupled 1']},
          {'stage': 'project', 'status': 'INFO', 'step': 'harness/kat/test_b.py', 'rc': 3, 'last': ['FAIL']},
          {'stage': 'project', 'status': 'INFO', 'failed_step': 'harness/kat/test_b.py', 'why': 'exit 3'},
          {'stage': 'project', 'status': 'INFO', 'failed_step': 'harness/kat/test_c.py', 'why': 'HUNG'},
          {'stage': 'project', 'status': 'INFO', 'step': 'harness/kat/test_e.py', 'skipped': 'paused'},
          {'stage': 'project', 'status': 'INFO', 'step': 'harness/kat/verify_deroarch.py --mutations', 'rc': 0}]
    got = F.kat_file_fields(ev, ['test_a.py', 'test_b.py', 'test_c.py', 'test_d.py', 'test_e.py'], T)
    want = {'kat_files': '1/3', 'kat_mutations': '3/4 (coupled 1)', 'kat_files_missing': ['test_d.py']}
    none = F.kat_file_fields(ev, ['test_a.py'], None)
    # the project event carries both populations and a missing KAT file fails the stage
    s7 = next(n for n in ast.parse(src['fbv']).body if isinstance(n, ast.FunctionDef) and n.name == 's7_project')
    body = ast.unparse(s7)
    call = [c for c in ast.walk(s7) if isinstance(c, ast.Call) and getattr(c.func, 'id', '') == 'event'
            and c.args and getattr(c.args[0], 'value', '') == 'project' and isinstance(c.args[1], ast.IfExp)]
    kws = {k.arg for c in call for k in c.keywords}
    shape = (len(call) == 1 and {'kats', 'mutations', 'deroarch_kats', 'deroarch_mutations'} <= kws and None in kws
             and "ok = ok and (not _kf['kat_files_missing'])" in body)
    ok = got == want and none['kat_files'] == 'pending' and shape
    return ok, f'{got} · no tooling {none} · event keys {sorted(k for k in kws if k)} shape {shape}'


def kat_kh2(src):
    T = load('ti', src['ti'])
    end = {'stage': 'project', 'status': 'PASS', 'kats': '35/35', 'deroarch_kats': '36/36', 'mutations': '34/34',
           'deroarch_mutations': '35/35', 'kat_files': '235/236', 'gates': '40/40'}
    k1 = T.project_summary([{'stage': 'project', 'status': 'START', 't': '2026-11-25T00:00:00-08:00'}, end], 'r')
    old = [{'stage': 'project', 'status': 'INFO', 'step': 'harness/kat/test_a.py', 'rc': 0},
           {'stage': 'project', 'status': 'INFO', 'step': 'harness/kat/test_b.py', 'rc': 0},
           {'stage': 'project', 'status': 'INFO', 'step': 'harness/run_gates.py pipeline-x', 'rc': 0},
           {'stage': 'project', 'status': 'PASS', 'kats': '35/35', 'mutations': '34/34', 'gates': '1/1'}]
    k2 = T.project_summary(old, 'r')
    ok = ((k1.get('kats_passed'), k1.get('kats_total'), k1.get('harness_mutations_total'), k1.get('kat_files_passed'),
           k1.get('kat_files_run')) == (36, 36, 35, 235, 236)
          and (k2.get('kats_total'), k2.get('kat_files_passed'), k2.get('kat_files_run')) == (35, 2, 2))
    return ok, {'new': [k1.get(x) for x in ('kats_total', 'kat_files_passed', 'kat_files_run')],
                'old': [k2.get(x) for x in ('kats_total', 'kat_files_passed', 'kat_files_run')]}


def kat_kh3(src):
    F = load('fbv', src['fbv'])
    s7 = next(n for n in ast.parse(src['fbv']).body if isinstance(n, ast.FunctionDef) and n.name == 's7_project')
    seg = ast.get_source_segment(src['fbv'], s7)
    ms = [m.start() for m in re.finditer(re.escape("'harness/kit/mirrorsync.py', '--sync'"), seg)]
    ti = [m.start() for m in re.finditer(re.escape("'harness/intel/tooling_intel.py'"), seg)]
    order = len(ms) == 1 and len(ti) == 1 and ms[0] < ti[0]
    j = (F.judged_step('harness/kit/mirrorsync.py', 0, [], [])[0], F.judged_step('harness/kit/mirrorsync.py', 5, [], [])[0],
         F.judged_step('harness/kit/mirrorsync.py', 3, [], [])[0])
    return order and j == (True, True, False), f'mirrorsync at {ms}, tooling_intel at {ti}; judged 0/5/3 -> {j}'


def stages(*pairs, project=None):
    ev = [{'stage': 'run', 'status': 'BEGIN'}] + [{'stage': s, 'status': v} for s, v in pairs]
    if project:
        ev.append({'stage': 'project', 'status': project})
    return ev


FULL_OK = [('guard', 'PASS'), ('build', 'PASS'), ('minerbench', 'PAUSED'), ('gpubench', 'SKIP'), ('install', 'PASS')]


def kat_kh4(src):
    F = load('fbv', src['fbv'])
    reg = json.loads((ROOT / 'harness/round.json').read_text())
    vs = F.version_suffix_of((ROOT / 'config/version.go').read_text())
    ids = [r['id'] for r in reg['rounds']]
    last = max(i for i, r in enumerate(reg['rounds']) if r.get('status') in F.ROUND_DONE)
    rid = ids[last]
    runs = {'pf': stages(*FULL_OK, project='FAIL'), 'pp': stages(('guard', 'PASS'), project='PASS'),
            'pfpass': stages(*FULL_OK, project='PASS'), 'early': stages(('guard', 'PASS'), ('build', 'FAIL')),
            'noinst': stages(('guard', 'PASS'), ('build', 'PASS'), project='PASS'),
            'ppfull': stages(*FULL_OK, project='PASS'), 'ppfail': stages(('guard', 'PASS'), project='FAIL')}
    real = {r['id']: r for r in reg['rounds']}

    def read(name):
        return copy.deepcopy(runs.get(name)) if name in runs else None

    def errs(pf, pp, which=rid, cur=None, warns=False):
        g = copy.deepcopy(reg)
        g['current'] = cur or 'r999'             # R35 D-50: judged as a closed round unless `cur` names it current
        g['rounds'].append({'id': 'r999', 'status': 'planned'}) if not cur else None
        for r in g['rounds']:
            if r['id'] == which:
                r['pipeline_full'], r['pipeline_project'] = pf, pp
        e, w = F.round_problems(g, vs, lambda v: True, read)
        return [x for x in (w if warns else e) if x.startswith(f'{which}:') and ('D-GT-83' in x or not warns)]
    cases = {'D-GT-83 pair': errs('pf', 'pp'), 'full PASS': errs('pfpass', 'pending'),
             'fail before S7': errs('early', 'pp'), 'no install': errs('noinst', 'pending'),
             'project FAIL alone': errs('pf', 'pending'), 'project-only is a full run': errs('pf', 'ppfull'),
             'project-only FAIL': errs('pf', 'ppfail'), 'missing record': errs('gone', 'pp')}
    want_clean = {'D-GT-83 pair', 'full PASS'}
    shape = all((not v) == (k in want_clean) for k, v in cases.items())
    # R35 D-50: the CURRENT round may await its certifying run (a warning, not an error); a named project-only record that
    # is not a PASS is still an error while current, and the same round once closed is an error again (cases above)
    cur_wait_err, cur_wait_warn = errs('pf', 'pending', cur=rid), errs('pf', 'pending', cur=rid, warns=True)
    cur_bad = errs('pf', 'ppfail', cur=rid)
    shape = shape and not cur_wait_err and bool(cur_wait_warn) and bool(cur_bad)
    before = ids[max(0, ids.index(F.FULL_RUN_RULE_FROM) - 1)] if F.FULL_RUN_RULE_FROM in ids else None
    pre = errs('pf', 'pending', before) if before and real[before].get('status') in F.ROUND_DONE else ['no earlier round']
    e_real, _ = F.round_problems(reg, vs, lambda v: subprocess.run(['git', 'rev-parse', '--verify', '-q', f'{v}^{{commit}}'],
                                 cwd=ROOT, capture_output=True, timeout=60).returncode == 0, F.read_run_record)
    ok = shape and not pre and not e_real
    return ok, f"{ {k: bool(v) for k, v in cases.items()} } pre-rule {before} {pre} · committed registry {e_real[:3]}"


ROUND_JSON = {'current': 'r34i', 'rounds': [{'id': 'r34', 'status': 'measured'},
                                            {'id': 'r34i', 'status': 'in-progress', 'tracks': {'miner': 'paused'}}]}


def kat_kh5(src):
    RT = load('rt', src['rt'])
    infos = [RT.round_info(reg=r) for r in (None, {'current': 5}, {'rounds': []}, ROUND_JSON, {'current': 'x9'})]
    base_ok = ([(i['id'], i['label'], i['n'], i['sub']) for i in infos]
               == [('', '', None, ''), ('', '', None, ''), ('', '', None, ''), ('r34i', 'Round 34i', 34, 'i'), ('x9', 'x9', None, '')]
               and infos[3]['tracks'] == {'miner': 'paused'} and infos[3]['record']['id'] == 'r34i')
    mods = {k: load(k, src[k]) for k in ('gd', 'ai', 'rr', 'gc')}
    with tempfile.TemporaryDirectory(prefix='r35a-kh5-') as d:
        t, e = Path(d) / 'tree', Path(d) / 'empty'
        (t / 'harness/kit').mkdir(parents=True)
        (e / 'harness').mkdir(parents=True)
        (t / 'harness/kit/roundtracks.py').write_text(src['rt'])
        (t / 'harness/round.json').write_text(json.dumps(ROUND_JSON))
        got = {k: m.current_round(t) for k, m in mods.items()}
        empty = {k: m.current_round(e) for k, m in mods.items()}
    want = {'gd': ('r34i', 'Round 34i'), 'ai': ('r34i', {'miner': 'paused'}), 'rr': 'r34i', 'gc': 'r34i'}
    wempty = {'gd': ('', ''), 'ai': (None, {}), 'rr': '', 'gc': None}
    own = []
    for k in ('gd', 'ai', 'rr', 'gc'):
        fn = next(n for n in ast.parse(src[k]).body if isinstance(n, ast.FunctionDef) and n.name == 'current_round')
        code = ast.unparse(ast.Module([s for s in fn.body if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))], []))
        if any(x in code for x in ('round.json', 'json.loads', 'read_text')) or '_round_info(' not in code:
            own.append(k)
    MS = load('ms', src['ms'])
    S = load_sync_mirror()
    lit = re.findall(r'^REQUIRED\s*=\s*\(', src['ms'], re.M)
    req_ok = tuple(MS.REQUIRED) == tuple(S.REQUIRED_ENTRIES) and not lit
    ok = base_ok and got == want and empty == wempty and not own and req_ok
    return ok, f'base {base_ok} got {got} empty {empty} own-parsers {own} required one source {req_ok}'


def load_sync_mirror():
    f = ROOT / 'tools/memory-mirror/sync_mirror.py'
    g = {'__name__': 'r35a_sync_mirror', '__file__': str(f)}
    exec(compile(f.read_text(), str(f), 'exec'), g)
    n = NS()
    n.__dict__.update(g)
    return n


def kat_kh6(src):
    T = load('ti', src['ti'])
    over = T.targets({'memory_index_bytes': 8876})
    at = T.targets({'memory_index_bytes': 8875})
    ok = any('8876 B' in v and 'B193' in v for v in over) and not any('memory index 8875' in v for v in at)
    return ok, f'over {over} at-target {at}'


KATS = [('KH1', kat_kh1), ('KH2', kat_kh2), ('KH3', kat_kh3), ('KH4', kat_kh4), ('KH5', kat_kh5), ('KH6', kat_kh6)]

MUTANTS = [
    ('fbv', "    pr = T.kat_file_steps(events) or (0, 0)\n", "    pr = (T.kat_mutations([])[0], 0)\n",
     'HT-05: kat_files does not count the KAT-file steps'),
    ('fbv', "            'kat_files_missing': sorted(n for n in tree_kats if n not in seen)}\n",
     "            'kat_files_missing': []}\n", 'HT-05: a KAT file the stage never ran goes unnamed'),
    ('fbv', "    ok = ok and not _kf['kat_files_missing']\n", "", 'HT-05: a missing KAT file does not fail the stage'),
    ('fbv', "          mutations=f\"{kat['mut_proved']}/{kat['muts']}\", deroarch_kats=f\"{kat['ok']}/{kat['total']}\",\n",
     "          mutations=f\"{kat['mut_proved']}/{kat['muts']}\",\n", 'HT-05: the DK suite is not named for its population'),
    ('ti', "        if KAT_FILE_STEP_RX.match(st):\n            failed.add(st)\n", "        pass\n",
     'HT-05: a failed or HUNG KAT file counts as passed or not at all'),
    ('ti', "    kf = frac(end.get('deroarch_kats', end.get('kats')))\n", "    kf = frac(end.get('kats'))\n",
     'HT-05: tooling reads the ambiguous field first'),
    ('ti', "    ff = frac(end.get('kat_files')) or kat_file_steps(ev)\n", "    ff = None\n",
     'HT-05: tooling has no KAT-file count'),
    ('fbv', "             [sys.executable, 'harness/kit/mirrorsync.py', '--sync'],\n             [sys.executable, 'harness/intel/tooling_intel.py', '--scrub-control'],",
     "             [sys.executable, 'harness/intel/tooling_intel.py', '--scrub-control'],\n             [sys.executable, 'harness/kit/mirrorsync.py', '--sync'],",
     'HT-10: the mirror is synced after tooling_intel measured it'),
    ('fbv', "          'mirrorsync': ((0, 5), None)}\n", "          }\n", 'HT-10: a drift-5 sync fails the stage'),
    ('fbv', "            if read_run is not None and known(r.get('pipeline_full')) and rid in ruled:\n",
     "            if False:\n", 'HT-11: pipeline_full is accepted by name'),
    ('fbv', "    if 'install' not in st:\n", "    if False:\n", 'HT-11: a run that never reached install certifies'),
    ('fbv', "        elif 'build' in pst or pst.get('project') != 'PASS':\n", "        elif pst.get('project') != 'PASS':\n",
     'HT-11: a full run passes as the project-only record'),
    ('fbv', "    if st.get('project') != 'PASS' and proj != 'PASS':\n", "    if False:\n",
     'HT-11: a project FAIL needs no D-GT-83 project-only PASS'),
    ('fbv', "        if current and not known(r.get('pipeline_project')) and warn is not None:\n",
     "        if not known(r.get('pipeline_project')) and warn is not None:\n",
     'D-50: a closed round without its certifying run is only a warning'),
    ('fbv', "        if current and not known(r.get('pipeline_project')) and warn is not None:\n", "        if False:\n",
     'D-50: the current round cannot await its certifying run (the run is refused at BEGIN)'),
    ('fbv', "        return [f\"{rid}: pipeline_full {r.get('pipeline_full')} has no run record\"]\n",
     "        return []\n", 'HT-11: a missing run record is accepted'),
    ('rt', "            'label': f'Round {m.group(1)}{m.group(2)}' if m else rid, 'record': rec if isinstance(rec, dict) else {},\n",
     "            'label': f'Round {m.group(1)}' if m else rid, 'record': rec if isinstance(rec, dict) else {},\n",
     'HT-13: a sub-round loses its letter'),
    ('rt', "    rid = str(cur) if isinstance(cur, str) else ''\n", "    rid = str(cur or '')\n",
     'HT-13: a malformed current becomes a round id'),
    ('gd', "    info = _round_info(root or ROOT)\n", "    info = _round_info(ROOT)\n", 'HT-13: gen_deroarch ignores the tree it is given'),
    ('ai', "    info = _round_info(root)\n    return (info['id'], info['tracks'])", "    info = _round_info(ROOT)\n    return (info['id'], info['tracks'])",
     'HT-13: area_intel ignores the tree it is given'),
    ('rr', "    info = _round_info(root)\n    return info['id'] if info else ''", "    info = _round_info(ROOT)\n    return info['id'] if info else ''",
     'HT-13: regen_round ignores the tree it is given'),
    ('gc', "    info = _round_info(root)\n    return (info['id'] or None) if info else None",
     "    info = _round_info(ROOT)\n    return (info['id'] or None) if info else None", 'HT-13: gt_coherence ignores the tree it is given'),
    ('ms', "REQUIRED = required_entries(ROOT)\n",
     "REQUIRED = ('dero-game-theory-rft.md', 'dero-lock-supply-objective.md', 'dero-omv-value-to-miners.md', "
     "'dero-audit-integrity-r34.md', 'dero-objective-coherence.md')\n", 'HT-13: the required list is a literal copy again'),
    ('ti', "    if isinstance(k.get('memory_index_bytes'), int) and k['memory_index_bytes'] > INDEX_TARGET_BYTES:\n",
     "    if isinstance(k.get('memory_index_bytes'), int) and k['memory_index_bytes'] > INDEX_MAX_BYTES:\n",
     'HT-14: the index size has no target below the rule-4 maximum'),
]


def kats(src):
    out = []
    for name, fn in KATS:
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                ok, det = fn(src)
        except Exception as e:                       # noqa: BLE001 — a crash is a failure
            ok, det = False, f'{type(e).__name__}: {e}'
        out.append((name, bool(ok), det))
    return out


def main():
    base = {k: p.read_text() for k, p in SRC.items()}
    res = kats(base)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:400]}")
    caught = 0
    for key, a, b, why in MUTANTS:
        if base[key].count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why} (occurs {base[key].count(a)} times)')
            continue
        dead = [n for n, ok, _ in kats(dict(base, **{key: base[key].replace(a, b)})) if not ok]
        caught += bool(dead)
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}" + (f'  [{",".join(dead)}]' if dead else ''))
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r35a KPI honesty KATs: {sum(ok for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
