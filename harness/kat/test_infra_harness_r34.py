#!/usr/bin/env python3
"""test_infra_harness_r34.py — r34 infra-harness KATs (W34-9: INF-H1 H2 H4 H6 H8 H12 H13 H16).

  IH1 stallwatch refuses a directory as --work (exit 2, lesson 38) and accepts a file
  IH2 iotrace.order_violations names a step that reads a file a LATER step writes (the lesson-40 order: page render
      before gt_pipeline) and passes the fixed order
  IH3 iotrace.trace sees a write made by a subprocess (tree stat diff) and a read made in-process
  IH4 recordfence (INF-H4): write_record() puts a record in the outbox, never the tree; ingest copies what the tree lacks
      (idempotent), refuses a path outside harness/runtime/ or climbing out; the fence names a new live record and
      ignores a record a pipeline step writes
  IH5 RSS bound (INF-H13): hangkit.run_bounded stops the whole group past rss_mb (OverMemory, why RSS) and records
      the peak; group_rss_mb sums one group only; stallwatch --rss-mb turns an over-bound job into OVERMEM + relaunch
  IH6 regen_round (INF-H4/H12): --apply runs the outbox ingest and the mirror sync BEFORE prep_corpus, a mirror
      exit 5 does not stop it, and the 'memory mirror' gate runs before coherence
  IH7 mirrorsync (INF-H12): drift is exit 5 with one action per file (a refused private identifier says: scrub the
      source); no memory dir = SKIP exit 0
  IH8 --keep-going (INF-H6): s7_failed books the failure and returns under keep-going, finish(10) otherwise; the S7
      verdict counts booked failures; the flag without --project-only is refused (exit 2)
  IH9 the project-only close (INF-H16): tree_dirt passes generated outputs and names a dirty source (a .py under
      harness/runtime/, artifacts/src/, the rft); the project-only path runs s8_regen_close after s7_project
  IH10 wiring (INF-H1/H4): pages_preflight runs coherence_audit (REGISTRY_CHECKS); fence_begin at BEGIN; fence_check
      after every S3k KAT and every S7 step; a planted live write is reported once
Mutations run the KATs against a temporary copy of harness/kit + harness/pipeline with one fix undone.

  python3 -I harness/kat/test_infra_harness_r34.py      # exit 0 · 3 a KAT failed · 4 a mutation missed
"""
import ast, importlib.util, json, os, shutil, subprocess, sys, tempfile, time, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent


def kit(root, name, sub='kit'):
    spec = importlib.util.spec_from_file_location(f'ih_{name}_{uuid.uuid4().hex[:6]}', Path(root) / f'harness/{sub}/{name}.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def fbv_funcs(root, names, ns):
    """the named top-level defs (and assignments) of the tree's fix_build_verify.py, exec'd in `ns` (no module import:
    the pipeline module reads the round registry and the box at import)."""
    tree = ast.parse((Path(root) / 'harness/pipeline/fix_build_verify.py').read_text(encoding='utf-8'))
    body = [n for n in tree.body if (isinstance(n, ast.FunctionDef) and n.name in names)
            or (isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id in names for t in n.targets))]
    exec(compile(ast.Module(body=body, type_ignores=[]), 'fbv', 'exec'), ns)   # noqa: S102 — this repo's own code
    return ns


def fbv_src(root, fn):
    tree = ast.parse((Path(root) / 'harness/pipeline/fix_build_verify.py').read_text(encoding='utf-8'))
    return ast.unparse(next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == fn))


def ih1(root):
    with tempfile.TemporaryDirectory() as d:
        f = Path(d) / 'events.jsonl'
        f.write_text('')
        base = [sys.executable, '-I', str(Path(root) / 'harness/kit/stallwatch.py'), '--match', 'no-such-job-ih1-xyz',
                '--cmd-file', os.devnull, '--log', str(Path(d) / 'log')]
        try:                    # the fixed tool refuses at once; a mutant that accepts the directory starts watching
            rd = subprocess.run(base + ['--work', d], capture_output=True, text=True, timeout=10)
        except subprocess.TimeoutExpired:
            return False, 'accepted the directory (still watching after 10 s)'
        sw = kit(root, 'stallwatch')
        a = sw.parse(['--match', 'no-such-job-ih1-xyz', '--cmd-file', os.devnull, '--work', str(f), '--log', str(Path(d) / 'log')])
    return rd.returncode == 2 and 'not directories' in rd.stderr and a.work == [str(f)], (rd.returncode, rd.stderr[-120:])


def ih2(root):
    io = kit(root, 'iotrace')
    gen = {'step': 'gen_gametheory', 'reads': ['harness/runtime/gt_sizing_last.json'], 'writes': ['artifacts/p.html']}
    gtp = {'step': 'gt_pipeline', 'reads': [], 'writes': ['harness/runtime/gt_sizing_last.json']}
    kat = {'step': 'test_gt_page', 'reads': ['artifacts/p.html', 'harness/runtime/gt_sizing_last.json'], 'writes': []}
    bad = io.order_violations([gen, gtp, kat])
    good = io.order_violations([gtp, gen, kat])
    return bad == [('gen_gametheory', 'harness/runtime/gt_sizing_last.json', 'gt_pipeline')] and good == [], (bad, good)


def ih3(root):
    io = kit(root, 'iotrace')
    with tempfile.TemporaryDirectory(dir=Path(root) / 'harness') as d:
        rd = Path(d) / 'in.txt'
        rd.write_text('x')
        step = Path(d) / 'step.py'
        step.write_text(f'import subprocess, sys\nopen({str(rd)!r}).read()\n'
                        f'subprocess.run([sys.executable, "-c", "open({str(Path(d) / "out.txt")!r}, \'w\').write(\'y\')"])\n')
        argv0 = list(sys.argv)
        try:
            t = io.trace([str(step)])
        finally:
            sys.argv = argv0
        r = os.path.relpath(rd, root)
        w = os.path.relpath(Path(d) / 'out.txt', root)
    return r in t['reads'] and w in t['writes_by_subprocess'] and w in t['writes'], (t['reads'][:3], t['writes_by_subprocess'][:3])


def ih4(root):
    rf = kit(root, 'recordfence')
    bad = []
    with tempfile.TemporaryDirectory() as d:
        box, tree = Path(d) / 'outbox', Path(d) / 'tree'
        (tree / 'harness/runtime').mkdir(parents=True)
        w = rf.write_record('harness/runtime/gt_pool_mainnet_20990101T000000.json', '{"e": 1}', box=box)
        if not w.is_file() or str(tree) in str(w) or (tree / 'harness/runtime/gt_pool_mainnet_20990101T000000.json').exists():
            bad.append(f'write_record wrote {w}, not only the outbox')
        for evil in ('harness/kit/hangkit.py', 'harness/runtime/../kit/x.py', '../x.json', '/etc/x'):
            try:
                rf.write_record(evil, 'x', box=box)
                bad.append(f'write_record accepted {evil}')
            except ValueError:
                pass
        (box / 'harness/kit').mkdir(parents=True)
        (box / 'harness/kit/evil.py').write_text('x')               # planted: a record aimed at a source file
        (tree / 'harness/runtime/gt_plan_mainnet.json').write_text('old')
        rf.write_record('harness/runtime/gt_plan_mainnet.json', 'new', box=box)
        pend = dict(rf.pending(tree, box))
        if pend.get('harness/runtime/gt_pool_mainnet_20990101T000000.json') != 'absent' or \
                pend.get('harness/runtime/gt_plan_mainnet.json') != 'differs' or \
                not str(pend.get('harness/kit/evil.py', '')).startswith('refused'):
            bad.append(f'pending {pend}')
        before = rf.snapshot(tree)
        done, refused = rf.ingest(tree, box)
        if sorted(done) != ['harness/runtime/gt_plan_mainnet.json', 'harness/runtime/gt_pool_mainnet_20990101T000000.json'] \
                or refused != ['harness/kit/evil.py'] or (tree / 'harness/kit/evil.py').exists():
            bad.append(f'ingest {done} {refused}')
        if (tree / 'harness/runtime/gt_plan_mainnet.json').read_text() != 'new':
            bad.append('ingest did not take the outbox bytes')
        if rf.ingest(tree, box)[0]:
            bad.append('a second ingest copied again (not idempotent)')
        if not (box / 'harness/runtime/gt_plan_mainnet.json').exists():
            bad.append('ingest emptied the outbox (a clone and the main tree each take what they lack)')
        ext = rf.external_writes(before, rf.snapshot(tree))
        (tree / 'harness/runtime/gt_sizing_last.json').write_text('x')   # a pipeline step's own record: not fenced
        ext2 = rf.external_writes(rf.snapshot(tree), rf.snapshot(tree))
        if sorted(ext) != ['harness/runtime/gt_plan_mainnet.json', 'harness/runtime/gt_pool_mainnet_20990101T000000.json'] or ext2:
            bad.append(f'fence {ext} {ext2}')
        if any('gt_sizing_last' in p or 'gt_mainnet_cycle.json' in p for p in rf.LIVE_RECORDS):
            bad.append('LIVE_RECORDS lists a record a pipeline step writes')
    return not bad, '; '.join(bad) or 'outbox, ingest, refusals, fence'


def ih5(root):
    hk, sw = kit(root, 'hangkit'), kit(root, 'stallwatch')
    bad = []
    t0 = time.monotonic()
    try:
        hk.run_bounded([sys.executable, '-c', 'import time; time.sleep(30)'], 60, rss_mb=100, poll=0.2, rss=lambda pg: 5000.0)
        bad.append('no OverMemory past the bound')
    except hk.Hung as e:
        if getattr(e, 'why', None) != 'RSS' or '5000 MB > 100 MB' not in e.diagnosis:
            bad.append(f'why {getattr(e, "why", None)} diag {e.diagnosis}')
    if time.monotonic() - t0 > 20:
        bad.append(f'the bound took {time.monotonic() - t0:.1f} s')
    rc, out, _ = hk.run_bounded([sys.executable, '-c', 'import time; time.sleep(0.6); print("ok")'], 30, rss_mb=0, poll=0.2,
                                rss=lambda pg: 5000.0)
    if rc != 0 or out.strip() != 'ok' or hk.LAST.get('peak_rss_mb') != 5000.0:
        bad.append(f'unbounded run rc {rc} out {out!r} peak {hk.LAST}')
    ps = '  100  1000\n  100  2048\n  200 99999\n'
    if hk.group_rss_mb(100, ps) != 3.0 or hk.group_rss_mb(300, ps) != 0.0:
        bad.append(f'group_rss_mb {hk.group_rss_mb(100, ps)} {hk.group_rss_mb(300, ps)}')
    # r34 GT-B56: the job's process TREE (11 and its child 12, grandchild 14), never its group mates (13 shares 11's
    # group in the old format; 15 is an unrelated process whose parent is 1)
    tree = '  11  1  1024\n  12  11  1024\n  14  12  2048\n  13  1  99999\n  15  1  4096\n'
    if sw.tree_rss_mb([11], tree) != 4.0 or sw.tree_rss_mb([99], tree) != 0.0 or sw.tree_rss_mb([12], tree) != 3.0:
        bad.append(f'stallwatch tree_rss_mb {sw.tree_rss_mb([11], tree)}')

    class A:
        log_lines, launched, stopped = [], [], []

        def pids(self):
            return [11]

        def rss(self, pids):
            return 9000.0

        def log(self, m):
            self.log_lines.append(m)

        def diagnose(self, pids):
            pass

        def stop(self, pids):
            self.stopped.append(pids)

        def launch(self):
            self.launched.append(1)
    a = sw.parse(['--match', 'job-ih5-xyz-abc', '--cmd-file', os.devnull, '--log', os.devnull, '--rss-mb', '4096'])
    act = A()
    w = sw.Watch(a, clock=lambda: 0.0, act=act)
    st = w.step()
    if st != 'OVERMEM' or not act.stopped or not act.launched:
        bad.append(f'stallwatch state {st} stopped {act.stopped} launched {act.launched}')
    a0 = sw.parse(['--match', 'job-ih5-xyz-abc', '--cmd-file', os.devnull, '--log', os.devnull])
    if sw.Watch(a0, clock=lambda: 0.0, act=A()).step() != 'RUNNING':
        bad.append('without --rss-mb a big job is not RUNNING')
    return not bad, '; '.join(bad) or 'RSS bound in run_bounded and stallwatch'


def ih6(root):
    rg = kit(root, 'regen_round', 'pipeline')
    bad = []
    with tempfile.TemporaryDirectory() as d:
        r = Path(d)
        for f in ('harness/kit/recordfence.py', 'harness/kit/mirrorsync.py'):
            (r / f).parent.mkdir(parents=True, exist_ok=True)
            (r / f).write_text('')
        pre = [' '.join(x) for x in rg.pre_steps(r)]
        if pre != ['harness/kit/recordfence.py --ingest', 'harness/kit/mirrorsync.py --sync']:
            bad.append(f'pre_steps {pre}')
        seq = []
        rc, done = rg.apply(r, run=lambda a, c: (seq.append(' '.join(a)), 5 if 'mirrorsync' in a[0] else 0)[1], log=lambda *x: None)
        pi = next((i for i, x in enumerate(seq) if x.startswith('harness/prep_corpus.py')), None)
        if seq[:2] != pre or pi != 2:
            bad.append(f'apply order {seq[:3]}')
        if rc == 3 or len(done) < 5:
            bad.append(f'a mirror exit 5 stopped the regeneration (rc {rc}, {len(done)} steps)')
        if [' '.join(x) for x in rg.steps(r)][0] != 'harness/prep_corpus.py':
            bad.append('steps() no longer starts with prep_corpus (HS7)')
        names = [g[0] for g in rg.gate_plan(r, Path(d) / 'nopubscrub.py', Path(d) / 'out')]
        if 'memory mirror' not in names or names.index('memory mirror') > names.index('coherence'):
            bad.append(f'gates {names}')
        r2 = Path(d) / 'bare'
        r2.mkdir()
        if rg.pre_steps(r2) or 'memory mirror' in [g[0] for g in rg.gate_plan(r2, Path(d) / 'x.py', Path(d) / 'o')]:
            bad.append('a tree without the tools plans them')
    return not bad, '; '.join(bad) or 'pre steps before prep_corpus; mirror gate'


def ih7(root):
    ms = kit(root, 'mirrorsync')
    T = kit(ROOT, 'tooling_intel', 'intel')
    bad = []
    with tempfile.TemporaryDirectory() as d:
        md, tree = Path(d) / 'memory', Path(d) / 'tree'
        md.mkdir()
        (tree / 'memory-mirror').mkdir(parents=True)
        (md / 'a.md').write_text('# a\n')
        rc, lines = ms.check(tree, md, T)
        if rc != 5 or not any(l.startswith('DRIFT a.md') for l in lines) or 'fix:' not in lines[-1]:
            bad.append(f'drift: rc {rc} {lines}')
        sha = T.sha256(b'# a\n')
        (tree / 'memory-mirror/a.md').write_text('# a\n')
        (tree / 'memory-mirror/MANIFEST.sha256').write_text(f'{sha} {sha} a.md\n')
        rc2, lines2 = ms.check(tree, md, T)
        if rc2 != 0 or 'drift 0' not in lines2[-1]:
            bad.append(f'in sync: rc {rc2} {lines2}')
        rc3, lines3 = ms.check(tree, Path(d) / 'none', T)
        if rc3 != 0 or 'SKIP' not in lines3[0]:
            bad.append(f'no memory dir: rc {rc3} {lines3}')
    if 'scrub the SOURCE' not in ms.advice('x.md: refused by the scrub (private identifier left): not mirrored'):
        bad.append('a refused file is not told to scrub its source')
    calls = []
    if ms.sync(ROOT, run=lambda argv: (calls.append(argv), 0)[1]) != 0 or not calls or '--repo' not in calls[0]:
        bad.append(f'sync argv {calls}')
    return not bad, '; '.join(bad) or 'drift actionable, SKIP without memory'


def ih8(root):
    ev, bad = [], []
    ns = {'event': lambda stage, status, **k: ev.append((stage, status, k)),
          'finish': lambda code: (_ for _ in ()).throw(SystemExit(code))}
    F = fbv_funcs(root, ['KEEP_GOING', 'S7_FAILS', 's7_failed'], ns)
    F['KEEP_GOING'][0] = True
    F['s7_failed']('harness/kat/test_x.py', why='exit 3', tail='t' * 900)
    F['s7_failed']('harness/kat/test_y.py', why='HUNG')
    if [f['step'] for f in F['S7_FAILS']] != ['harness/kat/test_x.py', 'harness/kat/test_y.py'] or any(s == 'FAIL' for _, s, _ in ev):
        bad.append(f'keep-going booked {F["S7_FAILS"]} events {ev}')
    F['KEEP_GOING'][0] = False
    try:
        F['s7_failed']('harness/kat/test_z.py', why='exit 3')
        bad.append('without keep-going the run went on')
    except SystemExit as e:
        if e.code != 10:
            bad.append(f'exit {e.code}')
    if 'not S7_FAILS' not in fbv_src(root, 's7_project'):
        bad.append('the S7 verdict ignores booked failures')
    r = subprocess.run([sys.executable, '-I', str(Path(root) / 'harness/pipeline/fix_build_verify.py'), '--keep-going'],
                       capture_output=True, text=True, timeout=60)
    if r.returncode != 2 or 'need --project-only' not in r.stderr:
        bad.append(f'--keep-going alone: rc {r.returncode} {r.stderr[-160:]}')
    return not bad, '; '.join(bad) or 'keep-going books, default fails, flag guarded'


def ih9(root):
    F = fbv_funcs(root, ['PIPELINE_OUTPUT_PREFIXES', 'REGEN_OUTPUT_PREFIXES', 'REGEN_SOURCE_SUFFIXES', 'REGEN_SOURCE_DIRS',
                         'REGEN_SOURCE_DOCS', 'tree_dirt'], {})
    outs = ['harness/runtime/coherence_x.json', 'harness/model/raw/areacards.json', 'artifacts/dero-src-arch.html',
            'harness/loop/runs/pipeline_x.jsonl', 'memory-mirror/a.md', 'harness/stamp.json', '.skills/x/SKILL.md',
            'gametheory/ANNOUNCE_DRAFT.md']                  # R34 GT-B125: written by the regen's gt_announce step
    srcs = ['harness/runtime/evil.py', 'artifacts/src/gen_gametheory.py', 'artifacts/dero-game-theory-rft.md',
            'harness/kit/hangkit.py', 'dvm/dvm.go', 'gametheory/contracts/gt_pool.bas', 'gametheory/contracts/README.md']
    got = F['tree_dirt'](outs + srcs)
    bad = [] if got == sorted(srcs) else [f'tree_dirt {got}']
    main_src = fbv_src(root, 'main')
    i7, i8 = main_src.find('s7_project()'), main_src.find('s8_regen_close()')
    if i8 < 0 or not i7 < i8 or 'no_regen' not in main_src:
        bad.append('the project-only path does not close with s8_regen_close (or has no --no-regen)')
    s8 = fbv_src(root, 's8_regen_close')
    if "'regen_round.py', '--apply'" not in s8.replace('harness/pipeline/', '') or 'tree_dirt(' not in s8 or 'finish(15)' not in s8:
        bad.append('s8_regen_close does not run regen --apply + the tree check')
    return not bad, '; '.join(bad) or 'outputs pass, sources named; close wired'


def ih10(root):
    bad = []
    F = fbv_funcs(root, ['REGISTRY_CHECKS'], {})
    if ['harness/intel/coherence_audit.py'] not in [list(x) for x in F['REGISTRY_CHECKS']] or \
            'REGISTRY_CHECKS' not in fbv_src(root, 'pages_preflight'):
        bad.append('INF-H1: coherence_audit is not in the pages preflight')
    if 'fence_check(' not in fbv_src(root, 's3k_kats') or 'fence_check(' not in fbv_src(root, 's7_project'):
        bad.append('fence_check is not called after each S3k / S7 step')
    if 'fence_begin()' not in fbv_src(root, 'main'):
        bad.append('no fence snapshot at BEGIN')
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / 'harness/runtime').mkdir(parents=True)
        ev = []
        rf = kit(root, 'recordfence')
        ns = {'ROOT': Path(d), 'event': lambda stage, status, **k: ev.append(k), '_recordfence': lambda: rf}
        G = fbv_funcs(root, ['FENCE', 'fence_check'], ns)
        G['FENCE']['snap'] = rf.snapshot(Path(d))
        (Path(d) / 'harness/runtime/gt_pool_mainnet_20990101T000001.json').write_text('{}')
        a, b = G['fence_check']('project', 'step-a'), G['fence_check']('project', 'step-b')
        if a != ['harness/runtime/gt_pool_mainnet_20990101T000001.json'] or b or not ev or ev[0].get('after_step') != 'step-a':
            bad.append(f'fence_check {a} {b} {ev}')
    return not bad, '; '.join(bad) or 'registry audit pre-S1; fence wired'


TOOLS = ('harness/kit/iotrace.py', 'harness/kit/stallwatch.py', 'harness/kit/recordfence.py', 'harness/kit/mirrorsync.py',
         'harness/kit/hangkit.py')   # the tools these KATs reach (coherence_audit)
KATS = [('IH1', ih1), ('IH2', ih2), ('IH3', ih3), ('IH4', ih4), ('IH5', ih5), ('IH6', ih6), ('IH7', ih7), ('IH8', ih8),
        ('IH9', ih9), ('IH10', ih10)]
SW, IO, RF, HK, MS = ('harness/kit/stallwatch.py', 'harness/kit/iotrace.py', 'harness/kit/recordfence.py',
                      'harness/kit/hangkit.py', 'harness/kit/mirrorsync.py')
RG, FBV = 'harness/pipeline/regen_round.py', 'harness/pipeline/fix_build_verify.py'
MUTATIONS = [
    (SW, "    if dirs:\n        p.error(", "    if False:\n        p.error(", ['IH1'], 'lesson 38: a directory as --work is accepted'),
    (IO, "for u in traces[i + 1:]:", "for u in traces[:i]:", ['IH2'], 'lesson 40: the order check looks at EARLIER steps'),
    (IO, "    writes |= sub_writes\n", "", ['IH3'], 'INF-H2: subprocess writes are not counted'),
    (RF, "not r.startswith(INGEST_PREFIX) or", "False or", ['IH4'], 'INF-H4: a record may land on a source file'),
    (RF, "        if why.startswith('refused'):\n            refused.append(rel)\n            continue\n", "",
     ['IH4'], 'INF-H4: ingest copies a refused path'),
    (RF, "        elif _sha(t) != _sha(b / rel, r):", "        elif False:", ['IH4'], 'INF-H4: a changed outbox record is not ingested'),
    (RF, "    return sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))", "    return []",
     ['IH4', 'IH10'], 'INF-H4: the fence sees nothing'),
    (RF, "LIVE_RECORDS = ('harness/runtime/gt_pool_mainnet_*.json', ", "LIVE_RECORDS = (", ['IH4', 'IH10'],
     'INF-H4: the pool record of run 025648 is not fenced'),
    (HK, "            if bound and mb > bound:", "            if False:", ['IH5'], 'INF-H13: the RSS bound is never applied'),
    (HK, "    except OverMemory:\n        raise\n", "", ['IH5'], 'INF-H13: an RSS stop is reported as a hang'),
    (HK, "        if len(f) == 2 and f[0].isdigit() and f[1].isdigit() and int(f[0]) == int(pgid):",
     "        if len(f) == 2 and f[0].isdigit() and f[1].isdigit():", ['IH5'], 'INF-H13: every process of the box counts'),
    (SW, "            if mb > a.rss_mb:", "            if False:", ['IH5'], 'INF-H13: stallwatch ignores --rss-mb'),
    (SW, "            todo += kids.get(p, [])\n", "            todo += [q for q, _, _ in rows if q != p]\n", ['IH5'],
     'GT-B56: stallwatch sums processes outside the job tree (a false OVERMEM)'),
    (SW, "            todo += kids.get(p, [])\n", "            pass\n", ['IH5'], 'GT-B56: stallwatch counts the job but not its children'),
    (RG, "    for s in pre_steps(root) + steps(root):", "    for s in steps(root):", ['IH6'], 'INF-H4: --apply never ingests'),
    (RG, "         MIRRORSYNC: (0, 5)}", "         }", ['IH6'], 'INF-H12: a drifting mirror stops the regeneration'),
    (RG, "        g.append(('memory mirror', [PY, '-I', MIRRORSYNC, '--check'], None, {}))\n", "", ['IH6'],
     'INF-H12: no mirror gate at round close'),
    (MS, "    return (5 if n else 0), lines", "    return 0, lines", ['IH7'], 'INF-H12: drift is report-only again'),
    (MS, "        return 'scrub the SOURCE memory file (a private identifier survives pubscrub; sync_mirror refuses it), then sync'",
     "        return 'sync'", ['IH7'], 'INF-H12: a refused file is told to sync'),
    (FBV, "    if KEEP_GOING[0]:\n        S7_FAILS.append(", "    if False:\n        S7_FAILS.append(", ['IH8'], 'INF-H6: keep-going still stops'),
    (FBV, "    ok = ok and not S7_FAILS ", "    ok = ok ", ['IH8'], 'INF-H6: a booked failure passes the run'),
    (FBV, "    if (a.keep_going or a.no_regen) and not a.project_only:", "    if False:", ['IH8'],
     'INF-H6: a full run accepts --keep-going'),
    (FBV, "                                                   'gametheory/ANNOUNCE_DRAFT.md')", "                                                   )", ['IH9'],
     'GT-B125: the regen-written announce draft fails the close'),
    (FBV, "        if not out or src:", "        if not out:", ['IH9'], 'INF-H16: a source under an output prefix passes'),
    (FBV, "            s8_regen_close()                  # r34 (INF-H16)\n", "            pass\n", ['IH9'],
     'INF-H16: project-only ends without the regen close'),
    (FBV, "REGISTRY_CHECKS = (['harness/intel/coherence_audit.py'],)", "REGISTRY_CHECKS = ()", ['IH10'],
     'INF-H1: the registry audit runs only as the last S7 step'),
    (FBV, "        ext = fence_check('project', ' '.join(st[1:3]))    # r34 (INF-H4)", "        ext = []", ['IH10'],
     'INF-H4: S7 has no fence'),
    (FBV, "    FENCE['snap'] = now_\n", "", ['IH10'], 'INF-H4: one live write is reported at every later step'),
]


def run(root):
    out = []
    for n, f in KATS:
        try:
            ok, det = f(root)
        except (Exception, SystemExit) as e:  # noqa: BLE001 — a mutant's finish() must fail its KAT, not end the run
            ok, det = False, f'{type(e).__name__}: {e}'
        out.append((n, bool(ok), str(det)))
    return out


def main(argv):
    if {'-h', '--help'} & set(argv):
        print(__doc__)
        return 0
    res = run(ROOT)
    for n, ok, det in res:
        print(f"{'ok  ' if ok else 'FAIL'} {n} {det[:200]}")
    if not all(ok for _, ok, _ in res):
        print(f'\nr34 infra-harness KATs: {sum(o for _, o, _ in res)}/{len(KATS)} ok · mutations not run (a KAT failed)')
        return 3
    missed = 0
    for key, find, repl, owners, why in MUTATIONS:
        src = (ROOT / key).read_text()
        if src.count(find) != 1:
            print(f'  ??        {why}: find text occurs {src.count(find)} times')
            missed += 1
            continue
        with tempfile.TemporaryDirectory(prefix='ihmut-') as d:      # outside the tree: a concurrent copy of harness/ never sees it
            for sub in ('harness/kit', 'harness/pipeline'):
                shutil.copytree(ROOT / sub, Path(d) / sub, ignore=shutil.ignore_patterns('__pycache__'))
            (Path(d) / key).write_text(src.replace(find, repl, 1))
            failed = [n for n, ok, _ in run(d) if not ok]
        verdict = 'proved' if set(failed) & set(owners) else ('MISSED' if not failed else 'WRONG-KAT')
        missed += verdict != 'proved'
        print(f'  {verdict:<9} {why}  {failed}')
    print(f'\nr34 infra-harness KATs: {len(KATS)}/{len(KATS)} ok · mutations proved {len(MUTATIONS) - missed}/{len(MUTATIONS)}')
    return 4 if missed else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
