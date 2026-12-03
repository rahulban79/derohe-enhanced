#!/usr/bin/env python3
"""katrace.py (R36 GT-B109, GT-B111, B370) — per-KAT read/write sets (INF-H2) and the two S7 decisions built on them.

The S7 KAT block is the pipeline's wall: 278 KAT files, 6,476 s of the 7,363 s project stage of the R35 certifying
project-only run (pipeline_20261127T015925), run one at a time, and in a full run every one of them already ran in S3k.
Two decisions need each KAT's measured inputs and outputs, which no run had taken (dero-game-theory-rft GT-B109/B111):

  trace      `run` traces every KAT with harness/kit/iotrace.py (an audit hook: the repo files it opens for reading and
             for writing, the repo directories it lists, its non-repo non-system reads, its subprocesses, and a tree diff
             for what subprocesses write) and writes harness/runtime/kat_readsets_<ts>.json. Traces run `--jobs` at a
             time: a tree diff then also holds what a concurrent KAT wrote, so a write can be over-attributed (a pure KAT
             read as impure), never hidden; `--jobs 1` is exact.
  pool       pool_plan(): the KATs S7 may run in a bounded pool (GT-B111) are the TREE-PURE ones: traced rc 0, no write
             in the tree (hook or tree diff), and no read of a file another traced KAT writes (an order dependency stays
             serial). Every other KAT, and every KAT the readsets file does not hold (a new one), runs serially, alone,
             in sorted order after the pool, as before.
  skip       skip_digest(): a KAT may be skipped when its whole input is known and unchanged since a PASS (GT-B109 S3k ->
             S7 in one run; B370 across runs): it is tree-pure, has NO subprocess (their reads are invisible to the hook)
             and no non-repo read; the digest is sha256 over the interpreter version, the KAT file, every repo file it
             read (content) and every repo directory it listed (names). Anything else -> None: never skipped. The
             pipeline keeps a PASS cache (harness/runtime/kat_pass_cache.json: digest -> run, last line) and a skip is
             booked as an INFO event naming the cached run; DERO_S7_ALL=1 (and the round-close certifying run) runs all.

  python3 -I harness/kit/katrace.py run [--jobs 4] [--out harness/runtime/kat_readsets_<ts>.json] [KAT ...]
  python3 -I harness/kit/katrace.py plan [READSETS.json]     # the pool / serial / skippable split it gives
  python3 -I harness/kit/katrace.py target RECORD.jsonl [READSETS.json] [--jobs 4] [--write]
      # B370: the S7 wall target from a record's measured per-step walls (harness/loop/S7_WALL_TARGET.json)
KAT harness/kat/test_katrace_r36a.py.
"""
import datetime, hashlib, json, os, re, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
IOTRACE = 'harness/kit/iotrace.py'
CACHE = 'harness/runtime/kat_pass_cache.json'
CACHE_MAX_AGE_H = 24          # a cached PASS older than this is not reused (time-dependent KATs; GT-B109 risk)
READSETS_GLOB = 'kat_readsets_*.json'


def newest_readsets(root=ROOT):
    """the newest harness/runtime/kat_readsets_<ts>.json, else None."""
    c = sorted((Path(root) / 'harness/runtime').glob(READSETS_GLOB))
    return c[-1] if c else None


def load_readsets(path):
    """{kat name: trace} of a readsets file; raises OSError/ValueError."""
    doc = json.loads(Path(path).read_text())
    return {k: v for k, v in (doc.get('kats') or {}).items() if isinstance(v, dict)}


def tree_writes(t):
    """the repo paths one trace wrote (hook or tree diff). Pure."""
    return set(t.get('writes') or []) | set(t.get('writes_by_subprocess') or []) | set(t.get('read_and_written') or [])


def pure(t):
    """traced, rc 0, wrote nothing in the tree. Pure."""
    return isinstance(t, dict) and t.get('rc') == 0 and t.get('trace_rc', 0) == 0 and not tree_writes(t)


def pool_plan(names, traces, exists=None):
    """(pool, serial) of the KAT names: pool = tree-pure and reads no file another traced KAT writes; serial = the
    rest, in the given order. The writers are serial and run AFTER the pool, so only a PERSISTENT write can change what
    a pooled reader sees compared with the sorted order: a written path that no longer exists (`exists`, default: in
    the tree now) was transient (a temp dir or a planted file the KAT removed) and is no dependency. Pure when
    `exists` is given."""
    exists = exists or (lambda f: (ROOT / f).exists())
    written = {}
    for k, t in traces.items():
        for f in tree_writes(t):
            if exists(f):
                written.setdefault(f, set()).add(k)
    pool, serial = [], []
    for n in names:
        t = traces.get(n)
        dep = t and any(written.get(f, set()) - {n} for f in set(t.get('reads') or []) | set(t.get('dirs_listed') or []))
        dirdep = t and any(any(w == d or w.startswith(d.rstrip('/') + '/') or d == '.' for w in written)
                           for d in t.get('dirs_listed') or [])
        (pool if t is not None and pure(t) and not dep and not dirdep else serial).append(n)
    return pool, serial


def skippable(t):
    """a trace whose whole input is known: pure, no subprocess, no non-repo read. Pure."""
    return pure(t) and not (t.get('subprocesses') or []) and not (t.get('outside_reads') or [])


def _file_hash(p):
    try:
        if p.is_dir():
            return 'dir:' + hashlib.sha256('\n'.join(sorted(os.listdir(p))).encode()).hexdigest()
        return hashlib.sha256(p.read_bytes()).hexdigest()
    except FileNotFoundError:
        return 'absent'
    except OSError as e:
        return f'error:{type(e).__name__}'


def skip_digest(kat_rel, t, root=ROOT):
    """the input digest of one KAT, or None when it may never be skipped. Reads files."""
    if not skippable(t):
        return None
    root = Path(root)
    h = hashlib.sha256()
    h.update(f'py {sys.version}\n'.encode())
    for f in sorted(set(t.get('reads') or []) | {kat_rel}):
        h.update(f'f {f} {_file_hash(root / f)}\n'.encode())
    for d in sorted(set(t.get('dirs_listed') or [])):
        p = root / d
        try:
            names = sorted(os.listdir(p))
        except OSError:
            names = ['<absent>']
        h.update(f'd {d} {hashlib.sha256(chr(10).join(names).encode()).hexdigest()}\n'.encode())
    return h.hexdigest()


def cache_load(root=ROOT):
    try:
        d = json.loads((Path(root) / CACHE).read_text())
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def cache_hit(cache, name, digest, now=None, max_age_h=CACHE_MAX_AGE_H):
    """the cached PASS entry of `name` for exactly `digest` and younger than max_age_h, else None. Pure."""
    if digest is None:
        return None
    e = cache.get(name)
    if not isinstance(e, dict) or e.get('digest') != digest or e.get('rc') != 0:
        return None
    try:
        age = ((now or datetime.datetime.now(datetime.timezone.utc)) -
               datetime.datetime.fromisoformat(e['t'])).total_seconds() / 3600
    except (KeyError, TypeError, ValueError):
        return None
    return e if 0 <= age <= max_age_h else None


def cache_put(cache, name, digest, rc, run, last, now=None):
    """record one KAT PASS (rc 0 and a digest) in `cache`; anything else drops the entry. Returns cache."""
    if digest is None or rc != 0:
        cache.pop(name, None)
        return cache
    cache[name] = {'digest': digest, 'rc': 0, 'run': run, 'last': list(last or [])[-1:],
                   't': (now or datetime.datetime.now(datetime.timezone.utc)).isoformat(timespec='seconds')}
    return cache


def cache_write(cache, root=ROOT):
    p = Path(root) / CACHE
    tmp = p.with_suffix('.json.tmp')
    tmp.write_text(json.dumps(dict(sorted(cache.items())), indent=1) + '\n')
    os.replace(tmp, p)


def lpt_makespan(secs, jobs):
    """the wall of running `secs` (task seconds) on `jobs` workers, longest first (the pipeline's kat_pool order). Pure."""
    import heapq
    w = [0.0] * max(1, int(jobs))
    for x in sorted((float(v) for v in secs), reverse=True):
        heapq.heappush(w, heapq.heappop(w) + x)
    return max(w) if secs else 0.0


def predict_s7(steps, traces, jobs):
    """(predicted wall, parts) of the project stage of one record's measured `steps` [(step, secs)] under the R36 KAT
    block: every non-KAT step and every serial KAT keeps its measured seconds (one after another); the pool KATs run on
    `jobs` workers, longest first. Measured seconds of a serial run, so the pool's own contention is NOT in it: the
    prediction is a floor, the measured run is the verdict. Pure."""
    kat = {Path(s.split()[0]).name: float(n) for s, n in steps if s.startswith('harness/kat/test_')}
    other = sum(float(n) for s, n in steps if not s.startswith('harness/kat/test_'))
    pool, serial = pool_plan(sorted(kat), traces)
    ps = lpt_makespan([kat[k] for k in pool], jobs)
    ss = sum(kat[k] for k in serial)
    return round(other + ss + ps, 1), {'other_s': round(other, 1), 'serial_kats': len(serial), 'serial_s': round(ss, 1),
                                       'pool_kats': len(pool), 'pool_sum_s': round(sum(kat[k] for k in pool), 1),
                                       'pool_wall_s': round(ps, 1), 'jobs': jobs}


TARGET = 'harness/loop/S7_WALL_TARGET.json'
OBJECTIVE_S = 3500            # R35-P15 (parent rft §8.0): project S7 <= 3,500 s with identical verdicts


def wall_target(predicted):
    """R36 B370, the decided rule: the objective stays OBJECTIVE_S while 1.25 x the predicted floor fits under it; else
    the target is re-set to 1.25 x the predicted floor, rounded up to 100 s (the objective is then infeasible on the
    measured walls and says so). Pure."""
    need = -(-1.25 * float(predicted) // 100) * 100
    return int(max(OBJECTIVE_S, need)), need <= OBJECTIVE_S


def step_walls(events):
    """[(step, secs)] of a record's project stage (the events' own secs). Pure."""
    return [(o['step'], float(o['secs'])) for o in events if o.get('stage') == 'project' and o.get('step')
            and o.get('status') == 'INFO' and not o.get('skipped') and isinstance(o.get('secs'), (int, float))]


def target_main(argv):
    rec = Path(argv[1])
    rs = Path(argv[2]) if len(argv) > 2 and not argv[2].startswith('--') else newest_readsets()
    jobs = int(argv[argv.index('--jobs') + 1]) if '--jobs' in argv else 4
    ev = [json.loads(l) for l in (rec if rec.is_absolute() else ROOT / rec).read_text().splitlines() if l.strip().startswith('{')]
    tr = load_readsets(rs if rs.is_absolute() else ROOT / rs)
    steps = step_walls(ev)
    pred, parts = predict_s7(steps, tr, jobs)
    tgt, feasible = wall_target(pred)
    doc = {'_doc': 'R36 B370 (harness/kit/katrace.py target): the S7 wall target, decided from measured per-step walls. '
                   'predicted = the record\'s non-KAT and serial-KAT steps one after another + the tree-pure KATs on '
                   '`jobs` workers longest first (their serial seconds: a floor, the pool\'s own contention is not in it). '
                   'Rule: target = 3,500 s (R35-P15) while 1.25 x predicted fits under it, else 1.25 x predicted rounded up '
                   'to 100 s. A measured project-only run with the pool is the verdict.',
           'record': rec.name, 'readsets': Path(rs).name, 'measured_wall_s': round(sum(n for _, n in steps), 1),
           'predicted_s': pred, 'parts': parts, 'target_s': tgt, 'objective_feasible': feasible}
    text = json.dumps(doc, indent=1) + '\n'
    if '--write' in argv:
        (ROOT / TARGET).write_text(text)
    print(text, end='')
    return 0


def trace_one(kat_rel, outdir, root=ROOT, timeout=3600):
    """(trace dict, secs) of one KAT under iotrace; a crashed or timed-out tracer is a trace with trace_rc != 0."""
    out = Path(outdir) / (Path(kat_rel).name + '.json')
    t0 = time.monotonic()
    try:
        r = subprocess.run([sys.executable, '-I', str(Path(root) / IOTRACE), '--out', str(out), '--', kat_rel],
                           cwd=str(root), capture_output=True, text=True, timeout=timeout)
        trc, tail = r.returncode, (r.stdout + r.stderr).strip().splitlines()[-1:]
    except subprocess.TimeoutExpired:
        trc, tail = 124, ['timeout']
    secs = round(time.monotonic() - t0, 1)
    try:
        t = json.loads(out.read_text())
    except (OSError, ValueError):
        t = {'step': kat_rel, 'rc': None}
    t.update(trace_rc=trc, secs=secs, last=tail)
    return t


def run_main(argv):
    jobs = int(argv[argv.index('--jobs') + 1]) if '--jobs' in argv else 4
    ts = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
    out = Path(argv[argv.index('--out') + 1]) if '--out' in argv else ROOT / f'harness/runtime/kat_readsets_{ts}.json'
    skipv = {argv[i + 1] for i, a in enumerate(argv) if a in ('--jobs', '--out') and i + 1 < len(argv)}
    names = [a for a in argv[1:] if not a.startswith('--') and a not in skipv]
    kats = names or [str(p.relative_to(ROOT)) for p in sorted((ROOT / 'harness/kat').glob('test_*.py'))]
    t0 = time.monotonic()
    res = {}
    # R36: the record is rewritten after every KAT (a long trace pass that is stopped keeps what it measured), and
    # the subprocess command lines fold the home directory
    from concurrent.futures import as_completed
    home = str(Path.home())
    with tempfile.TemporaryDirectory(prefix='katrace-') as d, ThreadPoolExecutor(max_workers=max(1, jobs)) as ex:
        futs = {ex.submit(trace_one, k, d): Path(k).name for k in kats}
        for f in as_completed(futs):
            t = f.result()
            t['subprocesses'] = [re.sub(r'/(?:private/)?(?:tmp|var/folders)/[^\s"]*', '<tmp>', x.replace(home, '~'))
                                 for x in t.get('subprocesses') or []]
            res[futs[f]] = t
            out.write_text(json.dumps({'partial': True, 'jobs': jobs, 'kats': dict(sorted(res.items()))}, indent=1) + '\n')
    res = dict(sorted(res.items()))
    doc = {'_doc': 'R36 GT-B109/GT-B111 (harness/kit/katrace.py run): per-KAT iotrace read/write sets. With jobs > 1 a '
                   'tree-diff write may belong to a concurrent KAT (over-attributed, never hidden).',
           'ts': ts, 'jobs': jobs, 'wall_s': round(time.monotonic() - t0, 1), 'python': sys.version.split()[0],
           'kats': res}
    out.write_text(json.dumps(doc, indent=1) + '\n')
    pool, serial = pool_plan(sorted(res), res)
    print(f'katrace: {len(res)} KATs traced in {doc["wall_s"]} s (jobs {jobs}) -> {out}; pool {len(pool)} serial '
          f'{len(serial)} skippable {sum(1 for t in res.values() if skippable(t))} failed '
          f'{sorted(k for k, t in res.items() if t.get("rc") != 0)}')
    return 0


def plan_main(argv):
    p = Path(argv[1]) if len(argv) > 1 else newest_readsets()
    if p is None:
        print('katrace: no readsets file')
        return 2
    tr = load_readsets(p)
    names = sorted(tr)
    pool, serial = pool_plan(names, tr)
    secs = lambda ns: round(sum(float(tr[n].get('secs') or 0) for n in ns), 1)
    print(json.dumps({'readsets': p.name, 'kats': len(names), 'pool': len(pool), 'pool_secs': secs(pool),
                      'serial': len(serial), 'serial_secs': secs(serial),
                      'skippable': sorted(n for n in names if skippable(tr[n]))[:400],
                      'serial_names': serial}, indent=1))
    return 0


def main(argv):
    if not argv or argv[0] in ('-h', '--help'):
        print(__doc__)
        return 0
    if argv[0] == 'run':
        return run_main(argv)
    if argv[0] == 'plan':
        return plan_main(argv)
    if argv[0] == 'target' and len(argv) > 1:
        return target_main(argv)
    print(f'unknown command {argv[0]}')
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
