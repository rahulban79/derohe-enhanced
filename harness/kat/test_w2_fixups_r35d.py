#!/usr/bin/env python3
"""test_w2_fixups_r35d.py — R35 wave-2 fix-ups of the wave-1 verifier leftovers (rft §7 B371 B372 B378 B379 B394,
B373 / B314). Every KAT runs the real module offline (fake shell, fake clock, forged series); the only live child is a
short python co-process this KAT starts and kills.

  K1 liveness_lint L3: an explicit timeout=None (keyword) and a None in the positional timeout slot (Popen.wait(None),
     communicate(x, None)) are hits; a real timeout, **kwargs and a named non-None value are not
  K2 coproc: replies that land at the deadline (0 s left, fake clock) leave the feeder FEEDER_GRACE_S to finish its last
     write: a co-process that answers the first line and drains stdin 0.3 s later is a reply, not a CoProcTimeout
  K3 fix_build_verify.pages_preflight: the dirty page sources come from the shared kit/gitporcelain parser (a rename
     names its source and target, a C-quoted name is decoded), not from a private ln[3:] slice
  K4 restart_cert.FULL_SUITES IS fix_build_verify.FULL_PKGS (read as a literal, no second copy); full_pkgs of a file
     without the assignment is None, and with FULL_SUITES None is_full certifies nothing
  K5 no home path in the tree's intel defaults: consensus_intel.LOG_GLOBS, log_intel.DEFAULT_GLOBS, miner_intel and
     levers_read derod logs and fix_build_verify.LIVE_DATA are under Path.home(), and none of the edited files holds a
     '/Users/' literal
  K6 live_window B314: summary writes 'latency median <ms> ms' from the window's LAST peer_intel read (a read before the
     first sample or more than PEER_READ_AFTER_S after the last is ignored), r30_section's regex reads it back; no read
     in the window is 'pending' (no number); summarise without peer_reads writes no latency line (older callers)

Planted defects (exact source replacements, each anchor once; a mutant is caught when one of its owner KATs fails).
  python3 -I harness/kat/test_w2_fixups_r35d.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, re, sys, threading, uuid
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent.parent
FILES = {'lint': 'harness/pipeline/liveness_lint.py', 'cp': 'harness/kit/coproc.py',
         'fbv': 'harness/pipeline/fix_build_verify.py', 'rc': 'harness/kit/restart_cert.py',
         'ci': 'harness/intel/consensus_intel.py', 'li': 'harness/intel/log_intel.py',
         'mi': 'harness/intel/miner_intel.py', 'lr': 'harness/intel/levers_read.py', 'lw': 'harness/intel/live_window.py'}
HOME_FILES = ('harness/intel/levers_read.py', 'harness/intel/datadir_intel.py', 'harness/intel/consensus_intel.py',
              'harness/intel/miner_intel.py', 'harness/intel/log_intel.py', 'harness/pipeline/fix_build_verify.py',
              'harness/miners/mine_triage.py', 'harness/kat/verify_deroarch.py', 'harness/prep_corpus.py')
SRC = {}


def src(key):
    if key not in SRC:
        SRC[key] = (ROOT / FILES[key]).read_text()
    return SRC[key]


def load(key, text=None):
    path = ROOT / FILES[key]
    sys.path.insert(0, str(path.parent))
    spec = importlib.util.spec_from_file_location(f'w2_{key}_{uuid.uuid4().hex[:6]}', path)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(path)
    exec(compile(text if text is not None else src(key), str(path), 'exec'), m.__dict__)
    return m


def within(fn, limit):
    box = {}

    def run():
        try:
            box['r'] = fn()
        except BaseException as e:                         # noqa: BLE001 — reported
            box['e'] = e
    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(limit)
    return (not t.is_alive()), box.get('r'), box.get('e')


# ---------------------------------------------------------------------------------------------------------- K1 lint
L3_NONE = '''import subprocess
def a():
    subprocess.run(['sleep', '999'], timeout=None)
def b():
    p = subprocess.Popen(['cat'])
    p.wait(None)
def c():
    p = subprocess.Popen(['cat'])
    p.communicate(b'x', None)
def d():
    p = subprocess.Popen(['cat'])
    p.wait(timeout=None)
'''
L3_BOUND = '''import subprocess
T = 5
def a(**kw):
    subprocess.run(['ls'], **kw)
def b():
    subprocess.run(['ls'], timeout=T)
def c():
    p = subprocess.Popen(['cat'])
    p.wait(3)
    p.communicate(b'x', 4)
'''


def k1(lint=None, **_):
    m = lint or load('lint')
    bad = sorted({f for f, r, _ in m.scan_source(L3_NONE) if r == 'L3'})
    ok = m.scan_source(L3_BOUND)
    return bad == ['a', 'b', 'c', 'd'] and ok == [], (bad, ok)


# -------------------------------------------------------------------------------------------------------- K2 coproc
EARLY_THEN_DRAIN = "import sys, time\nsys.stdin.readline()\nprint('r', flush=True)\ntime.sleep(0.3)\nsys.stdin.read()\n"


def k2(cp=None, tmp=None, **_):
    m = cp or load('cp')
    p = Path(tmp) / 'drain.py'
    p.write_text(EARLY_THEN_DRAIN)
    calls = [0]

    def mono():                                            # end = 0 + 60; the reply loop sees 0; the join sees 60 (0 s left)
        calls[0] += 1
        return 0.0 if calls[0] <= 2 else 60.0
    m.time = SimpleNamespace(monotonic=mono)
    c = m.CoProc([sys.executable, '-I', str(p)])
    try:
        done, r, e = within(lambda: c.roundtrip(['x' * 65536] * 64, 1, timeout=60), 30)
    finally:
        c.kill()
    return done and e is None and r == ['r'] and m.FEEDER_GRACE_S >= 1.0, (done, r, repr(e)[:120])


# ----------------------------------------------------------------------------------------------- K3 pages_preflight
class Finished(Exception):
    pass


def k3(fbv=None, **_):
    m = fbv or load('fbv')
    seen = {}
    porcelain = 'R  artifacts/old.html -> "artifacts/new\\tname.html"\n M artifacts/dero-rft.md\n'

    def sh(cmd, timeout=1800, cwd=None, env=None):
        if cmd[:2] == ['git', 'status']:
            return 0, porcelain, ''
        return 0, '', ''
    m.sh = sh
    m.REGISTRY_CHECKS = ()
    m.page_problems = lambda checks, dirty: seen.setdefault('dirty', list(dirty)) and []
    m.event = lambda *a, **k: None

    def fin(code):
        raise Finished(code)
    m.finish = fin
    try:
        m.pages_preflight()
    except Finished:
        pass
    want = sorted(['artifacts/new\tname.html', 'artifacts/old.html', 'artifacts/dero-rft.md'])
    return seen.get('dirty') == want, seen.get('dirty')


# ------------------------------------------------------------------------------------------------- K4 restart_cert
def k4(rc=None, fbv=None, tmp=None, **_):
    R = rc or load('rc')
    F = fbv or load('fbv')
    t = Path(tmp) / 'nofull.py'
    t.write_text('X = 1\n')
    one = Path(tmp) / 'one.py'
    one.write_text("FULL_PKGS = ('./a/',)\n")
    evs = [{'stage': 'run', 'status': 'BEGIN', 'head': 'a' * 40, 'dirty': False, 'dirty_scope': R.DIRTY_SCOPE},
           {'stage': 'test', 'status': 'PASS'}] + \
          [{'stage': s, 'status': 'PASS'} for s in R.FULL_STAGES + R.SKIP_OK_STAGES if s != 'test'] + \
          [{'stage': 'done', 'status': 'END', 'ok': True}]
    full_now = R.is_full(evs)[0]
    same = tuple(R.FULL_SUITES or ()) == tuple(F.FULL_PKGS)
    R.FULL_SUITES = None
    none_ok = R.is_full(evs)[0]
    got = (same and tuple(R.full_pkgs()) == tuple(F.FULL_PKGS), R.full_pkgs(t), R.full_pkgs(one), full_now, none_ok)
    return got == (True, None, ('./a/',), True, False), got


# --------------------------------------------------------------------------------------------------- K5 home paths
def k5(**kw):
    home = str(Path.home())
    ci, li, mi, lr = (kw.get(k) or load(k) for k in ('ci', 'li', 'mi', 'lr'))
    F = kw.get('fbv') or load('fbv')
    lits = [f for f in HOME_FILES if '/Users/' in (ROOT / f).read_text()]
    got = (ci.LOG_GLOBS[0].startswith(home), li.DEFAULT_GLOBS[0].startswith(home), str(mi.DEFAULT_DEROD_LOG).startswith(home),
           str(lr.DEROD_LOG).startswith(home), str(F.LIVE_DATA).startswith(home), lits)
    return got == (True, True, True, True, True, []), got


# -------------------------------------------------------------------------------------------------- K6 live_window
R30_RX = re.compile(r'latency median ([\d.]+) ms')        # artifacts/src/r30_section.py parse_live_window


def rows_fixture(t0):
    rows = []
    for i in range(3):
        rows.append({'t': f'w{i}', 'epoch': t0 + 600 * i,
                     'cs': {'version': 'v', 'uptime_seconds': 1000 + 600 * i, 'counters': {}, 'reorg': {}},
                     'sync': {'status': 'OK', 'height': 100 + i, 'topoheight': 100 + i, 'lag_blocks': 0,
                              'tip_age_seconds': 5, 'peers_outgoing': 6, 'peers_incoming': 20},
                     'info': {}})
    return rows


def iso(e):
    import datetime
    return datetime.datetime.fromtimestamp(e, datetime.timezone.utc).isoformat()


def k6(lw=None, **_):
    m = lw or load('lw')
    t0 = 1_800_000_000.0
    rows = rows_fixture(t0)                                # samples t0 .. t0 + 1200
    reads = [{'captured': iso(t0 - 60), 'latency_median_ms': 999.0, 'peers': 9},        # before the window
             {'captured': iso(t0 + 300), 'latency_median_ms': 150.5, 'peers': 30},
             {'captured': iso(t0 + 1500), 'latency_median_ms': 174.1, 'peers': 31},      # 300 s after the last: in
             {'captured': iso(t0 + 1200 + m.PEER_READ_AFTER_S + 60), 'latency_median_ms': 888.0, 'peers': 7}]
    L = m.summarise(rows, [], None, reads) or []
    lat = [x for x in L if 'latency median' in x]
    v = [float(R30_RX.search(x).group(1)) for x in lat if R30_RX.search(x)]
    none = m.summarise(rows, [], None, reads[:1] + reads[3:]) or []
    pend = [x for x in none if 'latency median' in x]
    old = m.summarise(rows, [], None) or []
    got = (v, len(pend) == 1 and 'pending' in pend[0] and not R30_RX.search(pend[0]),
           [x for x in old if 'latency median' in x])
    return got == ([174.1], True, []), got


KATS = [('K1', k1), ('K2', k2), ('K3', k3), ('K4', k4), ('K5', k5), ('K6', k6)]

MUTANTS = [
    ('lint', "            return not _is_none(k.value)\n", "            return True\n", ('K1',), 'timeout=None counts as bounded'),
    ('lint', " and not _is_none(c.args[npos - 1])\n", "\n", ('K1',), 'a positional None counts as bounded'),
    ('cp', "        w.join(max(FEEDER_GRACE_S, end - time.monotonic()))", "        w.join(max(0.0, end - time.monotonic()))",
     ('K2',), 'feeder join with 0 s left (no grace)'),
    ('fbv', "    dirty = sorted(set(porcelain_paths(st[1] or '')))",
     "    dirty = sorted({ln[3:].strip() for ln in (st[1] or '').splitlines() if ln.strip()})",
     ('K3',), 'pages_preflight parses porcelain on its own'),
    ('rc', "FULL_SUITES = full_pkgs()\n", "FULL_SUITES = ('./p2p/', './blockchain/', './rpc/')\n", ('K4',),
     'restart_cert keeps a second copy of the suite list'),
    ('rc', "    if not FULL_SUITES:                                 # R35 w2", "    if False:                                 # R35 w2",
     ('K4',), 'an unreadable FULL_PKGS certifies'),
    ('ci', "LOG_GLOBS = [str(Path.home() / 'dero-data/logs/derod*.log')]", "LOG_GLOBS = ['/Users/x/dero-data/logs/derod*.log']",
     ('K5',), 'consensus_intel LOG_GLOBS hard-codes a home path'),
    ('fbv', "LIVE_DATA = Path.home() / 'dero-data/mainnet'", "LIVE_DATA = Path('/Users/x/dero-data/mainnet')", ('K5',),
     'fix_build_verify LIVE_DATA hard-codes a home path'),
    ('lw', "    t, r = max(inside, key=lambda x: x[0])\n", "    t, r = min(inside, key=lambda x: x[0])\n", ('K6',),
     "the window's first peer read, not its last"),
    ('lw', "if t is not None and lo <= t <= hi]", "if t is not None]", ('K6',), 'a peer read outside the window counts'),
    ('lw', "        L.append(latency_line(rows, peer_reads))", "        pass", ('K6',), 'summary writes no latency line'),
]


def run_kats(mods, tmp, only=None):
    out = {}
    for k, fn in KATS:
        if only and k not in only:
            continue
        try:
            ok, det = fn(tmp=tmp, **mods)
        except Exception as e:                             # noqa: BLE001 — a crash is a failure of that KAT
            ok, det = False, f'raised {type(e).__name__}: {e}'
        out[k] = (bool(ok), det)
    return out


def fresh_mods(over=None):
    mods = {}
    for key in ('lint', 'cp', 'fbv', 'rc', 'ci', 'li', 'mi', 'lr', 'lw'):
        mods[key] = load(key, (over or {}).get(key))
    return mods


def main():
    import tempfile
    with tempfile.TemporaryDirectory(prefix='w2r35d-') as tmp:
        res = run_kats(fresh_mods(), tmp)
        for k, (ok, det) in res.items():
            print(f"{'ok  ' if ok else 'FAIL'} {k} {str(det)[:220]}")
        caught = 0
        for key, a, b, owners, why in MUTANTS:
            n = src(key).count(a)
            if n != 1:
                print(f'  ANCHOR {why}: found {n} times (must be 1)')
                continue
            try:
                mods = fresh_mods({key: src(key).replace(a, b)})
                r = run_kats(mods, tmp, owners)
                dead = not all(ok for ok, _ in r.values())
            except Exception as e:                         # noqa: BLE001 — a mutant that does not load is not caught
                print(f'  INVALID  {why}: {type(e).__name__}: {e}')
                continue
            caught += dead
            print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for ok, _ in res.values()) and caught == len(MUTANTS)
    print(f'r35d wave-2 fix-ups KATs: {sum(ok for ok, _ in res.values())}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
