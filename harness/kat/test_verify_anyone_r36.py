#!/usr/bin/env python3
"""test_verify_anyone_r36.py — KAT: the R36 GT-B148 verify-anyone kit (tools/verify-anyone/) builds a clean standalone
bundle that verifies public records with nothing from the repository on its path.

  V1  bundle into a new directory: exit 0, scan clean, MANIFEST.json lists every file, the parser extract holds
      parse_block and varint_len only
  V2  the bundle, run from its own directory, re-derives the committed sim pool state
      (harness/runtime/gt_pool_v4_sim_preflight_20261120.json audit_input): exit 0
  V3  a tampered state (the stored burned counter + 1, or one pot + 1) is refused: exit 3
  V4  audit-record on the committed gt_audit_verify_mainnet.json passes; a record with an off-vocabulary verdict fails
  V5  scan finds a home path, a home-relative path, a wallet address, a 64-hex id and a LAN IP, and allows loopback and
      the documentation ranges
  V6  the external publish scrub (when present on this machine) rewrites nothing in the bundle and reports no residual
Planted defects: every IP allowed, the home-form rewrite dropped, the 64-hex scan dropped, pool-state passing any exit,
the parser extract without parse_block.
  python3 -I harness/kat/test_verify_anyone_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import copy, importlib.util, json, os, re, shutil, subprocess, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'tools/verify-anyone/verify_anyone.py'
STATE = ROOT / 'harness/runtime/gt_pool_v4_sim_preflight_20261120.json'
AUDIT = ROOT / 'harness/runtime/gt_audit_verify_mainnet.json'
SCRUB = Path(os.environ.get('DERO_PUBSCRUB') or Path.home() / 'a private export toolpubscrub.py')
TMP = Path(tempfile.mkdtemp(prefix='kat_va_'))


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'kva_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def kit_run(kit, args, src=None):
    """run the bundle's launcher from a fresh copy of the bundle (the repository is not on its path); src replaces the
    bundle's verify_anyone.py (a mutant)."""
    d = TMP / f'run_{uuid.uuid4().hex[:6]}'
    shutil.copytree(kit, d)
    if src is not None:
        (d / 'verify_anyone.py').write_text(src)
    r = subprocess.run(['nice', '-n', '15', sys.executable, '-I', str(d / 'verify_anyone.py')] + args, cwd=TMP,
                       capture_output=True, text=True, timeout=600)
    return r.returncode, r.stdout + r.stderr


def kats(m, src=None):
    res = []
    kit = TMP / f'kit_{uuid.uuid4().hex[:6]}'
    import contextlib, io
    with contextlib.redirect_stdout(io.StringIO()):
        rc = m.bundle(str(kit))
    man = json.loads((kit / 'MANIFEST.json').read_text()) if (kit / 'MANIFEST.json').exists() else {}
    ext = (kit / 'playbooks/gt_pool_cycle.py').read_text() if (kit / 'playbooks/gt_pool_cycle.py').exists() else ''
    fns = re.findall(r'^def (\w+)', ext, re.M)
    res.append(('V1 bundle clean', rc == 0 and len(man.get('files', {})) == len(m.MANIFEST) + 1 and sorted(fns) == ['parse_block', 'varint_len'],
                (rc, len(man.get('files', {})), fns)))
    if rc != 0 and not (kit / 'verify_anyone.py').exists():
        return res + [('V2..V6 no bundle', False, rc)]
    st = json.loads(STATE.read_text())['audit_input']
    good = TMP / 'good.json'
    good.write_text(json.dumps(st))
    rc2, out2 = kit_run(kit, ['pool-state', str(good)], src)
    res.append(('V2 bundle re-derives the sim state', rc2 == 0 and 'PASS' in out2, (rc2, out2[-200:])))
    bad_rc = []
    for key in ('burned', next(k for k in st['storage'] if re.fullmatch(r'P\d+', k))):
        b = copy.deepcopy(st)
        v = b['storage'][key]
        b['storage'][key] = str(int(v) + 1) if isinstance(v, str) else v + 1
        f = TMP / f'bad_{key}.json'
        f.write_text(json.dumps(b))
        bad_rc.append(kit_run(kit, ['pool-state', str(f)], src)[0])
    res.append(('V3 tampered state refused', bad_rc == [3, 3], bad_rc))
    rc4, _ = kit_run(kit, ['audit-record', str(AUDIT)], src)
    rec = json.loads(AUDIT.read_text())
    forged = copy.deepcopy(rec)
    rows = forged.get('rounds') or []
    if rows:
        rows[0]['verdict'] = 'MAYBE'
    ff = TMP / 'forged_audit.json'
    ff.write_text(json.dumps(forged))
    rc5, _ = kit_run(kit, ['audit-record', str(ff)], src)
    res.append(('V4 audit-record', rc4 == 0 and rc5 == 3 and bool(rows), (rc4, rc5, len(rows))))
    probe = TMP / f'probe_{uuid.uuid4().hex[:6]}'
    probe.mkdir()
    planted = {'a.txt': '/Users/someone/x', 'b.txt': 'see ~/secret-dir/file', 'c.txt': 'dero1qy' + 'q' * 58,
               'd.txt': 'ab' * 32, 'e.txt': 'node 192.168.1.9 up'}
    for n, t in planted.items():
        (probe / n).write_text(t)
    hits = {f for f, _, _ in m.scan(probe)}
    okd = TMP / f'okscan_{uuid.uuid4().hex[:6]}'
    okd.mkdir()
    (okd / 'x.txt').write_text('rpc 127.0.0.1:10102 and the vector 192.0.2.7, 198.51.100.2 and 203.0.113.9')
    res.append(('V5 scan', hits == set(planted) and not m.scan(okd), (sorted(hits), m.scan(okd))))
    if SCRUB.is_file():
        o = TMP / f'scrub_{uuid.uuid4().hex[:6]}'
        o.mkdir()
        files = [str(p) for p in kit.rglob('*') if p.is_file() and p.suffix in ('.py', '.md', '.json')]
        r = subprocess.run([sys.executable, '-I', '-B', str(SCRUB), str(o)] + files, capture_output=True, text=True, timeout=600)
        changed = [Path(f).name for f in files if (o / Path(f).name).read_bytes() != Path(f).read_bytes()]
        residual = [ln for ln in r.stdout.splitlines() if 'residual {}' not in ln or 'ips []' not in ln]
        res.append(('V6 publish scrub unchanged', r.returncode == 0 and not changed and not residual, (r.returncode, changed, residual[:3])))
    else:
        res.append(('V6 publish scrub not on this machine (skipped)', True, None))
    return res


MUTANTS = [
    ("IP_OK = [ipaddress.ip_network(n) for n in ('127.0.0.0/8',", "IP_OK = [ipaddress.ip_network(n) for n in ('0.0.0.0/0', '127.0.0.0/8',",
     'every IP allowed'),
    ("        t, n = HOME_FORM.subn('<home>/', (root / rel).read_text(encoding='utf-8'))\n",
     "        t, n = (root / rel).read_text(encoding='utf-8'), 0\n", 'the home-form rewrite dropped'),
    ("        ('a 64-hex id', re.compile(r'(?<![0-9a-fA-F])[0-9a-f]{64}(?![0-9a-fA-F])')),\n", "", 'the 64-hex scan dropped'),
    ("        return 0 if rc == 0 else (2 if rc == 2 else 3)\n", "        return 0\n", 'pool-state passes any exit'),
    ("SHIM = ('playbooks/gt_pool_cycle.py', ['varint_len', 'parse_block'])", "SHIM = ('playbooks/gt_pool_cycle.py', ['varint_len'])",
     'the parser extract without parse_block'),
]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:300]}")
    src = SRC.read_text()
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        ms = src.replace(a, b)
        try:
            dead = not all(ok for _, ok, _ in kats(load(ms), ms))
        except Exception as e:                                       # noqa: BLE001 — a crash is a caught mutant
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 verify-anyone KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
