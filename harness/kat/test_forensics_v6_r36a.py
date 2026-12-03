#!/usr/bin/env python3
"""R36 B312/B340 KAT: forensics dataset v6 (forensics/r31, harness/forensics/v6.py).
  V1 v6 inherits v5 byte for byte: every manifest.inherited file equals v5's manifest entry and v5's bytes
  V2 the HF3 overlay keeps E1 + E2 == 75 (derived/hf3_overlay.json) and classes.json carries this version's label
  V3 a changed inherited byte is CAUGHT by the replay (manifest check), an untouched copy shows no manifest failure
  V4 every v6 derived file re-derives byte for byte from raw/r36 + the pinned inputs (v6_files, pure)
  V5 two full replays from distinct cwds give the same report SHA-256 and PASS (determinism; base run only)
Planted defects: one per condition (each anchor occurs exactly once in v6.py).
  python3 -I harness/kat/test_forensics_v6_r36a.py [--quick]     exit 0 all pass and all caught · 1 otherwise
"""
import hashlib, importlib.util, json, os, shutil, subprocess, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/forensics/v6.py'
DS = Path(os.environ.get('FX_V6_DS', str(ROOT / 'forensics/r31')))
sys.path.insert(0, str(ROOT / 'harness/forensics'))


def fsha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'kv6_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def kats(m):
    out = []
    man = json.loads((DS / 'manifest.json').read_text())
    base = ROOT / m.BASE
    bm = json.loads((base / 'manifest.json').read_text())['files']
    inh = (man.get('inherited') or {}).get('files') or {}
    bad = [k for k, h in inh.items() if h != bm.get(k) or fsha(DS / k) != h or fsha(base / k) != h]
    out.append(('V1 inherited bytes == v5', len(inh) >= 30 and not bad and set(inh) == set(m.inherit_list(ROOT)), (len(inh), bad[:3])))
    ov = json.loads((DS / 'derived/hf3_overlay.json').read_text())
    c = ov['counts']
    lab = json.loads((DS / 'derived/classes.json').read_text()).get('dataset')
    out.append(('V2 E1 + E2 == 75, own label', ov['invariant_E1_plus_E2_eq_75'] and c['E1'] + c['E2'] == 75 and lab == DS.name, (c, lab)))
    td = Path(tempfile.mkdtemp(prefix='kv6_'))
    try:
        cp = td / DS.name
        shutil.copytree(DS, cp)
        clean = m.replay(cp, None, ROOT)
        target = sorted(k for k in inh if k.startswith('raw/'))[0]
        p = cp / target
        b = bytearray(p.read_bytes())
        b[len(b) // 2] ^= 1
        p.write_bytes(bytes(b))
        hit = m.replay(cp, None, ROOT)
    finally:
        shutil.rmtree(td, ignore_errors=True)
    mf = lambda r: [x for x in r['fail_reasons'] if x.startswith(('manifest:', 'inherited'))]
    out.append(('V3 untouched copy: no manifest failure', not mf(clean), mf(clean)[:3]))
    out.append(('V3 a changed inherited byte is CAUGHT', any(target in x for x in mf(hit)) and hit['result'] == 'FAIL', mf(hit)[:3]))
    files = m.v6_files(DS, ROOT)
    neq = [k for k, v in files.items() if hashlib.sha256(v).hexdigest() != man['files'].get(k)]
    out.append(('V4 v6 files re-derive byte for byte', set(files) == set(m.NEW) and not neq, neq))
    # r36: presence.json is re-read at the round head (v5's B216 rule), never inherited; the manifest names that head
    # the loaded (possibly planted) code: cmd_build calls v5.presence_at_head, cmd_manifest v5.presence_head_label
    names = lambda f: set(f.__code__.co_names)
    ph = str(man.get('presence_head') or '')
    out.append(('V7 presence re-read at the head, not inherited', 'derived/presence.json' not in m.inherit_list(ROOT)
                and 'presence_at_head' in names(m.cmd_build) and 'presence_head_label' in names(m.cmd_manifest)
                and (ph.startswith('round head ') or ph.startswith('as of ')), ph))
    return out


def determinism():
    """two full replays from two distinct cwds through the dataset's own replay.sh; (ok, detail)"""
    shas, res = [], []
    for i in range(2):
        cwd = Path(tempfile.mkdtemp(prefix=f'kv6cwd{i}_'))
        rep = cwd / 'rep.json'
        try:
            r = subprocess.run(['nice', '-n', '15', sys.executable, '-I', str(SRC), 'replay', str(DS), '--store',
                                str(Path.home() / 'derohe-persist' / 'forensics_raw_r26'), '--report', str(rep)],
                               cwd=str(cwd), capture_output=True, text=True, timeout=1500)
            shas.append(fsha(rep) if rep.exists() else 'missing')
            res.append(json.loads(rep.read_text())['result'] if rep.exists() else f'rc {r.returncode}')
        finally:
            shutil.rmtree(cwd, ignore_errors=True)
    return shas[0] == shas[1] != 'missing' and res == ['PASS', 'PASS'], (shas[0][:16], shas[1][:16], res)


MUTANTS = [
    ("        if not p.exists() or fsha(p) != h:\n            f.append(f'manifest: {rel} missing or changed')\n",
     "        if not p.exists():\n            f.append(f'manifest: {rel} missing or changed')\n", 'V3: a changed byte not compared'),
    ("    return {'derived/b110_archive_sc_payouts.json': dumpb(b110),", "    b110['archive']['value'] = 0\n    return {'derived/b110_archive_sc_payouts.json': dumpb(b110),",
     'V4: a v6 figure rewritten'),
    ("    hf = HF.overlay(HF.table_rows(root), jl(R('raw/r36/hf3_checks.jsonl')))\n",
     "    hf = HF.overlay(HF.table_rows(root), [])\n", 'V4: the run-E outcomes dropped'),
    ("    out = sorted(k for k in bm if k.startswith(('raw/', 'derived/')) and k not in RELABELED and k != v5.PRESENCE)   # r36: presence re-read at the head (v5 B216 rule)\n",
     "    out = sorted(k for k in bm if k.startswith(('raw/',)) and k not in RELABELED and k != v5.PRESENCE)   # r36: presence re-read at the head (v5 B216 rule)\n", 'V1: v5 derived files not inherited'),
    ("    out = sorted(k for k in bm if k.startswith(('raw/', 'derived/')) and k not in RELABELED and k != v5.PRESENCE)   # r36: presence re-read at the head (v5 B216 rule)\n",
     "    out = sorted(k for k in bm if k.startswith(('raw/', 'derived/')) and k not in RELABELED)   # r36: presence re-read at the head (v5 B216 rule)\n", 'V7: presence inherited from v5 (a moved anchor line then fails G32 for ever)'),
    ("         'presence_head': v5.presence_head_label(json.loads((ds / v5.PRESENCE).read_text()), git),\n",
     "         'presence_head': json.loads((Path(root) / BASE / 'manifest.json').read_text()).get('presence_head'),\n", 'V7: presence_head copied from v5'),
    ("    cur = CC.plan(json.loads(R('derived/coverage.json')), cp['progress'], cp['tip'])\n",
     "    cur = CC.plan(json.loads(R('derived/coverage.json')), {'next_topo': 0}, cp['tip'])\n", 'V4: the cursor reset to genesis'),
]


def main():
    quick = '--quick' in sys.argv
    res = kats(load())
    if not quick:
        ok, d = determinism()
        res.append(('V5 two replays from distinct cwds identical, PASS', ok, d))
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200]}")
    src = SRC.read_text()
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(load(src.replace(a, b))))
        except Exception as e:  # noqa: BLE001 — a crash is a caught mutant
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 forensics v6 KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
