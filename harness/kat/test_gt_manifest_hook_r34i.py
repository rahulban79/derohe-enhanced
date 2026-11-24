#!/usr/bin/env python3
"""test_gt_manifest_hook_r34i.py — KAT: the install paths call audit_manifest.require before the install transfer
(R34 GT-B21, D-GT-75, 2026-11-22: harness/gametheory/audit_manifest.py existed, but neither playbooks/gt_cycle.py
Cycle.deploy nor playbooks/gt_pool_cycle.py PoolCycle.install called it, so an unlisted source could still be sent).
Offline: a temp tree (the real audit_manifest.py + manifest.json, copies of the listed sources), fake cycles whose
send() records the action and stops the run; nothing is sent, nothing is written to the tree.

  H1 gt_cycle deploy of a listed source: the install transfer is reached (one send, 'attest.install')
  H2 gt_cycle deploy of the same file with one byte changed: InstallRefused, nothing sent
  H3 gt_pool_cycle install of the listed gt_pool.bas: the install transfer is reached (one send, 'pool.install')
  H4 gt_pool_cycle install of a changed gt_pool.bas: InstallRefused, nothing sent
  H5 a listed source whose manifest entry has open_high 1: InstallRefused, nothing sent
Planted defects: the gt_cycle hook dropped; the gt_pool_cycle hook dropped; manifest_require returns without the
manifest check.
  python3 -I harness/kat/test_gt_manifest_hook_r34i.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, json, shutil, sys, tempfile, types, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
CY = ROOT / 'playbooks/gt_cycle.py'
PC = ROOT / 'playbooks/gt_pool_cycle.py'


class Stop(Exception):
    """the fake send reached: the install transfer would have been sent here"""


def load(path, src, name):
    sys.path.insert(0, str(path.parent))
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(path)
    exec(compile(src, str(path), 'exec'), m.__dict__)
    return m


def tree(td, change=None, open_high=None):
    """a temp root with the real audit_manifest.py, the repo manifest (optionally one entry's open_high set) and the
    listed sources gt_attest.bas, gt_pool.bas, gt_beacon.bas (`change` = a file whose bytes get one extra line)."""
    r = Path(td)
    (r / 'harness/gametheory').mkdir(parents=True)
    shutil.copy(ROOT / 'harness/gametheory/audit_manifest.py', r / 'harness/gametheory/audit_manifest.py')
    (r / 'gametheory/audit').mkdir(parents=True)
    doc = json.loads((ROOT / 'gametheory/audit/manifest.json').read_text())
    if open_high:
        for e in doc['contracts']:
            if e.get('file') == open_high:
                e['findings'] = dict(e.get('findings') or {}, open_high=1)
    (r / 'gametheory/audit/manifest.json').write_text(json.dumps(doc))
    (r / 'gametheory/contracts').mkdir(parents=True)
    for f in ('gt_attest.bas', 'gt_pool.bas', 'gt_beacon.bas'):
        b = (ROOT / 'gametheory/contracts' / f).read_bytes()
        (r / 'gametheory/contracts' / f).write_bytes(b + (b"\n' r34i planted change\n" if f == change else b''))
    return r


def fake(m, cls, root, sends):
    c = object.__new__(cls)
    c.names = ['m1']
    c.a = types.SimpleNamespace(network='sim', run_id='kat')
    c.run = types.SimpleNamespace(state={'scids': {}}, save=lambda: None)
    c.balance = lambda n: 0
    c.height = lambda: 100
    c.wait_height = lambda h: None
    c.fees, c._unresolved, c.code_versions = [], [], {}
    c.ev = lambda *a, **k: None

    def send(n, p, what):
        sends.append(what)
        raise Stop(what)
    c.send = send
    return c


def scenario(cy_src, pc_src, kind, change=None, open_high=None):
    """('sent', [actions]) when the fake send was reached, ('refused', [actions]) on InstallRefused, else ('other', ..)"""
    with tempfile.TemporaryDirectory(prefix='kat_mhook_') as td:
        r = tree(td, change, open_high)
        cy = load(CY, cy_src, f'cy_mhook_{uuid.uuid4().hex[:6]}')
        cy.ROOT = r
        sends = []
        if kind == 'cycle':
            cy.CONTRACTS.clear()
            cy.CONTRACTS['attest'] = 'gt_attest.bas'
            c = fake(cy, cy.Cycle, r, sends)
            run = c.deploy
        else:
            saved = sys.modules.get('gt_cycle')
            sys.modules['gt_cycle'] = cy
            try:
                pc = load(PC, pc_src, f'pc_mhook_{uuid.uuid4().hex[:6]}')
            finally:
                if saved is not None:
                    sys.modules['gt_cycle'] = saved
                else:
                    sys.modules.pop('gt_cycle', None)
            pc.ROOT = r
            c = fake(pc, pc.PoolCycle, r, sends)
            c.pool_version, c.beacon_version = 3, 2
            run = c.install
        try:
            run()
            return 'returned', sends
        except Stop:
            return 'sent', sends
        except Exception as e:  # noqa: BLE001
            return ('refused' if type(e).__name__ == 'InstallRefused' else f'other {type(e).__name__}: {e}'), sends


def kats(cy_src=None, pc_src=None):
    cy_src = cy_src if cy_src is not None else CY.read_text()
    pc_src = pc_src if pc_src is not None else PC.read_text()
    out = []
    r = scenario(cy_src, pc_src, 'cycle')
    out.append(('H1', r == ('sent', ['attest.install']), r))
    r = scenario(cy_src, pc_src, 'cycle', change='gt_attest.bas')
    out.append(('H2', r == ('refused', []), r))
    r = scenario(cy_src, pc_src, 'pool')
    out.append(('H3', r == ('sent', ['pool.install']), r))
    r = scenario(cy_src, pc_src, 'pool', change='gt_pool.bas')
    out.append(('H4', r == ('refused', []), r))
    r = scenario(cy_src, pc_src, 'cycle', open_high='gt_attest.bas')
    out.append(('H5', r == ('refused', []), r))
    return out


MUTANTS = [
    ('cy', "            manifest_require(code, f)           # R34 GT-B21: only an audited, listed source is installed (else nothing sent)\n",
     "", 'the gt_cycle deploy hook dropped'),
    ('pc', "            gt_cycle.manifest_require(code, f)  # R34 GT-B21: only an audited, listed source is installed (else nothing sent)\n",
     "", 'the gt_pool_cycle install hook dropped'),
    ('cy', "    return am.require(code, rel)\n", "    return None\n", 'manifest_require skips the manifest check'),
]


def main():
    res = kats()
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200] if d is not None else ''}")
    srcs = {'cy': CY.read_text(), 'pc': PC.read_text()}
    caught = 0
    for which, a, b, why in MUTANTS:
        if srcs[which].count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        mut = dict(srcs, **{which: srcs[which].replace(a, b)})
        try:
            dead = not all(ok for _, ok, _ in kats(mut['cy'], mut['pc']))
        except Exception as e:                 # a crash is INVALID, not CAUGHT
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34i install manifest hook KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
