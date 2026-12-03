#!/usr/bin/env python3
"""test_scid_lists_r36.py — KAT: a past audit round's task-3 SCID list stays findable (R36 GT-B144, 2026-11-30).

gt_cycle re-exports ~/derohe-persist/private/node2_scids.txt on every cycle (overwrite), so the list a past round published
(gt_cycle record turnstile.scids_sha256) was lost: audit_verify read rounds 5 and 6 UNVERIFIABLE ('the SCID list sha256
differs from the published one', published 22 SCIDs, the file then held 23) and round 5's SPONSOR-WRONG drill control
failed (rc 4). The fix: export_scids also writes an immutable content-addressed copy <stem>_<sha12><suffix>
(gt_cycle.content_path), and audit_verify picks per round the list whose sha256 is the published one (pick_list over
the given file and content_lists of its siblings); on mainnet --scids-file defaults to the export.

  L1  content_path names the sibling by the first 12 hex of the list sha256
  L2  export_scids writes the export AND the content-addressed copy; a second export of another list keeps the first copy
  L3  content_lists reads only siblings whose own hash matches their name (a renamed/edited file is ignored)
  L4  pick_list: the published hash selects the matching list among the given and the content-addressed ones
  L5  pick_list: nothing published -> the given list; a published hash no list has -> None (never a wrong list)
  L6  verify() wiring: the round loop selects through pick_list with scid_lists (source check)
  L7  gt_external.export_inventory exports EVERY inventory SCID (run states + pool records, deduplicated) to
      <gt_home>/../private/node2_scids.txt with its content-addressed copy; a refused export returns None
  L8  gt_external.build calls export_inventory right after the inventory (source check)
Offline: temp dirs only. Planted defects in copies of audit_verify.py, gt_cycle.py and gt_external.py.
  python3 -I harness/kat/test_scid_lists_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import hashlib, importlib.util, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
AV = ROOT / 'harness/gametheory/audit_verify.py'
GC = ROOT / 'playbooks/gt_cycle.py'
GX = ROOT / 'harness/gametheory/gt_external.py'
sys.path.insert(0, str(ROOT / 'harness/gametheory'))
sys.path.insert(0, str(ROOT / 'playbooks'))


def load(path, text=None, tag='real'):
    if text is not None:
        d = Path(tempfile.mkdtemp(prefix='kat-scidl-'))
        p = d / path.name
        p.write_text(text)
        path = p
    spec = importlib.util.spec_from_file_location(f'{path.stem}_{tag}', path)
    m = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(path.parent))
    spec.loader.exec_module(m)
    return m


def sid(i):
    return hashlib.sha256(f'scid-{i}'.encode()).hexdigest()


def h(ids):
    return hashlib.sha256('\n'.join(sorted(ids)).encode()).hexdigest()


def kats_gx(gx):
    out = []
    inv = [{'name': 'pool', 'scid': sid(1)}, {'name': 'beacon', 'scid': sid(2)}, {'name': 'pool', 'scid': sid(1)},
           {'name': 'v5pool', 'scid': sid(3)}, {'name': 'bad', 'scid': 'xyz'}]
    got = {}
    gx.export_inventory(inv, '/nowhere/gt-sim', export=lambda ids, path: got.update(ids=ids, path=path) or {'n': len(ids)})
    out.append(('L7a every inventory SCID exported once, to private/node2_scids.txt',
                got.get('ids') == sorted({sid(1), sid(2), sid(3)}) and str(got.get('path', '')).endswith('/nowhere/private/node2_scids.txt'),
                (len(got.get('ids') or []), got.get('path'))))
    d = Path(tempfile.mkdtemp(prefix='kat-scidl-gx-'))
    tr = gx.export_inventory(inv, str(d / 'gt-sim'))
    f = d / 'private' / 'node2_scids.txt'
    ok = bool(tr) and f.exists() and (d / 'private' / f"node2_scids_{h([sid(1), sid(2), sid(3)])[:12]}.txt").exists()
    def refuse(ids, path):
        raise ValueError('refused')
    out.append(('L7b the real export writes the list and its copy; a refusal returns None', ok and
                gx.export_inventory(inv, '/x', export=refuse) is None, sorted(x.name for x in f.parent.iterdir()) if f.parent.exists() else None))
    src = Path(gx.__file__).read_text()
    i = src.find("raise RuntimeError('no mainnet contract in the run states')")
    out.append(('L8 build exports right after the inventory', i > 0 and 'export_inventory(inv, a.gt_home)' in src[i:i + 200], i))
    return out


def kats(av, gc):
    out = []
    a22, a23 = sorted(sid(i) for i in range(22)), sorted(sid(i) for i in range(23))   # normalised lists are sorted
    cp = gc.content_path(Path('/x/node2_scids.txt'), h(a22))
    out.append(('L1 content_path = <stem>_<sha12><suffix>', cp.name == f'node2_scids_{h(a22)[:12]}.txt', cp.name))
    d = Path(tempfile.mkdtemp(prefix='kat-scidl-exp-'))
    f = d / 'private' / 'node2_scids.txt'
    gc.export_scids(a22, path=str(f), root=str(ROOT))
    c22, c23 = gc.content_path(f, h(a22)), gc.content_path(f, h(a23))
    c22.write_text(c22.read_text() + '# kept\n')          # an existing copy must never be rewritten
    gc.export_scids(a22, path=str(f), root=str(ROOT))
    gc.export_scids(a23, path=str(f), root=str(ROOT))
    ok2 = f.exists() and c22.exists() and c23.exists() and h(av.AT.read_scid_file(c22)) == h(a22) \
        and h(av.AT.read_scid_file(f)) == h(a23) and c22.read_text().endswith('# kept\n')
    out.append(('L2 export writes the copy; a later export keeps the earlier copy', ok2, sorted(x.name for x in f.parent.iterdir())))
    bad = f.parent / f'node2_scids_{"0" * 12}.txt'
    bad.write_text('\n'.join(a22[:21]) + '\n')           # a list whose hash is not its name
    cl = av.content_lists(f)
    out.append(('L3 content_lists: only hash-true siblings', set(cl) == {h(a22), h(a23)}, sorted(k[:12] for k in cl)))
    out.append(('L4 the published hash selects its list', av.pick_list(h(a22), a23, cl) == a22
                and av.pick_list(h(a23), a23, cl) == a23 and av.pick_list(h(a23), a23, {}) == a23, None))
    out.append(('L5 nothing published -> given; unknown hash -> None', av.pick_list(None, a23, cl) == a23
                and av.pick_list('f' * 64, a23, cl) is None and av.pick_list(h(a22), a23, {}) is None, None))
    src = Path(av.__file__).read_text()
    out.append(('L6 verify selects through pick_list with scid_lists',
                "sc = pick_list(lh.get(a), scids, scid_lists)" in src and 'scid_lists=lists)' in src, None))
    return out


MUTANTS = [
    (AV, "    if want is None:\n        return scids or None\n    return cand.get(want)\n",
     "    if want is None:\n        return scids or None\n    return scids\n", 'pick_list ignores the published hash'),
    (AV, "        if h.startswith(tag):\n            out[h] = ids\n", "        out[h] = ids\n", 'content_lists trusts the file name'),
    (AV, "    if scids:\n        cand.setdefault(AT.scid_list_hash(scids), scids)\n", "", 'the given list is never a candidate'),
    (GC, "    if not ca.exists():\n", "    if False:\n", 'export writes no content-addressed copy'),
    (GC, "    if not ca.exists():\n", "    if True:\n", 'a content-addressed copy is overwritten'),
    (GC, "    return p.with_name(f'{p.stem}_{str(sha256)[:12]}{p.suffix}')\n",
     "    return p.with_name(f'{p.stem}_latest{p.suffix}')\n", 'content_path is not named by the hash'),
    (GX, "    export_inventory(inv, a.gt_home)                 # R36 GT-B144: node 2's SCID list follows the inventory\n",
     "", 'build no longer exports the inventory'),
    (GX, "    ids = sorted({c['scid'] for c in inv or [] if re.fullmatch(r'[0-9a-f]{64}', str(c.get('scid')))})\n",
     "    ids = sorted({c['scid'] for c in inv or [] if c.get('name') != 'v5pool' and re.fullmatch(r'[0-9a-f]{64}', str(c.get('scid')))})\n",
     'a contract the inventory holds is left out of the export'),
    (GX, "    except (ValueError, OSError, ImportError):\n        return None\n", "    except ImportError:\n        return None\n",
     'a refused export breaks the record'),
]


def main():
    res = kats(load(AV), load(GC)) + kats_gx(load(GX))
    for k, ok, det in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(det)[:160]}")
    caught = 0
    for j, (path, a, b, why) in enumerate(MUTANTS):
        src = path.read_text()
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        try:
            m = load(path, src.replace(a, b), tag=f'm{j}')
            r = kats_gx(m) if path == GX else (kats(m, load(GC)) if path == AV else kats(load(AV), m))
            hit = not all(ok for _, ok, _ in r)
        except Exception as e:              # a mutant that crashes the KAT is caught
            hit = True
            print(f'  (raised {type(e).__name__})')
        caught += hit
        print(f"  {'caught  ' if hit else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 scid-lists KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
