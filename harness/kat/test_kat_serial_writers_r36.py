#!/usr/bin/env python3
"""test_kat_serial_writers_r36.py: KAT for B430 (R36 full run 14): every KAT that writes a planted copy BESIDE the real
module runs alone, after the S3k pool.

test_b112_verdict_r36 / test_gt_follower_r36 / test_gt_pool_keeper_r36 write harness/gametheory/_kat_<key>_<uuid>.py
(the module computes ROOT from __file__, so the copy must sit in its directory) and delete it; in the S3k pool (5 jobs,
KAT_SERIAL empty) test_gt_floor_callers_r34h copied harness/gametheory meanwhile and failed on the vanished file
(shutil.Error). harness/pipeline/fix_build_verify.py KAT_SERIAL now holds every such writer.
  S1  writers(): finds the in-tree planted-copy pattern ('.parent / f'_kat_' + write_text) in a KAT text; a KAT that
      writes only into a temp dir is not a writer
  S2  the real KAT_SERIAL (read from the source text, never imported) contains every writer found in harness/kat/
  S3  every KAT_SERIAL entry is an existing harness/kat file
Planted defects in copies of this check's inputs are each caught by a failed named check.
  python3 -I harness/kat/test_kat_serial_writers_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import ast, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
FBV = ROOT / 'harness/pipeline/fix_build_verify.py'
KATS = ROOT / 'harness/kat'
PATTERN = re.compile(r"""\.parent\s*/\s*f?['"]_kat_""")


def writers(texts):
    """{name} of the KAT texts that write a planted copy beside the real module. Pure."""
    return {n for n, t in texts.items() if PATTERN.search(t) and 'write_text' in t}


def kat_serial(src):
    m = re.search(r'^KAT_SERIAL = (\(.*?\))\n', src, re.M | re.S)
    return set(ast.literal_eval(m.group(1))) if m else None


def checks(fbv_src, kat_texts, existing):
    out = []
    w_ok = writers({'a.py': "f = SRC[k].parent / f'_kat_{k}.py'\nf.write_text(t)", 'b.py': "d = tempfile.mkdtemp()\n(Path(d) / 'x.py').write_text(t)"}) == {'a.py'}
    out.append(('S1', w_ok, None))
    ser = kat_serial(fbv_src)
    w = writers(kat_texts)
    out.append(('S2', ser is not None and w <= ser and len(w) >= 3, (sorted(w), sorted(ser or []))))
    out.append(('S3', ser is not None and all(x in existing for x in ser), sorted(ser or [])))
    return out


def main():
    src = FBV.read_text()
    texts = {p.name: p.read_text(errors='replace') for p in KATS.glob('test_*.py') if p.name != Path(__file__).name}
    existing = set(texts) | {Path(__file__).name}
    res = checks(src, texts, existing)
    for cid, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {cid} {'' if ok else str(d)[:240]}")
    mutants = [
        ('S2', src.replace("'test_gt_follower_r36.py', ", ''), texts, 'a writer dropped from KAT_SERIAL'),
        ('S2', src.replace("KAT_SERIAL = ('test_b112_verdict_r36.py', 'test_gt_follower_r36.py', 'test_gt_pool_keeper_r36.py')", 'KAT_SERIAL = ()'), texts, 'KAT_SERIAL emptied'),
        ('S2', src, dict(texts, **{'test_new_writer_r37.py': "f = SRC[k].parent / f'_kat_{k}.py'\nf.write_text(t)"}), 'a new writer not serialised'),
        ('S3', src.replace("'test_gt_pool_keeper_r36.py')", "'test_gt_pool_keeper_r36.py', 'test_gone_r1.py')"), texts, 'a stale entry'),
    ]
    caught = 0
    for cid, s2, t2, why in mutants:
        r = {c: ok for c, ok, _ in checks(s2, t2, existing)}
        hit = r.get(cid) is False
        caught += hit
        print(f"  {'caught  ' if hit else 'SURVIVED'} {cid}: {why}")
    good = all(ok for _, ok, _ in res) and caught == len(mutants)
    print(f'r36 KAT serial writers KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(mutants)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
