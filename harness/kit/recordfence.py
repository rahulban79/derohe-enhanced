#!/usr/bin/env python3
"""recordfence.py — r34 (INF-H4, game-theory rft lessons 14 and 40): live jobs never write into the tracked tree.

Lesson 40 ("a record landing mid-pipeline makes the page stale") was fixed twice by REORDERING S7 steps, and the class
came back from outside the pipeline: playbooks/gt_pool_cycle.py wrote harness/runtime/gt_pool_mainnet_<ts>.json into
the repo at 03:50 while pipeline_20261118T025648 ran (02:56-06:13), and test_gt_page_r33 GP9 (newest epoch) compared a
page rendered at 02:49 with an epoch that had not existed then; S3k of _20261118T003316 failed the same way. No step
order can fix a write that no step makes. This kit is the harness half of the structural fix:

STATUS (r34): kit + ingest + fence DONE; job conversion PENDING. No live job calls write_record() yet — the writers
of the LIVE_RECORDS shapes live outside harness ownership and still write into the tree:
  playbooks/gt_pool_cycle.py:396   harness/runtime/gt_pool_<network>_<ts>.json
  playbooks/gt_cycle.py:612        harness/runtime/gt_cycle_mainnet_<ts>.json
  playbooks/gt_trigger.py:92       harness/runtime/gt_plan_mainnet.json
  (gt_pool_reaudit_*: no writer in the repo; written by hand/an off-tree job — must use write_record too)
Readers that glob the tree for these shapes (playbooks/gt_ladder.py:171/186, gt_trigger.py:49) must read the outbox
as well once the writers convert. Until then the FENCE (3) does not PREVENT a mid-run live write; it turns one into
a fast run failure naming the file (instead of a page-KAT failure ~1,500 s later).

  1. OUTBOX  a converted live job writes its record with write_record(rel, text): the
             bytes go to <outbox>/<rel> (atomic), never into the repo. <outbox> = env DERO_RECORD_OUTBOX, else
             ~/derohe-persist/record-outbox (outside every repository, like GT_HOME).
  2. INGEST  ingest(root) COPIES each outbox record into root/<rel> when it is absent or differs (idempotent; the
             outbox keeps every record, so the main tree and a dimension clone each take what they lack). It runs at
             exactly one point: harness/pipeline/regen_round.py --apply, before prep_corpus — the step that then
             re-renders every page from the records, so a record and the pages that show it land in ONE commit. The
             pipeline never ingests: a run judges the committed tree, and S3k (which never re-renders) sees the same
             records as S7 (the S3k gap of class A, run 20261118T003316).
  3. FENCE   defence in depth for a job not yet converted: the pipeline takes snapshot(root) at BEGIN and compares
             it at every S3k/S7 step boundary; a LIVE_RECORDS file created or changed that no pipeline step writes is
             an `external_write` and fails the run at once, naming the file and this fix, instead of a page KAT about
             1,500 s later (run 20261118T103001: ~50 KAT files after the S7 re-render).

Why INF-H4 and not INF-H5 (inputs digest in the page): H5 makes each page KAT judge the page against the inputs the
page names, which needs every generator and every page KAT changed (gen_gametheory, gen_deroarch, gen_ledger, ...) and
still leaves a record that lands mid-run ABSENT from the page that the final --check renders; H4 (once the jobs are
converted) changes the single place records enter the tree, for every page, every KAT and every future live job, and
the fence turns the residual (an unconverted job — today: all of them) into a fail-fast with the file name.

LIVE_RECORDS = the record shapes only live jobs write (checked against the S7 step traces, scratchpad r34/traces:
gt_pipeline writes gt_cycle_audit_mainnet_*, gt_earn_mainnet, gt_gas_census, gt_mainnet_cycle, gt_pipeline_last,
gt_sizing_last — none of these): a shape a pipeline step also writes must NOT be listed (the fence would fail the run
on its own step).

  python3 -I harness/kit/recordfence.py --pending        # outbox records the tree lacks (exit 0; 5 when any)
  python3 -I harness/kit/recordfence.py --ingest         # copy them in (exit 0; 3 a refused path)
  python3 -I harness/kit/recordfence.py --check-fence SNAP.json   # exit 4 when a live record changed since SNAP
Library + command; never reads the node.
"""
import fnmatch, hashlib, json, os, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
LIVE_RECORDS = ('harness/runtime/gt_pool_mainnet_*.json', 'harness/runtime/gt_pool_sim_*.json',
                'harness/runtime/gt_pool_reaudit_*.json', 'harness/runtime/gt_cycle_mainnet_*.json',
                'harness/runtime/gt_plan_mainnet.json')
INGEST_PREFIX = 'harness/runtime/'          # the only place an outbox record may land


def outbox():
    return Path(os.environ.get('DERO_RECORD_OUTBOX') or Path.home() / 'derohe-persist' / 'record-outbox')


def _sha(p, rel=None):
    """sha256 of a file; with rel, of the bytes it has in the tree (tree_bytes: R34g-P3-F4 labels)"""
    raw = Path(p).read_bytes()
    return hashlib.sha256(tree_bytes(rel, raw) if rel else raw).hexdigest()


_PI = []


def tree_bytes(rel, raw):
    """R34g-P3-F4: the bytes a record has in the tree: a pool record (pool_ids.LABELED) with its 64-hex ids cut to
    12-hex prefixes and its 16-hex tags replaced by labels (an outbox copy written before r34g holds full values; the
    outbox keeps them, the tree never does); any other record unchanged. Pure."""
    if not _PI:
        import importlib.util as _iu
        sp = _iu.spec_from_file_location('pool_ids', ROOT / 'harness/gametheory/pool_ids.py')
        m = _iu.module_from_spec(sp)
        sp.loader.exec_module(m)
        _PI.append(m)
    return _PI[0].label_bytes(raw) if _PI[0].labeled_name(rel) else raw


def safe_rel(rel):
    """the normalised relative path when it is under INGEST_PREFIX and climbs nowhere, else None. Pure."""
    r = os.path.normpath(str(rel)).replace(os.sep, '/')
    if r.startswith('/') or r.startswith('..') or '/../' in r or not r.startswith(INGEST_PREFIX) or r == INGEST_PREFIX.rstrip('/'):
        return None
    return r


def write_record(rel, text, box=None):
    """a live job's record write: atomic into <outbox>/<rel>; returns the path. Raises ValueError for a path outside
    INGEST_PREFIX (a job must never aim a record at a source file)."""
    r = safe_rel(rel)
    if r is None:
        raise ValueError(f'recordfence: {rel} is not under {INGEST_PREFIX}')
    dst = Path(box or outbox()) / r
    dst.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=dst.parent, prefix='.rf-')
    with os.fdopen(fd, 'w') as f:
        f.write(text)
    os.replace(tmp, dst)
    return dst


def outbox_records(box=None):
    """[rel] of every record in the outbox (sorted; dot files = partial writes are skipped)."""
    b = Path(box or outbox())
    if not b.is_dir():
        return []
    return sorted(str(p.relative_to(b)).replace(os.sep, '/') for p in b.rglob('*')
                  if p.is_file() and not p.name.startswith('.'))


def pending(root=ROOT, box=None):
    """[(rel, why)] of outbox records the tree lacks or holds with other bytes; refused paths are listed too."""
    b, out = Path(box or outbox()), []
    for rel in outbox_records(b):
        r = safe_rel(rel)
        if r is None:
            out.append((rel, 'refused: outside ' + INGEST_PREFIX))
            continue
        t = Path(root) / r
        if not t.exists():
            out.append((r, 'absent'))
        elif _sha(t) != _sha(b / rel, r):
            out.append((r, 'differs'))
    return out


def ingest(root=ROOT, box=None):
    """copy every pending record into `root` (atomic per file). (copied [rel], refused [rel])."""
    b, done, refused = Path(box or outbox()), [], []
    for rel, why in pending(root, b):
        if why.startswith('refused'):
            refused.append(rel)
            continue
        dst = Path(root) / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=dst.parent, prefix='.rf-')
        with os.fdopen(fd, 'wb') as f:
            f.write(tree_bytes(rel, (b / rel).read_bytes()))
        os.replace(tmp, dst)
        done.append(rel)
    return done, refused


def snapshot(root=ROOT, patterns=LIVE_RECORDS):
    """{rel: (mtime_ns, size)} of every file matching a LIVE_RECORDS shape (one listdir per directory)."""
    root, out, dirs = Path(root), {}, {}
    for pat in patterns:
        dirs.setdefault(os.path.dirname(pat), []).append(os.path.basename(pat))
    for d, pats in dirs.items():
        try:
            names = os.listdir(root / d)
        except OSError:
            continue
        for n in names:
            if any(fnmatch.fnmatchcase(n, p) for p in pats):
                try:
                    st = os.stat(root / d / n)
                except OSError:
                    continue
                out[f'{d}/{n}'] = (st.st_mtime_ns, st.st_size)
    return out


def external_writes(before, after):
    """[rel] created, changed or removed between two snapshots. Pure."""
    return sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))


FIX = ('a live job wrote into the tracked tree during the run (lesson 14/40): make it write through '
       'harness/kit/recordfence.write_record (the outbox); regen_round --apply ingests it with the page re-render')


def main(argv):
    if not argv or {'-h', '--help'} & set(argv):
        print(__doc__)
        return 0
    if argv[0] == '--pending':
        p = pending()
        for r, why in p:
            print(f'PENDING {r} ({why})')
        print(f'recordfence: {len(p)} outbox record(s) not in the tree (outbox {outbox().name}/)')
        return 5 if p else 0
    if argv[0] == '--ingest':
        done, refused = ingest()
        for r in done:
            print(f'INGESTED {r}')
        for r in refused:
            print(f'REFUSED {r} (outside {INGEST_PREFIX})')
        print(f'recordfence: ingested {len(done)}, refused {len(refused)}')
        return 3 if refused else 0
    if argv[0] == '--check-fence' and len(argv) == 2:
        before = {k: tuple(v) for k, v in json.loads(Path(argv[1]).read_text()).items()}
        ext = external_writes(before, snapshot())
        for r in ext:
            print(f'EXTERNAL {r}')
        print(f'recordfence: {len(ext)} external write(s)' + (f' · {FIX}' if ext else ''))
        return 4 if ext else 0
    if argv[0] == '--snapshot' and len(argv) == 2:
        Path(argv[1]).write_text(json.dumps(snapshot()))
        return 0
    print('usage: recordfence.py --pending | --ingest | --snapshot OUT.json | --check-fence SNAP.json')
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
