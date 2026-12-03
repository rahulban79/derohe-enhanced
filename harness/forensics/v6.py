#!/usr/bin/env python3
"""r36 forensics dataset v6 `forensics/r31/` (rft §7 B312, B340; rows B110, B213, B311, B111 land here). v6 BUILDS ON
the sealed v5 (`supersedes: ["r30"]`); v1..v5 are never rewritten (rft §0.8.1 rule 4).

What v6 adds against v5, and why:
  raw/r36/   DERIVED exports of our own held stores, taken on APFS clones only (the way raw/replay_runs holds a2 runs):
    run_e.json               a2 replay 7,467,516..7,498,540 from the replaywall seed (run E, the 5th reproduction of
                             run C): summary (end_state_match, last root), seed summary, roots.jsonl SHA-256
    seed_archive.json        a2 seed-archive summary of the B110 clone (top 7,467,515, root d3345594 = the dataset seed)
    sc_blocks_archive.jsonl  emission-audit -archive -sc-blocks-out over 7,453,291..7,467,515 (B110 part A)
    sc_balances_7453290.jsonl  installcensus -balances-at 7,453,290 for the SCs of the 57 txs below (B110 part B)
    install_rows.jsonl       installcensus over the window's 199 SC txs against run E's end state (B311)
    hf3_checks.jsonl         hf3_overlay_r36 verify: the current verifier without the HF3 cache for every table TXID
                             whose reference block run E holds (B213)
    gt_installs.json         our mainnet installs (installed flag and height) from harness/runtime/gt_contracts_mainnet.json
    census_progress.json     the genesis census stage's progress (next_topo) and the tip it is planned to (B340)
  derived/   RE-DERIVED from raw/ and pinned inputs at build and at every replay (pure functions):
    b110_archive_sc_payouts.json   b110_archive_r36.build (32 exact + the conservation bound for the 57)
    b311_install_fail_census.json  b311_install_fail_census.build
    hf3_overlay.json               hf3_overlay_r36.overlay (E1 + E2 == 75; groups and carriers unchanged)
    census_cursor.json             census_cursor_r36.plan (the rolling tile E: cursor..tip)
    b111_setdiff.json              the pinned R31 set-diff record (harness/runtime/r31_b111_setdiff.json), canonical dump
Inherited unchanged from v5 (bytes and SHA-256 checked against v5's manifest): every raw/ and derived/ file. The replay
re-derives v5's derived set with v5.derive (pinned, used, never edited), then the v6 files.

  python3 -I harness/forensics/v6.py build    --raw-from DIR [--dataset forensics/r31] [--store DIR] [--checkpoint FILE]
  python3 -I harness/forensics/v6.py manifest [--dataset forensics/r31] [--store DIR]
  python3 -I harness/forensics/v6.py replay   forensics/r31 [--store DIR] [--checkpoint FILE] [--record harness/runtime/forensics_replay.json]
Read-only towards every node and store; nothing here talks to a network.
"""
import argparse, gzip, json, os, platform, shutil, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE))
import v5  # noqa: E402  (pinned by the sealed v5; used, never edited)
import pins as P  # noqa: E402
import s0_checkpoint as S0  # noqa: E402
import b110_archive_r36 as B110  # noqa: E402
import b311_install_fail_census as B311  # noqa: E402
import hf3_overlay_r36 as HF  # noqa: E402
import census_cursor_r36 as CC  # noqa: E402

v2 = v5.v2
VERSION = 6
BASE = 'forensics/r30'
RAW_NEW = ['raw/r36/run_e.json', 'raw/r36/seed_archive.json', 'raw/r36/sc_blocks_archive.jsonl',
           'raw/r36/sc_balances_7453290.jsonl', 'raw/r36/install_rows.jsonl', 'raw/r36/hf3_checks.jsonl',
           'raw/r36/gt_installs.json', 'raw/r36/census_progress.json']
# classes.json is re-derived by v5.derive with THIS version's label (classes_r30.transform version=<dataset name>; audit2
# D2-33 requires its own label), so it is written from the derivation, not inherited
RELABELED = ['derived/classes.json']
NEW = ['derived/b110_archive_sc_payouts.json', 'derived/b311_install_fail_census.json', 'derived/hf3_overlay.json',
       'derived/census_cursor.json', 'derived/b111_setdiff.json']
TOOLS = v5.TOOLS + ['harness/forensics/v6.py', 'harness/forensics/b110_archive_r36.py', 'harness/forensics/b110_sc_payouts_r29.py',
                    'harness/forensics/b311_install_fail_census.py', 'harness/forensics/hf3_overlay_r36.py',
                    'harness/forensics/census_cursor_r36.py', 'tools/forensics/installcensus/main.go',
                    'tools/emission-audit/main.go', 'tools/emission-audit/modes.go']
CLASS_FILES = dict(v5.CLASS_FILES)
RECORDS = {'b111_setdiff': 'harness/runtime/r31_b111_setdiff.json'}
PRIOR = ['forensics/r25/derived/hf3.json', 'forensics/r25/derived/extract/txs.jsonl.gz']
DEFAULT_STORE = v5.DEFAULT_STORE


def sha(b):
    return v2.sha(b)


def fsha(p):
    return v2.fsha(p)


def dumpb(o):
    return (json.dumps(o, indent=1, sort_keys=True) + '\n').encode()


def jl(b):
    return [json.loads(l) for l in b.decode().splitlines() if l.strip()]


def inherit_list(root=ROOT):
    """every v5 file v6 takes byte for byte: raw/ and derived/ (v6 writes only new names)"""
    bm = json.loads((Path(root) / BASE / 'manifest.json').read_text())['files']
    out = sorted(k for k in bm if k.startswith(('raw/', 'derived/')) and k not in RELABELED and k != v5.PRESENCE)   # r36: presence re-read at the head (v5 B216 rule)
    clash = sorted(set(out) & set(NEW + RAW_NEW))
    if clash:
        raise SystemExit(f'refused: v6 would overwrite v5 files {clash}')
    return out


def inherit(ds, root=ROOT):
    ds, b = Path(ds), Path(root) / BASE
    led = json.loads((Path(root) / 'forensics' / 'ledger.json').read_text())
    if not any(x['version'] == Path(BASE).name and x.get('sealed') for x in led['versions']):
        raise SystemExit(f'refused: {BASE} is not sealed')
    bm = json.loads((b / 'manifest.json').read_text())['files']
    out = {}
    for rel in inherit_list(root):
        src = b / rel
        if not src.exists() or fsha(src) != bm.get(rel):
            raise SystemExit(f'refused: {BASE}/{rel} differs from its manifest (inherit only sealed bytes)')
        dst = ds / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(src.read_bytes())
        out[rel] = bm[rel]
    return out


def v6_files(ds, root=ROOT):
    """the v6 derived files from v6's raw/r36 and the pinned inputs (pure over bytes); {rel: bytes}"""
    ds, root = Path(ds), Path(root)
    R = lambda rel: (ds / rel).read_bytes()
    sc = B110.B29.sc_txs(R('derived/txs.jsonl.gz'))                          # inherited from v5 (= v4's)
    rows = jl(R('raw/r36/install_rows.jsonl'))
    run_e = json.loads(R('raw/r36/run_e.json'))
    gt = json.loads(R('raw/r36/gt_installs.json'))
    b110 = B110.build(sc, {r['height']: r for r in jl(R('raw/r36/sc_blocks_archive.jsonl'))}, rows,
                      {r['scid']: r for r in jl(R('raw/r36/sc_balances_7453290.jsonl'))}, json.loads(R('raw/r36/seed_archive.json')))
    b311 = B311.build(rows, run_e['replay'], gt)
    hf = HF.overlay(HF.table_rows(root), jl(R('raw/r36/hf3_checks.jsonl')))
    cp = json.loads(R('raw/r36/census_progress.json'))
    cur = CC.plan(json.loads(R('derived/coverage.json')), cp['progress'], cp['tip'])
    cur['tip_source'] = cp.get('tip_source')
    cur['command'] = CC.command(cur)
    b111 = json.loads((root / RECORDS['b111_setdiff']).read_text())
    return {'derived/b110_archive_sc_payouts.json': dumpb(b110), 'derived/b311_install_fail_census.json': dumpb(b311),
            'derived/hf3_overlay.json': dumpb(hf), 'derived/census_cursor.json': dumpb(cur),
            'derived/b111_setdiff.json': dumpb(b111)}


def derive(ds, stores, out, work, root=ROOT, checkpoint=S0.DEFAULT_CHECKPOINT):
    """v5.derive (pinned) over v6's raw/, then the v6 files; {rel: bytes}"""
    files = v5.derive(ds, stores, out, work, root, checkpoint)
    files.update(v6_files(ds, root))
    for rel in NEW:
        p = Path(out) / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(files[rel])
    return files


def cmd_build(a):
    ds = Path(a.dataset)
    led = json.loads((ROOT / 'forensics' / 'ledger.json').read_text())
    if any(x['version'] == ds.name and x.get('sealed') for x in led['versions']):
        raise SystemExit(f'refused: {ds.name} is sealed')
    ds.mkdir(parents=True, exist_ok=True)
    inh = inherit(ds)
    v5.presence_at_head(ds)   # r36: like v5 (B216), presence.json is re-read at the round head, never inherited: a moved anchor line is a re-read, not a v5 byte
    src = Path(a.raw_from)
    for rel in RAW_NEW:
        p = src / Path(rel).name
        if not p.exists():
            raise SystemExit(f'refused: {p.name} missing in --raw-from')
        (ds / rel).parent.mkdir(parents=True, exist_ok=True)
        (ds / rel).write_bytes(p.read_bytes())
    work = Path(tempfile.mkdtemp(prefix='v6d_'))
    try:
        files = derive(ds, [a.store], work / 'out', work, ROOT, a.checkpoint)
        for rel in NEW + RELABELED:
            (ds / rel).write_bytes(files[rel])
        # every file v5.derive re-derives must equal the inherited v5 bytes (v5's own new files included)
        same = {k: sha(files[k]) == fsha(ds / k) for k in files if k not in NEW + RELABELED and (ds / k).exists()}
        lab = json.loads(files['derived/classes.json']).get('dataset')
        if lab != ds.name:
            raise SystemExit(f'refused: the re-derived classes.json carries {lab!r}, not {ds.name!r}')
    finally:
        shutil.rmtree(work, ignore_errors=True)
    if not all(same.values()):
        raise SystemExit(f'refused: v5.derive over the inherited raw/ differs from v5: {sorted(k for k, v in same.items() if not v)}')
    print(json.dumps({'inherited': len(inh), 'raw_new': len(RAW_NEW), 'rederived_equal_v5': len(same),
                      'new': {k: sha(files[k])[:16] for k in NEW}}, indent=1))


def rederived(files):
    return {k: h for k, h in files.items() if k.startswith('derived/') and k not in CLASS_FILES}


def content_pins(root=ROOT, lister=None):
    root = Path(root)
    e = subprocess.run(['go', 'env', 'GOOS', 'GOARCH'], capture_output=True, text=True, cwd=str(root)).stdout.split()
    dec = (lister or P.decoder_input_paths)(root, e[0], e[1])
    cp = {'replay_tools': {t: P.file_sha(root, t) for t in TOOLS},
          'decoder_inputs': {t: P.file_sha(root, t) for t in dec},
          'decoder_platform': f'{e[0]}/{e[1]}', 'hf3_table': {P.HF3_TABLE: P.file_sha(root, P.HF3_TABLE)}, 'cited_lines': {},
          'normalized': {k: 'the `var Version = ...` line is replaced by a placeholder before hashing' for k in P.NORMALIZE if k in dec}}
    cp['aggregate_sha256'] = P.aggregate(cp)
    return cp


REPLAY_SH = '''#!/bin/sh
# forensics/r31 replay (rft §0.8.3, gate G28): ONE command checks the content pins (tools + decoder inputs), re-derives
# every derived/ file of dataset v6 from raw/ (v5.derive, then the v6 files) into a scratch dir and checks every
# SHA-256. Tier B blobs from $FORENSICS_R28_STORE, the S0 checkpoint from $FORENSICS_R29_DEEP (both read-only).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
store=${FORENSICS_R28_STORE:-$HOME/derohe-persist/forensics_raw_r26}
exec nice -n 15 python3 -I "$root/harness/forensics/v6.py" replay "$root/forensics/r31" --store "$store" "$@"
'''


def inputs(root=ROOT):
    out = v5.inputs(root)
    out.update({rel: fsha(Path(root) / rel) for rel in RECORDS.values()})
    out.update({rel: fsha(Path(root) / rel) for rel in PRIOR})
    return dict(sorted(out.items()))


def cmd_manifest(a, root=ROOT):
    ds = Path(a.dataset)
    files = v2.dataset_files(ds)
    (ds / 'replay').mkdir(exist_ok=True)
    (ds / 'replay/expected.sha256').write_text(''.join(f'{h}  {k}\n' for k, h in sorted(rederived(files).items())))
    (ds / 'replay/replay.sh').write_text(REPLAY_SH)
    os.chmod(ds / 'replay/replay.sh', 0o755)
    files = v2.dataset_files(ds)
    shas = [r['sha256'] for r in v2.read_gz(ds / 'raw/tx_bodies.jsonl.gz')]
    idx, n = v2.store_index([a.store], shas)
    git = v5.head_commit(root)
    bm = json.loads((Path(root) / BASE / 'manifest.json').read_text())
    m = {'dataset': ds.name, 'version': VERSION, 'supersedes': [Path(BASE).name], 'files': files,
         'tools': {t: fsha(Path(root) / t) for t in TOOLS}, 'hf3_table': {'file': v2.HF3, 'sha256': fsha(Path(root) / v2.HF3)},
         'inputs': inputs(root),
         'inputs_rule': 'records and v1..v5 files read by path and pinned by SHA-256; v1..v5 are never rewritten (rft §0.8.1 rule 4)',
         'checkpoint': {'file': S0.CHECKPOINT_LABEL, 'sha256': S0.CHECKPOINT_SHA256},
         'inherited': {'from': BASE, 'base_manifest_sha256': fsha(Path(root) / BASE / 'manifest.json'),
                       'files': {k: bm['files'][k] for k in inherit_list(root)}},
         'supersedes_reason': ('builds on v5: run E (a fresh a2 replay to our treehash) and the held archive answer B213 (HF3 '
                               'proof ring state for the TXIDs referencing >= 7,467,515), B110 (SC payouts 7,453,291..7,467,515 '
                               'exact; a conservation bound below), B311 (failed installs), B111 (the set diff record), B340 '
                               '(the census cursor); every new derived file re-derived from raw/r36 at replay'),
         'presence_head': v5.presence_head_label(json.loads((ds / v5.PRESENCE).read_text()), git),
         'content_pins': content_pins(root),
         'tierB_store': {'location': '$FORENSICS_R28_STORE (tier B store outside git, shared with v2..v5, read-only; a label, not a path)',
                         'tx_bodies': n, 'tx_index_sha256': idx},
         'git_base_commit': git, 'go': subprocess.run(['go', 'version'], capture_output=True, text=True).stdout.strip(),
         'python': platform.python_version(), 'replay_tool': 'harness/forensics/v6.py',
         'replay': {'command': f'sh forensics/{ds.name}/replay/replay.sh [--record harness/runtime/forensics_replay.json]',
                    'expected': 'replay/expected.sha256'},
         'class_files': {k: x for k, x in sorted(CLASS_FILES.items()) if k in files},
         'class_slot': bm.get('class_slot')}
    (ds / 'manifest.json').write_bytes(v2.dump(m))
    print('manifest', sha((ds / 'manifest.json').read_bytes()), len(files), 'files')


def replay(ds, store, root=ROOT, lister=None, checkpoint=S0.DEFAULT_CHECKPOINT):
    """v5.replay's steps with v6's derive, inputs, content pins and the checkpoint pin"""
    ds = Path(ds)
    mb = (ds / 'manifest.json').read_bytes()
    m = json.loads(mb)
    rep = {'dataset': ds.name, 'manifest_sha256': sha(mb), 'fail_reasons': [], 'steps': []}
    f = rep['fail_reasons']
    pf = P.check(m.get('content_pins'), root, lister)
    rep['content_pins'] = {'equal': not pf, 'failures': pf[:20], 'aggregate_sha256': (m.get('content_pins') or {}).get('aggregate_sha256')}
    f += [f'content pins: {x}' for x in pf[:5]]
    for rel, h in sorted(m['files'].items()):
        p = ds / rel
        if not p.exists() or fsha(p) != h:
            f.append(f'manifest: {rel} missing or changed')
    for rel in sorted(set(v2.dataset_files(ds)) - set(m['files'])):
        f.append(f'manifest: unlisted {rel}')
    for t, h in sorted(m['tools'].items()):
        if not (Path(root) / t).exists() or fsha(Path(root) / t) != h:
            f.append(f'tool changed: {t}')
    for t, h in sorted(m['inputs'].items()):
        if not (Path(root) / t).exists() or fsha(Path(root) / t) != h:
            f.append(f'pinned input changed: {t}')
    for t, h in sorted((m.get('inherited') or {}).get('files', {}).items()):
        if m['files'].get(t) != h:
            f.append(f'inherited file differs from v5: {t}')
    rep['steps'].append('manifest')
    ck_ok = Path(checkpoint).exists() and S0.sha_file(checkpoint) == (m.get('checkpoint') or {}).get('sha256')
    rep['checkpoint'] = {'present': Path(checkpoint).exists(), 'sha256_equal': ck_ok}
    stores = [store] if store else []
    shas = [r['sha256'] for r in v2.read_gz(ds / 'raw/tx_bodies.jsonl.gz')]
    idx, n = v2.store_index(stores, shas)
    full = n == len(shas) and idx == m['tierB_store']['tx_index_sha256'] and ck_ok
    rep['store'] = {'tx_bodies_present': n, 'tx_bodies_listed': len(shas), 'index_equal': idx == m['tierB_store']['tx_index_sha256']}
    rep['steps'].append('store')
    exp = rederived(m['files'])
    if (ds / 'replay/expected.sha256').read_text() != ''.join(f'{h}  {k}\n' for k, h in sorted(exp.items())):
        f.append('expected.sha256 differs from the manifest')
    rd = {'expected': len(exp), 'equal': 0, 'mismatch': [], 'missing': [], 'extra': [], 'mode': 'full' if full else 'partial'}
    if full and not pf:
        work = Path(tempfile.mkdtemp(prefix='v6r_'))
        try:
            out = derive(ds, stores, work / 'out', work, root, checkpoint)
        finally:
            shutil.rmtree(work, ignore_errors=True)
        out = {k: x for k, x in out.items() if k.startswith('derived/') and k not in CLASS_FILES}
        for k, h in sorted(exp.items()):
            if k not in out:
                rd['missing'].append(k)
            elif sha(out[k]) != h:
                rd['mismatch'].append(k)
            else:
                rd['equal'] += 1
        rd['extra'] = sorted(set(out) - set(exp))
        rd['rederived'] = len(out)
        if rd['mismatch'] or rd['missing'] or rd['extra']:
            f.append(f"re-derive: {len(rd['mismatch'])} mismatch, {len(rd['missing'])} missing, {len(rd['extra'])} extra")
    else:
        rd['rederived'] = 0
        rd['mode'] = 'partial'
        why = ('content pins differ (no re-derivation)' if pf else 'the S0 checkpoint is missing or differs' if not ck_ok
               else 'the tier B store is missing tx bodies')
        f.append('mode partial: ' + why)
    rep['rederive'] = rd
    rep['steps'].append('rederive')
    rep['tools_sha256'] = {t: (fsha(Path(root) / t) if (Path(root) / t).exists() else 'missing') for t in TOOLS}
    rep['result'] = 'PASS' if not f else 'FAIL'
    return rep


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest='cmd', required=True)
    for c in ('build', 'manifest'):
        p = sp.add_parser(c); p.add_argument('--dataset', default='forensics/r31'); p.add_argument('--store', default=str(DEFAULT_STORE))
        p.add_argument('--checkpoint', default=str(S0.DEFAULT_CHECKPOINT))
        if c == 'build':
            p.add_argument('--raw-from', required=True)
    p = sp.add_parser('replay'); p.add_argument('dataset'); p.add_argument('--store'); p.add_argument('--record'); p.add_argument('--report')
    p.add_argument('--checkpoint', default=str(S0.DEFAULT_CHECKPOINT))
    a = ap.parse_args(argv)
    if a.cmd == 'replay':
        rep = replay(a.dataset, a.store, checkpoint=a.checkpoint)
        txt = v2.dumps(rep)
        if a.report:
            Path(a.report).write_text(txt)
        if a.record:
            import replay as v1replay  # the one record writer (G28 reads it)
            v1replay.record_run(a.record, txt, rep)
        sys.stdout.write(txt)
        print(f"v6 replay {rep['result']} mode={rep['rederive']['mode']} report_sha256={sha(txt.encode())}", file=sys.stderr)
        return 0 if rep['result'] == 'PASS' else 5
    {'build': cmd_build, 'manifest': cmd_manifest}[a.cmd](a)
    return 0


if __name__ == '__main__':
    sys.exit(main())
