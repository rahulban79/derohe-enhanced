#!/usr/bin/env python3
"""R36 B213: the HF3 proof-ring-state overlay (rft §7 B213). Outcomes only; r25 stays sealed.

Dataset v1 (forensics/r25/derived/hf3.json) grades the 75 HF3-table TXIDs: 2 at E1 (the current verifier re-run against
held ring state: 414f79b8 pass, 0045a6d4 fail) and 73 at E2 (ring state not held). 58 of the 73 reference a block at
or above 7,467,515, the top of the held replaywall archive; a fresh a2 replay 7,467,516..7,498,540 from that archive
(run E: the 5th reproduction of run C, end root = our treehash) holds the balance tree at every one of those topos.

`verify` runs the decoder's own verify mode (tools/forensics extract.go verifyTx: the current verifier WITHOUT the HF3
cache, against the state version of the reference topo) for every table TXID whose reference block is in the run-E
store (topo record id == the tx's ref_blid), on an APFS CLONE of that store, and writes one outcome line per TXID
(result pass/fail/not_decidable/error, the failed-check name, the state version and root) to --out.
`overlay` (pure) turns v1's grades and those outcome lines into the overlay: a TXID moves E2 -> E1 only when it was E2,
its ref is >= 7,467,515 and the run-E verdict is pass or fail; every other row keeps v1's grade; groups and carriers are
never changed and E1 + E2 == 75.

  python3 -I harness/forensics/hf3_overlay_r36.py verify --store CLONE/mainnet --decoder BIN --out FILE [--dataset forensics/r25]
  python3 -I harness/forensics/hf3_overlay_r36.py overlay --checks FILE [--out FILE]
Read-only towards every store (the clone is opened by the decoder O_RDWR, the reason it must be a clone); no network.
"""
import argparse, json, os, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE))
import extract as X  # noqa: E402  (the R25 extract helpers: run_helper, guard_copy; pinned, used, never edited)

V1 = 'forensics/r25'
ARCHIVE_TOP = 7467515
TABLE = 75
OUT = 'harness/runtime/r36_b213_hf3_overlay.json'


def topo_records(store):
    """{topo: (blid, state_version, height)} of the committed records of a node datadir's topo.map (storetopo.go)"""
    b = (Path(store) / 'topo.map').read_bytes()
    out = {}
    for i in range(len(b) // 48):
        r = b[48 * i:48 * i + 48]
        if r[:32] != bytes(32):
            sv, h = struct.unpack('<QQ', r[32:])
            out[i] = (r[:32].hex(), sv, h)
    return out


def table_rows(root=ROOT):
    """the 75 table rows of v1 (hf3.json) joined with v1's decode of each body (ref height and block)"""
    hf = json.loads((Path(root) / V1 / 'derived/hf3.json').read_text())
    import gzip
    dec = {json.loads(l)['txid']: json.loads(l) for l in gzip.decompress((Path(root) / V1 / 'derived/extract/txs.jsonl.gz')
                                                                         .read_bytes()).decode().splitlines() if l.strip()}
    return [dict(r, ref_height=dec[r['txid']]['ref_height'], ref_blid=dec[r['txid']]['ref_blid'],
                 tx_type=dec[r['txid']]['tx_type']) for r in hf['rows']]


def verify(store, decoder, root=ROOT):
    store = X.guard_copy(store)
    bal = store / 'balances'
    X.guard_copy(bal)
    recs = topo_records(store)
    env = dict(os.environ, FORENSICS_STORE_COPY_OK=str(bal))
    out = []
    for r in sorted(table_rows(root), key=lambda x: x['txid']):
        row = {'txid': r['txid'], 'ref_height': r['ref_height'], 'tx_type': r['tx_type']}
        rec = recs.get(r['ref_height'])          # topo == height in the window (raw/provenance.json summary)
        if r['ref_height'] < ARCHIVE_TOP or rec is None or rec[0] != r['ref_blid']:
            row.update(result='not_decidable', reason=('reference below the run-E range (archive top 7,467,515)' if r['ref_height'] < ARCHIVE_TOP
                                                       else 'the run-E store holds no record of the reference block'))
            out.append(row)
            continue
        p = Path(root) / V1 / 'raw' / 'blobs' / r['body_sha256']
        o = X.run_helper(decoder, [{'kind': 'verify', 'path': str(p), 'balances': str(bal), 'version': rec[1]}], env)[0]
        if not o.get('ok'):
            row.update(result='error', reason=str(o.get('error', '?'))[:200])
        else:
            v = o['verdict']
            row.update(result=v.split(':')[0], reason=v.split(':', 1)[1] if ':' in v else 'every check passed',
                       state_version=rec[1], state_root=o.get('state_root'), checks=o.get('checks'),
                       hf3_cache_bypassed=o.get('hf3_cache_bypassed'))
        out.append(row)
    return out


def overlay(rows, checks):
    """the overlay from v1's table rows and the run-E outcome lines (pure)"""
    ck = {c['txid']: c for c in checks}
    out, moved = [], 0
    for r in sorted(rows, key=lambda x: x['txid']):
        c = ck.get(r['txid']) or {}
        g = r['evidence_grade']
        new = {'txid': r['txid'][:8], 'group': r['group'], 'carriers': r['carriers'], 'ref_height': r['ref_height'],
               'v1_grade': g, 'v1_verifier': r['proof_current_verifier']}
        decided = c.get('result') in ('pass', 'fail')
        if g == 'E2' and r['ref_height'] >= ARCHIVE_TOP and decided:
            new.update(grade='E1', verifier=c['result'], reason=c.get('reason'), state_version=c.get('state_version'),
                       source='run E (a2 replay to our treehash) state at the reference topo')
            moved += 1
        else:
            new.update(grade=g, verifier=r['proof_current_verifier'], source='v1 (forensics/r25/derived/hf3.json)')
            if g == 'E2' and r['ref_height'] >= ARCHIVE_TOP:
                new['run_e'] = c.get('result', 'missing')
        out.append(new)
    e1 = sum(1 for x in out if x['grade'] == 'E1')
    e2 = sum(1 for x in out if x['grade'] == 'E2')
    target = [x for x in out if x['v1_grade'] == 'E2' and x['ref_height'] >= ARCHIVE_TOP]
    vc = {}
    for x in out:
        if x['grade'] == 'E1':
            vc[x['verifier']] = vc.get(x['verifier'], 0) + 1
    return {'kind': 'r36_b213_hf3_overlay', 'row': 'B213', 'base': V1 + '/derived/hf3.json',
            'counts': {'rows': len(out), 'E1': e1, 'E2': e2, 'moved_E2_to_E1': moved, 'target_ref_ge_7467515': len(target),
                       'target_decided': sum(1 for x in target if x['grade'] == 'E1'),
                       'stay_E2_below_archive': sum(1 for x in out if x['grade'] == 'E2' and x['ref_height'] < ARCHIVE_TOP),
                       'E1_verifier': dict(sorted(vc.items()))},
            'invariant_E1_plus_E2_eq_75': e1 + e2 == TABLE == len(out),
            'rows': out}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest='cmd', required=True)
    p = sp.add_parser('verify'); p.add_argument('--store', required=True); p.add_argument('--decoder', required=True)
    p.add_argument('--out', required=True)
    p = sp.add_parser('overlay'); p.add_argument('--checks', required=True); p.add_argument('--out', default=str(ROOT / OUT))
    a = ap.parse_args(argv)
    if a.cmd == 'verify':
        rows = verify(a.store, a.decoder)
        Path(a.out).write_text(''.join(json.dumps(r, sort_keys=True, separators=(',', ':')) + '\n' for r in rows))
        import collections
        print(json.dumps(collections.Counter(r['result'] for r in rows)))
        return 0
    checks = [json.loads(l) for l in Path(a.checks).read_text().splitlines() if l.strip()]
    rec = overlay(table_rows(), checks)
    Path(a.out).write_text(json.dumps(rec, indent=1, sort_keys=True) + '\n')
    print(json.dumps(rec['counts']))
    return 0 if rec['invariant_E1_plus_E2_eq_75'] else 6


if __name__ == '__main__':
    sys.exit(main())
