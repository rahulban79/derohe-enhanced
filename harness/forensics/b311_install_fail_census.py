#!/usr/bin/env python3
"""R36 B311: census of failed SC installs in held data (rft §7 B311; child GT-B156's B311 part). Counts and amounts only.

Two held sources:
  window   every SC tx of the HF3 window dataset (forensics/r30/derived/txs.jsonl.gz, 199 SC txs), classified by
           tools/forensics/installcensus against an APFS clone of the replayed window state whose end root is our own
           treehash at 7,498,540 (a2 replay end_state_match). The SCID of an install is its TXID, so "no SC meta key at
           the end state" means the install never took effect, whatever its carrier height (the end state holds the
           whole SC meta tree, not only the window's part).
  gt       our own mainnet installs (harness/runtime/gt_contracts_mainnet.json): `installed` is the DERO.GetSC read of
           each SCID at the record's height.
Classes (installcensus): installed, init_fail (parses, nothing installed: the install case returns before ErrorRevert,
the DERO deposit is destroyed and the fee kept: B311), parse_fail (ErrorRevert: refunded to the signer when the ring is
2, otherwise reverted to the zero signer), no_code, not_install (an SC call or no SC_ACTION: never an install).

  python3 -I harness/forensics/b311_install_fail_census.py build --rows ROWS.jsonl --replay SUMMARY.json \
      [--gt harness/runtime/gt_contracts_mainnet.json] [--out harness/runtime/r36_b311_install_fail_census.json]
Read-only; no network; writes only --out.
"""
import argparse, hashlib, json, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
OUT = 'harness/runtime/r36_b311_install_fail_census.json'
GT = 'harness/runtime/gt_contracts_mainnet.json'
CLASSES = ('installed', 'init_fail', 'parse_fail', 'no_code', 'not_decidable_no_state', 'not_install', 'error')
EXPECT_ROOT = 'ca11cc2106c86d9db9a92dcd8627eae52ab09bdc27f10abd5a0eebab4d9019f7'


def window(rows):
    """per-class counts, deposits and fees over the installcensus rows (pure)"""
    out = {c: {'txs': 0, 'deposit': 0, 'fee': 0} for c in CLASSES}
    installs = 0
    for r in rows:
        c = r['class']
        if c not in out:
            raise ValueError(f'unknown class {c!r}')
        if c != 'not_install' and r.get('action') != 'install' and c != 'error':
            raise ValueError(f'class {c} on a non-install row')
        out[c]['txs'] += 1
        out[c]['deposit'] += int(r.get('deposit') or 0)
        out[c]['fee'] += int(r.get('fee') or 0)
        installs += r.get('action') == 'install'
    failed = [r for r in rows if r['class'] in ('init_fail', 'parse_fail', 'no_code')]
    pf = [r for r in rows if r['class'] == 'parse_fail']
    return {'sc_txs': len(rows), 'installs': installs, 'by_class': out,
            'failed_installs': len(failed),
            'destroyed_deposit_init_fail': out['init_fail']['deposit'],
            'parse_fail_refund_ring2': sum(int(r.get('deposit') or 0) for r in pf if r.get('ring_size') == 2),
            'parse_fail_zero_signer_ring_gt2': sum(int(r.get('deposit') or 0) for r in pf if r.get('ring_size') != 2),
            'fees_kept_failed': sum(int(r.get('fee') or 0) for r in failed),
            'undecided': out['not_decidable_no_state']['txs'] + out['error']['txs'],
            'failed_txids_sha256': hashlib.sha256(''.join(sorted(r['txid'] for r in failed)).encode()).hexdigest()}


def gt(rec):
    """our mainnet installs: installed per the GetSC read of the record (pure)"""
    cs = rec.get('contracts') or []
    ins = [c for c in cs if c.get('installed') is True]
    return {'installs': len(cs), 'installed': len(ins), 'failed_installs': len(cs) - len(ins),
            'destroyed_deposit': 'not applicable: no failed install' if len(ins) == len(cs) else 'pending: deposit of a failed GT install not in the record',
            'height': rec.get('height'), 'network': rec.get('network')}


def build(rows, replay, gtrec):
    ok = (replay.get('end_state_match') is True and replay.get('last_root') == EXPECT_ROOT
          and replay.get('stopped') == 'completed')
    w = window(rows)
    g = gt(gtrec)
    return {'kind': 'r36_b311_install_fail_census', 'row': 'B311',
            'window': {**w, 'scope': 'the 199 SC txs of the HF3 window dataset (carriers 7,423,093..7,496,841)',
                       'state': {'replay_end_state_match': ok, 'end_topo': replay.get('last_topo'),
                                 'end_root_prefix': (replay.get('last_root') or '')[:16],
                                 'class': 'DERIVED (node replay to our own treehash; installcensus over an APFS clone)'},
                       'exact': ok and w['undecided'] == 0},
            'gt_mainnet': g,
            'failed_installs_total': w['failed_installs'] + g['failed_installs'] if ok else 'pending: end state not checked',
            'destroyed_deposit_total': (w['destroyed_deposit_init_fail'] if ok else 'pending: end state not checked'),
            'tools': ['tools/forensics/installcensus/main.go', 'harness/forensics/b311_install_fail_census.py'],
            'note': 'counts, amounts and a digest of the failed TXIDs only; no TXIDs, keys or contract text'}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest='cmd', required=True)
    p = sp.add_parser('build')
    p.add_argument('--rows', required=True); p.add_argument('--replay', required=True)
    p.add_argument('--gt', default=str(ROOT / GT)); p.add_argument('--out', default=str(ROOT / OUT))
    a = ap.parse_args(argv)
    rows = [json.loads(l) for l in Path(a.rows).read_text().splitlines() if l.strip()]
    rec = build(rows, json.loads(Path(a.replay).read_text()), json.loads(Path(a.gt).read_text()))
    Path(a.out).write_text(json.dumps(rec, indent=1, sort_keys=True) + '\n')
    print(json.dumps({k: rec[k] for k in ('failed_installs_total', 'destroyed_deposit_total')}))
    return 0


if __name__ == '__main__':
    sys.exit(main())
