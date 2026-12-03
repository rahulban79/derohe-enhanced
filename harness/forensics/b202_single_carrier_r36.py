#!/usr/bin/env python3
"""R36 B202 residual (2): a second-source body fetch for the 8 single-carrier HF3-table TXIDs (rft §7 B202).

The 75 TXIDs of the HF3 exemption table split into 67 carried by more than one RAW block (their second holders are
the r29 B97 census, harness/runtime/r29_b97_holders.json) and 8 carried by one block only ("single carrier": the 75
hf3 tx objects of forensics/r25/raw/provenance.json less the multi-block rows of forensics/r30/derived/inclusions.json).
This tool asks ONE node, named by URL on the command line, for those 8 bodies with a single read-only
DERO.GetTransaction call (Content-Type application/json, txs_hashes = the 8 TXIDs), keeps a served body only when the
auditor's own Keccak-256 TXID of its core statement equals the TXID asked for (b97 check iii), and compares the
served body's SHA-256 with the body we hold (RAW, forensics/r25). The record holds counts, TXID prefixes and SHA-256
values only: never the URL, never a body.

  python3 -I harness/forensics/b202_single_carrier_r36.py list
  python3 -I harness/forensics/b202_single_carrier_r36.py fetch --url URL [--out harness/runtime/r36_b202_single_carrier.json]
  python3 -I harness/forensics/b202_single_carrier_r36.py coverage [--record FILE]
`fetch` is the only network step (one POST); `list` and `coverage` are offline.
"""
import argparse, datetime, hashlib, json, sys, urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE))
import b97_holders_r29 as B97  # noqa: E402  (check_copy: the auditor's own decoder and Keccak)

OUT = 'harness/runtime/r36_b202_single_carrier.json'
PROV = 'forensics/r25/raw/provenance.json'
INCL = 'forensics/r30/derived/inclusions.json'
B97REC = 'harness/runtime/r29_b97_holders.json'
TABLE = 75


def single_carrier(root=ROOT):
    """{txid: held body sha256} of the HF3-table TXIDs with one carrier block (pure over the dataset files)"""
    prov = json.loads((Path(root) / PROV).read_text())
    inc = json.loads((Path(root) / INCL).read_text())
    multi = {r['txid'] for r in inc.get('rows') or [] if len(r.get('heights') or []) > 1}
    hf = {x['id']: x['sha256'] for x in prov['tx_objects'] if x.get('hf3') and x.get('class') == 'RAW'}
    if len(hf) != TABLE:
        raise ValueError(f'refused: {len(hf)} RAW HF3-table bodies, not {TABLE}')
    return {t: h for t, h in sorted(hf.items()) if t not in multi}


def make_request(url, body):
    return urllib.request.Request(url, data=json.dumps(body).encode(), method='POST',
                                  headers={'Content-Type': 'application/json'})


def http_post(url, body, timeout=60):
    with urllib.request.urlopen(make_request(url, body), timeout=timeout) as r:
        return json.loads(r.read(64 << 20))


def compare(held, resp, txid_fn=B97.txid_of):
    """rows and counts for one GetTransaction response against the held bodies (pure)"""
    txids = list(held)
    res = (resp or {}).get('result') or {}
    hexes = list(res.get('txs_as_hex') or [])
    hexes += [''] * (len(txids) - len(hexes))
    rows, cnt = [], {'asked': len(txids), 'served_ok': 0, 'equal': 0, 'different': 0, 'unserved': 0, 'bad-hex': 0,
                     'txid-mismatch': 0, 'undecodable': 0}
    for t, h in zip(txids, hexes[:len(txids)]):
        v = B97.check_copy(t, h, txid_fn)
        row = {'txid': t[:8], 'check': v, 'held_sha256': held[t]}
        if v == 'ok':
            s = hashlib.sha256(bytes.fromhex(h)).hexdigest()
            row['served_sha256'], row['equal'] = s, s == held[t]
            cnt['served_ok'] += 1
            cnt['equal' if s == held[t] else 'different'] += 1
        else:
            cnt[v] += 1
        rows.append(row)
    return rows, cnt


def record(held, resp, error=None, now=None, txid_fn=B97.txid_of):
    rows, cnt = compare(held, resp, txid_fn) if error is None else ([{'txid': t[:8], 'check': 'unserved', 'held_sha256': h}
                                                                       for t, h in held.items()], None)
    if cnt is None:
        cnt = {'asked': len(held), 'served_ok': 0, 'equal': 0, 'different': 0, 'unserved': len(held), 'bad-hex': 0,
               'txid-mismatch': 0, 'undecodable': 0}
    return {'kind': 'r36_b202_single_carrier', 'row': 'B202',
            'fetched_at': (now or (lambda: datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')))(),
            'source': 'one public node named on the command line (URL not recorded)', 'class': 'EXT (served copy) vs RAW (held)',
            'method': 'DERO.GetTransaction txs_hashes = the 8 single-carrier TXIDs (one read-only POST)',
            'error': type(error).__name__ if error is not None else None, 'counts': cnt, 'rows': rows}


def coverage(b97, rec):
    """dc1-two-bodies coverage with the B202 record: den 75 only when the record answers all 8 single-carrier TXIDs
    with a verified copy; otherwise the r30 figure (den = the multi-block TXIDs). Pure."""
    c = ((b97 or {}).get('census') or {}).get('counts') or {}
    num, den, diff = c.get('two_plus_holders'), c.get('txids'), c.get('different')
    rows = (rec or {}).get('rows') or []
    served = [r for r in rows if r.get('check') == 'ok' and 'served_sha256' in r]
    if rec and len(rows) == TABLE - (den or 0) and len(served) == len(rows):
        return {'num': num + len(served), 'den': TABLE, 'different': diff + sum(1 for r in served if not r['equal']),
                'second_source': 'complete: every table TXID compared against a second copy'}
    missing = len(rows) - len(served) if rec else TABLE - (den or 0)
    return {'num': num, 'den': den, 'different': diff,
            'second_source': f'{missing} single-carrier TXIDs without a verified second copy (pending, never counted equal)'}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest='cmd', required=True)
    sp.add_parser('list')
    p = sp.add_parser('fetch'); p.add_argument('--url', required=True); p.add_argument('--out', default=str(ROOT / OUT))
    p = sp.add_parser('coverage'); p.add_argument('--record', default=str(ROOT / OUT))
    a = ap.parse_args(argv)
    held = single_carrier()
    if a.cmd == 'list':
        print(json.dumps({'single_carrier': len(held), 'txids': list(held)}, indent=1))
        return 0
    if a.cmd == 'coverage':
        rec = json.loads(Path(a.record).read_text()) if Path(a.record).exists() else None
        print(json.dumps(coverage(json.loads((ROOT / B97REC).read_text()), rec), indent=1))
        return 0
    body = {'jsonrpc': '2.0', 'id': '1', 'method': 'DERO.GetTransaction', 'params': {'txs_hashes': list(held)}}
    try:
        rec = record(held, http_post(a.url, body))
    except Exception as e:  # noqa: BLE001  (an endpoint error is recorded, never fatal; the URL is never written)
        rec = record(held, None, error=e)
    Path(a.out).write_text(json.dumps(rec, indent=1, sort_keys=True) + '\n')
    print(json.dumps(rec['counts']))
    return 0 if rec['counts']['served_ok'] == len(held) else 4


if __name__ == '__main__':
    sys.exit(main())
