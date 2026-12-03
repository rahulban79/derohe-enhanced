#!/usr/bin/env python3
"""R36 B202 KAT: the single-carrier second-source fetch (harness/forensics/b202_single_carrier_r36.py) on a fixture.
No network: the "served" response is built from the bodies held in git (forensics/r25/raw/blobs).
  K1 the 8 single-carrier TXIDs are the 75 table TXIDs less the 67 multi-block ones
  K2 the request is a POST with Content-Type application/json, method DERO.GetTransaction, the 8 TXIDs and nothing else
  K3 all 8 served and equal -> coverage 75/75, different 0
  K4 one TXID unserved -> coverage stays 67/67 (a missing fetch is never counted equal)
  K5 a served copy with the same TXID but different bytes -> counted different, never equal
  K6 a copy whose TXID does not re-derive is not a second source (txid-mismatch/undecodable)
  K7 an endpoint error -> every row unserved, the error class only (no URL) in the record
Planted defects: one per condition (each anchor occurs exactly once in the module).
  python3 -I harness/kat/test_b202_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, json, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/forensics/b202_single_carrier_r36.py'
sys.path.insert(0, str(ROOT / 'harness/forensics'))
B97 = json.loads((ROOT / 'harness/runtime/r29_b97_holders.json').read_text())
URL = 'http://fixture.invalid/json_rpc'


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'kb202_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def body(h):
    return (ROOT / 'forensics/r25/raw/blobs' / h).read_bytes()


def resp(hexes):
    return {'jsonrpc': '2.0', 'id': '1', 'result': {'txs_as_hex': hexes, 'status': 'OK'}}


def kats(m):
    out = []
    held = m.single_carrier(ROOT)
    out.append(('K1 8 single-carrier TXIDs', len(held) == 8 and '0045a6d4c51a8578b6c97f2b376415653583505f21032eb6a808cd1643a300a7' in held,
                len(held)))
    req = m.make_request(URL, {'jsonrpc': '2.0', 'id': '1', 'method': 'DERO.GetTransaction', 'params': {'txs_hashes': list(held)}})
    rb = json.loads(req.data)
    out.append(('K2 POST application/json GetTransaction(8)', req.get_method() == 'POST'
                and req.get_header('Content-type') == 'application/json' and rb['method'] == 'DERO.GetTransaction'
                and rb['params']['txs_hashes'] == list(held), (req.get_method(), req.get_header('Content-type'))))
    good = [body(h).hex() for h in held.values()]
    rec = m.record(held, resp(good), now=lambda: 'T')
    cov = m.coverage(B97, rec)
    out.append(('K3 all equal -> 75/75', rec['counts']['equal'] == 8 and cov['den'] == 75 and cov['num'] == 75
                and cov['different'] == 0, (rec['counts'], cov)))
    miss = m.record(held, resp(good[:7] + ['']), now=lambda: 'T')
    cm = m.coverage(B97, miss)
    out.append(('K4 one unserved -> 67/67', miss['counts']['unserved'] == 1 and cm['den'] == 67 and cm['num'] == 67, cm))
    b = body(list(held.values())[2])
    alt = good[:2] + [(b[:-1] + bytes([b[-1] ^ 1])).hex()] + good[3:]
    d = m.record(held, resp(alt), now=lambda: 'T')
    cd = m.coverage(B97, d)
    out.append(('K5 same TXID other bytes -> different', d['counts']['different'] == 1 and d['counts']['equal'] == 7
                and cd['different'] == 1 and d['rows'][2]['equal'] is False, (d['counts'], cd)))
    bad = good[:1] + [good[1][:-2]] + [good[0]] + good[3:]
    x = m.record(held, resp(bad), now=lambda: 'T')
    out.append(('K6 no TXID re-derivation -> not a source', x['counts']['served_ok'] == 6
                and x['counts']['undecodable'] + x['counts']['txid-mismatch'] == 2 and m.coverage(B97, x)['den'] == 67, x['counts']))
    e = m.record(held, None, error=OSError(f'cannot reach {URL}'), now=lambda: 'T')
    out.append(('K7 endpoint error -> unserved, no URL', e['counts']['unserved'] == 8 and URL not in json.dumps(e)
                and m.coverage(B97, e)['den'] == 67 and e['error'] == 'OSError', e['counts']))
    out.append(('K7 the record never holds the URL or a body', URL not in json.dumps(rec) and good[0] not in json.dumps(rec), 'ok'))
    return out


MUTANTS = [
    ("    hf = {x['id']: x['sha256'] for x in prov['tx_objects'] if x.get('hf3') and x.get('class') == 'RAW'}\n",
     "    hf = {x['id']: x['sha256'] for x in prov['tx_objects'] if x.get('class') == 'RAW'}\n", 'K1: every RAW tx taken as a table TXID'),
    ("headers={'Content-Type': 'application/json'})", "headers={})", 'K2: no Content-Type'),
    ("method='POST',", "method='GET',", 'K2: a GET'),
    ("    served = [r for r in rows if r.get('check') == 'ok' and 'served_sha256' in r]\n",
     "    served = [dict(r, equal=r.get('equal', True)) for r in rows if r.get('check') in ('ok', 'unserved')]\n",
     'K4: a missing fetch counted as equal'),
    ("            cnt['equal' if s == held[t] else 'different'] += 1\n", "            cnt['equal'] += 1\n", 'K5: a different body counted equal'),
    ("'different': diff + sum(1 for r in served if not r['equal']),", "'different': diff,", 'K5: coverage drops a different body'),
    ("        v = B97.check_copy(t, h, txid_fn)\n", "        v = 'ok' if h else 'unserved'\n", 'K6: TXID re-derivation skipped'),
    ("'error': type(error).__name__ if error is not None else None,", "'error': str(error) if error is not None else None,",
     'K7: the error text (with the URL) written'),
    ("    if rec and len(rows) == TABLE - (den or 0) and len(served) == len(rows):\n",
     "    if rec and len(served) > 0:\n", 'K4: a partial record lifts the denominator'),
]


def main():
    res = kats(load())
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
    print(f'r36 B202 single-carrier KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
