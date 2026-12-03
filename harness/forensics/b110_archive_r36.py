#!/usr/bin/env python3
"""R36 B110: SC payouts of the window's SC txs below run C (rft §7 B110), from held state only. Counts and sums only.

The window's 199 SC txs (forensics/r30/derived/txs.jsonl.gz) split at the held archive (r29 B110 split):
  A  32 txs carried at 7,453,291..7,467,515: the replaywall archive holds the state before and after every block (seeded
     by tools/forensics/a2 seed-archive from an APFS clone; its 7,467,515 state is the seed of runs C/D/E, whose replay
     ends at our own treehash). tools/emission-audit -archive -sc-blocks-out on a second clone exports one line per
     SC block; b110_sc_payouts_r29.join gives the figure, exact only when every carrier block has an exact verdict.
  B  57 txs carried at or below 7,453,290 (all inside the window, from 7,415,466): no state before them is held (a2
     TreeSection at 7,415,465 BLOCKED, derived/a2.json; a replay from genesis stops at wall 1). Their payouts are BOUNDED
     by conservation of each SC's DERO balance: every DERO balance change of an SC comes from an SC tx addressed to it
     (deposit in, payout out), and the window holds every tx of every block (raw/missing_txs.json: 0 missing). So for
     the SCs S the 57 address, over 7,415,466..7,453,290:  payouts = Σ bal_S(7,415,465) + deposits − Σ bal_S(7,453,290)
     − destroyed deposits. bal(7,453,290) is read from the archive state (installcensus -balances-at), deposits from
     the bodies; bal(7,415,465) is 0 for an SC installed inside the window (its install deposit is read too) and
     unknown otherwise. Per SC: an in-window SC gives an exact value; a pre-window SC gives a lower bound
     max(0, deposits − bal_end) and no upper bound. The figure is exact only if every SC is in-window.

  python3 -I harness/forensics/b110_archive_r36.py build --sc-blocks F --rows F --balances F --seed F [--out FILE]
Read-only; no network.
"""
import argparse, gzip, json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE))
import b110_sc_payouts_r29 as B29  # noqa: E402  (the r29 join, reused unchanged)

OUT = 'harness/runtime/r36_b110_archive_sc_payouts.json'
TXS = 'forensics/r30/derived/txs.jsonl.gz'
A = (7453291, 7467515)
B_HI = 7453290
SEED_ROOT = 'd3345594b8bb324b60940c0bea625c57567f09ac889704dba57935de407bd324'


def part_a(sc, blocks):
    f = B29.join(sc, blocks, A[0], A[1])
    f['id'], f['label'] = 'dc3-archive-sc-payouts', 'SC payouts (plaintext DERO paid by SCs into accounts), held archive range'
    f['scope'] = {'heights': list(A), 'state': 'replaywall archive (seed of runs C/D/E; their replay ends at our treehash)'}
    f.pop('below_run_c', None)
    return f


def part_b(rows, bal):
    """the bound over the SC txs at or below B_HI from the installcensus rows and the balances at B_HI (pure)"""
    lo = [r for r in rows if r['carrier_height'] <= B_HI]
    installed_here = {r['scid'] for r in lo if r.get('action') == 'install' and r.get('class') == 'installed'}
    per = []
    for s in sorted({r.get('scid') for r in lo if r.get('scid')}):
        txs = [r for r in lo if r.get('scid') == s]
        dep = sum(int(r.get('deposit') or 0) for r in txs)
        destroyed = sum(int(r.get('deposit') or 0) for r in txs if r.get('class') == 'init_fail')
        b = bal.get(s) or {}
        if b.get('present') is not True:
            per.append({'scid': s[:8], 'txs': len(txs), 'kind': 'no balance read', 'value': 'pending', 'lower': 0})
            continue
        end = int(b['balance'])
        if s in installed_here:
            v = dep - end - destroyed
            per.append({'scid': s[:8], 'txs': len(txs), 'kind': 'installed in the window (start balance 0)', 'deposits': dep,
                        'balance_end': end, 'value': v, 'lower': v, 'upper': v})
        else:
            per.append({'scid': s[:8], 'txs': len(txs), 'kind': 'installed before the window (start balance not held)',
                        'deposits': dep, 'balance_end': end, 'value': 'pending', 'lower': max(0, dep - end - destroyed),
                        'upper': 'unbounded: balance at 7,415,465 not held'})
    unaddressed = sum(1 for r in lo if not r.get('scid'))
    exact = all(isinstance(p['value'], int) for p in per) and unaddressed == 0
    lower = sum(p['lower'] for p in per)
    return {'id': 'dc3-below-archive-sc-payouts', 'class': 'DC3', 'unit': 'atomic DERO',
            'label': 'SC payouts of the window SC txs at or below 7,453,290 (no state before them is held)',
            'scope': {'heights': [7415466, B_HI], 'txs': len(lo)},
            'value': lower if exact else 'pending', 'lower_bound': lower,
            'upper_bound': lower if exact else 'unbounded: the start balances of SCs installed before the window are not held',
            'bound_type': 'exact' if exact else 'lower-bound',
            'coverage': {'scs': {'num': sum(1 for p in per if isinstance(p['value'], int)), 'den': len(per)},
                         'txs': {'num': sum(p['txs'] for p in per if isinstance(p['value'], int)), 'den': len(lo)}},
            'txs_without_scid': unaddressed, 'per_sc': per,
            'evidence': ('conservation of each SC DERO balance over 7,415,466..7,453,290 (every window tx held: '
                         'forensics/r30/raw/missing_txs.json missing 0); balances at 7,453,290 from the archive state '
                         '(installcensus -balances-at); deposits and install outcomes from installcensus over the bodies'),
            'moves_when': 'a state at 7,415,465 is held (an archive node or a TreeSection fetch, derived/a2.json BLOCKED)'}


def build(sc, blocks, rows, bal, seed):
    ok = seed.get('top_root') == SEED_ROOT and seed.get('top_topo') == A[1]
    a, b = part_a(sc, blocks), part_b(rows, bal)
    if not ok:
        a['value'], a['bound_type'] = 'pending: archive seed not the dataset seed', 'unbounded'
        b['value'], b['bound_type'], b['lower_bound'] = 'pending: archive seed not the dataset seed', 'unbounded', 'pending'
    return {'kind': 'r36_b110_archive_sc_payouts', 'row': 'B110', 'seed_root_equal': ok, 'archive': a, 'below_archive': b,
            'window_sc_txs': len(sc), 'split': {'archive': a['coverage']['txs']['den'], 'below': b['scope']['txs'],
                                                'run_c': sum(1 for r in sc if r['carrier_height'] > A[1])}}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest='cmd', required=True)
    p = sp.add_parser('build')
    for k in ('--sc-blocks', '--rows', '--balances', '--seed'):
        p.add_argument(k, required=True)
    p.add_argument('--out', default=str(ROOT / OUT))
    a = ap.parse_args(argv)
    J = lambda f: [json.loads(l) for l in Path(f).read_text().splitlines() if l.strip()]
    sc = B29.sc_txs((ROOT / TXS).read_bytes())
    blocks = {r['height']: r for r in J(a.sc_blocks)}
    bal = {r['scid']: r for r in J(a.balances)}
    rec = build(sc, blocks, J(a.rows), bal, json.loads(Path(a.seed).read_text()))
    Path(a.out).write_text(json.dumps(rec, indent=1, sort_keys=True) + '\n')
    print(json.dumps({'archive': [rec['archive']['value'], rec['archive']['bound_type']],
                      'below': [rec['below_archive']['lower_bound'], rec['below_archive']['bound_type']], 'split': rec['split']}))
    return 0


if __name__ == '__main__':
    sys.exit(main())
