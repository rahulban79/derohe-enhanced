#!/usr/bin/env python3
"""pool_census.py — R33 GT-B35 (artifacts/dero-game-theory-rft.md §7): the gt_pool concentration alarm over epochs.

gt_pool stores, for every proven block, a count per miniblock KeyHash and epoch (`k<e>_<keyhash>`, `kn<e>`, `km<e>`;
gametheory/contracts/gt_pool.bas census()). One epoch of follow-mode proving holds too few miniblocks for the alarm
(research gametheory/research/r33_forensics_and_security.md: threshold 0.40 with >= 360 proven normal miniblocks), so
the counts are summed over every epoch the contract holds, read-only with DERO.GetSC, and the alarm is evaluated only
when the sample is large enough. The KeyHash is a miner key hash (public in every block); no address is resolved.
The census keys are the same in gt_pool v2 (R33) and v3 (R34). For a v3 pool (`ver` = 3) the inflow provenance is
reported too (R34 ALT-N3-a): per epoch the net entry-fee (Ff), sponsor (Fs) and rollover (Fr) parts of the pot, the
prover fees (Fp) and what was rolled out (Fo), and the totals inF/inS/outP/outC, so the entry-fee share of every pot
is read from the contract, not from a page.

  python3 -I harness/gametheory/pool_census.py --scid <pool scid> [--rpc 127.0.0.1:10102] [--out FILE]
                                              [--second-rpc 127.0.0.1:20102]
Exit 0 no alarm · 4 alarm · 3 sample too small · 2 bad input or refused (below a node floor, the nodes name different
blocks at the pinned topoheight) · 5 no contract installed under the SCID · 6 --second-rpc: the nodes differ.

R34 GT-B88 / GT-B90 (D-GT-75): the read is refused below the node floor (gtlib.node_floor). --second-rpc reads both nodes
at ONE pinned topoheight (pool_audit.shared_read_at: min(tips) - 8, refused below the max of both node floors) and the
record carries both nodes' values, the field-by-field diff and `match`; any difference is refused (exit 6).

R36 GT-B144: --generations reads EVERY installed pool generation of the private run states (v3 and v4; the SCIDs are
resolved from <GT_HOME>/runs/*/state.json, never typed or committed) and writes ONE record: the top level is the live
generation's census (the newest run; gt_fresh judges its epochs against the live pool's last proven epoch), and
`generations` lists each generation by run label, ver and sha256(SCID)[:12] with its own verdict. No 64-hex id enters the
record. With --second-rpc every generation is read on both nodes at one pinned topoheight.
  python3 -I harness/gametheory/pool_census.py --generations [--second-rpc 127.0.0.1:20102] [--out FILE]

r34c GT-B53: only the keys the census and the provenance read are fetched (keysprefix CENSUS_PREFIXES, in pages,
harness/gametheory/sc_node_read.py read_vars, all at one topoheight) instead of the whole contract, whose pr<h>
keys grow with every proven block; `installed` must be true.
"""
import argparse, json, re, sys, urllib.request
from pathlib import Path

# k<e>_<keyhash>, kn<e>, km<e> (census); F<x><e> (provenance per epoch); ver, inF/inS, outP/outC, burned (totals)
CENSUS_PREFIXES = ('k', 'F', 'ver', 'in', 'out', 'burned')

THRESHOLD, MIN_SAMPLE = 0.40, 360


def census(stringkeys):
    """{'epochs': [...], 'kn': n, 'counts': {keyhash: c}} summed over every epoch in the contract's variables."""
    counts, epochs = {}, set()
    for k, v in stringkeys.items():
        m = re.fullmatch(r'k(\d+)_([0-9a-f]{32})', k)
        if m:
            epochs.add(int(m.group(1)))
            counts[m.group(2)] = counts.get(m.group(2), 0) + int(v)
    return {'epochs': sorted(epochs), 'kn': sum(counts.values()), 'counts': counts}


def provenance(stringkeys):
    """v3 only (None for v2): {'epochs': {e: {Ff, Fs, Fr, Fp, Fo}}, 'totals': {inF, inS, outP, outC, burned},
    'entry_fee_share': Ff / (Ff + Fs) over every epoch (rollover is internal)}"""
    if int(stringkeys.get('ver', 2) or 2) < 3:
        return None
    eps = {}
    for k, v in stringkeys.items():
        m = re.fullmatch(r'F([fsrpo])(\d+)', k)
        if m:
            eps.setdefault(int(m.group(2)), {x: 0 for x in ('Ff', 'Fs', 'Fr', 'Fp', 'Fo')})['F' + m.group(1)] = int(v)
    tot = {k: int(stringkeys.get(k, 0) or 0) for k in ('inF', 'inS', 'outP', 'outC', 'burned')}
    ff, fs = sum(x['Ff'] for x in eps.values()), sum(x['Fs'] for x in eps.values())
    return {'epochs': {e: eps[e] for e in sorted(eps)}, 'totals': tot, 'entry_fee_share': round(ff / (ff + fs), 4) if ff + fs else None}


def verdict(c):
    top = sorted(c['counts'].values(), reverse=True)
    share = top[0] / c['kn'] if c['kn'] else 0.0
    state = 'sample too small' if c['kn'] < MIN_SAMPLE else ('ALARM' if share >= THRESHOLD else 'no alarm')
    return {'epochs': c['epochs'], 'miniblocks': c['kn'], 'keyhashes': len(top), 'top_share': round(share, 4),
            'top5': top[:5], 'threshold': THRESHOLD, 'min_sample': MIN_SAMPLE, 'state': state}


def _scread():
    """harness/gametheory/sc_node_read.py (r34c GT-B53), loaded by path: next to this file, else under the working
    directory or on sys.path (a KAT runs a mutated copy of this file from a temporary directory)"""
    import importlib.util as _iu
    here = Path(__file__).resolve().parent / 'sc_node_read.py'
    cands = [here, Path.cwd() / 'harness/gametheory/sc_node_read.py'] + [Path(x) / 'sc_node_read.py' for x in sys.path if x]
    sp = _iu.spec_from_file_location('sc_node_read', next((c for c in cands if c.is_file()), here))
    m = _iu.module_from_spec(sp)
    sp.loader.exec_module(m)
    return m


def _pa():
    """harness/gametheory/pool_audit.py (R34 GT-B87 shared_read_at / field_diff), loaded by path like _scread"""
    import importlib.util as _iu
    here = Path(__file__).resolve().parent / 'pool_audit.py'
    cands = [here, Path.cwd() / 'harness/gametheory/pool_audit.py'] + [Path(x) / 'pool_audit.py' for x in sys.path if x]
    sp = _iu.spec_from_file_location('pool_audit_census', next((c for c in cands if c.is_file()), here))
    m = _iu.module_from_spec(sp)
    sp.loader.exec_module(m)
    return m


def node_rpc(hostport, m, p):
    """one read-only JSON-RPC call to hostport (Content-Type application/json)"""
    q = {'jsonrpc': '2.0', 'id': 1, 'method': m}
    if p is not None:
        q['params'] = p
    req = urllib.request.Request(f'http://{hostport}/json_rpc', data=json.dumps(q).encode(), headers={'Content-Type': 'application/json'})
    d = json.load(urllib.request.urlopen(req, timeout=30))
    if 'error' in d:
        raise RuntimeError(f"{m}: {d['error'].get('message')}")
    return d['result']


def failover_rpc(hostport, m, p, log=None, gl=None):
    """R34 GT-B93: a single-node census read through gtlib.rpc_read (node 1, then node 2 on an error; logged with the
    node that answered) when hostport is node 1's default and the method a failover read (GetInfo / GetSC); anything
    else goes to hostport alone (node_rpc). The two-node mode (read_two) never uses this: it must read each node."""
    gl = gl or _pa()._gtl()
    if hostport == gl.READ_NODES[0] and m in gl.READ_FAILOVER_METHODS:
        return gl.rpc_read(m, p, log=log)
    return node_rpc(hostport, m, p)


def read_census(call, scid, topoheight=None, scr=None):
    """the census verdict (and v3 provenance) of the pool at one topoheight (None: the tip). call(method, params)."""
    scr = scr or _scread()
    sk = scr.read_vars(call, scid, prefixes=CENSUS_PREFIXES, topoheight=topoheight, strict=True)['stringkeys']
    v = verdict(census(sk))
    v['ver'] = int(sk.get('ver', 2) or 2)              # R36 GT-B144: the generation (2, 3, 4) the census was read from
    pv = provenance(sk)
    if pv:
        v['provenance'] = pv
    return v


def read_one(hostport, scid, call=None):
    """R34 GT-B88: the census at this node's tip, refused (gtlib.BelowFloor) when the tip lies under the node floor.
    R34 GT-B93: by default the reads fail over (failover_rpc) and read_at.answered_by names the node(s) that answered."""
    PA = _pa()
    log = None
    if call is None:
        log, gl = [], PA._gtl()
        call = lambda hp, m, p: failover_rpc(hp, m, p, log=log, gl=gl)   # noqa: E731
    info = call(hostport, 'DERO.GetInfo', None) or {}
    fl = PA.node_floor_of(info, hostport)
    if fl is not None:
        PA._gtl().floor_check(hostport, int(info['height']), floor=fl)
    v = read_census(lambda m, p: call(hostport, m, p), scid, int(info['topoheight']))
    v['read_at'] = {'topoheight': int(info['topoheight']), 'height': int(info['height']), 'floor': fl}
    if log is not None:
        v['read_at']['answered_by'] = sorted({str(e.get('node')) for e in log if e.get('ok')})
    return v


def read_two(n1, n2, scid, call=None, settle=None):
    """R34 GT-B90: the census on node 1 and node 2 at ONE pinned topoheight (pool_audit.shared_read_at: refused below the
    max of both node floors or when the nodes name different blocks there); one record with both nodes' values, the
    field diff and match (a mismatch is refused by main, exit 6)."""
    call = call or node_rpc
    PA = _pa()
    at = PA.shared_read_at([n1, n2], call, settle=PA.SETTLE if settle is None else settle)
    vs = [read_census(lambda m, p, n=n: call(n, m, p), scid, at['topoheight']) for n in (n1, n2)]
    d = PA.field_diff(vs[0], vs[1])
    return {'two_node': True, 'tool': 'pool_census', 'read_at': {k: at[k] for k in ('topoheight', 'height', 'floor', 'block12')},
            'nodes': at['nodes'], 'values': vs, 'match': not d, 'diff_n': len(d), 'diff': d[:200],
            'state': vs[0]['state'] if not d else 'MISMATCH'}


def pool_generations(network='mainnet', home=None):
    """R36 GT-B144: [(run, scid, created)] of every run state of `network` naming a 'pool' SCID, oldest first, a SCID
    listed once (its first run). Pure apart from the reads."""
    import os
    home = Path(home or os.environ.get('GT_HOME') or Path.home() / 'derohe-persist' / 'gt-sim')
    out, seen = [], set()
    for f in sorted(home.glob('runs/*/state.json')):
        try:
            d = json.loads(f.read_text())
        except (OSError, ValueError):
            continue
        sc = str((d.get('scids') or {}).get('pool') or '').lower()
        if d.get('network') != network or not re.fullmatch(r'[0-9a-f]{64}', sc) or sc in seen:
            continue
        seen.add(sc)
        out.append((f.parent.name, sc, str(d.get('created') or '')))
    return sorted(out, key=lambda x: (x[2], x[0]))


def sid(scid):
    import hashlib
    return hashlib.sha256(scid.lower().encode()).hexdigest()[:12]


def generations_record(gens, read):
    """R36 GT-B144: one record over every pool generation. gens = [(run, scid, created)] oldest first; read(scid) -> the
    verdict of one generation (read_one or read_two values[0], raising scr.NotInstalled when absent). The top level is
    the newest INSTALLED generation's verdict; `generations` = [{run, scid_sha12, ver, state, epochs, miniblocks,
    top_share, keyhashes, top5, threshold, min_sample}]. Pure apart from read."""
    rows, top = [], None
    for run, sc, _ in gens:
        try:
            v = read(sc)
        except Exception as ex:  # noqa: BLE001 — an uninstalled / unreadable generation is listed, never dropped
            rows.append({'run': run, 'scid_sha12': sid(sc), 'state': f'unread: {type(ex).__name__}'})
            continue
        rows.append({'run': run, 'scid_sha12': sid(sc), 'ver': v.get('ver'),
                     'state': v['state'], 'epochs': v['epochs'], 'miniblocks': v['miniblocks'], 'top_share': v['top_share'],
                     # R36 regen 24: every figure a consumer states, per generation (counts only), so a live generation
                     # with no proven epoch can fall back to the newest one with epochs (gt_announce.census_view)
                     'keyhashes': v.get('keyhashes'), 'top5': v.get('top5'), 'threshold': v.get('threshold'),
                     'min_sample': v.get('min_sample')})
        top = (run, v)
    if top is None:
        return None
    rec = dict(top[1])
    rec.update({'live_generation': top[0], 'generations': rows})
    return rec


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--scid', default=None)
    ap.add_argument('--generations', action='store_true', help='R36 GT-B144: every pool generation of the run states')
    ap.add_argument('--home', default=None)
    ap.add_argument('--rpc', default='127.0.0.1:10102')
    ap.add_argument('--second-rpc', default=None, help='R34 GT-B90: node 2 (127.0.0.1:20102): both nodes at one pinned '
                    'topoheight, one record with both values; exit 6 on any difference')
    ap.add_argument('--out', default=None)
    a = ap.parse_args(argv)
    if a.generations:
        return main_generations(a)
    if not re.fullmatch(r'[0-9a-f]{64}', (a.scid or '').lower()):
        print('a SCID is 64 hex digits'); return 2
    scr = _scread()
    PA = _pa()
    try:
        if a.second_rpc:
            r2 = read_two(a.rpc, a.second_rpc, a.scid.lower())
            if a.out:
                open(a.out, 'w').write(json.dumps(r2, indent=1))
            print(f"pool census on 2 nodes at topoheight {r2['read_at']['topoheight']} (height {r2['read_at']['height']}, "
                  f"floor {r2['read_at']['floor']}): " + (f"identical, {r2['values'][0]['miniblocks']} miniblocks, top share "
                  f"{r2['values'][0]['top_share']:.3f}: {r2['state']}" if r2['match'] else
                  f"REFUSED: the nodes differ in {r2['diff_n']} field(s): {r2['diff'][:5]}"))
            if not r2['match']:
                return 6
            v, pv = r2['values'][0], r2['values'][0].get('provenance')
        else:
            v = read_one(a.rpc, a.scid.lower())
            pv = v.get('provenance')
            if a.out:
                open(a.out, 'w').write(json.dumps(v, indent=1))
    except scr.NotInstalled as ex:
        print(ex); return 5
    except (PA._gtl().BelowFloor, PA.NodeMismatch) as ex:
        print(f'refused: {ex}'); return 2
    print(f"pool census: epochs {v['epochs']}, {v['miniblocks']} miniblocks, {v['keyhashes']} KeyHashes, top share "
          f"{v['top_share']:.3f} (threshold {THRESHOLD}, sample >= {MIN_SAMPLE}): {v['state']}"
          + (f"; provenance totals {pv['totals']}, entry-fee share {pv['entry_fee_share']}" if pv else ''))
    return {'no alarm': 0, 'ALARM': 4, 'sample too small': 3}[v['state']]


def main_generations(a):
    """R36 GT-B144: --generations (exit as main: the live generation's state; 5 no installed generation)."""
    gens = pool_generations('mainnet', a.home)
    if not gens:
        print('pool_census: no mainnet run state names a pool'); return 2
    PA = _pa()

    def read(sc):
        if a.second_rpc:
            r2 = read_two(a.rpc, a.second_rpc, sc)
            if not r2['match']:
                raise PA.NodeMismatch(f"the nodes differ in {r2['diff_n']} field(s)")
            v = r2['values'][0]
            v['read_at'] = r2['read_at']
            v['two_node'] = {'match': True, 'nodes': r2['nodes']}
            return v
        return read_one(a.rpc, sc)
    rec = generations_record(gens, read)
    if rec is None:
        print('pool_census: no pool generation could be read'); return 5
    blob = json.dumps(rec)
    if re.search(r'(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])', blob):
        print('pool_census: refused: a 64-hex id in the record'); return 2
    out = Path(a.out) if a.out else Path(__file__).resolve().parents[2] / 'harness/runtime/gt_pool_census_mainnet.json'
    out.write_text(json.dumps(rec, indent=1) + '\n')
    for g in rec['generations']:
        print(f"  {g['run']}: {g.get('state')} epochs {g.get('epochs')} miniblocks {g.get('miniblocks')} top share {g.get('top_share')}")
    print(f"pool census (live generation {rec['live_generation']}): {rec['state']} -> {out.name}")
    return {'no alarm': 0, 'ALARM': 4, 'sample too small': 3}[rec['state']]


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
