#!/usr/bin/env python3
"""proof_walks.py — r34 close GT-B34 residual (artifacts/dero-game-theory-rft.md §7 GT-B34): what would anchoring the
follow-mode proof walks on the miner's own found-miniblock events gain, measured from the mainnet pool records?

Every follow epoch record (harness/runtime/gt_pool_mainnet_*.json, the tree and the record outbox) lists its proofs in
order: a ProveBlock(H) at the Anchor's block starts a walk, ProveParent(h) steps back to the member block that started
it. Per proven height the block header names the miniblocks' miners (read-only DERO.GetBlock, or --headers FILE): the
member miniblocks are the non-final ones whose miner's pool tag is in the record's `tags`. From that:
  actual        the proofs the epoch made and the member miniblocks they credited
  ideal_event   the proofs an anchor at the found-miniblock event would need: the Anchor tx can land at the earliest in
                block m + 1 (block m's template is fixed when its miniblock is found), so each member block m costs the
                union {m + 1, m} (adjacent member blocks share proofs); a lower bound, it assumes every Anchor lands at
                m + 1 and no member block is missed
  ideal_header  the same at m + 2 (the header of m is seen only once m is complete; the Anchor lands a block later)
  saving        actual - ideal_event proofs, and x the measured median proof fee (atomic)
The decision this supports: if saving is ~0 the event anchor gains nothing; else the lever is real and is measured on
mainnet with --anchor-source miner-log (gt_pool_cycle.py) against these numbers.
Labels only: no address, no SCID, tags as the records already carry them (8-hex prefixes in the output).

  python3 -I harness/gametheory/proof_walks.py [--rpc 127.0.0.1:10102 | --headers FILE] [--out FILE]
Exit 0 · 2 no follow record · 6 privacy refusal.
"""
import argparse, glob, json, os, re, statistics, sys, urllib.request
from pathlib import Path
_KIT = str(Path(__file__).resolve().parents[1] / 'kit')
if _KIT not in sys.path:
    sys.path.append(_KIT)
import privkit  # noqa: E402  (R35 B375 FX-GT-11: the shared privacy recogniser)

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT / 'playbooks'))
OUT = ROOT / 'harness/runtime/gt_proof_walks_mainnet.json'
ADDR_RX = privkit.ADDR_RX
HEX64 = re.compile(r'\b[0-9a-f]{64}\b')


def records(roots):
    """[(name, record)] of the mainnet follow-mode pool epoch records, a name once (the outbox copy wins). Pure apart
    from the reads."""
    by = {}
    for r in roots:
        for f in sorted(glob.glob(str(Path(r) / 'gt_pool_mainnet_*.json'))):
            try:
                d = json.loads(Path(f).read_text())
            except (OSError, ValueError):
                continue
            if isinstance(d, dict) and d.get('network') == 'mainnet' and str(d.get('mode', '')).startswith('follow'):
                by[Path(f).name] = d
    return sorted(by.items())


def walks(proofs):
    """[[h, ...]] the proof walks in order: a ProveBlock* starts one, ProveParent* extends it. Pure."""
    out = []
    for p in proofs or []:
        e = str(p.get('entry', ''))
        if e.startswith('ProveBlock'):
            out.append([int(p['h'])])
        elif e.startswith('ProveParent') and out:
            out[-1].append(int(p['h']))
    return out


def member_mb(miners, tags, tag_of):
    """member miniblocks of one block: its non-final miniblocks whose miner's tag is a member tag. Pure."""
    ms = miners[:-1] if len(miners) >= 2 else miners
    return sum(1 for x in ms if tag_of(x) in tags)


def ideal(member_heights, lag):
    """the proofs a walk per member block needs when its Anchor lands at m + lag: the union of [m, m + lag]. Pure."""
    need = set()
    for m in member_heights:
        need |= set(range(m, m + lag + 1))
    return len(need)


def analyse(name, rec, mb_of):
    """one epoch's figures. mb_of(h) -> member miniblocks at height h. Pure apart from mb_of."""
    ws = walks(rec.get('proofs'))
    hs = [h for w in ws for h in w]
    mbs = {h: mb_of(h) for h in hs}
    member = sorted(h for h, n in mbs.items() if n > 0)
    fees = [int(p['fee']) for p in rec.get('proofs') or [] if p.get('fee') is not None]
    fee = statistics.median(fees) if fees else None
    ie, ih = ideal(member, 1), ideal(member, 2)
    return {'record': name, 'epoch': rec.get('epoch'), 'proofs': len(hs), 'walks': [len(w) for w in ws],
            'walk_anchor_lag': [w[0] - w[-1] for w in ws], 'member_blocks': len(member),
            'member_miniblocks': sum(mbs.values()), 'proofs_without_member_work': sum(1 for h in hs if mbs[h] == 0),
            'ideal_event_proofs': ie, 'ideal_header_proofs': ih, 'saving_event_proofs': len(hs) - ie,
            'fee_median_atomic': fee, 'saving_event_atomic': (len(hs) - ie) * fee if fee else None}


def _rpc(hostport, method, params=None):
    body = {'jsonrpc': '2.0', 'id': 1, 'method': method}
    if params is not None:
        body['params'] = params
    r = urllib.request.Request(f'http://{hostport}/json_rpc', json.dumps(body).encode(), {'Content-Type': 'application/json'})
    return json.loads(urllib.request.urlopen(r, timeout=30).read())['result']


_FLOORS = {}


def rpc_miners(hostport, h, rpc=None):
    """the miners of the block at height h. R34 GT-B88: refused (gtlib.BelowFloor, nothing read) under the node floor,
    gtlib.node_floor(hostport) = max(PRUNED_FLOOR, the node's prunedheight), read once per node (was a static
    7,498,540 that a node-2 read would have passed). rpc(hostport, method, params) is injectable (KAT)."""
    import gtlib
    rpc = rpc or _rpc
    if hostport not in _FLOORS:
        _FLOORS[hostport] = gtlib.node_floor(hostport, rpc)
    gtlib.floor_check(hostport, h, floor=_FLOORS[hostport])
    return (rpc(hostport, 'DERO.GetBlock', {'height': int(h)}) or {})['block_header'].get('miners') or []


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--rpc', default='127.0.0.1:10102')
    ap.add_argument('--headers', default=None, help='JSON {height: [member miniblocks]} (offline)')
    ap.add_argument('--out', default=str(OUT))
    ap.add_argument('--no-write', action='store_true')
    a = ap.parse_args(argv)
    import gtlib
    roots = [ROOT / 'harness/runtime', Path(gtlib._recordfence().outbox()) / 'harness/runtime']
    recs = records(roots)
    if not recs:
        print('proof_walks: no follow-mode mainnet record')
        return 2
    pre = json.loads(Path(a.headers).read_text()) if a.headers else None
    rows = []
    for name, rec in recs:
        tags = set((rec.get('tags') or {}).values())

        def tag_of(addr):
            try:
                return gtlib.pool_tag(addr)
            except (ValueError, IndexError):
                return None

        def mb_of(h, tags=tags):
            if pre is not None:
                return int(pre.get(str(h), 0))
            return member_mb(rpc_miners(a.rpc, h), tags, tag_of)
        rows.append(analyse(name, rec, mb_of))
    tot = {k: sum(r[k] for r in rows) for k in ('proofs', 'member_blocks', 'member_miniblocks', 'proofs_without_member_work',
                                                 'ideal_event_proofs', 'ideal_header_proofs', 'saving_event_proofs')}
    tot['saving_event_atomic'] = sum(r['saving_event_atomic'] or 0 for r in rows)
    tot['saving_event_frac'] = round(tot['saving_event_proofs'] / tot['proofs'], 4) if tot['proofs'] else None
    res = {'record': 'r34 GT-B34 proof-walk economics (harness/gametheory/proof_walks.py)', 'epochs': rows, 'total': tot,
           'source': 'the mainnet follow-mode gt_pool records + read-only block headers (miners -> pool tags)'}
    text = json.dumps(res, indent=1, sort_keys=True)
    if ADDR_RX.search(text) or HEX64.search(text):
        print('proof_walks: refused: an address or a 64-hex id would be written')
        return 6
    print(text)
    if not a.no_write:
        Path(a.out).write_text(text + '\n')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
