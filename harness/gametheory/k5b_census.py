#!/usr/bin/env python3
"""k5b_census.py — R36 GT-B148 (child rft; GT-R35-O13 (c)): K5b, the PASSIVE census of non-operator miniblocks and
tags in the blocks the gt_pool proved. Read-only: it never sends, never resolves an address, never contacts a miner.

K5 counts outside ACCOUNTS that acted on a game contract (gt_external). K5b counts what outsiders do without acting:
every block the pool proved (pr<h> in the pool storage) is read with DERO.GetBlock and its NORMAL miniblocks are parsed
exactly as the contract parses them (gt_pool_cycle.parse_block; the final slot is skipped, as pproc does). Each
miniblock carries a KeyHash (the first 16 bytes of blake2s(miner key), blockchain/miner_block.go) and an 8-byte tag
(the pool tag field). A miniblock is OPERATOR when its tag is a registered tag of an operator key (tag_<t> in the pool
storage whose key is in the operator set OR-7), or when its KeyHash is the KeyHash of an operator key or of a key that
mined an operator-tagged miniblock in the window (the operator's miners). Every other miniblock is non-operator.

  counts       blocks proven, normal miniblocks, operator and non-operator miniblocks, distinct non-operator KeyHashes,
               non-operator miniblocks per 10,000 proven normal miniblocks, distinct non-member non-zero tags (a tag no
               member registered: an outsider tagging without joining)
  aggregates   OR-8 (gametheory/research/r33_outreach.md): a value over outside keys is published only from k >= 5
               distinct outside KeyHashes (gt_external.k_agg); below it the record says 'suppressed'
  privacy      the record holds counts only: no KeyHash, tag, key, SCID or address (check() refuses one)

  python3 -I harness/gametheory/k5b_census.py --live [--rpc 127.0.0.1:10102] [--home GT_HOME] [--out FILE]
  python3 -I harness/gametheory/k5b_census.py --check [FILE]
Exit 0 · 2 no input / unreadable · 3 check failed · 6 privacy refusal.
KAT: harness/kat/test_k5b_census_r36.py (offline: a fake chain of blocks and a fake pool storage).
"""
import argparse, datetime, hashlib, json, os, re, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
OUT = ROOT / 'harness/runtime/gt_k5b_mainnet.json'
K_ANON = 5
ZERO_TAG = '0' * 16
HEX_LONG = re.compile(r'(?<![0-9a-f])[0-9a-f]{16,}(?![0-9a-f])')
ADDR_RX = re.compile(r'\bde[rt]o1[0-9a-z]{20,}')


def keyhash(key66):
    """the miniblock KeyHash of a 33-byte compressed key: blake2s-256(key)[:16] (graviton.Sum). Pure."""
    return hashlib.blake2s(bytes.fromhex(key66)).hexdigest()[:32]


def k_agg(name, value, contributors, k_min=K_ANON):
    """OR-8 (as gt_external.k_agg): published only when >= k_min distinct outside keys contribute. Pure."""
    k = len(set(contributors))
    pub = k >= k_min
    return {'name': name, 'k': k, 'k_min': k_min, 'published': pub, 'value': value if pub else None,
            'reason': f'k = {k} >= {k_min}' if pub else f'suppressed: k = {k} < {k_min} distinct outside keys (OR-8)'}


def member_tags(sv):
    """{tag16: key66} of the registered pool members (tag_<t> storage). Pure."""
    return {k[4:].lower(): str(v).lower() for k, v in sv.items() if re.fullmatch(r'tag_[0-9a-fA-F]{16}', k)
            and re.fullmatch(r'[0-9a-f]{66}', str(v).lower())}


def proven_heights(sv):
    """sorted heights h with pr<h> in the pool storage. Pure."""
    return sorted(int(k[2:]) for k in sv if re.fullmatch(r'pr\d+', k))


def census(blocks, members, opkeys):
    """the K5b counts. blocks = [(h, [(final, keyhash, tag, height)])] (parse_block output), members = {tag: key},
    opkeys = the operator key set (66-hex). Pure."""
    optags = {t for t, k in members.items() if k in opkeys}
    opkh = {keyhash(k) for k in opkeys}
    normal = [(h, kh, tg) for h, mbs in blocks for (fin, kh, tg, _) in mbs if not fin]
    opkh |= {kh for _, kh, tg in normal if tg in optags}          # the operator's miners: they mined an operator tag
    op = [x for x in normal if x[2] in optags or x[1] in opkh]
    non = [x for x in normal if not (x[2] in optags or x[1] in opkh)]
    nk = {kh for _, kh, _ in non}
    nm_tags = {tg for _, _, tg in non if tg not in members and tg != ZERO_TAG}
    per_kh = {}
    for _, kh, _ in non:
        per_kh[kh] = per_kh.get(kh, 0) + 1
    top = max(per_kh.values()) if per_kh else 0
    return {'blocks_proven': len(blocks), 'normal_miniblocks': len(normal), 'operator_miniblocks': len(op),
            'non_operator_miniblocks': len(non), 'non_operator_keyhashes': len(nk),
            'non_operator_per_10k': round(10000 * len(non) / len(normal), 1) if normal else None,
            'non_member_tags': len(nm_tags), 'members': len(members), 'operator_members': len(optags),
            'outside_members': len(members) - len(optags),
            'aggregates': [k_agg('non-operator miniblocks in proven blocks', len(non), nk),
                           k_agg('largest single non-operator KeyHash share of non-operator miniblocks (permille)',
                                 round(1000 * top / len(non)) if non else None, nk),
                           k_agg('miniblocks carrying a non-member non-zero tag', sum(1 for x in non if x[2] in nm_tags),
                                 {kh for _, kh, tg in non if tg in nm_tags})],
            'k_min': K_ANON}


def check(rec):
    """[problems]: privacy (no 16+ hex run, no address, no local path) and shape. Pure."""
    text = json.dumps(rec, sort_keys=True)
    bad = []
    if HEX_LONG.search(text):
        bad.append('a 16+ hex id (KeyHash, tag, key or SCID) is in the record')
    if ADDR_RX.search(text):
        bad.append('an address is in the record')
    if re.search(r'/(Users|home|private|tmp)/', text):
        bad.append('a local path is in the record')
    for g in rec.get('generations') or []:
        c = g.get('census') or {}
        if c and c['operator_miniblocks'] + c['non_operator_miniblocks'] != c['normal_miniblocks']:
            bad.append(f"{g.get('run')}: operator + non-operator != normal miniblocks")
        for a in c.get('aggregates') or []:
            if a['published'] != (a['k'] >= a['k_min']) or (not a['published'] and a['value'] is not None):
                bad.append(f"{g.get('run')}: aggregate '{a['name']}' breaks OR-8")
    if not rec.get('generations'):
        bad.append('no pool generation in the record')
    return bad


def _gpc():
    sys.path.insert(0, str(ROOT / 'playbooks'))
    import gt_pool_cycle  # noqa: E402
    return gt_pool_cycle


def read_generation(call, scid, opkeys, parse=None, mcount=10):
    """one generation: the pool storage (tag_, pr, ver), then every proven block. call(method, params). Pure apart
    from call."""
    sv = (call('DERO.GetSC', {'scid': scid, 'code': False, 'variables': True}) or {}).get('stringkeys') or {}
    parse = parse or _gpc().parse_block
    ver = int(sv.get('ver', 2) or 2)
    blocks = []
    for h in proven_heights(sv):
        b = call('DERO.GetBlock', {'height': h}) or {}
        ntx = int((b.get('block_header') or {}).get('txcount', 0) or 0)
        try:
            _, mbs = parse(b.get('blob') or '', ntx, mcount, h=h) if ver >= 4 else parse(b.get('blob') or '', ntx, mcount)
        except ValueError:
            continue
        blocks.append((h, mbs))
    c = census(blocks, member_tags(sv), opkeys)
    c['ver'] = ver
    c['heights'] = [blocks[0][0], blocks[-1][0]] if blocks else None
    return c


def operator_keys(call, home):
    """OR-7 operator set: every contract owner of the mainnet run states plus the registered keys of our pool tags
    (gt_external.our_tags over the pool records). Pure apart from the reads."""
    sys.path.insert(0, str(HERE))
    import gt_external as gx  # noqa: E402
    dirs = gx.record_dirs(home)
    inv, _ = gx.inventory(home, dirs)
    tags = set(gx.our_tags(dirs, home).values())
    ours = set()
    for c in inv:
        sv = (call('DERO.GetSC', {'scid': c['scid'], 'code': False, 'variables': True}) or {}).get('stringkeys') or {}
        if gx.KEY_RX.fullmatch(str(sv.get('owner', ''))):
            ours.add(str(sv['owner']))
        if c['name'] == 'pool':
            ours |= {str(sv.get(f'tag_{t}', '')) for t in tags if gx.KEY_RX.fullmatch(str(sv.get(f'tag_{t}', '')))}
    return ours


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--live', action='store_true')
    ap.add_argument('--check', nargs='?', const=str(OUT), default=None)
    ap.add_argument('--rpc', default='127.0.0.1:10102')
    ap.add_argument('--home', default=None)
    ap.add_argument('--out', default=str(OUT))
    a = ap.parse_args(argv)
    if a.check:
        p = Path(a.check)
        if not p.exists():
            print(f'k5b_census: no record {p.name}'); return 2
        bad = check(json.loads(p.read_text()))
        print(('PASS' if not bad else 'FAIL') + '  K5b census record' + (f': {bad}' if bad else ''))
        return 0 if not bad else 3
    if not a.live:
        ap.print_help(); return 2
    sys.path.insert(0, str(HERE))
    import pool_census as PC  # noqa: E402
    home = a.home or os.environ.get('GT_HOME') or str(Path.home() / 'derohe-persist' / 'gt-sim')
    call = lambda m, p: PC.node_rpc(a.rpc, m, p)  # noqa: E731
    try:
        info = call('DERO.GetInfo', None)
        ops = operator_keys(call, home)
        gens = [{'run': run, 'scid_sha12': PC.sid(sc), 'census': read_generation(call, sc, ops)}
                for run, sc, _ in PC.pool_generations('mainnet', home)]
    except (OSError, RuntimeError, ValueError) as ex:
        print(f'k5b_census: unreadable ({type(ex).__name__}: {ex})'); return 2
    rec = {'record': 'R36 GT-B148 K5b passive non-operator census (harness/gametheory/k5b_census.py)',
           'measured_at': datetime.datetime.now().astimezone().isoformat(timespec='seconds'), 'network': 'mainnet',
           'height': int(info['height']), 'operator_keys': len(ops), 'generations': gens,
           'rule': 'operator = an operator-registered tag, an operator KeyHash, or a KeyHash that mined an operator tag; '
                   'OR-8 aggregates from k >= 5 distinct outside KeyHashes'}
    bad = check(rec)
    if bad:
        print(f'k5b_census: refused: {bad}'); return 6
    Path(a.out).write_text(json.dumps(rec, indent=1) + '\n')
    for g in gens:
        c = g['census']
        print(f"{g['run']}: {c['blocks_proven']} blocks, {c['normal_miniblocks']} normal miniblocks, non-operator "
              f"{c['non_operator_miniblocks']} ({c['non_operator_per_10k']} per 10k) from {c['non_operator_keyhashes']} KeyHashes, "
              f"non-member tags {c['non_member_tags']}, outside members {c['outside_members']}")
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
