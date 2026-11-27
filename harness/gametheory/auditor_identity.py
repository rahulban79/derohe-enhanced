#!/usr/bin/env python3
"""auditor_identity.py — r34 WS3 (D-GT-52, GT-B72): costly auditor identity. Answers the user's concern (2026-11-20)
"it doesn't stop ... fake auditor identities": a new signer key is free, so a COUNT of auditors means nothing. Each
auditor is weighted by work the chain proves and stake it locks, and the round is read by weight, never by count.

Inputs (read-only RPC; keys are hashed in memory and never written):
  the auditors   every signer of a gt_audit round: the owner (sponsor) and each entrant a<n>_<j>_who (GetSC returns the
                 stored SIGNER() as the hex of its 33 bytes)
  the tag        tag = first 8 bytes of SHA3-256(signer) (gt_pool.bas mytag; gtlib.pool_tag); the pool's tag_<tag> must
                 equal the signer (tag_ok), else the identity is not the pool member
  the credits    W<e>_<tag> / w<e>_<tag> of gt_pool over the last EPOCHS (4) epochs before the round's start height:
                 w = proven-work credits (ProveBlock/ProveParent miniblocks), W = their weight
  the lock       factor 1 + min(1, s/S) from v3 s_<tag> / since_<tag> (active once since + epochlen <= h, the contract's
                 own credit rule) or, on a v4 pool (WS5), ul_<tag> > h (lock until) with lkb_<tag> recorded
  weight         min(2 x credits, credits x lock factor): never above 2x the proven work (the pool's own cap)
  fallback       a signer that is not a pool member: its miniblocks in the block headers of the same window
                 (GetBlockHeadersRange miners) count as credits with lock factor 1 (header-count, no stake)
  continuity     epochs with >= 1 credit: an AGE flag only, it adds no weight
  groups         --clusters (audit_cluster.py output) merge the identities it links into ONE weight block (a Sybil
                 split of one operator into k keys yields one block whose weight is the sum, not k independent votes)
Reports external weight against ours (ours = the tags of our recorded wallets and every SPONSOR-SIDE key: the current
owner, a pending owner, every owner ever, o<k> for k < no, and each round's sponsor a<n>_own, gt_audit v3.4 audit
round 2 AUD2-04; --owner-history adds keys the chain does not hold). A v3.4 contract without the on-chain owner history
("no") and no --owner-history is UNVERIFIABLE: a former owner would read as external. A round counts as INDEPENDENTLY
AUDITED only if it is verifiable and the external weight of its revealers is > 0. Today that honestly reads 0.
Tag collisions (AUD2-02): gt_audit v3.4 credits are keyed by the 8-byte tag; the contract binds a tag to one key
(t<tag>). An audit-work row whose key is not t<tag>, or (no registry) whose tag another signer key shares, gets weight 0
(source tag-collision).
Limits: weight prices identity with work and stake an operator must really own; it does not prove two weighted keys
belong to different people (audit_cluster is a heuristic alarm), and an operator with real hashrate gets real weight.

  python3 -I harness/gametheory/auditor_identity.py --network mainnet [--rounds 0,1] [--clusters FILE] [--out FILE]
  python3 -I harness/gametheory/auditor_identity.py --check FILE
Exit 0 · 2 bad input · 3 RPC error · 5 --check failed.
"""
import argparse, glob, hashlib, json, os, re, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE))
import reward_intel as RI  # noqa: E402

EPOCHS = 4
SCHEMA = 'auditor_identity/1 (r34 WS3)'
HEX64 = re.compile(r'(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])')
KEY66 = re.compile(r'(?<![0-9a-f])[0-9a-f]{66}(?![0-9a-f])')


def tag_of(keyhex):
    """gt_pool tag of a 33-byte key (hex): HEX(SUBSTR(SHA3256(SIGNER()), 0, 8)). Pure."""
    return hashlib.sha3_256(bytes.fromhex(keyhex)).hexdigest()[:16]


def kid(keyhex):
    """12-hex label of a key (gt_external.kid). Pure."""
    return hashlib.sha256(bytes.fromhex(keyhex)).hexdigest()[:12]


def sponsor_keys(av, extra=()):
    """(set of sponsor-side keys (hex), how) of gt_audit storage av (AUD2-04): owner, pend, the owner history o<k> for
    k < no (v3.4: Initialize o0, every Accept appends), each round's a<n>_own, plus `extra` (--owner-history). how is
    'on-chain' (v3.3: no owner transfer exists; v3.4 with "no"), 'supplied' (extra given) or 'missing' (v3.4 without
    the history and nothing supplied: UNVERIFIABLE). Pure."""
    ks = {str(av[k]).lower() for k in ('owner', 'pend') if isinstance(av.get(k), str)}
    for k in range(int(av.get('no', 0) or 0)):
        if isinstance(av.get(f'o{k}'), str):
            ks.add(av[f'o{k}'].lower())
    for a in range(int(av.get('na', 0) or 0)):
        if isinstance(av.get(f'a{a}_own'), str):
            ks.add(av[f'a{a}_own'].lower())
    ex = {str(x).lower() for x in (extra or ())}
    ks |= ex
    if int(av.get('ver', 33) or 33) < 34 or 'no' in av:
        how = 'on-chain'
    else:
        how = 'supplied' if ex else 'missing'
    return ks, how


def signers(av, a):
    """[(role, keyhex)] of round a: ('sponsor', a<a>_own, else the owner) then ('auditor', who) per entrant. Pure."""
    out = []
    sp = av.get(f'a{a}_own') if isinstance(av.get(f'a{a}_own'), str) else av.get('owner')
    if isinstance(sp, str):
        out.append(('sponsor', sp.lower()))
    for j in range(int(av.get(f'a{a}_n', 0) or 0)):
        w = av.get(f'a{a}_{j}_who')
        if isinstance(w, str):
            out.append(('auditor', w.lower()))
    return out


def lock_factor(pv, tag, h):
    """(factor, how) at height h. v4 (ul_ present): active while ul_<tag> > h; v3: s_<tag> > 0 and since_<tag> +
    epochlen <= h. factor = 1 + min(1, s/S). Pure."""
    S = int(pv.get('S', 100000) or 100000)
    s = int(pv.get(f's_{tag}', 0) or 0)
    if s <= 0:
        return 1.0, 'no lock'
    if f'ul_{tag}' in pv:
        active = int(pv[f'ul_{tag}']) > h
        how = f"v4 lock until {int(pv[f'ul_{tag}'])}" + (f" lkb {pv.get(f'lkb_{tag}')}" if f'lkb_{tag}' in pv else '')
    else:
        active = int(pv.get(f'since_{tag}', 0) or 0) + int(pv.get('epochlen', 400) or 400) <= h
        how = 'v3 lock held >= 1 epoch' if active else 'v3 lock younger than 1 epoch'
    return (1.0 + min(1.0, s / S)) if active else 1.0, how


def pool_weight(pv, tag, h, epochs=EPOCHS):
    """{credits, W, lock_factor, weight, continuity, epochs} of a pool member over the `epochs` epochs before h. Pure."""
    el = int(pv.get('epochlen', 400) or 400)
    e0 = h // el
    es = list(range(e0 - epochs, e0))
    cr = {e: int(pv.get(f'w{e}_{tag}', 0) or 0) for e in es}
    W = sum(int(pv.get(f'W{e}_{tag}', 0) or 0) for e in es)
    c = sum(cr.values())
    lf, how = lock_factor(pv, tag, h)
    return {'credits': c, 'W': W, 'lock_factor': round(lf, 4), 'lock': how, 'weight': round(min(2.0 * c, c * lf), 4),
            'continuity': sum(1 for v in cr.values() if v > 0), 'epochs': [es[0], es[-1]] if es else []}


def audit_work_weight(av, tag, h):
    """R34 closure (GT-B83): the proven-work credits gt_audit v3.4 itself holds for a tag (Work / WorkParent proofs of
    anchored main-chain blocks, the gt_pool v3 proof; storage w<e>_<tag>, e = height // pwin), counted exactly as its
    Enter gate counts them (wcred: the start epoch and the one before). The lock factor is 1: the DVM has no read of
    another SC's storage (dvm/dvm_functions.go:120-122: Load is keyed by the executing SCID), so a gt_pool stake cannot raise it on chain, and
    this record does not add one either (a conservative lower bound of the pool weight). None on a v3.3 contract (no
    "ver") or with no credits. Pure."""
    if int(av.get('ver', 33) or 33) < 34:
        return None
    pwin = int(av.get('pwin', 400) or 400)
    e = int(h) // pwin
    es = [x for x in (e - 1, e) if x >= 0]
    cr = {x: int(av.get(f'w{x}_{tag}', 0) or 0) for x in es}
    c = sum(cr.values())
    if c <= 0:
        return None
    return {'credits': c, 'W': None, 'lock_factor': 1.0, 'lock': 'gt_audit v3.4 credits (no stake on chain)',
            'weight': float(c), 'continuity': sum(1 for v in cr.values() if v > 0), 'epochs': [es[0], es[-1]]}


def header_credits(headers, keyhex, addr_key):
    """miniblocks of `keyhex` in block headers (miners slots; the fallback for a non-member). Pure apart from addr_key."""
    n = 0
    for h in headers or []:
        for m in h.get('miners') or []:
            try:
                if addr_key(m) == keyhex:
                    n += 1
            except (ValueError, IndexError):
                continue
    return n


def identity(av, pv, rounds, ours_tags, headers_fn=None, addr_key=None, clusters=None, start_of=None, owner_history=None):
    """the record over audit storage av, pool storage pv (pure apart from headers_fn(lo, hi) -> headers)."""
    ours_tags = {t.lower(): n for n, t in (ours_tags or {}).items()}
    owner_tag = tag_of(av['owner']) if isinstance(av.get('owner'), str) else None
    sks, hist = sponsor_keys(av, owner_history)
    side_tags = {tag_of(k) for k in sks}
    verifiable = hist != 'missing'
    keys_of_tag = {}
    for a in rounds:
        for _, k in signers(av, a):
            keys_of_tag.setdefault(tag_of(k), set()).add(k)

    def collided(t, k):
        """AUD2-02: the key does not own tag t's audit-work credits (registry t<tag> names another key, or with no
        registry another signer key shares the tag). Pure."""
        reg = av.get(f't{t}')
        if isinstance(reg, str):
            return reg.lower() != k
        return len(keys_of_tag.get(t, ())) > 1
    el = int(pv.get('epochlen', 400) or 400)
    labels, nxt, rows_by_round = {}, [1], []
    grp_of = {}
    for i, cl in enumerate(clusters or []):
        for lab in cl:
            grp_of[lab] = f'block {i + 1}'

    def label(t):
        if t in ours_tags:
            return ours_tags[t]
        if t == owner_tag:
            return 'owner'
        if t in side_tags:                 # AUD2-04: a former / pending owner or a round's sponsor
            if t not in labels:
                labels[t] = f'sponsor-side #{len([x for x in labels.values() if x.startswith("sponsor-side")]) + 1}'
            return labels[t]
        if t not in labels:
            labels[t] = f'external #{nxt[0]}'
            nxt[0] += 1
        return labels[t]
    tag_rows = {}
    for a in rounds:
        h = int((start_of or {}).get(a) or av.get(f'a{a}_start', 0) or 0)
        rows = []
        for role, k in signers(av, a):
            t = tag_of(k)
            mem = f'tag_{t}' in pv
            ok = mem and str(pv[f'tag_{t}']).lower() == k
            aw = None if ok else audit_work_weight(av, t, h)
            col = aw is not None and collided(t, k)
            if col:                        # AUD2-02: shared-tag credits are not this key's
                w = {'credits': 0, 'W': None, 'lock_factor': 1.0, 'lock': 'tag shared with another key',
                     'weight': 0.0, 'continuity': 0, 'epochs': []}
                src = 'tag-collision'
            elif ok:                         # a tag whose pool entry holds another key earns no pool weight
                w = pool_weight(pv, t, h)
                src = 'pool'
            elif aw is not None:           # R34 closure GT-B83: gt_audit v3.4's own proven-work credits
                w = aw
                src = 'audit-work'
            elif headers_fn is not None and addr_key is not None:
                lo = (h // el - EPOCHS) * el
                c = header_credits(headers_fn(lo, h // el * el - 1), k, addr_key)
                w = {'credits': c, 'W': None, 'lock_factor': 1.0, 'lock': 'not a member', 'weight': float(c),
                     'continuity': None, 'epochs': [h // el - EPOCHS, h // el - 1]}
                src = 'headers'
            else:
                w = {'credits': 0, 'W': None, 'lock_factor': 1.0, 'lock': 'not a member', 'weight': 0.0, 'continuity': 0, 'epochs': []}
                src = 'none'
            lab = label(t)
            ours = t in ours_tags or t == owner_tag or t in side_tags
            rows.append(dict(role=role, label=lab, ours=ours, tag_ok=ok, member=mem, source=src, group=grp_of.get(lab), **w))
            tag_rows[lab] = {'label': lab, 'tag': t, 'member': mem, 'tag_ok': ok, 'ours': ours, 'tag_collision': col}
        aud = [r for r in rows if r['role'] == 'auditor']
        blocks = {}
        for r in aud:
            blocks.setdefault(r['group'] or r['label'], []).append(r)
        bw = [{'block': b, 'members': [x['label'] for x in rs], 'weight': round(sum(x['weight'] for x in rs), 4),
               'ours': all(x['ours'] for x in rs)} for b, rs in blocks.items()]
        ext = round(sum(r['weight'] for r in aud if not r['ours']), 4)
        rows_by_round.append({'round': a, 'start': h, 'auditors': rows, 'weight_blocks': bw,
                              'weight_ours': round(sum(r['weight'] for r in aud if r['ours']), 4), 'weight_external': ext,
                              'independent_blocks_with_weight': sum(1 for b in bw if b['weight'] > 0 and not b['ours']),
                              'verdict': 'UNVERIFIABLE' if not verifiable else ('EXTERNAL' if ext > 0 else 'OURS-ONLY'),
                              'independently_audited': verifiable and ext > 0})
    return {'schema': SCHEMA, 'rounds': rows_by_round, 'tags': sorted(tag_rows.values(), key=lambda r: r['label']),
            'summary': {'weight_ours': round(sum(r['weight_ours'] for r in rows_by_round), 4),
                        'weight_external': round(sum(r['weight_external'] for r in rows_by_round), 4),
                        'rounds_independently_audited': sum(1 for r in rows_by_round if r['independently_audited']),
                        'tags_ok': all(r['tag_ok'] for r in tag_rows.values() if r['member']),
                        'owner_history': hist, 'sponsor_side_keys': len(sks),
                        'tag_collisions': sum(1 for r in tag_rows.values() if r['tag_collision'])},
            'rule': 'weight = min(2 x credits, credits x (1 + min(1, s/S))) over the last 4 epochs; a round is independently '
                    'audited only if external weight > 0; continuity is an age flag only',
            'limits': ['weight prices identity with proven work and locked stake; it cannot prove two weighted keys are '
                       'different people', 'credits come only from the pool (members), gt_audit v3.4 Work proofs '
                       '(source audit-work, lock factor 1) or header miniblocks (non-members)',
                       'sponsor-side = owner, pend, o<k>, a<n>_own and --owner-history; a pend that was replaced before '
                       'it accepted is not on chain (it holds no owner power: the same as a sponsor Sybil key)']}


def check(doc):
    bad = []
    if not isinstance(doc, dict) or doc.get('schema') != SCHEMA:
        return ['schema']
    for r in doc.get('rounds') or []:
        for x in r.get('auditors') or []:
            if x['weight'] > 2 * x['credits'] + 1e-9:
                bad.append(f"round {r['round']} {x['label']}: weight above 2x credits")
        if r['independently_audited'] != (r['weight_external'] > 0 and r.get('verdict') != 'UNVERIFIABLE'):
            bad.append(f"round {r['round']}: independently_audited disagrees with the external weight / verdict")
    text = json.dumps(doc)
    if HEX64.search(text) or KEY66.search(text) or RI.ADDR_RX.search(text):
        bad.append('a full key, digest or address is in the record')
    return bad


def _newest_pool_record(network):
    box = Path(os.environ.get('DERO_RECORD_OUTBOX') or Path.home() / 'derohe-persist/record-outbox')
    fs = sorted(set(glob.glob(str(ROOT / f'harness/runtime/gt_pool_{network}_2*.json')))
                | set(glob.glob(str(box / f'harness/runtime/gt_pool_{network}_2*.json'))), key=lambda f: Path(f).name)
    for f in reversed(fs):
        try:
            d = json.loads(Path(f).read_text())
        except (OSError, ValueError):
            continue
        if (d.get('scids') or {}).get('pool') and d.get('tags'):
            # R34g-P3-F4: the record holds a 12-hex SCID prefix and tag labels; the full values resolve from the
            # private run states (pool_ids.resolve); without the full pool SCID the record is not usable
            import importlib.util as _iu
            sp = _iu.spec_from_file_location('pool_ids', ROOT / 'harness/gametheory/pool_ids.py')
            PI = _iu.module_from_spec(sp)
            sp.loader.exec_module(PI)
            r = PI.resolve(d, network, records=[d])
            if 'scids.pool' not in r['_unresolved']:
                return r
    return None


def read_floor(rpc, gtlib):
    """R34 GT-B92: gtlib.node_floor of the node behind `rpc` (a reward_intel.Rpc: rpc(method[, params]))"""
    return gtlib.node_floor('node', rpc=lambda hp, m, p=None: rpc(m) if p is None else rpc(m, p))


def _vars(rpc, scid):
    v = rpc('DERO.GetSC', {'scid': scid, 'code': False, 'variables': True})
    out = dict(v.get('stringkeys') or {})
    out.update({str(k): x for k, x in (v.get('uint64keys') or {}).items()})
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--network', default='mainnet', choices=['mainnet', 'sim', 'testnet'])   # R35 GT-B134: + testnet
    ap.add_argument('--rounds', default=None)
    ap.add_argument('--rpc', default=None)
    ap.add_argument('--clusters', default=None, help='audit_cluster.py record: its clusters become weight blocks')
    ap.add_argument('--owner-history', default=None, metavar='FILE', help='AUD2-04: JSON list of 33-byte keys (hex) that '
                    'were ever owner or pend of the gt_audit (read only, never written); needed for a v3.4 without "no"')
    ap.add_argument('--out', default=None)
    ap.add_argument('--check', default=None, metavar='FILE')
    a = ap.parse_args(argv)
    if a.check:
        try:
            bad = check(json.loads(Path(a.check).read_text()))
        except (OSError, ValueError) as e:
            bad = [f'unreadable: {type(e).__name__}']
        print('auditor_identity --check ' + ('PASS' if not bad else 'FAIL: ' + '; '.join(bad)))
        return 0 if not bad else 5
    sys.path.insert(0, str(ROOT / 'playbooks'))
    import gtlib  # noqa: E402
    import audit_verify as AV  # noqa: E402
    import gt_external as GX  # noqa: E402
    rpc = RI.Rpc(url=a.rpc or f"http://{gtlib.NETWORKS[a.network]['daemon']}/json_rpc")
    try:        # R34 GT-B92 / GT-B88: THIS node's floor (node 2: 7,930,057); 0 on the private sim chain
        floor = 0 if a.network in ('sim', 'testnet') else read_floor(rpc, gtlib)   # R35: no pruned floor off mainnet
    except (RuntimeError, OSError) as e:
        print(f'auditor_identity: RPC error {type(e).__name__}')
        return 3
    pr = _newest_pool_record(a.network)
    scid = AV.audit_scid(a.network)
    if not pr or not scid:
        print('auditor_identity: no pool record or no gt_audit SCID for this network')
        return 2
    try:
        av, pv = _vars(rpc, scid), _vars(rpc, pr['scids']['pool'])
    except (RuntimeError, OSError) as e:
        print(f'auditor_identity: RPC error {type(e).__name__}')
        return 3
    rounds = [int(x) for x in a.rounds.split(',')] if a.rounds else list(range(int(av.get('na', 0) or 0)))
    clusters = None
    if a.clusters:
        clusters = [c['members'] for c in json.loads(Path(a.clusters).read_text()).get('clusters') or []]

    def headers_fn(lo, hi):
        gtlib.floor_check(rpc.url if hasattr(rpc, 'url') else 'node', lo, floor=floor)   # R34 GT-B92: before any header
        out = []
        for s in range(lo, hi + 1, 100):
            out += rpc('DERO.GetBlockHeadersRange', {'start_topoheight': s, 'end_topoheight': min(hi, s + 99)}).get('headers') or []
        return out
    oh = None
    if a.owner_history:
        try:
            oh = json.loads(Path(a.owner_history).read_text())
            oh = oh.get('keys') if isinstance(oh, dict) else oh
            assert isinstance(oh, list) and all(isinstance(x, str) and KEY66.fullmatch(x.lower()) for x in oh)
        except (OSError, ValueError, AssertionError):
            print('auditor_identity: --owner-history must be a JSON list of 66-hex keys')
            return 2
    try:
        doc = identity(av, pv, rounds, pr['tags'], headers_fn=headers_fn, addr_key=lambda m: GX.addr_key(m), clusters=clusters,
                       owner_history=oh)
    except gtlib.BelowFloor as e:
        print(f'auditor_identity: {e}')
        return 2
    doc.update(network=a.network, measured_at=time.strftime('%Y-%m-%dT%H:%M:%S%z'), pool_version=int(pv.get('ver', 0) or 0))
    bad = check(doc)
    if bad:
        print('auditor_identity: refused to write: ' + '; '.join(bad))
        return 5
    text = json.dumps(doc, indent=1, sort_keys=True) + '\n'
    if a.out:
        Path(a.out).write_text(text)
        p = a.out
    else:
        sys.path.insert(0, str(ROOT / 'harness/kit'))
        import recordfence  # noqa: E402
        p = recordfence.write_record(f'harness/runtime/gt_auditor_identity_{a.network}.json', text)
    s = doc['summary']
    print(f"tags {'ok' if s['tags_ok'] else 'MISMATCH'}: " + ', '.join(f"{t['label']} {'ok' if t['tag_ok'] else 'NO'}" for t in doc['tags']))
    for r in doc['rounds']:
        print(f"round {r['round']}: weight ours {r['weight_ours']} external {r['weight_external']} "
              f"independently audited {r['independently_audited']}")
    print(f'written {p}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
