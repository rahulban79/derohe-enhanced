#!/usr/bin/env python3
"""audit_cluster.py — r34 WS3 (D-GT-52, GT-B72): do several "independent" auditors behave like ONE operator? A heuristic
ALARM over the Enter/Reveal transactions of gt_audit rounds (the user, 2026-11-20: "it doesn't stop auditor collusion or
fake auditor identities"). It proves nothing about identity; it flags pairs whose timing is far too aligned for
independent entrants, so their weight is merged (auditor_identity --clusters) and the round is read accordingly.

Per round, over its 60-block span (Post .. Settle: commitw + 2 x revealw = 20 + 20 + 20 on mainnet):
  same-block entry        both signers' Enter in the same block
  reveal-delay            both Reveals at the same delay after the reveal window opened
  signer-set co-occurrence  Jaccard of the rounds each signer entered (informational)
  salt structure          the revealed salt's length and alphabet (chain mode; gtlib.new_password = 32 hex) (informational)
  fee fingerprint         the same Enter fee (informational: wallets size fees alike, so it is weak alone)
Score: under the null of independent entry, uniform over the W-block window, a pair matches in one round with
probability 1/W, so k matches in R shared rounds have tail p = P(Binomial(R, 1/W) >= k); the entry and reveal tails are
combined by Fisher's method (chi-square, 4 degrees of freedom). A pair is FLAGGED when p < alpha / pairs (alpha 0.001,
Bonferroni). Clusters are the connected components of flagged pairs. Positive control: our own auditors m2..m5 are one
operator's wallets driven by one playbook, so they MUST cluster (a detector that misses them is broken).

Sources: --record (cycle records: each call's block height bh, entry, fee, wallet name; no RPC) or --chain (read-only
RPC: DERO.GetBlock over the span, DERO.GetTransaction for its txs; SC_TX to the gt_audit SCID decoded with
sentinel_tasks.parse_tx_flows; signer from GetTransaction's signer, kept as a 12-hex kid only).

  python3 -I harness/gametheory/audit_cluster.py --record F [--record F2 ...] [--out FILE]
  python3 -I harness/gametheory/audit_cluster.py --chain --network mainnet --rounds 0,1,2,3 [--out FILE]
  python3 -I harness/gametheory/audit_cluster.py --check FILE
Exit 0 · 2 bad input · 3 RPC error · 5 --check failed.
"""
import argparse, hashlib, itertools, json, math, re, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE))

ALPHA = 0.001
SCHEMA = 'audit_cluster/1 (r34 WS3)'
KEY66 = re.compile(r'(?<![0-9a-f])[0-9a-f]{64,66}(?![0-9a-f])')


def binom_tail(k, n, p):
    """P(X >= k), X ~ Binomial(n, p). Pure."""
    if k <= 0:
        return 1.0
    return min(1.0, sum(math.comb(n, i) * p ** i * (1 - p) ** (n - i) for i in range(k, n + 1)))


def fisher(ps):
    """Fisher's combined p for independent tails (chi-square with 2k dof, closed form). Pure."""
    ps = [max(p, 1e-300) for p in ps]
    x = -2.0 * sum(math.log(p) for p in ps)
    k = len(ps)
    return min(1.0, math.exp(-x / 2) * sum((x / 2) ** i / math.factorial(i) for i in range(k)))


def rounds_from_record(rec, commitw=None, revealw=None):
    """[{round, start, W, R, enter: {who: (bh, fee)}, reveal: {who: delay}}] from one cycle record's audit calls: a
    Post opens a round, its Enters and Reveals follow until the next Post. Pure."""
    P = (rec.get('params') or {}).get('audit') or {}
    cw, rw = int(commitw or P.get('commitw', 20)), int(revealw or P.get('revealw', 20))
    rids = [int(x['audit_round']) for x in (rec.get('results') or {}).get('audits') or []]
    out, cur = [], None
    for c in rec.get('calls') or []:
        if c.get('sc') != 'audit' or c.get('bh') is None:
            continue
        if c['entry'] == 'Post':
            cur = {'round': rids[len(out)] if len(out) < len(rids) else len(out), 'start': int(c['bh']), 'W': cw, 'R': rw,
                   'enter': {}, 'reveal': {}, 'salt': {}}
            out.append(cur)
        elif cur and c['entry'] == 'Enter':
            cur['enter'][c['who']] = (int(c['bh']), c.get('fee'))
        elif cur and c['entry'] == 'Reveal':
            cur['reveal'][c['who']] = int(c['bh']) - (cur['start'] + cw + rw)
    return out


def salt_class(s):
    """length and alphabet of a salt (no salt is kept). Pure."""
    if not isinstance(s, str):
        return None
    a = 'hex' if all(c in '0123456789abcdef' for c in s) else 'alnum' if s.isalnum() else 'other'
    return f'{len(s)}:{a}'


def score(rounds, alpha=ALPHA):
    """the pair table and clusters. Pure."""
    who = sorted({w for r in rounds for w in r['enter']})
    pairs = list(itertools.combinations(who, 2))
    thr = alpha / max(1, len(pairs))
    rows, flagged = [], []
    for x, y in pairs:
        shared = [r for r in rounds if x in r['enter'] and y in r['enter']]
        both_rev = [r for r in shared if x in r['reveal'] and y in r['reveal']]
        k1 = sum(1 for r in shared if r['enter'][x][0] == r['enter'][y][0])
        k2 = sum(1 for r in both_rev if r['reveal'][x] == r['reveal'][y])
        kf = sum(1 for r in shared if r['enter'][x][1] is not None and r['enter'][x][1] == r['enter'][y][1])
        ks = sum(1 for r in shared if r.get('salt', {}).get(x) and r['salt'].get(x) == r['salt'].get(y))
        p1 = binom_tail(k1, len(shared), 1.0 / max(1, shared[0]['W'])) if shared else 1.0
        p2 = binom_tail(k2, len(both_rev), 1.0 / max(1, both_rev[0]['R'])) if both_rev else 1.0
        p = fisher([p1, p2])
        sx = {r['round'] for r in rounds if x in r['enter']}
        sy = {r['round'] for r in rounds if y in r['enter']}
        row = {'a': x, 'b': y, 'shared_rounds': len(shared), 'same_block_entry': k1, 'same_reveal_delay': k2,
               'same_fee': kf, 'same_salt_class': ks, 'jaccard': round(len(sx & sy) / max(1, len(sx | sy)), 3),
               'p_entry': p1, 'p_reveal': p2, 'p': p, 'flagged': p < thr}
        rows.append(row)
        if row['flagged']:
            flagged.append((x, y))
    parent = {w: w for w in who}

    def find(w):
        while parent[w] != w:
            parent[w] = parent[parent[w]]
            w = parent[w]
        return w
    for x, y in flagged:
        parent[find(x)] = find(y)
    groups = {}
    for w in who:
        groups.setdefault(find(w), []).append(w)
    clusters = [{'members': sorted(g), 'size': len(g)} for g in groups.values() if len(g) > 1]
    return {'schema': SCHEMA, 'signers': who, 'rounds': [r['round'] for r in rounds], 'pairs': rows,
            'threshold': thr, 'alpha': alpha, 'clusters': sorted(clusters, key=lambda c: c['members']),
            'note': 'heuristic alarm only: a cluster is timing evidence of one operator, never a proof of identity'}


# ───────────────────────────── chain mode ─────────────────────────────
def rounds_from_chain(rpc, scid, av, rounds, addr_key, cw=None, rw=None, floor=None, below=None):
    """the same structure from the chain (read-only): every SC_TX to `scid` in each round's span. Signers are kept as
    12-hex kids. av: the gt_audit storage (a<n>_start, commitw, revealw). R34 GT-B92 / GT-B88: floor = the node's own
    floor (gtlib.node_floor; None / 0 = none, the sim chain); a round whose span starts under it is refused with
    below(msg) (an exception class, gtlib.BelowFloor) before ANY block is read."""
    import sentinel_tasks as ST
    cw, rw = int(cw or av.get('commitw', 20)), int(rw or av.get('revealw', 20))
    if floor:
        low = [a for a in rounds if int(av.get(f'a{a}_start', 0) or 0) < int(floor)]
        if low:
            raise (below or ValueError)(f'refused: audit round(s) {low} start under the node floor {int(floor)}; nothing read')
    want = bytes.fromhex(scid)
    out = []
    for a in rounds:
        s = int(av.get(f'a{a}_start', 0) or 0)
        r = {'round': a, 'start': s, 'W': cw, 'R': rw, 'enter': {}, 'reveal': {}, 'salt': {}}
        for h in range(s, s + cw + 2 * rw + 1):
            b = rpc('DERO.GetBlock', {'height': h})
            ids = list(json.loads(b.get('json') or '{}').get('tx_hashes') or [])
            for i in range(0, len(ids), 16):
                res = rpc('DERO.GetTransaction', {'txs_hashes': ids[i:i + 16]})
                infos = res.get('txs') or []
                hexes = res.get('txs_as_hex') or [t.get('as_hex') or '' for t in infos]
                for info, hx in zip(infos, hexes):
                    try:
                        p = ST.parse_tx_flows(bytes.fromhex(hx))
                    except (ValueError, IndexError):
                        continue
                    sc = p.get('sc') or {}
                    if sc.get('scid') != want or int((sc.get('args') or {}).get('aU', -1)) != a:
                        continue
                    try:
                        k = hashlib.sha256(addr_key(info.get('signer') or '')).hexdigest()[:12]
                    except (ValueError, IndexError):
                        continue
                    if sc.get('entrypoint') == 'Enter':
                        r['enter'][k] = (h, p['fees'])
                    elif sc.get('entrypoint') == 'Reveal':
                        r['reveal'][k] = h - (s + cw + rw)
                        r['salt'][k] = salt_class((sc.get('args') or {}).get('saltS'))
        out.append(r)
    return out


def check(doc):
    bad = []
    if not isinstance(doc, dict) or doc.get('schema') != SCHEMA:
        return ['schema']
    for r in doc.get('pairs') or []:
        if r['flagged'] != (r['p'] < doc['threshold']):
            bad.append(f"pair {r['a']}-{r['b']}: flag disagrees with p")
    if KEY66.search(json.dumps(doc)):
        bad.append('a full key or SCID is in the record')
    return bad


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--record', action='append', default=[])
    ap.add_argument('--chain', action='store_true')
    ap.add_argument('--network', default='mainnet', choices=['mainnet', 'sim', 'testnet'])   # R35 GT-B134: + testnet
    ap.add_argument('--rounds', default=None)
    ap.add_argument('--rpc', default=None)
    ap.add_argument('--out', default=None)
    ap.add_argument('--check', default=None, metavar='FILE')
    a = ap.parse_args(argv)
    if a.check:
        try:
            bad = check(json.loads(Path(a.check).read_text()))
        except (OSError, ValueError) as e:
            bad = [f'unreadable: {type(e).__name__}']
        print('audit_cluster --check ' + ('PASS' if not bad else 'FAIL: ' + '; '.join(bad)))
        return 0 if not bad else 5
    rounds = []
    if a.chain:
        sys.path.insert(0, str(ROOT / 'playbooks'))
        import gtlib  # noqa: E402
        import reward_intel as RI  # noqa: E402
        import audit_verify as AV  # noqa: E402
        import gt_external as GX  # noqa: E402
        rpc = RI.Rpc(url=a.rpc or f"http://{gtlib.NETWORKS[a.network]['daemon']}/json_rpc")
        scid = AV.audit_scid(a.network)
        try:
            # R34 GT-B92: THIS node's floor (node 2: 7,930,057); 0 on the private sim chain
            floor = 0 if a.network in ('sim', 'testnet') else gtlib.node_floor('node', rpc=lambda hp, m, p=None: rpc(m) if p is None else rpc(m, p))
            v = rpc('DERO.GetSC', {'scid': scid, 'code': False, 'variables': True})
            av = dict(v.get('stringkeys') or {})
            rs = [int(x) for x in a.rounds.split(',')] if a.rounds else list(range(int(av.get('na', 0) or 0)))
            rounds = rounds_from_chain(rpc, scid, av, rs, lambda m: bytes.fromhex(GX.addr_key(m)), floor=floor,
                                       below=gtlib.BelowFloor)
        except gtlib.BelowFloor as e:
            print(f'audit_cluster: {e}')
            return 2
        except (RuntimeError, OSError) as e:
            print(f'audit_cluster: RPC error {type(e).__name__}')
            return 3
    else:
        for f in a.record:
            try:
                rounds += rounds_from_record(json.loads(Path(f).read_text()))
            except (OSError, ValueError) as e:
                print(f'audit_cluster: cannot read {f}: {type(e).__name__}')
                return 2
    if not rounds:
        print('audit_cluster: no rounds')
        return 2
    doc = score(rounds)
    doc.update(measured_at=time.strftime('%Y-%m-%dT%H:%M:%S%z'), source='chain' if a.chain else 'cycle records')
    bad = check(doc)
    if bad:
        print('audit_cluster: refused to write: ' + '; '.join(bad))
        return 5
    if a.out:
        Path(a.out).write_text(json.dumps(doc, indent=1, sort_keys=True) + '\n')
    for c in doc['clusters']:
        print(f"cluster: {', '.join(c['members'])}")
    print(f"{sum(r['flagged'] for r in doc['pairs'])}/{len(doc['pairs'])} pairs flagged (threshold {doc['threshold']:.2e})")
    return 0


if __name__ == '__main__':
    sys.exit(main())
