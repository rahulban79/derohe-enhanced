#!/usr/bin/env python3
"""sentinel_tasks.py — r34 WS3 (GT-B73/GT-B74): two more deterministic gt_audit tasks that turn the audit bounty into a
cross-node check of the CONSENSUS RULES (task 4) and of the PLAINTEXT FLOWS of the chain (task 5).

Why (the user, 2026-11-20): "the audit bounty pays for detection ... It can't prevent consensus, peer or range-proof
problems". A bounty cannot prevent them; it CAN pay independent nodes to re-derive, over a settled range, the facts that
a consensus fault or a hidden flow would change, so the sponsor's digest and every auditor's must match (gt_audit.bas
Settle: a dissent is the public signal). Tasks 1-3 live in audit_tasks.py; it registers 4 and 5 from here.

  4 consensus  sha256 over one line per height
                 "<h>:<hash>:<difficulty>:<expected>:<miner slots>:<finals>:<ts monotonic 0|1>:<ok 0|1>"
               then "total:<blocks>:<bad>:<difficulty checked>". <expected> is DiffBig recomputed in Python from the tip's
               difficulty and solve time with the constants consensus_intel parses from the tree (D05 rule, D06 bounds
               follow from it; difficulty.go), 'x' when the block has more than one tip or its tip is not the block one
               height below (the linear rule does not apply); slots = len(header miners) (D07: 9 regular + 1 final,
               config BLOCK_TIME - MINIBLOCK_HIGHDIFF + 1), finals = the miniblocks of the block JSON with Final set;
               monotonic = the timestamp is above the parent's (blockchain.go ts_parent). A node on a fork, an eclipsed
               node fed a different chain, or a node whose difficulty rule differs computes a different digest.
  5 flows      sha256 over one line per height
                 "<h>:<base reward>:<header reward>:<fees>:<sc deposits>:<registrations>:<sc payouts>"
               then "total:<blocks>:<base>:<fees>:<deposits>:<registrations>:<payouts>". Everything from stock RPC:
               base = CalcBlockReward(h) (reward_intel constants), fees = sum of every payload's statement fee of the
               block's txs (transaction.go layout, parsed here), deposits = the plaintext DERO burn of SC_TX payloads
               (DERO asset), registrations = REGISTRATION txs, payouts = deposits - sum over the SCs the block called of
               (GetSC balance at the block's topoheight - at topoheight - 1), the plaintext accounting the emission
               auditor uses (glue/emission/emission.go: P = sum(credited deposits) - delta(SC-held DERO)).
               cross_check(): the totals over two consecutive GetEmissionAudit series checkpoints inside the range must
               equal the checkpoints' differences (fees, sc_deposits, sc_payouts, formula_emission vs the base sum);
               flag(): any single plaintext flow >= 100 ppm of formula supply (EMISSION_NOTABLE_PPM) is NOTABLE, and any
               public sum above formula supply is a FAIL. Effects only: these are the observable consequences the
               supply invariant pins (disclosure_track facts); nothing here constructs or describes a proof.

READ-ONLY JSON-RPC (reward_intel.Rpc, <= 4 requests/s, Content-Type application/json); the same floor/settle/span rules
as audit_tasks (refuse()). Keys, addresses and SCIDs are read in memory only; the output carries counts and digests.

  python3 -I harness/gametheory/sentinel_tasks.py --task 4 --from H --upto H2 [--rpc URL]
  python3 -I harness/gametheory/sentinel_tasks.py --task 5 --from H --upto H2 [--rpc URL] [--cross-check]
  python3 -I harness/gametheory/sentinel_tasks.py --aligned [--rpc URL]   # the newest 100-height range between two
                                                                           # emission checkpoints, settled (mainnet step 4)
Exit 0 · 2 refused · 3 RPC error · 5 a cross-check mismatch or a FAIL flag.
"""
import argparse, hashlib, importlib.util, json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE))
import reward_intel as RI  # noqa: E402

TASKS = {4: 'consensus', 5: 'flows'}
NOTABLE_PPM = 100                 # cmd/derod/rpc/emission_audit.go EMISSION_NOTABLE_PPM
ZERO32 = b'\x00' * 32


def _ci():
    """consensus_intel, imported on use (its rules are parsed from the tree it sits in)."""
    spec = importlib.util.spec_from_file_location('consensus_intel_st', ROOT / 'harness/intel/consensus_intel.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def rules(root=ROOT):
    """the consensus constants consensus_intel parses (block_time, mbl_highdiff, diff_e/m/clamp, min_difficulty); raises
    when one does not resolve (a task-4 answer is never computed from typed numbers)."""
    ci = _ci()
    R, missing = ci.load_rules(root)
    need = ('block_time', 'mbl_highdiff', 'diff_e', 'diff_m', 'diff_clamp', 'min_difficulty')
    if any(k in missing or k not in R for k in need):
        raise RuntimeError(f'consensus rules missing: {sorted(set(need) & (set(missing) | (set(need) - set(R))))}')
    return {k: R[k] for k in need}


def expected_difficulty(prev_diff, solve_ms, R):
    """consensus_intel.expected_difficulty (difficulty.go Get_Difficulty_At_Tips, one tip). Pure."""
    import math
    bt = int(R['block_time']['value']) * 1000
    st = min(int(solve_ms), bt * int(R['diff_clamp']['value']))
    if st <= 0:
        return None
    easy = int(math.pow(float(R['diff_e']['value']), ((1 - float(st) / float(bt)) / float(R['diff_m']['value']))) * 10000)
    return max(prev_diff * easy // 10000, int(R['min_difficulty']['value']))


# ───────────────────────────── task 4 ─────────────────────────────
def consensus_lines(blocks, R):
    """blocks: [{'height','hash','difficulty','timestamp','tips','miners','finals'}] for heights lo-2 .. hi in order
    (the first two are context only). -> (lines, summary). Pure."""
    per_block = int(R['block_time']['value']) - int(R['mbl_highdiff']['value']) + 1
    by_h = {int(b['height']): b for b in blocks}
    hs = sorted(by_h)
    lines, bad, checked = [], 0, 0
    for h in hs[2:]:
        b, p, g = by_h[h], by_h.get(h - 1), by_h.get(h - 2)
        exp = 'x'
        if p and g and len(b.get('tips') or []) == 1 and (b['tips'][0] == p['hash']):
            e = expected_difficulty(int(p['difficulty']), int(p['timestamp']) - int(g['timestamp']), R)
            if e is not None:
                exp, checked = e, checked + 1
        slots = len(b.get('miners') or [])
        finals = int(b.get('finals') or 0)
        mono = int(bool(p) and int(b['timestamp']) > int(p['timestamp']))
        ok = int((exp == 'x' or exp == int(b['difficulty'])) and slots == per_block and finals == 1 and mono == 1)
        bad += 1 - ok
        lines.append(f"{h}:{b['hash']}:{int(b['difficulty'])}:{exp}:{slots}:{finals}:{mono}:{ok}")
    lines.append(f'total:{len(lines)}:{bad}:{checked}')
    return lines, {'blocks': len(lines) - 1, 'bad': bad, 'difficulty_checked': checked, 'per_block': per_block}


def consensus_answer(blocks, R):
    lines, summ = consensus_lines(blocks, R)
    return hashlib.sha256('\n'.join(lines).encode()).hexdigest(), summ


def fetch_consensus(rpc, lo, hi):
    out = []
    for h in range(lo - 2, hi + 1):
        r = rpc('DERO.GetBlock', {'height': h})
        bh, js = r['block_header'], json.loads(r.get('json') or '{}')
        out.append({'height': int(bh['height']), 'hash': bh['hash'], 'difficulty': int(bh['difficulty']),
                    'timestamp': int(bh['timestamp']), 'tips': list(bh.get('tips') or []),
                    'miners': list(bh.get('miners') or []),
                    'finals': sum(1 for m in js.get('miniblocks') or [] if m.get('Final'))})
    return out


# ───────────────────────────── task 5: tx layout + SCDATA ─────────────────────────────
class Rd:
    def __init__(self, b):
        self.b, self.i = b, 0

    def take(self, n):
        if self.i + n > len(self.b):
            raise ValueError('short read')
        s = self.b[self.i:self.i + n]
        self.i += n
        return s

    def uvarint(self):
        x = s = 0
        while True:
            c = self.take(1)[0]
            x |= (c & 0x7f) << s
            if c < 0x80:
                return x
            s += 7
            if s > 63:
                raise ValueError('uvarint overflow')


TX_TYPES = ('PREMINE', 'REGISTRATION', 'COINBASE', 'NORMAL', 'BURN_TX', 'SC_TX')   # transaction.go iota order


def cbor_first(b, i=0):
    """(value, next index) of the first CBOR item of b (rpc.Arguments.UnmarshalBinary decodes only the first item; the
    rest is pad). Major types 0-5 and 7 (simple, float); tags are skipped. Pure."""
    ib = b[i]
    mt, ai = ib >> 5, ib & 31
    i += 1

    def arg(ai, i):
        if ai < 24:
            return ai, i
        n = {24: 1, 25: 2, 26: 4, 27: 8}.get(ai)
        if n is None:
            raise ValueError('indefinite CBOR length')
        return int.from_bytes(b[i:i + n], 'big'), i + n
    if mt == 7:
        if ai in (20, 21):
            return ai == 21, i
        if ai in (22, 23):
            return None, i
        n = {25: 2, 26: 4, 27: 8}.get(ai, 0)
        return ('float', b[i:i + n].hex()), i + n
    v, i = arg(ai, i)
    if mt == 0:
        return v, i
    if mt == 1:
        return -1 - v, i
    if mt in (2, 3):
        s = b[i:i + v]
        return (bytes(s) if mt == 2 else s.decode('utf-8', 'replace')), i + v
    if mt == 4:
        out = []
        for _ in range(v):
            x, i = cbor_first(b, i)
            out.append(x)
        return out, i
    if mt == 5:
        out = {}
        for _ in range(v):
            k, i = cbor_first(b, i)
            x, i = cbor_first(b, i)
            out[k if not isinstance(k, bytes) else k.hex()] = x
        return out, i
    if mt == 6:
        return cbor_first(b, i)
    raise ValueError(f'CBOR major type {mt}')


def as_bytes(v):
    """a CBOR-decoded crypto.Hash: a byte string, or an array of 32 small ints (Go encodes [32]byte either way)."""
    if isinstance(v, (bytes, bytearray)):
        return bytes(v)
    if isinstance(v, list) and all(isinstance(x, int) for x in v):
        return bytes(v)
    return None


def parse_tx_flows(raw, plimit=145, types=TX_TYPES):
    """{type, fees, dero_burn, sc: {action, scid(bytes)|None, entrypoint, args}} of one serialized tx (transaction.go
    Deserialize; the payload walk of disclosure_track.parse_tx_proofs, here only to the statements and SCDATA). The
    proofs that follow are not decoded. Pure."""
    r = Rd(raw)
    if r.uvarint() != 1:
        raise ValueError('version != 1')
    r.uvarint(); r.uvarint()
    tt = r.uvarint()
    if tt >= len(types):
        raise ValueError(f'type {tt}')
    t = types[tt]
    out = {'type': t, 'fees': 0, 'dero_burn': 0, 'sc': None}
    if t in ('PREMINE', 'SC_TX'):
        r.uvarint()
    if t in ('PREMINE', 'COINBASE', 'REGISTRATION'):
        r.take(33)
    if t == 'REGISTRATION':
        r.take(64)
    if t not in ('BURN_TX', 'NORMAL', 'SC_TX'):
        return out
    r.uvarint(); r.take(32)
    n = r.uvarint()
    for _ in range(n):
        burn = r.uvarint()
        scid = r.take(32)
        r.take(1); r.take(plimit)
        ring = 1 << r.take(1)[0]
        if ring > 128:
            raise ValueError('ring too large')
        bpp = r.take(1)[0]
        fees = r.uvarint()
        r.take(33)
        r.take(ring * bpp)
        r.take(33 * ring)
        r.take(32)
        out['fees'] += fees
        if scid == ZERO32:
            out['dero_burn'] += burn
    if t == 'SC_TX':
        blob = r.take(r.uvarint())
        m, _ = cbor_first(blob) if blob else ({}, 0)
        m = m if isinstance(m, dict) else {}
        act = m.get('SC_ACTIONU')
        out['sc'] = {'action': 'install' if act == 1 else 'call', 'scid': as_bytes(m.get('SC_IDH')),
                     'entrypoint': m.get('entrypointS'), 'args': {k: v for k, v in m.items()
                                                                   if k not in ('SC_ACTIONU', 'SC_IDH', 'entrypointS', 'SC_CODES')}}
    return out


def flow_line(h, base, header_reward, txs, sc_delta):
    """one task-5 line and its numbers. txs: [parse_tx_flows dicts]; sc_delta: sum over the called SCs of the balance
    change at this block (signed). Pure."""
    fees = sum(t['fees'] for t in txs)
    dep = sum(t['dero_burn'] for t in txs if t['type'] == 'SC_TX')
    regs = sum(1 for t in txs if t['type'] == 'REGISTRATION')
    pay = dep - int(sc_delta)
    if pay < 0:
        raise ValueError(f'height {h}: SC balances rose by more than the deposits ({sc_delta} > {dep})')
    big = max([t['fees'] for t in txs] + [t['dero_burn'] for t in txs] + [pay, 0])
    return f'{h}:{base}:{header_reward}:{fees}:{dep}:{regs}:{pay}', {'height': h, 'base': base, 'fees': fees,
                                                                       'deposits': dep, 'registrations': regs,
                                                                       'payouts': pay, 'max_flow': big}


def flows_answer(rows):
    """rows: [{'line', 'n': flow_line numbers}] in height order -> (answer, summary). Pure."""
    tot = {k: sum(r['n'][k] for r in rows) for k in ('base', 'fees', 'deposits', 'registrations', 'payouts')}
    lines = [r['line'] for r in rows]
    lines.append('total:{}:{base}:{fees}:{deposits}:{registrations}:{payouts}'.format(len(rows), **tot))
    return hashlib.sha256('\n'.join(lines).encode()).hexdigest(), dict(blocks=len(rows), **tot,
                                                                     max_flow=max([r['n']['max_flow'] for r in rows] + [0]))


def fetch_flows(rpc, lo, hi, c=None, plimit=145):
    """[{'line','n'}] for heights lo..hi from stock RPC (GetBlock, GetTransaction, GetSC with topoheight)."""
    c = c or RI.constants()[0]
    rows = []
    for h in range(lo, hi + 1):
        r = rpc('DERO.GetBlock', {'height': h})
        bh, js = r['block_header'], json.loads(r.get('json') or '{}')
        topo = int(bh['topoheight'])
        ids = list(js.get('tx_hashes') or [])
        txs = []
        for i in range(0, len(ids), 16):
            res = rpc('DERO.GetTransaction', {'txs_hashes': ids[i:i + 16]})
            hexes = res.get('txs_as_hex') or [t.get('as_hex') or '' for t in res.get('txs') or []]
            for tid, hx in zip(ids[i:i + 16], hexes):
                p = parse_tx_flows(bytes.fromhex(hx), plimit)
                if p['sc'] is not None and p['sc']['action'] == 'install':
                    p['sc']['scid'] = bytes.fromhex(tid)
                txs.append(p)
        called = sorted({t['sc']['scid'].hex() for t in txs if t['sc'] and t['sc']['scid']})
        delta = 0
        for s in called:
            now = _sc_balance(rpc, s, topo)
            before = _sc_balance(rpc, s, topo - 1)
            delta += now - before
        line, n = flow_line(h, RI.calc_block_reward(h, c), int(bh.get('reward') or 0), txs, delta)
        rows.append({'line': line, 'n': n})
    return rows


def _sc_balance(rpc, scid, topo):
    try:
        return int(rpc('DERO.GetSC', {'scid': scid, 'code': False, 'variables': False, 'topoheight': int(topo)}).get('balance') or 0)
    except RuntimeError:
        return 0                                     # not installed yet at that topoheight


# ───────────────────────────── task 5 cross-check and flags ─────────────────────────────
def cross_check(rows, checkpoints):
    """compare the task-5 totals over every pair of consecutive emission checkpoints (same segment) whose span lies
    inside the rows' heights with the checkpoints' differences. -> {pairs, mismatches: [..], overlap_heights}. Pure."""
    by_h = {r['n']['height']: r['n'] for r in rows}
    cps = sorted((c for c in checkpoints or [] if c.get('kind', 'checkpoint') == 'checkpoint'), key=lambda c: c['height'])
    pairs, mism, overlap = 0, [], 0
    for a, b in zip(cps, cps[1:]):
        if a.get('segment_from') != b.get('segment_from'):
            continue
        hs = range(int(a['segment_to']) + 1, int(b['segment_to']) + 1)
        if not hs or any(h not in by_h for h in hs):
            continue
        pairs += 1
        overlap += len(hs)
        ours = {'fees': sum(by_h[h]['fees'] for h in hs), 'sc_deposits': sum(by_h[h]['deposits'] for h in hs),
                'sc_payouts': sum(by_h[h]['payouts'] for h in hs), 'formula_emission': sum(by_h[h]['base'] for h in hs)}
        node = {k: int(b[k]) - int(a[k]) for k in ours}
        for k in ours:
            if ours[k] != node[k]:
                mism.append({'from': hs[0], 'upto': hs[-1], 'field': k, 'task5': ours[k], 'auditor': node[k]})
    return {'pairs': pairs, 'overlap_heights': overlap, 'mismatches': mism, 'ok': pairs > 0 and not mism}


def flag(summary, formula_supply):
    """[(grade, text)]: NOTABLE for a single flow >= NOTABLE_PPM of formula supply; FAIL for a public sum above formula
    supply (no plaintext total of a range can exceed all the DERO there is). Pure."""
    out, fs = [], int(formula_supply)
    if fs <= 0:
        return [('FAIL', 'formula supply unknown or 0')]
    if int(summary.get('max_flow') or 0) * 1_000_000 >= NOTABLE_PPM * fs:
        out.append(('NOTABLE', f"a single plaintext flow of {summary['max_flow']} is >= {NOTABLE_PPM} ppm of formula supply"))
    for k in ('fees', 'deposits', 'payouts', 'base'):
        if int(summary.get(k) or 0) > fs:
            out.append(('FAIL', f'the {k} sum {summary[k]} exceeds formula supply {fs}'))
    return out


def aligned_range(checkpoints, tip, settle=20):
    """(from, upto) of the newest pair of consecutive same-segment checkpoints whose upper end is settled (<= tip -
    settle): the range a task-5 round can cross-check exactly. None when there is none. Pure."""
    cps = sorted((c for c in checkpoints or [] if c.get('kind', 'checkpoint') == 'checkpoint'), key=lambda c: c['height'])
    for a, b in reversed(list(zip(cps, cps[1:]))):
        if a.get('segment_from') == b.get('segment_from') and int(b['segment_to']) <= tip - settle:
            return int(a['segment_to']) + 1, int(b['segment_to'])
    return None


def compute(task, lo, hi, rpc, root=ROOT, cross=False):
    """task 4 or 5 over [lo, hi] (the caller applied audit_tasks.refuse). -> (summary dict, answer)."""
    if task == 4:
        ans, summ = consensus_answer(fetch_consensus(rpc, lo, hi), rules(root))
        return summ, ans
    if task == 5:
        rows = fetch_flows(rpc, lo, hi, RI.constants(root)[0])
        ans, summ = flows_answer(rows)
        if cross:
            au = rpc('DERO.GetEmissionAudit')
            summ['cross_check'] = cross_check(rows, (au.get('series') or {}).get('last') or [])
            summ['flags'] = flag(summ, au.get('formula_supply') or 0)
        return summ, ans
    raise ValueError(f'unknown sentinel task {task}')


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--task', type=int, choices=sorted(TASKS))
    ap.add_argument('--from', dest='lo', type=int)
    ap.add_argument('--upto', dest='hi', type=int)
    ap.add_argument('--rpc', default=RI.RPC_URL)
    ap.add_argument('--cross-check', action='store_true')
    ap.add_argument('--aligned', action='store_true')
    a = ap.parse_args(argv)
    rpc = RI.Rpc(url=a.rpc)
    try:
        if a.aligned:
            au = rpc('DERO.GetEmissionAudit')
            tip = int(rpc('DERO.GetInfo')['height'])
            print(json.dumps({'aligned': aligned_range((au.get('series') or {}).get('last') or [], tip), 'tip': tip}))
            return 0
        if a.task is None or a.lo is None or a.hi is None:
            ap.error('--task, --from and --upto are required')
        sys.path.insert(0, str(HERE))
        import audit_tasks as AT  # noqa: E402
        # R34 GT-B92 / GT-B88: THIS node's floor (AT.node_floor: max(PRUNED_FLOOR, its prunedheight); node 2 7,930,057)
        why = AT.refuse(a.lo, a.hi, int(rpc('DERO.GetInfo')['height']), floor=AT.node_floor(rpc))
        if why:
            print(f'sentinel_tasks: refused: {why}')
            return 2
        summ, ans = compute(a.task, a.lo, a.hi, rpc, cross=a.cross_check)
    except (RuntimeError, OSError) as e:
        print(f'sentinel_tasks: RPC error {type(e).__name__}')
        return 3
    out = {'task': a.task, 'name': TASKS[a.task], 'from': a.lo, 'upto': a.hi, 'answer': ans, 'summary': summ}
    text = json.dumps(out, sort_keys=True)
    if RI.ADDR_RX.search(text):
        print('sentinel_tasks: refused: an address would be printed')
        return 6
    print(text)
    bad = (summ.get('cross_check') or {}).get('mismatches') or any(g == 'FAIL' for g, _ in summ.get('flags') or [])
    return 5 if bad else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
