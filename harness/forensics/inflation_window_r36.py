#!/usr/bin/env python3
"""R36 B400 (F-INF): the inflation-window forensics. Did DERO inflate inside a stated UTC time window?

The user (2026-11-30): "there are reports of DERO inflation happening in between Nov 27 - Nov 30 -> I want forensics to
be run to detect if the inflation happened". This tool answers that question for ANY window, with the evidence classes
and verdict grades of rft §0.8.2, from our own nodes (read-only RPC) and two independent implementations of every
formula. The reports themselves are EXT: they steer which window is audited, never what the verdict is (§0.8.10).

What a node can decide, and what it cannot (rft §0.8.2 "the honest limit"):
  * PUBLIC values (coinbase / emission, fees, plaintext burns, SC deposits and payouts, the formula supply) obey exact
    identities: those are graded PROVEN-INFLATION or PROVEN-NO-INFLATION-IN-SCOPE, with the scope written next to it;
  * value created INSIDE an encrypted transfer amount (the range-proof soundness class, §0.5 C1) is invisible to every
    node; it is graded NOT-DECIDABLE-FROM-PUBLIC-DATA, with what was checked (decoder canonicality of every proof
    carrying body, tx uniqueness, plaintext exits against their baseline) and what would decide it.

Checks (each one a pure function over the stage files; the KAT drives them with fixtures):
  W1 coverage      headers for every height of the window on node 1 and node 2; node 3 (stock build) from its floor
  W2 agreement     the block hash, side/orphan flags and reward of every height agree across the nodes that hold it
  W3 block id      the Go decoder's id of each RAW block blob equals the header hash (the blob is the block)
  W4 reward        per block: header reward == Go CalcBlockReward(h) (decoder) == the Python port (disclosure_track
                   supply_formula, read from the source lines) — three readings, two implementations
  W5 supply        CalcSupply at the window edges and every SUPPLY_STEP heights: Go (decoder "s") == Python port ==
                   the emission auditor's formula_supply where it checkpointed that height; GetInfo total_supply at
                   capture == the formula at the capture tip on all three nodes
  W6 emission      the live emission auditors' checkpoint series (node 1 and node 2, read-only copies, CRC-checked per
                   line) joined into clean segments (alerts 0, consistent, unverified 0, issued == formula, payees all
                   explained): every window height must lie in a clean segment of at least one node
  W7 public flows  per tx (Go decoder): fees, plaintext burns, SC deposits, registrations, premine-key use, canonicality
                   failures (a non-canonical point or scalar the consensus verifier still accepts); txid uniqueness and
                   valid_block == the containing block
  W8 baseline      the window's per-day tx counts, fees and plaintext exits against the BASELINE_DAYS before it
                   (INTERPRETATION only: an anomaly steers, it is not a verdict)

  python3 -I harness/forensics/inflation_window_r36.py window  --from-utc 2026-11-27 --to-utc 2026-12-01 --out F
  python3 -I harness/forensics/inflation_window_r36.py collect --window F --stage DIR [--nodes n1,n2,n3] [--decoder BIN]
  python3 -I harness/forensics/inflation_window_r36.py derive  --window F --stage DIR --out harness/runtime/r36_inflation_window.json
  python3 -I harness/forensics/inflation_window_r36.py check   harness/runtime/r36_inflation_window.json   # re-judge, exit 9 on drift
  python3 -I harness/forensics/inflation_window_r36.py render  harness/runtime/r36_inflation_window.json  # the HTML block

Safety (rft §0.8.1 rules 6-7): read-only RPC on 127.0.0.1, never below a node's prune floor, never a write under a
node's datadir (the series files are copied, then read); the stage lives outside the repository; records hold hashes,
counts and heights only (no address, no key, no ring member); no proof construction, only verification outcomes.
Liveness (rft §0.13): `collect` is resumable per file (M3) and writes progress.json {done, phase} for stallwatch.
"""
import argparse, datetime, glob, hashlib, json, math, os, re, shutil, statistics, subprocess, sys, time, urllib.request, zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NODES = {'n1': 10102, 'n2': 20102, 'n3': 50102}
# the pruned floors (rft standing constraint: never read state below them); node 3 is the stock build
FLOORS = {'n1': 7498540, 'n2': 7930057, 'n3': 7969160}
SERIES = {'n1': Path(os.path.expanduser(os.environ.get('DERO_DATADIR', '~/dero-data')) + '/mainnet/emission_series.jsonl'),
          'n2': Path.home() / 'derohe-persist/node2/data/mainnet/emission_series.jsonl'}
RANGE = 100                 # GetBlockHeadersRange cap (cmd/derod/rpc/rpc_dero_explorer.go MAX_HEADERS_RANGE)
TX_BATCH = 20
SUPPLY_STEP = 1000
BASELINE_DAYS = 28
PAUSE_S = 0.02              # between RPC calls: the node's range slots are shared with everything else
ATOMIC = 100000             # GetInfo total_supply is whole DERO (formula atomic // ATOMIC)
GRADES = ('PROVEN-INFLATION', 'PROVEN-NO-INFLATION-IN-SCOPE', 'NOT-DECIDABLE-FROM-PUBLIC-DATA', 'SPECULATION', 'pending')


# ---------------------------------------------------------------- RPC (read-only)
def rpc(port, method, params=None, timeout=60):
    body = {'jsonrpc': '2.0', 'id': 1, 'method': method}
    if params is not None:
        body['params'] = params
    req = urllib.request.Request(f'http://127.0.0.1:{port}/json_rpc', json.dumps(body).encode(),
                                 {'Content-Type': 'application/json'})
    d = json.load(urllib.request.urlopen(req, timeout=timeout))
    if 'error' in d:
        raise RuntimeError(f"{method}: {d['error']}")
    return d['result']


def floor_guard(node, lo):
    if lo < FLOORS[node]:
        raise ValueError(f'{node}: height {lo} is below its prune floor {FLOORS[node]} (never read)')


# ---------------------------------------------------------------- formulas (Python port; Go is the decoder)
def py_formula(root=ROOT):
    sys.path.insert(0, str(Path(root) / 'harness/intel'))
    import disclosure_track as DT
    calc, meta = DT.supply_formula(root)
    base, rri = meta['BaseReward'], meta['RRI']
    return (lambda h: base >> ((h + rri) // rri)), calc, meta


# ---------------------------------------------------------------- window
def resolve_window(ts_of, tip, t_from, t_to, lo_hint):
    """(h0, h1): h0 = the first height whose block time >= t_from; h1 = the last height < t_to, capped at tip. ts_of(h)
    returns the block time in seconds. Pure apart from ts_of."""
    def first_at(t, lo, hi):
        while lo < hi:
            m = (lo + hi) // 2
            if ts_of(m) < t:
                lo = m + 1
            else:
                hi = m
        return lo
    h0 = first_at(t_from, lo_hint, tip)
    h1 = min(tip, first_at(t_to, h0, tip + 1) - 1) if ts_of(tip) >= t_to else tip
    return h0, h1


# ---------------------------------------------------------------- checks (pure)
def coverage(hdrs, h0, h1, floor=None):
    """W1: the heights of [max(h0, floor), h1] missing from hdrs ({height: header})."""
    lo = max(h0, floor or h0)
    return [h for h in range(lo, h1 + 1) if h not in hdrs]


def agreement(by_node):
    """W2: [(height, field, {node: value})] wherever the nodes holding a height disagree on hash / side / orphan /
    reward."""
    out, hs = [], set().union(*[set(v) for v in by_node.values()]) if by_node else set()
    for h in sorted(hs):
        have = {n: v[h] for n, v in by_node.items() if h in v}
        for f in ('hash', 'sideblock', 'orphan_status', 'reward'):
            vals = {n: x.get(f) for n, x in have.items()}
            if len(set(map(str, vals.values()))) > 1:
                out.append((h, f, vals))
    return out


def block_ids(blocks, hdrs):
    """W3: heights whose decoded blob id differs from the header hash, whose height differs, whose blob did not decode
    or does not re-serialize byte-exact."""
    bad = []
    for h, b in blocks.items():
        if not b.get('ok') or not b.get('rs') or h not in hdrs or b.get('id') != hdrs[h]['hash'] or b.get('h') != h:
            bad.append(h)
    return sorted(bad)


def rewards(hdrs, blocks, py_reward):
    """W4: heights where header reward, Go CalcBlockReward (decoder rw) and the Python port do not all agree."""
    bad = []
    for h, x in hdrs.items():
        go = blocks.get(h, {}).get('rw')
        if not (x.get('reward') == go == py_reward(h)):
            bad.append((h, x.get('reward'), go, py_reward(h)))
    return sorted(bad)


def supply_points(go_sup, py_calc, auditor=None):
    """W5: [(height, go, py, auditor)] where Go CalcSupply, the Python port and (if it checkpointed that height) the
    auditor's formula_supply disagree. go_sup / auditor: {height: value}."""
    bad = []
    for h, g in sorted(go_sup.items()):
        p = py_calc(h)
        a = (auditor or {}).get(h)
        if g != p or (a is not None and a != p):
            bad.append((h, g, p, a))
    return bad


def parse_series(text):
    """W6 input: (records, crc_bad) of an emission_series.jsonl text: `<json> <crc32 8 hex>` per line
    (glue/emission/series.go:78); a line whose CRC fails is counted and dropped, never read."""
    recs, bad = [], 0
    for ln in text.splitlines():
        ln = ln.rstrip('\n')
        if not ln.strip():
            continue
        j, _, crc = ln.rpartition(' ')
        try:
            if int(crc, 16) != zlib.crc32(j.encode()) & 0xffffffff:
                bad += 1
                continue
            recs.append(json.loads(j))
        except ValueError:
            bad += 1
    return recs, bad


def clean_segments(recs):
    """W6: [(from, to, reasons)] per segment (newest checkpoint per (seg_start, segment_from)); a segment is clean when
    reasons == []: alerts 0, emission_consistent, unverified_heights 0, issued == formula, payees all explained."""
    last = {}
    for r in recs:
        if r.get('kind') != 'checkpoint':
            continue
        k = (r.get('seg_start'), r.get('segment_from'))
        if k not in last or r.get('segment_to', 0) >= last[k].get('segment_to', 0):
            last[k] = r
    out = []
    for _, r in sorted(last.items(), key=lambda kv: kv[1].get('segment_from', 0)):
        why = []
        if r.get('alerts'):
            why.append(f"alerts {r['alerts']}")
        if not r.get('emission_consistent'):
            why.append('emission inconsistent')
        if r.get('unverified_heights'):
            why.append(f"unverified {r['unverified_heights']}")
        if r.get('issued_emission') != r.get('formula_emission'):
            why.append('issued != formula')
        if 'payees' in r and r.get('payees') != r.get('payees_explained'):
            why.append('payees unexplained')
        out.append((r['segment_from'], r['segment_to'], why))
    return out


ARCH_SEG_RX = re.compile(r'^segment \d+ topo \d+\.\.\d+ heights (\d+)\.\.(\d+): verified (\d+) unverified (\d+) .*?'
                         r'payees (\d+) payees_verified \d+ payees_explained (\d+) consistent (\w+) issued_matches_formula (\w+)', re.M)
ARCH_HEAD_RX = re.compile(r'^archive topo .*?: audited (\d+) unavailable (\d+) errors (\d+) verdicts', re.M)


def archive_segments(text):
    """W6 source 3: [(from, to, reasons)] of an `emission-audit -archive` run's text (tools/emission-audit, on an APFS
    clone); clean = 0 unavailable, 0 errors, 0 unverified, consistent, issued == formula, payees all explained. A text
    without a run header gives [] (nothing is assumed covered)."""
    hd = ARCH_HEAD_RX.search(text)
    if not hd:
        return []
    run_why = ([f'unavailable {hd.group(2)}'] if int(hd.group(2)) else []) + ([f'errors {hd.group(3)}'] if int(hd.group(3)) else [])
    out = []
    for m in ARCH_SEG_RX.finditer(text):
        why = list(run_why)
        if int(m.group(4)):
            why.append(f'unverified {m.group(4)}')
        if m.group(7) != 'true':
            why.append('emission inconsistent')
        if m.group(8) != 'true':
            why.append('issued != formula')
        if m.group(5) != m.group(6):
            why.append('payees unexplained')
        out.append((int(m.group(1)), int(m.group(2)), why))
    return out


def live_segments(live):
    """W6 source 2: [(from, to, reasons)] of the live auditors' current segments at capture (GetEmissionAudit), the same
    clean rule as the series (plus gaps 0 and enabled)."""
    out = []
    for n, v in sorted(live.items()):
        e = v.get('emission')
        if not e or e.get('segment_from') is None:
            continue
        why = []
        if not e.get('enabled'):
            why.append('auditor disabled')
        if e.get('alerts'):
            why.append(f"alerts {e['alerts']}")
        if not e.get('emission_consistent'):
            why.append('emission inconsistent')
        if e.get('unverified_heights'):
            why.append(f"unverified {e['unverified_heights']}")
        if not e.get('issued_matches_formula'):
            why.append('issued != formula')
        if e.get('payees') != e.get('payees_explained'):
            why.append('payees unexplained')
        if e.get('gaps'):
            why.append(f"gaps {e['gaps']}")
        out.append((e['segment_from'], e['segment_to'], why))
    return out


def uncovered(segs, h0, h1):
    """W6: the sub-ranges of [h0, h1] no clean segment covers: [(lo, hi)]."""
    iv = sorted((max(a, h0), min(b, h1)) for a, b, why in segs if not why and b >= h0 and a <= h1)
    gaps, cur = [], h0
    for a, b in iv:
        if a > cur:
            gaps.append((cur, a - 1))
        cur = max(cur, b + 1)
    if cur <= h1:
        gaps.append((cur, h1))
    return gaps


OURS_GLOBS = ('harness/runtime/gt_*mainnet*.json',)
OURS_PRIVATE = Path.home() / 'derohe-persist/gt-sim/runs'      # the private run states (read; never published)
HEX64 = re.compile(r'[0-9a-f]{64}')


def ours_txids(txids, root=ROOT, private=OURS_PRIVATE):
    """W9: the window txids that our own mainnet records name (the game-theory runs): the committed records under
    OURS_GLOBS and the private run states under `private` (*mainnet*/**/*.json*). Only the count and the set
    membership leave this function's caller; no record content is copied."""
    files = [f for g in OURS_GLOBS for f in Path(root).glob(g)]
    if Path(private).is_dir():
        files += [Path(f) for f in glob.glob(str(Path(private) / '*mainnet*' / '**' / '*.json*'), recursive=True)]
    want, hit = set(txids), set()
    for f in files:
        try:
            hit |= want & set(HEX64.findall(f.read_text(errors='replace')))
        except OSError:
            continue
    return hit, len(files)


def flows(txs, blocks, ours=frozenset()):
    """W7: totals and flags over the window's txs ({txid: decoded tx with 'h', 'valid_block', 'invalid'}). The decoder's
    `burn` is the sum of payload BurnValue over ALL assets (DERO and token payloads alike): an SC tx's is its deposit
    into the contract, a BURN / NORMAL tx's a plaintext burn; the DERO-only figures are the auditor's (W6)."""
    t = {'txs': len(txs), 'by_type': {}, 'fees': 0, 'burns': 0, 'sc_deposits': 0, 'registrations': 0,
         'premine_key': 0, 'canon_fail_txs': [], 'undecoded': [], 'misplaced': [], 'invalid_elsewhere': 0,
         'not_reserialized': [], 'id_mismatch': [],
         'ours': {'txs': 0, 'fees': 0, 'sc_deposits': 0, 'burns': 0}, 'other': {'txs': 0, 'fees': 0, 'sc_deposits': 0, 'burns': 0,
                                                                              'by_type': {}}}
    where = {tid: h for h, b in blocks.items() for tid in (b.get('txs') or [])}
    for tid, x in sorted(txs.items()):
        if not x.get('ok'):
            t['undecoded'].append(tid)
            continue
        ty = x.get('ty', '?')
        t['by_type'][ty] = t['by_type'].get(ty, 0) + 1
        side = t['ours'] if tid in ours else t['other']     # W9: our own game-theory txs vs everyone else's
        side['txs'] += 1
        side['fees'] += x.get('fee', 0) or 0
        side['sc_deposits' if ty == 'SC' else 'burns'] += x.get('burn', 0) or 0
        if tid not in ours:
            side['by_type'][ty] = side['by_type'].get(ty, 0) + 1
        t['fees'] += x.get('fee', 0)
        if ty == 'SC':
            t['sc_deposits'] += x.get('burn', 0)
        else:
            t['burns'] += x.get('burn', 0)
        if x.get('rk'):
            t['registrations'] += 1
        if x.get('gk'):
            t['premine_key'] += 1
        if sum((x.get('cf') or {}).values()):
            t['canon_fail_txs'].append(tid)
        if where.get(tid) is None or (x.get('valid_block') and blocks.get(where[tid], {}).get('id') != x['valid_block']):
            t['misplaced'].append(tid)
        if x.get('invalid'):
            t['invalid_elsewhere'] += 1
        if not x.get('rs'):
            t['not_reserialized'].append(tid)
        if x.get('id') != tid:
            t['id_mismatch'].append(tid)
    return t


def baseline(daily, window_days):
    """W8: {metric: {window, base_mean, base_sd, z}} from per-day dicts; z only when the baseline has spread."""
    out = {}
    base = [d for d in daily if d['day'] not in window_days]
    win = [d for d in daily if d['day'] in window_days]
    for m in ('txs', 'fees', 'blocks'):
        bv = [d.get(m, 0) for d in base]
        wv = [d.get(m, 0) for d in win]
        if len(bv) < 3 or not wv:
            out[m] = {'window': wv, 'base_n': len(bv), 'z': None}
            continue
        mu, sd = statistics.mean(bv), statistics.pstdev(bv)
        out[m] = {'window': wv, 'base_n': len(bv), 'base_mean': round(mu, 2), 'base_sd': round(sd, 2),
                  'z_max': round(max((v - mu) / sd for v in wv), 2) if sd else None}
    return out


def verdicts(c):
    """the graded answers (rft §0.8.2) from the check results `c`. Pure."""
    public_fail = bool(c['rewards_bad'] or c['supply_bad'] or c['ids_bad'] or c['agreement'] or c['emission_alerts']
                       or c['flows']['id_mismatch'] or c['flows']['misplaced'] or c['flows']['undecoded'])
    covered = not (c['missing_n1'] or c['missing_n2'] or c['uncovered'])
    if c['rewards_bad'] or c['supply_bad'] or c['emission_alerts']:
        pub = 'PROVEN-INFLATION'
        why = 'a public-value identity fails (see rewards_bad / supply_bad / emission_alerts)'
    elif public_fail:
        pub = 'pending'
        why = ('the nodes disagree, a blob does not decode to its header, or a tx body is undecoded / misplaced / not its '
               'txid: the chain data itself is in question first')
    elif covered:
        pub = 'PROVEN-NO-INFLATION-IN-SCOPE'
        why = ('every block of the window: reward == CalcBlockReward (header, Go, Python), supply formula Go == Python == '
               'auditor, all three nodes agree, and every height lies in a clean emission-audit segment (0 alerts, '
               'issued == formula, every payee explained)')
    else:
        pub = 'pending'
        why = f"not every height is covered: uncovered {c['uncovered'][:5]} missing n1 {c['missing_n1'][:3]} n2 {c['missing_n2'][:3]}"
    hidden = {'grade': 'NOT-DECIDABLE-FROM-PUBLIC-DATA',
              'checked': (f"{c['flows']['txs']} txs decoded; canonicality failures in {len(c['flows']['canon_fail_txs'])}; "
                          f"undecoded {len(c['flows']['undecoded'])}; not byte-exact {len(c['flows']['not_reserialized'])}; "
                          f"id != txid {len(c['flows']['id_mismatch'])}; duplicate / misplaced {len(c['flows']['misplaced'])}; "
                          f"premine-key use {c['flows']['premine_key']}; plaintext exits by txs outside our own records: SC deposits "
                          f"{(c['flows'].get('other') or {}).get('sc_deposits', 'pending')}, burns {(c['flows'].get('other') or {}).get('burns', 'pending')} (atomic)"),
              'would_decide': ('a sound range proof (the verifier gap C1, rft §0.5), or the plaintext amounts; neither is '
                               'available to any node. Hidden value can surface only through plaintext exits (fees, burns, '
                               'SC deposits), whose totals are in `flows` and against the baseline in `baseline`')}
    claim = {'grade': 'SPECULATION' if not public_fail else 'pending',
             'why': ('the reports name no transaction, height or amount we could test; no public source was found '
                     '(searched 2026-11-30); our public-value accounting contradicts any PUBLIC inflation in the window'
                     if pub == 'PROVEN-NO-INFLATION-IN-SCOPE' else 'open until the public verdict is decided')}
    return {'public': {'grade': pub, 'why': why}, 'hidden': hidden, 'reports': claim}


# ---------------------------------------------------------------- collect (network, read-only, resumable)
def _jl_read(p):
    out = {}
    if p.exists():
        for ln in p.read_text().splitlines():
            if ln.strip():
                o = json.loads(ln)
                out[o['k']] = o
    return out


def _progress(stage, **kw):
    (stage / 'progress.json.tmp').write_text(json.dumps(dict(kw, t=time.strftime('%Y-%m-%dT%H:%M:%S%z'))) + '\n')
    os.replace(stage / 'progress.json.tmp', stage / 'progress.json')


def _hdr_row(x):
    """the stored header: public fields; the miner list kept only as its count and SHA-256 (no address on disk)."""
    m = x.get('miners') or []
    return {'k': x['height'], 'hash': x['hash'], 'topo': x['topoheight'], 'ts': x['timestamp'] // 1000,
            'reward': x['reward'], 'txcount': x['txcount'], 'fees': x.get('fees'), 'sideblock': x['sideblock'],
            'orphan_status': x['orphan_status'], 'mj': x['major_version'], 'mn': x['minor_version'],
            'tips': x.get('tips'), 'n_miners': len(m), 'miners_sha': hashlib.sha256('\n'.join(m).encode()).hexdigest()}


def collect_headers(stage, node, lo, hi, done=0):
    floor_guard(node, lo)
    p = stage / f'hdr_{node}.jsonl'
    have = _jl_read(p)
    with open(p, 'a') as f:
        for a in range(lo, hi + 1, RANGE):
            b = min(hi, a + RANGE - 1)
            if all(h in have for h in range(a, b + 1)):
                continue
            try:
                got = rpc(NODES[node], 'DERO.GetBlockHeadersRange', {'start_topoheight': a, 'end_topoheight': b})['headers']
            except RuntimeError as e:
                if 'no such method' not in str(e):
                    raise
                # the stock build (node 3) has no range method (it is an R25 addition): one header per call
                got = []
                for h in range(a, b + 1):
                    if h not in have:
                        got.append(rpc(NODES[node], 'DERO.GetBlockHeaderByTopoHeight', {'topoheight': h})['block_header'])
                        time.sleep(PAUSE_S / 4)
            for x in got:
                if x['height'] not in have and lo <= x['height'] <= hi:
                    row = _hdr_row(x)
                    f.write(json.dumps(row, sort_keys=True) + '\n')
                    have[row['k']] = row
            f.flush()
            _progress(stage, phase=f'headers {node}', done=done + len(have), at=b)
            time.sleep(PAUSE_S)
    return len(have)


class Decoder:
    def __init__(self, binary):
        self.p = subprocess.Popen([binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)

    def ask(self, req):
        self.p.stdin.write(json.dumps(req) + '\n{"k":"f"}\n')
        self.p.stdin.flush()
        return json.loads(self.p.stdout.readline())

    def close(self):
        self.p.stdin.close()
        self.p.wait(timeout=60)


def collect_blocks(stage, lo, hi, dec, done=0):
    """node 1: every block blob (RAW, by SHA-256 in raw/), decoded; every tx body of the window, decoded."""
    floor_guard('n1', lo)
    raw = stage / 'raw'
    raw.mkdir(exist_ok=True)
    pb, pt = stage / 'blocks.jsonl', stage / 'txs.jsonl'
    have_b = _jl_read(pb)
    # a tx row without its body (R36 run 1: the body is in txs_as_hex, as_hex came back empty) is fetched again; the
    # newest row of a txid wins when the file is read
    have_t = {k: v for k, v in _jl_read(pt).items() if v.get('e') != 'no body'}
    with open(pb, 'a') as fb, open(pt, 'a') as ft:
        for h in range(lo, hi + 1):
            if h in have_b:
                d = have_b[h]
            else:
                r = rpc(NODES['n1'], 'DERO.GetBlock', {'height': h})
                blob = r['blob']
                sha = hashlib.sha256(bytes.fromhex(blob)).hexdigest()
                (raw / f'{sha}.blk').write_text(blob)
                d = dec.ask({'k': 'b', 'x': blob})
                row = {'k': h, 'sha': sha, **{x: d.get(x) for x in ('ok', 'e', 'id', 'h', 'rs', 'tips', 'txs', 'mj', 'mn', 'mt', 'mv', 'mb', 'rw')}}
                fb.write(json.dumps(row, sort_keys=True) + '\n')
                have_b[h] = row
            todo = [t for t in (d.get('txs') or []) if t not in have_t]
            for i in range(0, len(todo), TX_BATCH):
                q = rpc(NODES['n1'], 'DERO.GetTransaction', {'txs_hashes': todo[i:i + TX_BATCH]})
                hexes = q.get('txs_as_hex') or []
                for j, (tid, info) in enumerate(zip(todo[i:i + TX_BATCH], q['txs'])):
                    hx = info.get('as_hex') or (hexes[j] if j < len(hexes) else '')
                    tsha = hashlib.sha256(bytes.fromhex(hx)).hexdigest() if hx else None
                    if hx:
                        (raw / f'{tsha}.tx').write_text(hx)
                    dt = dec.ask({'k': 't', 'x': hx}) if hx else {'ok': False, 'e': 'no body'}
                    trow = {'k': tid, 'sha': tsha, 'h': info.get('block_height'), 'valid_block': info.get('valid_block'),
                            'invalid': len(info.get('invalid_block') or []), 'ignored': info.get('ignored'),
                            **{x: dt.get(x) for x in ('ok', 'e', 'id', 'ty', 'rs', 'fee', 'burn', 'val', 'np', 'gk', 'cp', 'cs', 'cf')},
                            'rk': bool(dt.get('rk'))}
                    ft.write(json.dumps(trow, sort_keys=True) + '\n')
                    have_t[tid] = trow
                time.sleep(PAUSE_S)
            if h % 200 == 0:
                fb.flush()
                ft.flush()
                _progress(stage, phase='blocks n1', done=done + len(have_b), at=h, txs=len(have_t))
            time.sleep(PAUSE_S / 4)
    return len(have_b), len(have_t)


def collect_supply(stage, lo, hi, dec):
    p = stage / 'supply_go.json'
    pts = sorted(set([lo - 1, lo, hi] + list(range((lo // SUPPLY_STEP + 1) * SUPPLY_STEP, hi + 1, SUPPLY_STEP))))
    out = {h: dec.ask({'k': 's', 'h': h}).get('sup') for h in pts}
    p.write_text(json.dumps({str(k): v for k, v in out.items()}, sort_keys=True) + '\n')
    return out


def collect_live(stage):
    """GetInfo of all three nodes and GetEmissionAudit of nodes 1-2 at capture; read-only copies of both series files."""
    live = {}
    for n, port in NODES.items():
        i = rpc(port, 'DERO.GetInfo')
        live[n] = {'height': i['height'], 'topoheight': i['topoheight'], 'stableheight': i.get('stableheight'),
                   'total_supply': i.get('total_supply'), 'version': i.get('version')}
        if n in SERIES:
            e = rpc(port, 'DERO.GetEmissionAudit')
            live[n]['emission'] = {k: e.get(k) for k in ('enabled', 'status', 'audited', 'verdicts', 'alerts', 'segment_from',
                                                         'segment_to', 'verified_heights', 'unverified_heights',
                                                         'observed_emission', 'formula_emission', 'issued_emission',
                                                         'emission_consistent', 'issued_matches_formula', 'formula_supply',
                                                         'fees_redistributed', 'sc_deposits', 'sc_payouts', 'burns',
                                                         'payees', 'payees_explained', 'gaps', 'deep_rewinds', 'reorgs',
                                                         'notable', 'limit')}
            shutil.copyfile(SERIES[n], stage / f'series_{n}.jsonl')       # read the copy, never the datadir file
    (stage / 'live.json').write_text(json.dumps(live, indent=1, sort_keys=True) + '\n')
    return live


def collect_baseline(stage, h0, days):
    """node 1 headers for the BASELINE_DAYS before the window (W8), from its floor at the lowest."""
    lo = max(FLOORS['n1'], h0 - days * 4800)
    return collect_headers(stage, 'n1', lo, h0 - 1)


# ---------------------------------------------------------------- gapaudit (offline, on a clone)
def gapaudit(window, stage, state_from, audit_bin, margin=2):
    """W6 source 3: every window range no series / live segment covers is audited offline by tools/emission-audit
    -archive on an APFS clone (cp -c) of state_from's balances/ and topo.map, made inside the stage; the block/tx store
    is opened read-only by the tool. Each run's text is kept as archive_<lo>_<hi>.out (derive reads it). The clone is
    removed afterwards. R36 B404: each run also writes its -json summary archive_<lo>_<hi>.json, the form
    harness/forensics/emission_coverage.py --archive-json joins (disclosure_s7 F4 counts it through that record).
    Returns 0, or 2 when a range is still uncovered afterwards."""
    if ROOT in stage.resolve().parents:
        print('refused: the stage must lie outside the repository')
        return 2
    h0, h1 = window['h0'], window['h1']
    live = json.loads((stage / 'live.json').read_text())
    segs = live_segments(live)
    for n in SERIES:
        segs += clean_segments(parse_series((stage / f'series_{n}.jsonl').read_text())[0])
    segs += [x for f in sorted(stage.glob('archive_*.out')) for x in archive_segments(f.read_text())]
    todo = uncovered(segs, h0, h1)
    if not todo:
        print('gapaudit: nothing uncovered')
        return 0
    clone = stage / f'clone_{int(time.time())}'
    clone.mkdir()
    try:
        subprocess.run(['cp', '-c', '-R', str(state_from / 'balances'), str(clone)], check=True, timeout=1800)   # liveness L3: bounded
        subprocess.run(['cp', '-c', str(state_from / 'topo.map'), str(clone)], check=True, timeout=1800)
        for lo, hi in todo:
            a, b = max(lo - margin, FLOORS['n2']), hi + margin
            r = subprocess.run(['nice', '-n', '15', audit_bin, '-state', str(clone), '-bltx', str(state_from / 'bltx_store'),
                                '-archive', '-from-height', str(a), '-to-height', str(b),
                                '-json', str(stage / f'archive_{a}_{b}.json')], capture_output=True, text=True, timeout=3600)
            (stage / f'archive_{a}_{b}.out').write_text(r.stdout + r.stderr)
            print(f'gapaudit {a}..{b}: rc {r.returncode}; ' + ' | '.join(l for l in (r.stdout + r.stderr).splitlines() if l.startswith(('archive topo', 'segment'))))
    finally:
        shutil.rmtree(clone, ignore_errors=True)
    segs += [x for f in sorted(stage.glob('archive_*.out')) for x in archive_segments(f.read_text())]
    left = uncovered(segs, h0, h1)
    print(f'gapaudit: uncovered after {left or "none"}')
    return 2 if left else 0


# ---------------------------------------------------------------- derive
def _load(stage, name):
    return {int(k) if str(k).lstrip('-').isdigit() else k: v for k, v in _jl_read(stage / name).items()}


def derive(window, stage, root=ROOT):
    h0, h1 = window['h0'], window['h1']
    py_reward, py_calc, meta = py_formula(root)
    hn = {n: {h: x for h, x in _load(stage, f'hdr_{n}.jsonl').items() if h0 <= h <= h1} for n in NODES}
    blocks = {h: b for h, b in _load(stage, 'blocks.jsonl').items() if h0 <= h <= h1}
    txs = _jl_read(stage / 'txs.jsonl')
    go_sup = {int(k): v for k, v in json.loads((stage / 'supply_go.json').read_text()).items()}
    live = json.loads((stage / 'live.json').read_text())
    segs, series_meta, aud_sup = {}, {}, {}
    for n in SERIES:
        recs, bad = parse_series((stage / f'series_{n}.jsonl').read_text())
        segs[n] = clean_segments(recs)
        series_meta[n] = {'records': len(recs), 'crc_bad': bad, 'sha256': _sha(stage / f'series_{n}.jsonl')}
        for r in recs:
            if r.get('kind') == 'checkpoint' and h0 - 1 <= r.get('height', -1) <= h1:
                aud_sup[r['height']] = r.get('formula_supply')
    segs['live'] = live_segments(live)
    segs['archive'] = [s for f in sorted(stage.glob('archive_*.out')) for s in archive_segments(f.read_text())]
    series_meta['archive'] = {f.name: _sha(f) for f in sorted(stage.glob('archive_*.out'))}
    allsegs = [s for n in segs for s in segs[n]]
    unc = uncovered(allsegs, h0, h1)
    alerts = [(n, a, b, why) for n in segs for a, b, why in segs[n] if why and b >= h0 and a <= h1]
    ours, nfiles = ours_txids(txs.keys(), root)
    fl = flows(txs, blocks, ours)
    fl['ours_records_scanned'] = nfiles
    # W5 capture-time supply: GetInfo total_supply (whole DERO) == formula at each node's own reported height
    cap = {n: {'height': v['height'], 'total_supply': v['total_supply'], 'formula': py_calc(v['height']) // ATOMIC,
               'ok': v['total_supply'] == py_calc(v['height']) // ATOMIC} for n, v in live.items()}
    # W8 daily (node 1 headers incl. the baseline)
    allh = _load(stage, 'hdr_n1.jsonl')
    day = {}
    for h, x in allh.items():
        if h > h1:
            continue
        d = datetime.datetime.fromtimestamp(x['ts'], datetime.UTC).strftime('%Y-%m-%d')
        e = day.setdefault(d, {'day': d, 'blocks': 0, 'txs': 0, 'fees': 0})
        e['blocks'] += 1
        e['txs'] += x['txcount']
        e['fees'] += x.get('fees') or 0
    wdays = {datetime.datetime.fromtimestamp(x['ts'], datetime.UTC).strftime('%Y-%m-%d') for h, x in hn['n1'].items()}
    daily = [day[d] for d in sorted(day)]
    first_day, last_day = (daily[0]['day'], daily[-1]['day']) if daily else (None, None)
    daily_full = [d for d in daily if d['day'] not in (first_day,) or d['day'] in wdays]   # the baseline's cut first day dropped
    c = {
        'missing_n1': coverage(hn['n1'], h0, h1, FLOORS['n1']),
        'missing_n2': coverage(hn['n2'], h0, h1, FLOORS['n2']),
        'missing_n3': coverage(hn['n3'], h0, h1, FLOORS['n3']),
        'missing_blocks': coverage(blocks, h0, h1),
        'agreement': agreement(hn),
        'ids_bad': block_ids(blocks, hn['n1']),
        'rewards_bad': rewards(hn['n1'], blocks, py_reward),
        'supply_bad': supply_points(go_sup, py_calc, aud_sup),
        'capture_supply': cap,
        'emission_segments': {n: [s for s in segs[n] if s[1] >= h0 and s[0] <= h1] for n in segs},
        'emission_alerts': alerts,
        'uncovered': unc,
        'series': series_meta,
        'flows': fl,
        'baseline': baseline(daily_full, wdays),
        'daily': daily_full[-(BASELINE_DAYS + 6):],
        'side_blocks': sum(1 for x in hn['n1'].values() if x['sideblock']),
        'versions': sorted({f"{x['mj']}.{x['mn']}" for x in hn['n1'].values()}),
    }
    if not all(x['ok'] for x in cap.values()):
        c['supply_bad'].append(('capture', cap))
    c = json.loads(json.dumps(c, default=list))      # judged in the form it is stored in, so check() re-judges equal
    v = verdicts(c)
    rec = {'_doc': 'harness/forensics/inflation_window_r36.py (rft §7 B400, §0.8.2 grades); stage outside git, files by SHA-256',
           'window': window, 'formula': {k: meta[k] for k in ('PREMINE', 'credit', 'RRI', 'BaseReward', 'src')},
           'decoder_sha256': window.get('decoder_sha256'), 'live': live, 'checks': c, 'verdicts': v,
           'stage_files': {p.name: _sha(p) for p in sorted(stage.glob('*.json*'))},
           'counts': {'heights': h1 - h0 + 1, 'blocks_decoded': len(blocks), 'txs_decoded': len(txs),
                      'hdr': {n: len(x) for n, x in hn.items()}}}
    return rec


def _sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def check(rec):
    """--check: the stored verdicts follow from the stored checks (a hand edit of either FAILs). Pure."""
    want = verdicts(rec['checks'])
    return [] if want == rec['verdicts'] else [f'verdicts drift: stored {rec["verdicts"]["public"]["grade"]} != {want["public"]["grade"]}']


# ---------------------------------------------------------------- render
def fmt(n):
    return f'{n:,}' if isinstance(n, int) else str(n)


def render(rec):
    """the HTML block (soundness page and ledger forensics sections): <!--infwin:begin--> .. <!--infwin:end-->."""
    w, c, v = rec['window'], rec['checks'], rec['verdicts']
    f = c['flows']
    seg = '; '.join(f"{n}: " + ', '.join(f'{a:,}..{b:,}' for a, b, why in s if not why) for n, s in c['emission_segments'].items())
    rows = [
        ('W1 coverage', f"node 1 and node 2 hold every height {w['h0']:,}..{w['h1']:,}; node 3 (stock build) from {FLOORS['n3']:,}",
         not (c['missing_n1'] or c['missing_n2'] or c['missing_n3'])),
        ('W2 agreement', f"{len(c['agreement'])} disagreements in hash / side / orphan / reward across the three nodes", not c['agreement']),
        ('W3 block ids', f"{rec['counts']['blocks_decoded']:,} RAW blobs decoded; {len(c['ids_bad'])} whose id is not the header hash", not c['ids_bad']),
        ('W4 reward', f"{len(c['rewards_bad'])} blocks where header reward, Go CalcBlockReward and the Python port differ", not c['rewards_bad']),
        ('W5 supply', f"{len(c['supply_bad'])} supply points where Go CalcSupply, the Python port and the auditor differ; "
                      f"GetInfo total_supply equals the formula on {sum(x['ok'] for x in c['capture_supply'].values())}/3 nodes",
         not c['supply_bad']),
        ('W6 emission audit', f"clean segments {seg}; uncovered {c['uncovered'] or 'none'}; alerts {len(c['emission_alerts'])}",
         not (c['uncovered'] or c['emission_alerts'])),
        ('W7 public flows', f"{f['txs']:,} txs ({', '.join(f'{k} {n:,}' for k, n in sorted(f['by_type'].items()))}); fees {fmt(f['fees'])}, "
                            f"payload burns {fmt(f['burns'])}, SC deposits {fmt(f['sc_deposits'])} (atomic, all assets); registrations {f['registrations']}; "
                            f"canonicality failures {len(f['canon_fail_txs'])}; undecoded {len(f['undecoded'])}; misplaced {len(f['misplaced'])}",
         not (f['canon_fail_txs'] or f['undecoded'] or f['misplaced'] or f['not_reserialized'] or f['id_mismatch'])),
    ]
    o, u = f.get('other') or {}, f.get('ours') or {}
    if o:
        rows.append(('W9 attribution', f"ours (the game-theory records): {u.get('txs', 0):,} txs, fees {fmt(u.get('fees', 0))}, SC deposits "
                                       f"{fmt(u.get('sc_deposits', 0))}; everyone else: {o.get('txs', 0):,} txs "
                                       f"({', '.join(f'{k} {n:,}' for k, n in sorted(o.get('by_type', {}).items()))}), fees {fmt(o.get('fees', 0))}, "
                                       f"SC deposits {fmt(o.get('sc_deposits', 0))}, burns {fmt(o.get('burns', 0))}", True))
    b = c['baseline']
    z = ', '.join(f"{m} z<sub>max</sub> {b[m].get('z_max')}" for m in ('txs', 'fees', 'blocks') if m in b)
    out = ['<!--infwin:begin-->', '<div class="infwin">',
           f"<p><b>Window</b> {w['from_utc']} .. {w['to_utc']} (UTC): heights {w['h0']:,}..{w['h1']:,} ({w['h1'] - w['h0'] + 1:,} blocks), "
           f"captured {w.get('captured', '?')}.</p>",
           f"<p><b>Public values: {v['public']['grade']}</b> — {v['public']['why']}.</p>",
           f"<p><b>Hidden amounts: {v['hidden']['grade']}</b> — checked: {v['hidden']['checked']}. Would decide: {v['hidden']['would_decide']}.</p>",
           f"<p><b>The reports: {v['reports']['grade']}</b> — {v['reports']['why']}.</p>",
           '<table><thead><tr><th>check</th><th>result</th><th>holds</th></tr></thead><tbody>']
    # the last cell names its check ("W1 holds"), so no two page units are the same text (G22: a bare "yes" collided
    # with the known block's "yes")
    out += [f'<tr><td>{a}</td><td>{d}</td><td>{a.split()[0]} {"holds" if ok else "FAILS"}</td></tr>' for a, d, ok in rows]
    out += ['</tbody></table>', f'<p>Baseline ({BASELINE_DAYS} days before; interpretation only): {z}.</p>',
            '</div>', '<!--infwin:end-->']
    return '\n'.join(out)


# ---------------------------------------------------------------- main
def _utc(s):
    return int(datetime.datetime.fromisoformat(s).replace(tzinfo=datetime.UTC).timestamp())


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('cmd', choices=('window', 'collect', 'gapaudit', 'derive', 'check', 'render'))
    ap.add_argument('record', nargs='?')
    ap.add_argument('--from-utc')
    ap.add_argument('--to-utc')
    ap.add_argument('--window')
    ap.add_argument('--stage')
    ap.add_argument('--out')
    ap.add_argument('--nodes', default='n1,n2,n3')
    ap.add_argument('--decoder', default=str(Path.home() / 'derohe-persist/forensics_raw_r36/b182deep2'))
    ap.add_argument('--baseline-days', type=int, default=BASELINE_DAYS)
    ap.add_argument('--state-from', default=str(Path.home() / 'derohe-persist/node2/data/mainnet'),
                    help='gapaudit: the datadir whose balances/ + topo.map are CLONED (cp -c) into the stage; never opened')
    ap.add_argument('--audit-bin', help='gapaudit: a built tools/emission-audit (go build -o ...)')
    a = ap.parse_args(argv)
    if a.cmd == 'window':
        tip = rpc(NODES['n1'], 'DERO.GetInfo')['topoheight']
        ts = lambda h: rpc(NODES['n1'], 'DERO.GetBlockHeaderByTopoHeight', {'topoheight': h})['block_header']['timestamp'] // 1000
        h0, h1 = resolve_window(ts, tip, _utc(a.from_utc), _utc(a.to_utc), FLOORS['n2'])
        w = {'from_utc': a.from_utc, 'to_utc': a.to_utc, 'h0': h0, 'h1': h1, 'tip_at_resolve': tip,
             'complete': h1 < tip, 'resolved': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
        Path(a.out).write_text(json.dumps(w, indent=1, sort_keys=True) + '\n')
        print(f"inflation window: {a.from_utc}..{a.to_utc} -> heights {h0:,}..{h1:,} ({h1 - h0 + 1:,}), complete {w['complete']}")
        return 0
    if a.cmd == 'collect':
        w = json.loads(Path(a.window).read_text())
        stage = Path(a.stage)
        if ROOT in stage.resolve().parents:
            print('refused: the stage must lie outside the repository')
            return 2
        stage.mkdir(parents=True, exist_ok=True)
        h0, h1 = w['h0'], w['h1']
        n = 0
        for node in a.nodes.split(','):
            n = collect_headers(stage, node, max(h0, FLOORS[node]), h1, n)
        collect_baseline(stage, h0, a.baseline_days)
        dec = Decoder(a.decoder)
        try:
            nb, nt = collect_blocks(stage, h0, h1, dec)
            collect_supply(stage, h0, h1, dec)
        finally:
            dec.close()
        collect_live(stage)
        w['decoder_sha256'] = _sha(a.decoder)
        w['captured'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        Path(a.window).write_text(json.dumps(w, indent=1, sort_keys=True) + '\n')
        _progress(stage, phase='done', done=nb, txs=nt)
        (stage / 'COLLECT.DONE').write_text(w['captured'] + '\n')
        print(f'inflation window collect: {nb:,} blocks, {nt:,} txs, stage {stage.name}; done END')
        return 0
    if a.cmd == 'gapaudit':
        return gapaudit(json.loads(Path(a.window).read_text()), Path(a.stage), Path(a.state_from), a.audit_bin)
    if a.cmd == 'derive':
        w = json.loads(Path(a.window).read_text())
        rec = derive(w, Path(a.stage))
        Path(a.out).write_text(json.dumps(rec, indent=1, sort_keys=True, default=list) + '\n')
        v = rec['verdicts']
        print(f"inflation window {w['h0']:,}..{w['h1']:,}: public {v['public']['grade']} · hidden {v['hidden']['grade']} · "
              f"reports {v['reports']['grade']}")
        return 0
    if a.cmd == 'check':
        rec = json.loads(Path(a.record).read_text())
        bad = check(rec)
        print('inflation window check: ' + ('PASS' if not bad else 'FAIL ' + '; '.join(bad)))
        return 9 if bad else 0
    if a.cmd == 'render':
        print(render(json.loads(Path(a.record).read_text())))
        return 0


if __name__ == '__main__':
    sys.exit(main())
