#!/usr/bin/env python3
"""rpc_methods_doccheck.py — cmd/derod/rpc/RPC_METHODS.md against the Go code it describes (R35 B357, RPC35-08).

Until r35 RPC_METHODS.md said that remote non-browser sockets "have no call-rate limit and no per-call cost", while
rpc_abuse.go charged and scored every non-loopback key since r23, and no doc listed the remote weights. This check reads
the Go source (no build, no node) and the doc, and reports every place where they disagree:

  D1 weights: every method of remote_method_cost (rpc_abuse.go) and foreign_method_cost (ws_foreign_rate.go) is in the
     doc's "Remote call budget" weight table with method_cost = max(both tables), and every name the table lists is
     one of them with that weight.
  D2 the r34 false statement (remote non-browser sockets unlimited) is gone.
  D3 the budget constants the doc states (rate, burst, fresh burst, items per token, response bytes per token, debt
     floor, GetSC scan price, cursor cache, estimate reservations) are the source's values.
  D4 the privacy wiring the doc promises is in the source: SendRawTransaction cuts a verifier stack, remote and
     foreign handlers' errors are sanitized, remote /json_rpc runs on remote_bridge, GetSyncInfo filters by caller
     class before nat_hint, GetSC's NOT AVAILABLE values go through remote_text.
  D5 the GetSyncInfo row names the redacted p2p_nat fields.

  python3 -I harness/intel/rpc_methods_doccheck.py [--json]     exit 0 consistent · 3 a check failed · 2 unreadable
Offline and read-only: it opens files under the repo and writes nothing.
"""
import argparse, json, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
RPC = 'cmd/derod/rpc/'
FILES = ('RPC_METHODS.md', 'rpc_abuse.go', 'ws_foreign_rate.go', 'r24_rpcws.go', 'r34c_response_cost.go',
         'r35_rpc_cost.go', 'r35_getsc_cursor.go', 'r34_estimate_guard.go', 'rpc_dero_sendrawtransaction.go',
         'rpc_dero_getsyncinfo.go', 'rpc_dero_getsc.go', 'ws_hardening.go')
TABLE_HEAD = 'Remote call budget'

# D4: (file, regex, what the doc promises)
PINS = [
    ('rpc_dero_sendrawtransaction.go', r'rejected by daemon err \'%s\'", txid, reply_without_stack\(err\.Error\(\)\)',
     'SendRawTransaction cuts a verifier stack from its reply'),
    ('rpc_abuse.go', r'if v == abuse_ok \{\s*return sanitizing\(h\)', 'remote websocket handlers answer sanitized errors'),
    ('ws_foreign_rate.go', r'return sanitizing\(d\.Assign\(ctx, method\)\)', 'cross-site websocket handlers answer sanitized errors'),
    ('r35_rpc_cost.go', r'jhttp\.NewBridge\(sanitizing_assigner\{d\}', 'remote_bridge answers sanitized errors'),
    ('rpc_abuse.go', r'serve_remote_bridge\(tw, req, key\)', 'scored remote /json_rpc runs on remote_bridge'),
    ('ws_hardening.go', r'serve_remote_bridge\(w, req, ip\)', 'remote /json_rpc with the guard off runs on remote_bridge'),
    ('rpc_dero_getsyncinfo.go', r'syncinfo_for_caller\(ctx, &result\)[^\n]*\n\s*result\.Inbound = nat_hint\(',
     'GetSyncInfo filters p2p_nat by caller class before the inbound hint'),
    ('rpc_dero_getsc.go', r'(?s)(NOT AVAILABLE err: %s", remote_text\(ctx, err\.Error\(\)\).*){2}',
     "both GetSC 'NOT AVAILABLE err' values go through remote_text"),
]
STALE = [r'Same-machine and remote\s+non-browser sockets', r'remote\s+non-browser sockets \(no foreign Origin\) have no call-rate limit']
SYNCINFO_FIELDS = ('p2p_nat.gateway', 'external_ip', 'external_port', 'probe')


def go_map(src, name):
    """The string->int entries of the Go map literal `var name = map[string]int{...}`."""
    m = re.search(r'var ' + re.escape(name) + r' = map\[string\]int\{(.*?)\n\}', src, re.S)
    if not m:
        return None
    return {k: int(v) for k, v in re.findall(r'"([^"]+)":\s*(\d+)', m.group(1))}


def go_num(src, name):
    """A numeric Go constant/var: 200.0, 64 << 10, 1 << 10, time.Minute, int64(4)."""
    m = re.search(r'\b' + re.escape(name) + r'\s*=\s*([^\n/]+)', src)
    if not m:
        return None
    v = m.group(1).strip()
    if v == 'time.Minute':
        return 60
    if (s := re.fullmatch(r'(\d+)\s*<<\s*(\d+)', v)):
        return int(s.group(1)) << int(s.group(2))
    if (s := re.fullmatch(r'(\d+(?:\.\d+)?)', v)):
        f = float(s.group(1))
        return int(f) if f.is_integer() else f
    return None


def doc_table(doc):
    """{method: weight} of the weight table that follows the TABLE_HEAD paragraph (None if absent)."""
    i = doc.find(TABLE_HEAD)
    if i < 0:
        return None
    rows, started = {}, False
    for line in doc[i:].splitlines():
        if line.startswith('| Method | Weight'):
            started = True
            continue
        if not started:
            continue
        if not line.startswith('|'):
            break
        cells = [c.strip() for c in line.strip('|').split('|')]
        if len(cells) != 2 or set(cells[1]) <= set('-'):
            continue
        for name in cells[0].split(','):
            rows[name.strip()] = int(cells[1])
    return rows


def check(texts):
    """Problems (list of 'Dn: ...' strings) for texts = {file name under cmd/derod/rpc: content}."""
    out = []
    doc = texts['RPC_METHODS.md']
    flat = re.sub(r'\s+', ' ', doc)
    remote, foreign = go_map(texts['rpc_abuse.go'], 'remote_method_cost'), go_map(texts['ws_foreign_rate.go'], 'foreign_method_cost')
    if not remote or not foreign:
        return ['D1: remote_method_cost or foreign_method_cost not found in the source']
    want = {m: max(remote.get(m, 1), foreign.get(m, 1), 1) for m in set(remote) | set(foreign)}
    table = doc_table(doc)
    if table is None:
        out.append(f'D1: no "{TABLE_HEAD}" weight table in RPC_METHODS.md')
    else:
        for m, w in sorted(want.items()):
            if m not in table:
                out.append(f'D1: {m} (weight {w}) is not in the doc weight table')
            elif table[m] != w:
                out.append(f'D1: {m} weight {table[m]} in the doc, {w} in the code')
        for m in sorted(set(table) - set(want)):
            out.append(f'D1: the doc weight table lists {m}, which neither Go table has')
    for pat in STALE:
        if re.search(pat, flat):
            out.append(f'D2: the false r34 statement is back: /{pat}/')
    a, r24 = texts['rpc_abuse.go'], texts['r24_rpcws.go']
    rc, cost, cur, est = texts['r34c_response_cost.go'], texts['r35_rpc_cost.go'], texts['r35_getsc_cursor.go'], texts['r34_estimate_guard.go']
    rate, burst, frac = go_num(a, 'ABUSE_DEFAULT_RATE'), go_num(a, 'ABUSE_DEFAULT_BURST'), go_num(a, 'ABUSE_FRESH_BURST_FRAC')
    nums = {'ABUSE_DEFAULT_RATE': rate, 'ABUSE_DEFAULT_BURST': burst, 'ABUSE_FRESH_BURST_FRAC': frac,
            'REMOTE_ITEMS_PER_TOKEN': go_num(r24, 'REMOTE_ITEMS_PER_TOKEN'),
            'RESPONSE_FREE_BYTES': go_num(rc, 'RESPONSE_FREE_BYTES'), 'RESPONSE_BYTES_PER_TOKEN': go_num(rc, 'RESPONSE_BYTES_PER_TOKEN'),
            'ABUSE_DEBT_FLOOR_BURSTS': go_num(cost, 'ABUSE_DEBT_FLOOR_BURSTS'),
            'GETSC_SCAN_ENTRIES_PER_TOKEN': go_num(cur, 'GETSC_SCAN_ENTRIES_PER_TOKEN'),
            'GETSC_CURSOR_CACHE': go_num(cur, 'GETSC_CURSOR_CACHE'), 'GETSC_CURSOR_TTL': go_num(cur, 'GETSC_CURSOR_TTL'),
            'ESTIMATE_RUNAWAY_MAX': go_num(est, 'ESTIMATE_RUNAWAY_MAX')}
    missing = [k for k, v in nums.items() if v is None]
    if missing:
        out.append(f'D3: constants not found in the source: {missing}')
    else:
        kib = nums['RESPONSE_FREE_BYTES'] // 1024
        phrases = [f'rate {rate} weighted calls/s', f'burst {burst} (', f'quarter of the burst ({int(burst * frac)})'
                   if frac == 0.25 else f'{frac} of the burst ({int(burst * frac)})',
                   f'1 extra token per {nums["REMOTE_ITEMS_PER_TOKEN"]} items',
                   (f'1 token per KiB past {kib} KiB' if nums['RESPONSE_BYTES_PER_TOKEN'] == 1024
                    else f'1 token per {nums["RESPONSE_BYTES_PER_TOKEN"]} bytes past {kib} KiB'),
                   f'{nums["ABUSE_DEBT_FLOOR_BURSTS"]} bursts below zero',
                   f'1 token per {nums["GETSC_SCAN_ENTRIES_PER_TOKEN"]} tree entries',
                   f'({nums["GETSC_CURSOR_CACHE"]} cursors, {nums["GETSC_CURSOR_TTL"]} s',
                   f'holds one of {nums["ESTIMATE_RUNAWAY_MAX"]} reservations']
        for p in phrases:
            if p not in flat:
                out.append(f'D3: the doc does not state the source value: "{p}"')
    for f, pat, why in PINS:
        if not re.search(pat, texts[f]):
            out.append(f'D4: {why}: /{pat[:60]}/ not in {RPC}{f}')
    row = next((l for l in doc.splitlines() if l.startswith('| DERO.GetSyncInfo |')), '')
    for fld in SYNCINFO_FIELDS:
        if fld not in row:
            out.append(f'D5: the GetSyncInfo row does not name the redacted field {fld}')
    return out


def load(root=ROOT):
    return {f: (root / RPC / f).read_text(errors='replace') for f in FILES}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--json', action='store_true')
    a = ap.parse_args()
    try:
        texts = load()
    except OSError as e:
        print(f'rpc_methods_doccheck: {e}', file=sys.stderr)
        return 2
    probs = check(texts)
    if a.json:
        print(json.dumps({'ok': not probs, 'problems': probs}, indent=1))
    else:
        for p in probs:
            print(p)
        print(f'rpc_methods_doccheck: {len(probs)} problem(s)')
    return 3 if probs else 0


if __name__ == '__main__':
    sys.exit(main())
