#!/usr/bin/env python3
"""sc_node_read.py — r34c GT-B53: how the game audit tools read a contract and the node's per-SCID counters.

Before r34c every audit tool asked DERO.GetSC for the WHOLE variable tree in one answer (variables:true, no bound):
for a pool that holds one `pr<h>` key per proven block the answer grows with every epoch. And no tool checked that
the SCID names an installed contract: an unknown SCID answers status OK with an empty contract. Reverts were seen only
indirectly, through balances and counters in the contract's own storage.

  read_vars(call, scid, prefixes=None, topoheight=None, page=PAGE, strict=False)
      DERO.GetSC with `limit` (r34 DVM-I9, cmd/derod/rpc/r34_getsc_paging.go) and the answer's `nextcursor`, one
      prefix at a time when `prefixes` is given (`keysprefix`). Every page of a read is at ONE topoheight (the cursor
      carries it; several prefixes are read at the topoheight of GetInfo, or the one given).
      `installed` (r34 DVM-I9) is checked:
        - an answer with installed false raises NotInstalled;
        - with strict=True, an answer that does not report `installed` (a derod older than r34) raises too.
      The CLI paths pass strict=True; library callers (and their KAT fakes) may leave it off.
  parse_scid_metrics(text, scid)
      The node's per-SCID counters from a /metrics scrape (glue/dvmobs/scid_r34.go, r34 W34-11):
        - sc_scid_calls_total{kind,result};
        - sc_scid_reverts_total{reason};
        - sc_scid_entrypoint_calls_total{entrypoint,result};
        - sc_scid_gas_compute_total and sc_scid_gas_storage_total.
      tracked is false when the node gives the SCID no label of its own (not watched, or the auto slots were full;
      its executions are then counted under scid="other"). The counters count since the node started.
  node_counters(metrics_url, {label: scid}) -> {label: counters}   (GET /metrics, read-only)

  python3 -I harness/gametheory/sc_node_read.py --scid LABEL=SCID [--scid ...] [--metrics URL] [--json]
      prints the counters per label (the SCID shown as a 12-hex prefix only). Exit 0 ok · 2 bad input ·
      3 the node is unreachable.
"""
import argparse, json, re, sys, urllib.request

PAGE = 1000            # entries per GetSC answer (the node allows 1..10000)
MAX_PAGES = 10000      # a read of more pages than this is refused (a cursor loop on a broken node)
METRICS_URL = 'http://127.0.0.1:10102/metrics'


class GetSCError(RuntimeError):
    pass


class NotInstalled(GetSCError):
    pass


def require_installed(r, scid, strict=False):
    """raise NotInstalled for installed false; with strict, also when the node does not report the field."""
    if not isinstance(r, dict):
        raise GetSCError(f'GetSC {str(scid)[:12]}: not an object')
    if 'installed' not in r:
        if strict:
            raise GetSCError(f'GetSC {str(scid)[:12]}: the node does not report installed (derod older than r34)')
        return None
    if r['installed'] is not True:
        raise NotInstalled(f'GetSC {str(scid)[:12]}: no contract is installed under this SCID at the read topoheight')
    return True


def _cursor_topo(c):
    try:
        return int(str(c).split(':', 1)[0])
    except (TypeError, ValueError):
        return None


def read_vars(call, scid, prefixes=None, topoheight=None, page=PAGE, strict=False, max_pages=MAX_PAGES):
    """{'stringkeys', 'uint64keys', 'balance', 'installed', 'topoheight', 'pages'}: the contract's variables, paged
    (see the module doc). call(method, params) -> result."""
    if not (1 <= int(page) <= 10000):
        raise ValueError('page is 1..10000')
    plist = list(prefixes) if prefixes else [None]
    if len(plist) > 1 and topoheight is None:      # one chain point for every prefix
        info = call('DERO.GetInfo', None) or {}
        if 'topoheight' in info:
            topoheight = int(info['topoheight'])
    out = {'stringkeys': {}, 'uint64keys': {}, 'balance': None, 'installed': None, 'topoheight': topoheight, 'pages': 0}
    for pfx in plist:
        cursor = None
        while True:
            q = {'scid': scid, 'variables': True, 'code': False, 'limit': int(page)}
            if pfx is not None:
                q['keysprefix'] = pfx
            if cursor:
                q['cursor'] = cursor              # carries its topoheight; a second topoheight would be -32602
            elif out['topoheight'] is not None:
                q['topoheight'] = int(out['topoheight'])
            r = call('DERO.GetSC', q) or {}
            inst = require_installed(r, scid, strict)
            if out['installed'] is None:
                out['installed'] = inst
            out['pages'] += 1
            if out['pages'] > max_pages:
                raise GetSCError(f'GetSC {str(scid)[:12]}: more than {max_pages} pages')
            out['stringkeys'].update(r.get('stringkeys') or {})
            out['uint64keys'].update(r.get('uint64keys') or {})
            if out['balance'] is None and 'balance' in r:
                out['balance'] = int(r.get('balance') or 0)
            nxt = r.get('nextcursor')
            if not nxt:
                break
            if nxt == cursor:
                raise GetSCError(f'GetSC {str(scid)[:12]}: the cursor did not advance')
            if out['topoheight'] is None:
                out['topoheight'] = _cursor_topo(nxt)
            cursor = nxt
    if out['balance'] is None:
        out['balance'] = 0
    return out


_LINE = re.compile(r'^(sc_scid_[a-z_]+)\{([^}]*)\}\s+([0-9.eE+-]+)\s*$')
_LBL = re.compile(r'([a-z_]+)="((?:[^"\\]|\\.)*)"')


def parse_scid_metrics(text, scid):
    """the node's counters for one SCID from a /metrics text. Pure."""
    scid = str(scid).lower()
    c = {'tracked': False, 'calls': {'invoke': {'ok': 0, 'error': 0}, 'install': {'ok': 0, 'error': 0}},
         'reverts': {}, 'entrypoints': {}, 'gas_compute': 0, 'gas_storage': 0}
    for line in text.splitlines():
        m = _LINE.match(line.strip())
        if not m:
            continue
        lab = dict(_LBL.findall(m.group(2)))
        if lab.get('scid') != scid:
            continue
        c['tracked'] = True
        v = int(float(m.group(3)))
        fam = m.group(1)
        if fam == 'sc_scid_calls_total' and lab.get('kind') in c['calls'] and lab.get('result') in ('ok', 'error'):
            c['calls'][lab['kind']][lab['result']] = v
        elif fam == 'sc_scid_reverts_total':
            c['reverts'][lab.get('reason', '?')] = v
        elif fam == 'sc_scid_entrypoint_calls_total' and lab.get('result') in ('ok', 'error'):
            c['entrypoints'].setdefault(lab.get('entrypoint', '?'), {'ok': 0, 'error': 0})[lab['result']] = v
        elif fam == 'sc_scid_gas_compute_total':
            c['gas_compute'] = v
        elif fam == 'sc_scid_gas_storage_total':
            c['gas_storage'] = v
    c['errors'] = c['calls']['invoke']['error'] + c['calls']['install']['error']
    c['reverts_total'] = sum(c['reverts'].values())
    return c


def fetch_metrics(url=METRICS_URL, timeout=20):
    with urllib.request.urlopen(urllib.request.Request(url), timeout=timeout) as r:
        return r.read(64 << 20).decode('utf-8', 'replace')


def node_counters(metrics_url, scids, text=None):
    """{label: parse_scid_metrics} for {label: scid}; text given = no fetch (tests)."""
    if text is None:
        text = fetch_metrics(metrics_url)
    return {k: parse_scid_metrics(text, s) for k, s in scids.items() if s}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--scid', action='append', default=[], help='LABEL=SCID (64 hex)')
    ap.add_argument('--metrics', default=METRICS_URL)
    ap.add_argument('--json', action='store_true')
    a = ap.parse_args(argv)
    scids = {}
    for x in a.scid:
        k, _, v = x.partition('=')
        if not k or not re.fullmatch(r'[0-9a-f]{64}', v.lower()):
            print(f'--scid wants LABEL=<64 hex>, got {k or "?"}=…')
            return 2
        scids[k] = v.lower()
    if not scids:
        print('give at least one --scid LABEL=SCID')
        return 2
    try:
        out = node_counters(a.metrics, scids)
    except OSError as e:
        print(f'node unreachable: {e}')
        return 3
    if a.json:
        print(json.dumps({k: dict(v, scid=scids[k][:12]) for k, v in out.items()}, indent=1, sort_keys=True))
    else:
        for k, v in out.items():
            print(f"{k} ({scids[k][:12]}): tracked {v['tracked']}, invoke ok {v['calls']['invoke']['ok']} error "
                  f"{v['calls']['invoke']['error']}, reverts {v['reverts_total']} {v['reverts']}")
    return 0


if __name__ == '__main__':
    sys.exit(main())
