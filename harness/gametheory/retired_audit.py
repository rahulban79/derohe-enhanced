#!/usr/bin/env python3
"""retired_audit.py — r34 close GT-B39 (artifacts/dero-game-theory-rft.md §7 GT-B39, D-GT-20, critic CRIT-09): every
contract our runs ever installed on mainnet is read once (read-only DERO.GetSC: code, balance, asset balances, frozen),
classified by the code it runs, and every RETIRED one must hold 0 DERO and 0 of any asset: a retired contract runs
code we no longer audit (the R32 GT-A01 code lets anyone re-initialise it), so holding nothing is its only safe state.

  inventory   every SCID in the private run states <GT_HOME>/runs/*/state.json of the network (never written to a
              tracked file; the record keeps sha256(SCID)[:12] and the run label only)
  generation  the code GetSC returns, matched byte for byte against the CURRENT contract files
              (gametheory/contracts/*.bas and r34/*.bas: 'live') and else against every committed version of
              gametheory/contracts/ in git history ('retired', named by file and commit); code matching nothing is
              'unknown' and counted as retired (it is not a file we audit)
  superseded  R36 GT-B144: two installed generations of one contract key can both run a CURRENT file (v3 in
              gametheory/contracts/*.bas, v4 in r34/*.bas): only the generation of the newest run (its state.json
              'created') is 'live'; every older one is 'superseded' (superseded_by names the run). A superseded contract
              runs audited code, so the 0-DERO rule does not apply; what it still holds is reported (superseded_hold_atomic)
  gate        check(record): every retired (or unknown) contract has balance 0 and every asset balance 0; the record
              holds no 64-hex id, address or local path; every entry names its generation and the topoheight read.
              A retired gt_pool is the one exception, by construction (decided at the R34 close, evidence: the v2
              pool close record decomposition_after): its `burned` counter is DERO the contract keeps forever and its
              unclaimed pots leave only through a member's proven Claim (no owner path, r33/gt_pool.bas), so it can
              never reach 0. For it the gate requires every stake 0 (all principal returned), 0 assets and
              balance == unclaimed pots (P<e>) + burned exactly: nothing else may be held
Read-only: one GetSC (code + variables) per SCID at the node's current topoheight, nothing sent.

  python3 -I harness/gametheory/retired_audit.py --live [--rpc 127.0.0.1:10102] [--out FILE]   read + record
  python3 -I harness/gametheory/retired_audit.py --check [FILE]                                gate on a record
  python3 -I harness/gametheory/retired_audit.py --live --second-rpc 127.0.0.1:20102 --out SCRATCH
              R34 GT-B90: node 1 (--rpc) and node 2 at ONE pinned topoheight (pool_audit.shared_read_at: min(tips) - 8,
              refused below the max of both node floors or when the nodes name different blocks there); the record
              holds node 1's audit, both nodes' read point and the field diff of the two audits; any difference
              refuses (exit 4). --out is required and is never the committed record.
Exit 0 PASS · 3 a retired contract holds value (or the record fails a check) · 2 no input / refused read · 4 the two
nodes differ · 6 privacy refusal.
"""
import argparse, datetime, hashlib, json, os, re, subprocess, sys, urllib.request
from pathlib import Path
_KIT = str(Path(__file__).resolve().parents[1] / 'kit')
if _KIT not in sys.path:
    sys.path.append(_KIT)
import privkit  # noqa: E402  (R35 B375 FX-GT-11: the shared privacy recogniser)

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
OUT = ROOT / 'harness/runtime/gt_retired_mainnet.json'
ZERO = '0' * 64
HEX64 = re.compile(r'\b[0-9a-f]{64}\b')
ADDR_RX = privkit.ADDR_RX
PATH_RX = re.compile(r'/(Users|home|private|tmp)/')


def sid(scid):
    """the record's SCID label: the first 12 hex of sha256 of the SCID (stable, not the SCID). Pure."""
    return hashlib.sha256(str(scid).lower().encode()).hexdigest()[:12]


def run_inventory(network='mainnet', home=None):
    """[(run, key, scid)] from <GT_HOME>/runs/*/state.json of `network`, sorted, an SCID listed once (first run wins).
    Pure apart from the reads."""
    home = Path(home or os.environ.get('GT_HOME') or Path.home() / 'derohe-persist' / 'gt-sim')
    out, seen = [], set()
    for f in sorted(home.glob('runs/*/state.json')):
        try:
            d = json.loads(f.read_text())
        except (OSError, ValueError):
            continue
        if d.get('network') != network or not isinstance(d.get('scids'), dict):
            continue
        for k, v in sorted(d['scids'].items()):
            v = str(v or '').lower()
            if len(v) == 64 and v not in seen:
                seen.add(v)
                out.append((f.parent.name, k, v))
    return out


def current_files(root=ROOT):
    """{sha256(bytes): rel} of the current contract files (the live generations). Pure apart from the reads."""
    d = Path(root) / 'gametheory/contracts'
    out = {}
    # R36 GT-B144: every generation directory from r34 on (r35/gt_audit_v35.bas is the live audit since R36); r33/ is
    # the frozen copy of retired code and stays out
    gens = sorted(x for x in d.glob('r[0-9]*') if x.is_dir() and x.name[1:].isdigit() and int(x.name[1:]) >= 34)
    for f in sorted(list(d.glob('*.bas')) + [b for g in gens for b in g.glob('*.bas')]):
        out.setdefault(hashlib.sha256(f.read_bytes()).hexdigest(), f.relative_to(d).as_posix())
    return out


def history_files(root=ROOT):
    """{sha256(bytes): (rel, commit8)} of every .bas under gametheory/contracts/ in git history (oldest commit kept).
    Empty when git is not available. Pure apart from git reads."""
    out = {}
    try:
        cs = subprocess.run(['git', '-C', str(root), 'log', '--all', '--reverse', '--format=%H', '--', 'gametheory/contracts'],
                            capture_output=True, text=True, timeout=120).stdout.split()
        for c in cs:
            ls = subprocess.run(['git', '-C', str(root), 'ls-tree', '-r', '--name-only', c, 'gametheory/contracts'],
                                capture_output=True, text=True, timeout=60).stdout.split()
            for f in ls:
                if f.endswith('.bas'):
                    b = subprocess.run(['git', '-C', str(root), 'show', f'{c}:{f}'], capture_output=True, timeout=60).stdout
                    out.setdefault(hashlib.sha256(b).hexdigest(), (f[len('gametheory/contracts/'):], c[:8]))
    except (OSError, subprocess.SubprocessError):
        return {}
    return out


def classify(code, cur, hist):
    """{'status': live | retired | unknown, 'file', 'commit', 'sha12'} for an on-chain code string. Pure."""
    h = hashlib.sha256((code or '').encode()).hexdigest()
    if code and h in cur:
        return {'status': 'live', 'file': cur[h], 'commit': None, 'sha12': h[:12]}
    if code and h in hist:
        return {'status': 'retired', 'file': hist[h][0], 'commit': hist[h][1], 'sha12': h[:12]}
    return {'status': 'unknown', 'file': None, 'commit': None, 'sha12': h[:12] if code else None}


def entry(run, key, scid, sc, cur, hist):
    """one record entry from a GetSC result `sc` (code + variables). Pure."""
    g = classify(sc.get('code') or '', cur, hist)
    assets = {k: int(v) for k, v in (sc.get('balances') or {}).items() if str(k).lower() != ZERO}
    sk = sc.get('stringkeys') or {}
    e = {'run': run, 'key': key, 'scid_sha12': sid(scid), **g, 'balance_atomic': int(sc.get('balance') or 0),
         'assets_nonzero': sum(1 for v in assets.values() if v), 'assets_atomic_total': sum(assets.values()),
         'assets_listed': len(assets), 'frozen': sk.get('frozen'), 'installed': bool(sc.get('code'))}
    if is_pool(e):
        e.update(pool_parts(sk))
    return e


def run_created(network='mainnet', home=None):
    """{run: created} of the run states (the 'created' ISO time; '' when absent). Pure apart from the reads."""
    home = Path(home or os.environ.get('GT_HOME') or Path.home() / 'derohe-persist' / 'gt-sim')
    out = {}
    for f in sorted(home.glob('runs/*/state.json')):
        try:
            d = json.loads(f.read_text())
        except (OSError, ValueError):
            continue
        if d.get('network') == network:
            out[f.parent.name] = str(d.get('created') or '')
    return out


def mark_superseded(es, created):
    """R36 GT-B144: per contract key, every 'live' entry but the one of the newest run (created; ties: the run name)
    becomes 'superseded' with superseded_by = that run. Returns the entries (changed in place). Pure."""
    by = {}
    for e in es:
        if e.get('status') == 'live':
            by.setdefault(e['key'], []).append(e)
    for k, xs in by.items():
        top = max(xs, key=lambda e: (str(created.get(e['run'], '')), e['run']))
        for e in xs:
            if e is not top:
                e['status'] = 'superseded'
                e['superseded_by'] = top['run']
    return es


def is_pool(e):
    """a retired gt_pool generation (the by-construction exception of the gate). Pure."""
    return e.get('status') == 'retired' and str(e.get('file') or '').rsplit('/', 1)[-1].startswith('gt_pool')


def _u(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def pool_parts(sk):
    """{stakes_atomic, pots_atomic, burned_atomic, stakes_nonzero} from gt_pool storage (s_<tag>, P<e>, burned). Pure."""
    st = [_u(v) for k, v in sk.items() if re.fullmatch(r's_[0-9a-f]{16}', str(k))]
    pots = sum(_u(v) for k, v in sk.items() if re.fullmatch(r'P\d+', str(k)))
    return {'stakes_atomic': sum(st), 'stakes_nonzero': sum(1 for x in st if x), 'pots_atomic': pots,
            'burned_atomic': _u(sk.get('burned'))}


def problems(e):
    """the gate's problems with one entry (a retired or unknown contract holding anything). Pure."""
    if e.get('status') in ('live', 'superseded'):
        return []
    out = []
    if is_pool(e):
        bal = int(e.get('balance_atomic') or 0)
        if 'stakes_atomic' not in e:
            out.append(f"{e['run']}:{e['key']} {e['scid_sha12']} (retired pool) has no storage decomposition")
        elif int(e['stakes_atomic']) != 0:
            out.append(f"{e['run']}:{e['key']} {e['scid_sha12']} (retired pool) still holds stakes {e['stakes_atomic']}")
        elif bal != int(e['pots_atomic']) + int(e['burned_atomic']):
            out.append(f"{e['run']}:{e['key']} {e['scid_sha12']} (retired pool) balance {bal} != pots {e['pots_atomic']}"
                       f" + burned {e['burned_atomic']}")
    elif int(e.get('balance_atomic') or 0) != 0:
        out.append(f"{e['run']}:{e['key']} {e['scid_sha12']} ({e.get('status')}) holds {e['balance_atomic']} atomic DERO")
    if int(e.get('assets_nonzero') or 0) != 0 or int(e.get('assets_atomic_total') or 0) != 0:
        out.append(f"{e['run']}:{e['key']} {e['scid_sha12']} ({e.get('status')}) holds {e['assets_nonzero']} asset(s)")
    return out


def warnings(e):
    """R35 GT-B141 (K7): a retired pool's pots pass the gate by construction (problems() checks only stakes and the
    balance identity), but nothing proves for a retired generation, so its pots are STRANDED operator DERO: a WARN with
    the amount, never 'holds nothing'. Pure."""
    if is_pool(e) and int(e.get('pots_atomic') or 0) > 0:
        return [f"WARN {e['run']}:{e['key']} {e['scid_sha12']} (retired pool) strands pots {int(e['pots_atomic'])} atomic "
                f"(no prover runs for a retired generation; Rollover only moves them)"]
    return []


def stranded_atomic(es):
    """the pots of every retired pool generation (K7 'stranded'). Pure."""
    return sum(int(e.get('pots_atomic') or 0) for e in es if is_pool(e))


def check(rec):
    """[problems] of a record: privacy, shape, and the 0-DERO / 0-asset rule for every retired or unknown entry. Pure."""
    text = json.dumps(rec, sort_keys=True)
    out = []
    if HEX64.search(text):
        out.append('a 64-hex id is in the record')
    if ADDR_RX.search(text):
        out.append('an address is in the record')
    if PATH_RX.search(text):
        out.append('a local path is in the record')
    es = rec.get('contracts') or []
    if not es:
        out.append('no contract in the record')
    if not isinstance(rec.get('topoheight'), int) or rec['topoheight'] <= 0:
        out.append('no topoheight')
    for e in es:
        if not re.fullmatch(r'[0-9a-f]{12}', str(e.get('scid_sha12', ''))):
            out.append(f"{e.get('run')}:{e.get('key')} has no 12-hex scid_sha12")
        if e.get('status') not in ('live', 'superseded', 'retired', 'unknown'):
            out.append(f"{e.get('run')}:{e.get('key')} has no generation status")
        out += problems(e)
    n_ret = sum(1 for e in es if e.get('status') not in ('live', 'superseded'))
    if rec.get('retired') != n_ret:
        out.append(f"retired count {rec.get('retired')} != {n_ret} entries")
    return out


def live_dups(rec):
    """R36 GT-B144: [contract keys with more than one generation labelled 'live'] (a record written before the
    superseded rule; gt_fresh retired_live fails the same, the --check gate stays the holdings rule). Pure."""
    live = {}
    for e in rec.get('contracts') or []:
        if e.get('status') == 'live':
            live.setdefault(e.get('key'), []).append(e.get('run'))
    return [f'{k}: {len(v)} generations labelled live ({", ".join(map(str, v))})' for k, v in sorted(live.items(), key=lambda kv: str(kv[0])) if len(v) > 1]


def rpc(hostport, method, params=None):
    q = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': method, **({'params': params} if params else {})}).encode()
    r = urllib.request.Request(f'http://{hostport}/json_rpc', q, {'Content-Type': 'application/json'})
    d = json.loads(urllib.request.urlopen(r, timeout=60).read())
    if 'result' not in d:
        raise RuntimeError(f"{method}: {d.get('error')}")
    return d['result']


def live(hostport, inv, root=ROOT, read_at=None, call=None, files=None, created=None):
    """the record from a read-only walk over `inv` at the node's current topoheight, or (R34 GT-B90) at read_at
    ({'topoheight', 'height'}, pool_audit.shared_read_at): every GetSC then names that topoheight. call(hostport,
    method, params) replaces the RPC (KAT); files = (current, history) when already computed."""
    call = call or rpc
    info = call(hostport, 'DERO.GetInfo', None) if read_at is None else dict(read_at)
    cur, hist = files or (current_files(root), history_files(root))
    pin = {'topoheight': int(read_at['topoheight'])} if read_at is not None else {}
    es = []
    for run, key, scid in inv:
        sc = call(hostport, 'DERO.GetSC', {'scid': scid, 'code': True, 'variables': True, **pin})
        es.append(entry(run, key, scid, sc, cur, hist))
    mark_superseded(es, created or {})
    return {'record': 'r34 GT-B39 retired-contract audit (harness/gametheory/retired_audit.py)',
            'measured_at': datetime.datetime.now().astimezone().isoformat(timespec='seconds'),
            'network': 'mainnet', 'topoheight': int(info['topoheight']), 'height': int(info['height']),
            'source': 'read-only DERO.GetSC (code + variables) per SCID of the private run states',
            'contracts': es, 'live': sum(1 for e in es if e['status'] == 'live'),
            'superseded': sum(1 for e in es if e['status'] == 'superseded'),
            'superseded_hold_atomic': sum(int(e['balance_atomic']) for e in es if e['status'] == 'superseded'),
            'retired': sum(1 for e in es if e['status'] not in ('live', 'superseded')),
            'retired_gate_ok': all(not problems(e) for e in es),
            'retired_stranded_atomic': stranded_atomic(es),
            'warnings': [w for e in es for w in warnings(e)],
            # R35 GT-B141: 'holds nothing' only when no retired pool strands pots either (the R34 field counted them as nothing)
            'retired_hold_nothing': all(not problems(e) for e in es) and stranded_atomic(es) == 0}


def _pa():
    """harness/gametheory/pool_audit.py (R34 GT-B87 shared_read_at / field_diff), loaded by path"""
    import importlib.util as _iu
    sp = _iu.spec_from_file_location('pool_audit_retired', HERE / 'pool_audit.py')
    m = _iu.module_from_spec(sp)
    sp.loader.exec_module(m)
    return m


def live_two(n1, n2, inv, root=ROOT, call=None, settle=None, created=None):
    """R34 GT-B90: the audit on node 1 and node 2 at ONE pinned topoheight (pool_audit.shared_read_at: refused with
    gtlib.BelowFloor below the max of both node floors, pool_audit.NodeMismatch when the nodes name different blocks
    there). One record: node 1's audit, the read point, both node fingerprints, the field diff and match."""
    call = call or rpc
    PA = _pa()
    at = PA.shared_read_at([n1, n2], call, settle=PA.SETTLE if settle is None else settle)
    files = (current_files(root), history_files(root))
    recs = [live(n, inv, root, read_at=at, call=call, files=files, created=created) for n in (n1, n2)]
    d = PA.field_diff(recs[0], recs[1])
    rec = dict(recs[0])
    rec['two_node'] = {'read_at': {k: at[k] for k in ('topoheight', 'height', 'floor', 'block12')}, 'nodes': at['nodes'],
                       'match': not d, 'diff_n': len(d), 'diff_fields': sorted({str(x['field']) for x in d})[:100]}
    return rec


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--live', action='store_true')
    ap.add_argument('--check', nargs='?', const=str(OUT), default=None)
    ap.add_argument('--rpc', default='127.0.0.1:10102')
    ap.add_argument('--home', default=None, help='GT_HOME (default env GT_HOME or ~/derohe-persist/gt-sim)')
    ap.add_argument('--out', default=str(OUT))
    ap.add_argument('--second-rpc', default=None, help='R34 GT-B90 (--live): node 2 (127.0.0.1:20102): both nodes at one '
                    'pinned topoheight; needs --out <scratch file>; exit 4 on any difference')
    a = ap.parse_args(argv)
    if a.live:
        if a.second_rpc and Path(a.out).resolve() == OUT.resolve():
            print('retired_audit: --second-rpc needs --out <scratch file> (the two-node record never replaces the record)')
            return 2
        inv = run_inventory('mainnet', a.home)
        if not inv:
            print('retired_audit: no mainnet run state with SCIDs')
            return 2
        if a.second_rpc:
            PA = _pa()
            try:
                rec = live_two(a.rpc, a.second_rpc, inv, created=run_created('mainnet', a.home))
            except (RuntimeError, OSError, PA.NodeMismatch) as e:      # BelowFloor is a RuntimeError
                print(f'retired_audit: refused or unreadable on two nodes: {type(e).__name__}: {e}')
                return 2
            if not rec['two_node']['match']:
                Path(a.out).write_text(json.dumps(rec, indent=1, sort_keys=True) + '\n')
                print(f"retired_audit: REFUSED: the nodes differ at topoheight {rec['two_node']['read_at']['topoheight']} in "
                      f"{rec['two_node']['diff_n']} field(s): {rec['two_node']['diff_fields'][:5]}  -> {Path(a.out).name}")
                return 4
        else:
            rec = live(a.rpc, inv, created=run_created('mainnet', a.home))
        bad = check(rec)
        if any(x.startswith(('a 64-hex', 'an address', 'a local path')) for x in bad):
            print(f'retired_audit: refused: {bad[:2]}')
            return 6
        Path(a.out).write_text(json.dumps(rec, indent=1, sort_keys=True) + '\n')
        for e in rec['contracts']:
            print(f"{e['status']:<8} {e['run']}:{e['key']:<8} {e['scid_sha12']} {e['file'] or '-'}@{e['commit'] or 'tree'} "
                  f"balance {e['balance_atomic']} assets {e['assets_nonzero']} frozen {e['frozen']}")
        print(f"{'PASS' if not bad else 'FAIL'}  retired {rec['retired']} live {rec['live']} at topoheight {rec['topoheight']}"
              + (f': {bad}' if bad else '') + f'  -> {Path(a.out).name}')
        return 0 if not bad else 3
    if a.check:
        p = Path(a.check)
        if not p.exists():
            print(f'retired_audit: no record {p.name}')
            return 2
        rec = json.loads(p.read_text())
        bad = check(rec)
        for w in [w for e in rec.get('contracts') or [] for w in warnings(e)]:
            print(w)                                  # R35 GT-B141: stranded retired pots, a WARN (the gate rule is unchanged)
        print(('PASS' if not bad else 'FAIL') + f'  GT-B39 retired contracts hold nothing but by-construction pool pots ({p.name})'
              + (f': {bad[:3]}' if bad else ''))
        return 0 if not bad else 3
    ap.print_help()
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
