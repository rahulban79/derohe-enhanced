#!/usr/bin/env python3
"""gas_census.py — r33 GT-B3 (artifacts/dero-game-theory-rft.md §7, §8.2 R33-W3): the per-entrypoint fee census of the
game-theory contracts, from the records the cycles already wrote. Nothing is fetched, nothing is sent.

Inputs: every harness/runtime/gt_cycle_mainnet_*.json and gt_pool_*_*.json record. Their `calls` (and, for gt_pool
records, `proofs`) lists carry per call: sc, entry, gas_est {gascompute, gasstorage} (DERO.GetGasEstimate, read-only,
since R32a), fees_set (the fee the cycle asked for; null = the wallet's default) and fee (the fee actually paid).
Lesson 24: the storage-gas limit IS the fee (blockchain/transaction_execute.go passes tx.Fees() as gasstorage), so the
margin fee - gasstorage is what keeps a call from reverting with 'Insufficient Storage Gas'.

Per network class (mainnet / sim: a record whose `network` is not mainnet is counted separately, never mixed) and per
contract:entrypoint:
  calls                 every recorded call
  with_gas_est          the calls that carry a gas estimate (older records do not)
  gasstorage            min / median / max over those
  gascompute            min / median / max over those
  fee                   min / median / max of the fee actually paid (every call with a fee)
  fee_minus_gasstorage  min / median / max over the calls with both (negative = paid below the estimate)
  fees_set              how many calls set the fee explicitly
Writes harness/runtime/gt_gas_census_mainnet.json (sorted keys; record names only, no txid, no address) and prints the
table.
r34 GT-B3 refresh: only files that carry a `calls` or `proofs` list are census records (the gt_pool_reaudit_* and
gt_pool_census_* files matched the pattern, carry no network and were listed as sim records); per network the census
also lists `state_dependent` (entrypoints whose estimated storage gas spans more than STATE_SPREAD over the records:
playbooks/gt_cycle.STATEFUL_ENTRIES must cover the cycle's ones, INF-P3) and `never_called` (public Functions of the
deployed contract sources gametheory/contracts/*.bas that no record of that network called).

r34 close GT-B3: the census is VERSIONED. Every record is read from the tree AND the record outbox (the newer copy
wins); each call is attributed to the contract generation it ran on: the record's own code_versions (gt_cycle /
gt_pool_cycle since the GT-B9 code guard), else the run's generation in harness/runtime/gt_retired_mainnet.json
(retired_audit.py: run, key -> file + sha12, read from the chain). `versions` lists every current contract file with
its sha12 (gametheory/contracts/*.bas and r34/*.bas, the new generations included) and per version the
entrypoints called on mainnet and `never_called`; `--plan` turns the mainnet never_called set into
harness/runtime/gt_call_plan_r34.json (call_plan.py: the steps playbooks/gt_call_plan.py executes, with the DVM gas
of each entrypoint from harness/runtime/gt_gas_census_v3.json).

  python3 -I harness/gametheory/gas_census.py [--runtime DIR] [--out FILE] [--no-write] [--plan]
Exit 0 · 2 no record found · 6 an address would be written.
"""
import argparse, glob, json, re, statistics, sys
from pathlib import Path
_KIT = str(Path(__file__).resolve().parents[1] / 'kit')
if _KIT not in sys.path:
    sys.path.append(_KIT)
import privkit  # noqa: E402  (R35 B375 FX-GT-11: the shared privacy recogniser)

ROOT = Path(__file__).resolve().parent.parent.parent
RUNTIME = ROOT / 'harness/runtime'
OUT = RUNTIME / 'gt_gas_census_mainnet.json'
PATTERNS = ('gt_cycle_mainnet_*.json', 'gt_pool_*_*.json', 'gt_call_plan_mainnet_*.json')   # R34e: + the call-plan runs
LISTS = ('calls', 'proofs', 'setup_calls')   # r34c: + the pool cycle's setup calls (Register, Lock)
ADDR_RX = privkit.ADDR_RX
STATE_SPREAD = 2          # atomic: a stateless entrypoint's estimate varies by at most this much (records: +-2)
COMPUTE_LIMIT = 10000000  # the DVM's compute-gas limit per call (dvm/sc.go)  # literal-ok: the fixed DVM limit
HEADROOM_FRAC = 0.8       # r34 DVM-I4: alarm when an entrypoint's measured max compute is above 80 % of the limit
CONTRACT_FILES = {'attest': 'gt_attest.bas', 'service': 'gt_service.bas', 'prize': 'gt_prize.bas', 'audit': 'gt_audit.bas',
                  'pool': 'gt_pool.bas', 'beacon': 'gt_beacon.bas'}
FUNC_RX = re.compile(r'^Function\s+([A-Z]\w*)\s*\(', re.M)       # DVM: an exported (callable) entrypoint starts upper-case


def public_functions(src_dir=None):
    """{contract key: sorted callable Function names} from gametheory/contracts/*.bas (Initialize excluded: it runs at
    install). Pure apart from the reads."""
    d = Path(src_dir or ROOT / 'gametheory/contracts')
    out = {}
    for k, f in CONTRACT_FILES.items():
        if (d / f).is_file():
            out[k] = sorted(set(FUNC_RX.findall((d / f).read_text())) - {'Initialize', 'InitializePrivate'})
    return out


def outbox_runtime():
    """<record outbox>/harness/runtime (harness/kit/recordfence.outbox()), or None when the kit is not importable."""
    try:
        sys.path.insert(0, str(ROOT / 'harness/kit'))
        import recordfence  # noqa: E402
        return Path(recordfence.outbox()) / 'harness/runtime'
    except Exception:  # noqa: BLE001 — no outbox: the tree alone
        return None


def records(runtime=RUNTIME, box=None):
    """[(file name, record)] of every census input, sorted by name; unreadable files are skipped (reported). r34 close:
    the record outbox too (`box`, default recordfence.outbox(); the outbox copy of a name wins: it is the newer)."""
    out, bad = [], []
    dirs = [Path(runtime)]
    if box is None and Path(runtime) == RUNTIME:
        box = outbox_runtime()
    if box is not None and Path(box).is_dir():
        dirs.append(Path(box))
    for pat in PATTERNS:
        for f in sorted(x for d in dirs for x in glob.glob(str(d / pat))):
            try:
                d = json.loads(Path(f).read_text())
            except (OSError, ValueError):
                bad.append(Path(f).name)
                continue
            if isinstance(d, dict) and Path(f).name.startswith('gt_call_plan_') and isinstance(d.get('steps'), list):
                d = dict(d, calls=call_plan_calls(d, record_versions(Path(f).name, runtime)))
            if isinstance(d, dict) and Path(f).name.startswith('gt_pool_close_') and isinstance(d.get('calls'), list):
                d = dict(d, calls=close_calls(d))
            if isinstance(d, dict) and any(isinstance(d.get(k), list) for k in LISTS):
                out.append((Path(f).name, d))
    last = {}
    for n, d in out:                      # later dirs (the outbox) override the tree's copy of the same name
        last[n] = d
    return sorted(last.items()), bad


FROZEN_VERSIONS = 'gt_call_plan_versions_r34e.json'


def record_versions(name, runtime=RUNTIME):
    """{scenario: 'rel#sha12'} a call-plan record's version-less rows are attributed by: the frozen execution-time map
    for the records it lists (R34 close 2026-11-22: the live plan made census and plan oscillate run to run), else the
    live plan. Pure apart from the reads."""
    try:
        fz = json.loads((Path(runtime) / FROZEN_VERSIONS).read_text())
    except (OSError, ValueError):
        fz = {}
    if name in (fz.get('records') or []):
        return dict(fz.get('scenarios') or {})
    return plan_versions(runtime)


def plan_versions(runtime=RUNTIME):
    """{scenario: 'rel#sha12'} from the call plan (harness/runtime/gt_call_plan_r34.json); every step of a scenario
    runs one version. Pure apart from the read."""
    try:
        steps = json.loads((Path(runtime) / 'gt_call_plan_r34.json').read_text()).get('steps') or []
    except (OSError, ValueError):
        return {}
    return {s['scenario']: s['version'] for s in steps if s.get('scenario') and s.get('version')}


def call_plan_calls(rec, scen_ver):
    """R34e GT-B3: the SENT rows of a gt_call_plan record as census calls {sc, entry, fee, gas_est, sha12}: the row's
    own version (recorded since R34e), else its scenario's version in the plan. Skipped / failed / delegate / dry-run rows
    are not calls. Pure."""
    out = []
    for r in rec.get('steps') or []:
        if not isinstance(r, dict) or r.get('outcome') != 'sent' or not r.get('entry'):
            continue
        ver = r.get('version') or scen_ver.get(r.get('scenario')) or ''
        out.append({'sc': r.get('key'), 'entry': r['entry'], 'fee': r.get('fee'), 'gas_est': r.get('gas_est'),
                    'sha12': ver.split('#', 1)[1] if '#' in ver else None})
    return out


def close_calls(rec, src_dir=None):
    """R34e GT-B3: a gt_pool_close record's calls name no contract (every call is the pool's) and no generation: sc =
    'pool', sha12 = sha256 of the record's `source` file (the frozen code the close checked on chain byte for byte).
    Pure apart from the read."""
    import hashlib
    sha = None
    try:
        sha = hashlib.sha256((ROOT / str(rec.get('source') or '')).read_bytes()).hexdigest()[:12] if rec.get('source') else None
    except OSError:
        sha = None
    return [dict(c, sc=c.get('sc') or 'pool', sha12=c.get('sha12') or sha) if isinstance(c, dict) else c
            for c in rec.get('calls') or []]


# ---------------------------------------------------------------- r34 close GT-B3: versions
KEY_OF_FILE = {'gt_attest.bas': 'attest', 'gt_service.bas': 'service', 'gt_prize.bas': 'prize', 'gt_audit.bas': 'audit',
               'gt_beacon.bas': 'beacon', 'gt_pool.bas': 'pool'}


def contract_key(rel):
    """the cycle key ('attest', 'pool', ...) of a contract file name, any generation (r34/gt_pool_v4.bas -> pool). Pure."""
    n = str(rel).rsplit('/', 1)[-1]
    if n.startswith('gt_pool'):
        return 'pool'
    for f, k in KEY_OF_FILE.items():
        if n.startswith(f[:-4]):
            return k
    return None


def current_versions(src_dir=None):
    """{rel: {'key', 'sha12', 'functions'}} of every CURRENT contract file (gametheory/contracts/*.bas and r34/*.bas;
    a duplicate of another file's bytes, gt_pool.bas = r34/gt_pool_v3.bas, is listed once under its r34 name). Pure
    apart from the reads."""
    import hashlib
    d = Path(src_dir or ROOT / 'gametheory/contracts')
    out, seen = {}, {}
    for f in sorted(d.glob('r34/*.bas')) + sorted(d.glob('*.bas')):      # r34/ first: its name wins a duplicate
        b = f.read_bytes()
        h = hashlib.sha256(b).hexdigest()[:12]
        if h in seen:
            continue
        rel = f.relative_to(d).as_posix()
        seen[h] = rel
        k = contract_key(rel)
        if k:
            out[rel] = {'key': k, 'sha12': h,
                        'functions': sorted(f for f in set(FUNC_RX.findall(b.decode('utf-8', 'replace'))) if not f.startswith('Initialize'))}
    return out


def run_generations(runtime=RUNTIME):
    """{(run, key): sha12} from harness/runtime/gt_retired_mainnet.json (retired_audit.py --live). Pure apart from the read."""
    f = Path(runtime) / 'gt_retired_mainnet.json'
    try:
        d = json.loads(f.read_text())
    except (OSError, ValueError):
        return {}
    return {(e.get('run'), e.get('key')): e.get('sha12') for e in d.get('contracts') or [] if e.get('sha12')}


def call_versions(recs, gens):
    """{net: {(sc, sha12 or None): set(entries)}}: every recorded call attributed to its generation (the record's
    code_versions, else the run's generation, else None = unknown). Pure."""
    out = {}
    for name, rec in recs:
        net = net_class(rec)
        cv = rec.get('code_versions') or {}
        for lname in LISTS:
            for c in rec.get(lname) or []:
                if not isinstance(c, dict) or not c.get('entry'):
                    continue
                sc = c.get('sc') or ('pool' if lname == 'proofs' else '?')
                sha = c.get('sha12') or ((cv.get(sc) or {}).get('sha12') if isinstance(cv.get(sc), dict) else None)
                sha = sha or gens.get((rec.get('run'), sc))
                out.setdefault(net, {}).setdefault((sc, sha), set()).add(c['entry'])
    return out


def versions_report(recs, runtime=RUNTIME, src_dir=None):
    """{rel#sha12: {'key', 'called_mainnet', 'never_called_mainnet', 'deployed_mainnet'}} for every current file. Pure
    apart from the reads."""
    cur = current_versions(src_dir)
    cv = call_versions(recs, run_generations(runtime)).get('mainnet', {})
    deployed = set(run_generations(runtime).values())
    out = {}
    for rel, v in cur.items():
        called = sorted(cv.get((v['key'], v['sha12']), set()) - {'install', 'Initialize'})
        out[f"{rel}#{v['sha12']}"] = {'key': v['key'], 'called_mainnet': called, 'deployed_mainnet': v['sha12'] in deployed,
                                       'never_called_mainnet': [f for f in v['functions'] if f not in called]}
    return out


def net_class(rec):
    """'mainnet' only for a record that says so; every other network (sim, testnet, absent) is 'sim'. Pure."""
    return 'mainnet' if str(rec.get('network', '')).lower() == 'mainnet' else 'sim'


def _stats(xs):
    if not xs:
        return None
    return {'min': min(xs), 'median': statistics.median(xs), 'max': max(xs), 'n': len(xs)}


def _int(v):
    try:
        return None if v is None or isinstance(v, bool) else int(v)
    except (TypeError, ValueError):
        return None


def census(recs):
    """{net: {'records': [...], 'entrypoints': {'sc:entry': row}}} from [(name, record)]. Pure."""
    acc = {}
    for name, rec in recs:
        net = net_class(rec)
        a = acc.setdefault(net, {'records': [], 'rows': {}})
        a['records'].append(name)
        for lst in LISTS:
            for c in rec.get(lst) or []:
                if not isinstance(c, dict) or not c.get('entry'):
                    continue
                k = f"{c.get('sc') or '?'}:{c['entry']}"
                r = a['rows'].setdefault(k, {'calls': 0, 'gs': [], 'gc': [], 'fee': [], 'margin': [], 'fees_set': 0, 'records': set()})
                r['calls'] += 1
                r['records'].add(name)
                ge = c.get('gas_est') if isinstance(c.get('gas_est'), dict) else {}
                gs, gc, fee = _int(ge.get('gasstorage')), _int(ge.get('gascompute')), _int(c.get('fee'))
                if gs is not None:
                    r['gs'].append(gs)
                if gc is not None:
                    r['gc'].append(gc)
                if fee is not None:
                    r['fee'].append(fee)
                if gs is not None and fee is not None:
                    r['margin'].append(fee - gs)
                if _int(c.get('fees_set')) is not None:
                    r['fees_set'] += 1
    out = {}
    for net, a in sorted(acc.items()):
        rows = {}
        for k, r in sorted(a['rows'].items()):
            rows[k] = {'calls': r['calls'], 'with_gas_est': len(r['gs']), 'gasstorage': _stats(r['gs']),
                       'gascompute': _stats(r['gc']), 'fee': _stats(r['fee']), 'fee_minus_gasstorage': _stats(r['margin']),
                       'fees_set': r['fees_set'], 'records': len(r['records'])}
        out[net] = {'records': sorted(a['records']), 'calls': sum(r['calls'] for r in rows.values()), 'entrypoints': rows,
                    'state_dependent': state_dependent(rows), 'compute_headroom_alarm': compute_headroom(rows)}
    return out


def compute_headroom(rows, limit=COMPUTE_LIMIT, frac=HEADROOM_FRAC):
    """r34 DVM-I4: the contract:entrypoint keys whose measured max compute gas is above frac x the per-call limit
    (a call that close to 10,000,000 fails on the next state that costs a little more). Pure."""
    return sorted(k for k, r in rows.items() if r['gascompute'] and r['gascompute']['max'] > limit * frac)


def state_dependent(rows):
    """the contract:entrypoint keys whose estimated storage gas spans more than STATE_SPREAD (min to max). Pure."""
    return sorted(k for k, r in rows.items() if r['gasstorage'] and r['gasstorage']['max'] - r['gasstorage']['min'] > STATE_SPREAD)


def never_called(c, funcs):
    """{net: sorted 'sc:Function'} of public Functions no record of that network called (only contracts the network
    called at all: a contract never deployed there is not listed function by function). Pure."""
    out = {}
    for net, d in c.items():
        called = set(d['entrypoints'])
        scs = {k.split(':', 1)[0] for k in called}
        out[net] = sorted(f'{sc}:{fn}' for sc in sorted(scs & set(funcs)) for fn in funcs[sc] if f'{sc}:{fn}' not in called)
    return out


def _fmt(s, key):
    if not s:
        return '-'
    v = s[key]
    return str(int(v)) if float(v).is_integer() else f'{v:.1f}'


def table(c):
    """the printed census: one line per network class and contract:entrypoint. Pure."""
    head = (f"{'net':<8}{'sc:entry':<26}{'calls':>6}{'gas_n':>6}{'gs_min':>8}{'gs_med':>8}{'gs_max':>8}"
            f"{'fee_min':>8}{'fee_med':>8}{'fee_max':>8}{'mrg_min':>8}{'mrg_med':>8}{'mrg_max':>8}")
    lines = [head, '-' * len(head)]
    for net, d in c.items():
        for k, r in d['entrypoints'].items():
            lines.append(f"{net:<8}{k:<26}{r['calls']:>6}{r['with_gas_est']:>6}"
                         + ''.join(f'{_fmt(r[f], q):>8}' for f in ('gasstorage', 'fee', 'fee_minus_gasstorage')
                                   for q in ('min', 'median', 'max')))
        lines.append(f"{net:<8}{'(total)':<26}{d['calls']:>6}  records {len(d['records'])}")
    return '\n'.join(lines)


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--runtime', default=str(RUNTIME))
    ap.add_argument('--out', default=str(OUT))
    ap.add_argument('--no-write', action='store_true')
    ap.add_argument('--plan', action='store_true', help='r34 close: also write harness/runtime/gt_call_plan_r34.json')
    a = ap.parse_args(argv)
    recs, bad = records(a.runtime)
    if not recs:
        print('gas_census: no gt_cycle_mainnet_*.json / gt_pool_*_*.json record found')
        return 2
    c = census(recs)
    vers = versions_report(recs, Path(a.runtime))
    doc = {'record': 'r33 GT-B3 per-entrypoint gas and fee census (harness/gametheory/gas_census.py)',
           'versions': vers,
           'inputs': list(PATTERNS), 'unreadable': bad, 'never_called': never_called(c, public_functions()),
           'note': 'fee = the fee actually paid; fee_minus_gasstorage < 0 means a call paid below its storage-gas '
                   'estimate (lesson 24: the storage-gas limit is the fee); sim records are counted apart from mainnet',
           'census': c}
    text = json.dumps(doc, indent=1, sort_keys=True) + '\n'
    if ADDR_RX.search(text):
        print('gas_census: refused: an address would be written')
        return 6
    print(table(c))
    for net, v in sorted(c.items()):
        if v.get('compute_headroom_alarm'):
            print(f'ALARM {net}: compute gas above {int(HEADROOM_FRAC * 100)} % of the limit: {v["compute_headroom_alarm"]} (DVM-I4)')
    if not a.no_write:
        Path(a.out).write_text(text)
        print(f'\nwrote {Path(a.out).name}')
    for k, v in sorted(vers.items()):
        print(f"{k:<40} deployed {str(v['deployed_mainnet']):<5} called {len(v['called_mainnet']):>2}  never_called {v['never_called_mainnet']}")
    if a.plan:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import call_plan
        plan = call_plan.build(vers, Path(a.runtime))
        bad = call_plan.check(plan, vers)
        if bad:
            print(f'gas_census: the call plan fails its check: {bad[:3]}')
            return 3
        call_plan.OUT.write_text(json.dumps(plan, indent=1, sort_keys=True) + '\n')
        print(f"wrote {call_plan.OUT.name}: {len(plan['steps'])} steps over {len(plan['scenarios'])} scenarios")
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
