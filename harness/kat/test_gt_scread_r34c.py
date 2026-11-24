#!/usr/bin/env python3
"""test_gt_scread_r34c.py — KATs for r34c GT-B53: how the game audit tools read contracts and the node's counters
(harness/gametheory/sc_node_read.py, and its call sites in pool_audit.py, cycle_audit.py, pool_census.py,
audit_tasks.py). Offline: a fake node that implements DERO.GetSC's r34 paging exactly as the Go code
specifies it (cmd/derod/rpc/r34_getsc_paging.go):
  - limit = entries per answer, and nextcursor "topo:hexkey" when more exist;
  - the cursor carries its topoheight, so a request with both a cursor and a topoheight is -32602;
  - keysprefix keeps string keys only;
  - `installed`.
The /metrics text is synthetic, in the live exposition format of glue/dvmobs/scid_r34.go.

  SR1 a paged read returns exactly the full variable set, in ceil(n/limit) pages, and never sends a cursor together
      with a topoheight
  SR2 installed false is refused; a missing installed is refused with strict and tolerated without
  SR3 a multi-prefix read pins one topoheight (GetInfo once) and fetches only the prefixed keys
  SR4 /metrics parsing: calls, errors, reverts by reason, entrypoints; an SCID the node does not label is tracked
      false; "other" lines are not attributed
  SR5 pool_census.CENSUS_PREFIXES cover every key census() and provenance() read: the verdict and the provenance from
      the prefix read equal those from the full dump, with a pool's thousands of pr<h> keys not fetched
  SR6 cycle_audit reads the prize counters with prefix 'n' (entrants per round unchanged), and its node_counters block
      carries labels only (no 64-hex id) and records an unreachable /metrics as an error
  SR7 audit_tasks.fetch_balances refuses an SCID the node reports as not installed, and task 3 answers the refusal
  SR8 pool_audit.audit through the paging node equals the audit of the full storage (proven set, credits)
Planted defects (each must be caught by an assertion; a crash is INVALID, not caught):
  - only the first page read;
  - installed false accepted;
  - strict ignored;
  - a cursor sent with a topoheight;
  - no topoheight pin across prefixes;
  - census prefix F dropped;
  - tracked never set;
  - reverts read from the wrong family;
  - the installed check dropped in audit_tasks;
  - the cycle_audit prefix wrong;
  - pool_audit back to one unbounded dump.

  python3 -I harness/kat/test_gt_scread_r34c.py      exit 0 all pass · 1 a KAT failed or a planted defect survived
"""
import importlib.util, json, re, sys, types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
GT = ROOT / 'harness/gametheory'
SRC = {'scr': GT / 'sc_node_read.py', 'census': GT / 'pool_census.py', 'cycle': GT / 'cycle_audit.py',
       'tasks': GT / 'audit_tasks.py', 'pool': GT / 'pool_audit.py'}


def load(key, text=None):
    path = SRC[key]
    spec = importlib.util.spec_from_file_location(f'kat_{key}', path)
    m = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(GT))            # audit_tasks imports reward_intel from its own directory
    try:
        if text is None:
            spec.loader.exec_module(m)
        else:
            m.__file__ = str(path)         # a mutated copy still finds its siblings (sc_node_read.py)
            exec(compile(text, str(path), 'exec'), m.__dict__)
    finally:
        sys.path.remove(str(GT))
    m.KAT_SRC = text if text is not None else path.read_text()   # SR6 reads the (possibly mutated) call site
    return m


class Node:
    """a fake derod: DERO.GetSC with the r34 paging rules, DERO.GetInfo with a tip that moves on every call"""

    def __init__(self, keys, installed=True, report_installed=True, balance=777, topo=5000):
        self.keys, self.installed, self.report, self.balance = dict(keys), installed, report_installed, balance
        self.topo, self.calls, self.violations, self.reads = topo, [], [], []

    def __call__(self, m, p=None):
        self.calls.append((m, p))
        if m == 'DERO.GetInfo':
            self.topo += 3                      # the chain moves between calls
            return {'topoheight': self.topo, 'height': self.topo}
        if m != 'DERO.GetSC':
            return {}
        p = p or {}
        if p.get('cursor') and 'topoheight' in p:
            self.violations.append('cursor with topoheight')
        at = int(p['cursor'].split(':')[0]) if p.get('cursor') else int(p.get('topoheight') or self.topo)
        self.reads.append(at)
        ks = sorted(k for k in self.keys if not p.get('keysprefix') or k.startswith(p['keysprefix']))
        if p.get('cursor'):
            after = bytes.fromhex(p['cursor'].split(':')[1]).decode()
            ks = [k for k in ks if k > after]
        lim = int(p.get('limit') or 0)
        page, more = (ks[:lim], len(ks) > lim) if lim else (ks, False)
        r = {'stringkeys': {k: self.keys[k] for k in page}, 'balance': self.balance, 'status': 'OK'}
        if self.report:
            r['installed'] = self.installed
        if more:
            r['nextcursor'] = f'{at}:{page[-1].encode().hex()}'
        return r


def pool_storage(n_proven=2500):
    sk = {f'pr{100000 + i}': 1 for i in range(n_proven)}                  # the keys that grow with every block
    sk.update({f'k7_{i:032x}': 30 + i for i in range(13)})                # census, epoch 7
    sk.update({f'k8_{i:032x}': 40 for i in range(3)}, kn7=999, km7=999)   # census, epoch 8; summary keys
    sk.update({'Ff7': 100, 'Fs7': 9000, 'Fr7': 0, 'Fp7': 300, 'Fo7': 0, 'ver': 3, 'inF': 100, 'inS': 9000,
               'outP': 300, 'outC': 50, 'burned': 41, 'tag_aa': 'x', 'S': 100000, 'epochlen': 400, 'P7': 5})
    return sk


def guard(fn):
    """a KAT body: an exception is a crash (reported, and never counted as a caught mutant)"""
    try:
        return fn()
    except Exception as ex:  # noqa: BLE001
        return ('CRASH', f'{type(ex).__name__}: {ex}')


def kats(scr, census, cycle, tasks, pool):
    out = []
    # SR1
    def sr1():
        sk = pool_storage(2500)
        n = Node(sk)
        r = scr.read_vars(n, 'ab' * 32, page=1000, strict=True)
        pages = sum(1 for m, _ in n.calls if m == 'DERO.GetSC')
        ok = r['stringkeys'] == sk and pages == -(-len(sk) // 1000) and not n.violations and r['balance'] == 777 and len(set(n.reads)) == 1
        return ok, f'{len(r["stringkeys"])}/{len(sk)} keys, {pages} pages, violations {n.violations}, topo reads {sorted(set(n.reads))}'
    out.append(('SR1',) + tuple(guard(sr1)))

    # SR2
    def sr2():
        res = []
        for inst, rep, strict, want in ((False, True, False, 'refused'), (True, False, True, 'refused'), (True, False, False, 'ok'), (True, True, True, 'ok')):
            try:
                r = scr.read_vars(Node({'a': 1}, installed=inst, report_installed=rep), 'cd' * 32, strict=strict)
                got = 'ok'
                if rep is False and r['installed'] is not None:
                    got = 'ok-but-installed-claimed'
            except scr.GetSCError:
                got = 'refused'
            res.append(got == want)
        nf = issubclass(scr.NotInstalled, scr.GetSCError)
        return all(res) and nf, f'cases {res}'
    out.append(('SR2',) + tuple(guard(sr2)))

    # SR3
    def sr3():
        sk = pool_storage(1200)
        n = Node(sk)
        r = scr.read_vars(n, 'ab' * 32, prefixes=['k', 'F'], page=5, strict=True)
        infos = sum(1 for m, _ in n.calls if m == 'DERO.GetInfo')
        want = {k: v for k, v in sk.items() if k.startswith(('k', 'F'))}
        ok = r['stringkeys'] == want and infos == 1 and len(set(n.reads)) == 1 and not n.violations
        return ok, f'{len(r["stringkeys"])} keys (want {len(want)}), GetInfo x{infos}, topo reads {sorted(set(n.reads))}'
    out.append(('SR3',) + tuple(guard(sr3)))

    # SR4
    def sr4():
        A, B, C = 'a1' * 32, 'b2' * 32, 'c3' * 32
        text = '\n'.join([
            '# HELP sc_scid_calls_total x', '# TYPE sc_scid_calls_total counter',
            f'sc_scid_calls_total{{scid="{A}",kind="invoke",result="ok"}} 11',
            f'sc_scid_calls_total{{scid="{A}",kind="invoke",result="error"}} 2',
            f'sc_scid_calls_total{{scid="{A}",kind="install",result="ok"}} 1',
            f'sc_scid_reverts_total{{scid="{A}",reason="discarded"}} 2',
            f'sc_scid_entrypoint_calls_total{{scid="{A}",entrypoint="Claim",result="ok"}} 4',
            f'sc_scid_entrypoint_calls_total{{scid="{A}",entrypoint="Claim",result="error"}} 1',
            f'sc_scid_gas_compute_total{{scid="{A}"}} 123456',
            f'sc_scid_calls_total{{scid="{B}",kind="invoke",result="ok"}} 5',
            'sc_scid_calls_total{scid="other",kind="invoke",result="error"} 99',
            'sc_scid_reverts_total{scid="other",reason="discarded"} 99',
            'sc_calls_total{kind="invoke",result="ok"} 1000'])
        a, b, c = (scr.parse_scid_metrics(text, x) for x in (A, B.upper(), C))
        ok = (a['tracked'] and a['calls']['invoke'] == {'ok': 11, 'error': 2} and a['calls']['install']['ok'] == 1
              and a['reverts'] == {'discarded': 2} and a['reverts_total'] == 2 and a['errors'] == 2
              and a['entrypoints'] == {'Claim': {'ok': 4, 'error': 1}} and a['gas_compute'] == 123456
              and b['tracked'] and b['calls']['invoke']['ok'] == 5 and b['reverts_total'] == 0
              and not c['tracked'] and c['errors'] == 0)
        return ok, f"A {a['calls']['invoke']} reverts {a['reverts']}; B tracked {b['tracked']}; C tracked {c['tracked']}"
    out.append(('SR4',) + tuple(guard(sr4)))

    # SR5
    def sr5():
        sk = pool_storage(3000)
        n = Node(sk)
        got = scr.read_vars(n, 'ab' * 32, prefixes=census.CENSUS_PREFIXES, page=1000, strict=True)['stringkeys']
        same_v = census.verdict(census.census(got)) == census.verdict(census.census(sk))
        same_p = census.provenance(got) == census.provenance(sk)
        fetched_pr = sum(1 for k in got if k.startswith('pr'))
        return same_v and same_p and fetched_pr == 0 and len(got) < 100, f'{len(got)} keys fetched of {len(sk)}, verdict same {same_v}, provenance same {same_p}, pr keys fetched {fetched_pr}'
    out.append(('SR5',) + tuple(guard(sr5)))

    # SR6
    def sr6():
        src = cycle.KAT_SRC
        m = re.search(r"read_vars\(nrpc, scid, prefixes=\[([^\]]*)\]", src)
        prefixes = [x.strip().strip("'\"") for x in m.group(1).split(',')] if m else []
        prize = {'n0': 5, 'n1': 4, 'n2': 5, 'na': 1, 'c0_1': 'x', 'pr1': 1, 'fee': 1000}
        got = scr.read_vars(Node(prize), 'ab' * 32, prefixes=prefixes or ['?'], strict=True)['stringkeys']
        entrants_same = all(int(got.get(f'n{r}', 0)) == prize[f'n{r}'] for r in range(3))
        text = 'sc_scid_calls_total{scid="' + 'a1' * 32 + '",kind="invoke",result="ok"} 3\n'
        blk = cycle.node_counters_block(scr, 'http://unused/metrics', {'attest': 'a1' * 32, 'prize': 'b2' * 32}, text=text)
        no_id = not re.search(r'[0-9a-f]{64}', json.dumps(blk))
        class Down:
            def node_counters(self, *a, **k):
                raise OSError('connection refused')
        err = cycle.node_counters_block(Down(), 'http://unused/metrics', {'attest': 'a1' * 32})
        ok = entrants_same and no_id and blk['attest']['invoke_ok'] == 3 and not blk['prize']['tracked'] and 'error' in err
        return ok, f'prefixes {prefixes}, entrants same {entrants_same}, labels only {no_id}, unreachable -> {err}'
    out.append(('SR6',) + tuple(guard(sr6)))

    # SR7
    def sr7():
        ids = ['ab' * 32, 'cd' * 32]
        def rpc_factory(missing):
            def rpc(m, p=None):
                if m == 'DERO.GetInfo':
                    return {'topoheight': 8000000, 'height': 8000000}
                return {'balance': 5, 'installed': p['scid'] != missing, 'status': 'OK'}
            return rpc
        refused = False
        try:
            tasks.fetch_balances(rpc_factory(ids[1]), ids, 7999000)
        except RuntimeError as ex:          # sc_node_read is loaded per call: match the class by name
            refused = type(ex).__name__ == 'NotInstalled'

        okb = tasks.fetch_balances(rpc_factory(None), ids, 7999000) == {ids[0]: 5, ids[1]: 5}
        res, why = tasks.compute(3, 0, 0, rpc=rpc_factory(ids[0]), floor=1, scids=ids, topo=7999000)
        return refused and okb and res is None and 'installed' in str(why), f'refused {refused}, both installed ok {okb}, task 3 -> {why}'
    out.append(('SR7',) + tuple(guard(sr7)))

    # SR8
    def sr8():
        h0, e, A = 7915141, 7915141 // 400, 'a1' * 8
        sk = {f'pr{h0 + i}': 1 for i in range(9)}
        sk.update({'epochlen': 400, 'mcount': 10, 'cap': 100, 'S': 100000, f'tag_{A}': 'x', f'w{e}_{A}': 0, f'TW{e}': 0, 'burned': 0, f'P{e}': 0})
        n = Node(sk)
        def rpc(url, m, p):
            if m == 'DERO.GetBlock':
                return {'blob': '00', 'block_header': {'txcount': 0}}
            return n(m, p)
        pool.rpc = rpc
        calls = []
        pool.audit_state = lambda v, bal, ep, tags, gb, **k: (calls.append(dict(v)) or {'ok': True})
        _scr_page = pool._scread
        def small_pages():
            s = _scr_page()
            s.PAGE = 3
            orig = s.read_vars
            s.read_vars = lambda call, scid, **k: orig(call, scid, **dict(k, page=3))
            return s
        pool._scread = small_pages
        r = pool.audit('http://x', 'ab' * 32, e, [A], strict=True)
        got = calls[0] if calls else {}
        return got == sk and r['getsc']['pages'] == -(-len(sk) // 3) and r['getsc']['installed'] is True and not n.violations, \
            f"{len(got)}/{len(sk)} keys in {r['getsc']['pages']} pages, installed {r['getsc']['installed']}"
    out.append(('SR8',) + tuple(guard(sr8)))
    return out


MUTANTS = [  # (file key, old, new, what)
    ('scr', "            if not nxt:\n                break", "            if True:\n                break", 'only the first page read'),
    ('scr', "    if r['installed'] is not True:", "    if False:", 'installed false accepted'),
    ('scr', "        if strict:\n            raise GetSCError", "        if False:\n            raise GetSCError", 'strict ignored'),
    ('scr', "            elif out['topoheight'] is not None:", "            if out['topoheight'] is not None:", 'a cursor sent with a topoheight'),
    ('scr', "    if len(plist) > 1 and topoheight is None:", "    if False:", 'no topoheight pin across prefixes'),
    ('census', "CENSUS_PREFIXES = ('k', 'F', 'ver', 'in', 'out', 'burned')", "CENSUS_PREFIXES = ('k', 'ver', 'in', 'out', 'burned')", 'census prefix F dropped'),
    ('scr', "        c['tracked'] = True\n", "", 'tracked never set'),
    ('scr', "        elif fam == 'sc_scid_reverts_total':", "        elif fam == 'sc_scid_calls_total_x':", 'reverts read from the wrong family'),
    ('tasks', "            scr.require_installed(r, (p or {}).get('scid'), strict=False)", "            pass", 'the installed check dropped in audit_tasks'),
    ('cycle', "read_vars(nrpc, scid, prefixes=['n']", "read_vars(nrpc, scid, prefixes=['x']", 'the cycle_audit prefix wrong'),
    ('pool', "    r = _scread().read_vars(lambda m, p: rpc(url, m, p), scid, topoheight=at['topoheight'] if at else None, strict=strict)",
     "    r = dict(rpc(url, 'DERO.GetSC', {'scid': scid, 'variables': True, 'code': False}), pages=1)", 'pool_audit back to one unbounded dump'),
]


def run(over=None):
    over = over or {}
    mods = {k: load(k, over.get(k)) for k in SRC}
    if 'scr' in over:     # the call sites load sc_node_read by path: hand them the mutated one
        for k in ('census', 'cycle', 'tasks', 'pool'):
            mods[k]._scread = (lambda m: (lambda: m))(mods['scr'])
    return kats(mods['scr'], mods['census'], mods['cycle'], mods['tasks'], mods['pool'])


def main():
    res = run()
    for k, ok, d in res:
        print(f"{'ok  ' if ok is True else ('CRASH' if ok == 'CRASH' else 'FAIL')} {k} {d}")
    caught = invalid = 0
    for key, a, b, why in MUTANTS:
        src = SRC[key].read_text()
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        r = run({key: src.replace(a, b)})
        crashed = [k for k, ok, _ in r if ok == 'CRASH']
        failed = [k for k, ok, _ in r if ok is False]
        if failed:
            caught += 1
            print(f'  caught   {why} (by {",".join(failed)})')
        elif crashed:
            invalid += 1
            print(f'  INVALID  {why} (a crash in {",".join(crashed)}, not an assertion)')
        else:
            print(f'  SURVIVED {why}')
    good = all(ok is True for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34c gt-scread KATs: {sum(ok is True for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}'
          + (f' · {invalid} INVALID' if invalid else ''))
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
