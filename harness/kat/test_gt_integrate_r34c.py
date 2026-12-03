#!/usr/bin/env python3
"""test_gt_integrate_r34c.py — R34 close, integration (artifacts/dero-game-theory-rft.md §7): KATs for what the merge of
the seven close workstreams added on top of them (version plumbing, the page's pre-flight block, the round-3 audit
findings closed in the client, the call plan over the new generations). Planted source mutations follow; each must be
CAUGHT by an assertion (a KAT that raises is INVALID, never caught).
  IG1 version plumbing: gt_cycle selects every contract by an explicit flag (attest 3/4, audit 3.3/3.4, prize v3.1/v3.2,
      service v3/v3.1), the defaults are the LIVE files; version_conflict treats a run without a version record as the
      live file for EVERY versioned key (a run that installed v3 is never replayed as v4); gt_pool_cycle maps pool 3/4 and
      beacon 2/3 to the live / r34 files
  IG2 AP3-02: stage_calls refuses a block above the worst-case ProveS bound BEFORE any Stage (a 5,043-tx block is
      staged, 5,044 is refused; r34d AUD-P1: the every-shape minimum); stage_leftovers drops own parts of a proven height and, given the tip, of a height whose
      claim window is over, never another tag's part or an open height
  IG3 AP3-04: prove_call with a failed gas estimate sends nothing and raises (a guessed fee reverts and is kept)
  IG4 AUD3-01 / r34d R4D-01..04: audit_revealed_triples lists every POSTED round of a raw-digest gt_audit, revealed or
      not; v33_revealed refuses mainnet when the raw-digest deployments (RAW_DIGEST_AUDITS_MAINNET) are not all read
      (R4D-03); the audit round checks the triple BEFORE its Post call (source order)
  IG8 AP3-02 (r34d): a staged proof whose ProveS did not record pr<h> drops the prover's own parts of h at once;
      drop_stale_parts (run first by prove / prove_follow / prove_follow_events) drops every member's own parts of a
      proven or closed height, never an open height or another tag's part, and nothing on v3
  IG5 AUD3-C1: reveal_after = deadline + STABLE_LIMIT + 1 and refuses a window too short for it; m3_round reveals at
      reveal_after and m2_epoch waits for every Commit block 8 deep before Notarize (source order)
  IG6 page: parse_bas uses <name>.md as the comment sidecar only when line 1 of the source points there (gt_pool yes,
      the live gt_beacon v2 no); the pre-flight block lists every r34/*.bas but the v3 archive, marks each one 'not
      deployed' from the live-contracts record, and refuses an r34 file without a row
  IG7 call plan over the new generations: every exported entrypoint of every NOT-deployed version is a step, a 'cycle'
      exclusion backed by a private-chain record of that exact generation, or a reasoned exclusion; a 'cycle' claim
      without the record fails check; the committed plan passes against the current versions
All inputs are forged in memory or read from the committed records; nothing is fetched, nothing is sent.
  python3 -I harness/kat/test_gt_integrate_r34c.py      exit 0 all pass · 1 a KAT failed or a planted defect survived
"""
import ast, importlib.util, json, os, shutil, sys, tempfile, types, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
PATHS = {'lib': 'playbooks/gtlib.py', 'cycle': 'playbooks/gt_cycle.py', 'pool': 'playbooks/gt_pool_cycle.py',
         'gen': 'artifacts/src/gen_gametheory.py', 'plan': 'harness/gametheory/call_plan.py',
         'census': 'harness/gametheory/gas_census.py'}
COPY = ['playbooks', 'harness/gametheory', 'harness/kit', 'gametheory', 'artifacts/src', 'harness/runtime']
COPY_FILES = ['harness/round.json', 'artifacts/dero-game-theory-rft.md']
TMP = Path(tempfile.mkdtemp(prefix='kat_gtint34c_'))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), DERO_RECORD_OUTBOX=str(TMP / 'box'))


def mod(root, key):
    for m in ('gtlib', 'banguard', 'gt_cycle', 'gt_pool_cycle', 'sizing', 'call_plan', 'gas_census', 'gen_gametheory',
              'assetkit', 'chartkit', 'connectorkit', 'gt_objectives', 'recordfence', 'pool_v4'):
        sys.modules.pop(m, None)
    sys.path[:] = [p for p in sys.path if not (p.endswith('harness/gametheory') or p.endswith('/playbooks') or
                                               p.endswith('harness/kit') or p.endswith('artifacts/src'))]
    for sub in ('playbooks', 'harness/gametheory', 'artifacts/src'):
        sys.path.insert(0, str(Path(root) / sub))
    spec = importlib.util.spec_from_file_location(f'ig34c_{key}_{uuid.uuid4().hex[:6]}', Path(root) / PATHS[key])
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _fn_src(path, cls, name):
    """the source text of method cls.name (or a module function when cls is None) of the file at path."""
    t = Path(path).read_text()
    tree = ast.parse(t)
    for n in ast.walk(tree):
        if cls is None and isinstance(n, ast.FunctionDef) and n.name == name:
            return ast.get_source_segment(t, n)
        if isinstance(n, ast.ClassDef) and n.name == cls:
            for f in n.body:
                if isinstance(f, ast.FunctionDef) and f.name == name:
                    return ast.get_source_segment(t, f)
    return ''


def ig1(root):
    c, p = mod(root, 'cycle'), mod(root, 'pool')
    g = c.gtlib
    vc = c.version_conflict
    f = c.contract_files('v3.2', 'v3.1')
    d = c.contract_files()
    ok = (g.ATTEST_SRC == {3: 'gt_attest.bas', 4: 'r34/gt_attest_v4.bas'} and g.attest_src(3) == 'gt_attest.bas'
          and g.AUDIT_SRC == {'3.3': 'gt_audit.bas', '3.4': 'r34/gt_audit_v34.bas', '3.5': 'r35/gt_audit_v35.bas'}   # R36 GT-B162
          and f['prize'] == 'r34/gt_prize_v32.bas' and f['service'] == 'r34/gt_service_v31.bas'
          and d['prize'] == 'gt_prize.bas' and d['service'] == 'gt_service.bas' and d['attest'] == 'gt_attest.bas'
          and d['audit'] == 'gt_audit.bas'
          and all(vc(None, k, new) == old for k, old, new in (('attest', 'gt_attest.bas', 'r34/gt_attest_v4.bas'),
                                                               ('audit', 'gt_audit.bas', 'r34/gt_audit_v34.bas'),
                                                               ('audit', 'gt_audit.bas', 'r35/gt_audit_v35.bas'),
                                                               ('prize', 'gt_prize.bas', 'r34/gt_prize_v32.bas'),
                                                               ('service', 'gt_service.bas', 'r34/gt_service_v31.bas')))
          and all(vc(None, k, old) is None for k, old in (('attest', 'gt_attest.bas'), ('audit', 'gt_audit.bas')))
          and vc({'attest': 'r34/gt_attest_v4.bas'}, 'attest', 'r34/gt_attest_v4.bas') is None
          and p.POOL_SRC == {3: 'gt_pool.bas', 4: 'r34/gt_pool_v4.bas', 5: 'r36/gt_pool_v5.bas'} and p.BEACON_SRC == {2: 'gt_beacon.bas', 3: 'r34/gt_beacon_v3.bas'})
    main = _fn_src(Path(root) / PATHS['cycle'], None, 'main')
    ok = ok and "CONTRACTS['attest'] = gtlib.attest_src(a.attest_version)" in main and \
        "CONTRACTS['audit'] = gtlib.AUDIT_SRC[a.audit_version]" in main
    return ok, {'files': f, 'no_record_attest_v4': vc(None, 'attest', 'r34/gt_attest_v4.bas')}


def ig2(root):
    p = mod(root, 'pool')
    n = p.STAGE_PROVABLE_TX
    raw = (b'\x01' * 7000).hex()
    okn = p.stage_calls(5000, n, raw, 'ProveBlock')
    try:
        p.stage_calls(5000, n + 1, raw, 'ProveBlock')
        refused = False
    except ValueError:
        refused = True
    sv = {'epochlen': '400', 'grace': '100', 'pr800': 'x',
          'x800_aa_0': 'p', 'x900_aa_0': 'p', 'x900_aa_1': 'p', 'x900_bb_0': 'p', 'x1700_aa_0': 'p'}
    got = lambda h: sorted((a[0]['value'], a[1]['value']) for e, a in p.stage_leftovers(sv, 'aa', h))  # noqa: E731
    # 900 is in epoch 2: claims close at 3*400 + 100 = 1300; 1700 (epoch 4) is open until 2100
    ok = (n == 5043 and okn[-1][0] == 'ProveS' and refused and got(None) == [(800, 0)] and got(1299) == [(800, 0)]
          and got(1300) == [(800, 0), (900, 0), (900, 1)] and (900, 0) in got(2099) and (1700, 0) not in got(2099))
    return ok, {'bound': n, 'refused_above': refused, 'at1300': got(1300)}


def ig3(root):
    p = mod(root, 'pool')
    sent = []

    class F:
        pool_version, ver, a, tags, run = 4, 4, types.SimpleNamespace(chunks=False), {}, types.SimpleNamespace(state={'scids': {'pool': 'ab' * 32}})
        evs = []

        def daemon(self, m, q=None):
            return {'block_header': {'txcount': 3}, 'blob': '00' * 200}

        def vars(self, key):                # R34e-A5: prove_call reads the proven ids (b<h>, tip<h + 1>) from storage
            return {}, 0

        def gas_estimate(self, who, scid, q):
            return None

        def send(self, *x, **k):
            sent.append(x)
            return 'cd' * 32

        def ev(self, kind, **k):
            self.evs.append(kind)

        def balance(self, n):
            return 0
    f = F()
    try:
        p.PoolCycle.prove_call(f, 'm1', 'ProveBlock', 1234)
        raised = None
    except Exception as e:                  # any other exception after a send is still a failed assertion, not a crash
        raised = type(e).__name__
    ok = raised == 'RuntimeError' and not sent and 'proof_refused' in f.evs
    return ok, {'raised': raised, 'sent': len(sent), 'events': f.evs}


def ig4(root):
    c = mod(root, 'cycle')
    g = c.gtlib
    sv = {'a0_task': '1', 'a0_from': '150', 'a0_upto': '199', 'a0_sa': 'ab' * 8,
          'a1_task': '2', 'a1_from': '300', 'a1_upto': '320', 'a1_sa': '',
          'a2_task': '4', 'a2_from': '500', 'a2_upto': '900'}
    t = g.audit_revealed_triples(sv)
    fake = types.SimpleNamespace(a=types.SimpleNamespace(network='mainnet', audit_v33_run=''))
    try:
        c.Cycle.v33_revealed(fake)
        refused = False
    except RuntimeError:
        refused = True
    fake_sim = types.SimpleNamespace(a=types.SimpleNamespace(network='sim', audit_v33_run=''))
    body = _fn_src(Path(root) / PATHS['cycle'], 'Cycle', 'audit_round')
    i_chk, i_post = body.find('self.v33_revealed()'), body.find("'audit', 'Post'")
    ok = t == {(1, 150, 199), (2, 300, 320), (4, 500, 900)} and refused and c.Cycle.v33_revealed(fake_sim) == set() and 0 < i_chk < i_post
    return ok, {'triples': sorted(t), 'mainnet_refused': refused, 'check_before_post': 0 < i_chk < i_post}


def ig5(root):
    c = mod(root, 'cycle')
    try:
        c.reveal_after(100, 10)
        short = False
    except ValueError:
        short = True
    m3 = _fn_src(Path(root) / PATHS['cycle'], 'Cycle', 'm3_round')
    m2 = _fn_src(Path(root) / PATHS['cycle'], 'Cycle', 'm2_epoch')
    ok = (c.REORG_DEPTH == 8 and c.reveal_after(100, 11) == 109 and short
          and 0 < m3.find("reveal_after(rs + z['commitw'], z['revealw'])") < m3.find("'prize', 'Reveal'")
          and 0 < m2.find('max(chs) + REORG_DEPTH + 1') < m2.find("'service', 'Notarize'"))
    return ok, {'reveal_at': c.reveal_after(100, 11), 'short_refused': short}


def ig6(root):
    gg = mod(root, 'gen')
    gg.ROOT = Path(root)
    pool = gg.parse_bas('gt_pool')
    try:
        beacon = gg.parse_bas('gt_beacon')
    except gg.Missing as e:                 # the pre-fix behaviour: the v3 design note read as a v2 comment sidecar
        beacon = {'hrel': f'Missing: {e}'}
    rows = {r[0] for r in gg.NEW_GEN}
    have = sorted(str(q.relative_to(Path(root) / gg.CDIR)) for q in (Path(root) / gg.CDIR / 'r34').glob('*.bas'))
    html = gg.preflight_section()
    planted = Path(root) / gg.CDIR / 'r34' / 'gt_zz_planted.bas'
    planted.write_text('Function Initialize() Uint64\n10 RETURN 0\nEnd Function\n')
    try:
        gg.preflight_section()
        refused = False
    except gg.Missing:
        refused = True
    finally:
        planted.unlink()
    ok = (pool['hrel'].endswith('gt_pool.md') and beacon['hrel'].endswith('gt_beacon.bas')
          and rows | set(gg.NEW_GEN_SKIP) == set(have) and (html.count('<span class="st pend">pre-flight, not deployed</span>') + html.count('<span class="st ok">deployed</span>')) == len(gg.NEW_GEN)
          and refused)
    return ok, {'pool_hrel': pool['hrel'], 'beacon_hrel': beacon['hrel'], 'rows': len(rows), 'refused_unlisted': refused}


def ig7(root):
    cen, cp = mod(root, 'census'), mod(root, 'plan')
    rt = Path(root) / 'harness/runtime'
    recs, _ = cen.records(rt, box=Path(root) / 'no-outbox')       # the tree's records only (never the live outbox)
    vers = cen.versions_report(recs, rt)
    plan = cp.build(vers, runtime=rt)
    probs = cp.check(plan, vers, root=root)
    new = {k: v for k, v in vers.items() if k.split('#', 1)[0] in cp.NEW_SCENARIOS}   # R34: the new generations, deployed or not
    cyc = [x for x in plan['exclusions'] if x.get('cycle')]
    forged = json.loads(json.dumps(plan))
    bad_cycle = next((x for x in forged['exclusions'] if x.get('cycle')), None)
    if bad_cycle:
        bad_cycle['evidence'] = 'harness/runtime/gt_cycle_sim_00000000T000000.json'
    probs_forged = cp.check(forged, vers, root=root)
    blanket = [x for x in plan['exclusions'] if 'is not installed on mainnet yet' in x.get('reason', '')]
    committed = json.loads((Path(root) / 'harness/runtime/gt_call_plan_r34.json').read_text())
    ok = (bool(new) and not probs and bool(cyc) and bool(probs_forged) and not blanket
          and not cp.check(committed, vers, root=root))
    return ok, {'new_versions': len(new), 'cycle_backed': len(cyc), 'problems': probs[:3], 'forged_caught': bool(probs_forged),
                'blanket': len(blanket), 'committed_ok': not cp.check(committed, vers, root=root)}


def ig8(root):
    """r34d AP3-02: a staged proof whose ProveS did not record pr<h> drops the prover's parts of h at once, then raises;
    drop_stale_parts sends every member's own DropStage for proven / closed heights (never an open height, never another
    tag), nothing on v3; prove, prove_follow and prove_follow_events run it first."""
    p = mod(root, 'pool')
    sv = {'epochlen': '400', 'grace': '100', 'pr800': 'x', 'x800_aa_0': 'p', 'x900_aa_0': 'p', 'x900_bb_0': 'p',
          'x1700_aa_0': 'p', 'x1700_aa_1': 'p', 'x1700_bb_0': 'p'}
    lv = lambda **k: sorted((a[0]['value'], a[1]['value']) for e, a in p.stage_leftovers(sv, 'aa', **k))  # noqa: E731
    pure = lv(height=1299, failed=(1700,)) == [(800, 0), (1700, 0), (1700, 1)] and lv(height=1299) == [(800, 0)]

    class F:
        pool_version, ver = 4, 4
        a = types.SimpleNamespace(chunks=False)
        tags = {'m1': 'aa', 'm2': 'bb'}
        run = types.SimpleNamespace(state={'scids': {'pool': 'ab' * 32}})

        def __init__(self):
            self.calls, self.evs, self.sent, self.fees, self.proofs, self.proven = [], [], [], [], [], set()

        def daemon(self, m, q=None):
            return {'block_header': {'txcount': 400}, 'blob': '01' * 13000}

        def vars(self, key):
            return dict(sv), 0

        def height(self):
            return 1299

        def call(self, who, key, entry, args=()):
            self.calls.append((who, entry, tuple(x['value'] for x in args)))

        def gas_estimate(self, who, scid, q):
            return {'gasstorage': 5000}

        def send(self, who, q, what):
            self.sent.append(what)
            return 'cd' * 32

        def fee_of(self, who, txid):
            return 1

        def balance(self, n):
            return 0

        def ev(self, kind, **k):
            self.evs.append(kind)
    f = F()
    try:
        p.PoolCycle.prove_call(f, 'm1', 'ProveBlock', 1700)
        raised = None
    except Exception as e:
        raised = type(e).__name__
    last_stage = max([i for i, c in enumerate(f.calls) if c[1] == 'Stage'] or [len(f.calls)])
    dr = [c for c in f.calls[last_stage + 1:] if c[1] == 'DropStage']     # the drops sent after the reverted ProveS
    failed_ok = (raised == 'RuntimeError' and f.sent == ['pool.ProveS'] and 'stage_dropped' in f.evs
                 and ('m1', 'DropStage', (1700, 0)) in dr and ('m1', 'DropStage', (1700, 1)) in dr
                 and all(c[0] == 'm1' for c in dr))
    g = F()
    g.height = lambda: 1300           # 900 (epoch 2) closed at 3 * 400 + 100; 1700 still open
    n = p.PoolCycle.drop_stale_parts(g)
    sweep_ok = n == 3 and sorted(g.calls) == [('m1', 'DropStage', (800, 0)), ('m1', 'DropStage', (900, 0)), ('m2', 'DropStage', (900, 0))]
    v3 = F()
    v3.pool_version = 3
    v3_ok = p.PoolCycle.drop_stale_parts(v3) == 0 and not v3.calls
    path = Path(root) / PATHS['pool']
    wired = all('self.drop_stale_parts()' in _fn_src(path, 'PoolCycle', fn) for fn in ('prove', 'prove_follow', 'prove_follow_events'))
    ok = pure and failed_ok and sweep_ok and v3_ok and wired
    return ok, {'pure': pure, 'failed': failed_ok, 'raised': raised, 'drops': dr, 'sweep': g.calls, 'v3': v3_ok, 'wired': wired}


KATS = [('IG1', ig1), ('IG2', ig2), ('IG3', ig3), ('IG4', ig4), ('IG5', ig5), ('IG6', ig6), ('IG7', ig7), ('IG8', ig8)]


def run_kats(root):
    out = []
    for n, f in KATS:
        try:
            ok, det = f(root)
            out.append((n, bool(ok), det, None))
        except Exception as e:                          # a crash is INVALID, never a catch
            out.append((n, False, None, f'{type(e).__name__}: {e}'))
    return out


MUTANTS = [
    ('cycle', "               'attest': gtlib.ATTEST_SRC[3], 'audit': gtlib.AUDIT_SRC['3.3']}.get(key, f)",
     "               }.get(key, f)", 'IG1: a run without a version record replays v3 attest / audit as the new version'),
    ('pool', "    if int(ntx) > STAGE_PROVABLE_TX:", "    if int(ntx) > 64 * STAGE_PROVABLE_TX:",
     'IG2 AP3-02: a block above the ProveS bound is staged and paid'),
    ('pool', "        over = height is not None and L > 0 and int(height) >= (h // L + 1) * L + g",
     "        over = height is not None and L > 0 and int(height) >= (h // L + 5) * L + g",
     'IG2 AP3-02: parts of a closed height are kept'),
    ('pool', "        if f'pr{h}' in sv or over or h in set(int(x) for x in failed):", "        if f'pr{h}' in sv or over:",
     'IG8 AP3-02: the parts of a reverted ProveS kept until the window closes'),
    ('pool', "            if staged:      # r34d AP3-02", "            if False:      # r34d AP3-02",
     'IG8 AP3-02: a reverted staged proof leaves its parts'),
    ('pool', "        if self.pool_version < 4:\n            return 0\n        n = 0\n", "        n = 0\n        return 0\n",
     'IG8 AP3-02: the stale-part sweep sends nothing'),
    ('pool', "        lo = e * epochlen\n        self.drop_stale_parts()\n", "        lo = e * epochlen\n",
     'IG8 AP3-02: prove() never sweeps the stale parts'),
    ('pool', "        if self.pool_version < 4:\n            return 0\n", "",
     'IG8 AP3-02: the sweep runs on a v3 pool'),
    ('pool', "        if not est:       # r34c AP3-04", "        if False:       # r34c AP3-04",
     'IG3 AP3-04: a proof goes out without a gas estimate'),
    ('lib', "        if k.startswith('a') and k.endswith('_task') and k[1:-5].isdigit():\n            p = k[:-4]\n",
     "        if k.startswith('a') and k.endswith('_sa') and k[1:-3].isdigit() and str(sv[k]):\n            p = k[:-2]\n",
     'IG4 R4D-02: only rounds with a revealed sa count'),
    ('cycle', "        miss = [x for x in gtlib.RAW_DIGEST_AUDITS_MAINNET if x not in seen] if main else []\n", "        miss = []\n",
     'IG4 R4D-03: mainnet v3.4 without reading the raw-digest deployments'),
    ('cycle', "    return int(deadline) + depth + 1\n", "    return int(deadline) + 1\n", 'IG5 AUD3-C1: the reveal right after the deadline'),
    ('gen', "    side = sidecar(name) if L and L[0].startswith('//') and f'{name}.md' in L[0] else None",
     "    side = sidecar(name)", 'IG6: a design note without the pointer line is read as a comment sidecar'),
    ('gen', "    if extra:\n        raise Missing(f'r34 contract file(s) without a pre-flight row: {extra}')",
     "    if False:\n        raise Missing(f'r34 contract file(s) without a pre-flight row: {extra}')", 'IG6: an r34 file without a row'),
    ('plan', "            if not ev or not (Path(root) / ev).is_file():", "            if not ev:",
     "IG7: a 'cycle' exclusion without its private-chain record"),
]


def main():
    res = run_kats(ROOT)
    for n, ok, det, err in res:
        print(f"{'ok  ' if ok else 'FAIL'} {n} {err or json.dumps(det, default=str)[:300]}")
    caught, invalid = 0, []
    for key, a, b, why in MUTANTS:
        src = (ROOT / PATHS[key]).read_text()
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}): {why}')
            invalid.append(why)
            continue
        mroot = Path(tempfile.mkdtemp(dir=TMP))
        for d in COPY:
            shutil.copytree(ROOT / d, mroot / d, ignore=shutil.ignore_patterns('__pycache__', '*.html', 'research'))
        for f in COPY_FILES:
            (mroot / f).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / f, mroot / f)
        (mroot / PATHS[key]).write_text(src.replace(a, b))
        r = run_kats(mroot)
        failed = [n for n, ok, _, err in r if not ok and err is None]
        errs = [n for n, ok, _, err in r if err is not None]
        if failed:
            caught += 1
            print(f'  caught   {why}  [{",".join(failed)}]')
        else:
            print(f"  {'INVALID ' if errs else 'SURVIVED'} {why}" + (f'  (raised in {errs})' if errs else ''))
            invalid.append(why)
    good = all(ok for _, ok, _, _ in res) and caught == len(MUTANTS)
    print(f'r34c integration KATs: {sum(ok for _, ok, _, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    shutil.rmtree(TMP, ignore_errors=True)
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
