#!/usr/bin/env python3
"""test_preflight_equivalent_r36.py — KAT: the pre-flight equivalence gate before a mainnet send (R36 GT-B136,
R35-GT11). playbooks/gtlib.py preflight_equivalent and its one call line in each of gt_pool_cycle, gt_cycle,
gt_pool_close, gt_sponsor and gt_trigger.

Offline: every record is a synthetic file in a temp tree (harness/runtime/, gametheory/contracts/), the record outbox
is an empty temp dir, the override log is a temp file. Nothing touches a node or a wallet.

  K1  a fresh sim record with the same sha12 per contract and the same mode matches (the newest one is named)
  K2  one contract's sha12 differs -> SystemExit (refused)
  K3  the only equal record is 8 days old (max 7) -> refused; a record with no timestamp -> refused
  K4  mode differs (follow+chunks vs anchors) -> refused
  K5  a record whose network is mainnet (under a sim name) never matches
  K6  a failed sim run (ok False / error) never matches
  K7  extra fields (gt_sponsor plan_sha, gt_pool_close source + params) must be equal
  K8  source_hash: a record without one does not match when the caller names one; an equal one matches
  K9  a user override (>= 8 chars) passes ONLY after its line is in the log (fsync'd); a short override refuses; an
      override whose log cannot be written refuses
  K10 sim and testnet runs pass unchecked; an unknown kind raises ValueError
  K11 each of the 5 playbooks holds exactly one gate call, of the right kind, BEFORE its first send in the source
      (gt_cycle and gt_pool_cycle after the object is built, before ensure_bins/serve/deploy, gt_pool_close before makewhole_pass,
      gt_sponsor before gt_cycle.Cycle(ns), gt_trigger before the gt_cycle subprocess)
  K12 (R36 GT-B180) gt_pool_cycle's gate names the RUN's pool source: its code_versions 'pool' expression, evaluated
      for pool_version 3/4/5 over the playbook's own POOL_SRC, gives gt_pool.bas / r34/gt_pool_v4.bas /
      r36/gt_pool_v5.bas (the v5 follower was gated on the v4 file from R36 GT-B141 to 2026-12-12)
Planted defects: one per condition (each anchor occurs exactly once in its file).
  python3 -I harness/kat/test_preflight_equivalent_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import contextlib, importlib.util, io, json, os, sys, tempfile, time, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'playbooks/gtlib.py'
PLAYBOOKS = {n: ROOT / f'playbooks/{n}.py' for n in ('gt_cycle', 'gt_pool_cycle', 'gt_pool_close', 'gt_sponsor', 'gt_trigger')}
NOW = time.mktime((2026, 11, 28, 12, 0, 0, 0, 0, -1))


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'kpf_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def tree():
    t = Path(tempfile.mkdtemp(prefix='kat_pf_'))
    (t / 'harness/runtime').mkdir(parents=True)
    (t / 'gametheory/contracts/r34').mkdir(parents=True)
    (t / 'gametheory/contracts/r34/pool.bas').write_text('Function A() Uint64\n10 RETURN 0\nEnd Function\n')
    (t / 'gametheory/contracts/r34/beacon.bas').write_text('Function B() Uint64\n10 RETURN 1\nEnd Function\n')
    box = Path(tempfile.mkdtemp(prefix='kat_pf_box_'))
    return t, box


def sha(m, root, rel):
    return m.code_version(rel, root)['sha12']


def put(root, name, rec):
    (root / 'harness/runtime' / name).write_text(json.dumps(rec))


def gate(m, root, box, kind, net='mainnet', env=None, log=None, **kw):
    """(passed, result-or-None, printed)"""
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            r = m.preflight_equivalent(kind, net, root=root, box=box, now=NOW, env=env if env is not None else {},
                                       log=log or (root / 'ovr.jsonl'), **kw)
        return True, r, buf.getvalue()
    except SystemExit:
        return False, None, buf.getvalue()


def kats(m, pbsrc):
    out = []
    root, box = tree()
    cv = {'pool': 'r34/pool.bas', 'beacon': 'r34/beacon.bas'}
    good = {'network': 'sim', 'mode': 'follow+chunks',
            'code_versions': {'pool': {'sha12': sha(m, root, 'r34/pool.bas')}, 'beacon': {'sha12': sha(m, root, 'r34/beacon.bas')}}}
    put(root, 'gt_pool_sim_20261127T100000.json', good)
    put(root, 'gt_pool_sim_20261126T100000.json', good)
    ok, r, _ = gate(m, root, box, 'pool', code_versions=cv, mode='follow+chunks')
    out.append(('K1 a fresh equal sim record matches (the newest)', ok and r['checked'] and r['match'] == 'gt_pool_sim_20261127T100000.json', r))

    root, box = tree()
    bad = json.loads(json.dumps(good)); bad['code_versions']['beacon']['sha12'] = 'a2885bb32555'
    put(root, 'gt_pool_sim_20261127T100000.json', bad)
    ok, _, txt = gate(m, root, box, 'pool', code_versions=cv, mode='follow+chunks')
    out.append(('K2 a sha12 mismatch refuses', not ok and 'nothing done' in txt, txt[-160:]))

    root, box = tree()
    put(root, 'gt_pool_sim_20261120T100000.json', good)             # 8.1 days before NOW
    ok1, _, _ = gate(m, root, box, 'pool', code_versions=cv, mode='follow+chunks')
    root2, box2 = tree()
    put(root2, 'gt_pool_sim_latest.json', good)                      # not matched by the _2* pattern either way
    put(root2, 'gt_sponsor_preflight_sim.json', {'network': 'sim (DVM world)', 'plan_sha': 'abc', 'ok': True})
    ok2, _, _ = gate(m, root2, box2, 'sponsor', extra={'plan_sha': 'abc'})
    out.append(('K3 an old record or one without a timestamp refuses', not ok1 and not ok2, (ok1, ok2)))

    root, box = tree()
    put(root, 'gt_pool_sim_20261127T100000.json', good)
    ok, _, _ = gate(m, root, box, 'pool', code_versions=cv, mode='anchors')
    out.append(('K4 a mode mismatch refuses', not ok, ok))

    root, box = tree()
    put(root, 'gt_pool_sim_20261127T100000.json', dict(good, network='mainnet'))
    ok, _, _ = gate(m, root, box, 'pool', code_versions=cv, mode='follow+chunks')
    out.append(('K5 a mainnet record under a sim name never matches', not ok, ok))

    root, box = tree()
    put(root, 'gt_pool_sim_20261127T100000.json', dict(good, ok=False))
    put(root, 'gt_pool_testnet_20261127T110000.json', dict(good, network='testnet', error='TxLost'))
    ok, _, _ = gate(m, root, box, 'pool', code_versions=cv, mode='follow+chunks')
    out.append(('K6 a failed run never matches', not ok, ok))

    root, box = tree()
    put(root, 'gt_sponsor_preflight_sim.json', {'network': 'sim (DVM world)', 'plan_sha': 'abc', 'ok': True,
                                                 'measured_at': '2026-11-27T10:00:00-0800'})
    okA, _, _ = gate(m, root, box, 'sponsor', extra={'plan_sha': 'abc'})
    okB, _, _ = gate(m, root, box, 'sponsor', extra={'plan_sha': 'abd'})
    put(root, 'gt_pool_close_sim_20261127T100000.json', {'network': 'sim', 'source': 'r34/pool.bas', 'params': {'epochlen': 400}})
    okC, _, _ = gate(m, root, box, 'pool_close', extra={'source': 'r34/pool.bas', 'params': {'epochlen': 400}})
    okD, _, _ = gate(m, root, box, 'pool_close', extra={'source': 'r34/pool.bas', 'params': {'epochlen': 200}})
    out.append(('K7 extra fields must be equal (plan_sha, source + params)', okA and not okB and okC and not okD, (okA, okB, okC, okD)))

    root, box = tree()
    put(root, 'gt_pool_sim_20261127T100000.json', good)
    okA, _, _ = gate(m, root, box, 'pool', code_versions=cv, mode='follow+chunks', source_hash='deadbeef')
    put(root, 'gt_pool_sim_20261127T110000.json', dict(good, source_hash='deadbeef'))
    okB, r, _ = gate(m, root, box, 'pool', code_versions=cv, mode='follow+chunks', source_hash='deadbeef')
    out.append(('K8 source_hash: absent does not match, equal matches', not okA and okB and r['match'].endswith('T110000.json'), (okA, okB)))

    root, box = tree()
    lg = root / 'ovr' / 'o.jsonl'
    okA, rA, _ = gate(m, root, box, 'pool', env={'GT_PREFLIGHT_OVERRIDE': 'user: run it anyway, R36'}, log=lg,
                      code_versions=cv, mode='follow+chunks')
    lines = lg.read_text().splitlines() if lg.exists() else []
    logged = bool(lines) and json.loads(lines[-1]).get('override') == 'user: run it anyway, R36'
    okB, _, _ = gate(m, root, box, 'pool', env={'GT_PREFLIGHT_OVERRIDE': 'yes'}, log=lg, code_versions=cv, mode='follow+chunks')
    ro = root / 'ro'; ro.mkdir(); os.chmod(ro, 0o500)
    okC, _, _ = gate(m, root, box, 'pool', env={'GT_PREFLIGHT_OVERRIDE': 'user: run it anyway, R36'}, log=ro / 'x' / 'o.jsonl',
                     code_versions=cv, mode='follow+chunks')
    os.chmod(ro, 0o700)
    out.append(('K9 an override passes only once logged; short or unloggable refuses',
                okA and rA['override'] and logged and not okB and not okC, (okA, logged, okB, okC)))

    root, box = tree()
    okS, rS, _ = gate(m, root, box, 'pool', net='sim', code_versions=cv)
    okT, rT, _ = gate(m, root, box, 'pool', net='testnet', code_versions=cv)
    try:
        gate(m, root, box, 'nonsense')
        unk = False
    except ValueError:
        unk = True
    out.append(('K10 sim/testnet unchecked; unknown kind raises', okS and okT and not rS['checked'] and not rT['checked'] and unk,
                (okS, okT, unk)))

    order = {'gt_cycle': ("preflight_equivalent('cycle'", "    gtlib.ensure_bins(c.run, ['gt-wallet'], rebuild=a.rebuild)\n"),
             'gt_pool_cycle': ("preflight_equivalent('pool'", "    gtlib.ensure_bins(c.run, ['gt-wallet', 'gt-dero-miner'], rebuild=a.rebuild)\n"),
             'gt_pool_close': ("preflight_equivalent('pool_close'", 'mwp = c.makewhole_pass()'),
             'gt_sponsor': ("preflight_equivalent('sponsor'", 'cyc = gt_cycle.Cycle(ns)'),
             'gt_trigger': ("preflight_equivalent('cycle', 'mainnet'", "str(ROOT / 'playbooks/gt_cycle.py')")}
    bad = []
    for n, (call, send) in order.items():
        s = pbsrc[n]
        if s.count('gtlib.preflight_equivalent(') != 1 or s.count(call) != 1 or s.count(send) != 1 or s.index(call) > s.index(send):
            bad.append(n)
    out.append(('K11 one gate call per playbook, before its first send', not bad, bad))

    src = pbsrc['gt_pool_cycle']
    got = {}
    try:
        line = next(l for l in src.splitlines() if l.startswith('POOL_SRC = {'))
        ns = {}
        exec(line.split('#')[0], {}, ns)
        call = src[src.index("preflight_equivalent('pool'"):]
        expr = call[call.index("code_versions={'pool': ") + len("code_versions={'pool': "):call.index(", 'beacon':")]
        for v in (3, 4, 5):
            got[v] = eval(expr, {'POOL_SRC': ns['POOL_SRC'], 'min': min}, {'a': type('A', (), {'pool_version': v})()})
    except Exception as ex:
        got = {'error': f'{type(ex).__name__}: {ex}'}
    out.append(('K12 the pool gate fingerprints the run\'s own pool source (v3/v4/v5)',
                got == {3: 'gt_pool.bas', 4: 'r34/gt_pool_v4.bas', 5: 'r36/gt_pool_v5.bas'}, got))
    return out


MUTANTS = [
    ('gtlib', "                if got != s:\n", "                if False:\n", 'a sha12 mismatch accepted'),
    ('gtlib', "            elif tnow - ts > max_age_days * 86400:\n", "            elif False:\n", 'an old record accepted'),
    ('gtlib', "            if ts is None:\n                bad.append('no timestamp')\n", "            if ts is None:\n                ts = tnow\n",
     'a record without a timestamp accepted'),
    ('gtlib', "            if mode is not None and rec.get('mode') != mode:\n", "            if False:\n", 'a mode mismatch accepted'),
    ('gtlib', "            if not (rn.startswith('sim') or rn.startswith('testnet')):\n", "            if False:\n",
     'a mainnet record accepted as a pre-flight'),
    ('gtlib', "            if rec.get('ok') is False or rec.get('error'):\n", "            if False:\n", 'a failed run accepted'),
    ('gtlib', "                if rec.get(k) != v:\n", "                if False:\n", 'extra fields not compared'),
    ('gtlib', "            if source_hash is not None and rec.get('source_hash') != source_hash:\n",
     "            if source_hash is not None and rec.get('source_hash') not in (None, source_hash):\n", 'an absent source_hash accepted'),
    ('gtlib', "        try:\n            lp.parent.mkdir(parents=True, exist_ok=True)\n",
     "        out['override'] = True\n        return out\n        try:\n            lp.parent.mkdir(parents=True, exist_ok=True)\n",
     'an override honoured without being logged'),
    ('gtlib', "    if len(words) >= 8:\n", "    if len(words) >= 1:\n", 'a short override accepted'),
    ('gtlib', "            out['why'].append(f'override not logged ({type(e).__name__}): refused')\n",
     "            out['override'] = True\n            return out\n", 'an unloggable override honoured'),
    ('gtlib', "    if network != 'mainnet':\n        return out\n", "    if network != 'mainnet' or True:\n        return out\n",
     'the gate never checks (mainnet passes unchecked)'),
    ('gtlib', "        raise ValueError(f'preflight_equivalent: unknown record kind {kind!r}')\n", "        return out\n",
     'an unknown kind passes'),
    ('gtlib', "            elif best is None or ts > best[1]:\n", "            elif best is None:\n", 'the oldest match named, not the newest'),
    ('gt_pool_cycle', "    gtlib.preflight_equivalent('pool', a.network,", "    (lambda *x, **k: None)('pool', a.network,",
     'gt_pool_cycle: the gate call dropped'),
    ('gt_pool_cycle', "code_versions={'pool': POOL_SRC[min(a.pool_version, 5) if a.pool_version >= 4 else 3], 'beacon':",
     "code_versions={'pool': POOL_SRC[4 if a.pool_version >= 4 else 3], 'beacon':", 'K12: the v5 run gated on the v4 file (the R36 defect)'),
    ('gt_cycle', "    gtlib.preflight_equivalent('cycle', a.network, code_versions=CONTRACTS)",
     "    pass  # preflight_equivalent('cycle'", 'gt_cycle: the gate call dropped'),
    ('gt_pool_close', "        gtlib.preflight_equivalent('pool_close',", "        (lambda *x, **k: None)('pool_close',",
     'gt_pool_close: the gate call dropped'),
    ('gt_sponsor', "    gtlib.preflight_equivalent('sponsor',", "    (lambda *x, **k: None)('sponsor',", 'gt_sponsor: the gate call dropped'),
    ('gt_trigger', "                gtlib.preflight_equivalent('cycle', 'mainnet',", "                (lambda *x, **k: None)('cycle', 'mainnet',",
     'gt_trigger: the gate call dropped'),
]


def main():
    pb = {n: p.read_text() for n, p in PLAYBOOKS.items()}
    res = kats(load(), pb)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200]}")
    src = SRC.read_text()
    caught = 0
    for f, a, b, why in MUTANTS:
        base = src if f == 'gtlib' else pb[f]
        if base.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({base.count(a)}x): {why}')
            continue
        try:
            if f == 'gtlib':
                r = kats(load(src.replace(a, b)), pb)
            else:
                r = kats(load(), dict(pb, **{f: base.replace(a, b)}))
            dead = not all(ok for _, ok, _ in r)
        except Exception as e:                                       # noqa: BLE001 — a crash is a caught mutant
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 preflight-equivalent KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
