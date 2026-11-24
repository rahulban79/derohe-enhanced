#!/usr/bin/env python3
"""test_gt_call_plan_scid_r34e.py — KAT for playbooks/gt_call_plan.pick_scid (R34e, 2026-11-21: with the v4
generation installed the mainnet dry run resolved every key to its v3 run's SCID, so the first v4 step met the v3
attest code and the version guard stopped the run).

  P1 two candidates per key: a v4 step picks the v4 SCID, a v3 step the v3 SCID, whatever the candidate order
  P2 no candidate runs the code: the first candidate comes back (version_ok then refuses it); no candidates: None
  P3 the comparison is byte-exact (a trailing newline does not match); FROM_RUN lists the v4 run first for each key
  P4 Runner.select points the Cycle's run.state['scids'] (what Cycle.call sends to) at the picked SCID and drops that
     key's gas-cache entries when the SCID changes (the first mainnet run sent v3-version steps to the v4 SCIDs)
  P5 a step whose every signer is skipped by its pre is recorded skipped only: no postcondition runs, no 'failed'
  P6 steps_of expands then = transfer_back (beacon-owner Accept by m2) into Transfer(address(m1)) by m2 and Accept by
     m1 (the first mainnet run left the v3 beacon with m2); an unknown `then` is refused
  P7 mat_of: the MAT is the contract's stored `mat` (v3 prize -> the v3 attest), the selected attest only as fallback
  P8 mat_staked: a gt_prize stake with rd <= ml is not unstakable (UnstakeMAT:20); rd > ml and a service stake (no ml) are
Planted defects: pick_scid ignores the code (always cands[0]); pick_scid strips before comparing; select leaves the
Cycle's SCID alone; select keeps a stale gas estimate; the postcondition runs when nothing was sent; transfer_back is ignored; the MAT is the selected attest; mat_staked ignores rd <= ml.
  python3 -I harness/kat/test_gt_call_plan_scid_r34e.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'playbooks/gt_call_plan.py'


def load(src_text=None):
    sys.path.insert(0, str(SRC.parent))
    spec = importlib.util.spec_from_file_location('gt_call_plan_kat', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src_text if src_text is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def kats(m):
    chain = {'aa' * 32: 'Function V3() Uint64\n10 RETURN 0\nEnd Function\n',
             'bb' * 32: 'Function V4() Uint64\n10 RETURN 0\nEnd Function\n'}
    fetch = chain.get
    v3, v4 = chain['aa' * 32], chain['bb' * 32]
    out = []
    p1 = all(m.pick_scid(c, v4, fetch) == 'bb' * 32 and m.pick_scid(c, v3, fetch) == 'aa' * 32
             for c in (['aa' * 32, 'bb' * 32], ['bb' * 32, 'aa' * 32]))
    out.append(('P1', p1, None))
    p2 = m.pick_scid(['aa' * 32, 'bb' * 32], 'other', fetch) == 'aa' * 32 and m.pick_scid([], v3, fetch) is None
    out.append(('P2', p2, None))
    fr = m.FROM_RUN['mainnet']
    p3 = (m.pick_scid(['bb' * 32, 'aa' * 32], v3 + '\n', fetch) == 'bb' * 32
          and all(str(fr[k]).split('+')[0].startswith('r34e-') for k in fr))
    out.append(('P3', p3, fr))
    import types
    r = object.__new__(m.Runner)
    r.cands, r.scids, r._code = {'attest': ['bb' * 32, 'aa' * 32]}, {'attest': 'bb' * 32}, dict(chain)
    r.cyc = types.SimpleNamespace(run=types.SimpleNamespace(state={'scids': {'attest': 'bb' * 32}}),
                                  gas_cache={('attest', 'Claim'): 'v4est', ('audit', 'Post'): 'keep'})
    real = m.ROOT
    with __import__('tempfile').TemporaryDirectory() as d:
        (Path(d) / 'gametheory/contracts').mkdir(parents=True)
        (Path(d) / 'gametheory/contracts/v3.bas').write_text(v3)
        m.ROOT = Path(d)
        try:
            r.select({'key': 'attest', 'version': 'v3.bas#x'})
        finally:
            m.ROOT = real
    p4 = (r.scids['attest'] == 'aa' * 32 and r.cyc.run.state['scids']['attest'] == 'aa' * 32
          and ('attest', 'Claim') not in r.cyc.gas_cache and r.cyc.gas_cache.get(('audit', 'Post')) == 'keep')
    out.append(('P4', p4, (r.cyc.run.state, r.cyc.gas_cache)))
    q = object.__new__(m.Runner)
    q.out, q.ctx, q.cyc = [], {}, types.SimpleNamespace(names=['m1'])
    q.scids = {'attest': 'aa' * 32}
    q.select = q.version_ok = lambda st: None
    q.storage = lambda k: {}
    q.height = lambda: 100
    q.key_of = lambda w: None
    q.before = lambda st: None
    calls = []
    q.after = lambda st, v: calls.append(st) or (_ for _ in ()).throw(RuntimeError('postcondition: reverted'))
    q.record = lambda st, who, outcome, **kw: q.out.append((outcome, who))
    saved = dict(m.PRED)
    m.PRED['never'] = lambda v, h, ctx, key: (False, 'no')
    try:
        q.run([{'scenario': 's', 'key': 'attest', 'entry': 'Claim', 'version': 'v.bas#x', 'who': 'm1', 'pre': 'never'}], True)
    finally:
        m.PRED.clear(); m.PRED.update(saved)
    p5 = q.out == [('skipped', 'm1')] and not calls
    out.append(('P5', p5, q.out))
    acc = {'scenario': 'beacon-owner', 'key': 'beacon', 'entry': 'Accept', 'who': 'm2', 'pre': 'pending_is', 'then': 'transfer_back',
           'order': 42, 'version': 'gt_beacon.bas#a2885bb32555'}
    ex = m.steps_of({'steps': [acc]})
    try:
        m.expand_then([dict(acc, then='other')])
        bad = False
    except ValueError:
        bad = True
    p6 = ([(x['entry'], x['who'], (x.get('args') or {}).get('a'), x['pre']) for x in ex]
          == [('Accept', 'm2', None, 'pending_is'), ('Transfer', 'm2', 'address(m1)', 'owner_is'), ('Accept', 'm1', None, 'pending_is')]
          and bad and all(x['version'] == acc['version'] and x['key'] == 'beacon' for x in ex))
    out.append(('P6', p6, [(x['entry'], x['who']) for x in ex]))
    p7 = (m.mat_of({'mat': 'AA' * 32}, 'bb' * 32) == 'aa' * 32 and m.mat_of({}, 'bb' * 32) == 'bb' * 32
          and m.mat_of({'mat': 'zz'}, 'bb' * 32) == 'bb' * 32)
    w = object.__new__(m.Runner)
    w.ctx, w.scids = {}, {'attest': 'bb' * 32}
    w.storage = lambda k: {'mat': 'aa' * 32} if k == 'prize' else {}
    w.who_list = lambda st: ['m1']
    seen = []
    w.cyc = types.SimpleNamespace(balance=lambda who, asset: seen.append(asset) or 500)
    w.before({'entry': 'StakeMAT', 'key': 'prize'})
    p7 = p7 and w.ctx['mat'] == 'aa' * 32 and seen == ['aa' * 32]
    out.append(('P7', p7, (w.ctx, seen)))
    kk = b'\x01' * 33
    ks = m._k(kk)
    p8 = (m.PRED['mat_staked']({'ms' + ks: 100, 'ml' + ks: 8, 'rd': 8}, 0, {}, kk)[0] is False
          and m.PRED['mat_staked']({'ms' + ks: 100, 'ml' + ks: 8, 'rd': 9}, 0, {}, kk)[0] is True
          and m.PRED['mat_staked']({'ms' + ks: 100}, 0, {}, kk)[0] is True)
    out.append(('P8', p8, None))
    return out


MUTANTS = [
    ("        if isinstance(got, str) and got.encode('utf-8', 'surrogateescape') == code.encode('utf-8', 'surrogateescape'):\n            return sc\n",
     "        return sc\n", 'pick_scid ignores the code'),
    ("        if isinstance(got, str) and got.encode('utf-8', 'surrogateescape') == code.encode('utf-8', 'surrogateescape'):\n            return sc\n",
     "        if isinstance(got, str) and got.strip() == code.strip():\n            return sc\n", 'pick_scid strips before comparing'),
    ("            self.cyc.run.state['scids'][k] = self.scids[k]\n", "            pass\n", "select leaves the Cycle's SCID alone"),
    ("                self.cyc.gas_cache = {c: e for c, e in self.cyc.gas_cache.items() if not (isinstance(c, tuple) and c[0] == k)}\n",
     "                pass\n", 'select keeps a stale gas estimate'),
    ("                if not sent:                 # R34e: nothing was sent, so there is no effect to check (a skip, not a revert)\n                    continue\n",
     "", 'the postcondition runs when nothing was sent'),
    ("        if t is None:\n            continue\n        if t != 'transfer_back':", "        if True:\n            continue\n        if t != 'transfer_back':",
     'transfer_back is ignored'),
    ("            self.ctx['mat'] = mat_of(self.storage(step['key']), self.scids.get('attest'))",
     "            self.ctx['mat'] = self.scids.get('attest')", 'the MAT is the selected attest'),
    ("    return m.lower() if isinstance(m, str) and len(m) == 64", "    return fallback if isinstance(m, str) and len(m) == 64", 'mat_of ignores the stored mat'),
    ("    if s > 0 and ml is not None and 'rd' in v and U(v, 'rd') <= int(ml):", "    if False:", 'mat_staked ignores rd <= ml'),
]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200] if d else ''}")
    src = SRC.read_text()
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(load(src.replace(a, b))))
        except Exception as e:                 # a crash is INVALID, not CAUGHT
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34e call plan SCID KATs: {sum(ok for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
