#!/usr/bin/env python3
"""test_gt_sizing_r34h.py — KAT: sizing R5 refuses a plan that breaks the R33 residuals A05 (rbond >= prize) or A06
(maxn x fee >= prize) (r34h GT-B21: sizing.py charged the entry fee only), and sizing reads the r34/ live generations
of the versioned census (r34h GT-B58: dvm TestR34GasCensusVersioned now measures r34/*.bas, keys
'r34/<file>#<sha12>:<entry>').

  SZ1 prize_bound_refusals: the mainnet params (rbond 10,000, maxn 32, fee 1,000) at prize 10,000 -> []; prize 10,001
      -> A05 only; maxn 9 -> A06 only (9,000 < 10,000); prize 40,000 -> A05 and A06
  SZ2 a missing input (rbond / maxn / fee absent, prize 0 or None) is a refusal, never a pass
  SZ3 decide: the prize defaults to the params' derived prize_cap_atomic; an explicit prize overrides; refusals land
      in d['refusals'] and the reasons
  SZ4 main: a refused plan exits 4 and writes nothing; the same tree with a held plan exits 0 (temporary ROOT)
  SZ5 census_for with LIVE_FILES reads the r34/ keys of the current generation; a stale generation is a problem;
      load_gas(files=LIVE_FILES) without a versioned census is a problem (the R33 census has no r34/ key)
  SZ6 (R34 GT-B13, the B13 close check) viability_n charges every wallet R x the gt_prize entry fee (burned) and, for
      gt_prize v3.2, prices the prize at prize_paid = MIN(S, MIN(rbond, maxn x fee) - 1): the mainnet cycle
      20261121T010441's plan (S 4,000, rbond 1,000, 5 rounds, fee_call 439) gives each participant -10,752 (was +3,333
      with no fee and no cap) and fails b_participants_gain; v3 (pver 30) pays S uncapped
Planted defects (R34): the entry fee is not charged; the v3.2 cap is ignored.
Planted defects: A05 not checked; A06 not checked; main ignores the refusals; decide drops the refusals; load_gas
ignores the files asked for.
  python3 -I harness/kat/test_gt_sizing_r34h.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import contextlib, hashlib, importlib.util, io, json, shutil, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/gametheory/sizing.py'


def load(src=None):
    sys.path.insert(0, str(SRC.parent))
    spec = importlib.util.spec_from_file_location('sizing_r34h_kat', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


Z = {'rbond': 10000, 'maxn': 32, 'fee': 1000}


def has(refs, *codes):
    return sorted(c for c in ('A05', 'A06') if any(f'R5 {c}' in r for r in refs)) == sorted(codes)


def fake_root(td, m, files, sha_override=None):
    """a temporary ROOT: the given contract files copied, a versioned census keyed by their sha12 now, the params."""
    r = Path(td)
    vers, gas = {}, {}
    for f in files:
        dst = r / 'gametheory/contracts' / f
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / 'gametheory/contracts' / f, dst)
        h = (sha_override or {}).get(f) or hashlib.sha256(dst.read_bytes()).hexdigest()[:12]
        vers[f] = h
        gas[f'{f}#{h}:Initialize'] = [1000, 9000, 1]
        gas[f'{f}#{h}:Enter'] = [5000, 300, 1]
    (r / 'harness/runtime').mkdir(parents=True, exist_ok=True)
    (r / m.CENSUS_V3).write_text(json.dumps({'versions': vers, 'gas': gas}))
    (r / 'playbooks').mkdir(parents=True, exist_ok=True)
    shutil.copy(ROOT / 'playbooks/params_r32.json', r / 'playbooks/params_r32.json')
    return r


def kats(m):
    out = []
    f = m.prize_bound_refusals
    out.append(('SZ1', f(Z, 10000) == [] and has(f(Z, 10001), 'A05') and has(f(dict(Z, maxn=9), 10000), 'A06')
                and has(f(Z, 40000), 'A05', 'A06'), (f(Z, 10001), f(dict(Z, maxn=9), 10000))))
    out.append(('SZ2', all(f(z, p) for z, p in ((dict(Z, rbond=None), 5000), ({'rbond': 10000}, 5000), (Z, 0), (Z, None))), None))
    par = json.loads((ROOT / 'playbooks/params_r32.json').read_text())['params']['mainnet']
    gas = {'gt_attest.bas:Initialize': [1000, 9000], 'gt_prize.bas:Enter': [5000, 276]}
    d0 = m.decide(par, gas, None, None, 'x')
    d1 = m.decide(par, gas, None, None, 'x', prize=40000)
    cap = (par.get('derived') or {}).get('prize_cap_atomic')
    out.append(('SZ3', d0['prize_atomic'] == cap and d0['refusals'] == [] and has(d1['refusals'], 'A05', 'A06')
                and any('R5 A05' in r for r in d1['reasons']), (cap, d0['refusals'], d1['refusals'])))
    rc = {}
    with tempfile.TemporaryDirectory() as td:
        r = fake_root(td, m, m.CYCLE_FILES)
        old, oldc = m.ROOT, m._earn_counter
        m.ROOT, m._earn_counter = r, (lambda: 'kat-counter')     # no earn log: the counter name only
        try:
            for k, prize in (('refused', '40000'), ('held', '10000')):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc[k] = m.main(['--earn', str(r / 'no-earn.jsonl'), '--prize', prize, '--write'])
                rc[k + '_out'] = buf.getvalue()
                rc[k + '_written'] = (r / 'harness/runtime/gt_sizing_last.json').exists()
                if rc[k + '_written'] and k == 'refused':
                    break
        finally:
            m.ROOT, m._earn_counter = old, oldc
    out.append(('SZ4', rc.get('refused') == 4 and not rc.get('refused_written') and '"refused"' in rc.get('refused_out', '')
                and rc.get('held') == 0 and rc.get('held_written'), {k: v for k, v in rc.items() if not k.endswith('_out')}))
    with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as td2, tempfile.TemporaryDirectory() as td3:
        r = fake_root(td, m, m.LIVE_FILES + m.CYCLE_FILES)     # both generations present: only the asked ones count
        doc = json.loads((r / m.CENSUS_V3).read_text())
        g, probs = m.census_for(doc, r, files=m.LIVE_FILES)
        g2, p2, probs2 = m.load_gas(r, files=m.LIVE_FILES)
        stale = fake_root(td2, m, m.LIVE_FILES + m.CYCLE_FILES, sha_override={'r34/gt_audit_v34.bas': '000000000000'})
        _, _, probs3 = m.load_gas(stale, files=m.LIVE_FILES)
        none = Path(td3)
        (none / 'harness/runtime').mkdir(parents=True)
        (none / 'harness/runtime/gt_gas_census.json').write_text('{"gt_attest.bas:Claim": [1, 2]}')
        _, _, probs4 = m.load_gas(none, files=m.LIVE_FILES)
    want = {f'{f}:{e}' for f in m.LIVE_FILES for e in ('Initialize', 'Enter')}
    out.append(('SZ5', set(g) == want and probs == [] and set(g2) == want and probs2 == [] and len(probs3) == 1
                and 'gt_audit_v34' in probs3[0] and probs4, (sorted(g)[:2], probs3, probs4)))
    pl = {'principal': 30000, 'rbond': 1000, 'sponsor': 4000, 'rounds': 5, 'boost': 100, 'bond': 615, 'k': 10, 'bounty': 0,
          'abond': 0, 'audits': 0, 'aver': 34, 'pver': 32}
    big = {f'm{i}': 10 ** 12 for i in range(1, 6)}
    v32 = m.viability_n(pl, 5, 439.0, 439.0, big, deployed=True)
    v30 = m.viability_n(dict(pl, pver=30), 5, 439.0, 439.0, big, deployed=True)
    out.append(('SZ6', v32['net_atomic']['m2'] == -10752.5 and v32['checks']['b_participants_gain'] is False
                and m.prize_paid(4000, 1000) == 999 and m.prize_paid(4000, 1000, pver=30) == 4000
                and m.prize_paid(11000, 11000, pver=32) == 10999
                and round(v30['net_atomic']['m2'] - v32['net_atomic']['m2'], 1) == round(5 * (4000 - 999) / 6, 1),
                (v32['net_atomic'], v30['net_atomic']['m2'])))
    return out


MUTANTS = [
    ("        fees[w] += R * pfee", "        fees[w] += 0", 'the prize entry fee is not charged'),
    ("    return min(S, min(rbond, pmaxn * pfee) - 1) if int(pver) >= PRIZE_VER_CAP else S", "    return S",
     'the v3.2 paid-prize cap is ignored'),
    ("    elif rb < prize:\n", "    elif rb < 0:\n", 'A05 not checked'),
    ("    elif mx * fee < prize:\n", "    elif mx * fee < 0:\n", 'A06 not checked'),
    ("    if d['refusals']:\n", "    if False:\n", 'main ignores the refusals'),
    ("    refusals = prize_bound_refusals(z, prize)\n", "    refusals = []\n", 'decide drops the refusals'),
    ("        g, probs = census_for(json.loads(v3.read_text()), root, files)\n",
     "        g, probs = census_for(json.loads(v3.read_text()), root)\n", 'load_gas ignores the files asked for'),
]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:220] if d is not None else ''}")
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
    print(f'r34h sizing KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
