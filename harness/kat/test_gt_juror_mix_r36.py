#!/usr/bin/env python3
"""test_gt_juror_mix_r36.py — KAT: the R36 GT-B158 juror-mix measurement on gt_attest v4 (dvm/r36_juror_mix_test.go)
and its comparison with the econsim M1 model (harness/gametheory/juror_mix.py) are falsifiable.

  JM1  the DVM test passes on the repo's gt_attest v4 and writes 8 mixes x 2 disputes
  JM2  juror_mix.analyse agrees on every check (J1 payoffs, J2 majority, J3 juror replicator, J4 miner replicator)
  JM3  the measured q is 1 for every honest-revealed-majority mix and 0 otherwise (h5-l5: undecided, never correct)
Planted defects:
  contract (.bas, installed through GT_ATTEST_V4_SRC; the Go test must FAIL):
    a tie decided for the claimant (235 yes >= no), the coherent pot doubled (322 slash / 50), a lazy juror not
    slashed (jclaim 120 GOTO 250)
  comparator (juror_mix.py, in memory; analyse must FAIL on the true measurement):
    a tie counted correct, the slashed-net comparison dropped, the juror replicator's sign flipped
  python3 -I harness/kat/test_gt_juror_mix_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, json, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/gametheory/juror_mix.py'
BAS = ROOT / 'gametheory/contracts/r34/gt_attest_v4.bas'
TMP = Path(tempfile.mkdtemp(prefix='kat_jm_'))


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'kjm_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    sys.path.insert(0, str(SRC.parent))
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


BAS_MUTANTS = [
    ('235 IF yes > no THEN GOTO 300', '235 IF yes >= no THEN GOTO 300', 'contract: a tie is decided for the claimant'),
    ('322 STORE(p + "pot", (LOAD(p + "cw") - yes) * LOAD("slash") / 100)',
     '322 STORE(p + "pot", (LOAD(p + "cw") - yes) * LOAD("slash") / 50)', 'contract: the coherent pot is doubled'),
    ('120 IF EXISTS(p + "r" + who) == 0 THEN GOTO 300', '120 IF EXISTS(p + "r" + who) == 0 THEN GOTO 250',
     'contract: a lazy juror is not slashed'),
]
MUTANTS = [
    ("    return row['honest'] > row['liars']\n", "    return row['honest'] >= row['liars']\n", 'comparator: a tie counted correct'),
    ("                    for x in (d.get('incoherent_net') or []) + (d.get('lazy_net') or []) if x != mod['incoherent']]\n",
     "                    for x in (d.get('incoherent_net') or []) + (d.get('lazy_net') or []) if False]\n",
     'comparator: the slashed nets are not compared'),
    ("        sign = (eh > ec) - (eh < ec)\n", "        sign = (eh < ec) - (eh > ec)\n", 'comparator: the juror replicator sign flipped'),
]


def kats(m, meas):
    res = []
    res.append(('JM1 8 mixes x 2 disputes', len(meas['mixes']) == 8 and all(len(r['disputes']) == 2 for r in meas['mixes']), len(meas['mixes'])))
    a = m.analyse(meas)
    res.append(('JM2 DVM agrees with econsim', a['ok'], [c for c in a['checks'] if not c['ok']]))
    q = {r['name']: r['q_correct'] for r in meas['mixes']}
    want = {r['name']: 1.0 if r['honest'] > r['liars'] else 0.0 for r in meas['mixes']}
    res.append(('JM3 q per mix', q == want, q))
    # JM4: a forged measurement must fail the comparison (a slashed net, a coherent net, a tie marked correct)
    import copy
    forged = []
    f1 = copy.deepcopy(meas); f1['mixes'][1]['disputes'][0]['incoherent_net'][0] += 1; forged.append(('slashed net', f1))
    f2 = copy.deepcopy(meas); f2['mixes'][1]['disputes'][0]['coherent_net'][0] += 1; forged.append(('coherent net', f2))
    f3 = copy.deepcopy(meas); f3['mixes'][3]['disputes'][0]['correct'] = True; forged.append(('tie correct', f3))
    f4 = copy.deepcopy(meas); f4['mixes'][4]['disputes'][0]['coherent_net'] = [x + 9000 for x in f4['mixes'][4]['disputes'][0]['coherent_net']]
    forged.append(('colluders paid less than honest', f4))
    survived = [n for n, f in forged if m.analyse(f)['ok']]
    res.append(('JM4 forged measurements refused', not survived, survived))
    return res


def main():
    m = load()
    out = TMP / 'jm.json'
    rc, tail = m.run_go(out)
    if rc != 0 or not out.exists():
        print('FAIL JM0 the DVM test does not pass on the repo source\n' + tail)
        return 1
    meas = json.loads(out.read_text())
    res = kats(m, meas)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200]}")
    caught = 0
    bas = BAS.read_text()
    for a, b, why in BAS_MUTANTS:
        if bas.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({bas.count(a)}x): {why}')
            continue
        f = TMP / f'mut_{uuid.uuid4().hex[:6]}.bas'
        f.write_text(bas.replace(a, b))
        rc2, tail2 = m.run_go(TMP / 'mut.json', {'GT_ATTEST_V4_SRC': str(f)})
        dead = rc2 != 0 and 'FAIL' in tail2 and 'build failed' not in tail2
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    src = SRC.read_text()
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(load(src.replace(a, b)), meas))
        except Exception as e:                                       # noqa: BLE001 — a crash is a caught mutant
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    n = len(BAS_MUTANTS) + len(MUTANTS)
    good = all(ok for _, ok, _ in res) and caught == n
    print(f'r36 juror-mix KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{n}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
