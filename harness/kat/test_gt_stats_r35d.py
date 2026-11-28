#!/usr/bin/env python3
"""test_gt_stats_r35d.py — KAT: R35 GT-B147 (R35-GT22): the four statistics fixes of this round.
  (1) the W13 phase sample: harness/gametheory/w13_earn.phases takes block_s from econsim.BLOCK_S, phase_sample carries
      the sample size, and headline() makes the measured-split test the verdict (the fixed model is 'not decidable'
      below PHASE_MIN_N blocks without a measured split, and stays under model_verdict)
  (2) W13_MEMBER_SHARE from measured data: econsim.member_share_measured over gt_w13_earn_mainnet.json, Clopper-Pearson
  (3) one block time: econsim.block_time_lint finds no second block-time source; time_to_coins uses BLOCK_S
  (4) efee 1875 vs 1876: econsim AUDIT_VER_LIVE 34 (live v3.4: floor(b / maxn) + efee) and sizing.r8_plan sizing the
      bounty floor with it
Offline: committed records, temp files, and given numbers only.

  S1 phases: block_s == econsim.BLOCK_S whatever the reward_live mean; t_normal = BLOCK_S - final; phase_sample n 60
  S2 headline: the committed W13 record -> 'measured split: consistent ...', model_verdict keeps the old one; without a
     split and n 60 -> 'not decidable'; without a split and n 5,000 -> the model verdict
  S3 member share: K 2,293 over round(164.684 h x 3600 / 18.568 x 9) = 287,363 slots -> 0.007979, CI [0.007657, 0.008312];
     W13_MEMBER_SHARE is that value; Clopper-Pearson matches closed forms (0 / 10, 10 / 10) and (5 / 10) = [0.1871, 0.8129]
  S4 block_time_lint: [] on the tree; a planted file reading block_interval_ms mean is listed
  S5 time_to_coins --difficulty 3,000,000 --hs 20,000 (offline): t_normal_s = round(BLOCK_S - final, 1)
  S6 efee: AUDIT_VER_LIVE 35 (R36: v3.5 live; 34 in R35) in econsim and sizing; m4_live 1,876 / 2,875; r8_plan at efee 1,000 sizes the v3.4 floor
Planted defects: block_s from the 59-block sample again; the measured split not the headline; the PHASE_MIN_N refusal
  dropped; the member share slots on the old block time; the fallback 0.0123 kept; AUDIT_VER_LIVE 33; r8_plan without the
  live version; time_to_coins on the sample mean.
  python3 -I harness/kat/test_gt_stats_r35d.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import contextlib, importlib.util, io, json, math, os, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
GT = ROOT / 'harness/gametheory'
TMP = Path(tempfile.mkdtemp(prefix='kat_stats_'))
SRC = {'econsim': GT / 'econsim.py', 'w13_earn': GT / 'w13_earn.py', 'sizing': GT / 'sizing.py', 'time_to_coins': GT / 'time_to_coins.py'}
for sub in ('playbooks', 'harness/gametheory', 'harness/kit'):
    if str(ROOT / sub) not in sys.path:
        sys.path.insert(0, str(ROOT / sub))


def _mod(name, text):
    spec = importlib.util.spec_from_file_location(f'{name}_{uuid.uuid4().hex[:6]}', SRC[name])
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC[name])
    sys.modules[name] = m
    exec(compile(text, str(SRC[name]), 'exec'), m.__dict__)
    return m


def load(mut=None):
    out = {}
    for n in ('econsim', 'w13_earn', 'sizing', 'time_to_coins'):
        out[n] = _mod(n, mut[1] if mut and mut[0] == n else SRC[n].read_text())
    return out


def kats(M):
    e, w, z, ttc = M['econsim'], M['w13_earn'], M['sizing'], M['time_to_coins']
    out = []
    live = json.loads((ROOT / 'harness/runtime/gt_reward_live.json').read_text())
    odd = json.loads(json.dumps(live))
    odd['aggregate']['block_interval_ms']['mean'] = 9000.0
    bs, tn, tf = w.phases(live)
    bs2, _, _ = w.phases(odd)
    smp = w.phase_sample(live)
    out.append(('S1', bs == e.BLOCK_S == bs2 and abs(tn - (e.BLOCK_S - tf)) < 1e-9 and smp['n'] == 60, (bs, bs2, tn, smp['n'])))
    rec = json.loads((ROOT / 'harness/runtime/gt_w13_earn_mainnet.json').read_text())
    h1 = w.headline(dict(rec), 60)
    nos = {k: v for k, v in rec.items() if k != 'measured_split'}
    h2 = w.headline(dict(nos), 60)
    h3 = w.headline(dict(nos), 5000)
    got2 = (h1['verdict'].startswith('measured split: consistent'), h1['model_verdict'] == rec['verdict'], h1['headline'],
            h2['verdict'].startswith('not decidable'), h2['headline'], h3['verdict'] == rec['verdict'], h3['headline'])
    out.append(('S2', got2 == (True, True, 'measured_split', True, 'none', True, 'model'), got2))
    ms = e.member_share_measured(rec)
    slots = int(round(rec['mining_hours'] * 3600 / e.BLOCK_S * 9))
    cp0, cp10, cp5 = e.clopper_pearson(0, 10), e.clopper_pearson(10, 10), e.clopper_pearson(5, 10)
    got3 = (ms['slots'] == slots == 287363, ms['share'], ms['ci95'], e.W13_MEMBER_SHARE == ms['share'],
            abs(cp0[1] - (1 - 0.025 ** 0.1)) < 1e-9 and abs(cp10[0] - 0.025 ** 0.1) < 1e-9, [round(x, 4) for x in cp5])
    out.append(('S3', got3 == (True, 0.007979, [0.007657, 0.008312], True, True, [0.1871, 0.8129]), got3))
    pl = TMP / uuid.uuid4().hex[:6]
    (pl / 'harness/gametheory').mkdir(parents=True)
    (pl / 'harness/gametheory/planted.py').write_text("x = 1\nbs = agg.get('block_interval_ms', {}).get('mean') or 18000.0\n")
    got4 = (e.block_time_lint(), e.block_time_lint(pl))
    out.append(('S4', got4 == ([], [('planted.py', 2)]), got4))
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = ttc.main(['--difficulty', '3000000', '--height', '7950000', '--hs', '20000'])
    try:
        tt = json.loads(buf.getvalue())
    except ValueError:
        tt = {}
    fin = (live['aggregate']['final_phase_ms_mean']) / 1000.0
    out.append(('S5', rc == 0 and tt.get('t_normal_s') == round(e.BLOCK_S - fin, 1), (rc, tt.get('t_normal_s'))))
    fpi = round(e.R34_AUDIT['fees'] / e.R34_AUDIT['calls'] * e.R34_AUDIT['calls_per_auditor'])
    fl = e.m4_fake_identity_sizing(e.R34_AUDIT['bounty'], e.R34_AUDIT['maxn'], e.R34_AUDIT['efee'], e.R34_AUDIT['bond'], fpi, e.AUDIT_VER_LIVE)
    fk = e.m4_fake_identity_sizing(e.R34_AUDIT['bounty'], e.R34_AUDIT['maxn'], 1000, e.R34_AUDIT['bond'], fpi, e.AUDIT_VER_LIVE)
    split = {'tips': 30000, 'pool_fund': 100000, 'prize_fund': 11000}
    p34 = z.r8_plan(400000, 40, 600, split, audit_rounds=1, auditors=4, efee=1000)
    floor34, floor33 = z.audit_bounty_floor(4, 600, efee=1000, ver=34), z.audit_bounty_floor(4, 600, efee=1000, ver=33)
    tiers = p34.get('tiers') or {}
    b3 = tiers.get('3_audit_bounties')
    b3 = b3.get('atomic', b3.get('amount')) if isinstance(b3, dict) else b3
    got6 = (e.AUDIT_VER_LIVE, z.AUDIT_VER_LIVE, fl['efee_r'], fk['efee_r'], floor34 != floor33, b3 == floor34)
    out.append(('S6', got6 == (35, 35, 1876, 2875, True, True), (got6, floor33, floor34, b3)))   # R36: v3.5 live
    return out


MUTANTS = [
    ('w13_earn', '    bs = float(block_s or econsim.BLOCK_S)\n',
     "    bs = float(block_s or (agg.get('block_interval_ms', {}).get('mean') or 18000.0) / 1000.0)\n", 'block_s from the 59-block sample again'),
    ('w13_earn', "    if ms.get('p_two_sided') is not None:\n", "    if False:\n", 'the measured split is not the headline'),
    ('w13_earn', "    elif int(n_phase) < PHASE_MIN_N and res.get('model_verdict'):\n", "    elif False:\n", 'the PHASE_MIN_N refusal dropped'),
    ('econsim', '    bs = float(block_s or BLOCK_S)\n    slots = ', '    bs = float(block_s or 17.874)\n    slots = ', 'member-share slots on the 59-block time'),
    ('econsim', "W13_MEMBER_SHARE = _MS['share'] if _MS else MEMBER_SHARE_FALLBACK", "W13_MEMBER_SHARE = MEMBER_SHARE_FALLBACK",
     'the 0.0123 fallback kept'),
    ('econsim', '\nAUDIT_VER_LIVE = 35   # R36', '\nAUDIT_VER_LIVE = 33   # R36', 'econsim AUDIT_VER_LIVE 33'),
    ('sizing', '    floor = audit_bounty_floor(auditors, fee_call, maxn, efee, aver)', '    floor = audit_bounty_floor(auditors, fee_call, maxn, efee)',
     'r8_plan without the live audit version'),
    ('time_to_coins', '    block_ms = econsim.BLOCK_S * 1000.0', "    block_ms = live.get('block_interval_ms', {}).get('mean') or 18000.0",
     'time_to_coins on the sample mean'),
]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:220]}")
    caught = 0
    for name, a, b, why in MUTANTS:
        src = SRC[name].read_text()
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(load((name, src.replace(a, b)))))
        except Exception as ex:
            dead = True
            print(f'  (raised {type(ex).__name__}: {str(ex)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r35d statistics KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
