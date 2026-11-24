#!/usr/bin/env python3
"""test_gt_call_plan_deployed_r34.py — KAT for harness/gametheory/call_plan.build after a new generation's mainnet
install (R34 install step 1, 2026-11-21: once gt_attest v4 and gt_audit v3.4 were deployed, build() planned their
never-called entrypoints from the v3 SPECS of the same key, so ClaimChallenger, ClaimChallengerFor (attest v4) and
Accept (audit v3.4) had no spec and the plan check failed).

  C1 a DEPLOYED r34/gt_attest_v4.bas version: every never-called entrypoint is planned from NEW_SCENARIOS (scenario
     attest4-*) or excluded with a reason; ClaimChallenger and ClaimChallengerFor are steps; no step of it carries a
     v3 scenario name (attest-juror); check() reports no 'neither planned nor excluded'
  C2 the same for a deployed r34/gt_audit_v34.bas: Accept is a step of audit34-owner
Planted defect: the deployed branch ignores NEW_SCENARIOS (must be caught by an assertion; a crash is INVALID).

  python3 -I harness/kat/test_gt_call_plan_deployed_r34.py      exit 0 all pass · 1 a KAT failed or the defect survived
"""
import importlib.util, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/gametheory/call_plan.py'


def load(src_text=None):
    spec = importlib.util.spec_from_file_location('call_plan_kat', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src_text if src_text is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


ATT = 'r34/gt_attest_v4.bas#4de695a0a061'
AUD = 'r34/gt_audit_v34.bas#69dede347140'
VERS = {
    ATT: {'key': 'attest', 'deployed_mainnet': True, 'called_mainnet': ['Claim', 'Finalize', 'Freeze', 'SetMinFrom', 'SetParams'],
          'never_called_mainnet': ['Challenge', 'ClaimChallenger', 'ClaimChallengerFor', 'ClaimJuror', 'ClaimJurorFor',
                                   'CommitVote', 'ReClaim', 'RevealVote', 'Stake', 'SweepAsset', 'Unstake', 'WithdrawTreasury']},
    AUD: {'key': 'audit', 'deployed_mainnet': True, 'called_mainnet': ['Enter', 'Freeze', 'Post', 'Reclaim', 'Reveal', 'RevealSponsor',
                                                                     'SetFees', 'SetParams', 'Settle', 'Withdraw'],
          'never_called_mainnet': ['Accept', 'Anchor', 'SetMcount', 'SetWork', 'SweepAsset', 'Transfer', 'Work', 'WorkParent']},
}


def kats(m):
    out = []
    plan = m.build(VERS, census={})
    steps = plan['steps']
    att = [s for s in steps if s['version'] == ATT]
    covered = {(s['version'], s['entry']) for s in steps} | {(x['version'], x['entry']) for x in plan['exclusions']
                                                           if not x.get('unplanned')}
    gaps = [(v, e) for v, d in VERS.items() for e in d['never_called_mainnet'] if (v, e) not in covered]
    c1 = (any(s['entry'] == 'ClaimChallenger' for s in att) and any(s['entry'] == 'ClaimChallengerFor' for s in att)
          and all(not s['scenario'].startswith('attest-juror') for s in att) and not [g for g in gaps if g[0] == ATT])
    out.append(('C1', c1, ([s['scenario'] for s in att][:6], gaps)))
    c2 = any(s['version'] == AUD and s['entry'] == 'Accept' and s['scenario'] == 'audit34-owner' for s in steps) and not gaps
    out.append(('C2', c2, gaps))
    return out


MUTANTS = [("        if not v.get('deployed_mainnet') or rel in NEW_SCENARIOS:", "        if not v.get('deployed_mainnet'):",
            'a deployed new generation planned from the v3 SPECS')]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:300]}")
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
    print(f'r34 call plan (deployed) KATs: {sum(ok for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
