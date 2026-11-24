#!/usr/bin/env python3
"""test_gt_sponsor_budget_r34.py — R34 GT-B69: the mainnet sponsor run spends only a DECLARED budget
(harness/runtime/gt_sponsor_budget_r34.json, filled by the main session from the user's declaration), and the read-only
mainnet dry run checks the plan against the live parameters (playbooks/gt_sponsor.py budget_problems, load_plan,
dryrun_checks, cmd_dryrun, cmd_run). Offline: forged budgets and forged live parameters; no node, no wallet.

  SB1 budget_problems: a template is reported as a template; a declaration by the user with every field passes; a
      declaration by anyone else, without the user's words, with a null field, a negative amount or a split above the
      budget is refused
  SB2 the committed budget file is a template or a valid declaration, and carries no full id, address or local path;
      the pipeline's S7 runs gt_sponsor.py --check-budget
  SB3 load_plan refuses a template (ValueError, not a crash) and plans a declared budget exactly like the same plan
      without the declaration (same R8 tiers)
  SB4 dryrun_checks on forged live parameters: all pass; each planted mismatch fails its own check (epochlen, K, the
      block reward, the prize's mat, the beacon owner, the sponsor balance, a height below the pruned height, an escrow
      epoch beyond K)
  SB5 cmd_run on mainnet: a template budget is refused (exit 3) before any wallet or chain step; a declared budget
      without a passing pre-flight of the SAME text is refused (exit 3)
  SB6 cmd_dryrun (live reads stubbed) writes its record with 12-hex prefixes only and exits 0 when every check passes,
      3 when one fails
Planted defects (each must be caught by an assertion; a mutant that crashes the KAT itself is INVALID, not caught).

  python3 -I harness/kat/test_gt_sponsor_budget_r34.py      exit 0 all pass · 1 a KAT failed or a planted defect survived
"""
import argparse, contextlib, importlib.util, io, json, re, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'playbooks/gt_sponsor.py'
PLAN = json.loads((ROOT / 'playbooks/sponsor_plan_r34.json').read_text())


def load(text=None):
    sys.path[:0] = [str(ROOT / 'playbooks'), str(ROOT / 'harness/gametheory')]
    spec = importlib.util.spec_from_file_location(f'gs34_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    exec(compile(text if text is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def declared(**over):
    b = {k: v for k, v in PLAN.items() if k != '_doc'}
    b.update({'status': 'declared', 'declared': {'by': 'user', 'at': '2026-11-20T08:00:00-08:00', 'words': 'KAT fixture'}})
    b.update(over)
    return b


def template():
    return json.loads((ROOT / 'harness/runtime/gt_sponsor_budget_r34.json').read_text()) if (ROOT / 'harness/runtime/gt_sponsor_budget_r34.json').exists() else {}


def sb1(m):
    t = m.budget_problems({'status': 'template'})
    ok = m.budget_problems(declared())
    bad = [m.budget_problems(declared(declared={'by': 'coordinator', 'at': 'x', 'words': 'y'})),
           m.budget_problems(declared(declared={'by': 'user', 'at': 'x', 'words': ''})),
           m.budget_problems(declared(budget_atomic=None)),
           m.budget_problems(declared(sponsor={'tip_T': -1, 'tip_blocks': 10, 'pool_epochs': 2})),
           m.budget_problems(declared(budget_atomic=100000))]                      # split 141,000 > 100,000
    r = len(t) == 1 and t[0].startswith('a template') and ok == [] and all(bad)
    return r, f'template {t[:1]}, declared {ok}, refused {[bool(b) for b in bad]}'


def sb2(m):
    p = ROOT / 'harness/runtime/gt_sponsor_budget_r34.json'
    if not p.exists():
        return False, 'no committed budget file'
    b = json.loads(p.read_text())
    bad = m.budget_problems(b)
    usable = (bad and bad[0].startswith('a template') and len(bad) == 1) or not bad
    txt = p.read_text()
    clean = not re.search(r'(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])|\bdero1[0-9a-z]{50,}|/Users/', txt)
    wired = "[sys.executable, 'playbooks/gt_sponsor.py', '--check-budget']" in (ROOT / 'harness/pipeline/fix_build_verify.py').read_text()
    return bool(usable and clean and wired), f'status {b.get("status")}, problems {bad[:1]}, clean {clean}, S7 step {wired}'


def sb3(m):
    with tempfile.TemporaryDirectory() as d:
        tp, dp, pp = Path(d) / 't.json', Path(d) / 'd.json', Path(d) / 'p.json'
        tp.write_text(json.dumps(dict(template() or {'status': 'template'}, status='template')))
        dp.write_text(json.dumps(declared()))
        pp.write_text(json.dumps({k: v for k, v in PLAN.items() if k != '_doc'}))
        try:
            m.load_plan(tp)
            refused = False
        except ValueError:
            refused = True
        except Exception as e:                                  # noqa: BLE001 — a crash is not a refusal
            refused = f'{type(e).__name__}'
        _, _, r8d = m.load_plan(dp)
        _, _, r8p = m.load_plan(pp)
    same = r8d.get('tiers') == r8p.get('tiers') and r8d.get('ok') and r8p.get('ok')
    return refused is True and bool(same), f'template refused {refused}, declared == plan {same}'


def live(**over):
    owner = '02' + 'ab' * 32
    v = {'height': 7929577, 'R': 30750, 'pool': {'epochlen': '400', 'K': '8', 'beta': '20'}, 'prize': {'mat': 'cd' * 32},
         'attest_scid': 'cd' * 32, 'beacon': {'owner': owner}, 'owner_key': owner, 'wallet_balance': 650000, 'balance_height': 7928401}
    v.update(over)
    return v


def sb4(m):
    plan = declared()
    r8 = {'ok': True}
    c0, esc = m.dryrun_checks(plan, r8, live())
    planted = {'pool_epochlen_ok': live(pool={'epochlen': '300', 'K': '8'}), 'pool_K_ok': live(pool={'epochlen': '400', 'K': '4'}),
               'block_reward_matches': live(R=15375), 'mat_is_attest': live(prize={'mat': 'ef' * 32}),
               'beacon_owner_is_sponsor': live(beacon={'owner': '02' + 'ee' * 32}), 'sponsor_funds_ok': live(wallet_balance=199999),
               'height_ok': live(height=7498539)}
    miss = [k for k, lv in planted.items() if m.dryrun_checks(plan, r8, lv)[0].get(k) is not False]
    far = m.dryrun_checks(declared(sponsor={'tip_T': 3000, 'tip_blocks': 10, 'pool_epochs': 12}), r8, live())[0]['escrow_fits_live_K']
    k4 = m.dryrun_checks(declared(sponsor={'tip_T': 3000, 'tip_blocks': 10, 'pool_epochs': 6}), r8,
                         live(pool={'epochlen': '400', 'K': '4'}))[0]['escrow_fits_live_K']    # fits K 8, not the live K 4
    ok = all(c0.values()) and esc and esc['cur_epoch'] == 7929577 // 400 and not miss and far is False and k4 is False
    return ok, f'clean {all(c0.values())}, planted not caught {miss}, beyond K {far}'


def sb5(m):
    with tempfile.TemporaryDirectory() as d:
        tp, dp = Path(d) / 't.json', Path(d) / 'd.json'
        tp.write_text(json.dumps({'status': 'template', 'declared': {}}))
        dp.write_text(json.dumps(declared()))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            try:
                a = m.main(['run', '--network', 'mainnet', '--budget', str(tp), '--wallets', 'm1,m2', '--mainnet-confirm'])
            except Exception as e:                              # noqa: BLE001 — a crash is not a refusal
                a = f'crash {type(e).__name__}'
            b = m.main(['run', '--network', 'mainnet', '--budget', str(dp), '--wallets', 'm1,m2', '--mainnet-confirm',
                        '--preflight', str(Path(d) / 'none.json')])
        txt = out.getvalue()
    ok = a == 3 and b == 3 and 'template' in txt and 'no passing sim pre-flight' in txt
    return ok, f'template {a}, no preflight {b}'


def sb6(m):
    with tempfile.TemporaryDirectory() as d:
        dp, out = Path(d) / 'd.json', Path(d) / 'dry.json'
        dp.write_text(json.dumps(declared()))
        m.live_params = lambda a, home: dict(live(), scids12={'pool': 'ab' * 6})
        with contextlib.redirect_stdout(io.StringIO()):
            rc = m.main(['dryrun', '--network', 'mainnet', '--budget', str(dp), '--out', str(out)])
            rec = json.loads(out.read_text())
            m.live_params = lambda a, home: dict(live(prize={'mat': 'ef' * 32}), scids12={'pool': 'ab' * 6})
            rc2 = m.main(['dryrun', '--network', 'mainnet', '--budget', str(dp), '--out', str(out)])
        clean = not re.search(r'(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])', out.read_text())
    ok = rc == 0 and rec['ok'] is True and rc2 == 3 and clean and rec['calls'] == 14
    return ok, f'rc {rc} / {rc2}, ok {rec.get("ok")}, clean {clean}, calls {rec.get("calls")}'


KATS = [('SB1', sb1), ('SB2', sb2), ('SB3', sb3), ('SB4', sb4), ('SB5', sb5), ('SB6', sb6)]


def run(text=None):
    res = []
    for n, f in KATS:
        m = load(text)
        with contextlib.redirect_stdout(io.StringIO()):
            ok, d = f(m)
        res.append((n, bool(ok), str(d)))
    return res


MUTANTS = [
    ("    if d.get('by') != 'user' or not d.get('at') or not d.get('words'):", "    if not d.get('at'):", 'a budget not declared by the user passes'),
    ("    if b.get('status') == 'template':\n        return [", "    if False:\n        return [", 'a template is not named a template'),
    ("        bad.append('the split exceeds budget_atomic')", "        pass", 'a split above the budget passes'),
    ("         'mat_is_attest': mat_ok(live.get('prize'), live.get('attest_scid')),", "         'mat_is_attest': True,", 'the prize mat is not checked live'),
    ("         'beacon_owner_is_sponsor': bool(live.get('owner_key')) and", "         'beacon_owner_is_sponsor': True or", 'the beacon owner is not checked live'),
    ("    c['sponsor_funds_ok'] = live.get('wallet_balance') is not None and int(live['wallet_balance']) >= need",
     "    c['sponsor_funds_ok'] = True", 'the sponsor balance is not checked'),
    ("                              int(split.get('prize_fund') or 0), L or POOL_EPOCHLEN, K)   # the LIVE K (Fund line 25)",
     "                              int(split.get('prize_fund') or 0), L or POOL_EPOCHLEN, POOL_K)", 'the escrow is sized to the constant K, not the live one'),
    ("    if 'status' in plan:                                  # R34 GT-B69: a budget file must be a declaration to be planned\n        bad = budget_problems(plan)\n        if bad:",
     "    if False:\n        bad = budget_problems(plan)\n        if bad:", 'a template budget is planned'),
    ("         'block_reward_matches': int(live.get('R') or 0) == BLOCK_REWARD,", "         'block_reward_matches': True,", 'the live block reward is not compared'),
]


def main():
    res = run()
    for n, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {n} {d[:400]}")
    caught = 0
    src = SRC.read_text()
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}): {why}')
            continue
        try:
            r = run(src.replace(a, b))
            dead = not all(ok for _, ok, _ in r)
            tag = 'caught  ' if dead else 'SURVIVED'
        except Exception as e:                                   # noqa: BLE001 — a crash proves nothing
            dead, tag = False, f'INVALID ({type(e).__name__})'
        caught += dead
        print(f'  {tag} {why}')
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34 gt-sponsor-budget KATs: {sum(ok for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
