#!/usr/bin/env python3
"""test_gt_cycle_audit_1b_r34.py — KATs for playbooks/gt_cycle.py audit_params_stored and audit_orphans (R34 install
step 1b, 2026-11-21: a plan abond 1200 against a frozen gt_audit v3.4 with stored bond 600 made every Enter revert in
preflight; the Posted round a0 kept its 15,000 bounty with no entrant).

  B1 audit_params_stored: a frozen contract's bond / commitw / revealw replace the plan's (the difference is reported
     once); a contract that is not frozen keeps the plan's values; the input dict is not changed
  B2 audit_orphans: a posted round of ours with no entrant and fund > 0 is listed with settle height
     start + commitw + 2 revealw + 1; a round with an entrant, a round of another owner, a settled and reclaimed round
     and a settled round with sb 0 are not listed; a settled path-0 round with sb > 0 and sbx 0 is listed. R34e: a
     round of ours with entrants of which NONE revealed (nr 0, st 0) is listed; one with a reveal is not
  B4 audit_past_owners (R34e): a wallet with ow<key> in storage (a past owner: Enter:50 refuses it) is listed, others not
  B5 audit_round skips past owners before Enter and every Enter goes through enter_or_log, which logs a RuntimeError
     and returns None (one refused Enter aborted round a4 of r34e-mainnet-v4 after 3 Enters; the salts were lost)
  B3 fingerprint_upto (R34 step 1c): task 3 fingerprints every node at tip - settle - 1, other tasks at hi, never
     below 0; and audit_round reads the tip ONCE before the per-node loop (source: the loop calls
     node_fingerprint(node_rpc[n], fp_up), no self.height() inside it)
Planted defects (each must be caught by an assertion; a crash is INVALID, never a catch).

  python3 -I harness/kat/test_gt_cycle_audit_1b_r34.py      exit 0 all pass · 1 a KAT failed or a planted defect survived
"""
import contextlib, importlib.util, sys, types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'playbooks/gt_cycle.py'
NAMES = ('AUDIT_STORED', 'audit_params_stored', 'audit_orphans', 'audit_past_owners', 'fingerprint_upto')


def load(src_text=None):
    """only the three pure definitions, exec'd alone (gt_cycle imports wallets and RPC at module level)."""
    src = SRC.read_text() if src_text is None else src_text
    a = src.index('AUDIT_STORED = ')
    b = src.index('def audit_withdrawable(')
    m = types.ModuleType('gt_cycle_1b')
    sys.path.insert(0, str(ROOT / 'playbooks'))
    import gtlib
    m.gtlib = gtlib
    exec(compile(src[a:b], str(SRC), 'exec'), m.__dict__)
    m._SRC_FULL = src
    return m


OWN = '24' * 33
OTHER = '25' * 33


def kats(m):
    out = []
    plan = {'bond': 1200, 'commitw': 20, 'revealw': 20, 'maxn': 8}
    evs = []
    got = m.audit_params_stored(plan, {'frozen': 1, 'bond': 600, 'commitw': 20, 'revealw': 20},
                                lambda k, **kw: evs.append((k, kw)))
    keep = m.audit_params_stored(plan, {'frozen': 0, 'bond': 600, 'commitw': 30, 'revealw': 30})
    b1 = (got == {'bond': 600, 'commitw': 20, 'revealw': 20, 'maxn': 8} and keep == plan and plan['bond'] == 1200
          and evs == [('audit_params_stored', {'diff': {'bond': [1200, 600]}})])
    out.append(('B1', b1, (got, keep, evs)))
    v = {'na': 7, 'commitw': 20, 'revealw': 20,
         'a0_own': OWN, 'a0_n': 0, 'a0_st': 0, 'a0_fund': 15000, 'a0_start': 7933170,                        # orphan
         'a1_own': OWN, 'a1_n': 2, 'a1_nr': 1, 'a1_st': 0, 'a1_fund': 15000, 'a1_start': 7933300,           # a reveal
         'a6_own': OWN, 'a6_n': 3, 'a6_nr': 0, 'a6_st': 0, 'a6_fund': 15000, 'a6_start': 7935714,           # no reveal
         'a2_own': OTHER, 'a2_n': 0, 'a2_st': 0, 'a2_fund': 9000, 'a2_start': 7933310,                       # not ours
         'a3_own': OWN, 'a3_n': 0, 'a3_st': 1, 'a3_sb': 15000, 'a3_sbx': 1, 'a3_fund': 15000, 'a3_start': 1,  # done
         'a4_own': OWN, 'a4_n': 0, 'a4_st': 1, 'a4_sb': 15000, 'a4_sbx': 0, 'a4_fund': 15000, 'a4_start': 100,  # reclaim
         'a5_own': OWN, 'a5_n': 0, 'a5_st': 1, 'a5_sb': 0, 'a5_sbx': 0, 'a5_fund': 15000, 'a5_start': 200}   # nothing
    o = m.audit_orphans(v, OWN.upper())
    out.append(('B2', o == [(0, 7933170 + 20 + 40 + 1), (4, 100 + 61), (6, 7935714 + 61)], o))
    ka, kb = b'\x02' + b'\x11' * 32, b'\x03' + b'\x22' * 32
    sv = {'owner': 'x', 'ow' + m.gtlib.go_render(ka): 1}
    out.append(('B4', m.audit_past_owners(sv, {'m2': ka, 'm3': kb}) == ['m2'] and m.audit_past_owners({}, {'m2': ka}) == [],
                m.audit_past_owners(sv, {'m2': ka, 'm3': kb})))
    full = m.__dict__.get('_SRC_FULL', '')
    b5 = ("auditors = [n for n in self.names[1:] if n not in past]" in full
          and "self.par([lambda n=n: self.enter_or_log(n, ar, com[n][2], u['bond'] + efee_r) for n in com])" in full
          and "        except RuntimeError as e:\n            self.ev('audit_enter_failed'" in full)
    if b5:                                      # behaviour: a refused Enter is logged, not raised
        i = full.index('    def enter_or_log(')
        j = full.index('    def par(self, jobs):')
        ns = {'arg_u': lambda k, v: (k, v), 'arg_s': lambda k, v: (k, v),
              'action_scope': lambda *a, **k: contextlib.nullcontext()}      # R35 GT-B138: enter_or_log scopes its Enter
        exec('class C:\n' + full[i:j], ns)
        c = ns['C']()
        evs = []
        c.ev = lambda k, **kw: evs.append(k)
        c.call = lambda *a, **k: (_ for _ in ()).throw(RuntimeError('preflight: Enter line 900'))
        b5 = c.enter_or_log('m2', 4, 'ab' * 32, 2476) is None and evs == ['audit_enter_failed']
    out.append(('B5', b5, None))
    f = [m.fingerprint_upto(3, 50, 7933263, 8), m.fingerprint_upto(1, 7933144, 7933263, 8), m.fingerprint_upto(3, 0, 5, 8)]
    src = m.__dict__.get('_SRC_FULL', '')
    once = ('fp_up = fingerprint_upto(task, hi, self.height(), AT.SETTLE)' in src
            and 'fp[n] = AT.node_fingerprint(node_rpc[n], fp_up)' in src)
    out.append(('B3', f == [7933254, 7933144, 0] and once, (f, once)))
    return out


MUTANTS = [
    ("    if int(v.get('frozen', 0) or 0) != 1:\n        return dict(u)\n", "", 'plan values replaced before Freeze'),
    ("    return dict(u, **st)", "    return dict(st, **u)", 'the plan wins over storage'),
    ("int(v.get(p + 'n', 0) or 0) != 0 and int(v.get(p + 'nr', 0) or 0) != 0:", "False:", 'a round with reveals swept'),
    ("        if int(v.get(p + 'n', 0) or 0) != 0 and int(v.get(p + 'nr', 0) or 0) != 0:",
     "        if int(v.get(p + 'n', 0) or 0) != 0:", 'a no-reveal round with entrants not swept'),
    ("    return sorted(n for n, k in keys.items() if ('ow' + gtlib.go_render(bytes(k))) in stringkeys)",
     "    return []", 'past owners not detected'),
    ("        auditors = [n for n in self.names[1:] if n not in past]", "        auditors = self.names[1:]", 'a past owner Enters'),
    ("            self.ev('audit_enter_failed', round=ar, wallet=n, error=str(e)[:200])\n            return None\n",
     "            raise\n", 'a refused Enter aborts the round'),
    ("        if str(v.get(p + 'own', '')).lower() != str(owner_hex).lower():\n            continue\n", "", 'another owner\'s round swept'),
    ("st == 1 and sb > 0 and sbx == 0", "st == 1 and sb > 0", 'a reclaimed round swept again'),
    ("+ cw + 2 * rw + 1", "+ cw + rw", 'Settle sent inside the reveal window'),
    ("return int(hi) if int(task) != 3 else", "return int(hi) if int(task) == 3 else", 'task 3 fingerprinted at hi'),
    ("fp[n] = AT.node_fingerprint(node_rpc[n], fp_up)",
     "fp[n] = AT.node_fingerprint(node_rpc[n], fingerprint_upto(task, hi, self.height(), AT.SETTLE))", 'tip re-read per node'),
]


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
    print(f'r34 1b gt_cycle audit KATs: {sum(ok for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
