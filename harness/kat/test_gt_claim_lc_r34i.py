#!/usr/bin/env python3
"""test_gt_claim_lc_r34i.py — KAT: gt_cycle never sends an attest Claim the contract refuses for `from <= lc` (R34i,
sim A/B run r34i-fastconfirm, 2026-11-22: two cycles back to back on one run; the second cycle's first call, m1's
Claim, overlapped m1's previous claim, gt_attest.bas Claim line 110 `IF from <= LOAD("lc" + SIGNER()) THEN GOTO 900`
(lc stored at line 230; the same rule in r34/gt_attest_v4.bas lines 100-110), so GetGasEstimate answered "Discarded
knowingly", the wallet preflight refused and the cycle aborted). Offline: a fake attest storage and chain; nothing is
sent, nothing is written to the tree.

  C1 last_claimed: the highest upto of the claims (c<i>m, c<i>u) of one key; None for a key with no claim
  C2 claim_range: from = max(lo, last + 1, minfrom); None when nothing remains up to hi
  C3 Cycle.m1_claim with a previous claim of m1 at upto U: the Claim is sent from U + 1, k counted over [U + 1, hi]
     (never the planned range), a claim_range_moved event names both froms; with U >= hi no Claim is sent (m1_skip)
  C4 Cycle.claims (two wallets): m1, with a previous claim, starts at U + 1 with k recounted over its own range; m2
     (no claim) keeps the shared range and count
Planted defects: claim_range ignores the last claim; m1_claim keeps the planned from; claims keeps the planned from;
claims counts k over the shared range after moving from; the no-range skip dropped.
  python3 -I harness/kat/test_gt_claim_lc_r34i.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, os, sys, tempfile, types, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
TMP = Path(tempfile.mkdtemp(prefix='kat_claimlc_'))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), DERO_RECORD_OUTBOX=str(TMP / 'box'))
CY = ROOT / 'playbooks/gt_cycle.py'
K1, K2, K3 = '02' + 'a1' * 32, '03' + 'b2' * 32, '02' + 'c3' * 32
H = 1000                       # tip; hi = H - 3


def load(src):
    sys.path.insert(0, str(CY.parent))
    spec = importlib.util.spec_from_file_location(f'kclc_{uuid.uuid4().hex[:6]}', CY)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(CY)
    exec(compile(src, str(CY), 'exec'), m.__dict__)
    return m


def fake(m, sv):
    c = object.__new__(m.Cycle)
    c.names, c.addr = ['m1', 'm2'], {'m1': 'A1', 'm2': 'A2'}
    c.P = {'attest': {'maxspan': 1000, 'maxmb': 10, 'bond': 1, 'window': 5}}
    c.plan = {}
    c.run = types.SimpleNamespace(state={'scids': {'attest': 'ab' * 32}, 'claim_upto': {}}, save=lambda: None)
    c.events, c.sent = [], []
    c.ev = lambda k, **kw: c.events.append((k, kw))
    c.height = lambda: H
    c.wait_height = lambda h: None
    c.par = lambda jobs: None
    c.balance = lambda n, scid=None: 0
    c.signer_key = lambda n: {'m1': K1, 'm2': K2}[n]
    c.vars = lambda key: (sv, 0)

    def daemon(meth, p=None):               # every block: one normal miniblock of A1 and one of A2
        return {'block_header': {'miners': ['A1', 'A2']}}
    c.daemon = daemon

    def call(n, key, entry, args=(), dero=0, asset=None):
        a = {x['name']: x['value'] for x in args}
        c.sent.append((n, entry, a.get('from'), a.get('upto'), a.get('k')))
        if entry == 'Claim':
            i = int(sv.get('nc', 0))
            sv.update({f'c{i}m': c.signer_key(n), f'c{i}f': a['from'], f'c{i}u': a['upto'], f'c{i}h': H, f'c{i}s': 0, 'nc': i + 1})
        return 'ee' * 32
    c.call = call
    return c


def kats(m):
    out = []
    sv = {'nc': 3, 'c0m': K1, 'c0u': 100, 'c1m': K2, 'c1u': 200, 'c2m': K1, 'c2u': 150}
    c1 = (m.last_claimed(sv, K1), m.last_claimed(sv, K2), m.last_claimed(sv, K3))
    out.append(('C1', c1 == (150, 200, None), c1))
    c2 = (m.claim_range(120, 300, sv, K1), m.claim_range(160, 300, sv, K1), m.claim_range(10, 150, sv, K1),
          m.claim_range(120, 300, dict(sv, minfrom=170), K1), m.claim_range(5, 300, sv, K3))
    out.append(('C2', c2 == ((151, 300), (160, 300), None, (170, 300), (5, 300)), c2))
    hi = H - 3
    U = hi - 10
    try:
        c = fake(m, {'nc': 1, 'c0m': K1, 'c0u': U, 'frozen': 1})
        c.m1_claim()
        cl = [x for x in c.sent if x[1] == 'Claim']
        mv = [kw for k, kw in c.events if k == 'claim_range_moved']
        ok3a = cl == [('m1', 'Claim', U + 1, hi, 10)] and mv and mv[0]['sent_from'] == U + 1
        c = fake(m, {'nc': 1, 'c0m': K1, 'c0u': hi})
        r = c.m1_claim()
        ok3b = r is None and not c.sent and [k for k, _ in c.events] == ['m1_skip']
        d3 = (cl, mv[:1], [k for k, _ in c.events])
    except Exception as e:  # noqa: BLE001 — a crash fails the case
        ok3a, ok3b, d3 = False, False, f'{type(e).__name__}: {e}'
    out.append(('C3', bool(ok3a and ok3b), d3))
    try:
        c = fake(m, {'nc': 1, 'c0m': K1, 'c0u': U})
        c.claims()
        cl = sorted(x for x in c.sent if x[1] == 'Claim')
        lo_all = max(2, H - min(990, 1000 - 10))
        ok4 = cl == [('m1', 'Claim', U + 1, hi, 10), ('m2', 'Claim', lo_all, hi, hi - lo_all + 1)]
        d4 = cl
    except Exception as e:  # noqa: BLE001
        ok4, d4 = False, f'{type(e).__name__}: {e}'
    out.append(('C4', ok4, d4))
    return out


MUTANTS = [
    ("    f = max(int(lo), (lc + 1) if lc is not None else 0, int(sv.get('minfrom', 0) or 0))\n",
     "    f = max(int(lo), int(sv.get('minfrom', 0) or 0))\n", 'claim_range ignores the last claim'),
    ("            self.ev('claim_range_moved', who=m, planned_from=lo, sent_from=rng[0], reason='after the last claim (lc)')\n            lo = rng[0]\n",
     "            self.ev('claim_range_moved', who=m, planned_from=lo, sent_from=rng[0], reason='after the last claim (lc)')\n",
     'm1_claim keeps the planned from'),
    ("                self.ev('claim_range_moved', who=n, planned_from=lo, sent_from=rng[0], reason='after the last claim (lc)')\n                lo = rng[0]\n",
     "                self.ev('claim_range_moved', who=n, planned_from=lo, sent_from=rng[0], reason='after the last claim (lc)')\n",
     'claims keeps the planned from'),
    ("            got = counts.get(self.addr[n], 0) if lo == start else self.mined_range(self.addr[n], lo, hi)\n",
     "            got = counts.get(self.addr[n], 0)\n", 'claims counts k over the shared range'),
    ("        if rng is None:\n            self.ev('m1_skip',", "        if False:\n            self.ev('m1_skip',", 'the no-range skip dropped'),
]


def main():
    src = CY.read_text()
    res = kats(load(src))
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200] if d is not None else ''}")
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
    print(f'r34i attest Claim after lc KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
