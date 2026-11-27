#!/usr/bin/env python3
"""test_gt_round_budget_r35d.py — KAT: R35 GT-B142 (R35-GT17, D-GT-54 / R8): every operator deposit of the pool cycle is
debited from ONE declared round budget and refused past it; no declared budget refuses on mainnet (the default).
playbooks/gtlib.budget_check / budget_reserve / budget_spent / load_round_budget and playbooks/gt_pool_cycle.PoolCycle.call /
fund_scheduled / budget_record. Offline: a temp tree for the budget file, a temp GT_HOME for the ledger, and a fake
gt_cycle.Cycle.call (nothing is sent).

  B1 no budget file: mainnet refused (the reason names D-GT-54); sim allowed and labelled
  B2 a declared 200,000 budget: 100,000 + 100,000 reserved, the next 1 refused; spent 200,000, remaining 0
  B3 not declared by the user (status 'template', declared.by 'main', no budget_atomic, another round) -> refused on mainnet
  B4 a split cap: pool_fund 50,000 -> 30,000 ok, the next 30,000 refused while the total still has room; kinds outside
     BUDGET_KINDS and amounts <= 0 refused; a release line gives its amount back
  B5 PoolCycle.call on mainnet with no budget: BudgetRefused, the wallet call never made, no ledger line; with a declared
     budget: one reserve per deposit (Fund pool_fund, Lock lock, rollover_fund when budget_kind says so), the wallet call
     made; a 0-DERO call (Claim) never touches the ledger
  B6 fund_scheduled: follow with --max-proofs 0 refused, fixed depth with --anchors 0 refused, the defaults accepted
  B7 budget_record: round, declared, spent, by_kind of the ledger
  B8 (GT-B140) PoolCycle.payout_gate over planted pool storage: a 4-proof walk (5,929 fees) to one more credit of a solo
     member already at the v4 cap gains claim 0 + refund 2,000 -> refused on mainnet; --operator-subsidy -> made and
     labelled; sim -> made, labelled sim-unenforced; the same walk on v5 storage (pfee 1,700, steps 4) -> refund 6,800,
     member-positive; the epoch's first credit on v4 gains cap x P0 = 16,338 -> member-positive
Planted defects: the mainnet refusal dropped; the payout gate never refusing on mainnet; v5 refunds per proof; the walk's
  credits left out of the claim model; the total check dropped; the split check dropped; the user-declaration
  check dropped; a release counted as a reserve; the call override skipped; fund_scheduled accepting --max-proofs 0.
  python3 -I harness/kat/test_gt_round_budget_r35d.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, json, os, sys, tempfile, types, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
TMP = Path(tempfile.mkdtemp(prefix='kat_budget_'))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), DERO_RECORD_OUTBOX=str(TMP / 'box'))
SRC = {'gtlib': ROOT / 'playbooks/gtlib.py', 'gt_pool_cycle': ROOT / 'playbooks/gt_pool_cycle.py'}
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
    g = _mod('gtlib', mut[1] if mut and mut[0] == 'gtlib' else SRC['gtlib'].read_text())
    sys.modules.pop('gt_cycle', None)
    import gt_cycle                                  # noqa: F401  (binds the gtlib above)
    pc = _mod('gt_pool_cycle', mut[1] if mut and mut[0] == 'gt_pool_cycle' else SRC['gt_pool_cycle'].read_text())
    return g, pc


def tree(budget=None, rid='rkat'):
    t = TMP / uuid.uuid4().hex[:8]
    (t / 'harness/runtime').mkdir(parents=True)
    if budget is not None:
        (t / 'harness/runtime' / f'gt_round_budget_{rid}.json').write_text(json.dumps(budget))
    return t, TMP / ('home_' + uuid.uuid4().hex[:8])


DECL = {'status': 'declared', 'declared': {'by': 'user', 'at': '2026-11-25T00:00:00', 'words': 'kat'}, 'budget_atomic': 200000,
        'round': 'rkat'}


class FakeCycle:
    """stands in for gt_cycle.Cycle.call: records the wallet calls it would have made"""
    calls = []

    @staticmethod
    def call(self, n, key, entry, args=(), dero=0, asset=None):
        FakeCycle.calls.append((n, key, entry, dero))
        return 'ab' * 32


def pool_obj(pc, network, root, home, kind=None):
    c = object.__new__(pc.PoolCycle)
    c.a = types.SimpleNamespace(network=network)
    c.events = []
    c.ev = lambda k, **kw: c.events.append((k, kw))
    c.budget_kind = kind
    return c


def kats(g, pc):
    out = []
    rid = 'rkat'
    t, h = tree()
    b1 = (g.budget_check(rid, 'pool_fund', 100000, 'mainnet', t, h), g.budget_check(rid, 'pool_fund', 100000, 'sim', t, h))
    out.append(('B1', b1[0][0] is False and 'D-GT-54' in b1[0][1] and b1[1][0] is True and 'no real DERO' in b1[1][1], (b1[0][1][:80], b1[1][1][:60])))
    t, h = tree(DECL)
    r = []
    for amt in (100000, 100000, 1):
        try:
            g.budget_reserve(rid, 'pool_fund', amt, 'mainnet', root=t, home=h)
            r.append('ok')
        except g.BudgetRefused:
            r.append('refused')
    ok2, _, st2 = g.budget_check(rid, 'pool_fund', 1, 'mainnet', t, h)
    out.append(('B2', r == ['ok', 'ok', 'refused'] and st2.get('remaining') == 0 and g.budget_spent(rid, h)['total'] == 200000, (r, st2.get('remaining'))))
    b3 = []
    for bad in ({**DECL, 'status': 'template'}, {**DECL, 'declared': {'by': 'main'}}, {k: v for k, v in DECL.items() if k != 'budget_atomic'},
                {**DECL, 'round': 'r99'}, {**DECL, 'budget_atomic': True}):
        t3, h3 = tree(bad)
        b3.append(g.budget_check(rid, 'pool_fund', 10, 'mainnet', t3, h3)[0])
    out.append(('B3', b3 == [False] * 5, b3))
    t, h = tree({**DECL, 'split': {'pool_fund': 50000}})
    b4 = [g.budget_check(rid, 'pool_fund', 30000, 'mainnet', t, h)[0]]
    g.budget_reserve(rid, 'pool_fund', 30000, 'mainnet', root=t, home=h)
    b4 += [g.budget_check(rid, 'pool_fund', 30000, 'mainnet', t, h)[0], g.budget_check(rid, 'lock', 30000, 'mainnet', t, h)[0],
           g.budget_check(rid, 'other', 10, 'mainnet', t, h)[0], g.budget_check(rid, 'pool_fund', 0, 'mainnet', t, h)[0]]
    g.budget_release(rid, 'pool_fund', 30000, 'mainnet', home=h)
    b4 += [g.budget_spent(rid, h)['total'], g.budget_check(rid, 'pool_fund', 30000, 'mainnet', t, h)[0]]
    out.append(('B4', b4 == [True, False, True, False, False, 0, True], b4))
    # B5: the call override, with the real gtlib paths pointed at temp dirs
    os.environ['GT_BUDGET_ROUND'] = rid
    t, h = tree()
    g.ROOT, g.GT_HOME = t, h
    FakeCycle.calls = []
    real = pc.gt_cycle.Cycle.call
    pc.gt_cycle.Cycle.call = FakeCycle.call
    try:
        c = pool_obj(pc, 'mainnet', t, h)
        try:
            c.call('m1', 'pool', 'Fund', [], dero=100000)
            refused = False
        except g.BudgetRefused:
            refused = True
        n0 = (refused, len(FakeCycle.calls), g.budget_spent(rid, h)['entries'])
        t2, h2 = tree(DECL)
        g.ROOT, g.GT_HOME = t2, h2
        c = pool_obj(pc, 'mainnet', t2, h2)
        c.call('m1', 'pool', 'Fund', [], dero=50000)
        c.call('m2', 'pool', 'Lock', [], dero=17146)
        c.call('m1', 'pool', 'Claim', [])
        c.budget_kind = 'rollover_fund'
        c.call('m1', 'pool', 'Fund', [], dero=1000)
        sp = g.budget_spent(rid, h2)
        n1 = (len(FakeCycle.calls), sp['total'], sp['by_kind'], sp['entries'], [k for k, _ in c.events].count('budget_debit'))
    finally:
        pc.gt_cycle.Cycle.call = real
    out.append(('B5', n0 == (True, 0, 0) and n1 == (4, 68146, {'pool_fund': 50000, 'lock': 17146, 'rollover_fund': 1000}, 3, 3), (n0, n1)))
    NS = types.SimpleNamespace
    b6 = [pc.fund_scheduled(NS(follow=True, max_proofs=0))[0], pc.fund_scheduled(NS(follow=False, anchors=0, depth=8))[0],
          pc.fund_scheduled(NS(follow=True, max_proofs=40))[0], pc.fund_scheduled(NS(follow=False, anchors=4, depth=8))[0]]
    out.append(('B6', b6 == [False, False, True, True], b6))
    br = pc.budget_record('mainnet')
    out.append(('B7', (br['round'], br['declared'], br['spent'], br['by_kind'].get('lock')) == (rid, 200000, 68146, 17146), br))
    os.environ.pop('GT_BUDGET_ROUND', None)
    g8 = []
    for net, sub, ver, pf, fresh in (('mainnet', False, 4, 2000, 0), ('mainnet', True, 4, 2000, 0), ('sim', False, 4, 2000, 0),
                                     ('mainnet', False, 5, 1700, 0), ('mainnet', False, 4, 2000, 1)):
        c = object.__new__(pc.PoolCycle)
        c.a = types.SimpleNamespace(network=net, operator_subsidy=sub)
        c.tags, c.members, c.pool_version = {'m1': 'aa' * 8}, ['m1'], ver
        st = {'P9': 54460, 'W9_' + 'aa' * 8: 100, 'TW9': 100, 'cap': 30, 'pfee': pf, 'pcap': 50, 'Fs9': 40000, 'Fr9': 28460,
              'Fp9': 0, 'ver': ver, 'wmax': 8}
        if fresh:                                # the epoch's first credit: the claim gain is cap x P0
            st = {k: v for k, v in st.items() if not k.startswith(('W9_', 'TW9'))}
        c.vars = lambda sc, st=st: (st, 0)
        c.member_mb = lambda h: 1 if h == 100 else 0
        ok, label, net_, parts = c.payout_gate(9, [103, 102, 101, 100], 1, 4 * 1425 + 229)
        g8.append((ok, label.split(':')[0], parts['claim_gain'], parts['refund']))
    out.append(('B8', g8 == [(False, 'refused', 0, 2000), (True, 'operator-subsidised', 0, 2000), (True, 'sim-unenforced', 0, 2000),
                            (True, 'member-positive', 0, 6800), (True, 'member-positive', 16338, 2000)], g8))
    # B9 (verifier, R35 w2): a sim pre-flight's reserves never debit the mainnet budget of the same round and GT_HOME
    t, h = tree(DECL)
    g.budget_reserve(rid, 'pool_fund', 150000, 'sim', root=t, home=h)
    b9 = [g.budget_check(rid, 'pool_fund', 100000, 'mainnet', t, h)[0], g.budget_check(rid, 'pool_fund', 100000, 'sim', t, h)[0],
          g.budget_spent(rid, h, 'mainnet')['total'], g.budget_spent(rid, h)['total']]
    out.append(('B9', b9 == [True, False, 0, 150000], b9))
    # B10 (verifier, R35 w2): v5 credits weigh 10,000 per miniblock (gt_pool_v5.bas credit line 50), so the claim gain
    # of one more credit next to an outsider is P x 20,000/50,000 - P x 10,000/40,000 = 21,784 - 13,615 = 8,169
    c = object.__new__(pc.PoolCycle)
    c.a = types.SimpleNamespace(network='mainnet', operator_subsidy=False)
    c.tags, c.members, c.pool_version = {'m1': 'aa' * 8}, ['m1'], 5
    st = {'P9': 54460, 'W9_' + 'aa' * 8: 10000, 'W9_' + 'bb' * 8: 30000, 'TW9': 40000, 'cap': 30, 'pfee': 1700, 'pcap': 50,
          'Fs9': 40000, 'Fr9': 28460, 'Fp9': 0, 'ver': 5, 'wmax': 8}
    c.vars = lambda sc, st=st: (st, 0)
    c.member_mb = lambda h: 1 if h == 100 else 0
    b10 = c.payout_gate(9, [103, 102, 101, 100], 1, 4 * 1425 + 229)
    out.append(('B10', b10[0] is True and b10[3]['claim_gain'] == 8169 and b10[3]['refund'] == 6800, b10[3]))
    return out


MUTANTS = [
    ('gtlib', "        if network == 'mainnet':\n            return False, f'refused: {why} (D-GT-54", "        if False:\n            return False, f'refused: {why} (D-GT-54",
     'the mainnet refusal without a declared budget dropped'),
    ('gtlib', "    if sp['total'] + amount > total:\n", "    if False:\n", 'the total budget check dropped'),
    ('gtlib', "        if sp['by_kind'].get(kind, 0) + amount > cap:\n", "        if False:\n", 'the split check dropped'),
    ('gtlib', "    if b.get('status') != 'declared' or (b.get('declared') or {}).get('by') != 'user':\n",
     "    if b.get('status') not in ('declared', 'template'):\n", 'the user-declaration check dropped'),
    ('gtlib', "        sign = -1 if op == 'release' else 1\n", "        sign = 1\n", 'a release counted as a reserve'),
    ('gt_pool_cycle', '        if dero and int(dero) > 0:\n            kind = ', '        if False:\n            kind = ',
     'the PoolCycle.call budget override skipped'),
    ('gt_pool_cycle', "        if int(getattr(a, 'max_proofs', 0) or 0) <= 0:\n", "        if int(getattr(a, 'max_proofs', 0) or 0) < 0:\n",
     'fund_scheduled accepts --max-proofs 0'),
    ('gt_pool_cycle', "        if getattr(self.a, 'network', 'sim') != 'mainnet' and not ok:\n", "        if not ok:\n",
     'GT-B140: the payout gate never refuses on mainnet'),
    ('gt_pool_cycle', "        steps = len(todo) if ver >= 5 else None\n", "        steps = None\n", 'GT-B140: v5 walks refunded per proof, not per step'),
    ('gt_pool_cycle', "        add = {mine[0]: base * int(mb)} if mine and mb else {}\n", "        add = {}\n",
     'GT-B140: the walk credits nothing in the claim model'),
    ('gtlib', "        if network is not None and d.get('network') not in (None, network):\n            continue\n", "",
     'a sim reserve debits the mainnet budget'),
    ('gt_pool_cycle', "        base = 10000 if ver >= 5 else 100", "        base = 100",
     'GT-B140: the v5 credit weight base (10,000) modelled as v4 (100)'),
]


def main():
    res = kats(*load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:220]}")
    caught = 0
    for name, a, b, why in MUTANTS:
        src = SRC[name].read_text()
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(*load((name, src.replace(a, b)))))
        except Exception as ex:
            dead = True
            print(f'  (raised {type(ex).__name__}: {str(ex)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r35d round budget KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
