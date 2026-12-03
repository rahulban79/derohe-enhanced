#!/usr/bin/env python3
"""test_gt_withhold_reveal_r36.py — KAT: the non_revealer adversary (child rft GT-B139 / R35-GT14) of playbooks/gt_cycle.py
(--withhold-reveal) and its auditor verdict in playbooks/gt_agents.py. Offline: Cycle.m3_round runs against an in-memory
gt_prize (Enter / Fund / Reveal / Draw / Withdraw with the gametheory/contracts/gt_prize.bas rules that matter here: a
Reveal sets v<r>_<j> and adds the ticket weight, Draw forfeits rbond per unrevealed entry and picks only among revealed
tickets); no wallet, node or network.
  H1 withhold_set: '' -> off; a cycle wallet on testnet / sim -> that wallet; mainnet, an unknown name, or every wallet
     withheld -> ValueError; main() refuses --withhold-reveal on mainnet with rc 2 before anything is sent
  H2 default (no withhold): every entrant reveals, nothing is forfeited, the round's withheld list is empty
  H3 --withhold-reveal u1: u1 Enters (its commit is on chain), sends NO Reveal, chal reveals; Draw forfeits exactly one
     rbond and the winner is chal's entry; the round result names u1's entry as withheld; a reveal_withheld event is
     logged and no reveal_rejected event (the missing reveal is the strategy, not a failure)
  H4 gt_agents.non_revealer on H3's round -> PASS; on H2's round -> MISSING (no withheld round); on a round where the
     withholder never entered -> VACUOUS; a honest entrant that did not reveal, a wrong forfeit, a withheld winner, an
     undrawn round -> FAIL
Planted defects (MUTANTS, gt_cycle.py and gt_agents.py): the Reveal filter ignores the withhold set; withhold_set drops
the network check; withhold_set lets every wallet withhold; the reveal_rejected check counts the withheld wallet; the
round result drops withheld_entries; the verdict ignores the revealed count; the forfeit check; the withheld-winner
check; the vacuous case read as PASS.
  python3 -I harness/kat/test_gt_withhold_reveal_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import contextlib, hashlib, importlib.util, io, os, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
CYC = ROOT / 'playbooks/gt_cycle.py'
AGT = ROOT / 'playbooks/gt_agents.py'
TMP = Path(tempfile.mkdtemp(prefix='kat_gt_withhold_'))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), DERO_RECORD_OUTBOX=str(TMP / 'box'))
sys.path.insert(0, str(ROOT / 'playbooks'))


def load(path, text=None):
    spec = importlib.util.spec_from_file_location(f'kwr_{uuid.uuid4().hex[:6]}', path)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(path)
    exec(compile(path.read_text() if text is None else text, str(path), 'exec'), m.__dict__)
    return m


RBOND, PRINCIPAL = 1000, 5000


class FakePrize:
    """gt_prize storage and the entrypoints m3_round calls (String values stored hex, as DERO.GetSC returns them)."""
    def __init__(self):
        self.h = 200
        self.v = {'rd': 1, 'rs': 200, 'commitw': 20, 'revealw': 20, 'rbond': RBOND, 'n1': 0, 'tw1': 0, 'sd1': 0, 'prize1': 0}

    def call(self, who, ep, args, dero):
        a = {x['name']: x['value'] for x in args or []}
        r, v = self.v['rd'], self.v
        if ep == 'Enter':
            j = v[f'n{r}']
            v.update({f'p{r}_{j}': who, f'h{r}_{j}': a['commit'].encode().hex(), f'v{r}_{j}': 0, f't{r}_{j}': 1,
                      f'a{r}_{j}': dero - RBOND, f'x{r}_{j}': 0, f'n{r}': j + 1})
        elif ep == 'Fund':
            v[f'prize{r}'] = v.get(f'prize{r}', 0) + dero
        elif ep == 'Reveal':
            j = int(a['j'])
            assert v[f'p{r}_{j}'] == who and v[f'v{r}_{j}'] == 0, 'bad reveal'
            v[f'v{r}_{j}'] = 1
            v[f'tw{r}'] += v[f't{r}_{j}']
            v[f'sd{r}'] += int(a['num'])
        elif ep == 'Draw':
            n = v[f'n{r}']
            forf = sum(RBOND for j in range(n) if v[f'v{r}_{j}'] != 1)
            v[f'forf{r}'] = forf
            if v[f'tw{r}']:
                pick, acc = v[f'sd{r}'] % v[f'tw{r}'], 0
                for j in range(n):
                    if v[f'v{r}_{j}'] == 0:
                        continue
                    acc += v[f't{r}_{j}']
                    if pick < acc:
                        v[f'win{r}'], v[f'paid{r}'] = j, min(v[f'prize{r}'], RBOND)
                        break
            v.update({f'drawn{r}': 1, 'rd': r + 1, 'rs': self.h, f'n{r + 1}': 0, f'tw{r + 1}': 0, f'sd{r + 1}': 0,
                      f'prize{r + 1}': v[f'prize{r}'] - v.get(f'paid{r}', 0)})
        elif ep == 'Withdraw':
            pass
        return 'tx' + uuid.uuid4().hex[:8]


def fake_cycle(m, hold=frozenset()):
    c = object.__new__(m.Cycle)
    k = FakePrize()
    c.k, c.events = k, []
    c.names = ['chal', 'u1']
    c.addr = {'chal': 'deto1chal', 'u1': 'deto1u1'}
    c.withhold = frozenset(hold)
    c.P = {'prize': {'rbond': RBOND, 'commitw': 20, 'revealw': 20, 'fee': 0}}
    c.plan = {'principal': PRINCIPAL, 'sponsor': 2000}
    c.a = type('A', (), {'principal': PRINCIPAL, 'sponsor': 2000})()
    c.run = type('R', (), {'state': {'scids': {'prize': 'ab' * 32}, 'windows': {}}})()
    c.secrets = c.journal = None
    c.pending_w = []
    c.vars = lambda key: (dict(k.v), 0)
    c.height = lambda: k.h
    c.wait_height = lambda h, timeout=0: setattr(k, 'h', max(k.h, h))
    c.ev = lambda kind, **kw: c.events.append((kind, kw))
    c.scall = lambda scope, who, contract, ep, args=None, dero=0, **kw: k.call(who, ep, args, dero)
    c.save_pending = lambda: None
    return c


@contextlib.contextmanager
def plain_commit(m):
    g, old = m.gtlib, m.gtlib.commit_num_v3
    g.commit_num_v3 = lambda n, salt, addr: hashlib.sha256(f'{n}:{salt}:{addr}'.encode()).hexdigest()
    try:
        yield
    finally:
        g.commit_num_v3 = old


def kats(cm, am):
    out = []
    ws = cm.withhold_set
    bad = []
    for spec, net in (('u1', 'mainnet'), ('zz', 'testnet'), ('chal,u1', 'testnet')):
        try:
            ws(spec, ['chal', 'u1'], net)
            bad.append((spec, net))
        except ValueError:
            pass
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = cm.main(['--network', 'mainnet', '--wallets', 'm1,m2', '--withhold-reveal', 'm2'])
    out.append(('H1 withhold_set', ws('', ['chal', 'u1'], 'mainnet') == frozenset() and ws('u1', ['chal', 'u1'], 'testnet') == {'u1'}
                and ws(' u1 ', ['chal', 'u1'], 'sim') == {'u1'} and not bad and rc == 2 and 'nothing done' in buf.getvalue(),
                f'accepted {bad}, main rc {rc}'))
    with plain_commit(cm):
        c0 = fake_cycle(cm)
        r0 = c0.m3_round()
        c1 = fake_cycle(cm, {'u1'})
        r1 = c1.m3_round()
    out.append(('H2 default reveals all', r0['revealed'] == 2 and r0['forfeited'] == 0 and r0['withheld'] == []
                and r0['withheld_entries'] == [] and r0['drawn'] == 1, r0))
    kinds = [k for k, _ in c1.events]
    u1j = int(next(j for j, n in r1['entries'].items() if n == 'u1'))
    chj = int(next(j for j, n in r1['entries'].items() if n == 'chal'))
    out.append(('H3 u1 withholds', r1['entrants'] == 2 and r1['revealed'] == 1 and c1.k.v[f'v1_{u1j}'] == 0
                and c1.k.v[f'v1_{chj}'] == 1 and r1['forfeited'] == RBOND and r1['rbond'] == RBOND
                and r1['winner_index'] == chj and r1['withheld'] == ['u1'] and r1['withheld_entries'] == [u1j]
                and 'reveal_withheld' in kinds and 'reveal_rejected' not in kinds, (r1, kinds)))
    nr = am.non_revealer
    rec = lambda *rounds: {'network': 'testnet', 'results': {'m3_rounds': list(rounds)}}
    out.append(('H4 verdicts', nr(rec(r1))[0] == 'PASS' and nr(rec(r0))[0] == 'MISSING' and nr(None)[0] == 'MISSING'
                and nr(rec(dict(r1, withheld_entries=[])))[0] == 'VACUOUS'
                and nr(rec(dict(r1, revealed=0)))[0] == 'FAIL'
                and nr(rec(dict(r1, revealed=2)))[0] == 'FAIL'
                and nr(rec(dict(r1, forfeited=2 * RBOND)))[0] == 'FAIL'
                and nr(rec(dict(r1, winner_index=u1j)))[0] == 'FAIL'
                and nr(rec(dict(r1, drawn=0)))[0] == 'FAIL', nr(rec(r1))))
    return out


MUTANTS = [
    ('c', "for n in self.names if idx[n] is not None and n not in hold and not int(", "for n in self.names if idx[n] is not None and not int(",
     'the Reveal filter ignores the withhold set'),
    ('c', "    if network not in ('sim', 'testnet'):\n        raise ValueError(f'--withhold-reveal plays",
     "    if False:\n        raise ValueError(f'--withhold-reveal plays", 'withhold_set drops the network check'),
    ('c', "    if set(w) >= set(names):\n", "    if False:\n", 'withhold_set lets every wallet withhold'),
    ('c', "        if not all(x for n, x in revealed.items() if n not in hold):", "        if not all(revealed.values()):",
     'the reveal_rejected check counts the withheld wallet'),
    ('c', "'withheld_entries': sorted(idx[n] for n in hold if idx.get(n) is not None),", "'withheld_entries': [],",
     'the round result drops withheld_entries'),
    ('a', "        if rev != n - len(wj):\n", "        if False:\n", 'the verdict ignores the revealed count'),
    ('a', "        if int(x.get('forfeited', -1)) != int(x.get('rbond', 0)) * len(wj):\n", "        if False:\n", 'the forfeit check dropped'),
    ('a', "        if w < 0 or w in wj:\n", "        if w < 0:\n", 'a withheld winner accepted'),
    ('a', "            return 'VACUOUS', f'round {r}: the withholding", "            continue\n            return 'VACUOUS', f'round {r}: the withholding",
     'the vacuous case read as PASS'),
]


def main():
    res = kats(load(CYC), load(AGT))
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {'' if ok else str(d)[:300]}")
    srcs = {'c': CYC.read_text(), 'a': AGT.read_text()}
    caught = 0
    for which, a, b, why in MUTANTS:
        src = srcs[which]
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        mods = {'c': None, 'a': None}
        mods[which] = src.replace(a, b)
        try:
            dead = not all(ok for _, ok, _ in kats(load(CYC, mods['c']), load(AGT, mods['a'])))
        except Exception as e:  # noqa: BLE001 — a crash is INVALID, not CAUGHT
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 withhold-reveal KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
