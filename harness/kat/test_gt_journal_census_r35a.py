#!/usr/bin/env python3
"""test_gt_journal_census_r35a.py — KAT: the R35 GT-B138 census gate (harness/gametheory/gt_journal_census.py), offline.

A planted runs directory (a temp GT_HOME) and a planted chain lookup (no node is read):
  N1 a legacy run (events only) whose tx_lost attempt AND its resend both landed = 1 duplicate; verdict FAIL
  N2 a journal run (txjournal.jsonl) whose action has 2 txids, 1 landed = no duplicate; read through a read-only
     TxJournal (the run's journal file is byte-identical after the census, although it holds an unscoped entry a dead
     session left open, which a writable reopen would close 'abandoned')
  N3 a run on another network is not counted
  N4 no lookup (no --live) = UNMEASURED, never PASS; a lookup with an unread txid = UNMEASURED
  N5 chain_lookup: a pool tx / a tx with no block is not landed; a failed batch is unread (None), not "not landed";
     at most RATE requests per second (the batches are spaced)
  N6 the since window counts only runs with an event at or after --since
Planted defects: see MUTANTS (each must be caught).
  python3 -I harness/kat/test_gt_journal_census_r35a.py      exit 0 all pass and all caught · 1 otherwise
"""
import importlib.util, json, sys, tempfile, time, types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/gametheory/gt_journal_census.py'
JSRC = ROOT / 'playbooks/gtjournal.py'


def load(src=None, jsrc=None):
    sys.path.insert(0, str(ROOT / 'playbooks'))
    gj = types.ModuleType('gtjournal')
    gj.__file__ = str(JSRC)
    exec(compile(jsrc if jsrc is not None else JSRC.read_text(), str(JSRC), 'exec'), gj.__dict__)
    sys.modules['gtjournal'] = gj
    m = types.ModuleType('gt_journal_census_kat')
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m, gj


def T(c):
    return c * 64


def plant(tmp, gj):
    runs = Path(tmp) / 'runs'
    a = runs / 'legacy'
    a.mkdir(parents=True)
    ev = [{'ts': '2026-11-20T01:00:00', 'network': 'mainnet', 'kind': 'tx_lost', 'who': 'm1', 'what': 'pool.MakeWhole', 'txid': T('1')},
          {'ts': '2026-11-20T01:05:00', 'network': 'mainnet', 'kind': 'sc_call', 'who': 'm1', 'sc': 'pool', 'entry': 'MakeWhole', 'txid': T('2')},
          {'ts': '2026-11-20T01:06:00', 'network': 'mainnet', 'kind': 'sc_call', 'who': 'm2', 'sc': 'prize', 'entry': 'Draw', 'txid': T('3')}]
    (a / 'events.jsonl').write_text('\n'.join(json.dumps(e) for e in ev) + '\n{"torn')
    b = runs / 'journal'
    b.mkdir(parents=True)
    (b / 'events.jsonl').write_text(json.dumps({'ts': '2026-11-26T00:00:00', 'network': 'mainnet', 'kind': 'cycle_start'}) + '\n')
    jr = gj.TxJournal(b, 'journal')
    how, e = jr.begin('m1', 'prize.Withdraw', ('prize', 0, 'Withdraw', 1), 'dd')
    jr.note(e, 'sent', txid=T('4'))
    jr.note(e, 'lost', txid=T('4'))
    jr.note(e, 'sent', txid=T('5'))
    jr.note(e, 'final', txid=T('5'), h=9)
    how, e2 = jr.begin('m1', 'pool.Anchor', None, 'ee')      # unscoped, left open by this (now dead) session
    jr.note(e2, 'sent', txid=T('7'))
    c = runs / 'simrun'
    c.mkdir(parents=True)
    (c / 'events.jsonl').write_text(json.dumps({'ts': '2026-11-26T00:00:00', 'network': 'sim', 'kind': 'sc_call', 'who': 'm1',
                                                'sc': 'prize', 'entry': 'Enter', 'txid': T('6')}) + '\n')
    return runs, (b / gj.TXJ_NAME)


def kats(m, gj):
    out = []
    with tempfile.TemporaryDirectory() as tmp:
        runs_dir, jf = plant(tmp, gj)
        before = jf.read_bytes()
        runs = m.runs_of(runs_dir, 'mainnet')
        look = {T('1'): True, T('2'): True, T('3'): True, T('4'): False, T('5'): True, T('6'): True, T('7'): True}
        doc = m.census(runs, '2026-11-25', look)
        d = doc['all']['duplicates']
        out.append(('N1', len(d) == 1 and d[0]['run'] == 'legacy' and d[0]['what'] == 'pool.MakeWhole' and doc['verdict'] == 'FAIL',
                    (d, doc['verdict'])))
        acts = [e for _, dd, ev in runs for e in m.actions_of(_, dd, ev)]
        j = [e for e in acts if e['source'] == 'journal' and e['what'] == 'prize.Withdraw']
        out.append(('N2', len(j) == 1 and j[0]['txids'] == [T('4'), T('5')] and jf.read_bytes() == before, len(j)))
        out.append(('N3', sorted(r for r, _, _ in runs) == ['journal', 'legacy'] and doc['all']['txids'] == 6,
                    (sorted(r for r, _, _ in runs), doc['all']['txids'])))
        clean = [r for r in runs if r[0] == 'journal']
        un = m.census(clean, None, None)['verdict']
        un2 = m.census(clean, None, {T('5'): True})['verdict']
        ok3 = m.census(clean, None, {T('4'): False, T('5'): True, T('7'): True})['verdict']
        out.append(('N4', un == 'UNMEASURED' and un2 == 'UNMEASURED' and ok3 == 'PASS', (un, un2, ok3)))
        calls = []

        def rpc(meth, p):
            calls.append(time.time())
            if len(calls) == 2:
                raise RuntimeError('daemon busy')
            return {'txs': [{'in_pool': True} if t == T('a') else {'valid_block': '', 'block_height': 0} if t == T('b')
                            else {'valid_block': 'cd' * 32, 'block_height': 7} for t in p['txs_hashes']]}
        lk = m.chain_lookup([T('a'), T('b'), T('c'), T('d')], rpc, batch=3, rate=20.0)
        spaced = len(calls) == 2 and calls[1] - calls[0] >= 0.045
        out.append(('N5', lk == {T('a'): False, T('b'): False, T('c'): True, T('d'): None} and spaced, (lk, len(calls))))
        w = doc['since']
        out.append(('N6', w['runs'] == 1 and w['actions'] == 2 and not w['duplicates'], (w['runs'], w['actions'])))
    return out


MUTANTS = [
    (SRC, "        if any(e.get('network') == network for e in evs):\n", "        if evs:\n", 'another network is counted'),
    (SRC, "            out[t] = None if x is None else bool(x.get('valid_block')) and int(x.get('block_height', 0) or 0) > 0\n",
     "            out[t] = None if x is None else bool(x.get('valid_block') or x.get('in_pool'))\n", 'a pool tx counts as landed'),
    (SRC, "        except Exception:  # noqa: BLE001 — unread, never \"not landed\"\n            txs = []\n",
     "        except Exception:  # noqa: BLE001 — unread, never \"not landed\"\n            txs = [{} for _ in part]\n",
     'a failed batch reads as not landed'),
    (SRC, "                      else 'UNMEASURED' if lookup is None or doc['all']['unread'] else 'PASS')\n",
     "                      else 'PASS')\n", 'no live read passes'),
    (SRC, "        time.sleep(gap)\n", "        pass\n", 'the RPC rate bound is gone'),
    (SRC, "        if since and any(str(e.get('ts', '')) >= since for e in evs):\n", "        if since:\n",
     'the since window takes every run'),
    (JSRC, "            out.append({'who': ev.get('who'), 'what': what, 'txids': [t for t in lost if t != ev['txid']] + [ev['txid']],\n",
     "            out.append({'who': ev.get('who'), 'what': what, 'txids': [ev['txid']],\n", 'the resend trail is dropped'),
    (JSRC, "        if not self.readonly:\n            self._reconcile()\n", "        self.readonly = False\n        self._reconcile()\n",
     'a read-only journal of another run is written'),
]


def main():
    m, gj = load()
    res = kats(m, gj)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200]}")
    caught = 0
    for f, a, b, why in MUTANTS:
        s = f.read_text()
        if s.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            mm, gg = load(s.replace(a, b) if f == SRC else None, s.replace(a, b) if f == JSRC else None)
            dead = not all(ok for _, ok, _ in kats(mm, gg))
        except Exception as e:  # noqa: BLE001 — a crash is INVALID, not CAUGHT
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r35a journal census KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
