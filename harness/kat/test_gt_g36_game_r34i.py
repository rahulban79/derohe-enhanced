#!/usr/bin/env python3
"""test_gt_g36_game_r34i.py — KAT: the audit file G36 reads holds a mainnet GAME cycle's audit only (R34 GT-B121,
pipeline run 5l, 2026-11-23: r33 3c wrote harness/runtime/gt_cycle_audit_mainnet.json for every record of a run that has
a prize contract, so the five audit-only cycles of r34e-mainnet-v4 (rounds 0, prize not played) overwrote the settled
game's audit (20261121T010441, 5/5 genuine rounds) and the project stage failed G36; harness/gametheory/cycle_audit.py).
Offline: the chain side, the audit and the contract reads are fakes; OUT and ROOT point into a temp dir.

  A1 a mainnet record that played the prize game: OUT written, and the per-record audit
  A2 an audit-only mainnet record of the same run (rounds [], prize not played): OUT untouched, per-record audit written
  A3 g36_game: no prize contract, a sim network, rounds without the prize played, a missing sum_check -> False
  R35 B390 (code-review CR-5): a PLAYED cycle is G36's input only when its own audit proves it
  A4 g36_game: played but not settled / no genuine round / genuine_rounds not a list / sum_check.ok False or not True -> False
  A5 an all-solo played mainnet record (rounds, prize played, game_settled False): OUT untouched, per-record audit written
  A6 an unbalanced played mainnet record (sum_check.ok False): OUT untouched, per-record audit written
  A7 the committed G36 file (harness/runtime/gt_cycle_audit_mainnet.json) still qualifies under the stricter rule
Planted defects: the r33 3c rule back (prize contract alone); the network check dropped; the per-record write dropped;
  R35: game_settled dropped; genuine_rounds non-empty dropped; sum_check.ok dropped; the whole proof dropped.
  python3 -I harness/kat/test_gt_g36_game_r34i.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import contextlib, importlib.util, io, json, os, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/gametheory/cycle_audit.py'
TMP = Path(tempfile.mkdtemp(prefix='kat_g36game_'))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), DERO_RECORD_OUTBOX=str(TMP / 'box'))

GAME = {'rounds': [{'round': 1}], 'genuine_rounds': [1], 'game_settled': True, 'sum_check': {'ok': True, 'not_played': []}}
SOLO = {'rounds': [{'round': 1, 'entrants': 1}], 'genuine_rounds': [], 'solo_rounds': [1], 'game_settled': False,
        'sum_check': {'ok': True, 'not_played': []}}
UNBALANCED = {'rounds': [{'round': 1}], 'genuine_rounds': [1], 'game_settled': True, 'sum_check': {'ok': False, 'not_played': []}}
LIVE = ROOT / 'harness/runtime/gt_cycle_audit_mainnet.json'
AUDIT_ONLY = {'rounds': [], 'genuine_rounds': [], 'game_settled': False,
              'sum_check': {'ok': True, 'not_played': ['attest', 'prize', 'service']}}


def load(src=None):
    for sub in ('playbooks', 'harness/gametheory'):
        if str(ROOT / sub) not in sys.path:
            sys.path.insert(0, str(ROOT / sub))
    spec = importlib.util.spec_from_file_location(f'kg36_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


def run(m, result, net='mainnet'):
    import gtlib
    tree = TMP / uuid.uuid4().hex[:6]
    (tree / 'harness/runtime').mkdir(parents=True)
    rdir = gtlib.GT_HOME / 'runs' / 'kat-g36'
    rdir.mkdir(parents=True, exist_ok=True)
    (rdir / 'state.json').write_text(json.dumps({'scids': {'prize': 'ab' * 32}}))
    (rdir / 'events.jsonl').write_text('')
    stem = uuid.uuid4().hex[:6]
    rec = tree / 'harness/runtime' / f'gt_cycle_mainnet_{stem}.json'
    rec.write_text(json.dumps({'network': net, 'run': 'kat-g36', 'wallets': [], 'measured_at': '2026-11-23T00:00:00'}))
    m.ROOT, m.OUT = tree, tree / 'harness/runtime/gt_cycle_audit_mainnet.json'
    m.chain_floor = lambda *a, **k: 7498540
    m.wallet_addresses = lambda names, n: {}
    m.external_flows = lambda n, r: None
    m.audit = lambda *a, **k: json.loads(json.dumps(result))
    m._scread = lambda: type('S', (), {'read_vars': staticmethod(lambda *a, **k: {'stringkeys': {}})})()
    with contextlib.redirect_stdout(io.StringIO()):
        rc = m.main(['--record', str(rec), '--write', '--no-metrics', '--network', net])
    per = tree / 'harness/runtime' / f'gt_cycle_audit_mainnet_{stem}.json'
    return rc, m.OUT.exists(), per.exists()


def kats(m):
    out = []
    a1 = run(m, GAME)
    out.append(('A1', a1 == (0, True, True), a1))
    a2 = run(m, AUDIT_ONLY)
    out.append(('A2', a2 == (0, False, True), a2))
    g = m.g36_game
    sc = 'ab' * 32
    cases = [g(None, 'mainnet', GAME), g(sc, 'sim', GAME), g(sc, 'mainnet', {'rounds': [1], 'sum_check': {'not_played': ['prize']}}),
             g(sc, 'mainnet', {'rounds': [1]}), g(sc, 'mainnet', GAME)]
    out.append(('A3', cases == [False, False, False, False, True], cases))
    # A4: each proof part alone refuses (the rest of GAME kept); the GAME itself passes
    vary = lambda **k: {**GAME, **k}                                    # noqa: E731
    c4 = [g(sc, 'mainnet', vary(game_settled=False)), g(sc, 'mainnet', vary(game_settled='true')),
          g(sc, 'mainnet', vary(genuine_rounds=[])), g(sc, 'mainnet', vary(genuine_rounds=None)),
          g(sc, 'mainnet', vary(genuine_rounds='1')),
          g(sc, 'mainnet', vary(sum_check={'ok': False, 'not_played': []})),
          g(sc, 'mainnet', vary(sum_check={'ok': 1, 'not_played': []})),
          g(sc, 'mainnet', vary(sum_check={'not_played': []})), g(sc, 'mainnet', SOLO), g(sc, 'mainnet', UNBALANCED),
          g(sc, 'mainnet', GAME)]
    out.append(('A4', c4 == [False] * 10 + [True], c4))
    a5 = run(m, SOLO)
    out.append(('A5', a5 == (0, False, True), a5))
    a6 = run(m, UNBALANCED)
    out.append(('A6', a6 == (0, False, True), a6))
    try:
        live = json.loads(LIVE.read_text())
        a7 = (g(sc, 'mainnet', live), live.get('record'), live.get('genuine_rounds'), (live.get('sum_check') or {}).get('ok'))
    except (OSError, ValueError) as e:
        a7 = (False, f'{type(e).__name__}')
    out.append(('A7', a7[0] is True, a7))
    return out


MUTANTS = [("    return bool(scid) and net == 'mainnet' and bool(out.get('rounds')) and played and proven\n",
            "    return bool(scid) and net == 'mainnet'\n", 'the r33 3c rule back (prize contract alone)'),
           ("    return bool(scid) and net == 'mainnet' and bool(out.get('rounds')) and played and proven\n",
            "    return bool(scid) and bool(out.get('rounds')) and played and proven\n", 'the network check dropped'),
           ("        (ROOT / 'harness/runtime' / ('gt_cycle_audit_' + Path(rec['_path']).stem.replace('gt_cycle_', '') + '.json')).write_text(text + '\\n')\n",
            "        pass\n", 'the per-record write dropped'),
           ("    proven = out.get('game_settled') is True and isinstance",
            "    proven = True and isinstance", 'R35: game_settled dropped'),
           ("        and bool(out.get('genuine_rounds')) and (out.get('sum_check') or {}).get('ok') is True\n",
            "        and (out.get('sum_check') or {}).get('ok') is True\n", 'R35: genuine_rounds non-empty dropped'),
           ("and bool(out.get('genuine_rounds')) and (out.get('sum_check') or {}).get('ok') is True\n",
            "and bool(out.get('genuine_rounds'))\n", 'R35: sum_check.ok dropped'),
           ("bool(out.get('rounds')) and played and proven\n", "bool(out.get('rounds')) and played\n",
            'R35: the whole proof dropped (the r34 rule back)')]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200]}")
    src = SRC.read_text()
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(load(src.replace(a, b))))
        except Exception as e:
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34i+r35 G36 game-cycle audit KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
