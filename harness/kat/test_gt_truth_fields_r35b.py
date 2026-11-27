#!/usr/bin/env python3
"""test_gt_truth_fields_r35b.py — KAT: record and page truthfulness (R35 GT-B154, R35-GT29;
harness/gametheory/gt_status.py pool_state / wallets_block, harness/gametheory/gt_announce.py k1_span / outside_span /
cite / rule_problems, harness/gametheory/cycle_from_earn.py reconcile / summarise / clear_blocker,
playbooks/gt_earn.py wallet_mature, cmd/gt-wallet/main.go balanceReport). Offline: records are fixtures in a temp dir;
the Go part runs `go test` with -overlay (the work tree is never written).

  T1 field map: km<e> (the top key's count) is top_key_miniblocks; member_miniblocks and credited_miniblocks are the
     sum of w<e>_<tag> over every member of THAT epoch; census_miniblocks is kn<e>
  T2 wallets_block: a wallet whose balance was not read keeps None and makes the balance total None (named)
  T3 gt_announce: K1 spans its round's run envelope, outside spans its recorded actions to the read height; a figure
     without a span is cited 'at height h'; an aggregate with from >= upto is refused; the committed draft has no
     'heights h–h' single-point range
  T4 cycle_from_earn: without the non-mining flows the reconciliation is None (never False by construction); with the
     flows of the counter's scope it is True / False; flows of another scope are not used; the blocker is cleared when
     every step is measured and names the next step otherwise
  T5 gt_earn.wallet_mature: a non-zero exit, no JSON, mature null, connected/synced false -> None; a read -> its int
  T6 gt-wallet balanceReport (go test TestR35GTWalletBalanceUnknownIsNotZero) passes, and its Go mutants are caught
Planted defects: member_miniblocks back to km; credits of every epoch summed; an unknown balance totalled as 0; K1 a
single point again; the single-point check dropped; a point cited as a range; outside actions ignored; an unknown
reconciliation reported False; flows of another scope used; the stale blocker kept; a failed gt-wallet read taken as 0;
connected false ignored; (Go) the not-connected case dropped; (Go) mature set before the unknown checks.
  python3 -I harness/kat/test_gt_truth_fields_r35b.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, json, os, re, subprocess, sys, tempfile, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
TMP = Path(tempfile.mkdtemp(prefix='kat_truth_'))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), DERO_RECORD_OUTBOX=str(TMP / 'box'))
F = {'st': ROOT / 'harness/gametheory/gt_status.py', 'an': ROOT / 'harness/gametheory/gt_announce.py',
     'ce': ROOT / 'harness/gametheory/cycle_from_earn.py', 'ea': ROOT / 'playbooks/gt_earn.py'}
GO = ROOT / 'cmd/gt-wallet/main.go'
for sub in ('playbooks', 'harness/gametheory'):
    if str(ROOT / sub) not in sys.path:
        sys.path.insert(0, str(ROOT / sub))


def load(key, src):
    p = F[key]
    spec = importlib.util.spec_from_file_location(f'ktr_{key}_{uuid.uuid4().hex[:6]}', p)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(p)
    exec(compile(src, str(p), 'exec'), m.__dict__)
    return m


def guard(fn):
    try:
        return fn()
    except Exception as ex:  # noqa: BLE001
        return False, f'CRASH {type(ex).__name__}: {ex}'


TA, TB, TC = 'a1' * 8, 'b2' * 8, 'c3' * 8


def kats(src):
    out = []
    st = load('st', src['st'])

    def t1():
        sv = {'epochlen': '400', 'grace': '20', 'ver': '3', 'P0_10': '1000', 'P10': '500', 'TW10': '500',
              'km10': '7', 'kn10': '20', f'w10_{TA}': '3', f'w10_{TB}': '2', f'W10_{TA}': '300', f'W10_{TB}': '200',
              f'w11_{TC}': '9', 'P0_11': '1', 'TW11': '900', 'km11': '9', 'kn11': '9'}
        ps = st.pool_state(sv, 0, 4100, {'m1': TA, 'm2': TB})
        e = next(x for x in ps['epochs'] if x['epoch'] == 10)
        ok = (e['top_key_miniblocks'] == 7 and e['credited_miniblocks'] == 5 and e['member_miniblocks'] == 5
              and e['census_miniblocks'] == 20)
        return ok, {k: e.get(k) for k in ('top_key_miniblocks', 'credited_miniblocks', 'member_miniblocks', 'census_miniblocks')}
    out.append(('T1',) + tuple(guard(t1)))

    def t2():
        rows, tot = st.wallets_block({'m1': TA, 'm2': TB}, {'m1': 100, 'm2': None}, {'m1': 5, 'm2': 6})
        rows2, tot2 = st.wallets_block({'m1': TA, 'm2': TB}, {'m1': 100, 'm2': 50}, {'m1': 5})
        ok = (rows[1]['balance'] is None and tot['balance'] is None and tot['balance_unknown'] == ['m2']
              and tot2['balance'] == 150 and tot2['balance_unknown'] == [])
        return ok, (tot, tot2)
    out.append(('T2',) + tuple(guard(t2)))

    an = load('an', src['an'])

    def t3():
        omv = {'height': 9000, 'runs': [{'round': 'R34', 'from_h': 8000, 'upto_h': 8100}, {'round': 'R34', 'from_h': 8500, 'upto_h': 8990},
                                        {'round': 'R33', 'from_h': 100, 'upto_h': 200}]}
        k = an.k1_span(omv, {'round': 'R34'})
        kp = an.k1_span({'height': 9000}, {'round': 'R34'})
        ext = {'height': 9500, 'externals': [{'actions': [{'height': 8700, 'from_h': 8600}, {'height': 8800}]}]}
        o, op = an.outside_span(ext), an.outside_span({'height': 9500, 'externals': []})
        pt = an.cite({'record': 'r', 'from': 9500, 'upto': 9500, 'aggregate': False})
        rg = an.cite({'record': 'r', 'from': 8600, 'upto': 9500, 'aggregate': True})
        bad = an.rule_problems('x', [], None, figs={'k1': {'from': 9000, 'upto': 9000, 'aggregate': True}})
        good = an.rule_problems('x', [], None, figs={'k1': {'from': 8000, 'upto': 8990, 'aggregate': True},
                                                       'opset': {'from': 9500, 'upto': 9500, 'aggregate': False}})
        draft = (ROOT / 'gametheory/ANNOUNCE_DRAFT.md').read_text()
        single = [m.group(0) for m in re.finditer(r'heights ([\d,]+)–([\d,]+)', draft) if m.group(1) == m.group(2)]
        ok = (k == {'from': 8000, 'upto': 8990, 'aggregate': True} and kp == {'from': 9000, 'upto': 9000, 'aggregate': False}
              and o == {'from': 8600, 'upto': 9500, 'aggregate': True} and op['aggregate'] is False
              and pt.endswith('at height 9,500)') and 'heights 8,600–9,500' in rg and bad and not good and not single)
        return ok, (k, kp, o, op, pt, rg, bad, good, single)
    out.append(('T3',) + tuple(guard(t3)))

    ce = load('ce', src['ce'])

    def t4():
        rows = [{'kind': 'registered', 'wallets': ['m1', 'm2'], 'ts': '2026-11-20T00:00:00-08:00'},
                {'kind': 'earn_tick', 'ts': '2026-11-20T00:00:00-08:00', 'chain_credited': {'m1': 0, 'm2': 0}, 'from_height': 500},
                {'kind': 'earn_balances', 'ts': '2026-11-20T01:00:00-08:00', 'from_height': 500,
                 'wallet_balance': {'m1': 130000, 'm2': 9000}, 'chain_credited': {'m1': 30000, 'm2': 3000}}]
        s0 = ce.summarise(rows)
        fl = {'m1': {'from_height': 500, 'opening': 110000, 'received': 0, 'spent': 10000},
              'm2': {'from_height': 500, 'opening': 0, 'received': 0, 'spent': 0}}
        s1 = ce.summarise(rows, fl)
        s2 = ce.summarise(rows, {w: dict(v, from_height=1) for w, v in fl.items()})
        steps = {s: {'status': 'measured', 'evidence': 'x'} for s in ce.CYCLE}
        c_all = ce.clear_blocker({'blocker': 'IN PROGRESS: the earn run (2026-11-15)', 'steps': steps})
        c_one = ce.clear_blocker({'blocker': 'old', 'steps': dict(steps, roles_funded={'status': 'pending', 'blocker': 'fund'})})
        ok = (s0['balance_matches_chain'] == {'m1': None, 'm2': None} and s0['counter_from_height'] == 500
              and s1['balance_matches_chain'] == {'m1': True, 'm2': False} and s1['balance_reconciliation']['m2']['delta'] == 6000
              and s2['balance_matches_chain'] == {'m1': None, 'm2': None}
              and c_all['blocker'] is None and c_one['blocker'] == 'fund')
        return ok, (s0['balance_matches_chain'], s1['balance_matches_chain'], s2['balance_matches_chain'], c_all['blocker'], c_one['blocker'])
    out.append(('T4',) + tuple(guard(t4)))

    ea = load('ea', src['ea'])

    def t5():
        got = [ea.wallet_mature(1, '{"mature": 0}'), ea.wallet_mature(0, ''), ea.wallet_mature(0, '{"mature": null}'),
               ea.wallet_mature(0, '{"mature": 5, "connected": false}'), ea.wallet_mature(0, '{"mature": 5, "synced": false}'),
               ea.wallet_mature(0, 'noise\n{"mature": 123, "connected": true, "synced": true}'), ea.wallet_mature(0, '{"mature": true}')]
        return got == [None, None, None, None, None, 123, None], got
    out.append(('T5',) + tuple(guard(t5)))
    return out


GO_TEST = 'TestR35GTWalletBalanceUnknownIsNotZero'


def go_test(overlay_src=None):
    """rc of the gt-wallet balanceReport test; overlay_src replaces main.go for the compiler only (go test -overlay)"""
    argv = ['nice', '-n', '15', 'go', 'test', './cmd/gt-wallet/', '-run', GO_TEST, '-count=1']
    if overlay_src is not None:
        mf = TMP / f'main_{uuid.uuid4().hex[:6]}.go'
        mf.write_text(overlay_src)
        ov = TMP / f'overlay_{uuid.uuid4().hex[:6]}.json'
        ov.write_text(json.dumps({'Replace': {str(GO): str(mf)}}))
        argv[4:4] = [f'-overlay={ov}']
    r = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True, timeout=900)
    return r.returncode, (r.stdout + r.stderr)[-300:]


MUTANTS = [
    ('st', "'credited_miniblocks': credited_miniblocks(sv, e), 'member_miniblocks': credited_miniblocks(sv, e),",
     "'credited_miniblocks': credited_miniblocks(sv, e), 'member_miniblocks': iv(sv.get(f'km{e}')) or 0,", 'member_miniblocks back to km'),
    ('st', "bool(m) and int(m.group(1)) == e", "bool(m)", 'credits of every epoch summed'),
    ('st', "    tot = {'balance': None if unk else sum(int(wb[w]) for w in tagmap),",
     "    tot = {'balance': sum(int(wb.get(w) or 0) for w in tagmap),", 'an unknown balance totalled as 0'),
    ('an', "        return {'from': int(omv['height']), 'upto': int(omv['height']), 'aggregate': False}\n    return {'from': min(",
     "        return {'from': int(omv['height']), 'upto': int(omv['height']), 'aggregate': False}\n    return {'from': max(",
     'K1 a single point again'),
    ('an', "        if f.get('aggregate') and int(f['from']) >= int(f['upto']):", "        if False:", 'the single-point check dropped'),
    ('an', "    if f.get('aggregate') is False or f['from'] == f['upto']:", "    if False:", 'a point cited as a range'),
    ('an', "    if not hs:\n        return {'from': h,", "    if True:\n        return {'from': h,", 'outside actions ignored'),
    ('ce', "        r.update(ok=None, why=", "        r.update(ok=False, why=", 'an unknown reconciliation reported False'),
    ('ce', "isinstance(flow, dict) and flow.get('from_height') == from_height", "isinstance(flow, dict)", 'flows of another scope used'),
    ('ce', "    cyc['blocker'] = None if nxt is None else", "    cyc['blocker'] = cyc.get('blocker') if nxt is None else", 'the stale blocker kept'),
    ('ea', "    if rc != 0:\n        return None", "    if rc != 0:\n        return 0", 'a failed gt-wallet read taken as 0'),
    ('ea', "d.get('connected') is False or d.get('synced') is False", "d.get('synced') is False", 'connected false ignored'),
]
GO_MUTANTS = [
    ("\tcase !connected:\n\t\treturn rep, errors.New(\"balance unknown: the daemon never connected\")\n", "",
     '(Go) the not-connected case dropped'),
    ("\t\t\"height\": height, \"mature\": nil, \"locked\": nil}", "\t\t\"height\": height, \"mature\": mature, \"locked\": locked}",
     '(Go) mature set before the unknown checks'),
]


def main():
    base = {k: p.read_text() for k, p in F.items()}
    res = kats(base)
    rc, tail = go_test()
    res.append(('T6', rc == 0, f'go test rc {rc}' + ('' if rc == 0 else f': {tail}')))
    for k, ok, d in res:
        print(f"{'ok  ' if ok is True else 'FAIL'} {k} {str(d)[:240] if d else ''}")
    caught, total = 0, len(MUTANTS) + len(GO_MUTANTS)
    for key, a, b, why in MUTANTS:
        if base[key].count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            r = kats(dict(base, **{key: base[key].replace(a, b)}))
        except Exception as e:  # noqa: BLE001 — a crash is INVALID, not CAUGHT
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        bad = [(k, d) for k, ok, d in r if ok is not True]
        if bad and all(str(d).startswith('CRASH') for _, d in bad):
            print(f'  INVALID  {why}: crash {bad[0][1][:120]}')
            continue
        caught += bool(bad)
        print(f"  {'caught  ' if bad else 'SURVIVED'} {why}")
    gsrc = GO.read_text()
    for a, b, why in GO_MUTANTS:
        if gsrc.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        rc, tail = go_test(gsrc.replace(a, b))
        if 'build failed' in tail or '[setup failed]' in tail:
            print(f'  INVALID  {why}: {tail[-120:]}')
            continue
        caught += rc != 0
        print(f"  {'caught  ' if rc != 0 else 'SURVIVED'} {why}")
    good = all(ok is True for _, ok, _ in res) and caught == total
    print(f'r35b truth-fields KATs: {sum(ok is True for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{total}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
