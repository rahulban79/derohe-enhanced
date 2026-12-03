#!/usr/bin/env python3
"""test_wallet_guard_r36.py — KAT for two of our own R36 code-review defects (NON-CONSENSUS; no network).

B418 (review WX-5): the r35 bounded balance decode answered an undecodable point with 0, and the wallet history sync
     booked that 0 (a full-balance Incoming or Coinbase entry, a phantom spend, a wrapped Coinbase), and the live
     balance sync published it. The fix (walletapi/daemon_communication.go, r36_history_guard.go) decodes with
     DecodeEncryptedBalance_Checked and books nothing on its error. The named checks are the subtests of the Go test
     walletapi/history_guard_r36_test.go TestR36HistoryUndecodable (a fake daemon over an in-process jrpc2 channel):
  W1  every subtest passes on the tree: prev_undecodable, cur_undecodable, changed_undecodable, changed_skips_block,
      control_decodable, balance_undecodable
B420 (review OC-3): the consensus guard's S1 prefixes skipped p2p/ and cmd/ code that writes values consensus reads.
     consensus_guard.py VALUE_FEEDERS now puts p2p/hf3_parity.go, p2p/compact_block.go and cmd/derod/readmit_r36.go
     in scope (each changed file must be its reviewed text) and FEEDER_WRITES keeps the writes in those files.
  FG1 the three feeders, as in the tree, are judged 'reviewed value feeder' and PASS; they are not counted in files[]
  FG2 one changed statement in any feeder (stubbed READ) FAILS with 'value feeder changed'
  FG3 a deleted feeder FAILS
  FG4 a Parity write in another p2p/ file, or a Mempool_Add_TX call in another cmd/ file (stubbed grep), FAILS
  FG5 the scope is exactly the OC-3 anchor files

Mutants: each undoes one part of a fix. A mutant counts as caught only when a check that owns it FAILS BY ASSERTION
(a Go subtest '--- FAIL' with no panic and a build that succeeded; a Python check returning False). A crash, a panic
or a build error is CRASH-ONLY, never a catch. Go mutants are applied with 'go test -overlay' (the tree is never
written); Python mutants load a patched copy of consensus_guard.py from a temporary directory.

  python3 -I harness/kat/test_wallet_guard_r36.py            (exit 0 = all checks ok and every mutant caught)
"""
import contextlib
import importlib.util
import io
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
GUARD = ROOT / 'harness' / 'consensus_guard.py'
DC = 'walletapi/daemon_communication.go'
HG = 'walletapi/r36_history_guard.go'
GO_TEST = 'TestR36HistoryUndecodable'
SUBTESTS = ['prev_undecodable', 'cur_undecodable', 'changed_undecodable', 'changed_skips_block', 'control_decodable',
            'balance_undecodable']
OC3_FILES = {'p2p/hf3_parity.go', 'p2p/compact_block.go', 'cmd/derod/readmit_r36.go'}  # review OC-3 anchors
GO_TIMEOUT = 900


def load(path=GUARD, tag='real'):
    spec = importlib.util.spec_from_file_location(f'consensus_guard_{tag}', path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    m.ROOT = ROOT
    return m


# ───────────────────────────── B418: the Go test ─────────────────────────────
def go_run(overlay=None):
    """(status, failed_subtests, tail): status ok | fail (assertion) | crash (build error, panic, timeout)."""
    cmd = ['nice', '-n', '15', 'go', 'test', './walletapi/', '-run', f'^{GO_TEST}$', '-count=1', '-v', '-timeout', '600s']
    if overlay:
        cmd.append(f'-overlay={overlay}')
    try:
        r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=GO_TIMEOUT)
    except subprocess.TimeoutExpired:
        return 'crash', [], 'timeout'
    out = r.stdout + r.stderr
    failed = sorted(set(re.findall(rf'--- FAIL: {GO_TEST}/(\w+)', out)))
    passed = set(re.findall(rf'--- PASS: {GO_TEST}/(\w+)', out))
    tail = ' | '.join(l.strip() for l in out.splitlines() if 'FAIL' in l or 'want' in l or 'panic' in l)[:600]
    if re.search(r'^panic:|\[build failed\]|^# github.com', out, flags=re.M) or (r.returncode != 0 and not failed):
        return 'crash', failed, tail or out[-400:]
    if r.returncode == 0 and set(SUBTESTS) <= passed:
        return 'ok', [], f'{len(passed)} subtests pass'
    return 'fail', failed, tail


def kat_w1(go_result):
    st, failed, tail = go_result
    return st == 'ok', f'{st} failed={failed} {tail}'


# ───────────────────────────── B420: the guard ─────────────────────────────
def stubbed(G, diff, read=None, grep_extra=None):
    """evaluate() with `diff` ([(status, file)]) as the only changed files; read: {file: text} over the real READ;
    grep_extra: {regex: [(file, line, text)]} added to _grep_src."""
    real_git, real_read, real_grep = G.git, G.READ, G._grep_src

    def git(*a):
        if a[0] == 'diff':
            return ''.join(f'{s}\t{f}\n' for s, f in diff)
        if a[0] in ('show', 'grep'):
            return real_git(*a)
        return ''
    G.git = git
    G.READ = (lambda f: read[f] if f in read else real_read(f)) if read else real_read
    if grep_extra:
        G._grep_src = lambda rx: real_grep(rx) + list(grep_extra.get(rx, []))
    try:
        return G.evaluate()
    finally:
        G.git, G.READ, G._grep_src = real_git, real_read, real_grep


def kat_fg1(G):
    r = stubbed(G, [('A', f) for f in sorted(OC3_FILES)])
    vf = {e['file']: e['verdict'] for e in r.get('value_feeders', [])}
    ok = (r['ok'] and set(vf) == OC3_FILES and all(v == 'reviewed value feeder' for v in vf.values())
          and not any(e['file'] in OC3_FILES for e in r['files']))
    return ok, f"ok={r['ok']} feeders={vf} violations={r['violations'][:1]}"


def kat_fg2(G):
    det, ok = [], True
    for f in sorted(OC3_FILES):
        text = (ROOT / f).read_text()
        m = re.search(r'^\s*if .+\{$', text, flags=re.M)     # the first if-statement: negate its condition
        mutated = text[:m.start()] + text[m.start():m.end()].replace('if ', 'if !(', 1)[:-1] + ') {' + text[m.end():]
        r = stubbed(G, [('M', f)], read={f: mutated})
        hit = (not r['ok']) and any(v['file'] == f and 'value feeder changed' in v['what'] for v in r['violations'])
        ok &= hit
        det.append(f"{f}:{'refused' if hit else 'PASSED'}")
    return ok, ' '.join(det)


def kat_fg3(G):
    f = 'p2p/hf3_parity.go'
    r = stubbed(G, [('D', f)], read={f: ''})
    hit = (not r['ok']) and any(v['file'] == f and 'value feeder changed' in v['what'] for v in r['violations'])
    return hit, f"ok={r['ok']} violations={[v['what'][:60] for v in r['violations']]}"


def kat_fg4(G):
    det, ok = [], True
    rx_par = next(k for k in G.FEEDER_WRITES if 'Parity' in k) if any('Parity' in k for k in G.FEEDER_WRITES) else r'\.Parity\s*=[^=]'
    rx_mp = next((k for k in G.FEEDER_WRITES if 'Mempool_Add_TX' in k), r'\.Mempool_Add_TX\(')
    for rx, hit_ in ((rx_par, ('p2p/chain_sync_x.go', 12, 't.Parity = true')),
                     (rx_mp, ('cmd/derod/other_x.go', 7, 'chain.Mempool.Mempool_Add_TX(tx, 0)'))):
        r = stubbed(G, [], grep_extra={rx: [hit_]})
        refused = (not r['ok']) and any(hit_[0] in ' '.join(v.get('where', [])) for v in r['violations'])
        ok &= refused
        det.append(f"{hit_[0]}:{'refused' if refused else 'PASSED'}")
    clean = stubbed(G, [])
    ok &= clean['ok']
    det.append(f"clean tree ok={clean['ok']}")
    return ok, ' '.join(det)


def kat_fg5(G):
    got = set(getattr(G, 'VALUE_FEEDERS', {}))
    return got == OC3_FILES, f'scope={sorted(got)}'


GUARD_KATS = [('FG1', kat_fg1), ('FG2', kat_fg2), ('FG3', kat_fg3), ('FG4', kat_fg4), ('FG5', kat_fg5)]

# Go mutants: (owner subtests, file, find, replace, defect). The first restores the whole pre-fix file, pinned to the
# last commit before the B418 fix (PRE_FIX_REV): 'git show HEAD' read the fix itself once the forensics branch was
# merged (R36 full run 11: the mutant planted nothing and was MISSED). The pinned text must lack the fix (its helper
# history_skip_undecodable).
PRE_FIX_REV = 'd604d199'
GO_MUTANTS = [
    (['prev_undecodable', 'cur_undecodable', 'changed_undecodable', 'balance_undecodable'], DC, None, PRE_FIX_REV,
     'B418 old behaviour: the committed daemon_communication.go (undecodable -> 0 in every sync path)'),
    (['prev_undecodable'], DC,
     '\tif previous_balance, err = w.DecodeEncryptedBalance_Checked(scid, previous_balance_e, 0); err != nil {\n'
     '\t\treturn w.history_skip_undecodable(scid, topo, "previous", err)\n\t}\n',
     '\tprevious_balance = w.DecodeEncryptedBalance_SCID(scid, previous_balance_e, 0)\n',
     'B418 the block previous balance is decoded unchecked (0 booked as a balance)'),
    (['cur_undecodable'], DC,
     '\tif current_balance, err = w.DecodeEncryptedBalance_Checked(scid, current_balance_e, 0); err != nil {\n'
     '\t\treturn w.history_skip_undecodable(scid, topo, "current", err)\n\t}\n',
     '\tcurrent_balance = w.DecodeEncryptedBalance_SCID(scid, current_balance_e, 0)\n',
     'B418 the block current balance is decoded unchecked (0 - previous wraps)'),
    (['changed_undecodable', 'changed_skips_block'], DC,
     '\t\t\t\t\t\tchanged_balance, derr := w.DecodeEncryptedBalance_Checked(scid, changed_balance_e, previous_balance) // r36 B418\n'
     '\t\t\t\t\t\tif derr != nil {\n'
     '\t\t\t\t\t\t\treturn w.history_skip_undecodable(scid, topo, "payload changed", derr)\n'
     '\t\t\t\t\t\t}\n',
     '\t\t\t\t\t\tchanged_balance := w.DecodeEncryptedBalance_SCID(scid, changed_balance_e, previous_balance)\n',
     'B418 the balance after a payload is decoded unchecked (phantom spend)'),
    (['changed_skips_block'], DC,
     '\t\t\t\t\t\t\treturn w.history_skip_undecodable(scid, topo, "payload changed", derr)\n',
     '\t\t\t\t\t\t\tcontinue\n',
     'B418 only the payload is skipped: the block still books the wrapped Coinbase residual'),
    (['balance_undecodable'], DC,
     '\t\t\t\tif derr != nil {\n'
     '\t\t\t\t\treturn w.balance_skip_undecodable(scid, derr)\n\t\t\t\t}\n',
     '\t\t\t\tif derr != nil {\n\t\t\t\t\tb = 0\n\t\t\t\t}\n',
     'B418 the live balance sync publishes 0 for an undecodable balance'),
    (['prev_undecodable', 'cur_undecodable', 'changed_undecodable', 'changed_skips_block'], HG,
     '\treturn nil\n}\n\n// balance_skip_undecodable', '\treturn err\n}\n\n// balance_skip_undecodable',
     'B418 an undecodable block aborts the whole history sync instead of being skipped'),
]

# Python mutants of consensus_guard.py: (owner KATs, find, replace, defect)
PY_MUTANTS = [
    (['FG1', 'FG2'], "        if f in VALUE_FEEDERS:", "        if False:",
     'B420 the original gap: value feeders outside the CONSENSUS prefixes are skipped'),
    (['FG2'], "    ok = got == spec['sha']\n", "    ok = True\n", 'B420 the reviewed pin is not compared'),
    (['FG3'], "    if not ok:\n        report['violations'].append({'file': f, 'what': f\"value feeder changed",
     "    if not ok and st != 'D':\n        report['violations'].append({'file': f, 'what': f\"value feeder changed",
     'B420 a deleted feeder passes'),
    (['FG4'], "    feeder_writes_check(report)", "    pass", 'B420 the feeder writes are not grepped'),
    (['FG4'], "if not f.startswith(CONSENSUS) and f not in allowed]", "if not f.startswith(CONSENSUS) and False]",
     'B420 a write outside the feeder files is accepted'),
    (['FG4'], ",\n                 r'\\.Mempool_Add_TX\\(': ['cmd/derod/readmit_r36.go']}", "}",
     'B420 Mempool_Add_TX callers outside cmd/derod/readmit_r36.go are not checked'),
    (['FG5', 'FG1'], "    'cmd/derod/readmit_r36.go': {'sha'", "    'cmd/derod/readmit_r36_off.go': {'sha'",
     'B420 readmit_r36.go dropped from the scope'),
]


def run_guard_kats(G):
    out = []
    for name, fn in GUARD_KATS:
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                ok, det = fn(G)
            out.append((name, 'ok' if ok else 'fail', str(det)))
        except (Exception, SystemExit) as e:                       # noqa: BLE001
            out.append((name, 'crash', f'{type(e).__name__}: {e}'))
    return out


def main(argv):
    if {'-h', '--help'} & set(argv):
        print(__doc__)
        return 0
    G = load()
    res = run_guard_kats(G)
    w1 = kat_w1(go_run())
    res.append(('W1', 'ok' if w1[0] else 'fail', w1[1]))
    for n, st, det in res:
        print(f"{'ok  ' if st == 'ok' else 'FAIL'} {n} {det[:300]}")
    n_ok = sum(st == 'ok' for _, st, _ in res)
    n_all = len(res)
    if n_ok != n_all:
        print(f'\nwallet-guard r36 KATs: {n_ok}/{n_all} ok · planted defects not run (a KAT failed)')
        return 1
    caught = 0
    total = len(GO_MUTANTS) + len(PY_MUTANTS)
    with tempfile.TemporaryDirectory(prefix='kat-walletguard-mut-') as d:
        for i, (owners, rel, find, repl, why) in enumerate(GO_MUTANTS):
            text = (ROOT / rel).read_text()
            if find is None:
                new = subprocess.run(['git', 'show', f'{repl}:{rel}'], cwd=ROOT, capture_output=True, text=True,
                                     timeout=60).stdout
                if not new or 'history_skip_undecodable' in new or new == text:   # the fix's own helper
                    print(f'  ??         {why}: the pinned pre-fix text {repl}:{rel} is missing or already fixed')
                    continue
            elif text.count(find) != 1:
                print(f'  ??         {why}: find text occurs {text.count(find)} times')
                continue
            else:
                new = text.replace(find, repl)
            mp = Path(d) / f'go_mut{i}.go'
            mp.write_text(new)
            ov = Path(d) / f'go_mut{i}.json'
            ov.write_text(json.dumps({'Replace': {str(ROOT / rel): str(mp)}}))
            st, failed, tail = go_run(str(ov))
            by_assert = [o for o in owners if o in failed] if st == 'fail' else []
            verdict = 'caught' if by_assert else ('CRASH-ONLY' if st == 'crash' else 'MISSED')
            caught += verdict == 'caught'
            print(f'  {verdict:<10} {why}  [assert {",".join(by_assert) or "-"}; failed {",".join(failed) or "-"}]')
        text = GUARD.read_text()
        for i, (owners, find, repl, why) in enumerate(PY_MUTANTS):
            if text.count(find) != 1:
                print(f'  ??         {why}: find text occurs {text.count(find)} times')
                continue
            p = Path(d) / f'guard_mut{i}.py'
            p.write_text(text.replace(find, repl))
            try:
                r = run_guard_kats(load(p, f'mut{i}'))
            except Exception as e:                                  # noqa: BLE001
                r = [('load', 'crash', str(e))]
            st = {n: s for n, s, _ in r}
            by_assert = [o for o in owners if st.get(o) == 'fail']
            crashed = sorted(n for n, s in st.items() if s == 'crash')
            verdict = 'caught' if by_assert else ('CRASH-ONLY' if crashed else 'MISSED')
            caught += verdict == 'caught'
            print(f'  {verdict:<10} {why}  [assert {",".join(by_assert) or "-"}; crash {",".join(crashed) or "-"}]')
    print(f'\nwallet-guard r36 KATs: {n_ok}/{n_all} ok · planted defects caught {caught}/{total}')
    return 0 if caught == total else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
