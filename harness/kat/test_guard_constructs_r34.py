#!/usr/bin/env python3
"""KATs for the r34 consensus_guard constructs (dvm-perf, D-GT-36) and the globals/ scope (INF-H11).

GR1 the tree: guard PASS; every dvm-r34-* and globals-* construct is used; globals/ is in CONSENSUS.
GR2 each dvm-r34 / globals construct is load-bearing: with it removed from ALLOWED the guard FAILS (dvm-r34-perf-helpers
    carries only the pin of the new file: GR3 and GR10 cover it).
GR3 pinned: one changed statement in dvm/r34_perf.go (stubbed READ) FAILS (the pin), though the file is otherwise allowed.
GR4 an extra state change beside the constructs in dvm/dvm.go (`r34Legacy = true` in production code) FAILS, both as
    residue and through the `assigned` hook.
GR5 writers: a stubbed write into a parsed Function outside the parser (blockchain/x.go in Foo) FAILS writers_ok.
GR6 identity: a construct naming a proof test that does not exist FAILS.
GR7 scope: the dvm/sc.go P2 diff fed under dvm/dvm_store.go FAILS (the entry is scoped to its file).
GR8 no_consensus_callers: a stubbed caller of globals.ParseAmount inside blockchain/ FAILS.
GR9 grep_absent: a stubbed read of recovered_panics_total inside dvm/ FAILS.
GR10 a helper identifier used on a line that is not part of any construct (stubbed dvm/dvm_store.go) FAILS.
Each negative case stubs git/READ or a grep helper; the live tree is never written.
  python3 -I harness/kat/test_guard_constructs_r34.py   (exit 0 = every case behaves)
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import consensus_guard as G

R34 = sorted(k for k in G.ALLOWED if k.startswith(('dvm-r34-', 'globals-')))


def run_with(files, new_text, old_text, status='M'):
    """evaluate() on a stubbed tree: `files` changed; READ gives new_text[f], git show gives old_text[f]"""
    real_git, real_read = G.git, G.READ

    def git(*a):
        if a[0] == 'diff':
            return ''.join(f'{status}\t{f}\n' for f in files)
        if a[0] == 'show':
            return old_text.get(a[1].split(':', 1)[1], '')
        if a[0] == 'grep':
            return real_git(*a)
        return ''
    G.git, G.READ = git, (lambda f: new_text[f] if f in new_text else real_read(f))
    try:
        return G.evaluate()
    finally:
        G.git, G.READ = real_git, real_read


def main():
    bad = []

    def case(name, cond, detail=''):
        print(f"  {'ok ' if cond else 'BAD'} {name} {detail}")
        if not cond:
            bad.append(name)

    base = G.evaluate.__defaults__[0]
    r = G.evaluate()
    used = set(r['allowed_used'])
    case('GR1 tree PASS, every r34 construct used, globals/ guarded',
         r['ok'] and set(R34) <= used and 'globals/' in G.CONSENSUS, f"ok={r['ok']} unused={sorted(set(R34) - used)}")

    files = {}
    for name in R34:
        for f in G.ALLOWED[name].get('files', []):
            files[f] = name
    old = {f: G.git('show', f'{base}:{f}') for f in files}
    new = {f: G.READ(f) for f in files}
    for name in R34:
        if name == 'dvm-r34-perf-helpers':
            continue  # carries only the pin of the new helper file: GR3 proves it, GR10 the use check
        saved = G.ALLOWED.pop(name)
        try:
            rr = run_with(saved.get('files', []), new, old)
            case(f'GR2 {name} is load-bearing', not rr['ok'], f"ok={rr['ok']}")
        finally:
            G.ALLOWED[name] = saved

    # GR3: the pin
    src = new['dvm/r34_perf.go']
    mut = src.replace('r34SCCacheMax     = 128', 'r34SCCacheMax     = 129', 1)
    rr = run_with(['dvm/r34_perf.go'], {'dvm/r34_perf.go': mut}, {}, 'A')
    case('GR3 a changed statement in the pinned helper FAILS', mut != src and not rr['ok'],
         str([v['what'] for v in rr['violations']])[:160])

    # GR4: an extra assignment of the legacy switch in production code
    d = new['dvm/dvm.go']
    mut = d.replace('	dvm.Locals = map[string]Variable{}\n', '	dvm.Locals = map[string]Variable{}\n	r34Legacy = true\n', 1)
    rr = run_with(['dvm/dvm.go'], {'dvm/dvm.go': mut}, {'dvm/dvm.go': old['dvm/dvm.go']})
    case('GR4 an extra r34Legacy assignment in dvm.go FAILS', mut != d and not rr['ok'],
         str([v['what'] for v in rr['violations']])[:160])

    # GR5: writers
    real = G._grep_src
    G._grep_src = lambda rx: [('blockchain/x.go', 3, 'fn.Lines[7] = nil')]
    real_enc = G.enclosing
    G.enclosing = lambda f, ln: 'Foo'
    try:
        ok, seen, badw = G.writers_ok(G.R34_WRITERS)
    finally:
        G._grep_src, G.enclosing = real, real_enc
    case('GR5 a write into a parsed Function outside the parser FAILS', not ok and badw == ['blockchain/x.go:3 in Foo'], str(badw))

    # GR6: identity
    saved = G.ALLOWED['dvm-r34-p7-lower-memo']['identity']
    G.ALLOWED['dvm-r34-p7-lower-memo']['identity'] = saved + ['dvm:TestR34NoSuchProof']
    try:
        rr = run_with(['dvm/dvm_functions.go'], new, old)
    finally:
        G.ALLOWED['dvm-r34-p7-lower-memo']['identity'] = saved
    case('GR6 a missing identity proof test FAILS', not rr['ok'], str([v['what'] for v in rr['violations']])[:160])

    # GR7: scope
    rr = run_with(['dvm/dvm_store.go'], {'dvm/dvm_store.go': new['dvm/sc.go']}, {'dvm/dvm_store.go': old['dvm/sc.go']})
    case('GR7 the sc.go constructs under another file name FAIL', not rr['ok'], f"ok={rr['ok']}")

    # GR8: no_consensus_callers
    real_callers = G.callers
    G.callers = lambda n: [('blockchain/x.go', 9, 'Bar')] if n == 'ParseAmount' else real_callers(n)
    try:
        rr = run_with(['globals/globals.go'], new, old)
    finally:
        G.callers = real_callers
    case('GR8 a consensus caller of ParseAmount FAILS', not rr['ok'], str([v['what'] for v in rr['violations']])[:160])

    # GR9: grep_absent
    G._grep_src = lambda rx: ([('dvm/x.go', 4, 'metrics.Get("recovered_panics_total")')] if 'recovered_panics' in rx else real(rx))
    try:
        rr = run_with(['globals/globals.go'], new, old)
    finally:
        G._grep_src = real
    case('GR9 a consensus read of the panic counter FAILS', not rr['ok'], str([v['what'] for v in rr['violations']])[:160])

    # GR10: a helper identifier used outside every construct
    real_run = G.subprocess.run

    def fake_run(cmd, *a, **k):
        res = real_run(cmd, *a, **k)
        if cmd[:2] == ['grep', '-rn'] and cmd[2] == r'\bparseSCCached\b':
            res.stdout += './dvm/dvm_store.go:12:\tsc, _, _ := parseSCCached(src)\n'
        return res
    G.subprocess.run = fake_run
    try:
        rr = run_with(['dvm/r34_perf.go'], {}, {}, 'A')
    finally:
        G.subprocess.run = real_run
    case('GR10 a helper used outside the constructs FAILS', not rr['ok'], str([v['what'] for v in rr['violations']])[:160])

    print('test_guard_constructs_r34:', 'PASS' if not bad else f'FAIL {bad}')
    return 0 if not bad else 1


if __name__ == '__main__':
    sys.exit(main())
