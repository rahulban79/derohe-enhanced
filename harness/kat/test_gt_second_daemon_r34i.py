#!/usr/bin/env python3
"""test_gt_second_daemon_r34i.py — KAT: node 2 is the default second daemon of the sentinel response on mainnet, and
the gt_cycle turnstile SCID list is exported for node2_check --scids outside the repository (R34 GT-B89, D-GT-75,
2026-11-22: --second-daemon defaulted to none, and node2_check's A4 needed a --scids file nothing wrote). Offline: a
fake audit_tasks for sentinel_respond (no node is read), temp dirs; nothing is written to the tree.

  D1 sentinel_respond.second_daemon_of: unset -> 127.0.0.1:20102 on mainnet, None on sim; 'none' -> None; a given
     host:port is kept
  D2 sentinel_respond.main --dry-run: the record's status names second_daemon 127.0.0.1:20102 on mainnet by default,
     None with --second-daemon none and on sim
  D3 gt_cycle.export_target: mainnet without the flag -> the default path; sim without it -> None; 'none' -> None
  D4 gt_cycle.export_scids writes outside the repo (mode 0600) and node2_check.read_scids reads back the same sorted
     list; the default path is <GT_HOME>/../private/node2_scids.txt; a path inside the repository (a temp stand-in
     root, so a mutant cannot write the tree) is refused and nothing is written; an empty or malformed list is refused
  D5 Cycle.export_turnstile on mainnet writes the export and logs only n + sha256; on sim it writes nothing
  D6 the audit round's task-3/6 step calls export_turnstile right after building the turnstile list (source wiring)
Planted defects: the mainnet default dropped; main ignores second_daemon_of; the repository check dropped; the
export skipped; the audit round without the export call; the export target ignores mainnet.
  python3 -I harness/kat/test_gt_second_daemon_r34i.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import contextlib, importlib.util, io, json, os, sys, tempfile, types, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
TMP = Path(tempfile.mkdtemp(prefix='kat_seconddaemon_'))
os.environ.update(GT_HOME=str(TMP / 'home'), GT_WALLETS=str(TMP / 'w'), DERO_RECORD_OUTBOX=str(TMP / 'box'))
sys.path.insert(0, str(ROOT / 'playbooks'))
sys.path.insert(0, str(ROOT / 'harness/gametheory'))
import gtlib  # noqa: E402

F = {'sr': ROOT / 'playbooks/sentinel_respond.py', 'cy': ROOT / 'playbooks/gt_cycle.py',
     'n2': ROOT / 'harness/gametheory/node2_check.py'}
S = ['ab' * 32, 'cd' * 32]


def load(key, src):
    p = F[key]
    spec = importlib.util.spec_from_file_location(f'ksd_{key}_{uuid.uuid4().hex[:6]}', p)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(p)
    exec(compile(src, str(p), 'exec'), m.__dict__)
    return m


def fake_at():
    class Rpc:
        def __init__(self, url=None):
            self.url = url

        def __call__(self, m, p=None):
            if m == 'DERO.GetInfo':
                return {'height': 7930500, 'topoheight': 7930500}
            raise KeyError(m)
    return types.SimpleNamespace(RI=types.SimpleNamespace(Rpc=Rpc), SETTLE=8)


def sr_main(sr, args, td):
    v = Path(td) / 'verify.json'
    v.write_text(json.dumps({'rounds': []}))
    out = Path(td) / f'resp_{uuid.uuid4().hex[:6]}.json'
    saved = sys.modules.get('audit_tasks')
    sys.modules['audit_tasks'] = fake_at()
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            rc = sr.main(['--from-verify', str(v), '--dry-run', '--out', str(out)] + args)
    finally:
        if saved is not None:
            sys.modules['audit_tasks'] = saved
        else:
            sys.modules.pop('audit_tasks', None)
    return rc, (json.loads(out.read_text())['status'].get('second_daemon', 'absent') if out.exists() else 'no record')


def kats(src):
    out = []
    sr = load('sr', src['sr'])
    d1 = [sr.second_daemon_of(None, 'mainnet'), sr.second_daemon_of(None, 'sim'), sr.second_daemon_of('none', 'mainnet'),
          sr.second_daemon_of('127.0.0.1:47102', 'sim')]
    out.append(('D1', d1 == ['127.0.0.1:20102', None, None, '127.0.0.1:47102'], d1))
    with tempfile.TemporaryDirectory(prefix='kat_sd_') as td:
        d2 = [sr_main(sr, [], td), sr_main(sr, ['--second-daemon', 'none'], td), sr_main(sr, ['--network', 'sim'], td)]
    out.append(('D2', [x[1] for x in d2] == ['127.0.0.1:20102', None, None] and all(x[0] == 0 for x in d2), d2))
    cy = load('cy', src['cy'])
    d3 = [cy.export_target(types.SimpleNamespace(network='mainnet')), cy.export_target(types.SimpleNamespace(network='sim')),
          cy.export_target(types.SimpleNamespace(network='mainnet', export_scids='none')),
          cy.export_target(types.SimpleNamespace(network='sim', export_scids='/x/y'))]
    out.append(('D3', d3 == ['default', None, None, '/x/y'], d3))
    n2 = load('n2', src['n2'])
    with tempfile.TemporaryDirectory(prefix='kat_sd_') as td:
        f = Path(td) / 'p' / 'scids.txt'
        tr = cy.export_scids([S[1], S[0].upper(), S[1]], f)
        back = n2.read_scids(f)
        mode = oct(f.stat().st_mode & 0o777)
        dflt = cy.scids_export_path(None, home=Path(td) / 'home')
        repo = Path(td) / 'repo'                    # a stand-in repository root: a mutant can never write the tree
        inside = repo / 'harness/runtime' / 'kat_r34i_scids.txt'
        try:
            cy.export_scids(S, inside, root=repo)
            r_in = 'written'
        except ValueError:
            r_in = 'refused'
        r_in_left = inside.exists()
        if r_in_left:
            inside.unlink()
        bad = []
        for ids in ([], ['zz' * 32], ['ab' * 31]):
            try:
                cy.export_scids(ids, Path(td) / 'q.txt')
                bad.append('written')
            except ValueError:
                bad.append('refused')
        ok4 = (back == sorted(S) and tr['n'] == 2 and mode == '0o600' and dflt == Path(td) / 'private' / 'node2_scids.txt'
               and r_in == 'refused' and not r_in_left and bad == ['refused'] * 3 and not (Path(td) / 'q.txt').exists())
        out.append(('D4', ok4, (back == sorted(S), tr, mode, str(dflt.relative_to(td)), r_in, r_in_left, bad)))
        # D5 the task-3/6 step
        evs = []
        c = object.__new__(cy.Cycle)
        c.run = types.SimpleNamespace(state={'scids': {'attest': S[0], 'pool': S[1]}})
        c.ev = lambda k, **kw: evs.append((k, kw))
        home = Path(td) / 'h5' / 'home'
        saved = cy.gtlib.GT_HOME
        cy.gtlib.GT_HOME = home
        try:
            c.a = types.SimpleNamespace(network='mainnet', audit_scids=None)
            kw = {'scids': cy.turnstile_scids(c.run.state['scids'].values(), None, network='mainnet'), 'topo': 123}
            c.export_turnstile(kw['scids'])
            exp = home.parent / 'private' / 'node2_scids.txt'
            got = n2.read_scids(exp) if exp.exists() else None
            c.a = types.SimpleNamespace(network='sim', audit_scids=None)
            exp.unlink(missing_ok=True)
            c.export_turnstile(kw['scids'])
            sim_wrote = exp.exists()
        finally:
            cy.gtlib.GT_HOME = saved
        blob = json.dumps(evs)
        ok5 = (kw == {'scids': sorted(S), 'topo': 123} and got == sorted(S) and not sim_wrote
               and [k for k, _ in evs] == ['scids_exported'] and S[0] not in blob and S[1] not in blob)
        out.append(('D5', ok5, (got == sorted(S), sim_wrote, evs)))
    # D6: the task-3/6 step of the audit round calls the export right after the turnstile list (source wiring)
    blk = src['cy'].split("            kw = {'scids': turnstile_scids(self.run.state['scids'].values(), getattr(self.a, 'audit_scids', None),", 1)
    nxt = blk[1].splitlines()[1:3] if len(blk) == 2 else []
    out.append(('D6', any(ln.strip().startswith("self.export_turnstile(kw['scids'])") for ln in nxt), nxt))
    return out


MUTANTS = [
    ('sr', "        return NODE2_DAEMON if network == 'mainnet' else None\n", "        return None\n",
     'the mainnet default (node 2) dropped'),
    ('sr', "    a.second_daemon = second_daemon_of(a.second_daemon, a.network)      # R34 GT-B89\n", "",
     'main ignores second_daemon_of'),
    ('cy', "    if p == r or r in p.parents:\n", "    if False:\n", 'export_scids without the repository check'),
    ('cy', "        if ex is not None:\n            tr = export_scids(", "        if False:\n            tr = export_scids(",
     'export_turnstile skips the export'),
    ('cy', "            self.export_turnstile(kw['scids'])   # R34 GT-B89", "            None   # R34 GT-B89",
     'the audit round does not call the export'),
    ('cy', "        return 'default' if getattr(a, 'network', None) == 'mainnet' else None\n", "        return None\n",
     'the export target ignores mainnet'),
]


def main():
    srcs = {k: p.read_text() for k, p in F.items()}
    res = kats(srcs)
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200] if d is not None else ''}")
    caught = 0
    for which, a, b, why in MUTANTS:
        if srcs[which].count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(dict(srcs, **{which: srcs[which].replace(a, b)})))
        except Exception as e:                 # a crash is INVALID, not CAUGHT
            print(f'  INVALID  {why}: {type(e).__name__}: {e}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r34i second daemon / SCID export KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
