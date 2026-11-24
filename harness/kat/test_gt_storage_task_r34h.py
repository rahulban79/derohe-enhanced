#!/usr/bin/env python3
"""test_gt_storage_task_r34h.py — KAT: audit task 6, a sha over the SC storage at one topoheight (R34 GT-B104, D-GT-75,
2026-11-22: task 1 digests headers and task 3 the DERO balance of the listed SCIDs; no task digested SC storage, so a
changed contract variable under a correct balance was invisible to the audit). Task ids are opaque to gt_audit.

  S1 storage_answer: one changed String variable, one changed Uint64 variable, one added key each change the digest;
     a String "1" and a Uint64 1 differ; key order and SCID order do not matter; the summary counts keys and SCIDs
  S2 compute(6) on a fake node: DERO.GetSC with variables true and the round's topoheight, code false; refused below
     the node's floor (node 2 pruned to 7,930,057: topoheight 7,929,000 refused, no GetSC read) and when not settled;
     node 2 holding one other variable value gives another answer
  S3 the task is wired: TASKS[6] == 'storage', 6 in TOPO_TASKS, gt_cycle.fingerprint_upto(6) is the task-3 height,
     audit_verify.truth_for asks for the SCID list for task 6
  S4 end to end on the sim (gt_cycle.audit_round(6), two fake nodes): name storage, both nodes agree, C1 VERIFIED, the
     round records n + sha256 of the SCID list only (turnstile record)
Planted defects: uint64keys dropped; the value is not in the line; the topoheight is not sent; task 6 computes the
turnstile.
  python3 -I harness/kat/test_gt_storage_task_r34h.py      exit 0 all pass · 1 a KAT failed or a defect survived
"""
import importlib.util, json, shutil, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
COPY_DIRS = ('harness/gametheory', 'playbooks', 'harness/kit')
COPY_FILES = ('harness/kat/test_gt_r34r3.py',)
_AS = {}


def kit():
    """the r34 WS3 sim kit (FakeAudit, FakeNode, _sim, _mod), loaded once from the real tree, read-only."""
    if 'm' not in _AS:
        spec = importlib.util.spec_from_file_location('gt_as34_kit_st', ROOT / 'harness/kat/test_gt_audit_security_r34.py')
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        _AS['m'] = m
    return _AS['m']


def make_root(rel, text):
    d = Path(tempfile.mkdtemp(prefix='kat_stor_r34h_'))
    for r in COPY_DIRS:
        shutil.copytree(ROOT / r, d / r, ignore=shutil.ignore_patterns('__pycache__', 'r33'))
    for r in COPY_FILES:
        (d / r).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / r, d / r)
    (d / rel).write_text(text)
    return d



SC1, SC2 = 'a1' * 32, 'b2' * 32


def store_node(vals, pruned=7498540, tip=7940000, seen=None):
    """a fake node serving GetInfo and GetSC (stringkeys / uint64keys per SCID)"""
    def rpc(m, p=None):
        if seen is not None:
            seen.append((m, p))
        if m == 'DERO.GetInfo':
            return {'height': tip, 'topoheight': tip, 'prunedheight': pruned}
        if m == 'DERO.GetSC':
            s, u = vals[p['scid']]
            return {'balance': 0, 'stringkeys': dict(s), 'uint64keys': dict(u)}
        raise RuntimeError(m)
    return rpc


def kats(root):
    K = kit()
    out = []

    def run(name, fn):
        try:
            ok, det = fn()
            out.append((name, bool(ok), det, False))
        except Exception as e:  # noqa: BLE001 — a crash is INVALID, never a catch
            out.append((name, False, f'CRASH {type(e).__name__}: {e}', True))
    AT = K._mod(root, 'at')
    base = {SC1: ({'owner': 'ab' * 33, 'a0_sa': '6869'}, {'1': 5}), SC2: ({'na': 3}, {})}

    def ans(st):
        return AT.storage_answer(st)[0]

    def s1():
        a0 = ans(base)
        ch_s = ans(dict(base, **{SC1: ({'owner': 'ab' * 33, 'a0_sa': '686a'}, {'1': 5})}))
        ch_u = ans(dict(base, **{SC1: (base[SC1][0], {'1': 6})}))
        add = ans(dict(base, **{SC2: ({'na': 3, 'x': 1}, {})}))
        typ = ans({SC1: ({'k': '1'}, {})}) != ans({SC1: ({'k': 1}, {})}) and ans({SC1: ({'1': 1}, {})}) != ans({SC1: ({}, {'1': 1})})
        order = ans({SC2.upper(): base[SC2], SC1: (dict(reversed(list(base[SC1][0].items()))), base[SC1][1])}) == a0
        summ = AT.storage_answer(base)[1] == {'scids': 2, 'keys': 4}
        ok = len({a0, ch_s, ch_u, add}) == 4 and typ and order and summ and len(a0) == 64
        return ok, {'typ': typ, 'order': order, 'summ': AT.storage_answer(base)[1]}

    def s2():
        seen = []
        o, why = AT.compute(6, 0, 0, rpc=store_node(base, seen=seen), floor=7498540, scids=[SC1, SC2], topo=7939000)
        q = [p for m, p in seen if m == 'DERO.GetSC']
        good = (why is None and o['answer'] == ans(base) and o['name'] == 'storage'
                and q == [{'scid': SC1, 'code': False, 'variables': True, 'topoheight': 7939000},
                          {'scid': SC2, 'code': False, 'variables': True, 'topoheight': 7939000}])
        s2b = []
        o2, why2 = AT.compute(6, 0, 0, rpc=store_node(base, pruned=7930057, seen=s2b), floor=7498540, scids=[SC1], topo=7929000)
        floor_ok = o2 is None and '7930057' in str(why2) and not [m for m, _ in s2b if m == 'DERO.GetSC']
        o3, why3 = AT.compute(6, 0, 0, rpc=store_node(base), floor=7498540, scids=[SC1], topo=7939990)
        other = dict(base, **{SC2: ({'na': 4}, {})})
        o4, _ = AT.compute(6, 0, 0, rpc=store_node(other), floor=7498540, scids=[SC1, SC2], topo=7939000)
        ok = good and floor_ok and o3 is None and 'not settled' in str(why3) and o4['answer'] != o['answer']
        return ok, {'why2': why2, 'why3': why3, 'q': q}

    def s3():
        gc = K._mod(root, 'cycle')
        av = K._mod(root, 'verify')
        t, w = av.truth_for({'task': 6, 'from': 5, 'upto': 5}, None, 0, None)
        ok = (AT.TASKS.get(6) == 'storage' and 6 in AT.TOPO_TASKS and gc.fingerprint_upto(6, 50, 7933263, 8) == 7933254
              and t is None and 'task 6 needs the SCID list' in str(w))
        return ok, {'fp': gc.fingerprint_upto(6, 50, 7933263, 8), 'w': w}

    def s4():
        R, c = K.real_rules_consts()
        nodes = K._nodes(R, c)
        gc, cy, sc = K._sim(root, nodes, names=('m1', 'm2', 'm3'), daemons={'m3': 'nodeB:2'})
        cy.daemon = lambda meth, p=None: nodes['http://nodeA:1/json_rpc'](meth, p)
        o = cy.audit_round(6, 15000)
        ok = (o['name'] == 'storage' and o['task'] == 6 and (o.get('verify') or {}).get('verdict') == 'VERIFIED'
              and int(o['verdict']['disp']) == 0 and set(o.get('turnstile') or {}) == {'n', 'scids_sha256'})
        return ok, {'verify': (o.get('verify') or {}).get('verdict'), 'turnstile': o.get('turnstile')}

    for name, fn in (('S1', s1), ('S2', s2), ('S3', s3), ('S4', s4)):
        run(name, fn)
    return out


MUTANTS = [
    ('harness/gametheory/audit_tasks.py', "    out += [f'u:{k}={json.dumps(v, sort_keys=True)}' for k, v in (uint64keys or {}).items()]\n", "", 'uint64keys dropped'),
    ('harness/gametheory/audit_tasks.py', "    out = [f's:{k}={json.dumps(v, sort_keys=True)}' for k, v in (stringkeys or {}).items()]",
     "    out = [f's:{k}=' for k, v in (stringkeys or {}).items()]", 'the value is not in the line'),
    ('harness/gametheory/audit_tasks.py', "'variables': True, 'topoheight': int(topo)})", "'variables': True})", 'the topoheight is not sent'),
    ('harness/gametheory/audit_tasks.py', "            if task == 6:\n", "            if False:\n", 'task 6 computes the turnstile'),
]


def main():
    res = kats(ROOT)
    for k, ok, d, _c in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:400] if not ok else ''}")
    caught = 0
    for rel, a, b, why in MUTANTS:
        src = (ROOT / rel).read_text()
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST: {why}')
            continue
        d = make_root(rel, src.replace(a, b))
        try:
            r = kats(d)
        finally:
            shutil.rmtree(d, ignore_errors=True)
        dead = any(not ok and not crash for _, ok, _, crash in r)
        if not dead and any(crash for *_, crash in r):
            print(f'  INVALID  {why}: only crashes {[d for _, _, d, c in r if c]}')
            continue
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}  [{','.join(k for k, ok, _, _ in r if not ok)}]")
    good = all(ok for _, ok, _, _ in res) and caught == len(MUTANTS)
    print(f'r34h storage task KATs: {sum(bool(ok) for _, ok, _, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
