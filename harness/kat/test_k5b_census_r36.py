#!/usr/bin/env python3
"""test_k5b_census_r36.py — KAT: the R36 GT-B148 K5b passive census (harness/gametheory/k5b_census.py) is falsifiable.
Offline: a fake pool storage and fake parsed blocks; nothing connects to a node.

  K1  keyhash() is graviton.Sum (blake2s-256) truncated to 16 bytes: the vector computed by the Go graviton package
      for key 02 || 5a*32 is b8f37da96a8222b6efc290867aec19c5
  K2  operator miniblocks: an operator-registered tag, an operator key's KeyHash, and a KeyHash that mined an operator
      tag elsewhere in the window (the operator's miner) are all operator; the rest are non-operator
  K3  a final miniblock is never counted (pproc skips it)
  K4  a non-member non-zero tag is counted, the zero tag is not; an outside member (a registered tag of a key not in the
      operator set) is counted in outside_members
  K5  OR-8: 6 outside KeyHashes publish the aggregates; 4 suppress them (value None)
  K6  read_generation walks exactly the pr<h> heights of the storage (fake call)
  K7  check(): a record with a KeyHash, a tag, an address or a local path in it is refused; a sound record passes; an
      inconsistent count or an aggregate published below k_min is refused
Planted defects: final miniblocks counted, the operator-miner inference dropped, k_min 1, the zero tag counted, the
privacy scan dropped, sha256 for the KeyHash, the proven-height walk off by one.
  python3 -I harness/kat/test_k5b_census_r36.py      exit 0 all pass and all caught · 1 otherwise
"""
import copy, importlib.util, json, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / 'harness/gametheory/k5b_census.py'


def load(src=None):
    spec = importlib.util.spec_from_file_location(f'kk5_{uuid.uuid4().hex[:6]}', SRC)
    m = importlib.util.module_from_spec(spec)
    m.__file__ = str(SRC)
    exec(compile(src if src is not None else SRC.read_text(), str(SRC), 'exec'), m.__dict__)
    return m


OPK = '02' + '11' * 32                       # operator key (pool member and owner)
OTH = '03' + '22' * 32                       # an outside member key (registered, not operator)
OPTAG, OTHTAG, NMTAG, ZERO = 'aa' * 8, 'bb' * 8, 'cc' * 8, '00' * 8
MINER_KH = 'dd' * 16                         # the operator's miner: mines with an operator tag in one block


def kh(i):
    return f'{i:02x}' * 16


def world(n_out=6):
    """storage + blocks: heights 100..103; block 100 has the operator's miner with the operator tag; 101 the same miner
    with the zero tag; outside keys mine with the zero tag, one with a non-member tag; one final miniblock each."""
    sv = {f'tag_{OPTAG}': OPK, f'tag_{OTHTAG}': OTH, 'ver': '4', 'pr100': '1', 'pr101': '1', 'pr102': '1', 'pr103': '1', 'x5': '1'}
    blocks = {}
    for h in (100, 101, 102, 103):
        mbs = []
        if h == 100:
            mbs.append((False, MINER_KH, OPTAG, h))
        if h == 101:
            mbs.append((False, MINER_KH, ZERO, h))
            mbs.append((False, kh(0x31), OTHTAG, h))       # an outside member's own miniblock
        mbs += [(False, kh(0x40 + i), NMTAG if (i == 0 and h == 102) else ZERO, h) for i in range(n_out)]
        mbs.append((True, 'ee' * 16, ZERO, h))              # the final (integrator) slot
        blocks[h] = mbs
    return sv, blocks


def kats(m):
    res = []
    res.append(('K1 KeyHash vector', m.keyhash('02' + '5a' * 32) == 'b8f37da96a8222b6efc290867aec19c5', m.keyhash('02' + '5a' * 32)))
    sv, blocks = world()
    c = m.census(sorted(blocks.items()), m.member_tags(sv), {OPK})
    # normal: h100 1+6, h101 2+6, h102 6, h103 6 = 27; operator = 2 (the miner, both blocks)
    res.append(('K2 operator classification', c['normal_miniblocks'] == 27 and c['operator_miniblocks'] == 2
                and c['non_operator_miniblocks'] == 25 and c['non_operator_keyhashes'] == 7, c))
    res.append(('K3 finals skipped', c['normal_miniblocks'] == 27, c['normal_miniblocks']))
    res.append(('K4 non-member tags and outside members', c['non_member_tags'] == 1 and c['outside_members'] == 1
                and c['operator_members'] == 1, (c['non_member_tags'], c['outside_members'])))
    rule = lambda cc: all(a['published'] == (a['k'] >= 5) and (a['published'] or a['value'] is None) for a in cc['aggregates'])  # noqa: E731
    pub = c['aggregates'][0]['published'] and c['aggregates'][0]['k'] == 7 and rule(c)
    sv4, b4 = world(n_out=3)
    c4 = m.census(sorted(b4.items()), m.member_tags(sv4), {OPK})            # 3 outside + the outside member = 4 KeyHashes
    sup = not c4['aggregates'][0]['published'] and c4['aggregates'][0]['value'] is None and rule(c4) and c4['non_operator_keyhashes'] == 4
    res.append(('K5 OR-8 k >= 5', pub and sup, ([a['k'] for a in c['aggregates']], [a['k'] for a in c4['aggregates']])))
    seen = []

    def call(meth, p):
        if meth == 'DERO.GetSC':
            return {'stringkeys': sv}
        seen.append(p['height'])
        return {'blob': str(p['height']), 'block_header': {'txcount': 0}}

    g = m.read_generation(call, 'f' * 64, {OPK}, parse=lambda blob, ntx, mc, h=None: ('', blocks[int(blob)]))
    res.append(('K6 proven heights walked', seen == [100, 101, 102, 103] and g['heights'] == [100, 103] and g['normal_miniblocks'] == 27, seen))
    rec = {'generations': [{'run': 'r', 'scid_sha12': 'abcdef012345', 'census': c}]}
    leaks = []
    for leak in (MINER_KH, OPTAG, 'dero1qyexampleexampleexampleexampleexample', '/Users/x/y'):
        r2 = copy.deepcopy(rec)
        r2['note'] = leak
        leaks.append(bool(m.check(r2)))
    r3 = copy.deepcopy(rec)
    r3['generations'][0]['census']['operator_miniblocks'] += 1
    r4 = copy.deepcopy(rec)
    r4['generations'][0]['census']['aggregates'][0].update(k=4, published=True)
    res.append(('K7 check', not m.check(rec) and all(leaks) and bool(m.check(r3)) and bool(m.check(r4)), (m.check(rec), leaks)))
    return res


MUTANTS = [
    ("    normal = [(h, kh, tg) for h, mbs in blocks for (fin, kh, tg, _) in mbs if not fin]\n",
     "    normal = [(h, kh, tg) for h, mbs in blocks for (fin, kh, tg, _) in mbs]\n", 'final miniblocks counted'),
    ("    opkh |= {kh for _, kh, tg in normal if tg in optags}", "    opkh |= set()", 'the operator-miner inference dropped'),
    ("K_ANON = 5\n", "K_ANON = 1\n", 'k_min 1'),
    ("    nm_tags = {tg for _, _, tg in non if tg not in members and tg != ZERO_TAG}\n",
     "    nm_tags = {tg for _, _, tg in non if tg not in members}\n", 'the zero tag counted as a non-member tag'),
    ("    if HEX_LONG.search(text):\n", "    if False:\n", 'the privacy scan dropped'),
    ("    return hashlib.blake2s(bytes.fromhex(key66)).hexdigest()[:32]\n", "    return hashlib.sha256(bytes.fromhex(key66)).hexdigest()[:32]\n",
     'sha256 for the KeyHash'),
    ("    return sorted(int(k[2:]) for k in sv if re.fullmatch(r'pr\\d+', k))\n",
     "    return sorted(int(k[2:]) + 1 for k in sv if re.fullmatch(r'pr\\d+', k))\n", 'the proven-height walk off by one'),
]


def main():
    res = kats(load())
    for k, ok, d in res:
        print(f"{'ok  ' if ok else 'FAIL'} {k} {str(d)[:200]}")
    src = SRC.read_text()
    caught = 0
    for a, b, why in MUTANTS:
        if src.count(a) != 1:
            print(f'  MUTANT ANCHOR LOST ({src.count(a)}x): {why}')
            continue
        try:
            dead = not all(ok for _, ok, _ in kats(load(src.replace(a, b))))
        except Exception as e:                                       # noqa: BLE001 — a crash is a caught mutant
            dead = True
            print(f'  (raised {type(e).__name__}: {str(e)[:80]})')
        caught += dead
        print(f"  {'caught  ' if dead else 'SURVIVED'} {why}")
    good = all(ok for _, ok, _ in res) and caught == len(MUTANTS)
    print(f'r36 K5b census KATs: {sum(bool(ok) for _, ok, _ in res)}/{len(res)} ok · planted defects caught {caught}/{len(MUTANTS)}')
    return 0 if good else 1


if __name__ == '__main__':
    sys.exit(main())
