#!/usr/bin/env python3
"""gt_announce.py — R34 GT-B19 / GT-B26: the announcement draft and the beacon content, regenerated from the records.

Until R34 gametheory/ANNOUNCE_DRAFT.md was typed by hand (its figures were stale: a census over 2 epochs when 5 were
recorded, an epoch long closed). This tool writes it from the committed mainnet records only, with every figure's record
and height range beside it, and writes the SAME figures as gt_beacon entries (key <= 32 bytes, value <= 512 bytes,
from <= upto: gametheory/contracts/gt_beacon.bas Publish), so the post and the on-chain beacon can never disagree.
Pull-only (D-GT-22): nothing is sent or posted; posting the draft is the user's, publishing the beacon entries is a
main-session mainnet step (playbooks/gt_cycle.py --beacon-publish harness/runtime/gt_announce_mainnet.json).

  records    harness/runtime/gt_pool_mainnet_2*.json (the newest pool epoch; every audited epoch), gt_pool_census_mainnet.json
             (miner concentration seen by the contract), gt_omv_mainnet.json (K1: fees our calls paid to outside miner
             keys), gt_external_mainnet.json (OR-7 outside counts with the committed operator set, OR-8 aggregates: a
             suppressed aggregate is said to be suppressed, never shown), the child rft §7 GT-A audit rows (FIXED count)
  rules      OR-4 every figure names its record and height range; OR-5 no forward-looking word (APY, APR, expected,
             projected, guaranteed, per year); D-GT-49 / miner_value.claim_ok: no hashrate % claim; OR-8 only published
             aggregates (k >= 5); privacy: no 64 / 66-hex id, address or local path (the two IDs stay placeholders, read
             from the beacon by the reader)

  python3 -I harness/gametheory/gt_announce.py            write gametheory/ANNOUNCE_DRAFT.md + harness/runtime/gt_announce_mainnet.json
  python3 -I harness/gametheory/gt_announce.py --check    exit 3 when either file differs from what the records give, or a rule fails
exit 0 written / current · 3 stale or a rule failed · 2 a record is missing
KAT: harness/kat/test_gt_outside_r34.py (OA1-OA6, planted defects).
"""
import glob, hashlib, json, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
RT = 'harness/runtime'
DRAFT = 'gametheory/ANNOUNCE_DRAFT.md'
OUT = f'{RT}/gt_announce_mainnet.json'
RFT = 'artifacts/dero-game-theory-rft.md'
KEY_MAX, VALUE_MAX = 32, 512
FORWARD_RX = re.compile(r'\b(?:APY|APR|expected|projected|projection|guarantee[ds]?|per year|annual(?:ised|ized)?)\b', re.I)
PRIV_RX = (re.compile(r'(?<![0-9a-fA-F])(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{66})(?![0-9a-fA-F])'), re.compile(r'\bde[rt]o1[0-9a-z]{50,}'),
           re.compile(r'/Users/|/home/\w|/private/(?:tmp|var)|(?<![\w/])~/'))


class Missing(Exception):
    pass


def _load(root, rel):
    p = Path(root) / rel
    if not p.exists():
        raise Missing(f'{rel} (run its tool first)')
    return json.loads(p.read_text())


def pool_records(root):
    """[(rel, record)] of the committed mainnet pool epoch records, oldest first."""
    fs = sorted(glob.glob(str(Path(root) / RT / 'gt_pool_mainnet_2*.json')))
    if not fs:
        raise Missing(f'{RT}/gt_pool_mainnet_2*.json')
    return [(str(Path(f).relative_to(root)), json.loads(Path(f).read_text())) for f in fs]


def audit_rows(text):
    """(fixed, total) of the child rft §7 GT-A rows. Pure."""
    sec = text.split('\n## 7.', 1)[-1].split('\n## 8.', 1)[0]
    st = [l.split(' | ')[2] for l in sec.splitlines() if re.match(r'^\| GT-A\d+ \|', l)]
    return sum(1 for s in st if s.startswith('FIXED')), len(st)


def figures(root):
    """{name: {text, record, from, upto}} from the records. Raises Missing."""
    pr = pool_records(root)
    prel, p = pr[-1]
    a = p.get('audit') or {}
    fees = [int(x.get('fee') or x.get('fees_set') or 0) for x in p.get('proofs') or [] if (x.get('fee') or x.get('fees_set'))]
    ok_epochs = sorted({r.get('epoch') for _, r in pr if (r.get('audit') or {}).get('ok') and r.get('epoch') is not None})
    rng = a.get('proven_range') or [p['start_height'], p['end_height']]
    cen = _load(root, f'{RT}/gt_pool_census_mainnet.json')
    L = int(p.get('epochlen') or 400)
    ce = sorted(cen['epochs'])
    omv = _load(root, f'{RT}/gt_omv_mainnet.json')
    K1 = omv['kpis']['K1']
    ext = _load(root, f'{RT}/gt_external_mainnet.json')
    o = ext.get('outside')
    if not o:
        raise Missing(f'{RT}/gt_external_mainnet.json has no OR-7 / OR-8 field (run harness/gametheory/gt_external.py)')
    fx, tot = audit_rows((Path(root) / RFT).read_text())
    F = {}
    F['pool'] = {'text': (f'pool epoch {p["epoch"]:,}: {a.get("proven", 0)} blocks proven inside the contract, every credit equal to the '
                          f'tagged miniblocks of those blocks (chain audit {"PASS" if a.get("ok") else "FAIL"}); one block proof cost '
                          f'{min(fees):,}–{max(fees):,} atomic' if fees else 'no proof fee recorded'),
                 'record': prel, 'from': int(rng[0]), 'upto': int(rng[1])}
    F['epochs'] = {'text': (f'{len(ok_epochs)} mainnet pool epochs re-audited from the chain with no problem '
                            f'({", ".join(f"{e:,}" for e in ok_epochs)})'), 'record': f'{RT}/gt_pool_mainnet_2*.json',
                   'from': min(r['start_height'] for _, r in pr), 'upto': max(r['end_height'] for _, r in pr)}
    F['burned'] = {'text': f'{int(a.get("burned") or 0):,} atomic burned and held by the pool contract at the end of epoch {p["epoch"]:,} '
                           '(locked forever; checkable with DERO.GetSC)', 'record': prel, 'from': int(p['start_height']), 'upto': int(p['end_height'])}
    F['census'] = {'text': (f'miner concentration seen by the contract over epochs {ce[0]:,}–{ce[-1]:,}: {cen["miniblocks"]:,} verified '
                            f'miniblocks from {cen["keyhashes"]} miner keys, the largest {100 * cen["top_share"]:.1f} % (alarm threshold '
                            f'{100 * cen["threshold"]:.0f} %: {cen["state"]})'), 'record': f'{RT}/gt_pool_census_mainnet.json',
                   'from': ce[0] * L, 'upto': (ce[-1] + 1) * L - 1}
    F['k1'] = {'text': (f'fees the games paid to outside miner keys by the consensus fee split: {K1["value"]} {K1["unit"]} over '
                        f'{K1["blocks"]:,} blocks of {K1["round"]} (measured to height {omv["height"]:,}); internal prizes, bounties '
                        'and locks count 0'), 'record': f'{RT}/gt_omv_mainnet.json', 'from': int(omv['height']), 'upto': int(omv['height'])}
    c = o['counts']
    aggs = '; '.join(f'{g["name"]}: {g["value"]:,}' if g['published'] else f'{g["name"]}: not published ({g["reason"]})' for g in o['aggregates'])
    F['outside'] = {'text': (f'outside accounts seen in our contracts: {c["outside_accounts"]} ({c["outside_actions"]} actions), every '
                             f'operator key excluded ({o["opset"]["size"]} keys, overlap {c["opset_overlap"]}); {aggs}'),
                    'record': f'{RT}/gt_external_mainnet.json', 'from': int(ext['height']), 'upto': int(ext['height'])}
    F['opset'] = {'text': (f'operator set: {o["opset"]["size"]} keys, salted sha3-256 Merkle root {o["opset"]["root_b64"]} (base64url; a '
                           'salt is shown to a jury only, OR-7)'), 'record': f'{RT}/gt_external_mainnet.json',
                  'from': int(ext['height']), 'upto': int(ext['height'])}
    F['audit'] = {'text': f'contract audit findings GT-A01..GT-A{tot:02d}: {fx} of {tot} fixed, each with a regression test',
                  'record': RFT, 'from': int(ext['height']), 'upto': int(ext['height'])}
    return F


BEACON_KEYS = (('ann_pool', 'pool'), ('ann_epochs', 'epochs'), ('ann_burned', 'burned'), ('ann_census', 'census'),
               ('ann_k1', 'k1'), ('ann_outside', 'outside'), ('opset', 'opset'))


def beacon(F):
    """[[k, v, from, upto]] the gt_beacon Publish entries of the figures (the same text). Pure."""
    return [[k, F[n]['text'], F[n]['from'], F[n]['upto']] for k, n in BEACON_KEYS]   # never cut: rule_problems refuses > 512


def cite(f, heights=True):
    return f'(record `{f["record"]}`, heights {f["from"]:,}–{f["upto"]:,})' if heights else f'(record `{f["record"]}`)'


def draft(F):
    """the announcement text. Pure."""
    L = ['# Draft announcement: a verified mining pool contract on DERO (GT-B26)', '',
         '> Generated by `harness/gametheory/gt_announce.py` from the committed mainnet records: do not edit by hand (re-run the',
         '> tool; `--check` fails when this file and the records disagree). Pull-only (D-GT-22): the pipeline sends nothing to anyone;',
         '> posting is the operator\'s decision. Fill in the two IDs from the beacon before posting. Every figure below is measured',
         '> on mainnet, with its record and height range; nothing here promises a return.', '',
         '**A DERO smart contract that pays miners for verified work.** `gt_pool` credits a miniblock to a member only after',
         'the contract itself checks the block: it stores the id of the block a call runs in, later accepts that block\'s bytes',
         'only if their SHA3-256 matches, and reads each miniblock\'s 8-byte tag (written by the miner with `--game-tag`). No',
         'vote, no oracle, no operator decides who mined. Payouts per epoch follow verified work; locked stake can at most double',
         'a member\'s share and earns nothing without mining; part of every deposit and entry fee is burned.', '',
         '**Measured on mainnet:**']
    L += [f'- {F[n]["text"]} {cite(F[n])}.' for n in ('pool', 'epochs', 'burned', 'census', 'k1')]
    L += ['', '**Who plays today (outreach rules OR-7, OR-8):**', f'- {F["outside"]["text"]} {cite(F["outside"])}.',
          f'- {F["opset"]["text"]} {cite(F["opset"])}.', '',
          '**What it does not do:** it does not change the block reward or consensus, cannot see or stop network-level attacks,',
          'and pays only from sponsor deposits and entry fees. Any effect on network hashrate depends on independent miners',
          'joining; no hashrate change is claimed.', '',
          '**How to join:** the full tutorial is `gametheory/contracts/README.md` in the derohe-enhanced repository (write, test,',
          'install, call, read; the pool section is step by step). Register your wallet first, then mine with your tag.', '',
          '- Pool contract: `<pool SCID from the beacon>`', '- Beacon (live figures, subscribe): `<beacon SCID>`', '',
          f'Security status: {F["audit"]["text"]} {cite(F["audit"], heights=False)}; see the README\'s audit section.', '']
    return '\n'.join(L)


def rule_problems(text, entries, claim_ok=None):
    """[why] the draft or the beacon entries break: OR-5 forward-looking words, privacy, the beacon limits, a hashrate
    claim (claim_ok: miner_value's gate, injectable). Pure."""
    bad = []
    blob = text + '\n' + '\n'.join(str(e[1]) for e in entries)
    if FORWARD_RX.search(blob):
        bad.append(f'OR-5: a forward-looking word ({FORWARD_RX.search(blob).group(0)!r})')
    for rx in PRIV_RX:
        if rx.search(blob):
            bad.append(f'privacy: {rx.pattern[:30]}... matches')
    for k, v, fr, up in entries:
        if not (1 <= len(str(k).encode()) <= KEY_MAX and 1 <= len(str(v).encode()) <= VALUE_MAX and 0 <= int(fr) <= int(up)):
            bad.append(f'beacon entry {k!r} outside the gt_beacon limits')
    if claim_ok:
        for sent in re.split(r'(?<=[.;])\s+', blob):
            ok, why = claim_ok(sent)
            if not ok:
                bad.append(f'hashrate claim refused: {why}: {sent[:80]!r}')
    return bad


def _claim_ok(root):
    import importlib.util
    p = Path(root) / 'harness/gametheory/miner_value.py'
    if not p.exists():
        return None
    sp = importlib.util.spec_from_file_location('mv_for_announce', p)
    m = importlib.util.module_from_spec(sp)
    sys.path.insert(0, str(p.parent))
    sp.loader.exec_module(m)
    return m.claim_ok


def build(root=ROOT):
    """(draft text, record dict, rule problems). Raises Missing."""
    F = figures(root)
    ents = beacon(F)
    text = draft(F)
    rec = {'_doc': 'generated by harness/gametheory/gt_announce.py from the records named per figure; `beacon` is the gt_beacon '
                   'Publish list (playbooks/gt_cycle.py --beacon-publish); the draft is gametheory/ANNOUNCE_DRAFT.md',
           'network': 'mainnet', 'figures': F, 'beacon': ents,
           'draft_sha256_12': hashlib.sha256(text.encode()).hexdigest()[:12]}
    return text, rec, rule_problems(text, ents, _claim_ok(root))


def main(argv):
    if {'-h', '--help'} & set(argv):
        print(__doc__)
        return 0
    root = Path(argv[argv.index('--root') + 1]) if '--root' in argv else ROOT
    try:
        text, rec, bad = build(root)
    except Missing as e:
        print(f'gt_announce: Missing: {e}')
        return 2
    body = json.dumps(rec, indent=1, ensure_ascii=False) + '\n'
    if bad:
        print('gt_announce: refused: ' + '; '.join(bad))
        return 3
    if '--check' in argv:
        d, r = root / DRAFT, root / OUT
        stale = [str(p.relative_to(root)) for p, want in ((d, text), (r, body)) if not p.exists() or p.read_text() != want]
        print(f'gt_announce: {"STALE " + ", ".join(stale) + " (run harness/gametheory/gt_announce.py)" if stale else "draft and beacon content current"}')
        return 3 if stale else 0
    (root / DRAFT).write_text(text)
    (root / OUT).write_text(body)
    print(f'gt_announce: wrote {DRAFT} and {OUT}: {len(rec["beacon"])} beacon entries, draft {rec["draft_sha256_12"]}')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
