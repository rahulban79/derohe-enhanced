#!/usr/bin/env python3
"""pool_ids.py — R34g-P3-F4: the pool records hold labels, the full ids stay private.

A committed pool record (harness/runtime/gt_pool_<net>_<ts>.json, gt_pool_lockex_*, gt_pool_lockex_plan_*,
gt_pool_close_*, gt_pool_reaudit_*) holds a 12-hex prefix for every 64-hex id (SCID, txid) and a LABEL for every 16-hex
pool tag: its 8-hex prefix, or its 12-hex prefix when another tag of the same record shares the 8-hex prefix (R34f-P3-F2:
an outside key can be ground to share our 32-bit prefix; a 48-bit grind is impractical). Two tags that share even 12 hex
digits are labeled '<12-hex>~<rank>' (R34g-A1-F2): distinct, never merged, and the record is still written.

The full values a tool needs to read the chain (the pool SCID, our 16-hex tags) are resolved here from private sources
only, never from a tracked file:
  <GT_HOME>/runs/*/state.json             `scids` (every run) and `tags` (gt_pool_cycle writes them since r34g)
  <GT_HOME>/pool_ids_<network>.json       {'scids': [64-hex], 'tags': {wallet: 16-hex}} (--import-git writes it)
  <home>/../record-outbox/harness/runtime/gt_pool_<network>_2*.json   a pre-r34g copy still holds full values
  a pre-r34g record passed in by the caller
A label resolves to the ONE candidate it prefixes; none or two -> unresolved (the caller sees the label, never a guess).

  python3 -I harness/gametheory/pool_ids.py --label FILE...        rewrite pool records (LABELED names) in place to labels
  python3 -I harness/gametheory/pool_ids.py --check FILE...        exit 3 when a record holds a full id or tag
  python3 -I harness/gametheory/pool_ids.py --import-git REV [--network mainnet]
        the full scids / tags of the pool records as they were at git REV -> <GT_HOME>/pool_ids_<network>.json (0600)
Pure apart from the file reads (and the two writing commands)."""
import argparse, glob, json, os, re, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
H64 = re.compile(r'(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])')
H16 = re.compile(r'(?<![0-9a-f])[0-9a-f]{16}(?![0-9a-f])')
# the pool records the tooling writes (gt_pool_v4_sim_preflight_* is a pool_audit INPUT with pseudonymized tags and is
# not one of them; census / S / install records hold no id)
LABELED = re.compile(r'gt_pool_(?:mainnet|sim)_2\d{7}T\d{6}\.json|gt_pool_lockex_(?:plan_)?(?:mainnet|sim)_[\w.-]+\.json'
                     r'|gt_pool_close_(?:mainnet|sim)_[\w.-]+\.json|gt_pool_reaudit_[\w.-]+\.json')


def gt_home():
    return Path(os.environ.get('GT_HOME') or Path.home() / 'derohe-persist' / 'gt-sim')


def labeled_name(name):
    """True for a pool record name the tooling writes with labels only. Pure."""
    return bool(LABELED.fullmatch(Path(str(name)).name))


def tag_labels(tags):
    """{16-hex tag: label}: the 8-hex prefix, or the 12-hex prefix for every tag whose 8-hex prefix another distinct
    tag shares. R34g-A1-F2: two or more distinct tags that share even 12 hex digits are labeled '<12-hex>~<k>', k the
    1-based rank of the FULL tag among the tags of this set with that 12-hex prefix (sorted), so they stay distinct
    and never merge; the rank is derivable only from the full tags (private run state, storage), never from the
    record. It no longer raises: a refused label made exercise_epoch / labeled_record raise ValueError out of
    gt_pool_cycle's epoch loop after the MakeWhole was sent, on every relaunch (a denial of service of the tooling).
    Pure."""
    ts = sorted({str(t).lower() for t in tags})
    out = {}
    for t in ts:
        same8 = [u for u in ts if u != t and u[:8] == t[:8]]
        if not same8:
            out[t] = t[:8]
            continue
        same12 = sorted([u for u in ts if u[:12] == t[:12]])
        out[t] = t[:12] if len(same12) == 1 else f'{t[:12]}~{same12.index(t) + 1}'
    return out


# R34g-A2-F2: a JSON string literal (a value or a dict key). Ids and tags are only ever JSON strings; a JSON number is
# never an id or a tag (a 16-digit decimal such as lkb = stake x blocks, or the 16 fraction digits of a float, matched
# H16 and was rewritten), so labeling and the label rule look inside string literals only.
JSTR = re.compile(r'"(?:[^"\\]|\\.)*"')


def _string_tokens(text, rx):
    return [t for m in JSTR.finditer(text) for t in rx.findall(m.group(0))]


def _sub_strings(text, rx, fn):
    return JSTR.sub(lambda m: rx.sub(fn, m.group(0)), text)


def label_text(text):
    """the JSON text with every 64-hex token cut to its 12-hex prefix and every 16-hex token replaced by its label
    (tag_labels over the 16-hex tokens of this text; tags sharing 12 hex digits get ranked labels). Only tokens inside
    JSON string literals (values and keys) are touched; numbers are never changed (R34g-A2-F2). Raises ValueError
    on a 12-hex collision of two distinct 64-hex ids (2^48 grind of a txid / SCID: refused, never merged). Pure."""
    ids = sorted(set(_string_tokens(text, H64)))
    if len({x[:12] for x in ids}) != len(ids):
        raise ValueError('id prefix collision: two 64-hex ids share a 12-hex prefix: the record is refused')
    text = _sub_strings(text, H64, lambda m: m.group(0)[:12])
    lab = tag_labels(_string_tokens(text, H16))
    return _sub_strings(text, H16, lambda m: lab[m.group(0)])


def label_record(rec):
    """label_text over a record (dict / list), a new object. Pure."""
    return json.loads(label_text(json.dumps(rec)))


def label_bytes(raw):
    """a record file's bytes with labels (indent 1, the tooling's own layout); bytes that are not JSON pass unchanged.
    Pure."""
    try:
        rec = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return raw
    lab = label_record(rec)
    if lab == rec:
        return raw
    return (json.dumps(lab, indent=1) + ('\n' if raw.endswith(b'\n') else '')).encode()


def problems(rec):
    """the label rule over one record: a full 64-hex id or a 16-hex tag token in any JSON string (value or key; a JSON
    number is never an id or a tag, R34g-A2-F2). Pure."""
    blob = json.dumps(rec)
    out = []
    if _string_tokens(blob, H64):
        out.append('the record holds a 64-hex id')
    if _string_tokens(blob, H16):
        out.append('the record holds a 16-hex tag')
    return out


# ───────────────────────────── private resolution ─────────────────────────────
def candidates(network, home=None, records=()):
    """(set of full 64-hex SCIDs, {wallet: set of full 16-hex tags}) from the private sources and the given legacy
    records (dicts). Pure apart from the reads."""
    sc, tg = set(), {}
    h = Path(home) if home else gt_home()
    srcs = []
    for f in sorted(glob.glob(str(h / 'runs' / '*' / 'state.json'))):
        try:
            d = json.loads(Path(f).read_text())
        except (OSError, ValueError):
            continue
        if isinstance(d, dict) and d.get('network') == network:
            srcs.append(d)
    try:
        srcs.append(json.loads((h / f'pool_ids_{network}.json').read_text()))
    except (OSError, ValueError):
        pass
    # the record outbox (private, never tracked): a copy written before r34g still holds the full values; next to the
    # given home (gt_external.record_dirs' convention), else DERO_RECORD_OUTBOX / the default
    box = (Path(home).parent / 'record-outbox') if home else \
        Path(os.environ.get('DERO_RECORD_OUTBOX') or Path.home() / 'derohe-persist' / 'record-outbox')
    for f in sorted(glob.glob(str(box / 'harness' / 'runtime' / f'gt_pool_{network}_2*.json'))):
        try:
            srcs.append(json.loads(Path(f).read_text()))
        except (OSError, ValueError):
            continue
    srcs += [r for r in records if isinstance(r, dict)]
    for d in srcs:
        s = d.get('scids')
        for v in (s.values() if isinstance(s, dict) else s if isinstance(s, list) else []):
            if re.fullmatch(r'[0-9a-f]{64}', str(v)):
                sc.add(str(v))
        for w, t in (d.get('tags') or {}).items() if isinstance(d.get('tags'), dict) else []:
            if re.fullmatch(r'[0-9a-f]{16}', str(t)):
                tg.setdefault(str(w), set()).add(str(t))
    return sc, tg


def _one(label, pool):
    hits = {x for x in pool if x.startswith(str(label))} if label and len(str(label)) >= 8 else set()
    return next(iter(hits)) if len(hits) == 1 else None


def resolve(rec, network, home=None, records=()):
    """a copy of a pool record whose `scids` and `tags` hold the full values the private sources know (a value already
    full is kept; a label with no unique candidate stays the label, and its key is listed in `_unresolved`). Pure apart
    from the reads."""
    sc, tg = candidates(network, home, list(records) + [rec])
    out = dict(rec)
    un = []
    s = {}
    for k, v in (rec.get('scids') or {}).items():
        full = str(v) if re.fullmatch(r'[0-9a-f]{64}', str(v)) else _one(v, sc)
        s[k] = full or v
        if not full:
            un.append(f'scids.{k}')
    t = {}
    alltags = set().union(*tg.values()) if tg else set()
    for w, v in (rec.get('tags') or {}).items():
        full = str(v) if re.fullmatch(r'[0-9a-f]{16}', str(v)) else (_one(v, tg.get(w, set())) or _one(v, alltags))
        t[w] = full or v
        if not full:
            un.append(f'tags.{w}')
    if 'scids' in rec:
        out['scids'] = s
    if 'tags' in rec:
        out['tags'] = t
    out['_unresolved'] = un
    return out


def import_git(rev, network, home=None, root=ROOT):
    """the full scids / tags of the pool records at git `rev` -> <home>/pool_ids_<network>.json (0600); returns the
    counts. Reads git objects only."""
    names = subprocess.run(['git', '-C', str(root), 'ls-tree', '--name-only', rev, 'harness/runtime/'],
                           capture_output=True, text=True, check=True, timeout=300).stdout.split()
    sc, tg = set(), {}
    for n in names:
        if not re.fullmatch(rf'harness/runtime/gt_pool_{network}_2\d{{7}}T\d{{6}}\.json', n):
            continue
        d = json.loads(subprocess.run(['git', '-C', str(root), 'show', f'{rev}:{n}'], capture_output=True, text=True, check=True, timeout=300).stdout)
        a, b = candidates(network, home='/nonexistent', records=[d])
        sc |= a
        for w, ts in b.items():
            tg.setdefault(w, set()).update(ts)
    if any(len(v) > 1 for v in tg.values()):
        raise ValueError('a wallet has two tags in the records: refused')
    h = Path(home) if home else gt_home()
    f = h / f'pool_ids_{network}.json'
    prev = {}
    try:
        prev = json.loads(f.read_text())
    except (OSError, ValueError):
        pass
    rec = {'network': network, 'scids': sorted(set(prev.get('scids') or []) | sc),
           'tags': dict(prev.get('tags') or {}, **{w: next(iter(v)) for w, v in tg.items()})}
    h.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(f), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as fh:
        fh.write(json.dumps(rec, indent=1) + '\n')
    return {'scids': len(rec['scids']), 'tags': len(rec['tags'])}


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--label', nargs='*')
    ap.add_argument('--check', nargs='*')
    ap.add_argument('--import-git', default=None)
    ap.add_argument('--network', default='mainnet')
    a = ap.parse_args(argv)
    if a.import_git:
        print(json.dumps(import_git(a.import_git, a.network)))
        return 0
    if a.label is not None:
        for f in a.label:
            p = Path(f)
            if not labeled_name(p.name):        # an audit input (gt_pool_v4_sim_preflight_*) or a census: not a record
                continue
            raw = p.read_bytes()
            new = label_bytes(raw)
            if new != raw:
                p.write_bytes(new)
                print(f'labeled {p.name}')
        return 0
    bad = 0
    for f in a.check or []:
        pr = problems(json.loads(Path(f).read_text()))
        if pr:
            bad += 1
            print(f'{Path(f).name}: {pr}')
    return 3 if bad else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
