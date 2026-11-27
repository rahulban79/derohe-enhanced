#!/usr/bin/env python3
"""gt_journal_census.py — R35 GT-B138 census gate (objective GT-R35-O6): chain txs against the playbooks' send journals,
so "0 duplicate sends" is a measured number, never a claim.

Sources (all private, read only, under <GT_HOME>/runs/<run>/ of every run whose events name the network):
  txjournal.jsonl  R35+ (playbooks/gtjournal.TxJournal): one entry per action with every txid it was sent under
  events.jsonl     runs from before the journal: gtjournal.legacy_actions pairs each tx_lost trail with the sc_call
                   that closed it (a resent action's earlier txids)
A duplicate is an action with MORE THAN ONE txid in a valid block (DERO.GetTransaction: valid_block and block_height >
0, the landed() rule of gt_cycle.send). Two windows are reported: `since` (the round's epochs: runs with an event at or
after --since) and `all` (every run with a recorded txid).

  python3 -I harness/gametheory/gt_journal_census.py [--network mainnet] [--since 2026-11-25] [--live] [--write]
    --live   read-only JSON-RPC to the network's daemon (mainnet 127.0.0.1:10102), DERO.GetTransaction in batches of
             BATCH txids, at most RATE requests per second; without --live nothing is read from a node and every txid
             counts as unread (the gate is then UNMEASURED, never PASS)
    --write  the record harness/runtime/gt_journal_census_<network>.json through the record outbox (gtlib.write_record);
             it carries counts, run ids and 12-hex txid prefixes of duplicates only
Exit 0 PASS (measured, 0 duplicates) · 3 UNMEASURED (no --live or unread txids) · 4 duplicates found · 2 usage.
"""
import argparse, json, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / 'playbooks'))
try:                                   # R35 TK1: --help works where playbooks/ is absent (a harness-only copy)
    import gtjournal  # noqa: E402
except ModuleNotFoundError:
    gtjournal = None

BATCH = 25
RATE = 5.0                    # requests / s (the task bound is 20)


def runs_of(runs_dir, network):
    """[(run_id, dir, events)] of every run dir whose events.jsonl has an event on `network`. Torn lines skipped."""
    out = []
    for d in sorted(Path(runs_dir).iterdir()) if Path(runs_dir).exists() else []:
        f = d / 'events.jsonl'
        if not f.is_file():
            continue
        evs = []
        for line in f.read_text(errors='replace').splitlines():
            try:
                evs.append(json.loads(line))
            except ValueError:
                continue
        if any(e.get('network') == network for e in evs):
            out.append((d.name, d, [e for e in evs if e.get('network') == network]))
    return out


def actions_of(run_id, d, events):
    """the actions of one run: its journal entries when it has a txjournal, else its legacy event trail."""
    if (d / gtjournal.TXJ_NAME).exists():
        jr = gtjournal.TxJournal(d, run_id, readonly=True)
        return [dict(e, source='journal', run=run_id) for e in jr.all() if e.get('txids')]
    return [{'id': f'{run_id}:{i}', 'what': a['what'], 'txids': a['txids'], 'status': 'final' if a['txid'] else 'sent',
             'source': 'events', 'run': run_id} for i, a in enumerate(gtjournal.legacy_actions(events))]


def chain_lookup(txids, rpc, batch=BATCH, rate=RATE):
    """{txid: True (in a valid block) | False (not) | None (unread)} through rpc('DERO.GetTransaction', params)."""
    out, gap = {}, 1.0 / rate
    uniq = sorted(set(txids))
    for i in range(0, len(uniq), batch):
        part = uniq[i:i + batch]
        try:
            txs = (rpc('DERO.GetTransaction', {'txs_hashes': part}) or {}).get('txs') or []
        except Exception:  # noqa: BLE001 — unread, never "not landed"
            txs = []
        for j, t in enumerate(part):
            x = txs[j] if j < len(txs) and isinstance(txs[j], dict) else None
            out[t] = None if x is None else bool(x.get('valid_block')) and int(x.get('block_height', 0) or 0) > 0
        time.sleep(gap)
    return out


def census(runs, since=None, lookup=None):
    """-> the census document (pure given lookup: {txid: True/False/None})."""
    acts, recent = [], set()
    for run_id, d, evs in runs:
        a = actions_of(run_id, d, evs)
        acts += a
        if since and any(str(e.get('ts', '')) >= since for e in evs):
            recent.add(run_id)
    look = lookup or {}

    def window(sel):
        c = gtjournal.census(sel, lambda t: look.get(t) is True)
        c['unread'] = sum(1 for e in sel for t in e.get('txids') or [] if look.get(t) is None)
        c['runs'] = len({e['run'] for e in sel})
        c['journal_actions'] = sum(1 for e in sel if e.get('source') == 'journal')
        for x in c['duplicates']:
            x['run'] = next(e['run'] for e in sel if e['id'] == x['id'])
        return c
    doc = {'all': window(acts), 'since': window([e for e in acts if e['run'] in recent]) if since else None,
           'since_ts': since}
    w = doc['since'] if since else doc['all']
    doc['verdict'] = ('FAIL' if doc['all']['duplicates'] or (w and w['duplicates'])
                      else 'UNMEASURED' if lookup is None or doc['all']['unread'] else 'PASS')
    return doc


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--network', default='mainnet', choices=('mainnet', 'testnet', 'sim'))
    ap.add_argument('--since', default=None, help='ISO date/time: the round window starts here')
    ap.add_argument('--live', action='store_true')
    ap.add_argument('--write', action='store_true')
    a = ap.parse_args(argv)
    if gtjournal is None:
        print('gt_journal_census: playbooks/gtjournal.py not found next to harness/', file=sys.stderr)
        return 2
    import gtlib  # noqa: E402
    runs = runs_of(gtlib.GT_HOME / 'runs', a.network)
    lookup = None
    if a.live:
        hp = gtlib.NETWORKS[a.network]['daemon']
        txids = [t for run_id, d, evs in runs for e in actions_of(run_id, d, evs) for t in e['txids']]
        lookup = chain_lookup(txids, lambda m, p: gtlib.rpc_call(hp, m, p, timeout=20, retries=2))
    doc = census(runs, a.since, lookup)
    doc.update(network=a.network, measured_at=gtlib.now(), live=bool(a.live),
               rule='duplicate = one action with > 1 txid in a valid block (DERO.GetTransaction valid_block, block_height > 0)')
    text = json.dumps(doc, indent=1, sort_keys=True)
    if gtjournal.privacy_scan(text):
        print('refused: the census document would carry an address or IP; nothing written')
        return 2
    if a.write:
        print('record:', gtlib.write_record(f'harness/runtime/gt_journal_census_{a.network}.json', text + '\n'))
    w = doc['since'] or doc['all']
    print(f"gt_journal_census {a.network}: {doc['verdict']} · all: {doc['all']['actions']} actions, {doc['all']['txids']} txids "
          f"({doc['all']['landed']} landed, {doc['all']['unread']} unread), {len(doc['all']['duplicates'])} duplicates over "
          f"{doc['all']['runs']} runs" + (f" · since {a.since}: {w['actions']} actions, {len(w['duplicates'])} duplicates, "
                                           f"{w['runs']} runs" if a.since else ''))
    return {'PASS': 0, 'UNMEASURED': 3, 'FAIL': 4}[doc['verdict']]


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
