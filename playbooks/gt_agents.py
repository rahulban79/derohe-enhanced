#!/usr/bin/env python3
"""gt_agents.py — R36 GT-B139 (child rft R35-GT14, D-GT-86): the adversaries of the game-theory playbooks, each with the
outcome an auditor must find on an ISOLATED-testnet record. No LLM; python3 -I; stdlib only. It sends nothing: every
agent is played by an existing playbook / scenario run on --network testnet (the commands are printed by `plan`), and
`verify` re-derives each agent's verdict from the newest testnet record of its kind (tree or record outbox) plus, for the
outside miner, read-only block headers of the testnet node 0 (refused unless it answers testnet=true).

  agent            played by                                                  outcome the auditor requires
  outside_miner    gt_pool_cycle --network testnet + a non-member producer    the epoch's proven blocks carry non-member
                   (gt-testnet produce mining the genesis key, untagged)      miniblocks (the agent acted), the chain
                                                                              audit PASSes and every credited tag is a
                                                                              member's (no credit, no outside tag)
  over_claimer     gt_cycle --network testnet --contracts audit --drill       the planted digest is committed by k
                   D-PART (k auditors commit a planted wrong digest)          auditors and the drill verdict holds (no
                                                                              planted digest wins; dissent recorded)
  partitioned_node gt_testnet_scenarios partition / reveal_reorg             healed; the dropped side reorged deeper
                                                                              than CONFIRM_DEPTH; its tx lost, landed
                                                                              late or pending (never landed twice); a
                                                                              reveal's class matches reveal_expected
  evicted_tx       gt_testnet_scenarios evict_mine_other                      evicted_mined_other and the landed rule
                                                                              finds it on the evicting node (no resend)
  non_revealer     gt_cycle --network testnet --withhold-reveal <wallet>      in a drawn round the withholding wallet's
                   (the wallet Enters each prize round, then sends no Reveal) entries are on chain, unrevealed, its rbond
                                                                              and ONLY its is forfeited, every other
                                                                              entrant revealed and the winner is a
                                                                              revealer (never a withheld entry)

  python3 -I playbooks/gt_agents.py plan                   the commands that play each agent on the testnet
  python3 -I playbooks/gt_agents.py verify [--write]       each agent's verdict; --write: harness/runtime/gt_agents_testnet_<ts>.json
Exit 0 every playable agent PASSes · 3 an agent FAILs or its record is missing.
"""
import argparse, datetime, glob, json, os, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import gtlib  # noqa: E402

CONFIRM_DEPTH = 3
AGENTS = ('outside_miner', 'over_claimer', 'partitioned_node', 'evicted_tx', 'non_revealer')
SERIES = {'outside_miner': 'gt_pool_testnet_2*.json', 'over_claimer': 'gt_cycle_testnet_2*.json',
          'partitioned_node': 'gt_partition_testnet_2*.json', 'reveal': 'gt_reveal_reorg_testnet_2*.json',
          'evicted_tx': 'gt_evict_testnet_2*.json', 'non_revealer': 'gt_cycle_testnet_2*.json'}


def records(pattern, root=ROOT, box=None):
    """[(name, doc)] of harness/runtime/<pattern> (tree + record outbox), by name."""
    bx = Path(box or os.environ.get('DERO_RECORD_OUTBOX') or Path.home() / 'derohe-persist/record-outbox')
    fs = {Path(f).name: Path(f) for f in glob.glob(str(Path(root) / 'harness/runtime' / pattern))}
    fs.update({Path(f).name: Path(f) for f in glob.glob(str(bx / 'harness/runtime' / pattern))})
    out = []
    for k in sorted(fs):
        try:
            out.append((k, json.loads(fs[k].read_text())))
        except (OSError, ValueError):
            pass
    return out


def outside_miner(rec, outside_mb):
    """(verdict, why) of the outside miner on a gt_pool_testnet record. outside_mb: non-member miniblocks in the
    epoch's proven blocks (read from the testnet headers; None = unread). Pure."""
    if not isinstance(rec, dict) or rec.get('network') != 'testnet':
        return 'MISSING', 'no gt_pool_testnet record'
    au = rec.get('audit') or {}
    members = set((rec.get('tags') or {}).values())
    credited = set((au.get('credits') or {}).keys())
    why = []
    if not (au.get('ok') is True and au.get('verdict') == 'PASS'):
        why.append(f"chain audit {au.get('verdict')}")
    if not credited:
        why.append('nothing credited')
    if credited - members:
        why.append(f'credited non-member tags {sorted(credited - members)}')
    if au.get('outside_tags'):
        why.append(f"outside tags {au.get('outside_tags')}")
    if outside_mb is None:
        why.append('outside work unread')
    elif int(outside_mb) <= 0:
        return 'VACUOUS', 'no non-member miniblock in the proven blocks: the agent did not act'
    return ('FAIL', '; '.join(why)) if why else ('PASS', f'{outside_mb} non-member miniblocks, credits {sorted(credited)} all members')


def over_claimer(rec):
    """(verdict, why) on a gt_cycle_testnet record: an audit round with a planted-digest drill (D-PART / D-ALL / D-SYB)
    whose drill verdict holds. Pure."""
    if not isinstance(rec, dict):
        return 'MISSING', 'no gt_cycle_testnet record'
    rounds = [a for a in ((rec.get('results') or {}).get('audits') or []) if a.get('drill_kind') in ('D-PART', 'D-ALL', 'D-SYB')]
    if not rounds:
        return 'MISSING', 'no planted-digest drill round in the record'
    bad = [a.get('audit_round') for a in rounds if not (a.get('drill') or {}).get('ok')]
    return ('FAIL', f'drill verdict failed in rounds {bad}') if bad else ('PASS', f'{len(rounds)} planted-digest round(s), drill ok')


def partitioned_node(rec, reveal=None):
    """(verdict, why) on a gt_partition_testnet record (and a gt_reveal_reorg one when given). Pure."""
    if not isinstance(rec, dict):
        return 'MISSING', 'no gt_partition_testnet record'
    why = []
    if rec.get('healed') is not True:
        why.append('not healed')
    if not rec.get('deeper_than_confirm'):
        why.append(f"reorg depth {rec.get('reorg_depth')} <= CONFIRM_DEPTH {CONFIRM_DEPTH}")
    for t in rec.get('txs') or []:
        if t.get('class') not in ('tx_lost', 'tx_landed_late', 'pending', 'landed'):
            why.append(f"tx class {t.get('class')}")
    if reveal is not None:
        rv = reveal.get('reveal') or {}
        if rv.get('matches') is not True:
            why.append(f"reveal {rv.get('class')} vs expected {rv.get('expected')}")
    return ('FAIL', '; '.join(why)) if why else ('PASS', f"healed, reorg {rec.get('reorg_depth')}, txs "
                                                       f"{[t.get('class') for t in rec.get('txs') or []]}"
                                                       + (f", reveal {(reveal.get('reveal') or {}).get('class')}" if reveal else ''))


def evicted_tx(rec):
    if not isinstance(rec, dict):
        return 'MISSING', 'no gt_evict_testnet record'
    if rec.get('class') == 'evicted_mined_other' and rec.get('landed_rule') is True:
        return 'PASS', 'evicted from the leaf, mined by the hub, found by the landed rule'
    if rec.get('class') == 'not_evicted':
        return 'VACUOUS', 'the leaf still held the tx after its restart: the agent did not act'
    return 'FAIL', f"class {rec.get('class')}, landed_rule {rec.get('landed_rule')}"


def non_revealer(rec):
    """(verdict, why) on a gt_cycle_testnet record: its prize rounds played with --withhold-reveal (R36 GT-B139). Each
    such round must be drawn, hold the withheld entries (the agent committed), count revealed == entrants - withheld (every
    honest entrant revealed), forfeit exactly rbond per withheld entry (gt_prize Draw forf<r>: the agent paid, nobody else
    did) and draw a winner that is not a withheld entry. Pure."""
    if not isinstance(rec, dict) or rec.get('network', 'testnet') != 'testnet':
        return 'MISSING', 'no gt_cycle_testnet record'
    rounds = [x for x in ((rec.get('results') or {}).get('m3_rounds') or []) if x and x.get('withheld')]
    if not rounds:
        return 'MISSING', 'no prize round played with --withhold-reveal'
    why = []
    for x in rounds:
        r, wj = x.get('round'), [int(j) for j in x.get('withheld_entries') or []]
        if not wj:
            return 'VACUOUS', f'round {r}: the withholding wallet has no entry: the agent did not act'
        n, rev = int(x.get('entrants', 0)), int(x.get('revealed', 0))
        if x.get('drawn') != 1:
            why.append(f'round {r} not drawn')
        if rev != n - len(wj):
            why.append(f'round {r}: revealed {rev} != entrants {n} - withheld {len(wj)}')
        if rev < 1:
            why.append(f'round {r}: no honest revealer')
        if int(x.get('forfeited', -1)) != int(x.get('rbond', 0)) * len(wj):
            why.append(f"round {r}: forfeited {x.get('forfeited')} != rbond {x.get('rbond')} x {len(wj)}")
        w = int(x.get('winner_index', -1))
        if w < 0 or w in wj:
            why.append(f'round {r}: winner {w} (withheld entries {wj})')
    if why:
        return 'FAIL', '; '.join(why)
    return 'PASS', (f'{len(rounds)} withheld round(s): bonds forfeited '
                    f"{[x.get('forfeited') for x in rounds]}, winners {[x.get('winner_index') for x in rounds]} all revealers")


def outside_work(rec, rpc=None, state_dir=None):
    """non-member miniblocks in the proven range of a pool record, from the testnet node 0 headers (read-only). The
    member addresses come from the run's private state (GT_HOME/runs/<run>/state.json). None when unreadable."""
    rpc = rpc or gtlib.rpc_call
    hp = gtlib.NETWORKS['testnet']['daemon']
    try:
        if not rpc(hp, 'DERO.GetInfo', None).get('testnet'):
            return None
        st = json.loads((Path(state_dir or gtlib.GT_HOME / 'runs' / str(rec.get('run'))) / 'state.json').read_text())
        members = {st['wallets'][n]['address'] for n, t in (rec.get('tags') or {}).items() if n in st.get('wallets', {})}
        lo, hi = (rec.get('audit') or {}).get('proven_range') or (None, None)
        if lo is None:
            return None
        n = 0
        for h in range(int(lo), int(hi) + 1):
            ms = rpc(hp, 'DERO.GetBlock', {'height': h})['block_header'].get('miners', [])
            n += sum(1 for x in (ms[:-1] if len(ms) >= 2 else ms) if x not in members)
        return n
    except (RuntimeError, OSError, KeyError, ValueError, TypeError):
        return None


def verify(root=ROOT, rpc=None):
    newest = {k: (records(p, root) or [(None, None)])[-1] for k, p in SERIES.items()}
    pool = newest['outside_miner'][1]
    out = {
        'outside_miner': outside_miner(pool, outside_work(pool, rpc) if isinstance(pool, dict) else None),
        'over_claimer': over_claimer(next((r for _, r in reversed(records(SERIES['over_claimer'], root))
                                           if over_claimer(r)[0] != 'MISSING'), None)),
        'partitioned_node': partitioned_node(newest['partitioned_node'][1], newest['reveal'][1]),
        'evicted_tx': evicted_tx(newest['evicted_tx'][1]),
        'non_revealer': non_revealer(next((r for _, r in reversed(records(SERIES['non_revealer'], root))
                                           if non_revealer(r)[0] != 'MISSING'), None)),
    }
    files = {k: v[0] for k, v in newest.items()}
    return {a: {'verdict': v, 'why': w} for a, (v, w) in out.items()}, files


PLAN = {
    'outside_miner': 'gt-testnet produce --dir <D> --miner <bin>/gt-dero-miner-prod --wallet <genesis> --node 0 --cpu-max 20; '
                     'gt_pool_cycle.py --network testnet --wallets chal,u1,m3 --members chal,u1 --miner-spec chal:1:15,u1:1:15 '
                     '--pool-version 4 --S 25000 --beacon-version 3 --follow --anchor-source miner-log --chunks --fast-confirm --epochs 1',
    'over_claimer': 'gt_cycle.py --network testnet --wallets chal,u1,m3 --contracts audit --drill D-PART --drill-k 1 --fast',
    'partitioned_node': 'gt_testnet_scenarios.py reveal_reorg --dir <D> --tx-wallet <light wallet RPC> --deadline-margin 3',
    'evicted_tx': 'gt_testnet_scenarios.py evict_mine_other --dir <D> --tx-wallet <light wallet RPC>',
    'non_revealer': 'gt_cycle.py --network testnet --wallets chal,u1 --withhold-reveal u1 --fast',
}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('cmd', choices=['plan', 'verify'])
    ap.add_argument('--write', action='store_true')
    a = ap.parse_args(argv)
    if a.cmd == 'plan':
        print(json.dumps(PLAN, indent=1))
        return 0
    res, files = verify()
    for k, v in res.items():
        print(f"{v['verdict']:8} {k:17} {v['why']}")
    ok = all(v['verdict'] in ('PASS', 'NOT-RUN') for v in res.values())
    if a.write:
        rec = {'kind': 'gt_agents', 'network': 'testnet', 'measured_at': gtlib.now(), 'agents': res, 'records': files, 'ok': ok}
        out = gtlib.write_record(f"harness/runtime/gt_agents_testnet_{datetime.datetime.now().strftime('%Y%m%dT%H%M%S')}.json",
                                 json.dumps(rec, indent=1, sort_keys=True) + '\n')
        print(f'record {Path(str(out)).name}')
    return 0 if ok else 3


if __name__ == '__main__':
    sys.exit(main())
