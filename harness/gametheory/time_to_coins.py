#!/usr/bin/env python3
"""time_to_coins.py — r32 (artifacts/dero-game-theory-rft.md D-GT-4): how long a pipeline-owned mainnet miner needs to
earn the DERO the mainnet game needs, from the LIVE network difficulty and our hashrate. Read-only: one DERO.GetInfo on
127.0.0.1:10102 (or --difficulty for an offline estimate); nothing is mined, nothing is sent.

Model (reward_analysis.md §3; reward_anchors RW14/RW17/RW19/RW28): a block has 9 normal miniblocks at difficulty D and
one final at 9D; a normal miniblock pays share = CalcBlockReward(h)/10 to its key. During the normal phase (T_normal
seconds per block) the network's normal-phase hashrate is H = 9 D / T_normal, so a miner hashing h gets a fraction
f = min(1, h / H) of the normal slots (R36 GT-B147: H is read from the difficulty, which our own hashrate already
sets, so h / (H + h) counted it twice): 9 f miniblocks per block, Poisson. T_normal and the block time come from the live
reward_intel record (final_phase_ms_mean, block_interval_ms.mean). Our hashrate: h = H_PER_CPU_S x threads x cpu_max/100,
H_PER_CPU_S = 5,344 H per cpu-second, the measured live R30 baseline (94,623.4 H/s at 17.71 cores; dero-rft §0.12 D-22).
r33 GT-B11: that is the QUIET-box rate; the pipeline miner measured 22.4 kH/s on 6.46 cores while the R32 pipelines ran
(rft §13 04:27). Two overrides replace it:
  --hs H                 our hashrate in H/s, as given (e.g. from the miner's TOTAL lines)
  --from-earn-log FILE   the pipeline miner's ACTUAL earning rate: the earn log's chain-credited counter (earn_tick rows,
                         of the fee-inclusive counter only, summed per launch — sizing.measured_rate, r34 CRIT-06),
                         >= 30 min of ticks; it is turned into the effective H/s that earns it at this difficulty
                         (miniblocks/day / blocks/day = 9 f, h = f H) and that h drives the estimate

r34 GT-B11: the RECORD (--write, harness/runtime/gt_time_to_coins.json) is written only from a measured basis: the earn
log (gt_pipeline runs --from-earn-log on the live earn events) or --hs. The R30 quiet-box rate stays a printed estimate
(basis 'r30-quiet-box') and --write refuses it (exit 4) unless --allow-quiet-box; a record from a measurement carries
no h_per_cpu_s field, so nothing downstream can read the quiet-box rate as the basis.

  python3 -I harness/gametheory/time_to_coins.py [--threads 8] [--cpu-max 80] [--target-dero 1.0] [--difficulty D]
                                                 [--hs H | --from-earn-log events.jsonl] [--write [--allow-quiet-box]]
Exit 0 · 2 the earn log holds no measurement · 4 --write refused (quiet-box basis).
"""
import argparse, json, math, sys, urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE))
import econsim  # noqa: E402  (R35 GT-B147: the ONE block time, D-GT-48)
H_PER_CPU_S = 5344.0           # dero-rft §0.12 D-22: 94,623.4 H/s / 17.71 cores, measured live 2026-11-11/12
OUT = ROOT / 'harness/runtime/gt_time_to_coins.json'


def live_info():
    req = urllib.request.Request('http://127.0.0.1:10102/json_rpc',
                                 json.dumps({'jsonrpc': '2.0', 'id': '1', 'method': 'DERO.GetInfo'}).encode(),
                                 {'Content-Type': 'application/json'})
    return json.load(urllib.request.urlopen(req, timeout=10))['result']


def hs_from_rate(dero_day, D, height, block_ms, final_ms):
    """the effective H/s that earns `dero_day` DERO/day at difficulty D (the inverse of estimate()): miniblocks/day =
    dero_day / share, 9 f = miniblocks per block, h = f H (R36 GT-B147: f = h / H, H the difficulty-derived whole-network
    rate). None when the rate is not inside (0, every normal slot] (f > 1). Pure."""
    share = (123000 >> ((height + 7000000) // 7000000)) // 10
    t_normal = max((block_ms - final_ms) / 1000.0, 1.0)
    H = 9 * D / t_normal
    blocks_day = 86400.0 / (block_ms / 1000.0)
    f = dero_day * 100000.0 / share / blocks_day / 9
    if not 0 < f <= 1:
        return None
    return f * H


def earn_log_rate(path):
    """(DERO/day, hours) measured from an earn log (events.jsonl), by sizing.measured_rate (restart-aware; None when
    fewer than 2 ticks or under 30 min). Unreadable rows are skipped."""
    import sizing
    rows = []
    for line in Path(path).read_text(encoding='utf-8', errors='replace').splitlines():
        try:
            rows.append(json.loads(line))
        except ValueError:
            continue
    return sizing.measured_rate([r for r in rows if isinstance(r, dict)])


def estimate(D, height, threads, cpu_max, target_dero, block_ms, final_ms, hs=None):
    reward = 123000 >> ((height + 7000000) // 7000000)          # CalcBlockReward (RW06)
    share = reward // 10
    t_normal = max((block_ms - final_ms) / 1000.0, 1.0)
    H = 9 * D / t_normal
    h = float(hs) if hs is not None else H_PER_CPU_S * threads * cpu_max / 100.0
    f = econsim.our_fraction(h, H)           # R36 GT-B147: min(1, h / H), never h / (H + h)
    per_block = 9 * f
    blocks_day = 86400.0 / (block_ms / 1000.0)
    mb_day = per_block * blocks_day
    dero_day = mb_day * share / 100000.0
    need_mb = math.ceil(target_dero * 100000 / share)
    first_s = (block_ms / 1000.0) / per_block
    return {'height': height, 'difficulty': D, 'reward_atomic': reward, 'share_atomic': share,
            't_normal_s': round(t_normal, 2), 'network_normal_hs': round(H), 'our_hs': round(h), 'fraction': round(f, 5),
            'miniblocks_per_block': round(per_block, 4), 'miniblocks_per_day': round(mb_day, 1),
            'dero_per_day': round(dero_day, 3), 'target_dero': target_dero, 'miniblocks_needed': need_mb,
            'expected_first_miniblock_s': round(first_s, 1), 'expected_hours_to_target': round(need_mb / mb_day * 24, 2),
            'p_zero_in_1h': round(math.exp(-mb_day / 24), 6),
            **({'basis': 'measured'} if hs is not None else
               {'basis': BASIS_QUIET, 'threads': threads, 'cpu_max': cpu_max, 'h_per_cpu_s': H_PER_CPU_S,
                'h_per_cpu_s_source': 'dero-rft §0.12 D-22 (live R30 baseline)'}),
            'hs_source': 'given (--hs or the earn log)' if hs is not None else 'H_PER_CPU_S x threads x cpu_max (R30 quiet box)'}


BASIS_QUIET = 'r30-quiet-box'


def record_ok(e):
    """r34 GT-B11: a time-to-coins record may be written only from a measured basis (the earn log or --hs): None, or the
    refusal text. Pure."""
    if e.get('basis') != 'measured' or 'h_per_cpu_s' in e:
        return 'the estimate rests on the R30 quiet-box rate (no earn-log measurement): not written as the record'
    if e.get('hs_source', '').startswith('the earn log') and not (e.get('measured') or {}).get('hours'):
        return 'an earn-log basis without its measured hours'
    return None


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--threads', type=int, default=8)
    ap.add_argument('--cpu-max', type=int, default=80)
    ap.add_argument('--target-dero', type=float, default=1.0)
    ap.add_argument('--difficulty', type=int, default=None)
    ap.add_argument('--height', type=int, default=None)
    g = ap.add_mutually_exclusive_group()
    g.add_argument('--hs', type=float, default=None, help='our hashrate in H/s (replaces the R30 quiet-box rate)')
    g.add_argument('--from-earn-log', default=None, help='an earn events.jsonl: the measured earning rate sets our H/s')
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--allow-quiet-box', action='store_true', help='write the record even on the R30 quiet-box basis')
    a = ap.parse_args(argv)
    if a.hs is not None and a.hs <= 0:
        ap.error('--hs must be > 0')
    live = json.loads((ROOT / 'harness/runtime/gt_reward_live.json').read_text()).get('aggregate', {})
    block_ms = econsim.BLOCK_S * 1000.0                 # R35 GT-B147 (D-GT-48): the ONE block time, not the 59-block sample
    final_ms = live.get('final_phase_ms_mean') or 7863.6
    if a.difficulty is None:
        info = live_info()
        D, H = int(info['difficulty']), int(info['height'])
        src = 'live DERO.GetInfo 127.0.0.1:10102 (read-only)'
    else:
        D, H, src = a.difficulty, a.height or 7905379, 'given'
    hs, measured = a.hs, None
    if a.from_earn_log:
        rate, hours = earn_log_rate(a.from_earn_log)
        if rate is None:
            print(f'time_to_coins: the earn log holds no measurement ({hours:.2f} h of ticks; >= 0.5 h and a credit needed)')
            return 2
        hs = hs_from_rate(rate, D, H, block_ms, final_ms)
        if hs is None:
            print(f'time_to_coins: a measured {rate:.3f} DERO/day is not reachable at difficulty {D}')
            return 2
        lp = Path(a.from_earn_log)
        measured = {'earn_log': f'{lp.parent.name}/{lp.name}', 'hours': round(hours, 2), 'measured_dero_per_day': round(rate, 3),
                    'effective_hs': round(hs)}
    e = estimate(D, H, a.threads, a.cpu_max, a.target_dero, block_ms, final_ms, hs=hs)
    if measured:
        e['measured'] = measured
        e['hs_source'] = 'the earn log chain-credited rate (sizing.measured_rate), inverted at this difficulty'
    elif a.hs is not None:
        e['hs_source'] = 'given (--hs)'
    e['difficulty_source'] = src
    e['phase_source'] = ('block time econsim.BLOCK_S (D-GT-48); final phase harness/runtime/gt_reward_live.json aggregate '
                         f"final_phase_ms_mean (n {live.get('blocks')} blocks)")
    print(json.dumps(e, indent=1))
    if a.write:
        why = record_ok(e)
        if why and not a.allow_quiet_box:
            print(f'time_to_coins: --write refused: {why}')
            return 4
        OUT.write_text(json.dumps(e, indent=1, sort_keys=True) + '\n')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
