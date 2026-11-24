<!-- R34 discovery report, scrubbed copy for the repo (W34-1 coherence, 2026-11-18): local paths, the scratch directory, IPs, addresses, full ids and the author handle are replaced by placeholders; the text is otherwise verbatim. It is a discovery-phase record: statuses in it are as found, the child rft §7/§8.4 carry the current ones. -->

# R34 nogo-2: alternatives research for N4, N5, N6

Scope: child rft §9 (artifacts/dero-game-theory-rft.md:479-487) and gametheory/mechanisms.json:141-158.
Nothing was written to the repo. Scratch checks: scratchpad/r34/nogo2/checks.py, run with `nice -n 15 python3 -I`
(output quoted below). There were no mainnet RPC calls and no transactions.

## 0. Code facts the alternatives rest on (all read in this session)

| # | Fact | Evidence |
|---|---|---|
| F1 | Block reward = `BaseReward >> ((h+RRI)/RRI)`, which is 30,750 atomic at h ≈ 7.9 M | blockchain/transaction_execute.go:60-62; r33_pool_math.md:19 |
| F2 | `full_reward = base_reward + fees`, split `/len(MiniBlocks)`, the leftover to the integrator | transaction_execute.go:126-131 |
| F3 | Every executed tx's fee is summed into `fees_collected`, including reverted SC txs | blockchain.go:1017-1028; reward_analysis.md:99-102 |
| F4 | The fee has a floor only: `calculated_fee > provided_fee` rejects. No upper bound was found by grep in blockchain/, walletapi/ or config/ | blockchain.go:890-892, 1330-1334; tx_fees.go:35-43 |
| F5 | Wallet RPC `transfer` takes `fees`. A non-zero value is used as given (it is auto-computed only when 0) | rpc/wallet_rpc.go:234; walletapi/transaction_build.go:139; walletapi/rpcserver/rpc_transfer.go:82 |
| F6 | The mempool lists txs sorted by fee | blockchain/mempool/mempool.go:305-314 |
| F7 | No DVM builtin exposes a tx fee or the block's miner. Builtins are listed at dvm/dvm_functions.go:170-625 (SIGNER :307, DEROVALUE :434, SEND_DERO_TO_ADDRESS :377, BLOCK_HEIGHT :289, RANDOM :253) | dvm_functions.go; D-GT-3 rft:90 |
| F8 | Gas: compute limit fixed at 10,000,000 (dvm/sc.go:240). Storage limit is min(fee, 20000) (sc.go:246-252; config/config.go:46). SC call data is charged as storage gas (sc.go:261-262) | dvm/sc.go |
| F9 | gt_pool: a beta % burn of every inflow (gt_pool.bas:69-73). `Fund(e)` accepts the current or a later epoch (gt_pool.bas:100-104). Payout is `min(P·W/TW, P·cap/100)` (econsim m5_payout) | gt_pool.bas |
| F10 | Proving a gt_pool block costs about 62–65 % of a miniblock's reward when members are small | gametheory/research/r33_pool_math.md:194-195 |
| F11 | econsim `stop_inflow_check` treats `token_issuance` as an allowed source | harness/gametheory/econsim.py:SOURCES_OK |

Scratch run (checks.py) output, verbatim:
```
hashrate_gain tip 10%/block 0.1
tip 100 share 3085 gain/miniblock 10 leftover 0
tip 3075 share 3382 gain/miniblock 307 leftover 5
tip 30750 share 6150 gain/miniblock 3075 leftover 0
gt_pool net to members of S 80000 before proof costs; tip delivers 100000 minus tx fee floor (20/KB)
QF k 2 subsidy 10000 with fee F=1000 net 9000
QF k 10 subsidy 90000 with fee F=1000 net 81000
QF k 100 subsidy 990000 with fee F=1000 net 891000
pairwise bound k 10 k(k-1)M with M=1000 90000
pairwise bound k 100 k(k-1)M with M=1000 9900000
linear match one vs split 5000.0 5000.0
DAC bonus one vs split 500.0 500.0
stop_inflow sponsor+fees {'ponzi_shaped': False, ...}
stop_inflow emission-yield {'ponzi_shaped': True, 'bad_payouts': 5, ...}
stop_inflow token_issuance (allowed list!) {'ponzi_shaped': False, 'bad_payouts': 0, 'sources': ['token_issuance']}
```
Correction to that output: the line "tip delivers 100000 minus tx fee floor" is wrong. The floor is part of the fee, so
the whole fee is the tip. Delivery is therefore 100 % of the fee. See ALT-N4-a.

## Sources fetched (WebFetch / WebSearch this session)
- S1 Buterin, Hitzig, Weyl, "A Flexible Design for Funding Public Goods", https://arxiv.org/abs/1809.06421. The
  abstract says QF is "first best" under the "standard model", and that its variants "help protect against collusion".
- S2 Buterin, "Pairwise coordination subsidies", https://ethresear.ch/t/pairwise-coordination-subsidies-a-new-quadratic-funding-design/5553.
  The coefficient is k_ij = M/(M+Σ√c_ip√c_jp), and the loss bound for k colluders is k(k−1)M.
- S3 Miller, Weyl, Erichsen summary, https://ethresear.ch/t/collusion-resistance-and-plurality-in-quadratic-mechanisms-paper-summary/14545.
  It says "we’ll be assuming that our mechanisms have accurate information about group memberships".
- S4 Carlsten, Kalodner, Weinberg, Narayanan, https://blog.citp.princeton.edu/2016/10/21/bitcoin-is-unstable-without-the-block-reward/.
  It reports that "with only transaction fees, the variance of the miner reward is very high", along with undercutting and
  selfish mining that "gets worse". The CCS PDF itself was fetched as binary and was not parsed, so this report relies on
  the blog post only.
- S5 Moneropedia, tail emission, https://www.getmonero.org/resources/moneropedia/tail-emission.html: about 0.6 XMR per
  block, kept forever.
- S6 EIP-1559, https://eips.ethereum.org/EIPS/eip-1559. Burning the base fee "removes miner incentive to manipulate the fee".
- S7 Wikipedia, Assurance contract (Tabarrok's dominant assurance contract), https://en.wikipedia.org/wiki/Assurance_contract.
- S8 Cointelegraph, "DeFi abandons ponzinomics for real yield", https://cointelegraph.com/magazine/defi-abandons-ponzinomics-real-yield/
  (journalism, not a study).
- S9 WebSearch on real yield. It found explainers only and no rigorous study. dossier F8 [38][44] (Uniswap TVL fell $1.29 B
  when mining ended) stays the evidence for N5.

---

## N4: a contract that raises or redirects the block reward

**Why it was rejected (re-verified).** The reward is a pure function of height (F1). A contract can only send DERO it
holds (F7, D-GT-3), and changing the reward is consensus (D-21).

**The legitimate goal.** More DERO per unit of honest work, reaching many independent miners in a linear, split-neutral way.

### ALT-N4-a: a protocol-native miner tip (fee above the floor). GO-CANDIDATE
- **Mechanism.** A sponsor sends an ordinary tx (a 0-value self-transfer) with `fees = T` (F5). Consensus adds T to
  `full_reward` and splits it /10 across the block's miniblocks, with the leftover to the integrator (F2). At T = 3,075
  (10 % of a block reward), every miniblock earns +307 atomic (checks.py).
- **Why the defect does not come back.** No protocol change is needed: this uses the existing fee rule, so it is
  NON-CONSENSUS (every node already validates it identically, F2–F4). The payout is linear per accepted miniblock, the
  same split that research Q1 found Sybil-neutral (mechanisms.json N8). It has no registration, no burn and no proof cost.
  The whole fee reaches miners. Through gt_pool, at most 80 % of a sponsor's money reaches members (beta 20, F9), and the
  proofs then cost about 62–65 % of a miniblock reward (F10).
- **DVM feasibility.** It needs no contract. A contract cannot see fees (F7), so a contract cannot verify a tip. Anyone
  can verify it from the tx's public `Statement.Fees` (transaction/transaction.go:226-233).
- **econsim check.** Apply `hashrate_gain(R, T)` (returns T/R = 0.1 for T = 3,075). Add a new `tip_undercut_ratio` gate:
  the tip per block divided by the block reward must stay well below 1. Carlsten et al. (S4) show that fee-dominated
  rewards bring undercutting and selfish-mining gains. The threshold is UNVERIFIED for DERO's 10-miniblock split and needs
  a sim.
- **Risks.** (1) Large tips concentrated in one block favour forking or withholding (S4), so spread them over many blocks
  (see b). (2) Large miners get tips in proportion to their work. That is linear, not targeted: there is no 30 % cap.
  (3) Fee size is public, but the sender is ring-hidden. (4) The tips must be labelled as sponsor tips and never shown as
  organic fees (N3).
- **Verdict.** GO-CANDIDATE. It is the cheapest honest way to add value per hash. Pre-flight it on the sim chain, then
  run it on mainnet with a small budget (D-GT-5).

### ALT-N4-b: a tip schedule plus a beacon attestation ledger. GO-CANDIDATE
- **Mechanism.** Split the budget B into n tips of B/n, one per block over n blocks. This keeps each block's addition
  small, which avoids the S4 variance regime. Publish the tip txids and the measured totals through
  `gt_beacon.Publish(k, v, from, upto)` (gt_beacon.bas:25). The beacon carries measured figures only (gt_beacon.bas:4-5).
- **Why the defect does not come back.** It is not a reward change. The beacon is a record that anyone can check against
  chain data, so it promises nothing.
- **DVM feasibility.** gt_beacon already exists. Publishing costs storage gas for the key and value bytes (F8, under
  20,000).
- **econsim check.** Add a variance check: compare the per-miner income variance of a lump tip against a spread tip under
  the existing miniblock model. Add a stop-inflow ledger with source `sponsor`, which passes per checks.py.
- **Risks.** A tip tx might not be included in its target block, because inclusion is the template builder's choice
  (miner_block.go:229). It then lands in a later block, which is harmless.
- **Verdict.** GO-CANDIDATE. It is a tools/playbook change (`playbooks/` tip runner plus beacon entries).

### ALT-N4-c: gt_pool `Fund(e)` for future epochs as a targeted top-up. GO-CANDIDATE (already built, used differently)
- **Mechanism.** A sponsor pre-funds future epochs (gt_pool.bas:100-104 allows e ≥ the current epoch). The money is paid
  only to verified miniblocks, with the 30 % per-identity cap. It is the "redirect" half of N4, done with the sponsor's
  DERO rather than the protocol reward.
- **Why the defect does not come back.** It moves only DERO the contract holds (D-GT-3).
- **Trade-off against ALT-N4-a.** The cap targets many independent miners, at the cost of the burn plus the proof cost
  (F9, F10). Recommendation: use (a) for broad uplift, and use (c) only when the targeting is worth its cost.
- **econsim check.** Run `m5_member_net` against a tip-equivalent `my_share·B` and report the efficiency ratio. That
  ratio is an R34 metric.
- **Verdict.** GO-CANDIDATE: a playbook and metric, no code change.

### ALT-N4-d: tail emission or another reward-curve change. STAYS-NO-GO (CONSENSUS, disclosure-only)
- Monero keeps about 0.6 XMR per block forever for security (S5). On DERO this would change `CalcBlockReward`, which is
  CONSENSUS (D-21). It also contradicts the 21 M supply claim (dossier D6). At most it can be a written proposal to the
  Foundation, never an implementation.

---

## N5: emission-funded yield with promised returns

**Why it was rejected (re-verified).** Value comes only from later buyers. Liquidity mining TVL left when the program
ended (dossier F8 [38][44]; S8). Issuance without a buyer adds no hashrate: `hashrate_gain` says so in its docstring
(econsim.py:189-194).

**The legitimate goal.** A reason to stay and hold, a return that is real, and capital commitment.

### ALT-N5-a: a "real yield" share of same-epoch fees, shown as realized figures only. GO-CANDIDATE
- **Mechanism.** Pay stakers only from fees earned in the same epoch, as gt_service ClaimRebate already does
  (gt_service.bas:175-203). The beacon publishes past realized rates. It never shows an APR or a projection.
- **Why the defect does not come back.** The source is `fees_same_epoch`, which the stop-inflow check passes. Real-yield
  protocols are defined as distributing "actual revenue" (S8).
- **econsim check.** `stop_inflow_check` on the fee ledger (passes, see checks.py). `m2_wash_profitable` must stay False
  (econsim.py:106).
- **Risks.** Wash-fee self-dealing (M2, already modelled), and very small revenue at the current SC activity level.
- **Verdict.** GO-CANDIDATE. Most of it exists already. The new part is the rule that only realized figures are shown.

### ALT-N5-b: a pre-committed, finite sponsor schedule (the honest analogue of an emission schedule). GO-CANDIDATE
- **Mechanism.** The sponsor locks the whole budget up front with `Fund(e)` for epochs e..e+N (F9). Anyone can audit the
  schedule with DERO.GetSC. It has a declared end. A member's return depends on the other members' work (W/TW), so no
  rate is promised.
- **Why the defect does not come back.** The funds exist before anyone joins: source `sponsor`, not later entrants. It
  creates no new token.
- **DVM feasibility.** It works with the existing code. Each `Fund` call is under the 10 T per-epoch bound
  (gt_pool.bas:103).
- **econsim check.** A new `n5_schedule_cliff` check: model member retention when the schedule ends, as the F8
  analogue. Report the end date on the page.
- **Risks.** Miners leave at the end of the schedule (F8). This is a disclosure item, not a defect.
- **Verdict.** GO-CANDIDATE.

### ALT-N5-c: close the econsim gap where `token_issuance` passes the Ponzi check. GO-CANDIDATE (harness, NON-CONSENSUS)
- **Evidence.** checks.py shows that a ledger paying only `token_issuance` returns `ponzi_shaped: False`. That source is
  allowed for M1's MAT (econsim.py:SOURCES_OK). An N5-style emission yield therefore passes the stop-inflow gate unflagged.
- **Fix.** Add an `n5_issuance_yield_check`. It fails any mechanism whose recurring payout source is `token_issuance`
  without an external buyer, using `hashrate_gain` value 0 as the reasoning. Also add a planted N5 positive, the way
  `ledger_nogo_pyramid` plants N1.
- **Verdict.** GO-CANDIDATE for R34 harness hardening (KAT-style: the planted positive must be flagged).

### ALT-N5-d: lock-up commitment without yield (stake boost as a weight, not a payment). STAYS AS BUILT
- gt_pool's stake boost already turns locked DERO into a weight, not a payment. The transfer bound is 3 − 2√2
  (`m5_max_stake_transfer`), and the stake is never burned (gt_pool.bas:116). No new item is needed. It is listed so that
  R34 does not re-propose "stake yield".

---

## N6: quadratic funding without Sybil resistance

**Why it was rejected (re-verified by computation).** A contribution c split over k identities draws a QF subsidy of
(k−1)·c (checks.py: k = 10 gives 90,000 on c = 10,000). An entry fee F per identity removes only (k−1)·F, so the net
gain at F = 1,000 is still 81,000. Pairwise discounting (S2) bounds the loss at k(k−1)M, and that bound grows with the
number of Sybils (9.9 M at k = 100). COCM (S3) assumes known group membership. DERO accounts are anonymous and cheap
(dossier implication 12).

**The legitimate goal.** Fund public goods that miners share, weighted by broad support. Examples: miner and node
software, and a shared proof relayer that lowers the F10 proof cost for all gt_pool members (one proof credits every
member miniblock in a block, r33_pool_math.md:185-190).

### ALT-N6-a: a linear, capped matching pool. GO-CANDIDATE
- **Mechanism.** A sponsor's match is r·c per contribution, up to a pool cap and a per-project cap.
- **Why the defect does not come back.** Splitting does not change the total, because the match is linear
  (checks.py: 5,000 = 5,000). Self-funding gains r·c of the sponsor's money, so r < 1 and a per-project cap bound that
  leak.
- **DVM feasibility.** DEROVALUE, STORE/LOAD and SEND_DERO_TO_ADDRESS (dvm_functions.go:434, :143, :377). The integer
  arithmetic needs the wrap guards from rft §10 lesson 3. Gas is well under 10 M compute.
- **econsim check.** A new `n6_split_gain_linear` (must be 0) and a self-dealing bound of r·cap.
- **Risks.** Self-matching: a project owner donates to their own project to pull the match. That is bounded but nonzero,
  so set r ≤ 0.5. Plutocratic weighting is inherent to linear matching.
- **Verdict.** GO-CANDIDATE. It needs a new contract and the full R34 audit standard.

### ALT-N6-b: a dominant assurance contract for miner public goods. GO-CANDIDATE
- **Mechanism.** Tabarrok (S7). Contributors pledge toward a threshold before a deadline height. If the threshold is not
  reached, every pledge is refunded plus a sponsor bonus b·c. If it is reached, the funds go to the project's address,
  for example the proof-relayer budget.
- **Why the defect does not come back.** Both the bonus and the refund are linear in c, so splitting gains nothing
  (checks.py: 500 = 500). Pledging only to collect the bonus pushes toward success, which is the outcome the design wants.
  The bonus is funded by a sponsor deposit made at creation, which the stop-inflow check passes.
- **DVM feasibility.** It uses BLOCK_HEIGHT (:289) for the deadline and SIGNER (:307) for refunds. Pledges must be
  non-anonymous (ringsize 2), because an anonymous SIGNER is zero and the money cannot be refunded (see the zero-signer
  revert, transaction_execute.go:286). A per-pledger map is needed, so storage gas grows per pledger (under 20,000 per
  tx, F8). The threshold check needs an overflow guard.
- **econsim check.** A new `dac_payoffs`: show that pledging dominates abstaining for a bonus b > 0. Run a planted test
  where the threshold is missed and the refunds plus bonus must equal the deposits plus the bonus exactly (the solvency
  invariant H6).
- **Risks.** The sponsor carries the bonus loss. Grief by a last-block pledge makes success happen, which is not a loss.
  A non-anonymous pledge leaks the pledger's address.
- **Verdict.** GO-CANDIDATE (new contract, R34 security standard).

### ALT-N6-c: work-weighted linear retro-funding. NEEDS-RESEARCH
- **Mechanism.** Verified gt_pool members allocate a sponsor pot to projects that have already delivered. Each member's
  weight is their verified credits (census), capped at 30 %, and the allocation is linear in that weight.
- **Why the defect does not come back.** Weight is work, which is split-neutral like M5 (`m5_split_gain` ≤ 0).
- **Open issues.** Weight is divisible but not Sybil-gainable. Even so, voter bribery or collusion (the M1 juror problem,
  GT-B4) and plutocracy by the largest miners are not solved. The cap is per identity and bypassable at the cost of the
  entry fee (dossier finding 5).
- **Verdict.** NEEDS-RESEARCH: an econsim bribery model first.

### ALT-N6-d: pairwise-bounded QF or COCM on DERO. STAYS-NO-GO
- S2's bound k(k−1)M is unbounded in the number of Sybils k. S3 needs accurate group membership, which anonymous DERO
  accounts cannot provide. Keep it in the NO-GO ledger with these two citations as the new evidence.

## D-21 classification
Every alternative except ALT-N4-d is NON-CONSENSUS. Each one is a user tx under existing rules (F2–F5), an existing or
new DVM contract running unmodified DVM code, or a harness or playbook change. No node, blockchain or DVM source changes.
ALT-N4-d is CONSENSUS and is a proposal only.

## UNVERIFIED
- The tip undercut threshold for DERO's /10 split (needs a sim).
- That no wallet or daemon fee cap exists beyond the grep in F4.
- The CCS paper body (S4), which was read via the blog post only.
- The COCM formulas, which were not in S3.
