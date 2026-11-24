# R34: alternatives to the NO-GO ledger (N1–N9), as checked design

R34 workstream W34-10 (child rft §8.4, decision D-GT-39). Every alternative to a NO-GO entry that the R34
discovery agents found is listed here with its verdict. Every alternative except ALT-N2-c and ALT-N8-d has an econsim
check of the property that would make it safe. The NO-GO ones each have a planted check that must flag them.

- The ledger with the reasons is in `gametheory/mechanisms.json`. Each alternative entry has `alternative_to`, `status`,
  `reason`, `econsim_check`, `consensus_class`, and `crit10_rank` if it is a GO-CANDIDATE.
- The checks are in `harness/gametheory/econsim.py` (section R34, registry `R34_CHECKS`).
- The KAT is `harness/kat/test_gt_econsim_r34.py`.
- gt_gate G35 and the gt_pipeline implementation stage both refuse a ledger whose alternatives are not linked to a
  registered, passing check.

**What GO-CANDIDATE means.** The safety property holds in the model. The alternative has not been built.

- Anything that touches a contract still needs the contract itself, its DVM tests, a joint gas budget (CRIT-08) and an
  independent audit (GT-B21) before any mainnet use.
- Mainnet is the only place a result counts. The simulator and testnet are pre-flight only (D-GT-5).

**Consensus.** Nothing here changes what the chain computes (D-21). ALT-N4-d and ALT-N7-d are CONSENSUS and stay
proposals only. The DVM builtin BLAKE2S mentioned under ALT-N2-b is also CONSENSUS.

Reproduce: `python3 -I harness/gametheory/econsim.py` (the `[name]` lines) and
`python3 -I harness/kat/test_gt_econsim_r34.py`.

## 0. Harness findings fixed along the way

1. **N5-c: the Ponzi check passed `token_issuance` (nogo-2 F11).**
   - Before the fix, an N5-style emission yield returned `ponzi_shaped: False`.
   - `stop_inflow_check` now flags any payout funded by issuance unless it names an outside `buyer`. M1 names its buyer
     (the boost demand from M2/M3: fees and sponsors).
   - A planted N5 ledger (`ledger_nogo_emission_yield`) is flagged, with 5 of 5 payouts counted as
     `issuance_without_buyer`.
   - Check `n5c_issuance_yield`; KAT GT4 and KAT E3.
2. **M5 had no funding ledger (nogo-1 §0).**
   - `ledger_m5` covers the sponsor Fund, entry fees of the same epoch and the prover fee.
   - The source `fees_same_epoch_work_weighted` is now written down: a gt_pool entry fee joins the pot of its own epoch,
     and that pot is paid out by verified work.
   - Check `ponzi_m5_ledger`.
3. **The tag test trusts its labels.**
   - A second test, `funding_replay`, replays deposits and payouts by amount and asks where each payout's money can
     come from. Sponsor money and the payee's own deposits may pay it. Fees may pay only payouts for the same epoch.
     Entry money may pay only payees who joined no later than the depositor.
   - Result: the pyramid is pay-earlier-from-later, with 170,953 atomic funded by later entrants. gt_pool passes with 0
     later-funded and 0 insolvent, with and without 8-epoch smoothing.
   - Check `replay_stop_inflow`; KAT E2.
4. **N9 was missing from mechanisms.json (COH-07).** It has been added, with the reason amended from nogo-3. See §N9.
5. **M1 is marked `superseded_by: M5`.** The DVM cannot read headers, so an M1 claim is not bound to real mining
   (GT-A07/A09/A17; child rft §8.1). The status stays GO because the R32 contract record and its tests still exist.

## N1 — referral pyramid / pay earlier participants from later deposits

**Legitimate goal:** more independent miners, by rewarding the people who bring them in.

| id | verdict | why it is safe, or why not | econsim check: result |
|---|---|---|---|
| ALT-N1-a | GO-CANDIDATE | Credit is single-level and matched to work. The referrer's credit is ρ × its direct referee's verified miniblocks, paid from a pot that only the sponsor funds (`FundRef`), never from a referee's Register fee. Depth 1 stays outside the impossibility region of Babaioff et al. (Thm 3.1, depth ≥ 3). | `n1a_referral`: pays ≤ the pot (999,995 of 1,000,000). A depth-2 referrer gets 0. A split referee gives the same pay (666,666 = 666,666). The replay passes the sponsor-funded variant and flags a referral paid from a referee's entry fee (500 atomic later-funded). |
| ALT-N1-b | NEEDS-RESEARCH | A retro bounty paid for a measured rise in outside verified miniblocks. The attribution is fakeable by an operator who holds both keys, and the jury judgement is not modelled. | `n1b_retro_bounty`: the bounty is linear in the attributed rise (an operator split over two keys gains 0). |
| ALT-N1-c | NO-GO | The census is per KeyHash, not per operator, so a release indexed to the census pays Sybil keys. | `n1c_census_index_sybil` (planted): one 60 % miner split over 1/2/4/8 keys releases 40,000 / 70,000 / 85,000 / 90,000 atomic. |

**Limit of ALT-N1-a:** a referrer cannot prove that it recruited anyone, so this is a participation bonus, not a
recruitment reward. It needs a new SCID, a re-measured proof gas and a higher pfee, because the margin is 73 over the
1,927 storage gas.

## N2 — SC-native PoW faucet

**Legitimate goal:** a newcomer gets its first DERO and gas without buying any.

| id | verdict | why it is safe, or why not | econsim check: result |
|---|---|---|---|
| ALT-N2-a | GO-CANDIDATE | Fee-on-claim. Register with 0 deposit; the fee is deducted from the first claim (check before subtract, because DVM uint64 wraps) and goes into the *current* epoch through `inflow()`. The newcomer's first DERO is its own AstroBWT work. | `n2a_fee_on_claim`: 3,000 fuzzed claims (amt < owe, amt = 0, amt ≥ owe) with no wrap and balance ≥ burned. A planted wrapping subtract is caught. The 60 % cap-split gain is 29,999,000 both upfront and on claim. |
| ALT-N2-b | NEEDS-RESEARCH | Bind each tag to the KeyHash seen mining for it, and apply the 30 % cap per KeyHash group. k wallet keys restore the gain at k registration PoWs. It may penalise a shared rig, and it needs more storage per proof. | `n2b_cap_by_keyhash`: 3 tags on one key gain −2,000. 2 keys gain 29,999,000 (a recorded residual). |
| ALT-N2-c | GO-CANDIDATE (tooling) | A simulator/testnet "learn to mine" kit. It uses only the registration grant that exists off mainnet, and it refuses mainnet. | `n2c_testnet_only`: the rule `!globals.IsMainnet() \|\| chain.simulator` is in blockchain/transaction_execute.go. Mainnet is refused. Real DERO routed: 0 (hashrate gain 0). |

## N3 — marketing subsidised activity as organic

**Legitimate goal:** show outsiders that the games are used.

| id | verdict | why it is safe, or why not | econsim check: result |
|---|---|---|---|
| ALT-N3-a | GO-CANDIDATE | Inflow provenance on chain in gt_pool v3. Entry fees (Ff), sponsor Fund (Fs), fee-on-claim deductions (Fq) and prover fees (Fp) go into separate keys, so the subsidy is recorded where it enters. | `n3a_inflow_provenance`: over 40 random epochs, balance = burned + open pot exactly (residual 0). A planted leaked deduction is caught (residual −7,000). Organic share is 0.49 % in that run. |
| ALT-N3-b | GO-CANDIDATE | A net-of-subsidy publishing gate. A figure is published only as gross, sponsor, operator and organic, where organic = gross − sponsor − operator, with a past height range. The gate fails closed. | `n3b_net_of_subsidy`: the split figure passes. Gross-as-organic, a missing split and a future range are refused (KAT E6 adds negative-organic, reversed-range and APR cases). |
| ALT-N3-c | NEEDS-RESEARCH | Wash-trading forensics on our own activity. The gt_pool amounts are fixed (1,000 / 2,000), so amount-based tests carry 0 bits, and there are only 453 mainnet game calls. | `n3c_wash_forensics_power` |

## N4 — a contract that raises or redirects the block reward

**Legitimate goal:** more DERO per unit of honest work, split-neutral.

| id | verdict | why it is safe, or why not | econsim check: result |
|---|---|---|---|
| ALT-N4-a | GO-CANDIDATE | A protocol-native tip: a fee above the floor. Consensus adds every fee to `full_reward` and splits it per miniblock (transaction_execute.go:127-134). | `n4a_tip_split_neutral`: the whole tip is delivered (shares + leftover = reward + tip for tips of 100 / 3,075 / 30,750). A tip of 3,075 gives each miniblock +307 (share 3,382, leftover 5). One identity and three identities earn the same. tip/reward = 0.1. |
| ALT-N4-b | GO-CANDIDATE | A tip schedule (B/n per block over n blocks) plus a gt_beacon attestation of the tip txids. | `n4b_tip_spread_variance`: same mean, and a miner's income variance falls n-fold (closed form 4.75e9 → 4.75e8 at n = 10, f = 0.05; Monte Carlo 5.03e9 → 4.75e8). |
| ALT-N4-c | GO-CANDIDATE | gt_pool `Fund(e)` for future epochs as a targeted top-up (already built). | `n4c_fund_targeting`: per sponsor DERO, 80 % reaches members, against 1.23 % for a tip (×65). |
| ALT-N4-d | NO-GO | Tail emission or another change to the reward curve is CalcBlockReward (CONSENSUS, D-21) and contradicts the 21 M supply. | `n4d_reward_curve_consensus` |

**Caveats on ALT-N4-a (CRIT-10):**

- A tip reaches *every* miner. At the W13 member share of 1.23 %, members get about 1 atomic per 81 sponsor atomic.
- Still UNVERIFIED: a wallet send with a large fee, its inclusion, and the undercutting threshold for DERO's /10 split.
  Carlsten et al. warn about rewards dominated by fees, so keep tip/reward ≤ 0.1 per block and spread the tips (ALT-N4-b).

## N5 — emission-funded yield with promised returns

**Legitimate goal:** a real return and a reason to stay.

| id | verdict | why it is safe, or why not | econsim check: result |
|---|---|---|---|
| ALT-N5-a | GO-CANDIDATE | Real yield: a share of fees from the same epoch, published as realized figures only. | `n5a_realized_yield`: the M2 fee ledger passes, wash stays unprofitable at the defaults, and a figure carrying an APR is refused. |
| ALT-N5-b | GO-CANDIDATE | A pre-committed, finite sponsor schedule: `Fund(e..e+N)` locked up front, with a public end epoch. | `n5b_schedule_prefunded`: replay shows 0 later-funded and 0 insolvent. A payout made before its funding is insolvent. The end epoch is stated. |
| ALT-N5-c | GO-CANDIDATE (done) | Close the token_issuance gap (§0.1). | `n5c_issuance_yield` |
| ALT-N5-d | NO-GO (as built) | Stake *yield* stays NO-GO. M5 already uses stake as a capped weight only. | `n5d_stake_weight_only`: stake without work earns 0, and stake moves at most 3 − 2√2 of a pot. |

## N6 — quadratic funding without Sybil resistance

**Legitimate goal:** fund public goods that miners share, such as a shared proof relayer or miner and node software.

| id | verdict | why it is safe, or why not | econsim check: result |
|---|---|---|---|
| ALT-N6-a | GO-CANDIDATE | A linear, capped matching pool (r ≤ 1/2, plus a cap per project). | `n6a_linear_match`: over 500 random exact splits the split gain is 0. Self-matching leaks at most min(r·c, cap): 1,000,000 at cap 1,000,000. |
| ALT-N6-b | GO-CANDIDATE | A dominant assurance contract (Tabarrok). If the threshold is missed, pledges are refunded plus a sponsor bonus b·c. | `n6b_dac_dominance`: N = 6, K = 4. With b = 0.1 there are 15 equilibria and 0 failing ones. With b = 0 there are 22 failing equilibria. The bonus is linear (split-neutral). A failed round is solvent when the sponsor locks b × threshold (residual 0); KAT E8 shows it is insolvent without that deposit. |
| ALT-N6-c | NEEDS-RESEARCH | Linear retro-funding weighted by work. The work weight is split-neutral, but juror bribery and plutocracy are not modelled. | `n6c_work_weight_split` |
| ALT-N6-d | NO-GO | QF, pairwise-bounded QF or COCM. | `n6d_qf_sybil` (planted): net of a 1,000 fee per identity, a 2/10/100-way split gains 9,000 / 81,000 / 891,000. The pairwise bound k(k−1)M is 90,000 / 9,900,000 at k = 10 / 100. |

ALT-N6-b pledges must be non-anonymous, because a zero signer cannot be refunded.

## N7 — orphan insurance

**Legitimate goal:** latency-disadvantaged and small miners lose income to orphans and face high variance.

| id | verdict | why it is safe, or why not | econsim check: result |
|---|---|---|---|
| ALT-N7-a | GO-CANDIDATE | Variance insurance without orphan pay. A credit draws from a window of N epoch pots (FruitChains/PPLNS), and only proven main-chain miniblocks are paid. | `n7a_window_variance`: at N = 8 the CV of pay per credit falls from 0.977 to 0.263. The exact split residual is 0, no pot is overpaid, and orphan pay is 0. |
| ALT-N7-b | GO-CANDIDATE | Buy lower latency instead of insuring it: document the p2p levers and publish the alt-block rate on the beacon. | `n7b_no_orphan_pay`: the SM1 model equals the Eyal–Sirer closed form (error 2e-16). With 0 paid per orphan, the threshold stays 1/3 at γ = 0. |
| ALT-N7-c | NO-GO | A bounded orphan rebate, attested by an oracle. A side block can never be proven in-contract (GT-A07/A09 class). | `n7c_orphan_rebate` (planted): at γ = 0 the threshold falls from 0.333 to 0.308 / 0.25 / 0.10 at x = 0.2 / 0.5 / 0.875 (the Ritz–Zugenmaier mechanism). |
| ALT-N7-d | NEEDS-RESEARCH (CONSENSUS) | A Publish-or-Perish-style change to fork choice. It is a proposal only. | `n7d_forkchoice_consensus`: the side-block rule is in blockchain/blockchain.go. |

The selfish-mining model (`selfish_revenue`) uses the Eyal–Sirer SM1 stationary distribution. Its revenue is per
main-chain block, because difficulty retargets on the main chain. Each orphaned block of the selfish pool is paid x of a
block. DERO's 10-miniblock structure is not modelled, so the thresholds are qualitative for DERO.

## N8 — superlinear loyalty / streak bonuses, per-identity stipends

**Legitimate goal:** reward steady miners and welcome small ones.

| id | verdict | why it is safe, or why not | econsim check: result |
|---|---|---|---|
| ALT-N8-a | GO-CANDIDATE | A PPLNS window with Fund smoothing, which gives loyalty through hop-resistance while staying linear. | `n8a_hop_resistance`: hopper pay per credit relative to steady pay falls from ×1.569 (today) to ×1.027 at N = M = 8 (×0.989 at 16/16). It is linear. Smoothing feeds only epochs at or after the deposit; the planted back-smoothing variant hits 84 earlier epochs and is flagged. |
| ALT-N8-b | NEEDS-RESEARCH | Stake maturity as the loyalty signal, capped. It rewards locked capital, not steady mining, so it is a design choice for the user. | `n8b_stake_maturity_bound`: the weight stays ≤ 2× work. |
| ALT-N8-c | NO-GO | A welcome rebate bounded by the fee. The fee is the only Sybil cost on the cap. | `n8c_welcome_rebate` (planted): the 2-way cap-split gain rises from 299,000 to 300,000 on a 10 DERO pot, and the rebate pays per identity. |
| ALT-N8-d | GO-CANDIDATE | Continuity reputation on the beacon (epochs with ≥ 1 verified credit), with no money attached. | `n8d_reputation_split`: splitting never raises a count, and no payout reads it. |

**Why ALT-N8-a matters.** Rosenfeld's hopping theorem: a fixed reward per round, divided among the participants of that
round, is hopping-proof only if it rewards the share that solved the round. gt_pool's announced per-epoch pot is not
hopping-proof, which is a new R34 finding: in the model, the hopper gets ×1.569. The model is a port of nogo-3 `hop2.py`,
it is stylised (pots of 0.2 M or 1 M atomic), and it has not been measured on mainnet.

## N9 — batched gt_pool proofs as a fee saving (NO-GO; now in mechanisms.json)

The reason has been amended from nogo-3 measurements:

- The bytes argument stands (GT-B33).
- Every call also pays a fixed 200 atomic (fee = gasstorage + 200), so a pair saves at most 5.7 %.
- One proof needs 5.35–5.42 M compute in the DVM test (mainnet estimates are 4.66–5.07 M), so two proofs need
  10,705,600, which is over the 10 M limit.

| id | verdict | why it is safe, or why not | econsim check: result |
|---|---|---|---|
| ALT-N9-a | GO-CANDIDATE | Raw 32-byte chunks (datatype H) instead of a hex string. It halves the bytes, not the count, and the SHA3256 binding still covers the bytes. | `n9a_chunk_fee`: re-run of TestR34Nogo3ChunkProof on 2026-11-18, two real mainnet blocks, 3 credits in both modes. Storage gas 1,540 → 1,181 and 1,729 → 1,178. Fee 1,740 → 1,381 and 1,929 → 1,378 (−20.6 % / −28.6 %). Prover margin 71 → 619. Compute +32,600, which stays under 10 M. |
| ALT-N9-b | NO-GO | Two blocks per call. | `n9b_batch_compute` |
| ALT-N9-c | NEEDS-RESEARCH | Optimistic credit claims with fraud proofs. The bond must exceed the walk cost, and this is the GT-A07/A09 class. | `n9c_optimistic_claims` |
| ALT-N9-d | NEEDS-RESEARCH | Pay the prover's link cost only when the walk reaches credited work. It needs a depth bound. | `n9d_link_pay` |

UNVERIFIED for ALT-N9-a: that the live wallet sends Hash-typed sc args. No wallet calls were made.

## Ranking by the miner objective (CRIT-10)

**The objective.** OBJ-R32a-2: miners are paid to mine along with the games. The ranking measures the extra DERO per day
that reaches gt_pool members (`member_atomic_day`). The tie-break is the extra DERO that reaches any miner
(`miners_atomic_day`, the econsim hashrate lever H ∝ real value per block).

**Assumptions**, all from `econsim.r34_assumptions()`:

- Sponsor budget B = 1 DERO/day.
- W13 member share s = 1.23 %.
- Block reward 30,750 atomic.
- Block time 17.54 s, which gives 4,925.9 blocks/day.
- Burn β = 20 %.
- Epoch length 400 blocks.
- Measured follow-mode proof fees of 28,138 atomic per epoch (GT-B34).
- The pool runs every epoch, and its proofs happen in every scenario (the baseline).
- The window/smoothing gain uses the stylised hopper model.

| rank | id | member atomic/day | miner atomic/day | hashrate gain | kind |
|---|---|---|---|---|---|
| 1 | ALT-N4-c | 80,000 | 80,000 | 0.053 % | payout: sponsor Fund into gt_pool, 80 % after the burn |
| 2 | ALT-N5-b | 80,000 | 80,000 | 0.053 % | the same Fund as a locked finite schedule (cliff at its end) |
| 3 | ALT-N9-a | 71,486 | 0 | 0 | cost cut: 20.6 % of the follow-mode proof fees (a transfer from block miners, who receive tx fees, to members) |
| 4 | ALT-N7-a | 5,840 | 0 | 0 | protection + variance: the same window as ALT-N8-a (one contract change) |
| 5 | ALT-N8-a | 5,840 | 0 | 0 | steady members get back 0.073 of a pot when a hopper is present (model) |
| 6 | ALT-N4-a | 1,230 | 100,000 | 0.066 % | a protocol tip reaches every miner; members by their share |
| 7 | ALT-N4-b | 1,230 | 100,000 | 0.066 % | the tip spread over blocks (variance / n) |
| 8–18 | N1-a, N2-a, N2-c, N3-a, N3-b, N5-a, N5-c, N6-a, N6-b, N7-b, N8-d | 0 | 0 | 0 | redistribution (N1-a), access (N2-a), onboarding (N2-c), integrity (N3-a/b, N5-a/c), indirect public goods (N6-a/b), information (N7-b, N8-d) |

**Findings from the ranking:**

1. **Below about 4.3 DERO/day, a sponsored pool loses money for its members.** A pool proved every epoch in follow mode
   pays 346,512 atomic/day in proof tx fees, so members break even only at a sponsor budget of 433,141 atomic/day
   (4.33 DERO). With ALT-N9-a's chunked proofs that falls to 343,784 (3.44 DERO).
   - Below that budget, the pool is a targeting tool that costs its members money. Prove only where it pays (GT-B34),
     or sponsor more.
   - This is `econsim r34.pool_breakeven`. It is a model on measured inputs, not a mainnet measurement.
2. **ALT-N9-a is the largest lever that needs no sponsor.** It is also the one that eases the joint v3 gas budget
   (CRIT-08), so it lands first in gt_pool v3.
3. **The tip and the pool serve different objectives.** For broad hashrate, a tip is the better instrument: 100 % reaches
   miners, against 80 % before proof costs for the pool. For paying members, the pool is better: ×65 targeting.
4. **The window plus smoothing (ALT-N7-a with ALT-N8-a) is one contract change.** Its value depends on hoppers being
   present. It is the only GO-CANDIDATE that protects steady members.
5. **The integrity items have no direct DERO effect** (ALT-N3-a/b, ALT-N5-a/c). They keep every published figure, and
   every claim of success against the objective, honest.

## Sources

These were found and fetched by the R34 discovery agents (reports nogo-1, nogo-2 and nogo-3). Items marked
"search only" were not fetched in full, and no claim here rests on them alone.

- Babaioff, Dobzinski, Oren, Zohar, *On Bitcoin and Red Balloons*: https://arxiv.org/abs/1111.2626
- Chen, Wang, Yu, Zhang, *Sybil-proof Mechanisms in Query Incentive Networks* (EC 2013): https://arxiv.org/abs/1304.7432
- Optimism RetroPGF, impact = profit: https://gov.optimism.io/t/retropgf-impact-profit-framework/7034
- Cong, Li, Tang, Yang, *Crypto Wash Trading*: https://arxiv.org/abs/2108.10984
- Monero P2Pool (Moneropedia): https://web.getmonero.org/resources/moneropedia/p2pool.html ; https://github.com/SChernykh/p2pool
- Airdrop hunters (abstract only): https://arxiv.org/abs/2503.14316
- Buterin, Hitzig, Weyl, *A Flexible Design for Funding Public Goods*: https://arxiv.org/abs/1809.06421
- Buterin, *Pairwise coordination subsidies*: https://ethresear.ch/t/pairwise-coordination-subsidies-a-new-quadratic-funding-design/5553
- Miller, Weyl, Erichsen, collusion resistance (summary): https://ethresear.ch/t/collusion-resistance-and-plurality-in-quadratic-mechanisms-paper-summary/14545
- Carlsten, Kalodner, Weinberg, Narayanan, *On the Instability of Bitcoin Without the Block Reward* (blog post): https://blog.citp.princeton.edu/2016/10/21/bitcoin-is-unstable-without-the-block-reward/
- Monero tail emission: https://www.getmonero.org/resources/moneropedia/tail-emission.html
- EIP-1559: https://eips.ethereum.org/EIPS/eip-1559
- Assurance contract (Tabarrok's dominant assurance contract): https://en.wikipedia.org/wiki/Assurance_contract
- *DeFi abandons ponzinomics for real yield* (journalism): https://cointelegraph.com/magazine/defi-abandons-ponzinomics-real-yield/
- Ritz, Zugenmaier, *The Impact of Uncle Rewards on Selfish Mining in Ethereum*: https://arxiv.org/abs/1805.08832
- Pass, Shi, *FruitChains*: https://eprint.iacr.org/2016/916
- Zhang, Preneel, *Publish or Perish* (CT-RSA'17): https://cosicdatabase.esat.kuleuven.be/backend/publications/files/conferencepaper/2746
- Chen, Papadimitriou, Roughgarden, *An Axiomatic Approach to Block Rewards*: https://arxiv.org/abs/1909.10645
- Rosenfeld, *Analysis of Bitcoin Pooled Mining Reward Systems*: https://arxiv.org/abs/1112.4980
- Eyal, Sirer, *Majority is not Enough* (the SM1 closed form behind `selfish_revenue_es`; cited by this workstream, not fetched in R34, and the model is cross-checked numerically instead): https://arxiv.org/abs/1311.0243
- Search only (UNVERIFIED, not relied on): Drucker & Fleischer (EC'12); arXiv 2005.13224; Token Terminal financial-data
  docs (earnings = revenue − token incentives); FTC 16 CFR 255.5 summaries; Hop Protocol HIP-30 coverage; Kaspa red-block
  rewards; Peercoin/BlackCoin coin age.

## Still UNVERIFIED (not claimed)

- Wallet sends of a large tip fee, mempool inclusion, and the undercutting threshold for the /10 split (ALT-N4-a).
- The live wallet send of Hash-typed sc args (ALT-N9-a).
- The hop gain on mainnet. The ×1.569 figure is a stylised model; the R33 epochs were funded by the operator's own cycle.
- The gas of any v3 combination (CRIT-08). Every v3 item needs its contract, DVM tests and an audit before deploy.
