<!-- R34 discovery report, scrubbed copy for the repo (W34-1 coherence, 2026-11-18): local paths, the scratch directory, IPs, addresses, full ids and the author handle are replaced by placeholders; the text is otherwise verbatim. It is a discovery-phase record: statuses in it are as found, the child rft §7/§8.4 carry the current ones. -->

# R34 nogo-3: alternatives to NO-GO N7 (orphan insurance), N8 (superlinear loyalty and per-identity stipends) and N9 (batched gt_pool proofs)

Scope: child rft §9 (`artifacts/dero-game-theory-rft.md:479-486`) and `gametheory/mechanisms.json:159-170` (N9 has no
`mechanisms.json` entry. Its reason is only in rft §9 :486 and GT-B33 :313, so the ledger is incomplete.)
The repo was only read. All code and tests were written in a private clone:
`<scratch>/r34/clones/nogo3`
(branch `r34-nogo3`, commit `193dbee5`). Downloads are in `.../scratchpad/r34/dl/nogo3/`. The simulations are in `.../scratchpad/r34/nogo3_sim/`.
No mainnet RPC, getwork or P2P connection was made. Nothing was deployed.

## 0. New measurements made for this report (cited below as M1–M4)

| id | what | command / file | result |
|---|---|---|---|
| M1 | SCDATA size: a block passed as one hex String argument vs as 32-byte Hash-typed chunks | clone `rpc/r34_nogo3_argsize_test.go`, `go test ./rpc -run TestR34Nogo3ArgSize` | 566 B: 1177 vs 704 · 598 B: 1241 vs 741 · 630 B: 1305 vs 778 · 662 B: 1369 vs 816 (ratio 0.596–0.598). The CBOR round trip returns the same bytes |
| M2 | real gt_pool gas: `ProveBlock` (hex) vs a research entrypoint `ProveBlockC` (22 raw chunks + length L) on real mainnet blocks with 3 member tags | clone `gametheory/contracts/r34_gt_pool_chunk.bas`, `dvm/r34_nogo3_chunk_test.go`, `go test ./dvm -run TestR34Nogo3ChunkProof` | 7,915,141 (598 B, ntx 0): hex gascompute 5,384,400 / gasstorage **1,540**; chunk 5,417,000 / **1,181**. 7,911,096 (694 B, ntx 3): hex 5,352,800 / **1,729**; chunk 5,385,400 / **1,178**. Credits 3 in both modes |
| M3 | mainnet fee structure from the pool records | `harness/runtime/gt_pool_mainnet_*.json` (5 runs) | every call's fee = gasstorage + 200 (ProveBlock 1,745 = 1,545 + 200; ProveParent 1,678 = 1,478 + 200; Anchor 229). Mainnet gascompute estimates were 4,655,400–5,070,200 per proof |
| M4 | pot-hopping: a miner that mines only in epochs with a high announced pot, against steady members | `nogo3_sim/hop.py`, `nogo3_sim/hop2.py` (python3 -I, seed 34, a stylised funding pattern of 0.2M or 1M atomic per epoch, random) | hopper/steady pay per credit: today's per-epoch split **1.569**; PPLNS window N=8 alone 1.061; deposit smoothing M=8 alone 1.047; N=8 with M=8 **1.027**; N=M=16 0.989 |

The cap-split numbers come from `econsim.m5_cap_split_gain` (`harness/gametheory/econsim.py:270-274`), run read-only. With pot 1,000,000, a miner holding share 0.6 gains 299,000 (k=2) after paying the 1,000 fee, or 300,000 with fee 0. With pot 100,000 the gain is 29,000, or 30,000 with fee 0.

## 1. Code facts that bound every alternative

- A side block earns nothing and its transactions are ignored (`blockchain/blockchain.go:984-986`). A block has exactly one tip, at height −1 (`:490-509`), so no main-chain block references a side block.
- `isblock_SideBlock_internal` is the "lost race" rule (`:1385-1397`).
- gt_pool can therefore only credit main-chain bytes: `pproc` checks `SHA3256(b) == id` (`gt_pool.bas:231`). `Anchor` stores `BLID()` (`:109-114`), and `ProveParent` walks tips (`:281-288`).
- An orphaned or side block can never be proven in-contract.
- Gas has three parts:
  - Storage gas is charged on the call's SCDATA length (`dvm/sc.go:258-263`) and on stored values (`dvm/dvm_store.go:133`, loads at `:100-104`).
  - The storage gas limit is 20,000 (`config/config.go:46`).
  - The compute limit is fixed at 10,000,000 per call (`dvm/sc.go:241`). Compute costs: sha3256 25,000, substr 20,000, hexdecode 10,000, store 10,000 (`dvm/dvm_functions.go:59-93`).
- A DVM `String` parameter accepts a `DataHash` argument as 32 raw bytes (`dvm/sc.go:230-233`). JSON carries a hash as hex (`rpc/rpc.go:426-430`, `cryptography/crypto/hash.go:28-32`), so the wallet JSON path stays text-safe.
- A plain `DataString` cannot carry raw binary. CBOR text is decoded with fxamacker's default `UTF8RejectInvalid` (`rpc/rpc.go:27-29`, `vendor/github.com/fxamacker/cbor/v2/decode.go:341-343`).
- Pool rewards:
  - Claim pays `P*W/TW`, capped at `cap` % per identity (`gt_pool.bas:308-311`).
  - The weight per credit is `100 + min(100 s/S, 100)` (`:166-173`).
  - `Fund(e)` accepts the current or any later epoch (`:100-107`), so future pots are public before they are mined.
- The node already exposes the side-block flag (`rpc/daemon_rpc.go:35`, `cmd/derod/rpc/blockheader.go:49`) and alt-block counts (dero-rft B58, `artifacts/dero-rft.md:2511`).

## 2. N7: orphan-insurance contract

**Why it was rejected (re-verified).** I fetched Ritz and Zugenmaier, "The Impact of Uncle Rewards on Selfish Mining in Ethereum" (https://arxiv.org/abs/1805.08832; text extracted from the PDF):
- Abstract: partial uncle rewards lower the profitability threshold "from 0.25 if there are no uncle block rewards to approximately 0.185±0.012" at the December 2017 uncle ratio.
- The threshold falls as the stale ratio δ rises: α = 0.245 at δ = 0.06, 0.225 at δ = 0.12, 0.185 at δ = 0.24.
- Mechanism: uncles reduce the withholder's loss when its secret block is orphaned.

There is also a DERO-specific reason, from code: an orphaned or side block can never be proven in a contract (§1). Any orphan payout would therefore need a trusted oracle, which is the gt_attest failure class (GT-A07/A09, rft :324-326).

**Legitimate goal behind N7.** Latency-disadvantaged or small miners lose expected income to orphans (2.7 % orphans, memory `dero-payouts-r23b`; 2.05 % alt blocks, rft :311), and they face high variance.

Research fetched:
- P2Pool pays uncle shares at "20% less than a normal share" over a 2160-block (~6 h) PPLNS window (https://web.getmonero.org/resources/moneropedia/p2pool.html, https://github.com/SChernykh/p2pool). It works there because the sharechain itself needs uncles at a 10 s share time. DERO's consensus already pays each accepted miniblock, which is protocol-native PPS (r32a research §1.3).
- FruitChains (Pass and Shi, https://eprint.iacr.org/2016/916) splits rewards over a window segment. It is δ-approximately fair and makes honest mining a 3δ-Nash equilibrium. It "reduces the variance of mining rewards."
- Publish or Perish (Zhang and Preneel, CT-RSA'17, PDF text extracted from cosicdatabase.esat.kuleuven.be) changes only the fork-resolving policy. Blocks published late count for nothing, and blocks that link to competing blocks are weighted up.
- Kaspa pays red blocks inside the DAA window. I saw this only in a search snippet of wiki.kaspa.org; the page fetch returned nothing, so it is UNVERIFIED and not used.

### ALT-N7-a: variance insurance without orphan pay (multi-epoch window)
- **Mechanism.** The FruitChains/PPLNS idea. A credited miniblock earns from the pots of a window of N epochs, not one. Combine it with ALT-N8-a: one contract change serves both.
- **Why the defect does not return.** It still pays only proven main-chain miniblocks (`pproc` SHA3 binding). An orphaned or withheld block earns 0, so the withholder's loss is unchanged and the Ritz–Zugenmaier mechanism does not apply. Variance falls because each credit draws from N pots.
- **DVM feasibility.** gt_pool v3:
  - Claim(e) sums `P0_{e'} * W_e / TWwin_{e'}` over e' = e..e+N−1.
  - `TWwin` is stored lazily as the sum of N `TW` loads. That is about 2N LOAD (5,000 compute each) plus N divisions, far inside 10M.
  - The claim window opens after epoch e+N−1 closes.
  - Needs a new SCID, because gt_pool has no code update (header :21). NON-CONSENSUS: a new contract, with no DVM or chain change.
- **econsim check.** A new `m5_window_payout` with variance per credit against N, plus the M4 hop test.
- **Risks.** Payouts are delayed by N epochs. Rollover and the claim deadline must be shifted by N. Cap semantics change from per epoch to per window.
- **Verdict.** GO-CANDIDATE.

### ALT-N7-b: buy lower latency, do not insure its cost (off-chain public good plus observability)
- **Mechanism.** Treat orphans as the latency problem the r32a research named: "do not insure orphans. Reward low latency instead" (`gametheory/research/r32a_research_web.md:286-293`).
  - Ship and document the existing p2p levers: `--lowlatency` KCP and latency-ordered broadcast (memory `dero-network-changes`).
  - Publish the per-epoch alt-block rate from the read-only `GetConsensusStats` / `alt_blocks_count` (B58) on gt_beacon, next to the census.
- **Why the defect does not return.** No DERO moves on an orphan. The information is the same for everyone.
- **DVM feasibility.** The beacon publish already exists (GT-B28, `gt_beacon.bas`). The figures are computed off-chain and published as measured ranges.
- **econsim check.** None (no payoff change). The KAT checks that the beacon figure equals the node's `alt_blocks.count` over the stated range.
- **Risks.** It is an off-chain figure, so it needs the measured-figures-only rule (D-GT-22). It does not compensate anyone.
- **Verdict.** GO-CANDIDATE (NON-CONSENSUS; no chain change).

### ALT-N7-c: a bounded, sub-canonical, oracle-attested orphan rebate
- **Mechanism.** Pay ≤ x % of a canonical credit for an orphan, with x ≤ 20 as in P2Pool, attested by an oracle.
- **Why it fails.**
  - It cannot be checked in-contract: a side block is never a tip, and its own txs never execute (§1). It needs a trusted attester, which is the GT-A07/A09 class.
  - Ritz–Zugenmaier show that any partial orphan reward lowers the selfish-mining threshold, and the effect grows with the orphan ratio (0.245 already at δ = 0.06).
- **econsim check (if ever revisited).** A selfish-mining Markov model with the rebate as an uncle-reward parameter (the Ritz–Zugenmaier ARR).
- **Verdict.** STAYS-NO-GO.

### ALT-N7-d: fork-choice changes (Publish-or-Perish-style weighting)
- **Mechanism.** Weight the competing branches in a tie by publication timeliness and by links to seen competitors (Zhang and Preneel).
- **Classification.** CONSENSUS. It changes which block becomes main and which becomes side (`blockchain.go:1385-1397`). Under D-21 it can only be a proposal or disclosure; it is never implemented here.
- **Risks.** DERO's single-tip rule (`:490-509`) leaves no field to carry links to competitors. It would need a header change, which is a hard fork.
- **Verdict.** NEEDS-RESEARCH (proposal only).

## 3. N8: superlinear loyalty / streak bonuses, per-identity stipends

**Why it was rejected (re-verified).** I fetched Chen, Papadimitriou and Roughgarden, "An Axiomatic Approach to Block Rewards" (https://arxiv.org/abs/1909.10645). The abstract says proportional allocation is "the unique allocation rule satisfying" a system of properties that includes symmetry, budget balance, sybil-proofness and collusion-proofness.
- A convex (superlinear or streak) payout rewards consolidation.
- A concave payout, or a per-identity stipend, rewards splitting (Sybil identities).
- gt_pool is linear and split-neutral (`mechanisms.json` M5; TestR33PoolSplitNeutral).

**Legitimate goal behind N8.** Reward steady, long-running miners over hashrate that comes and goes, and welcome small miners.

**New finding (M4).** Today's gt_pool split rewards the opposite of loyalty. It divides a fixed, publicly announced epoch pot (`Fund(e)` for future e, `gt_pool.bas:100-107`) among that epoch's credits only. Rosenfeld's hopping immunity theorem says exactly this is not hopping-proof: "The only way a reward system which divides a fixed reward per round among the participants in the round can be hopping-proof, is if it only rewards the share that solved the round" (https://arxiv.org/abs/1112.4980, PDF text lines 456-459).
- In the stylised model, a miner that mines only in rich epochs earns **1.569×** a steady member's pay per credit.
- This is a model result, not measured on mainnet: the R33 mainnet runs funded each epoch from the operator's own cycle.

### ALT-N8-a: a PPLNS window with deposit smoothing (loyalty by hop-resistance, still linear)
- **Mechanism.**
  - (i) Each Fund deposit is spread evenly over epochs e..e+M−1 (a contract rule in `inflow`).
  - (ii) A credit earns from a window of N epoch pots (as in ALT-N7-a).
- **Effect (M4).** The steady member's per-credit pay approaches the hopper's: 1.569 → 1.027 at N = M = 8, and 0.989 at 16.
- **Why the defect does not return.** Pay stays linear in verified work: Σ over the window of `P*W/TWwin` is additive in W. Splitting work over identities leaves Σ W unchanged, so it is split-neutral. There is no streak term and no per-identity term.
- **DVM feasibility.**
  - `inflow` adds v/M to M epoch keys: M STOREs at 10,000 compute each, so M ≤ 16 is cheap. Storage gas is about a 9-byte value per key (`dvm_store.go:133`).
  - Claim loops N loads.
  - New SCID (no code update). NON-CONSENSUS.
- **econsim check.** Port `hop2.py` as `m5_hop_gain(N, M)`. Assert hop gain ≤ 1.05 at the chosen N and M, keep `m5_split_gain ≤ 0` with the window, and keep the stop-inflow check (no payout from a later depositor's money). Smoothing must never pay epoch e from a deposit made after e's claims open. Assert this by tagging funding sources (`econsim.py` PONZI check :235).
- **Risks.**
  - Slower response to new sponsors.
  - A sponsor's money is spread past its intent; the page must say so.
  - The cap must be per window.
- **Verdict.** GO-CANDIDATE.

### ALT-N8-b: stake maturity as the loyalty signal (linear, capped)
- **Mechanism.** Extend the existing boost `min(100 s/S, 100)`, which already needs stake locked one epoch before the credit (`gt_pool.bas:166-173`).
  - Use `boost = min(100 s/S, 100) * min(age/A, 1)`, where age is the epochs since `since_`.
  - The boost still multiplies verified work only, and the total multiplier stays ≤ 2×.
- **Why the defect does not return.** The term is a product of two capped linear factors, applied per verified miniblock. Stake without work earns 0. Splitting stake cannot exceed the single-identity weight, by the same argument as `m5_split_gain`.
- **Prior art (UNVERIFIED).** Coin-age systems found an attack surface in unbounded age. BlackCoin PoS v2 reportedly dropped coin age (seen only in a search snippet, https://www.spark.money/glossary/coin-age; the whitepaper fetch returned HTML). Here age is capped by A, and topping up resets maturity (`Lock` :125).
- **econsim check.**
  - Extend `m5_max_stake_transfer` (:260-264): the closed form 3 − 2√2 ≈ 0.172 must still bound the share moved.
  - Add a split test over (w, s, age).
- **Risks.**
  - Plutocratic: it rewards capital lock, not mining steadiness.
  - Age-reset griefing is not possible, because only the owner can Lock.
- **Verdict.** NEEDS-RESEARCH (a design choice for the user: it weights capital).

### ALT-N8-c: a fee-bounded welcome rebate (the stipend made Sybil-neutral)
- **Mechanism.** Refund at most the entry fee after the first T verified miniblocks.
- **Why it fails.** The only Sybil cost on the 30 % cap is (k−1)×fee (`econsim.py:270-274`). The fee is already negligible: with pot 1,000,000 and share 0.6, splitting into 2 identities gains 299,000 with the fee and 300,000 without. A rebate removes even that cost and still pays per identity.
- **Verdict.** STAYS-NO-GO. The honest record is that the cap protects only against one dominant identity (header `gt_pool.bas:18-19`), and no stipend can change that.

### ALT-N8-d: non-monetary continuity reputation on the beacon
- **Mechanism.** Publish, per tag, the epochs with ≥ 1 verified credit over a range. These are facts from the contract's own `w<e>_<tag>` keys, with no money attached.
- **Why the defect does not return.**
  - No payout depends on it, so it creates no Sybil or consolidation profit.
  - Splitting cannot raise any identity's count. Merging does not raise the count either, though it makes one identity more visible.
  - It must not be presented as a promise of returns (D-GT-22, N3).
- **DVM feasibility.** Off-chain read of GetSC keys (as `pool_census.py`), then a beacon Publish.
- **econsim check.** None. The KAT checks the figure against `w<e>_<tag>`.
- **Verdict.** GO-CANDIDATE.

## 4. N9: batched gt_pool proofs as a fee saving

**Why it was rejected (re-verified, with a correction).** GT-B33 (rft :313): a proof's storage gas is about the SCDATA length, about 2 gas per block byte (hex) (`dvm/sc.go:261-263`). Batching moves the same bytes.

Correction:
- M3 shows that every call also pays a fixed **200 atomic** on top of gas, which the ledger reason omits. Batching two blocks would save 200 per pair, about 6 %.
- M2 shows that compute per proof is 5.35–5.42M in the DVM test, and mainnet estimates were 4.66–5.07M (M3). Two typical proofs exceed or approach the 10M compute limit (`sc.go:241`).
- So the N9 verdict holds, for a stronger reason: compute, not bytes, caps the batch at 1.

### ALT-N9-a: raw 32-byte chunk arguments instead of hex (halve the bytes, not the count)
- **Mechanism.** A new entrypoint `ProveBlockC(h, ntx, L, ca..cv String)`. The wallet sends each 32-byte chunk as `datatype "H"`, which is hex in JSON and 32 raw bytes in CBOR. The DVM binds it to a String parameter (`sc.go:230-233`). The contract runs `pproc(h, SUBSTR(ca+…+cv, 0, L), …)`.
- **Measured (M1, M2).** Storage gas 1,540 → 1,181 (−23 %) on a 598 B block padded to 22 chunks, and 1,729 → 1,178 (−32 %) on a 694 B block. Compute +32,600. Credits are identical.
  - The fee per proof falls from about 1,740 to about 1,381 (fee = gas + 200, M3).
  - An exact-size 19-chunk entrypoint for ntx = 0 blocks would avoid 3 zero chunks (37 B each in M1), so I expect more savings. That figure is not measured.
- **Why the N9 defect does not return.** This is not batching. Each block is still proven once, and the bytes are fewer because the encoding is binary.
- **Security.**
  - The SHA3256 check against the anchored or tip id (`gt_pool.bas:231`) binds the bytes, so a wrong chunk or a wrong L fails the same way a wrong hex string does.
  - `L ≤ 704` bounds the concatenation.
  - A caller may pass a chunk as DataString (`sc.go:228` takes precedence). Its bytes are still hash-bound and its SCDATA is paid for.
  - Blocks with more than 3 txs use the hex path.
- **Classification.** NON-CONSENSUS: new contract code only. The DVM and chain behaviour already exist, and no Go code changes.
- **DVM note (found while testing).** A chunk parameter named `h` collided with `h Uint64` and failed with `strconv.ParseUint` (first test run). Parameter names must be distinct from the other parameters. The final test uses `ca..cv`.
- **econsim check.** The prover break-even in `m5_member_net` / prover-fee: pfee 2,000 against fee 1,381 (margin +619 per crediting proof, up from +260). Add the per-proof fee as a parameter that the KAT reads from the record.
- **Risks.**
  - Needs gt_pool v3 (new SCID, migration as in D-GT-20).
  - The wallet must send Hash-typed sc_rpc args. The JSON parse path exists (`rpc.go:426-430`), but the live wallet send is UNVERIFIED (no wallet calls were allowed).
- **Verdict.** GO-CANDIDATE.

### ALT-N9-b: two blocks per call to amortise the 200-atomic per-tx fee
- **Mechanism.** One call proves blocks h and h−1.
- **Measured.** A saving of at most 200 per pair (about 6 %). Compute is 5.35–5.42M per block (M2), so two blocks exceed the 10M limit (`sc.go:241`). Mainnet estimates (4.66–5.07M) sit at the edge, so the call fails unpredictably.
- **Verdict.** STAYS-NO-GO (N9 confirmed on compute).

### ALT-N9-c: optimistic credit claims with fraud proofs (prove only disputed blocks)
- **Mechanism.** A member posts a bonded claim "tag t has k credits at height h" in a small tx (about 230 atomic, like Anchor per M3). Anyone may refute it within a window by proving the block with `pproc`, which shows the true count. A false claim forfeits the bond to the refuter.
- **Why the defect does not return.** It is not batching. The bytes move only on dispute.
- **Risks (from this project's audit history).**
  - The challenger must be able to prove h. That needs an anchor at or above h and a ProveParent walk, which can cost many proofs at about 1,700 each, so the bond must exceed the walk cost.
  - Sybil self-challenge and unchallenged-by-default minting are exactly GT-A07/A09 (rft :324-326).
  - Unchallenged false claims dilute honest members.
- **econsim check.** Reuse `m1_critical_bond`/`m1_replicator` (`econsim.py:53-75`) with the challenger cost set to the walk cost.
- **Verdict.** NEEDS-RESEARCH.

### ALT-N9-d: pay prover link costs only when the link leads to credited work
- **Mechanism.** Today pfee is paid only when the proven block itself credits a member (`pproc` :258-262). The non-member parent links of a chain-back walk are pure prover cost.
  - Store an unpaid-link counter per walk: `ProveParent` with n = 0 increments `lk<h>` from the child's count.
  - When a credited block is reached, pay `pfee + lk × linkfee`, with the total bounded by the epoch pot.
- **Why the defect does not return.** It does not batch, and it is linear in the useful proofs.
- **Risks.**
  - Pot drain by long walks to one tiny credit. Bound lk by a depth limit (GT-B34 already bounds walks).
  - Stored keys cost about 9 bytes of storage gas each.
- **econsim check.** Prover break-even over follow-mode statistics: 0.20 credits per proof (GT-B34, rft :314).
- **Verdict.** NEEDS-RESEARCH.

## 5. Recommended R34 rows (for the child rft §7)

1. **gt_pool v3** (one new SCID) combining:
   - ALT-N9-a, the chunked proof: −23 to −32 % storage gas measured.
   - ALT-N8-a with ALT-N7-a, the window and smoothing: hop gain 1.569 → 1.027 in the model.
   - Gates: the DVM tests (split-neutral, conservation `r33Pool.conserve`), econsim `m5_hop_gain` and `m5_window_payout`, and a full GT-B21-style audit before deploy.
2. **Beacon additions** ALT-N7-b and ALT-N8-d: measured alt-block rate and continuity counts, with no money attached.
3. **Ledger hygiene:**
   - Add an N9 entry to `gametheory/mechanisms.json`; it is missing today.
   - Amend the N9 reason: the bytes argument stands, and compute (about 5M per proof against the 10M limit) plus the fixed 200 per tx are the measured reasons.
   - Record ALT-N7-c and ALT-N8-c as tested and still NO-GO.
4. **Proposal only (CONSENSUS, D-21):** ALT-N7-d.

## 6. Sources actually fetched
- https://arxiv.org/abs/1805.08832, plus the PDF (text extracted to `dl/nogo3/ritz.txt`, lines 74-77 and 749-751)
- https://eprint.iacr.org/2016/916 (abstract page; the PDF download returned HTML)
- https://github.com/SChernykh/p2pool (README)
- https://web.getmonero.org/resources/moneropedia/p2pool.html
- https://arxiv.org/abs/1909.10645 (abstract)
- https://arxiv.org/abs/1112.4980, plus the PDF (`dl/nogo3/rosenfeld.txt`, lines 440-465 and 588-600)
- Zhang and Preneel, Publish or Perish, CT-RSA'17 (https://cosicdatabase.esat.kuleuven.be/backend/publications/files/conferencepaper/2746, text in `dl/nogo3/pop.txt`)
- Search snippets only, UNVERIFIED and not relied on: Kaspa wiki red-block rewards; Peercoin and BlackCoin coin age.
