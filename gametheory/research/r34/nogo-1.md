<!-- R34 discovery report, scrubbed copy for the repo (W34-1 coherence, 2026-11-18): local paths, the scratch directory, IPs, addresses, full ids and the author handle are replaced by placeholders; the text is otherwise verbatim. It is a discovery-phase record: statuses in it are as found, the child rft §7/§8.4 carry the current ones. -->

# R34 nogo-1: alternatives to NO-GO N1, N2 and N3

Scope: child rft §9 (artifacts/dero-game-theory-rft.md:479-487) and gametheory/mechanisms.json (N1, N2, N3). This is research and design only. Nothing was written to the repo, and no chain, RPC, wallet or P2P access was made.

All code below was read at ~/derohe-Release151 (branch main). Web sources were fetched on 2026-11-18. Downloads are in `scratchpad/r34/dl/nogo1/`: `babaioff.pdf`, its pdftotext output, and `econsim_out.json`.

## 0. Baseline evidence (commands run)

- `python3 -I harness/gametheory/econsim.py --json …/econsim_out.json` reported **26/26 checks ok**, exit 0. Two of those checks are "PONZI M1/M2/M3/M4 pass the stop-inflow test" and "PONZI the planted pyramid M-NOGO-1 is flagged".
- **Gap found:** the PONZI dict at econsim.py:419-420 covers only M1–M4 and M-NOGO-1. **M5 gt_pool has no funding ledger.** The R33 live contract is therefore not covered by the stop-inflow test.
  - gt_pool's `Register` fee goes into the current epoch's pot (gt_pool.bas:100 `inflow(...)`, :69-75). That pot is paid by verified work in the same epoch (Claim :150).
  - This should be tagged `fees_same_epoch_work_weighted`. It is not seniority-weighted, so it is not "later deposit". That classification has to be written down and tested. It is currently implicit.
- `stop_inflow_check` (econsim.py:235-240) is **tag-based**. A model author labels each payout's source, so a mislabelled ledger passes. A stronger test would replay the contract's own STOREs: every `SEND_DERO_TO_ADDRESS` amount must be traced to an inflow call of the same or an earlier epoch whose payer is not later than the payee's entry.
- **Gas headroom, measured** (harness/runtime/gt_gas_census_mainnet.json, mainnet):
  - pool:ProveBlock compute is 4,683,200–5,014,800 (n=8). ProveParent is 4,645,400–5,112,600 (n=64). Storage is 1,472–1,573.
  - The compute limit is fixed at 10,000,000 (dvm/sc.go:241), so headroom is about 4.9 M per proof.
  - Per the function table: STORE costs 10,000 compute (dvm/dvm_functions.go:61) and LOAD/EXISTS cost 5,000 (:59-60). Storage gas is the stored value length (dvm/dvm_store.go:133) plus the call's SCDATA length (dvm/sc.go:261-263).
  - The mainnet fee tracks storage gas plus about 200 (fee − gasstorage is a constant 200 on ProveBlock/ProveParent/Register). So adding compute is free up to the limit, and adding storage is what costs.
- **DVM hash builtins:** only sha256, sha3256 and keccak256 exist (dvm_functions.go:85-87).
  - A miniblock KeyHash is BLAKE2s-256 of the compressed miner key, truncated to 16 bytes. Sources: blockchain/miner_block.go:364-366 `graviton.Sum(...Compressed())`, and vendor/github.com/deroproject/graviton/hash.go:6,19 `blake2s.Sum256`.
  - So **a contract cannot compute SIGNER()'s KeyHash**, which is why gt_pool uses an 8-byte tag in Flags (gt_pool.bas:7-15). Adding a BLAKE2S builtin is CONSENSUS (D-21), so it can only be a proposal.
- **The protocol already pays per miniblock.** Each non-final miniblock pays one share to the owner of its KeyHash (blockchain/transaction_execute.go:146-151; gametheory/research/reward_analysis.md RW17/18).
- **Registration costs about 2^24 hashes.** A mainnet REGISTRATION tx must have 3 zero leading hash bytes (blockchain/blockchain.go:1255 "TX doesn't solve Pow"). cmd/gt-wallet/main.go:315-325 grinds it. This is a one-time Sybil cost per identity, and a small one (UNVERIFIED in seconds; not timed in this task).

## 1. N1 — referral pyramid / pay earlier participants from later deposits

**Why rejected (evidence).**
- mechanisms.json N1 says "Ponzi-shaped: every return is funded by a later participant's deposit". econsim `ledger_nogo_pyramid` (econsim.py:225-232) is the planted positive and is flagged (run above).
- dossier.md:108 implication 9 lists the shapes (c) referral tree, (d) FIFO waterfall and (b) rising entry toll.
- Babaioff, Dobzinski, Oren, Zohar (arXiv 1111.2626, fetched, pdftotext line 995) prove: *"Suppose that H ≥ 3. There is no Sybil-proof reward scheme in which information propagation and no duplication are dominant strategy for all nodes at depth 3"*. Their Hybrid scheme reaches Sybil-proofness only through iterated elimination of dominated strategies (abstract, fetched).
- On DERO, accounts are cheap: the registration PoW above is the only per-identity cost. So any multi-level tree invites cloning (r33_outreach.md:146-155, 211).

**Legitimate goal behind it:** grow the set of independent miners by rewarding the people who bring them in.

**Research.**
- Chen, Wang, Yu, Zhang, "Sybil-proof Mechanisms in Query Incentive Networks" (arXiv 1304.7432, EC 2013, abstract fetched). It proposes *direct referral* (DR): most of the reward goes to the holder and its direct parent, and DR is Sybil-proof when designed properly. A 2020 follow-up (arXiv 2005.13224, search result only) notes this holds only in expectation.
- Drucker & Fleischer (EC 2012, search snippets only, UNVERIFIED full text) cap indirect-referral rewards, which makes the scheme locally Sybil-proof.
- Optimism RetroPGF "impact = profit" (gov.optimism.io/t/7034, fetched) pays for measured past outcomes only and asks for verifiable, preferably on-chain, evidence. It relies on badgeholder judgement.
- Monero P2Pool (getmonero.org Moneropedia, fetched) grows participation with 0 custody and PPLNS by work. It has no referral at all.

### ALT-N1-a — single-level, work-matched referral credit from a sponsor-only pot (GO-CANDIDATE)

**Mechanism.**
- In gt_pool v3, `Register(ref String)` optionally stores `ref_<tag>` = the referrer's tag. The referrer must already be a member, must differ from the registrant, and the link is set once.
- In `credit()` (gt_pool.bas:161-185), for each credited miniblock of tag f with a referrer r, add `rho_ref × wt` to `RW<e>_<r>`.
- `ClaimRef(e)` pays `RP_e × RW/ΣRW`. `RP_e` is a separate pot that only `FundRef(e)` (sponsor) fills, and it has the same 30 % cap and burn β.
- This is Chen et al.'s DR with depth 1 and the R-safe rule OR-6 (r33_outreach.md:150-155, 194).

**Why it does not reintroduce the defect.**
- The referral pot is never filled by a referee's deposit: Register fees still go to P_e, not RP_e. The stop-inflow source is `sponsor`.
- The credit is linear in the referee's verified AstroBWT miniblocks. Self-referral (two keys, one owner) only turns the sponsor's RP_e into a linear work bonus for real hashing, which is the goal outcome.
- Depth 1 avoids the Babaioff depth-3 impossibility region. Nobody earns from a referee's referee.

**DVM feasibility.**
- Per credited miniblock this adds an EXISTS and a LOAD of `ref_f` (5,000 + 5,000) and a LOAD + STORE of RW (5,000 + 10,000), plus ITOA/concat. That is about 30 k compute, ×9 at most ≈ 0.27 M, within the measured ~4.9 M headroom.
- Storage adds about 8 to 30 bytes per credited miniblock. A new SCID is needed: there is no code update, per gt_pool.bas:21.
- NON-CONSENSUS: this is a contract change only. The DVM itself is untouched.

**econsim check.**
- New `m5_referral(...)`. Assert (1) the self-referral net gain equals a linear work bonus, so split-neutrality holds over 2–6 identities with referral links, extending the existing 4,000-split check. Assert (2) referral payouts ≤ RP_e.
- New `ledger_m5_ref` with source `sponsor`, which must pass. Planted negative: a variant that pays the referrer from the referee's Register fee must be flagged.

**Risks.**
- A referrer cannot prove it recruited anyone. Existing miners can be "referred" by whoever asks first, so this is a participation bonus, not causal recruitment. Report it with OR-10 first-seen ordering.
- One operator can still split around the 30 % cap (econsim stated limit).

### ALT-N1-b — retroactive outcome bounty for outreach (RetroPGF-style) settled by gt_audit (NEEDS-RESEARCH)

**Mechanism.**
- After epoch e closes, a sponsor bounty is paid to outreach claimants in proportion to the **measured** rise of outside verified miniblocks (opset_root exclusion OR-7, k ≥ 5 OR-8).
- Attribution exists only where the referee itself signs `Attribute(referrer_tag)`, so the referee consents. Disputed attributions go to the gt_audit commit-reveal jury.

**Why it does not reintroduce the defect.** It pays for past verified outcomes only, from a sponsor, with no promised return, and no later deposit funds it.

**DVM feasibility.**
- The attribution store is a single STORE.
- The "measured rise" needs the per-epoch outside share, which exists only off-chain (census + opset_root). The bounty must therefore be settled by a gt_audit round (M4 machinery, `m4_auditor_ev` econsim.py:164), not computed in-contract.

**econsim check.** `m4_majority_override` (econsim.py:174) applied to attribution juries. A collusion sweep where referee and referrer are one operator must show the bounty ≤ ρ × the sponsor's own cost.

**Risks.** Judgement and collusion: the RetroPGF post itself notes impact claims are hard to verify. Attribution is fakeable by any operator who controls both keys.

### ALT-N1-c — decentralisation-indexed sponsor release (STAYS-NO-GO)

**Mechanism.** The sponsor releases more of the pot when the census concentration `km<e>/kn<e>` (gt_pool.bas:187-201) is low, or when the number of distinct KeyHashes is high.

**Why it fails.**
- Splitting one miner over many keys is free: work is the same, and only a registration PoW per key is needed (blockchain.go:1255).
- The census is per KeyHash, not per operator, so the index rewards Sybil keys. This is the per-identity stipend shape of N8.

**econsim check.** A split of one 60 % miner over k keys raises the index monotonically and increases the payout, which is the planted negative.

**Verdict:** STAYS-NO-GO. Keep the census as a public signal only (D-GT-23), never as a payout input.

## 2. N2 — SC-native PoW faucet (sha256 nonce bound to SIGNER)

**Why rejected (evidence).** mechanisms.json N2 says hashing diverted from AstroBWT lowers network hashrate. The econsim HR model (econsim.py:189-193) has hashrate proportional to the real value paid per block, so CPU spent on a SHA faucet is CPU not spent on AstroBWT.

**Legitimate goal behind it:**
1. Let a newcomer get its first DERO and gas without buying any.
2. Make identities cost work, which gives Sybil resistance.

**Research.**
- **The protocol is already a work faucet.** Every normal miniblock pays its KeyHash owner one share (transaction_execute.go:146-151). gt_pool already pays the prover `pfee` (gt_pool.bas:300-330).
- Monero P2Pool pays new small miners directly through the coinbase from the first PPLNS share (Moneropedia, fetched).
- DERO already charges an identity-creation PoW at registration (blockchain.go:1255). It is non-AstroBWT and one-off, so it diverts negligibly.

### ALT-N2-a — "fee-on-claim": join gt_pool without an upfront deposit (GO-CANDIDATE)

**Mechanism.**
- `Register()` accepts DEROVALUE 0 or `fee`. With 0 it stores `owe_<tag>` = fee.
- The first `Claim(e)` with amt ≥ owe deducts it, sends `amt − owe` and applies the burn β to the deducted fee via `inflow()` into the current epoch. It then deletes `owe_<tag>`.
- A newcomer's first DERO comes from its own AstroBWT miniblocks: protocol shares plus pool credit. No SHA work is diverted.

**Why it does not reintroduce the defect.**
- The only "faucet" is verified AstroBWT work, and nothing else pays.
- The cap-split cost `(k−1)·fee` in `m5_cap_split_gain` (econsim.py:270-274) is unchanged, because every split identity must Claim to be paid and so pays its fee at its first claim.
- Funding sources are unchanged: the deducted fee becomes a same-epoch inflow.

**DVM feasibility.**
- Register: +1 STORE (10,000 compute; about 13 storage bytes).
- Claim: +EXISTS/LOAD/DELETE plus a guarded subtraction. That needs a check-before-subtract, because DVM uint64 wraps silently (child rft §10 lesson 3). It must also guard `amt < owe`, either keeping the owe or reducing it.
- The deducted fee goes into the **current** epoch `BLOCK_HEIGHT()/epochlen`, not epoch e, because e is closed. New SCID. NON-CONSENSUS.

**econsim check.**
- Extend `m5_cap_split_gain` with `fee_timing='claim'` and assert the same gain as upfront.
- New `m5_owe_never_negative`: a fuzz over amt < owe and amt = 0 epochs asserting the contract balance stays ≥ burned (the invariant in gt_pool.bas:19-20).
- stop-inflow ledger: the deducted fee is tagged `fees_same_epoch_work_weighted`.

**Risks.**
- Free registrations cost storage of 4 keys per tag, paid by the caller's gas, so they cannot spam others.
- An owe that is never paid means zero payout. That is fine: there is no debt outside the contract.
- Claims must still come from a registered wallet, which needs about 200+ atomic in tx fees (the gt_gas_census fee figures). A miner's first protocol share covers that.

### ALT-N2-b — observed KeyHash↔tag binding and per-operator cap aggregation (NEEDS-RESEARCH)

**Mechanism.**
- When `pproc` credits tag f from a miniblock, it already parses the KeyHash (gt_pool.bas:250 `census(HEX(SUBSTR(b, off+16, 16)), e)`). Store `kh_<e>_<f>` = first KeyHash seen, and `khc_<e>_<kh>` = the set or count of tags that KeyHash mined for.
- Claim then applies the 30 % cap per KeyHash group, not per tag. This attacks the econsim "stated limit": a 60 % identity gains by splitting around the cap.
- It is the AstroBWT-native version of "work-bound identity". The work already proves which miner key mined for which tag.

**Why it does not reintroduce the defect.** No extra hashing is involved. It uses the work the contract already verifies.

**DVM feasibility.**
- About 2–3 extra LOAD/STORE per credited miniblock (~45 k compute ×9 ≈ 0.4 M, within headroom), plus about 40–60 storage bytes per new pair.
- The contract **cannot** check that SIGNER owns the KeyHash, because there is no blake2s builtin (see §0). A BLAKE2S builtin would let Register bind a member to its own KeyHash, but it is CONSENSUS: a new function changes results, so it is a proposal only under D-21.
- The contract change itself is NON-CONSENSUS.

**econsim check.**
- New `m5_cap_by_keyhash`: one operator with 60 % work splits into k tags but one KeyHash, and the gain must be ≤ 0.
- Counter-case: the operator also splits KeyHashes (k wallets), so the gain is restored minus k registration PoWs. That records the residual honestly.

**Risks.**
- An operator can mine each tag with a separate wallet key, which is cheap (registration PoW only). The gain is real but small.
- Grouping by KeyHash could penalise a legitimate shared rig.
- Storage per proof rises, and the prover pays it. `pfee` 2000 currently covers 1,927 storage (econsim check "prover fee covers …"), so the margin is about 73. **pfee would have to rise.**

### ALT-N2-c — testnet/simulator "learn-to-mine" onboarding kit (GO-CANDIDATE as tooling only)

**Mechanism.**
- Non-mainnet registrations get a grant of 100,000,000 atomic (transaction_execute.go:186-188: `!globals.IsMainnet() || chain.simulator`).
- A playbook (pre-flight) lets a newcomer run gt-dero-miner `--game-tag` against a simulator or testnet gt_pool and see a credited miniblock and a Claim before spending mainnet DERO.

**Why it does not reintroduce the defect.**
- No mainnet hashing is diverted. Per the "real, not simulation" rule (D-GT-5), it is never reported as a result, only as onboarding.

**DVM feasibility.** Existing contracts are unchanged. Playbook and docs only. NON-CONSENSUS.

**econsim check.** None (economic content is nil). The gate is a KAT that the kit refuses `--mainnet` endpoints.

**Risk:** confusing test DERO with real DERO. Every output must label the network.

## 3. N3 — marketing subsidised activity as organic

**Why rejected (evidence).**
- mechanisms.json N3 says "Misleading to third parties: M2 sponsor-funded activity is dissipated subsidy (Tullock), not demand".
- econsim `m2_tullock` (econsim.py:123-131): X* = S(n−1)/(n(1−ρ)), and a fraction (n−1)/n of the subsidy is dissipated. The check "Tullock closed form matches best-response" is ok (run above).
- Cong, Li, Tang, Yang, *Crypto Wash Trading* (Management Science 69(11) 2023; arXiv 2108.10984 abstract fetched) estimate wash trading at >70 % of reported volume on unregulated exchanges. Fake volume misleads rankings.

**Legitimate goal behind it:** show outsiders that the games are used, so that they join.

**Research.**
- Token Terminal defines **earnings = revenue − token incentives** (search result: docs.tokenterminal.com/docs/financial-data; tokenterminal weekly #48). This is an industry precedent for reporting net of subsidy.
- FTC Endorsement Guides 16 CFR 255.5 (2023 revision; law-firm summaries via search, UNVERIFIED against eCFR text): material connections must be disclosed when "a significant minority of the audience … does not understand or expect the connection".
- Hop Protocol published Sybil filtering of 10,253 addresses and paid Sybil hunters 25 % of tokens saved (HIP-30; search summaries of decrypt/tally, UNVERIFIED figures).

### ALT-N3-a — on-chain inflow provenance in gt_pool v3 (GO-CANDIDATE)

**Mechanism.**
- `inflow(e, v)` (gt_pool.bas:69-75) mixes Register fees and Fund into one P_e. Split the accounting: `Ff<e>` for entry fees, `Fs<e>` for sponsor Fund, `Fq<e>` for fee-on-claim deductions (ALT-N2-a), and `Fp<e>` for prover fees paid out.
- Anyone reading DERO.GetSC can then compute the organic share = entry fees by non-operator tags / total inflow, without trusting the page.
- Combined with opset_root (r33_outreach.md §5.1, OR-7), operator wallets are excluded.

**Why it does not reintroduce the defect.** The subsidy is recorded where it enters, by the contract, so it cannot be relabelled later.

**DVM feasibility.** +1 LOAD + STORE per inflow (~15 k compute; about 10–20 storage bytes) on Register, Fund and Claim. Fund's measured compute is 195,600 (gt_gas_census_mainnet). New SCID. NON-CONSENSUS.

**econsim check.**
- New `ledger_m5` covering every M5 payout by source, added to the PONZI dict at econsim.py:419. This also closes the gap in §0.
- Conservation check: Σ(Ff+Fs+Fq) − Σpayouts − Σpfee = balance − burned, replayed against the DVM test epoch (as M2's "model = contract" check does).

**Risks.**
- Outside Sybils of the operator can still pose as organic. Only the committed opset bounds this, and only for wallets the operator declared.

### ALT-N3-b — "net-of-subsidy" publishing gate for beacon, page and announcement (GO-CANDIDATE)

**Mechanism.**
- Every published activity figure (gt_beacon Publish values, gen_gametheory.py page, ANNOUNCE_DRAFT.md) must carry the triple (gross, sponsor-funded, operator-wallet share), plus organic = gross − sponsor − operator. Token Terminal's "earnings" is the analogue, and the FTC 255.5 material-connection rule is the disclosure analogue.
- Implement it as a lint in the existing harness: an extension of recipe_lint.py or a beacon pre-publish step in gt_pipeline.py. It refuses any figure without its subsidy split and height range (OR-4, OR-5).

**Why it does not reintroduce the defect.** Subsidised activity cannot be published as organic: the gate fails closed.

**DVM feasibility.** Off-chain. gt_beacon Publish values are length-capped strings (gt_beacon.bas:5-6). The triple adds about 20–30 bytes; Publish storage is 615 per the gt_gas_census record. NON-CONSENSUS.

**econsim/KAT check.**
- KAT with a planted positive: a beacon payload whose "calls" count includes sponsor-funded M2 Notarize calls must be refused.
- Planted negative: the same payload with the split must pass.
- An econsim helper `organic_share(ledger)` reused by both.

**Risk:** operator Sybils outside the opset. Mitigate with OR-7 jury reveal, k ≥ 5.

### ALT-N3-c — self-applied wash-trading forensics on game activity (NEEDS-RESEARCH)

**Mechanism.** Run the Cong et al. tests on the games' own call amounts and timing before publishing: first-digit distribution, round-size clustering, and tail shape. Add a timing test (calls clustered right after Fund).

**Why it does not reintroduce the defect.** It is a detector, not a payout.

**Feasibility.**
- gt_pool fees are fixed (1000 entry, 2000 pfee), so amount-based Benford/rounding tests carry **no information** for Register or ProveBlock. Only Fund and M2 Sponsor/Notarize amounts vary.
- Sample sizes are tiny: 453 mainnet game calls in total per gt_gas_census_mainnet.json.
- Off-chain, read-only. NON-CONSENSUS.

**Check.** A harness test on a synthetic ledger with planted round-number washing must be flagged, with a stated minimum n.

**Verdict:** NEEDS-RESEARCH. The power is likely too low at current volume. Prefer ALT-N3-a/b.

## 4. Summary table

| id | goal kept | verdict | consensus class |
|---|---|---|---|
| ALT-N1-a | reward recruiting | GO-CANDIDATE | NON-CONSENSUS (new gt_pool SCID) |
| ALT-N1-b | reward measured outreach | NEEDS-RESEARCH | NON-CONSENSUS |
| ALT-N1-c | reward decentralisation | STAYS-NO-GO | n/a |
| ALT-N2-a | first DERO without buying | GO-CANDIDATE | NON-CONSENSUS |
| ALT-N2-b | work-bound identity / cap | NEEDS-RESEARCH | contract NON-CONSENSUS; BLAKE2S builtin CONSENSUS (proposal only) |
| ALT-N2-c | onboarding practice | GO-CANDIDATE (tooling) | NON-CONSENSUS |
| ALT-N3-a | honest activity proof on-chain | GO-CANDIDATE | NON-CONSENSUS |
| ALT-N3-b | honest publishing | GO-CANDIDATE | NON-CONSENSUS (off-chain) |
| ALT-N3-c | detect fake activity | NEEDS-RESEARCH | NON-CONSENSUS (off-chain) |

**Cross-cutting fixes found along the way:**
1. Add an M5 ledger to the econsim PONZI test (econsim.py:419-422).
2. Make stop_inflow replay contract STOREs rather than hand tags.
3. pfee margin is only 73 over the measured 1,927 storage. Any v3 that adds per-credit storage (ALT-N1-a, ALT-N2-b) must re-measure proof gas and raise pfee.

## Sources fetched

- https://arxiv.org/abs/1111.2626 and its PDF (Babaioff et al., Thm 3.1, Hybrid scheme)
- https://arxiv.org/abs/1304.7432 (Chen et al., direct referral)
- https://gov.optimism.io/t/retropgf-impact-profit-framework/7034
- https://arxiv.org/abs/2108.10984 (Cong et al., Crypto Wash Trading)
- https://web.getmonero.org/resources/moneropedia/p2pool.html
- https://arxiv.org/abs/2503.14316 (airdrop hunters; abstract only)
- Search-only, not fetched (claims marked as such): Drucker & Fleischer EC'12; arXiv 2005.13224; Token Terminal docs; FTC 16 CFR 255.5 summaries; Hop HIP-30 coverage.
