<!-- R34 discovery report, scrubbed copy for the repo (W34-1 coherence, 2026-11-18): local paths, the scratch directory, IPs, addresses, full ids and the author handle are replaced by placeholders; the text is otherwise verbatim. It is a discovery-phase record: statuses in it are as found, the child rft §7/§8.4 carry the current ones. -->

# R34 independent security audit: gametheory/contracts/gt_pool.bas

- Scope: `gametheory/contracts/gt_pool.bas` (334 lines). It is byte-identical in the repo working tree and in clone HEAD (checked with `diff`).
- Repo HEAD at audit time: `758b9097`.
- Clone: `<scratch>/r34/clones/audit-gt_pool`
- Branch: `r34-audit-gt_pool`. Commit: `c25caaca`. The commit adds tests only: `dvm/r34_audit_gt_pool_test.go`.
- Run: `nice -n 15 go test ./dvm -run 'R33Pool|R33VerifyPool|R33BlockProof|R33Tag|R34AuditPool' -count=1 -v`
  - Result: `ok github.com/deroproject/derohe/dvm 1.738s`.
  - All 9 new R34 tests and all 15 existing pool, verify-pool, blockproof and tag tests pass.
- D-21: nothing in this audit changes the DVM, the gas rules or the chain. Every fix proposed below changes **contract code only**, so it needs a new SCID, because gt_pool has no `UPDATE_SC_CODE` path. All of them are NON-CONSENSUS.

## Verdict

I found **no critical, high or medium finding**.

- All 4 low findings and all 3 info findings are CONFIRMED by a test.
- 1 suspected attack is REFUTED by a test: an alternative block parse that would forge credit.
- The R33 fixes that apply to gt_pool still hold: GT-A01, GT-A12, GT-A13, GT-A15, RA-P1 and RA-P3.

## 1. DVM and chain facts this audit relies on (file:line)

| fact | where |
|---|---|
| Only entrypoints whose first letter is an upper-case ASCII letter can be called. The internal functions `pproc`, `credit`, `inflow` and the rest cannot be called (also tested). | dvm/dvm.go:355-372 |
| `BLID()` is `Chain_inputs.BLID`. The chain passes `bl_current_hash = cbl.Bl.GetHash()` of the executing block to `process_transaction_sc`. | dvm/dvm_functions.go:275-277; blockchain/blockchain.go:940, 1021 |
| A block id is `sha3.Sum256(serialize(false))`. The layout is: varint major, varint minor, 8-byte timestamp, varint height, miner tx, 32-byte Proof, varint tip count, tips, varint miniblock count, 48-byte miniblocks, varint tx count, 32-byte tx hashes. | block/block.go:57-58, 103-160 |
| A miniblock is: version byte (version, `\|0x10` HighDiff, `\|0x20` Final, PastCount<<6), 2-byte timestamp, 5-byte BE height, 8 bytes Past, 16 bytes KeyHash, 4 bytes Flags, 12 bytes Nonce. The PoW is over all 48 bytes. | block/miniblock.go:140-173, 113-118 |
| Deserialize refuses any miniblock version other than 1, so `isfinal` covers every legal version byte. | block/miniblock.go:181-182 |
| A block has exactly 10 miniblocks. Inserting 10 into a collection must leave 9: a Final cannot be inserted and a duplicate collides. So there is exactly 1 final (the last, which is also HighDiff) and 9 distinct non-final miniblocks. Every miniblock carries the block height. | blockchain/miniblocks_consensus.go:32-41, 80-121; block/miniblockdag.go:86-99 |
| Every miniblock's PoW is verified. | blockchain/blockchain.go:606, blockchain/difficulty.go:154-176 |
| A block has at most 1 tip, and its height is the tip's height + 1. | blockchain/blockchain.go:490-509 |
| Each added block executes its txs on its own parent's snapshot. Side blocks ignore their txs. Main-chain SC state therefore holds only anchors of main-chain ancestors. | blockchain/blockchain.go:957-1066 |
| The stock job template randomises all 12 nonce bytes. The stock miner overwrites bytes 36..47 with random bytes plus the thread id, then applies `--game-tag` to bytes 32..39. A stock miner's tag window is therefore random in Nonce[0]. | blockchain/miner_block.go:376-379; cmd/derod/rpc/job_frame.go:99-111; cmd/dero-miner/miner.go:951-955 |
| Storage gas: SCDATA bytes count, every STORE costs `len(value)`, every LOAD costs `max(1, len/10)`. The limit is `min(fee, 20000)`. | dvm/sc.go:247-263; dvm/dvm_store.go:86-135 |
| `SUBSTR` clamps out-of-range arguments. `HEXDECODE` panics (reverts) on bad hex. | dvm/dvm_functions.go:498-511, 574-586 |
| SEND to the 33 zero bytes panics: `DecodeCompressed` fails. | dvm/dvm_functions.go:383-385 |
| The block size limit is about 10.25 MiB. Nothing limits the tx count per block. | config/config.go:54; blockchain/miner_block.go:247 |

## 2. Findings

### PA-01 (low, CONFIRMED): a block with 128 or more transactions can never be proven, and ProveParent walk-back stops at it
- **Location:** gt_pool.bas:30 (`ntx > 127`), 100 (a 1-byte tx-count table lookup).
- **Problem:** the tx count is a varint (block/block.go:150-151). At 128 txs it takes 2 bytes, so no `ntx` value passes. The block's members are never credited. Its tip is never stored, so `ProveParent` cannot reach any earlier block: each of them needs its own Anchor in its own block.
- **Who triggers it:** organic load, or an attacker who stuffs a block with 128 txs. The fee cost per stuffed block is UNVERIFIED.
- **PoC:** `TestR34AuditPool128TxUnprovable`.
  - It builds a 128-tx block that the Go decoder accepts (2-byte varint) with alice's tag in 9 miniblocks, plus its 0-tx parent.
  - `ProveBlock` reverts for every ntx in 0..128. `ProveParent` of the parent reverts. Alice is never credited (`PA-01: ... alice's 18 tagged miniblocks earn nothing`).
- **Measured storage gas:** 1,635 at 0 txs and 9,765 at 127 txs, a slope of 64.0 per tx (the hex argument). A 2-byte-varint parser would therefore still hit the 20,000 cap at about 286 txs.
- **Fix (contract, NON-CONSENSUS):**
  - Accept a 2-byte count (`b[p-1] = 0x80|lo7`, `b[p] = hi`, using a 256-entry table) up to about 280 txs.
  - Or credit through a per-height Anchor policy: watchers anchor every block.
  - Document the bound in the header.

### PA-02 (low, CONFIRMED): the Rollover caller chooses which epoch receives the leftover
- **Location:** gt_pool.bas:322-333. The target is `cur = BLOCK_HEIGHT()/epochlen`. The call is open forever after `(e+5)*len+grace`.
- **Problem:** whoever calls first decides, through timing alone, which later epoch the leftover lands in.
  - A member who dominates one epoch's credits can call Rollover during that epoch, or hold back and wait until no honest bot has called it.
  - That member then collects the leftover (unclaimed shares, cap excess, unmined sponsor funds) at their share in that epoch.
  - The 30 % per-identity cap limits a single identity, but Sybils at 0.01 DERO each bypass it (header line 18-19).
- **PoC:** `TestR34AuditPoolRolloverSteering`. The same `Rollover(19787)` moves 800,800 into epoch 19792 when called at height 7,916,900, and into epoch 19795 when called at 7,918,100.
- **Fix (contract):** use a deterministic target, `P(e+5)` when it is not yet snapshotted (claims of e+5 open later), else `cur`. Or spread the leftover over the next k epochs.

### PA-03 (low, CONFIRMED): credit is fixed at proof time, so proving before a miner registers forfeits that miner's work for good
- **Location:** gt_pool.bas:164 (`EXISTS("tag_"+f)` at proof time), 160/272/284 (`pr<h>` makes each height one-shot).
- **Problem:** a rival can watch the mempool for a `Register` and front-run it with `ProveBlock` of the newcomer's recent tagged blocks, which lowers TW for everyone else.
- **PoC:** `TestR34AuditPoolProveBeforeRegister`.
  - Alice mined 6 tagged miniblocks and bob mined 1. Bob proves the block before alice's Register.
  - Alice's re-proof reverts and her Claim reverts.
  - Bob alone holds TW 100 and claims 239,880, which is the 30 % cap of 799,600.
- **Fix:**
  - Operational: gt-dero-miner should refuse `--game-tag` until the tag is registered on chain.
  - Contract option: store uncredited tags per height for a short window. This is costly.
  - At minimum, document "register before mining".

### PA-04 (low, CONFIRMED): SetMcount is an owner power that can brick the pool before the first member registers
- **Location:** gt_pool.bas:50-59. Header line 21 says "There is NO owner withdrawal and no code update". That is true, but this owner power is not mentioned.
- **Problem:** with any mcount other than 10, no mainnet block passes the count check. Credits, and therefore claims, become impossible, and every Fund and entry fee only rolls forward forever, net of the burn. Stakes stay unlockable.
- **PoC:** `TestR34AuditPoolSetMcountBricks`. With mcount 9, all 4 real mainnet test blocks fail to prove, Claim reverts, and the sponsor's 800,000 only rolls forward.
- **How visible it is:** anyone can read `mcount`, but sponsors are unlikely to check it.
- **Fix:** drop SetMcount from the mainnet build, or require `mcount == 10` unless a testnet flag was fixed at Initialize. The front-end and audit tool should also check `mcount == 10` before showing a pool.

### PA-05 (info, CONFIRMED): non-DERO asset deposits are accepted and stuck
- **Location:** no `ASSETVALUE` check and no `SEND_ASSET` anywhere in the contract. GT-A13 covers DERO only.
- **PoC:** `TestR34AuditPoolAssetStuck`. Anchor and Fund calls with 5,000 + 7,000 units of a foreign asset succeed, and the SC holds 12,000 with no way out.
- **Fix:** where possible, add `IF ASSETVALUE(x) ...` checks for known assets. In general this is user error and cannot be fully closed for unknown assets.

### PA-06 (info, CONFIRMED): anonymous (ring > 2) callers
- **What is refused:** Register (IS_ADDRESS_VALID, line 84), Unlock and Claim (no tag for the zero key), and Lock (no tag for the zero key: `tag_<sha3(0^33)[:8]>` does not exist).
- **What is accepted:** Fund and Anchor.
- **Problem:** an anonymous `ProveBlock` that would earn the prover fee **reverts**, because SEND to the zero key panics (line 262). Provers must use ring size 2. This is not exploitable: anyone else can still prove the block.
- **PoC:** `TestR34AuditPoolAnonymous`.
- **Simulator note:** an anonymous reverted call *with a deposit* panics inside the simulator's `ErrorRevert` (dvm/simulator.go:192, 278: the zero key has no balance leaf). On chain the deposit is burned and the fee is kept (r33 audit table, blockchain/sc_revert_log.go:46-58, not re-read here). The test therefore shows the refusals without a deposit.
- **Fix:** skip the prover fee when `IS_ADDRESS_VALID(SIGNER()) == 0` instead of reverting.

### PA-07 (info, CONFIRMED): Fund has no upper bound on the epoch
- **Location:** gt_pool.bas:100-107.
- **Problem:** a sponsor typo such as `Fund(cur + 10^9)` locks the deposit practically forever, because Rollover refuses it.
- **Wrapped epochs are harmless.** For an `e` where `(e+5)*400` wraps mod 2^64, `Rollover` passes at once and moves the funds into the current epoch, which is no loss. `Claim` cannot pay, because no `W` key can exist for such an e (a credit needs `h < BLOCK_HEIGHT`).
- **PoC:** `TestR34AuditPoolFarFutureFund`. `Fund(cur+1e9)` stays locked. The wrapped e = 46116860184273875 rolls 800 into epoch 19887 at once.
- **Fix:** require `e <= cur + K`, for example K = 8.

### PA-08 (info, PLAUSIBLE, cannot be simulated): prover-fee races
- **Location:** gt_pool.bas:300-330.
- **Problem:**
  - `pfee` (2,000) goes to whoever proves first. A block producer can copy a pending ProveBlock's `hx`. The member's credit is the same either way; only the 2,000 changes hands.
  - Prover fees can take up to 400 × 2,000 = 800,000 atomic units per epoch out of `P_e`. For a small pool that is a large share, by design. The arithmetic comes from the parameters at line 38 and line 60.
- **Fix:** make the fee a share of the pool (bounded), or pay it only to a registered member.

### PA-09 (REFUTED): an alternative parse to forge credit, or a fake tip for ProveParent
- **Suspicion:** the block bytes are authentic, but a caller-chosen `ntx` shifts the parse.
- **Refutation (`TestR34AuditPoolAltParseRefuted`):**
  - It covers the 4 real mainnet blocks and 128 synthetic blocks with 0..127 txs, trying every wrong `ntx` in 0..127.
  - Some check of pproc always fails. At most 10 of the 13 structural checks pass. The miniblock-count, tip-count and per-window 5-byte height checks are the binding ones.
  - The contract also refuses all 127 wrong ntx values on a real anchored block.
- **Why it holds:**
  - For any shift that keeps 8 windows aligned (ntx ± 3), the 2 leftover windows' height fields land in the Proof root, the tip hash or tx ids. That is at least 40 uncontrollable bits each.
  - Shifts of ±1 or ±2 put the height fields into KeyHash bytes or into 2 header windows. The miner-controlled Flags/Nonce only cover some windows.
  - The stored tip slot `q-32 = L - 32·ntx - 48m - 34` is ≡ 2 or 18 (mod 32), so it can never be a whole tx id whose preimage an attacker knows. A fake parent for ProveParent would need a SHA3 preimage.
- **SetMcount variant:** with mcount 9 (owner-set), the shifted tip slot lands on the first miniblock's KeyHash, Flags and Nonce, which again needs a preimage.

## 3. Sweep: areas checked and found safe

| area | result and evidence |
|---|---|
| Initialize / owner | Runs once (line 28), refuses an anonymous owner (29) and a deposit (25). Tests: TestR34AuditPoolR33FixesHold, TestR33VerifyPoolInitializeDeposit, TestR33PoolProofGuards. The owner's only power is SetMcount (PA-04). |
| Access control | Lock, Unlock and Claim require `LOAD("tag_"+mytag()) == SIGNER()`. Register requires a valid ring-2 signer and the exact fee. Internal functions cannot be called. Tests: TestR33VerifyPoolAccess, TestR34AuditPoolR33FixesHold. |
| Uint64 overflow | Pools ≤ 1e13 (Fund line 103, Rollover 329), plus entry fees. W ≤ 400 heights × 9 × 200 = 720,000 per member per epoch, so `P*W` ≤ about 7.2e18 < 1.8e19. TW ≤ 720,000. Stake ≤ 1e13, so `100*s` ≤ 1e15. Wrapped epoch arithmetic only affects epochs with no credit (PA-07). |
| Underflow | `L - 32ntx - 1` and `q - 33` are covered by the line-70 bound (q ≥ 45). `pget(e) - amt`: Σ⌊P0·W_i/TW⌋ ≤ P0, and after the snapshot P_e only decreases (Fund and Rollover cannot target e once its claims are open, because cur ≥ e+1). `pget(e) - pay` is guarded at line 310. |
| Division by zero | `/ LOAD("S")` and `/ epochlen` use constants set at Initialize. `/TW` only runs after `W`, and therefore TW > 0, exists. |
| Deposit accounting | in = burned + ΣP + Σstakes. This is checked after every call by TestR33VerifyPoolRandom, Burn, Bounds and WeightsAndCap (r.check) and by TestR33PoolHonestEpoch's conserve. Stray DERO is refused everywhere except Register (exact), Fund and Lock. Assets: PA-05. |
| Double claim / withdraw | `c<e>_<tag>` is set before SEND (180). Unlock zeroes `s_` before SEND (140). `pr<h>` makes proofs one-shot. Tests: TestR33PoolHonestEpoch, TestR33PoolStakeBoostAndLock, TestR33PoolChainBack. |
| Re-entrancy | There are no cross-SC calls, and SENDs are applied after return (dvm/simulator.go ProcessExternal). |
| State machine and timeouts | Proofs for epoch e are allowed while `BH < (e+1)len+grace`. Claims run over `[(e+1)len+grace, (e+5)len+grace)`. Rollover is allowed from `(e+5)len+grace`. The windows are disjoint and contiguous (RA-P1 holds). Tests: TestR33PoolLateClaimRefused, TestR33PoolProofGuards. |
| Block-proof parsing | `SHA3256(b) == anchored id or stored tip`. The tx-count byte, miniblock-count byte (mcount) and tip-count byte `01` are checked. Each window's height is checked against `hexh(h)` (RA-P3 holds). Tag = bytes 32..39. Final is skipped (only the last miniblock by consensus). The single tip is stored for ProveParent. Tests: TestR33BlockProofVerifiesRealMainnetBlocks, TestR33PoolProofGuards, TestR33PoolChainBack, TestR34AuditPoolAltParseRefuted. |
| Side blocks / reorg | Anchors exist only in executed (ancestor) blocks, and the state is per snapshot (section 1). A side block is never a main-chain block's tip. |
| Tag forging and squatting | The PoW covers the tag. A stock miner's Nonce[0] is random, so a match costs about 2^64. Register refuses a taken tag and the all-0 / all-f tags. Third-party miner software is UNVERIFIED. Writing someone else's tag only donates work to them. TestR33TagVector covers the tag derivation. |
| SIGNER() raw | `mytag = HEX(SUBSTR(SHA3256(SIGNER()),0,8))` over the 33-byte key matches `poolTag` (sha3 of `Compressed()`), dvm/r33_pool_test.go:18-21. |
| RANDOM / commit-reveal | Not used. There is nothing to grind. BLID is used only as an anchor, and its value is the block id. |
| Stake boost | The weight uses the stake at proof time, but only if `since + epochlen ≤ h`. A top-up resets `since` and Unlock needs 2,000 blocks, more than the proof window of 500, so the boost reflects stake held from `since` through block h. Splitting never gains (TestR33PoolSplitNeutral). A self-inflicted loss is possible (top-up or Unlock before proofs). |
| Sybil / collusion | The 30 % cap is per identity and can be bypassed at 0.01 DERO per Sybil (as documented). See PA-02 for combined leftover steering. |
| Gas and storage | Worst case measured (TestR33VerifyPoolBounds): ProveBlock with 127 txs, 9 members and 9 new KeyHashes uses 6,864,200 compute (68.6 % of 10M) and 9,823 storage. ProveParent uses 6,490,400 compute and 9,780 storage. All other entrypoints use ≤ 5.0 % compute and ≤ 321 storage. |
| Key collisions | Every numeric suffix follows a distinct letter prefix (b, pr, tip, t, P, P0_, W, w, c, TW, k, kn, km, tag_, s_, since_). No collision found. |
| GOTO targets | Every target exists: 900, 30, 100, 110, 120, 160, 190, 200, 60, 80, 270, 210, 290, 400, 180, 220. Every `IF` is `THEN GOTO` only, and no loop re-DIMs a variable. Inferred from compile and run success plus reading. |
| String limits | `hx` is bounded by the storage gas of SCDATA (about 286 txs, PA-01). Bad hex reverts. |

## 4. Existing tests by area (`go test ./dvm -run 'R33'`)

- **Proof parsing, anchors, windows:** TestR33BlockProofVerifiesRealMainnetBlocks, TestR33PoolProofGuards, TestR33PoolChainBack, TestR33TagVector.
- **Accounting and conservation:** TestR33PoolHonestEpoch, TestR33VerifyPoolRandom, TestR33VerifyPoolBurn, TestR33VerifyPoolInitializeDeposit.
- **Weights, cap, stake:** TestR33PoolStakeBoostAndLock, TestR33PoolSplitNeutral, TestR33VerifyPoolWeightsAndCap.
- **Claim closure and Rollover:** TestR33PoolLateClaimRefused, TestR33PoolHonestEpoch.
- **Gas bounds:** TestR33VerifyPoolBounds.
- **Access control and one-shot actions:** TestR33VerifyPoolAccess, TestR33PoolProofGuards.
- **Not covered before R34:**
  - more than 127 txs (PA-01)
  - Rollover timing (PA-02)
  - prove-before-register (PA-03)
  - SetMcount brick (PA-04)
  - assets (PA-05)
  - anonymous prover (PA-06)
  - far-future and wrapped Fund (PA-07)
  - exhaustive alternative parse (PA-09)

  `dvm/r34_audit_gt_pool_test.go` now covers all of them.

## 5. Recommended upgrade (one redeploy, contract only, NON-CONSENSUS)

1. Parse a 2-byte tx-count varint (PA-01).
2. Use a deterministic Rollover target (PA-02).
3. Remove SetMcount, or freeze `mcount = 10` on mainnet (PA-04).
4. Skip the prover fee for an anonymous prover, and optionally pay it only to members (PA-06, PA-08).
5. Bound Fund at `e <= cur + 8` (PA-07).
6. Operational: gt-dero-miner refuses `--game-tag` until the tag is registered (PA-03).
