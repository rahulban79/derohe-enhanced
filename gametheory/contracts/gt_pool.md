# gt_pool.bas: design notes and comments

R34 D-GT-44: every comment-only line of `gt_pool.bas` was moved here, verbatim, so that the contract installs within
the chain's per-transaction storage-gas cap (`config.MAX_STORAGE_GAS_ATOMIC_UNITS` = 20,000; install storage gas =
the SCDATA bytes, which carry the whole source, plus the Initialize stores). No statement line changed:
`harness/kat/test_contract_shrink_r34.py` strips comment-only and blank lines from the source at 55b671ac and from
the current source and asserts the remaining lines are byte-identical and in order. The install cap is enforced by
`dvm/r34_install_cap_test.go`. The line numbers below are those of the source at 55b671ac.

## Header

```text
/* gt_pool.bas v3 — R34 W34-2: the verified mining pool (dero-game-theory-rft §8.1 M5, §8.4; D-GT-23, D-GT-36..39).
   v3 is a NEW contract (new SCID): v2 has no code update. The v2 source the R33 mainnet rounds installed is frozen in
   gametheory/contracts/r33/gt_pool.bas.
   Mining for a member is CHECKED, not voted on:
   - Anchor() stores BLID() of the block the call executes in (blockchain/blockchain.go:1021 passes the executing
     block's hash), so only main-chain blocks can be anchored.
   - ProveBlock(h, hx, ntx) accepts that block's serialized bytes (hex) only if SHA3256(bytes) equals the anchored
     id (a block id is sha3.Sum256 of its bytes, block/block.go:57), then reads every miniblock (48 bytes: version 1,
     timestamp 2, height 5, past 8, keyhash 16, flags 4, nonce 12) and credits each NON-FINAL miniblock whose
     bytes 32..39 (Flags + the first nonce word) equal a member's tag. A member's tag is the first 8 bytes of
     SHA3256(SIGNER()) = SHA3256 of its 33-byte compressed key (SIGNER() is already raw); its miner writes it with
     gt-dero-miner --game-tag (the PoW covers the tag, so it cannot be forged without the work).
   - ProveParent(h, hx, ntx) accepts the parent of a proven block h + 1 against that block's single tip, so one anchor
     per epoch covers every earlier main-chain block (a side block is never credited).
   - ProveBlockC / ProveParentC: the same proofs with the block bytes as 22 raw 32-byte chunks ca..cv (sent as Hash
     arguments, 32 bytes each instead of 64 hex digits) and the byte length L <= 704 (blocks with at most 3 txs); the
     SHA3256 check binds the bytes exactly as for the hex form (R34 ALT-N9-a).
   - The tx count is a varint: 1 byte up to 127 txs, 2 bytes from 128 (R34 PA-01); "maxtx" bounds it, and a proof
     must also fit the 20,000 storage gas a call can buy (measured: dvm/r34_pool_v3_test.go gas budget).
   - Late(h): a member whose tag was NOT yet registered when block h was proven claims its miniblocks of h while the
     proof window of h's epoch is open: every proof stores the non-member tags it saw ("u<h>"), so proving before a
     miner registers no longer forfeits its work (R34 PA-03).
   Tags are 8 bytes (~2^64 to grind); 0000000000000000 and ffffffffffffffff are refused.
   Rewards: epoch e = height / epochlen. Member weight per credited miniblock = 100 + boost, boost = min(100 * stake /
   S, 100) when the stake was locked at least one epoch before the credited block (stake at most doubles a work
   share; stake without mining earns nothing; splitting stake or work over addresses never gains). Claim(e) pays
   P0_e * W / TW_e, capped at cap % of P0_e per IDENTITY (an operator with several identities can split around it at
   the entry fee each; the cap protects only against one dominant identity); claims run in [(e+1)L+grace, (e+5)L+grace).
   Smoothing (R34 ALT-N8-a): every inflow (entry fee, Fund, Rollover) is spread in equal parts over M = 8 consecutive
   epochs (the remainder to the first), so a large announced pot is shared by 8 epochs of work: hopping into one rich
   epoch gains little; pay stays linear in verified work, so it stays split-neutral.
   Rollover(e) (from (e+5)L+grace, anyone): what is left of epoch e is spread over the 8 epochs from e + 6 (when called
   before epoch e + 6 starts) or else from the next epoch; the caller never chooses the epoch, and the target is always
   a future epoch (R34 PA-02).
   Provenance (R34 ALT-N3-a): the contract books every inflow by source: inF / inS = entry fees / sponsor Fund received
   (gross), outP / outC = prover fees / claims paid; per epoch Ff<e>, Fs<e>, Fr<e> = net entry-fee, sponsor and
   rollover parts added to pot e, Fp<e> = prover fees paid from it, Fo<e> = rolled out of it. Identities anyone checks
   with DERO.GetSC: inF + inS = burned + sum P + outP + outC; P<e> = Ff + Fs + Fr - Fp - claims of e - Fo.
   Prover fee (R34 PA-06, PA-08): pfee is paid only to a registered member that proves a block with at least one
   credit, only while the prover fees of epoch e stay within pcap % of e's inflow; an anonymous (ring > 2) prover's
   proof still counts, unpaid.
   Burn: beta % of every entry fee and Fund is added to "burned", which no entrypoint sends: the contract's DERO
   balance is always burned + sum P<e> + sum s_<tag> (anyone checks with DERO.GetSC). There is NO owner withdrawal of
   DERO and no code update. Non-DERO assets are not part of the pool: one sent by mistake can only be returned by the
   owner with SweepAsset (it can never send DERO) (R34 PA-05).
   Fund(e) is refused for e > current epoch + K (K = 8; R34 PA-07). SetMcount (another fixed miniblock count) works only
   on a private chain below height 1,000,000 and before the first member, so on mainnet mcount is always 10 (R34 PA-04).
   Forensics: each proven block stores its header timestamp; per epoch the contract counts miniblocks per KeyHash
   and keeps the largest count ("km<e>") against the total ("kn<e>") as a public concentration signal.
   Every entrypoint that expects no deposit refuses one (audit GT-A13). Parameters are fixed at Initialize and bounded
   (GT-A15); Initialize runs once (GT-A01) and refuses an anonymous owner (GT-A12).
*/
```

## Comments by function

Each block is the comment that stood directly above the named line.

### Function SetMcount(n Uint64) Uint64

Lines 83-84:

```text
// private test chains only (height below 1,000,000): a chain whose blocks carry another fixed miniblock count;
// owner-only, before the first member registers, 1..10; mainnet keeps 10 (R34 PA-04)
```

### Function SweepAsset(asset String, amt Uint64) Uint64

Lines 97-97:

```text
// the owner returns a non-DERO asset sent to the pool by mistake (asset: 64 hex digits); DERO can never be swept
```

### Function pget(e Uint64) Uint64

Lines 110-110:

```text
// the pool of epoch e (0 when unset)
```

### Function fget(k String, e Uint64) Uint64

Lines 117-117:

```text
// a provenance total k<e> (0 when unset)
```

### Function spread(s Uint64, net Uint64, src String) Uint64

Lines 129-130:

```text
// add net to the pots of epochs s .. s + M - 1 in equal parts (the remainder to s), booked under the source key
// src<e>; returns 1 when a pot would pass 10^13 (the caller reverts, so no partial write is kept)
```

### Function inflow(e Uint64, v Uint64, src String) Uint64

Lines 150-150:

```text
// v enters the pool from epoch e on after taking the burn share; returns 1 when the caller must revert
```

### Function mytag() String

Lines 158-158:

```text
// the member tag of the signer: 16 hex digits
```

### Function Fund(e Uint64) Uint64

Lines 181-182:

```text
// a sponsor adds DERO from epoch e on (the current one up to K epochs ahead); beta % is burned, the rest is spread
// over M epochs
```

### Function Lock() Uint64

Lines 200-200:

```text
// lock DERO as stake (topping up restarts its maturity); stake is never burned
```

### Function isfinal(v String) Uint64

Lines 230-230:

```text
// true when the miniblock version byte (hex) has the Final bit 0x20 (version 1, past count bits 6-7, high diff 0x10)
```

### Function credit(f String, h Uint64) Uint64

Lines 244-244:

```text
// credit one miniblock (flags f) of a proven block at height h to its member; returns 1 when credited
```

### Function census(kh String, e Uint64) Uint64

Lines 271-271:

```text
// count a miniblock's KeyHash for the epoch's concentration signal
```

### Function hexh(h Uint64) String

Lines 289-289:

```text
// the 5-byte big-endian height h as 10 lowercase hex digits (the miniblock height field, block/miniblock.go:158-160)
```

### Function pproc(h Uint64, b String, ntx Uint64, id String) Uint64

Lines 304-310:

```text
// verify block bytes b of height h against the expected id, then credit, record forensics and pay the prover;
// returns 0 on success, 1 to make the caller revert. Every parsed miniblock must carry height h in its height
// field: the bytes are authentic (their hash is the expected id), but the parse position rests on the caller's ntx;
// a shifted parse would need 10 ground 5-byte height fields, so only the true layout passes (R33 RA-P3; R34 PA-09
// re-checked for the 2-byte count). The miniblock count is fixed by consensus (10, blockchain/miniblocks_consensus.go:80).
// A block has exactly one tip, at height h - 1 (blockchain/blockchain.go:490-509); it is stored so that ProveParent
// can walk back the main chain from one anchor. The tags of non-member miniblocks are kept as "u<h>" for Late.
```

### Function ProveBlock(h Uint64, hx String, ntx Uint64) Uint64

Lines 369-369:

```text
// prove a block that executed an Anchor call (its id is the stored BLID of height h)
```

### Function ProveParent(h Uint64, hx String, ntx Uint64) Uint64

Lines 380-382:

```text
// prove the parent (height h) of an already proven block h + 1: its id is that block's single tip, so one anchor
// lets every earlier main-chain block of the epoch be proven (a side block is never a main-chain block's tip, and
// its own transactions never execute, so it can never be credited)
```

### Function ProveBlockC(h Uint64, ntx Uint64, L Uint64, ca String, cb String, cc String, cd String, ce String, cf String, cg String, ch String, ci String, cj String, ck String, cl String, cm String, cn String, co String, cp String, cq String, cr String, cs String, ct String, cu String, cv String) Uint64

Lines 392-393:

```text
// ProveBlock with the block bytes as 22 raw 32-byte chunks and the length L (R34 ALT-N9-a: about 0.6 x the argument
// bytes of the hex form, so less storage gas; the hash check binds the bytes the same way)
```

### Function ProveParentC(h Uint64, ntx Uint64, L Uint64, ca String, cb String, cc String, cd String, ce String, cf String, cg String, ch String, ci String, cj String, ck String, cl String, cm String, cn String, co String, cp String, cq String, cr String, cs String, ct String, cu String, cv String) Uint64

Lines 405-405:

```text
// ProveParent with the block bytes as 22 raw 32-byte chunks and the length L (R34 ALT-N9-a)
```

### Function Late(h Uint64) Uint64

Lines 416-417:

```text
// a member registered after block h was proven claims its miniblocks of h (the non-member tags the proof stored),
// once per member and block, while the proof window of h's epoch is open (R34 PA-03)
```

### Function Claim(e Uint64) Uint64

Lines 443-443:

```text
// a member claims its share of epoch e once the proof window of e has closed
```

### Function Rollover(e Uint64) Uint64

Lines 474-476:

```text
// anyone moves what is left of a closed epoch e (no credits, rounding, capped excess) into 8 future epochs once its
// claims closed: from e + 6 when called before epoch e + 6 starts, else from the next epoch (R34 PA-02: the caller
// cannot choose the epoch that receives it)
```

---

## v4 (R34 WS5, D-GT-53, GT-B78/79): the committed time-tiered lock

Source: `gametheory/contracts/r34/gt_pool_v4.bas` (a NEW contract, a new SCID: v3 has no code update). The v3 source is
archived byte-identically as `gametheory/contracts/r34/gt_pool_v3.bas`; `gametheory/contracts/gt_pool.bas` stays v3
while the v3 pool is live on mainnet, because the cycle, the close playbook and the audit tools compare on-chain code
with it (promotion of v4 to `gt_pool.bas` is the integration step after the v3 close). As for v3, the source carries no
comment lines: every new or changed line is documented here, by function and line number.

Why v4: v3 cannot commit a stake beyond `lockh` = 2,000 blocks (a member may Unlock 2,000 blocks after its last Lock and
keeps the full boost until then and after), and S = 100,000 (1 DERO) saturates the boost, so v3 rewards neither a
longer commitment nor a larger lock. v4 makes the commitment on-chain and extend-only, pays for it only inside the v3
2x cap, only on proven-work credits and only from the real pot (entry fees, sponsor Funds, rollovers), and keeps every
proof path of v3 byte for byte. A lock reduces CIRCULATING supply (float) for its duration; it does not change the
emission (consensus, D-21); only the burns remove supply for good (beta % of Register and Fund, unchanged).

Tested by `dvm/r34_pool_v4_test.go` (TestR34PoolV4*), install-capped by `dvm/r34_install_cap_test.go`
(`r34/gt_pool_v4.bas`, target 18,500; measured 18,044 storage gas for 17,411 bytes with the S argument after the
R34d fix of audit-round-3 AP3-01 (ProveS one loop), 18,117 for 17,484 bytes after the R34c audit-round-2 fix (AP2-01), 18,061 for 17,428 bytes after the round-1 fixes, 17,379 for 16,746 bytes after the GT-B47 revision, 14,728 for 14,099 bytes before it), statically
checked by `harness/kat/test_gt_pool_v4_r34.py`; rules mirrored by `harness/gametheory/pool_v4.py`; re-audit log
`gametheory/research/r34/pool-v4-reaudit.md`.

### Initialize(S Uint64)

| line | what |
|---|---|
| `Function Initialize(S Uint64)` | S is an install argument (the install tx's `sc_rpc` carries it; `walletapi/rpcserver/rpc_transfer.go` appends SC_ACTION and SC_CODE after it). A missing S fails the install. The mainnet S is chosen from the WS4 `lock_leverage` table with the low tier kept within reach of small miners; the sim uses the v3 value 100,000. No invented value. |
| `15 IF S < 25000 \|\| S > 10000000000000 THEN GOTO 900` | S bounded (GT-A15): 0 would divide by zero in credit(); above 10^13 (the stake cap) no stake could reach the full boost. R34c AP1-04: below 25,000 (the smallest WS4 lock_leverage candidate; the mainnet S is 500,000, D-GT-56) a dust lock would saturate the boost (S = 1: a 1-atomic lock weighed 200). `playbooks/gt_pool_cycle.py install_args` refuses the same range. Test `TestR34PoolV4AP104SBound`. |
| `80 STORE("S", S)` | the saturating stake: boost = min(100 s / S, 100). |
| (v3 line 110 removed) | v4 stores no `lockh`: the unlock height is `ul_<tag>`. A tool that computes since + lockh for v4 is wrong (gt_status, gt_contracts: integration item). |
| `186 STORE("stk", 0)` | stk = sum of all s_<tag> (locked principal), readable by DERO.GetSC. |
| `188 STORE("lkb", 0)` | lkb = committed lock atomic-blocks, cumulative: every Lock adds the commitment it creates (below). |
| `190 STORE("ver", 4)` | version 4. |

### Register()

| line | what |
|---|---|
| `85 STORE("ul_" + t, 0)` | the member's commitment end starts at 0 (no commitment). |

### Lock(T Uint64)

Lock T blocks from now with the deposit, T in {2,000; 8,000; 32,000; 128,000}. The commitment only extends:
`ul' = max(ul, h + T)`; a top-up inside a longer commitment adds stake and keeps `ul`. Every Lock (a top-up included)
restarts maturity (`since = h`, as in v3), so neither the stake nor the commitment a member adds can boost work that was
mined before it.

R34c AP1-01 (low, CONFIRMED by the independent audit, FIXED): before the fix credit() read `s_`, `ul_` and `since_` at
PROOF time, so a member's own Lock top-up or Unlock between mining block h and proving it removed h's boost (measured:
1,800 -> 900 after a 1-atomic top-up; 1,125 -> 900 after an Unlock), and this section's earlier sentence "the weight of
a block is fixed at the block" was wrong. Now the first Lock or Unlock of a block keeps the state in force before it
(snap: `ps_`, `pul_`, `psince_`), and credit() weighs block h with the state after block h - 1: the current values when
the last Lock/Unlock block (`since_`) is before h, else the snapshot. The weight of a block is fixed at the block
whenever the member changed its lock in at most one block between h and the proof (two Locks in the SAME block are
exact too); with changes in two or more blocks the block is credited unboosted (limit L8), never above its at-block
weight. Test `TestR34PoolV4AP101WeightFixedAtBlock`; the Go model (`dvm/r34_pool_v4_test.go` snap4/eff4) and
`harness/gametheory/pool_v4.py` (check_preflight replays the state after block h - 1) follow the same rule.

| line | what |
|---|---|
| `15 DIM s, u, o, h as Uint64` | stake, commitment end, lkb increment, height. |
| `25 IF T != 2000 && T != 8000 && T != 32000 && T != 128000 THEN GOTO 900` | only the four tiers. |
| `55 LET h = BLOCK_HEIGHT()` | the executing block's height. |
| `60 LET s = LOAD("s_" + t)` / `62 IF DEROVALUE() > 10000000000000 - s THEN GOTO 900` | the v3 stake cap (10^13). R34c AP1-05: written without the sum s + DEROVALUE(), which wraps for a deposit near 2^64 (unreachable on chain: the deposit is a real balance; driven in the simulator, where a deposit is unbounded). s <= 10^13 always, so 10^13 - s never wraps. Test `TestR34PoolV4AP105CapNoWrap`. |
| `64 LET u = LOAD("ul_" + t)`, `68 IF u > h THEN GOTO 70`, `69 LET u = h` | an ended (or no) commitment counts from now. |
| `70 LET o = s * (u - h)` | the commitment the member still holds: s x remaining blocks. |
| `72 IF u >= h + T THEN GOTO 76`, `74 LET u = h + T` | extend-only: ul' = max(ul, h + T). |
| `76 LET o = (s + DEROVALUE()) * (u - h) - o` | the lkb increment: the new remaining commitment minus the old one (>= 0: s and ul never fall; at most 10^13 x 128,000 = 1.28 x 10^18, no overflow). |
| `79 snap(t, h)` | AP1-01: before s_/ul_ change, the first Lock/Unlock of block h stores the state in force (`ps_`, `pul_`, `psince_`) and sets `since_ = h` (v3 line 84 `STORE("since_" + t, h)` moved into snap). |
| `78 IF LOAD("lkb") + o < o THEN GOTO 900` | lkb never wraps: a Lock that would wrap it is refused (nothing is kept). Reaching it needs about 8.6 x 10^6 blocks of the whole DERO supply locked (re-audit PV4-07, info). |
| `80`..`88` | store s, ul, stk += deposit, lkb += o (since: line 79). |

### Unlock()

| line | what |
|---|---|
| `90 IF BLOCK_HEIGHT() < LOAD("ul_" + t) THEN GOTO 900` | refused before the commitment ends (v3: since + lockh). From ul on it always succeeds for the owner. |
| `95 snap(t, BLOCK_HEIGHT())` | AP1-01: the Unlock height becomes `since_` and the stake in force before it is kept in the snapshot, so a block mined before the Unlock and proven after it keeps its boost (bob: 9 x 125 = the control pool). |
| `105 STORE("stk", LOAD("stk") - s)` | stk falls by the returned stake. Line 110 (unchanged) pays s IN FULL to SIGNER(), the tag's own key (line 60 checks it): principal always returns to its owner; nobody else can extend, shorten or take it; no burn on Unlock. |

### snap(t String, h Uint64) (new, R34c AP1-01)

| line | what |
|---|---|
| `10 IF LOAD("since_" + t) >= h THEN GOTO 50` | only the FIRST Lock/Unlock of a block takes the snapshot (a second one in the same block keeps the state before the block). Register sets since_ = 0, so a member's first Lock always takes it. |
| `20`..`40` | `ps_` = s_, `pul_` = ul_, `psince_` = since_: the state after block h - 1. |
| `50 STORE("since_" + t, h)` | the last Lock/Unlock block; with a stake it is also the maturity start (unchanged rule). |

### tierf(u Uint64, h Uint64) (new)

The tier factor of the REMAINING commitment r = u - h at credited height h: 100 while r > 32,000, 75 while r > 8,000,
50 while r > 2,000, 25 while r > 0, and 0 from h >= u (line 10). So a 128,000-block lock earns the full factor for
96,000 blocks and then decays 75 / 50 / 25 as its end approaches; a 2,000-block lock earns 25 throughout; a stake past
its commitment earns no boost (it can be unlocked any time).

### credit(f String, h Uint64)

| line | what |
|---|---|
| `35 IF LOAD("rh_" + f) > h + LOAD("grace") THEN GOTO 200` | R34c AP2-01: a tag registered after h + grace is a non-member for block h on EVERY proof path, whenever h is proven: credit returns 0, so pproc stores the tag in u<h> and Late refuses it (Late line 85, the same bound). Before the fix only Late checked it, so a delayed proof (a ProveParent chain from a later anchor, or a block nobody proved promptly because a proof that credits no member pays no prover fee) credited a registration up to the proof height (the audit PoC: registered at h + 300, credited 9 x 100 by a proof at h + 301). Test `TestR34PoolV4AP201DelayedProofGraceBound` (h + 300 / h + 101 refused, h + 100 / h + 50 credited); `TestR34PoolV4Random` registers eve late and proves her block afterwards (5 miniblocks refused per seed); KAT K21. |
| `52 LET c = LOAD("since_" + f)` .. `60 LET s = LOAD(p + "s_" + f)`, `80 IF c + LOAD("epochlen") > h ...` | AP1-01: `p` = "" (the current s_/ul_/since_) when the last Lock/Unlock block is before h, else "p" (the snapshot ps_/pul_/psince_). The snapshot keys exist whenever since_ >= h > 0, because only snap sets since_ above 0. |
| `110 LET wt = wt + s * tierf(LOAD(p + "ul_" + f), h) / 100` | weight = 100 + min(100 s / S, 100) x f / 100 for a matured stake (line 80, unchanged: since + epochlen <= h), else 100. weight <= 200 (the v3 2x cap). Integer division truncates toward the pot: a stake below S/25 on the 25 tier gets 0 boost (re-audit PV4-05, info). |

### What did not change (byte-identical to v3, `TestR34PoolV4ProofPathsIdentical`, KAT K8)

SetMcount, pget, fget, fadd, spread, inflow (the only burn: Register and Fund), mytag, Fund, Anchor, isfinal, census,
hexh, ProveBlock, ProveParent, ProveBlockC, ProveParentC, Claim (the 30 % per identity cap). There is still no owner path
to DERO or stakes, and no code update. pproc, Late, Rollover and SweepAsset changed in the GT-B47 revision below, each
by exactly the lines `TestR34PoolV4RevisionDiffExact` names.

### Economics (measured on the contract, `dvm/r34_pool_v4_test.go`)

- The boost moves at most 3 - 2 sqrt 2 = 0.1716 of a pot from unboosted to boosted work (max over the work share a of
  2a/(1+a) - a, at a = sqrt 2 - 1); measured largest 0.1709 over 4 tiers x 3 stakes x 8 work shares.
- Splitting stake or work over identities never weighs more (96 cases) and, under the cap, never pays more (52 cases);
  above the 30 % cap a second identity adds a second cap (the v3 residual, unchanged).
- MERGING work does gain (R34c AP2-02, limit L10): the boost is per credited miniblock, so another miner's work mined
  under a staked member's tag is boosted by that member's one stake (the stake is rentable). Measured on the contract
  (`TestR34PoolV4AP202BoostRentalBound`, one saturating stake, 10 blocks of unboosted outside work): 1 moved block
  +43,973 = +0.0549 P0 over the split world; 2 moved blocks +0.0143 P0 (the 30 % cap binds); 4 moved blocks -0.0750 P0
  (the cap costs the merged identity more than the boost adds).
- A stake without credited work earns nothing (no W key, Claim reverts).
- With only our wallets in the pool the boost moves pot shares between our wallets: the lock reward becomes a measured
  supply-demand signal only once an external key locks (R4 operator-neutral rule; `harness/gametheory/pool_v4.py`).
- R4 (verifier B1, 2026-11-20): the contract cannot tell an operator wallet from any other, and withholding an operator
  Claim does not undo a boost (an outside payout is P0 W / TW with the boosted TW). The rule is enforced off-chain:
  an operator Lock only with 0 external tags registered, on the 2,000 tier. For every claimed epoch with an outside
  credit next to an operator boost weight B, each outsider is made whole with min(P0 W / (TW - B), cap) -
  min(P0 W / TW, cap), paid to the address in its tag_ key. The lock-exercise record is recomputed by
  pool_v4.check_exercise (net 0). Measured on the contract: `TestR34PoolV4OperatorNeutralDrill` (owed 7,621 = the
  unboosted minus the boosted claim). R34d audit round 2 R2-C: a lock boosts our credits in EVERY epoch from the Lock to
  ul_, and an outsider proving its own blocks credits our boosted miniblocks too, so the make-whole is not limited to
  the epochs a cycle measures: gt_pool_cycle runs it each iteration over every lock-window epoch whose proof window has
  closed and every storage epoch with our boost next to an external (pool_v4.window_due, makewhole_epochs), and
  gt_pool_close deposits owed - mw for every such epoch of storage before the Unlocks (pool_v4.makewhole_due) and exits
  3 while one is still owed; check_exercise FAILs a lock-exercise record that does not state its window or misses a
  closed window epoch (KAT test_gt_pool_r34d PD10, PD11).
- R34g-A3-F1 (R34h): the direct make-whole above covers the outsiders' claims of the boosted epoch only. The boost
  also changes who the 30 % cap binds, so it changes the leftover Claim leaves in P<e> (Claim 150-190) that Rollover
  spreads into the M = 8 pots from e + 6 (Rollover 50-90, spread 30-75). Measured on the contract
  (`TestR34gAuditPoolR3RolloverMadeWhole`, P0 100,300, operator w 5 at weight 200, outsiders w 7 / 8, all three
  claim): the boosted run rolls 12,036, the unboosted 15,045, and with the direct make-whole alone the outsiders'
  claims in pot e + 6 were 60,904 vs 61,130 unboosted (226 short). Rule: once e's claim window closed (the claimer set
  is final), pool_v4.rollover_neutrality computes L_act = P0 - sum min(P0 W / TW, cap) and L_cf = P0 - sum
  min(P0 W' / (TW - B), cap) over the same claimers; when L_cf > L_act (whether or not an outsider is credited or
  registered yet: R34h-A1-F1 below), gt_pool_cycle sends Fund(s) of fund_gross(max(D, M (L_cf // M - L_act // M))) from the boosted wallet, s = the pot
  Rollover(e) fed (e + 6 before (e + 7) L + grace, else the next epoch). Measured: Fund(e + 6) 3,761 (net 3,009 = D)
  makes every pot e + 6 .. e + 13 and the e + 6 outsider claims (61,130) equal the unboosted run's; the operator nets
  24,323 (claim - direct make-whole - Fund, the 752 burn included) against its unboosted 25,075. check_exercise FAILs
  a v4 epoch with our boost whose claim window closed without the rollover_makewhole part, a Fund into another pot,
  a claimer set storage contradicts, or an unpaid amount (counted in net_external_transfer_atomic; KAT
  test_gt_pool_r34h Y1..Y3). The Fund is a pooled inflow: storage cannot attribute it to one make-whole (Fs<s> and
  inS also carry sponsor funds), so the record's paid and fund_tx are the payer's statement, confirmed by the inS
  and Fs<s> increase of the Fund's own block (R34h-A1-F5 below). Not covered by this rule: second-order effects in later epochs (a pot
  restored to Delta >= 0 above its counterfactual rolls a leftover at most n atomic below the counterfactual one, n =
  the claimers of that pot: each floored claim rises by at most its exact share of Delta plus 1; not measured on the
  contract). A Rollover by someone else that this process sees only after (e + 7) L + grace is no longer a gap: the
  height comes from the chain (R34h-A2-F2 below); only an unreadable chain leaves the part out (check_exercise FAILs it).
- R34h-A1 (independent audit of the rollover make-whole, R34h closure round 3 fix 1; KAT test_gt_pool_r34h_a1
  B1..B5, 15/15 planted defects caught; dvm `TestR34hAuditPoolR1LateFundReachesOpenPots`):
  F1: pool_v4.rollover_required no longer asks for an outsider credited in e or registered at pass time. Register
  has no window (Register 10-110) and credit line 35 credits any tag with rh_ <= h + grace, so an outsider that
  registers after the Fund(e + 6) window is credited in pots the boost left short; and the R4 gate lets an operator
  Lock only while 0 externals are registered, so that was the usual case. The make-whole is now paid whenever our
  boost shrank the leftover; with no outsider ever, the restored pots go back to our own tags minus the 20 % burn
  (auditor's figures: Fund(e + 6) 12,499 at the first pass; nothing more after the late registration; short 0).
  F2: gt_cycle.send hands the wallet's txid to the caller (_on_txid) before any wait, and gt_pool_cycle.rollover_fund
  persists it in run state 'rollover_mw' at once, so a confirm_wait that raises after the Fund landed is judged by
  that txid on the next pass (exactly one Fund). A transfer RPC that fails after the wallet sent the tx (no txid
  ever returned) is looked up MW_SEND_STALE blocks later in the payer wallet's own outgoing entries (GetTransfers
  out, burn = the Fund amount, a txid no other deposit of the run holds) before anything is resent.
  F3: the target is f = max(the pot Rollover(e) fed, (h + FUND_MARGIN) // L). A pass after the Fund(s) window
  (deposit_precheck: e < (h + 20) // L) sends Fund(f) of fund_gross(M x the largest gap of the open pots f .. s + 7)
  (pool_v4.rollover_plan) and names the pots s .. f - 1 in the record (lost_pots, unreachable_net, counted in
  short_atomic); check_exercise FAILs the record naming them, so the loss stays visible. Measured on the contract:
  at (e + 7) L - 10 Fund(e + 7) 3,759 makes pots e + 7 .. e + 13 equal the unboosted run's, pot e + 6 short by exactly
  the record's 377. Bound: nothing is unreachable while the first pass after (e + 5) L + grace + 8 runs before
  (e + 7) L - 20, a window of 2 L - grace - 28 = 672 blocks at L 400 / grace 100 (keep the pass cadence and
  --cycle-gap below that while a boost is live). The 10^13 pot cap of spread line 90 is pre-checked too.
  F4: gt_pool_close runs the same rollover_fund after its Unlocks and Rollovers (Close.rollover_makewhole_pass;
  the Rollover heights it executed are kept in its run state 'rolled'), and open_duties (the exit-3 predicate)
  counts every epoch still owed. Storage cannot attribute a Fund, so the gt_pool_cycle run states on the pool must be
  named with --cycle-run (or none): without it nothing is sent and the epoch is reported due (exit 3); a cycle Fund
  recorded unconfirmed is left to that cycle (due, exit 3); a confirmed one is not paid twice.
  F5: a Fund counts as landed only when the tx is final in a valid block (gt_cycle.tx_state) AND the pool state of
  that block (GetSC at its topoheight minus the topoheight before) raised inS by >= the amount and Fs<f> by >= the
  pot-f part; a foreign Fund in another block during our call is never counted (our reverted Fund is resent).
  ACCEPTED R34h-A1-F5-SB: a reverted Fund of ours and a foreign Fund(f') covering pot f by >= our part in the SAME
  block cannot be told apart by storage (GetTransaction shows no SC result; a pooled counter has no payer), as L13
  for proofs. Bound: it needs another tx in our Fund's block, and the record then says so (confirm
  'block-shared:<txcount>', KAT B5); pot f still received at least our part from that foreign Fund.
- R34h-A2 (independent audit round 2 of the rollover make-whole, R34h closure round 3 fix 2; KAT test_gt_pool_r34h_a2
  C1..C3, 7/7 planted defects caught; dvm `TestR34hAuditPoolR2RolloverHeightFromChain`): the Rollover(e) height that
  fixes the pots the leftover went to (Rollover 70-77) is taken from the CHAIN, never from a run-state note.
  gt_pool_cycle.chain_rollover_height binary-searches DERO.GetSC keysstring at a topoheight (read-only) for the first
  topoheight whose state holds Fo<e> (Rollover 80-85 stores P<e> 0 and Fo<e> = left > 0 in its own block; Fo<e> is
  absent at topoheight (e + 5) L + grace - 1, since topoheight >= height and Rollover reverts below (e + 5) L + grace,
  line 40), and reads that block's height (GetBlockHeaderByTopoHeight); cached per process once 8 topoheights deep.
  rollover_height_of uses it whoever sent the Rollover; without it (chain unreadable) a sent Fund's aim or, before
  (e + 7) L + grace, the tip; otherwise the part stays pending (never a guessed target).
  F1: the main loop's Rollover (PoolCycle.rollover_call) notes 'rolled' only when its own block moved the pot (P<e> > 0
  at T - 1, P<e> 0 and Fo<e> stored at T: rollover_moved_by); a call that reverted behind a foreign Rollover is logged
  rollover_foreign. The auditor's case (foreign at (e + 7) L + G - 5, ours reverted at + 3): target e + 6, Fund(e + 7)
  3,759 at the pass, pot e + 6 named unreachable (377 counted in short and net), check_exercise FAILs naming it; before,
  the tool aimed at e + 8 and said short 0 while e + 6 / e + 7 stayed 753 below their counterfactual parts.
  F2: a foreign / outsider / gt_pool_close Rollover first seen after (e + 7) L + grace, or a relaunch that lost
  'rolled', now gets exactly one Fund at the first pass (the auditor's C2: Fund(e + 7) 3,759, pot e + 6 named
  unreachable; nothing more 400 / 800 blocks later); a foreign Rollover after the switch is targeted at cur + 1 with
  the full 3,761, short 0. gt_pool_close.Close.rollover_makewhole_pass uses the same chain height (KAT C3). On the
  contract: Fo<e> absent before the first Rollover(e), stored = left by it, the spread from e + 6 before the switch, a
  later Rollover(e) reverts with Fo<e> and every pot unchanged (dvm test above).
- R34h-A3 (independent audit round 3 of the rollover make-whole, R34i closure; KAT test_gt_pool_r34h_a3 D1..D3,
  9/9 planted defects caught; dvm `TestR34iPoolR3RolledClaimlessEpoch`, `TestR34iPoolR3FundOverfillBound`):
  F1: a boosted epoch nobody claimed has no P0_<e> (only the first Claim stores it, Claim 110-115), and Rollover
  stores P<e> 0 and Fo<e> = left (Rollover 80-85), so the tooling read P0 0 after the Rollover and check_exercise
  FAILed a record that owes nothing. pool_v4.epoch_pot0 now takes P0_<e>, else Fo<e> once rolled, else P<e> (with no
  claim the leftover is the whole pot), for both the direct and the rollover make-whole. Measured on the contract:
  P<e> 100,300 before the Rollover, Fo<e> 100,300 after it; the tooling reads P0 = L_act = L_cf = L_storage 100,300,
  required False; both record orders of the auditor's case pass rollover_problems (KAT D1).
  F2: gt_pool_close.open_duties (the exit-3 predicate) now also lists rollover_pending (pool_v4.rollover_pending at
  depth 8): every storage epoch with our boost whose claim window is not final yet ((e + 5) L + grace + 8 > h),
  listed while its proof window is open or while a make-whole is owed on the largest claimer set still possible (the
  tags that claimed plus every unclaimed tag of ours whose own term is > 0; an outsider's term is <= 0), each with
  the height it falls due at; the close record and the dry run carry the list. The auditor's case (close at
  (e + 5) L + grace - 50, 3,761 to fall due): rollover_pending [{epoch 10, due_height 6,108}], exit 3; at 6,108 the
  epoch moves to rollover_makewhole_epochs (never in both of these two lists, never in neither ONCE THE EPOCH HOLDS A
  BOOST IN STORAGE; KAT D2: an epoch without our boost in storage is not rollover_pending's; an unproven boosted
  block of ours is boost_unproven's, R34i-A1-F1 below). Run gt_pool_close (or gt_pool_cycle) again at or after the
  due height.
  F3: ACCEPTED as stated limit L15 (below); pool_v4.rollover_overfill computes the excess per pot and its bound.
- R34i-A1 (independent audit round 1 of the R34i pool tooling; KAT test_gt_pool_r34i_a1 E1..E4, 12/12 planted defects
  caught; dvm `TestR34iPoolA1CloseListsUnprovenBoost`):
  F1: gt_pool_close exited 0 while a boosted block of ours was still unproven. Unlock line 95 runs snap() (ps_ / pul_
  / psince_ = the locked state, since_ = the Unlock height), so credit() (lines 52-110) still weighs a block h < ul_
  with the boost when anyone proves it later (no signer rule; open while BLOCK_HEIGHT() < (e + 1) L + grace, pproc
  150); at the close end such an epoch has no W key or no boost yet, so neither makewhole_due (closed proof windows)
  nor rollover_pending (a boost already in storage) listed it, and the later proof created a make-whole no tool
  named. pool_v4.boost_unproven now lists, per tag of ours, every epoch whose proof window is open at depth 8
  ((e + 1) L + grace + 8 > h) holding a height that is not proven (no pr<h>) and that credit_weight_now (credit()
  replayed on storage: current state when since_ < h, else the snapshot; rh_ rule of line 35) weighs above 100;
  with the tag scan (Close.boost_scan: pool_audit.blocks_at_height + tag_in_block over exactly those heights) only
  heights whose blocks carry our tag count, a tag the scan could not read counts every boosted height, and a stake
  still locked at the end adds a 'future' entry to ul_ - 1. gt_pool_close.open_duties lists it as boost_unproven
  [{epoch, due_height (e + 1) L + grace + 8}] (exit 3; the close record and the dry run carry it, the dry run
  unscanned). The auditor's chain on the real contract (Lock 40,005 tier 2,000, ul 42,405, block 42,402 with 7 of
  ours + 2 outsider miniblocks anchored, Unlock 42,430): boost_unproven [{epoch 106, due 42,908}] at the close end
  (was {}); predicted weight 125 / 100 per miniblock = the stored W 875 / 7 and 200 / 2 after the proof at 42,440;
  then rollover_pending [106]; at 42,908 makewhole_due 369. For an epoch of ours the three lists now cover every
  height from the close end: boost_unproven until the proof window plus 8 closes (no proof can land after it),
  rollover_pending / makewhole_due once it is proven (KAT E1 sweeps [42,430, 42,920]).
- Worst-case gas (TestR34PoolV4GasBudget and TestR34dPoolR1HexEveryShape; R34d AP3-03 added the snapshot path, every
  member topping its lock up in the block after h; R34d audit round 1 AUD-P6 takes the maximum over every credit shape:
  lock tier 2,000 / 8,000 / 32,000 / 128,000 x distinct or one shared keyhash x Fr of the epoch present or not x first
  or later proof of the epoch x 9 tags or one, 64 shapes): ProveBlock with 280 txs and 9 boosted members 8,604,400
  compute (86.0 %, tier 2,000, one keyhash, Fr present), 19,729 storage (98.6 %); ProveParent 8,598,200 / 19,730
  with small epoch values (margin 270 at those values only). R34d audit round 2 R2-B: a STORE costs the uvarint
  length of its value + 1 (dvm/dvm_store.go:133, :208-211), and a proof STOREs TW, W, w, kn, km, k<e>_<kh> once per
  credited miniblock and P, Fp, outP once, so the figure grows with the epoch's counters and pots. With
  mainnet-sized epoch values (20 or 40 earlier proofs of the epoch on the same keyhash, fund 10^11: TW 37,350, kn 369,
  P 11,249,919,900) the worst case is ProveParent 19,767 storage (margin 233); with every stored value at its largest
  length 19,782 storage (margin 218), compute <= 8,574,400 (TW and W 3 bytes: <= 400 x 9 x 200 = 720,000; kn, km,
  k<e>_<kh>, w 2 bytes: <= 3,600 credits; P 7 bytes: <= 10^13, spread line 90; Fp 9 bytes: pcap % of an inflow
  whose x pcap does not wrap; outP 10 bytes: any uint64; 4 tiers x ProveBlock / ProveParent x W present or not,
  TestR34dPoolR2HexSaturatedValues). HEX_MAX_TX = 280 holds at that bound. The single shape measured before (128,000 tier, distinct keyhashes): 8,222,000 / 19,704; ProveParent
  7,869,800 / 19,663. Without a lock change after
  the block (the case GasBudget measured before AP3-03, after the R34c AP2-01 fix): ProveBlock
  8,074,000 compute (80.7 %), 19,691 storage (98.5 %, v3: 19,666); ProveParent 7,721,800 / 19,650; Late 2,789,600 / 297;
  Lock 440,600 / 124; Unlock 380,000 / 109 (after the AP1 fixes: 7,917,400 / 19,673; before them: 7,731,800 / 19,675;
  Lock 354,200 / 114; Unlock 275,800 / 89). TestR34PoolV4RevisionGas: ProveBlock 280 txs 7,238,400 / 19,634.

### Revision R34 GT-B47 / GT-B78 / GT-B86 (v4 not yet deployed, so it changed in place)

The gt_pool v3 / gt_beacon v2 re-audit (loop 1) left low/info findings on the live v3 pool (GT-B47); the R4 make-whole
was a private transfer only the recipient could confirm (GT-B86); v4 had to be made audit-ready for the D-GT-37
independent loop (GT-B78). Each finding has a proof of concept against the LIVE v3 source and a regression test on v4 in
`dvm/r34_pool_v4_ra_test.go`; the v3 source (`gt_pool.bas` = `r34/gt_pool_v3.bas`) is unchanged.

| line | what |
|---|---|
| Initialize `165 STORE("maxtx", 16383)` | the 2-byte tx-count maximum (v3: 280). The hex and chunk proofs stay bounded by the storage gas a call can buy (280 txs: 19,607 of 20,000, `TestR34PoolV4RevisionGas`); bigger blocks take the staged proof. Above 16,383 the count is a 3-byte varint and is refused. |
| Initialize `189 STORE("inM", 0)`, `195 STORE("outM", 0)` | the make-whole escrow counters: DERO deposited by MakeWhole and paid by ClaimMW (GT-B86). |
| Register `87 STORE("rh_" + t, BLOCK_HEIGHT())` | the registration height, read by Late (PA-03) and by credit line 35 (R34c AP2-01). |
| `Function SweepAsset(asset String, amt Uint64, to String)`, `62 LET r = ADDRESS_RAW(to)`, `64 IF IS_ADDRESS_VALID(r) == 0 ...`, `70 SEND_ASSET_TO_ADDRESS(r, amt, a)` | RA1-05: the owner returns a mistaken non-DERO asset to the address it names (normally the sender, read from the deposit tx; the call arguments are public), not to itself; DERO is still refused (line 60). |
| `Function hvl(h)` (new) | the length of the varint encoding of h (1..5 bytes; heights below 2^35). |
| pproc `115 IF q != 112 + hvl(h) THEN GOTO 900` | RA1-01: the start anchor. A serialized block is 2 version bytes, 8 timestamp bytes, the height varint, the 37-byte coinbase header (4 one-byte varints + the 33-byte miner key), the 32-byte proof, the tip count and the tip (block/block.go serialize), so the miniblock count byte of a real block of height h sits at 112 + hvl(h) (83 + 33 on the mainnet test blocks). With q fixed from the start and p fixed from the end, exactly one claimed tx count fits the length, so no shifted parse passes. |
| Late `85 IF LOAD("rh_" + t) > h + LOAD("grace") THEN GOTO 900` | PA-03: Late credits block h only to a member registered by h + grace. |
| Rollover `75 IF BLOCK_HEIGHT() < (e + 7) * LOAD("epochlen") + LOAD("grace") THEN GOTO 80` | RA1-03: the leftover of e goes to e + 6 .. e + 13 for every call before (e + 7) L + grace (v3: only before (e + 6) L). Epoch e + 6 may have started, but its claims open at (e + 7) L + grace, so its members are paid from the part. |
| `Function Stage(h, i, hx)` (new) | RA1-02: a valid (ring 2) signer stores part i < 64 of the bytes of block h (hex) under `x<h>_<its tag>_<i>`, while h is unproven. |
| `Function DropStage(h, i)` (new, R34c AP1-03) | a valid (ring 2) signer deletes its OWN part `x<h>_<its tag>_<i>` at any time (proven or not, no deposit); a missing part reverts. Before it, parts their stager's ProveS never consumed (another member proved h first, a stray index) stayed in storage for good, because Stage and ProveS refuse a proven height. Test `TestR34PoolV4AP103DropStage`. |
| `Function ProveS(h, ntx, n, par)` (new) | RA1-02: joins the CALLER's parts 0..n-1 (n 1..64), and runs pproc against the anchored id (par 0, h < BLOCK_HEIGHT) or the tip of the proven h + 1 (par 1); deletes each part right after its LOAD, in the join loop (line 145, R34d AP3-01: the second delete loop cost 31,800 compute per part and made compute bind before storage); a refused proof returns 1 and the call reverts, so its parts stay (TestR34PoolV4AP301StagedWorstCase). Same hash, start anchor, parse, credit and prover-fee rules as every other proof. |
| `Function MakeWhole(e, x)` (new) | GT-B86: anyone deposits DERO for the tag x credited in epoch e (`W<e>_<x>` must exist): `mw<e>_<x>` (cumulative, starts with `mp<e>_<x>` = 0) and inM grow by the deposit; a deposit that would take mw above 10^13 is refused (line 70, R34c AP1-05: `IF DEROVALUE() > 10000000000000 - LOAD("mw" + k)`, no wrapping sum; the simulator booked mw 5 for a 2^64 - 5 deposit before the fix). |
| `Function ClaimMW(e)` (new) | GT-B86: the tag's own key (tag_ = SIGNER(), ring 2) takes mw - mp of its (e, tag), mp = mw, outM grows. No window and no expiry: the escrow belongs to the outsider until it claims. |

Entrypoints: Initialize, SetMcount, SweepAsset, Register, Fund, Anchor, Lock, Unlock, ProveBlock, ProveParent,
ProveBlockC, ProveParentC, Late, Claim, Rollover, Stage, DropStage, ProveS, MakeWhole, ClaimMW (each called by a v4 DVM test:
`TestR34PoolV4EveryEntrypointTested`; each that expects no deposit refuses one: `TestR34PoolV4NoDepositRefused`).

#### Invariants (what the D-GT-37 re-audit checks; each names its test)

| id | invariant | tests |
|---|---|---|
| I1 | conservation: the SC's DERO balance == burned + sum P<e> + sum s_<tag> + (inM - outM) | p3Identities in every v4 test, check4 after every call of TestR34PoolV4Random |
| I2 | inflow provenance: inF + inS == burned + sum P<e> + outP + outC (the escrow is outside it) | p3Identities |
| I3 | epoch provenance: P<e> == Ff + Fs + Fr - Fp - claims of e - Fo | p3Identities |
| I4 | burn locked: only inflow() adds to burned, only Register and Fund call it, nothing sends it | TestR34PoolV4ProofPathsIdentical, KAT K1 |
| I5 | claims: once per (e, tag) in [(e+1)L+grace, (e+5)L+grace), c = min(P0 W / TW, cap % of P0), P0 = the pot at the first claim | TestR34PoolV4Random (model), TestR34PoolV4StakeNoWorkAndCap |
| I6 | weight: 100 + min(100 s / S, 100) x tierf(ul, h) / 100 for a stake matured one epoch, else 100, with (s, ul, since) the state after block h - 1 (the snapshot when a Lock/Unlock came at or after h, AP1-01); <= 200; 0 boost from h >= ul; never above the at-block weight | TestR34PoolV4TiersDecayExpiry, TestR34PoolV4NoRetroactiveExtension, TestR34PoolV4AP101WeightFixedAtBlock, KAT K3, K17 |
| I7 | locks: ul_ extend-only; Unlock only from ul_, the whole stake to the tag's key; stk == sum s_; lkb == the sum of Lock increments and never wraps | TestR34PoolV4UnlockRules, TestR34PoolV4LkbOverflowRefused, check4 |
| I8 | parse uniqueness: a proof is accepted only for the bytes whose SHA3256 is the expected id, at the one layout with q == 112 + hvl(h), every parsed miniblock carrying height h | TestR34PoolV4RA101ShiftedParse (contract and Go mirror over every claimed count) |
| I9 | main chain only: the expected id is an anchored BLID (executing block) or the stored single tip of a proven h + 1; each height is proven once (pr<h>) | TestR34PoolV4RA101ShiftedParse, TestR34PoolV4Random |
| I10 | proof window and prover fee: no proof of h from (e+1)L+grace on; pfee only to a registered member whose proof credits, while Fp<e> + pfee <= pcap % of e's inflow | TestR34PoolV4RA104CopiedProofBound, TestR34PoolV4Random |
| I11 | Late: only one's own tag stored as a non-member in u<h>, once per (h, tag), in h's proof window, registered by h + grace | TestR34PoolV4PA03LateRegisterBound, TestR34PoolV4Random (late4) |
| I16 | registration bound on every credit (R34c AP2-01): block h credits only tags with rh_ <= h + grace, on every proof path and at any proof height; a later registration is stored in u<h> and Late refuses it | TestR34PoolV4AP201DelayedProofGraceBound, TestR34PoolV4Random (prove4: rhRefused > 0), KAT K21 |
| I12 | Rollover: anyone, from (e+5)L+grace, only a non-zero pot; target e + 6 .. e + 13 before (e+7)L+grace, else the 8 epochs from the next one; never an epoch whose claims opened | TestR34PoolV4RA103RolloverWindow, TestR34PoolV4Random (model) |
| I13 | escrow: MakeWhole only for a credited (e, tag) and never to 10^13; mw only grows; ClaimMW pays mw - mp to the tag's own key, once per deposit; inM - outM == sum (mw - mp) | TestR34PoolV4MakeWholeEscrow |
| I14 | no owner path to DERO: every SEND_DERO_TO_ADDRESS pays SIGNER() (Unlock, Claim, ClaimMW, the prover fee); SweepAsset never sends DERO | TestR34PoolV4ProofPathsIdentical, TestR34PoolV4RA105SweepRecipient, KAT K2 |
| I15 | staged proofs: parts are keyed by the stager's tag, so ProveS reads only the caller's parts; a part cannot be added to a proven height; the parts are deleted after the proof; DropStage deletes only the caller's own part (AP1-03) | TestR34PoolV4RA102StagedBigBlock, TestR34PoolV4AP103DropStage |

#### Stated limits (DECIDED; each bounded by a test)

| id | limit | bound | test |
|---|---|---|---|
| L1 (RA1-01) | the start anchor assumes the mainnet header format: 1-byte major and minor versions (hardfork numbers), the coinbase header's four 1-byte varints (tx.Version == 1, networks 0, type 2) and one tip; a block in another format cannot be proven (never mis-parsed) | real mainnet blocks put the tip count at 83 | TestR34PoolV4RA101ShiftedParse |
| L2 (RA1-02, AP3-01, AUD-P1) | a block above 5,043 txs (about 162 KB) may not be provable even staged: ProveS joins every part (47,000 compute per 6,000-byte part, TestR34PoolV4AP301StagedWorstCase) and LOADs it (len/10 storage gas), and the credit path of the worst shape leaves room for 27 parts | L2 = min over every credit shape (lock tier x keyhash pattern x Fr present x first or later proof x 9 tags or one, 64 shapes, each bisected to 1 tx with 6,000-byte parts, 9 boosted members on the snapshot path, prover fee paid) of min(compute bound, storage bound): compute binds at 5,043 txs on the 2,000 tier with one shared keyhash (5,044 txs = 28 parts reverts 'Insufficient Gas'); at 5,043 txs every shape proves with at most 9,992,200 compute and 16,808 storage (ProveS par 0 and par 1). The 128,000-tier / distinct-keyhash shape alone allowed 6,048 (storage-bound); the R34d audit round 1 (AUD-P1) showed that shape is not the worst case. Before the R34d fix (audit round 3 AP3-01) compute bound first at 4,668 txs on that shape (63,600 per part, a join loop and a delete loop). playbooks/gt_pool_cycle.py refuses to stage a block above STAGE_PROVABLE_TX = 5,043 before any Stage is paid (KAT test_gt_integrate_r34c IG2; the dvm tests fail when the constant differs from the every-shape minimum); the unproven share stays in the pot (I1) | TestR34dPoolR1StagedEveryShape, TestR34PoolV4AP301StagedWorstCase, TestR34PoolV4RA102StagedBigBlock |
| L3 (RA1-03) | a Rollover after (e+7)L+grace spreads from the next epoch: no target rule is both caller-independent and live (a fixed target lies in the past for a late enough call, and a past target would never be paid) | timing matters only after 800 blocks in which nobody called; the playbook calls at the first due height (rollover_due) | TestR34PoolV4RA103RolloverWindow |
| L4 (RA1-04) | a member that orders a block can submit an identical copy of a pending proof first and take pfee: the block bytes are public, so any member can prove any anchored block, and a commit-reveal would be ordered by the same producer | per proof at most pfee to the copier, the honest prover loses only its reverted call (hex and chunk proofs); per epoch all prover fees <= pcap % of inflow; credits and TW unchanged. Staged proofs (R34d audit round 2 R2-A): Stage refuses a proven h (line 40) and ProveS joins only the caller's parts, so a staged proof's loser pays at most n Stage fees + n DropStage fees + 1 ProveS, n <= 27 at STAGE_PROVABLE_TX: 27 x 20,000 + 27 x 994 + 20,000 = 586,838 atomic against the winner's 2,000 prover fee (measured: a full 6,000-byte part 18,093 storage = fee 20,000; DropStage 688 storage = fee 994; no attacker needed, two members proving the same block are enough). No contract change can return the fee of a Stage that was valid when it executed. The playbook bounds it to the parts already sent when the other proof lands: gt_pool_cycle.stage_stop re-reads pr<h> and the proof window before every Stage and the ProveS, stops when h is proven or the remaining calls (2 blocks each) cannot land before (h // L + 1) L + grace, and drops the parts it staged at once (KAT test_gt_pool_r34d PD7) | TestR34PoolV4RA104CopiedProofBound, TestR34dPoolR2StagedRaceLossBound |
| L5 (RA1-05) | the DVM cannot list the assets a call deposited nor recall a past caller, so the owner names the recipient of a sweep (it can name itself); only mistaken non-DERO assets are at stake | DERO never swept; the recipient is in the public call arguments | TestR34PoolV4RA105SweepRecipient |
| L6 (PA-03) | a miner may still wait up to grace blocks after its block before registering (and be credited by a proof or by Late) | the option is at most grace = 100 blocks on EVERY proof path (credit line 35 and Late line 85, R34c AP2-01; before that fix a delayed proof credited a registration up to the proof, (e+1)L + grace - 1 - h <= L + grace - 1 = 499 blocks, R34i-PA-F1) | TestR34PoolV4PA03LateRegisterBound, TestR34PoolV4AP201DelayedProofGraceBound, TestR34iPoolPAF1DelayedRegistrationWindow |
| L8 (AP1-01) | the contract keeps ONE snapshot per member: a block whose member changed its lock in two or more different blocks between the block and its proof is credited unboosted (100); a full history per member would grow without bound | never above the at-block weight; only the member's own Lock/Unlock can cause it (Lock and Unlock check tag_ == SIGNER()); the playbook proves every pending block of the member before it sends a Lock or Unlock (anchored, tipped, or carrying the member's tag and still provable: R34e-A4, `pool_v4.l8_window` + `l8_pending(mined=)`; R34e R2-F3: the mined heights are the ones where ANY block of the height, side blocks too (`pool_audit.blocks_at_height`), has a non-final miniblock whose Flags field is the tag (`pool_audit.tag_in_block`, the bytes pproc credits, lines 255-260), whoever mined it, not the header miners; in gt_pool_cycle setup and gt_pool_close); the proof window bounds the exposure to (e+1)L + grace. Off-chain (R34e R3-P1): a member's Lock/Unlock in two blocks AFTER the proof leaves storage with since_ >= h and psince_ >= h, so storage alone cannot say what credit() read, and any member (an outsider too) can cause that for its own credits; `harness/gametheory/pool_audit.py` therefore weighs such a credit with the member state at its proof (the topoheight whose block first stored pr<h>: the state at T - 1 and T, both candidates when the member changed its lock in that same block) and reports a credit it cannot weigh as UNVERIFIED, never FAIL; storage-exact credits are always weighed from storage, also when a --state-file at_proof record holds the tag (R34f R3-F4: storage is tried first; a record whose weight differs is stale or mis-keyed and is listed in `at_proof_ignored`, never used), a lock history only weighs a storage-ambiguous credit of a tag it holds events of (R34e-A1: a tag of ours with no event is never replayed from (0, 0, 0)), an at_proof record that does not hold a tag falls back (R34e-A3), the audited block is read by height and must hash to b<h> / tip<h + 1> (R34e-A5); when b<h> and tip<h + 1> name two different blocks of height h (side blocks; pr<h> does not say which was proven) both are read and the one the stored traces agree with is audited (`pool_audit.proven_block` / `proof_mismatch`: tip<h> line 170, t<h> line 180, census k<e>_<keyhash>, w<e>_<tag>, u<h>), and h is UNVERIFIED, never FAIL, when they do not single one out; prove_call sends each entry the block of its own id only (ProveBlock b<h>, ProveParent tip<h + 1>; `walk_ids` derives tip<h + 1> from the block of h + 1 before it is proven) (R34e R2-F1), and --tags narrows only the per-tag checks, TW stays over every tag (R34e-A2); a --tags entry that is not a registered 16-hex tag (an 8-hex label, an upper-case or unregistered tag) is refused with exit 2 (R34f R3-F2: it narrowed the checks to nothing, a vacuous PASS); the B2 pre-flight gate `pool_v4.check_audit_input` requires the verdict PASS (UNVERIFIED is refused) and an exec_h for every proven height (R34f R3-F3); under UNVERIFIED TW is no longer the contract's: it is the re-derived W of every weighable tag plus the contract's W of each unweighable one, and the storage identity TW<e> == sum W<e>_<tag> (credit lines 140-190 add wt to both) is checked under every verdict, so a TW defect is a FAIL, not UNVERIFIED (R34f-P1-F3); the gate also requires a block binding per proven height (R34f-P1-F4, limit L14) | TestR34PoolV4AP101WeightFixedAtBlock (eve: two lock blocks, 9 x 100 <= 9 x 200); TestR34ePoolR3AtProofVectors + KAT test_gt_pool_r34e PE1..PE4 (4 shapes PASS, pre-fix FAILs 3 of 4); TestR34eAuditPoolA1HistoryEmptyScopeTag, TestR34eAuditPoolA3AtProofMissingTag, TestR34eAuditPoolA4L8PendingUnanchored (9 x 125 vs 9 x 100 after a re-Lock), TestR34eAuditPoolR1Vectors + KAT test_gt_pool_r34e_r1 PA1..PA6; TestR34eAuditR2F1TwoIdsAtOneHeight, TestR34eAuditPoolR2Vectors + KAT test_gt_pool_r34e_r2 PR1..PR3, PR5; TestR34fAuditR3F2TagsRefused, TestR34fAuditR3F3GateRefusesUnverified, TestR34fAuditR3F4StorageExactWins + KAT test_gt_pool_r34f_r3 PF4..PF6; KAT test_gt_pool_r34f_p1 Q3 (a planted TW defect with one storage-ambiguous tag FAILs; the genuine record with that tag is UNVERIFIED with 0 problems) |
| L9 (AP1-02, ACCEPTED) | the tag is SHA3256(key)[0:8] in every deployment, so the same miniblocks credit once in EACH pool the miner registered in (v3 and v4 while both are live): a sponsor's Fund buys work that is not exclusive to its pool. Binding the tag to the SCID would change mytag and the proof path that v4 keeps byte-identical to v3 (TestR34PoolV4ProofPathsIdentical, KAT K8) and would need a per-pool miner tag (a miniblock carries ONE 8-byte tag, so the miner could feed one pool at a time: a miner restart, a user action) | no DERO is double-spent: each pool credits a height once (pr<h>) and pays only from its own pot (conservation per pool); stated in the v3 -> v4 migration notes below | TestR34PoolV4AP102CrossDeploymentBound |
| L7 (GT-B86) | the contract cannot compute the make-whole itself (it cannot tell an operator tag from any other); it holds and pays what is deposited. The owed amount stays an off-chain formula over chain data (W, w, P0, cap, our boost weight), and check_exercise compares it with the on-chain mw | deposited and claimed amounts are storage, readable by anyone with DERO.GetSC | TestR34PoolV4MakeWholeEscrow, harness/kat/test_gt_pool_v4_r34.py K13 |

| L10 (AP2-02, ACCEPTED) | the boost is per credited miniblock and the tag (miniblock bytes 32..39) is chosen by whoever mines: work moved onto a staked member's tag is boosted by that one stake (the stake can be rented; MERGING gains where splitting never does). The contract cannot tell whose hash power produced a miniblock. A volume-proportional boost (only the first k s / S credits of (e, tag)) would still be rentable up to its quota, and would make a block's weight depend on the order of proofs (it would break I6 and the AP1-01 weight-fixed-at-block rule); it would also change the econsim and neutrality tables | every credit weighs <= 200 (the merged TW grows by exactly 9 x 100 per moved block); the merged identity is paid <= cap = 30 % of P0; the merge gains <= (3 - 2 sqrt 2) P0 = 0.1716 P0 over the split world (measured 0.0549 / 0.0143 / -0.0750 P0 for 1 / 2 / 4 moved blocks); conservation holds | TestR34PoolV4AP202BoostRentalBound |
| L11 (AP2-03, ACCEPTED) | a make-whole deposit is held for the named (e, tag) for good: no expiry and no return to the depositor; only that tag's key takes it (ClaimMW). A return path needs the depositor's key per deposit (an anonymous depositor has none) and would let the operator take back a make-whole, which GT-B86 moved into the contract to prevent | MakeWhole only for a credited (e, tag) (W<e>_<x>), never past 10^13; nobody else (depositor, owner, another member, SweepAsset) takes it; nothing is lost (I1, I13); the playbook deposits only exactly the owed amount to an owed external (pool_v4.deposit_precheck, gt_pool_cycle makewhole); R34e R2-F2: a v4 make-whole counts as paid only when storage holds mw<e>_<x> >= owed (run state 'makewhole' is written after that re-read; a reverted MakeWhole is resent as owed - mw on the next pass or relaunch, a deposit still in flight is never sent twice) | TestR34PoolV4AP203EscrowHeldForTag, KAT K22; KAT test_gt_pool_r34e_r2 PR4 |
| L12 (AP2-04, AUD-P7, ACCEPTED) | an anonymous (ring > 2) call that carries DERO and reverts loses its deposit: the chain refunds a reverted call only to an identified signer (blockchain/transaction_execute.go zero-signer revert). This holds for EVERY deposit entrypoint: Register (line 20 refuses a zero signer, so an anonymous Register always reverts), Lock (lines 40-50: the zero signer's tag_ never exists, so an anonymous Lock always reverts), Fund and MakeWhole (revert on a bad window / amount). Refusing anonymous callers would also end in a revert, so no contract change helps | the DERO never reaches the pool (I1 unaffected); our playbooks call with ring 2 (a revert is refunded) and pre-check every v4 Register (fee == LOAD fee, the tag not registered), Lock (tier, registered tag), Fund (window with a 20-block inclusion margin, a deposit) and MakeWhole (credited, owed, amount == owed, cap) before sending (pool_v4.deposit_precheck); no DVM test: the simulator cannot refund a zero signer | KAT K22, KAT test_gt_pool_r34d PD6 |
| L13 (R34f-P1-F2-SB, ACCEPTED) | two proofs of the same h in ONE block cannot be told apart from storage: pr<h> holds 1 and names no prover, and for both the state before the block lacks pr<h> and the state after it holds pr<h>, so `prove_call` records our call as our proof even when the other tx ran first in that block and ours reverted. Telling them apart would need the block's tx order and each earlier tx's SC arguments (a tx decoder the tooling does not have); the contract records no prover per proof, and adding one changes pproc, which v4 keeps identical to v3 (TestR34PoolV4ProofPathsIdentical) | the limit covers ONLY a proof of h stored by our tx's block T itself (pr<h> absent at topoheight T - 1 AND present at T, both read by `reverted_copy_of`): there exec_h = T is the block that first stored pr<h>, so the at-proof weighing is unchanged, and the record lists one extra proof whose fee was really paid (the same fee class as a proof). Every other case is a reverted copy (not in proofs, fee in reverted_copies / proof_spent, exec_h = the first storing block via pool_audit.rpc_at_proof): a proof in an EARLIER block (pr<h> at T - 1; search up to T - 1) and, R34f-P2-F1, a proof in a LATER block after our call reverted for another reason (pr<h> absent at T, e.g. a storage-gas drift between the estimate and the block when a Register or Fund changed the credit / pfee storage; search over (T, tip]). A state that cannot be read (T - 1, T or the tip) is never recorded as ours | TestR34fAuditP1F2RevertedCopy, TestR34fAuditP2F1LaterProof; KAT test_gt_pool_r34f_p1 Q2 (earlier / ours / unread / same_block / later / unread_after) |
| L14 (R34f-P1-F4) | the committed B2 pre-flight record keeps the pseudonymized block bytes and 12-hex prefixes only (no full block id, no member tag), so `pool_v4.check_audit_input` cannot recompute SHA3(original) == b<h> / tip<h + 1> itself. The binding is checked by the writer (dvm `p4Binding` in TestR34PoolV4SimPreflight: with the full values, SHA3 of the original bytes must equal b<h> or tip<h + 1>, else the test fails and no record is written); the gate checks that SHA3 of the audited bytes starts with the bound pseudo_sha3_12, that the binding names b / tip with a 12-hex id prefix, and that the tag substitution changed at most 8 bytes per miniblock (the Flags fields). On mainnet the audit reads the real block and checks the full id (R34e-A5) | a changed byte in an audited blob (e.g. a nonce byte pproc's credit rules do not read) is a gate problem; a record without a binding is refused | TestR34PoolV4SimPreflight (p4Binding), KAT test_gt_pool_r34f_p1 Q4 |
| L15 (R34h-A3-F3, ACCEPTED) | the rollover make-whole Fund(s) can give pot s up to M - 1 = 7 atomic more than its counterfactual gap: spread gives pot s part + net % M and every other pot part (spread 30-75), so one Fund can never give pot s less than pots s + 1 .. s + 7, and when L_act % 8 > L_cf % 8 pot s needs exactly L_act % 8 - L_cf % 8 less than the others. An exact fill needs up to 7 more 1-pot Funds (Fund(s + i) of < 8 net), each a mainnet tx whose fee exceeds the 7 atomic and each a new partial-send state; the v4 contract is not changed. The excess raises pot s's prover-fee allowance (pproc 315: (Ff + Fs + Fr) pcap / 100) | excess <= 7 atomic, only in pot s, never below a gap (4,000 random epochs, KAT D3); allowance rise <= ceil(7 x 50 / 100) = 4 < pfee 2,000, so at most ONE more prover fee leaves pot s than in the unboosted run. Measured on the contract at sponsor 1,000,003 (P0 100,303, L_act % 8 = 7, L_cf % 8 = 0, Fund 3,769): pot e + 6 101,888 vs 101,881 unboosted (excess 7), allowance rise 4; pots e + 7 .. e + 13 exact; at P0 100,300 every pot exact. The late Fund(s + 1) of R34h-A1-F3 puts its overflow into pot s + 8 (376 atomic at P0 100,300, rise 188, at most one more fee) | TestR34iPoolR3FundOverfillBound, KAT test_gt_pool_r34h_a3 D3 |
| L16 (R35 GT-B141, STATED) | a pot has no exit without credited work: DERO leaves a pot only by Claim (a credited tag, at most cap = 30 % of P0), the prover fee (pfee per crediting proof, pcap % of the inflow) or Rollover into later pots, and there is no owner path (I14). With n <= 3 credited members the cap leaves at least 1 - 0.3 n of each pot (70 % at n = 1); Rollover re-spreads it into epochs where the cap binds again, and a generation nobody proves for keeps its pots for good. Measured (harness/gametheory/pool_econ.py, record gt_poolecon_mainnet.json): the v4 pool holds 554,461 unclaimed of 905,000 inflow (61.3 %; outC 81,539, outP 88,000, burned 181,000, gt_status at 7,952,175), no proof since epoch 19,855; pool pots over three generations 834,141 (v4 554,461, v3 224,900, retired r33 v2 54,780, supply_lock at 7,952,175) | none in v4 (a contract change). The v5 design (gametheory/gt_pool_v5.md, NOT INSTALLED) caps at max(cap, 100 / n_credited) and adds Sunset(e), the owner exit of a dormant pot; retired_audit reports a retired pool's pots as a stranded WARN | dvm TestR35PoolV5SoloWalkAndCap, TestR35PoolV5TwoMembersCap, TestR35PoolV5Sunset; KAT test_gt_pool_econ_r35d |
| L16' (R36 GT-B141, v5 only) | on gt_pool v5 (gametheory/contracts/r36/gt_pool_v5.bas, NOT INSTALLED) L16 and I14 change: Sunset(e) is an owner exit for a pot that is dormant (no tag credited for dorm = 32 epochs; measured from the credited block's epoch, so it can open 12,301 blocks after the last credit tx, R36-P5-05) and whose claim window closed; Sunset and Rollover open at the same height and whoever is ordered first wins, and a Rollover delays a Sunset by >= 6 epochs (liveness only, R36-P5-06) | dvm TestR36PoolV5Sunset; gametheory/research/r36/audit-gt_pool_v5.md |
| L22 (R36-P5-03, STATED, v5 only) | nc<e> counts credited TAGS, not work: each extra credited tag (a 1,000 Register fee and one miniblock) lowers the v5 cap max(30, 100 / nc) back toward 30 %, the excess rolls over; never worse for a member than v4, and an operator's own extra credited wallets have the same effect on an outsider, so the R4 gate and the payout gate count our credited tags | gametheory/research/r36/audit-gt_pool_v5.md |
| Keeper / retirement (R36 GT-B141) | a pot of a running generation leaves by our own Claim (in its window) or moves by Rollover; `playbooks/gt_pool_close.py --mode keeper` sends exactly these (Claim + Rollover, never Unlock), `--mode retire` adds the Unlocks and writes the retirement verdict (install_ok only when no stake, no make-whole duty and no claim of ours is left; the pots left are STRANDED for us, L16) before the next generation is installed; `harness/gametheory/follower.py` keeps a proof follower running while the earn job tag-mines and `gt_status.py --check --proofs-gate` fails when it does not | KAT test_gt_pool_keeper_r36, test_gt_follower_r36 |

v3 -> v4 migration notes (AP1-02 / L9): while the v3 and the v4 pool are both live, a miner registered in both is
credited in both for the same blocks; sponsor figures published for one pool must not be read as exclusive work.

The playbooks follow the version flag: `playbooks/gt_pool_cycle.py --pool-version 4` pays a make-whole as
`MakeWhole(e, x)` (v3: the private transfer, unchanged), proves a block above the hex budget with Stage / ProveS, and
`parse_block(..., h=h)` applies the start anchor; `harness/gametheory/pool_audit.py` adds the escrow to the v4
conservation and the escrow identity; `playbooks/gt_pool_close.py` plans a v4 Rollover with the v4 window.

Proof races and the Claim window (R34f R3-F1): anyone may prove any height, and ProveBlock / ProveParent (lines 40 /
30) revert on an existing pr<h>, keeping the fee. `PoolCycle.prove_call` re-reads pr<h> before it estimates, and again
when the estimate fails (the estimate of a proof another prover just made reverts); such a height is taken as proven,
not as an error (a height nobody proved with no estimate is still refused, AP3-04). A walk that still fails no longer
drops the epoch: `measure_epoch` runs Late, Claim and the audit after it and the record carries `prove_error`. Claim(e)
is open from (e+1)L+grace to (e+5)L+grace (Claim lines 40-45), not only inside e + 1: every loop iteration first runs
`claim_open`, which claims each epoch our members are credited in (W<e>_<tag>) and have not claimed (no c<e>_<tag>)
while that window is open (`claimable`), before the Rollover pass. TestR34fAuditR3F1RaceProvenSkipped (DVM: eve proves
h between our ProveBlock(h + 1) and ProveParent(h); the swept Claim pays 28,860 = min(P W / TW, 30 % P) of P 96,200)
+ KAT test_gt_pool_r34f_r3 PF1..PF3.

Inclusion margin (R34f-P1-F1): GetInfo's height is the top block's height, so a call sent at tip H executes at
BLOCK_HEIGHT >= H + 1 (later when the mempool lags or a lost tx is resent). Claim line 45 refuses BLOCK_HEIGHT >=
(e+5)L+grace and Late line 90 refuses BLOCK_HEIGHT >= (h // L + 1)L+grace; a call that reverts there keeps its fee.
`claimable`, `claim`, `claim_open` and `late` therefore send only while H + margin < deadline, margin =
`window_margin()` = pool_v4.FUND_MARGIN = 20 blocks (>= 1 + CONFIRM_DEPTH, the margin Fund already has), and log
`claim_window_closing` / `late_window_closing` instead. TestR34fAuditP1F1DeadlineMargin (DVM: nothing is sent at tip
deadline - 1; at deadline - 21 Late and Claim are sent and pass in block deadline - 20, the Claim paid 30,060) + KAT
test_gt_pool_r34f_p1 Q1. Proof copies (R34f-P1-F2, limit L13): a proof of h that another prover stored in an earlier
block makes our call a reverted copy, not our proof.


Tooling closure R34g (audit findings R34f-P3-F1..F4; gt_pool_v4.bas unchanged, KAT test_gt_pool_r34g_p3 T1..T4, 23
planted defects caught). Relaunch make-whole (F1): a relaunched gt_pool_cycle whose stake an earlier process locked
sends no Lock, so `lockex['locks']` stays empty; `note_held` now rebuilds `lockex['held']` from storage
(`pool_v4.storage_locks`: s_ > 0, h = since_, unlock_from = ul_, tier unknown), and `makewhole_window` runs the
lock-window epochs of locks + held and every storage epoch with our boost next to an external credit
(`makewhole_epochs`) whether or not this process sent a Lock (PoC X1: [] before, [100] / [98, 99, 100] now).
`check_exercise` no longer stops at 'no lock_exercise.r4 field': a record without r4 is a problem only when it sent a
Lock or holds no stake, and the window check covers held stakes, so missing window epochs are named. Record labels
(F2): every neutrality figure is computed by FULL 16-hex tag; the record keys a tag by its 8-hex prefix, or by its
12-hex prefix when another tag of the epoch shares the 8-hex prefix (`pool_ids.tag_labels`; an outside key ground to
our 32-bit prefix no longer merges with ours), two tags sharing 12 hex digits are keyed '<12-hex>~<rank>' (R34g-A1-F2, below), and
`check_exercise` names a 'tag prefix collision' (a label prefixing another) and a merged record ('two tags merged').
`is_ours` compares two full tags in full (AUD-P3), a label with a tag or label over its length (>= 8), any other name
exactly. Heights (F3): DERO.GetTransaction block_height is a topoheight (rpc_dero_gettransactions.go:121-125) while the
contract's BLOCK_HEIGHT() is the height (dvm_functions.go:288-290); `height_of_topo`
(DERO.GetBlockHeaderByTopoHeight) now converts it for anchor_h (the b<H> key), inclusion_height (install_h),
proof_h (exec_h) and lock_h; `reverted_copy_of` keeps reading GetSC by topoheight, and gt_cycle.tx_state compares the
tip's topoheight with the tx's (`Cycle.topoheight`). In L13 "exec_h = T" therefore reads: exec_h is the HEIGHT of the
block at topoheight T. Measured 2026-11-20 (read-only DERO.GetInfo, 127.0.0.1:10102): height 7932570 = topoheight
7932570 (the auditor read 7932425 = 7932425), so the mainnet tip shows no offset today. Committed records (F4): the tooling writes pool records with 12-hex SCID / txid
prefixes and tag labels only (`gt_pool_cycle.labeled_record`, `pool_audit.write_out` for re-audits, recordfence ingest
for an outbox copy written earlier), refused when `pool_v4.record_problems` still finds a full id, key, address, path
or tag; the 25 committed gt_pool_{mainnet,sim}_* / gt_pool_reaudit_* records were rewritten to labels
(`pool_ids.py --label`). Tools that need the full values (gt_status, gt_external.our_tags, supply_lock, auditor_identity,
gt_sponsor, gt_pool_close, gt_cycle.pool_scids, the --lock-plan) resolve each label to the ONE candidate of the private
sources (`pool_ids.resolve`: <GT_HOME>/runs/*/state.json scids and tags, <GT_HOME>/pool_ids_<net>.json from
`pool_ids.py --import-git`, the pre-r34g record-outbox copies); none or two candidates leave it unresolved, never guessed.


Tooling closure R34g-A1 (audit findings R34g-A1-F1..F4; gt_pool_v4.bas unchanged, KAT test_gt_pool_r34g_a1 Y1..Y4, 17
planted defects caught). Runs without lock flags (F1): `PoolCycle.ensure_lockex` builds the lock-exercise record from
storage (source 'storage', no r4) on v4 whenever storage shows a stake of ours (s_ > 0) or an epoch with our boost next
to an external credit, so claim() and makewhole_window make outsiders whole in EVERY v4 run, with or without --lock /
--lock-exercise (PoC Y1: no MakeWhole before, MakeWhole 10,000 now); the wallet of a boosted tag whose stake is already
unlocked pays too (gt_pool_close's payer_tag rule), and check_exercise accepts a 'storage' record without r4 because no
Lock was sent. v3 keeps the lock-flag record: a v3 make-whole is a private transfer storage cannot show, so only the run
state guards against paying twice and a fresh run must not pay again (bound: gt_pool_close and the lock-flag record).
Tag collisions (F2): two tags sharing 12 hex digits get the labels '<12-hex>~1', '~2' (rank of the full tag, sorted;
derivable only from the full tags) instead of a ValueError, so the record is written and the two never merge
(`pool_ids.tag_labels`); a makewhole that still raises ValueError / KeyError becomes the epoch record {'epoch',
'problem'} (`makewhole_safe`), check_exercise names it 'no credit figures', the next epochs still run and the problem
epoch is retried on the next pass; the epoch loop writes a refused pool / lockex record as 'pool_record_refused' /
'lockex_record_refused' and goes on (PoC Y2: ValueError out of the loop before, record '~1' / '~2' and later epochs
paid now). Finality (F3): an epoch's make-whole is final only MW_FINAL_DEPTH = gt_cycle.REORG_DEPTH (8, STABLE_LIMIT)
blocks past its proof deadline (window_due / makewhole_epochs / makewhole_due take `depth`; claim() waits to (e+1)L +
grace + 8; the record's window states `depth` and check_exercise uses it), and makewhole_window recomputes every
recorded epoch whose storage still owes a deposit (makewhole_due) or whose TW / boost weight / shortfall differ from
storage (PoC Y3: pass 2 added nothing before; it now adds epoch 100 and deposits exactly 1,482; a lower storage owed
re-records with nothing sent). gt_pool_close keeps depth 0 (it pays as soon as a window closes, recomputes from storage
on every run, and exits 3 while one is owed). Close heights (F4): `gt_pool_close.one` converts the Rollover's
topoheight (bh_of, GetTransaction) to the block HEIGHT (DERO.GetBlockHeaderByTopoHeight, `Close.height_of_topo`)
before ce / rollover_targets; the call record's 'bh' is the height and 'topoheight' is kept (PoC Y4: a correct
Rollover at (e+7)L+grace-1 with topoheight = height + 1 raised 'Rollover 50: effect' before, is confirmed now).


Tooling closure R34g-A2 (audit findings R34g-A2-F1..F4; gt_pool_v4.bas unchanged, KAT test_gt_pool_r34g_a2 Z1..Z4, 15
planted defects caught). KIT gate (F1): `pool_v4 --check` and gt_gate G38 pool_v4 take their records from
`pool_v4.gate_records`, which reads the timestamp in the name, never the name order (where 'mainnet' < 'plan' < 'sim'
hid every mainnet exercise behind any sim or plan record): the newest gt_pool_v4_sim_preflight_<date>, EVERY
gt_pool_lockex_mainnet_<ts> (each must show outside miners made whole, B1 / R4, D-GT-57) and the newest
gt_pool_lockex_sim_<ts>; a gt_pool_lockex_plan_* is a read-only plan, not an exercise; any other gt_pool_lockex_* name
is a FAIL, never skipped (PoC Z4: PASS rc 0 before, FAIL mainnet record rc 3 now). Labels (F2): pool_ids labels and
the label rule look only inside JSON string literals (values and keys); a JSON number is never an id or a tag, so a
16-digit lkb or the 16 fraction digits of a float are kept (PoC Z1: lkb 10^15 -> 10^7 before, unchanged now); the two
share_transfer values the R34g-P3-F4 relabel cut (gt_pool_sim_20261120T174913 0.0492831541218638,
gt_pool_sim_20261120T192959 0.0466374269005848) are restored from git c797eb09, and no other number in harness/runtime
changed between c797eb09 and the relabel. A 16-hex-digit decimal STRING is still treated as a tag (ids and tags are
only ever strings; no committed record holds one). L8 (F3): `l8_pending` with a tag scan (`mined` a list, possibly
empty: PoolCycle.tag_blocks / Close.tag_blocks over every block of every height of l8_window, which is exactly the range
a pending height can lie in) lists only those heights, so a stranger's Anchor (no signer check, Anchor lines 139-143)
or a walked tip<h+1> whose blocks hold no miniblock of ours no longer refuses our Lock (PoC Z2: [40047] before, []
now); mined None (no scan) keeps the conservative fallback of every anchored / tipped height, and
gt_pool_close.precheck_unlock without a scan passes None. S bound (F4): `pool_v4.integration` fails an S record outside
S_MIN = 25,000 .. 10^13, the range Initialize line 15 accepts (= gt_pool_cycle.S_MIN, KAT Z3 reads the .bas line).
