# Game-theory smart contracts for DERO HE: write, test, deploy, use

This folder holds the DVM-BASIC contracts of the game-theory track (design and decisions: the game-theory rft,
`artifacts/dero-game-theory-rft.md` in the source tree; mechanism rules: `gametheory/mechanisms.json`). This README is
a complete tutorial: how contracts like these are written, tested in the DVM simulator, priced, installed on a DERO
chain, called, and read back, plus each contract's rules and its security-audit status.

> **Status and risk.** These contracts move real DERO when used on mainnet. Read the audit section first. Install
> only the current code from this folder; the R32 deployments of `gt_attest`, `gt_service`, `gt_prize` and `gt_audit`
> predate the R33 security fixes and must not be used or funded (every R32 instance can be re-initialised by anyone,
> audit finding GT-A01). Nothing here promises a return: a game pays what its contract rules and the other players'
> deposits pay, and the block reward itself is unchanged by any contract.
>
> **R34 generations (installed on mainnet 2026-11-21).** The sources in `r34/` are the generations R34 installed after
> independent re-audits reached 0 findings (child rft D-GT-59): step 1 `gt_attest_v4.bas`, `gt_audit_v34.bas`,
> `gt_prize_v32.bas`, `gt_service_v31.bas` (run r34e-mainnet-v4, 118 calls, 0 reverts); step 2 `gt_pool_v4.bas` and
> `gt_beacon_v3.bas` (run r34e-pool-mainnet-v4, pool epochs audited PASS). Each is a new contract with its own SCID; the
> top-level `.bas` files are the v3 generation installed 2026-11-19 and stay byte-identical to their installs.

---

## 1. The contracts

| File | Mechanism | What it does | Public entrypoints |
|---|---|---|---|
| `gt_pool.bas` | M5 verified mining pool (v3, R34; v2 frozen in `r33/`) | credits miniblocks a member really mined, checked in the contract against the block's own bytes (1- or 2-byte tx count, up to 280 txs); every inflow (entry fee, sponsor Fund, rollover) is spread over 8 epochs and booked by source on chain (inF/inS/outP/outC, Ff/Fs/Fr/Fp/Fo per epoch); part of every entry fee and Fund is burned (locked forever); a member registered after its block was proven takes the credit with Late inside the window; the prover fee goes only to members, within 50 % of an epoch's inflow | `Initialize`, `SetMcount`, `SweepAsset`, `Register`, `Fund`, `Anchor`, `Lock`, `Unlock`, `ProveBlock`, `ProveParent`, `ProveBlockC`, `ProveParentC`, `Late`, `Claim`, `Rollover` |
| `gt_beacon.bas` | M6 discovery beacon (v2, R34) | the operator publishes measured figures with their height ranges, append-only (every earlier version kept as o<n>_<k>); anyone may subscribe (stored as the SHA3 of the key); ownership moves in two steps; holds no DERO | `Initialize`, `Publish`, `Subscribe`, `Unsubscribe`, `Transfer`, `Accept`, `SetHdr`, `SweepAsset` |
| `gt_attest.bas` | M1 bonded mining attestation (R32, fixed R33, v3 R34, D-GT-41 R34 loop 3) | a miner claims miniblocks with a bond; anyone may challenge; staked jurors decide by commit-reveal; an undecided dispute burns a forfeit from BOTH sides (claimant ceil(b*slash/100), each challenger ceil(cb*slash/100)), so no veto is free (RR2-01); ReClaim escalates the bond by cb up to generation maxrc = 7 and then restarts the range (deposit cb, generation 0, `c<i>rz` = 1), so no honest range is lost for good (RR2-01/RR2-03); residuals stated in the source: 32-slot Sybil fill (RR2-02), commit preimage without SCID (RR2-04); superseded for mining credit by `gt_pool` | `Initialize`, `SetParams`, `Freeze`, `Claim`, `ReClaim`, `Challenge`, `Stake`, `Unstake`, `CommitVote`, `RevealVote`, `Finalize`, `ClaimJuror`, `ClaimJurorFor`, `WithdrawTreasury`, `SweepAsset` |
| `r34/gt_attest_v4.bas` | M1 v4 (R34c, installed on mainnet 2026-11-21, R34 install step 1; select with `--attest-version 4`) | gt_attest with the GT-B42/B43/B44/B59/B60 fixes: an undecided dispute charges the claimant and each challenger the same `ceil(cb*slash/100)` at every generation (1:1); no challenger cap, challengers PULL their due after Finalize (`ClaimChallenger`; Finalize is O(1)); the juror commit starts with `HEX(SCID())`; every comment in `r34/gt_attest_v4.md` (14,966 of 20,000 install storage gas); the M1 rule stored as `m1rule`; audit round 1: `minfrom` (Claim refuses ranges below the cutover set by `SetMinFrom`), `ClaimChallengerFor` (anyone settles an unpulled challenger due after the timeout), a first-challenger reserve on a rejection, the SC's own MAT refused by every entrypoint; audit round 2: the reserve shared by the challengers of the first challenge block (a same-block front-run cannot take all of it), `SetMinFrom` bounded by the height and `Freeze` refusing `minfrom` 0, the dead key `c<i>inc` dropped; MAT is per SCID, never added across versions | `Initialize`, `SetParams`, `SetMinFrom`, `Freeze`, `Claim`, `ReClaim`, `Challenge`, `ClaimChallenger`, `ClaimChallengerFor`, `Stake`, `Unstake`, `CommitVote`, `RevealVote`, `Finalize`, `ClaimJuror`, `ClaimJurorFor`, `WithdrawTreasury`, `SweepAsset` |
| `r34/gt_pool_v4.bas` | M5 verified mining pool v4 (R34 WS5, installed on mainnet 2026-11-21, R34 install step 2, run r34e-pool-mainnet-v4; notes in `gt_pool.md`, revision R34 GT-B47) | the v3 pool with: the lock size S as an `Initialize(S)` argument (mainnet S 500,000), `Lock(T)` with tiers T in {2000, 8000, 32000, 128000} heights only, the credit boost scaled by the tier factor `tierf` 25 / 50 / 75 / 100 % (no `lockh`), up to 16,383 txs per proven block (`maxtx`), big blocks proven in stages (`Stage` / `ProveS`, a stale stage dropped with `DropStage`), the RA1-01 start anchor in pproc (`q != 112 + hvl(h)` refuses a shifted parse), the R4 make-whole escrow (`MakeWhole` deposits what an external member is owed, `ClaimMW` pays it, GT-B86), and `Rollover(e)` spreading from e + 6 | `Initialize`, `SetMcount`, `SweepAsset`, `Register`, `Fund`, `Anchor`, `Lock`, `Unlock`, `ProveBlock`, `ProveParent`, `ProveBlockC`, `ProveParentC`, `Late`, `Claim`, `Rollover`, `Stage`, `DropStage`, `ProveS`, `MakeWhole`, `ClaimMW` |
| `r34/gt_beacon_v3.bas` | M6 discovery beacon v3 (R34 GT-B47, installed 2026-11-21, R34 install step 2; notes in `gt_beacon.md`) | the v2 beacon with the re-audit fixes; the owner can `Cancel()` a pending two-step Transfer (the named key can then no longer `Accept`); holds no DERO | `Initialize`, `Publish`, `Subscribe`, `Unsubscribe`, `Transfer`, `Cancel`, `Accept`, `SetHdr`, `SweepAsset` |
| `r34/gt_audit_v34.bas` | M4 audit bounty v3.4 (R34 GT-B41/B50/B83, installed 2026-11-21, R34 install step 1; notes in `r34/gt_audit_v34.md`) | the v3.3 audit with a fixed per-round entry fee: the guaranteed share `gs = floor(bounty / maxn)` and `e_r = gs + efee` (key `a<n>_efee`; efee >= 1 set with `SetFees` before Freeze), Enter deposit `bond + e_r`; an optional proof-of-work entry gate (`SetWork(pw)`, credits proven from block bytes with `Anchor` / `Work` / `WorkParent`, off while `pw = 0`, the installed state); owner hand-over in two steps (`Transfer` / `Accept`). R35 GT-B152: its wproc has no RA1-01 start anchor (CONFIRMED by `dvm/r35_contract_assurance_test.go`; harmless while `pw = 0`; the fix is the candidate `r35/gt_audit_v35.bas`, not installed) | `Initialize`, `SetParams`, `SetFees`, `Freeze`, `Post`, `Enter`, `RevealSponsor`, `Reveal`, `Settle`, `Withdraw`, `Reclaim`, `SweepAsset`, `SetWork`, `SetMcount`, `Anchor`, `Work`, `WorkParent`, `Transfer`, `Accept` |
| `r34/gt_prize_v32.bas` | M3 no-loss prize rounds v3.2 (R34 GT-B48, installed 2026-11-21, R34 install step 1; notes in `r34/gt_prize_v32.md`) | the v3.1 prize with the closure fixes: the commit phase opens `dly` blocks after the Freeze / Draw block (`SetDelay`, default 1, RA-2), and `RefundFund(r)` returns each KNOWN funder's own part of a round that ended with no revealed entry (RA2-I2); 'no participant loses principal' holds for identified (ring 2) signers only (AUD2-P1) | `Initialize`, `SetParams`, `SetFees`, `SetDelay`, `SetMAT`, `Freeze`, `StakeMAT`, `UnstakeMAT`, `Fund`, `RefundFund`, `Enter`, `Reveal`, `Draw`, `Withdraw`, `SweepAsset` |
| `r34/gt_service_v31.bas` | M2 notary service v3.1 (R34 GT-B49, installed 2026-11-21, R34 install step 1; notes in `r34/gt_service_v31.md`) | the v3 service with a known sponsor's subsidy paid out only once the epoch's fee weight reaches `minw` (`SetMinW`, 10,000 at Initialize; `RefundSponsor` allowed while below it, RA2-SV-02), and each epoch's f - r fee part parked and burned when its payers shared a subsidy (AUD1-S1 / AUD6-S1) | `Initialize`, `SetParams`, `SetMAT`, `SetMinW`, `Freeze`, `Commit`, `Notarize`, `Sponsor`, `RefundSponsor`, `StakeMAT`, `UnstakeMAT`, `ClaimRebate`, `WithdrawTreasury`, `Sweep`, `SweepAsset` |
| `gt_service.bas` | M2 notary service with a fee rebate (R32, fixed R33, v3 R34) | pays a bounded rebate to fee payers of an epoch; a token boost; v3 notarization is commit-reveal bound to the signer (`Commit(h)` with the fee, then `Notarize(doc, salt)` within 200 blocks; the earliest commit wins), claims stay open max(10 epochs, 4800 blocks), an epoch with no fee payer refunds each known sponsor (`RefundSponsor`) | `Initialize`, `SetParams`, `SetMAT`, `Freeze`, `Commit`, `Notarize`, `Sponsor`, `RefundSponsor`, `StakeMAT`, `UnstakeMAT`, `ClaimRebate`, `WithdrawTreasury`, `Sweep`, `SweepAsset` |
| `gt_prize.bas` | M3 no-loss prize rounds (R32, fixed R33, v3.1 R34) | entrants deposit a principal, commit a number, reveal it; one weighted draw wins the sponsor prize; every principal is returned; v3 caps the payout at MIN(prize, rbond, maxn × fee) and carries the rest to the next round, and v3.1 burns entry fees and forfeited reveal bonds (no treasury, no `WithdrawTreasury`) | `Initialize`, `SetParams`, `SetFees`, `SetMAT`, `Freeze`, `StakeMAT`, `UnstakeMAT`, `Fund`, `Enter`, `Reveal`, `Draw`, `Withdraw`, `SweepAsset` |
| `gt_audit.bas` | M4 audit bounty (R32a, fixed R33; v3.3 R34) | pays independent nodes that re-derive a public chain fact the sponsor committed to. v3.2 (D-GT-41): each round's entry fee is `efee_r = max(efee, ceil(bounty / maxn))` (key `a<n>_efee`) and the Enter deposit is `bond + efee_r`, so a sponsor Sybil fill that completes the round no longer saves it anything. Stated residuals (header of the source): a partial fill still saves up to `bounty × (1 − √(h/maxn))²` with h honest revealers (accepted in v3.3, RA1-01 option b: the saving is k times one paid revealer's net, so it cannot be zero while honest entry pays; the quoted share is the stored guaranteed share `a<n>_gs = floor(bounty / maxn)`, never `floor(bounty / n)` at entry); one junk revealer sets `disp = 1` (read `nd` against `nr`); censorship needs many block producers | `Initialize`, `SetParams`, `SetFees`, `Freeze`, `Post`, `Enter`, `RevealSponsor`, `Reveal`, `Settle`, `Withdraw`, `Reclaim`, `SweepAsset` |

`gt_audit_commit.md` documents the exact commit preimage of `gt_audit`.

**gt_pool v3 notes (R34).** Fund(e) is accepted for the current epoch up to 8 ahead and is spread over e..e+7, so a
sponsor's deposit pays 8 epochs of work. Rollover(e) spreads the leftover over the 8 epochs from e+6 (or from the next
epoch when called later). A proof with ntx > 127 uses the 2-byte varint count. ProveBlockC/ProveParentC take the block
as 22 Hash arguments ca..cv (32 bytes each, zero-padded) plus its length L <= 704, which cuts storage gas by about
22-30 %. SweepAsset returns a non-DERO asset sent by mistake and can never send DERO. The pool keeps no owner
withdrawal of DERO. Section 9 below describes the v2 flow; the v3 differences are the ones in this paragraph.

---

## 2. Writing a DVM-BASIC contract

A contract is a text file of functions. The rules below are the ones these contracts follow; each was learnt the hard
way (the rft's lessons list has the history).

```basic
Function Initialize() Uint64
10 IF EXISTS("owner") == 1 THEN GOTO 900      // run once: Initialize is a public entrypoint (audit GT-A01)
20 IF IS_ADDRESS_VALID(SIGNER()) == 0 THEN GOTO 900   // no anonymous owner (ring size > 2 gives a zero signer)
30 STORE("owner", SIGNER())
40 RETURN 0
900 RETURN 1
End Function

Function Deposit() Uint64
10 IF DEROVALUE() == 0 THEN GOTO 900
20 STORE("held", LOAD("held") + DEROVALUE())
30 RETURN 0
900 RETURN 1
End Function
```

- **Entry points** start with an upper-case letter; lower-case functions are private helpers callable only from the
  contract itself (`pget`, `credit`, `pproc` in `gt_pool.bas`).
- **Every line is numbered**, and **`IF` takes only `THEN GOTO <line>`** (optionally `ELSE GOTO`). `IF c THEN LET ...`
  is not DVM-BASIC.
- **`RETURN 0` commits, any other value reverts**: every `STORE` and every `SEND_DERO_TO_ADDRESS` of the call is
  discarded, and the caller's deposit is not kept by the contract.
- **A reverted call refunds its deposit only to an identified signer (ring size 2).** With ring size > 2 the signer
  is the zero key: the chain then DESTROYS the deposit, principal included, and keeps the fee
  (`blockchain/transaction_execute.go`, the zero-signer revert: "SC reverted for an anonymous sender; burn value
  destroyed, fee kept"). No contract change can prevent it (a revert cannot pay, a zero signer cannot be paid):
  `gt_pool.md` L12 and `r34/gt_prize_v32.md` AUD2-P1. Send every call that carries DERO with ring size 2.
- **Arithmetic is unsigned 64-bit and wraps silently**; division by zero reverts. Bound every owner-set parameter so
  no product can wrap (GT-A15), and check sums before subtracting.
- **`LOAD` of a missing key reverts**: test with `EXISTS` first.
- **`&&` and `||` evaluate both sides.**
- **`SIGNER()` is the caller's raw 33-byte key**, not an address string: hash it directly (`SHA3256(SIGNER())`).
  `ADDRESS_RAW(SIGNER())` returns the empty string. Use `ADDRESS_STRING(SIGNER())` when an address text is needed
  (it is always the mainnet form).
- **`DEROVALUE()`** is the DERO the caller sent with this call. Refuse a deposit wherever none is expected, or it is
  owned by nobody (GT-A13).
- **Limits per call:** 10,000,000 compute gas, 2,000 interpreted lines, and a storage-gas limit equal to the
  transaction fee (at most 20,000). Loops must be bounded by a small constant; tally at write time instead of
  scanning at settle time (GT-A03).
- **Randomness:** `RANDOM()` is derived from the contract id, block id and tx id, so the block producer can grind it.
  The prize contract draws from the entrants' own commit-reveal seeds instead.
- **Commit-reveal:** bind every commit to the committer (`... + ":" + ADDRESS_STRING(SIGNER())`), or another player can
  copy it (GT-A08).
- **No code updates:** none of these contracts calls `UPDATE_SC_CODE`; their rules are fixed once installed.
- **Parser and interpreter footguns** (R35 GT-B151; pinned in `dvm/r35_footgun_test.go`, linted by
  `harness/gametheory/sc_lint.py`, which reads the lines the DVM itself parses through `cmd/gt-sclint`):
  - a token that starts with `REM` or `;` drops the rest of its line, anywhere on the line: `LET REMAINDER = 1` runs
    as `LET`. Never start a name with `REM`.
  - a numbered line that holds only a comment (`20 // note`) or a `REM` is an empty DVM line; a jump to it never
    returns (DVM-S1). Put comments on their own unnumbered lines.
  - `!` on a `Uint64` is bitwise NOT: `!EXISTS(k)` is never 0, so `IF !EXISTS(k) THEN GOTO` is always taken. Write
    `IF EXISTS(k) == 0 THEN GOTO`.
  - `SUBSTR(s, start, length)`: `start + length` wraps for a huge length and the call panics (reverts). Bound a
    caller-supplied length, and never compute a length by a subtraction that can underflow.
  - unary minus is not evaluated (`-1` panics). Uint64 has no negative values, so restate the test (`a + d == b`
    instead of `a == b - d`) rather than negating.
  `python3 -I harness/gametheory/sc_lint.py --go` checks every contract here (R35: 19 sources, 0 hits).

---

## 3. Testing in the DVM simulator (no chain needed)

The DVM has an in-process simulator (`dvm/simulator.go`). The tests in `dvm/` install a contract, create signers, set
the block height, call entrypoints with deposits, and check every DERO the contract sends and holds:

```bash
go test ./dvm/ -run 'R32GT|R32aAudit|R33|R34' -count=1 -v
```

- `dvm/r32_gametheory_test.go` has the harness (`gtNew`, `install`, `call`, `must`, `mustFail`, `at`, `read`, `held`).
- `dvm/r33_audit_test.go` holds one regression test per audit finding and one conservation test per contract.
- `dvm/r33_pool_test.go` proves `gt_pool` with real mainnet blocks (`dvm/testdata/r33_mainnet_blocks.json`).
- `dvm/r33_blockproof_test.go` shows the block-proof technique on its own.

A simulator caveat: deposits are credited to the contract but not debited from the sender, so the tests count what
the contract **sends** and what it **holds**.

The harness also lints every contract (`harness/gametheory/gt_pipeline.py --stages implementation`): run-once
Initialize, no anonymous owner, `IF ... THEN GOTO` only, no `ADDRESS_RAW(SIGNER())`, no code update.

---

## 4. Running a node and a wallet

1. Build: `go build -o bin/ ./cmd/derod ./cmd/dero-wallet-cli ./cmd/dero-miner` (the repository README has the full
   build section).
2. Run a node (`bin/derod`; `--testnet` for the test network). Its JSON-RPC answers on port 10102 (mainnet) and is
   what explorers and the commands below read.
3. Open a wallet with its RPC server on a loopback port you choose:

```bash
bin/dero-wallet-cli --wallet-file <your wallet file> --rpc-server --rpc-bind=127.0.0.1:<wallet port>
```

Every JSON-RPC request needs the header `Content-Type: application/json`. A new wallet must be registered on the
chain before it can send (the wallet does this; it costs no DERO, only a short proof of work).

---

## 5. Estimating gas

Ask the node before sending; the estimate runs the call on a snapshot and changes nothing:

```bash
curl -s -H 'Content-Type: application/json' http://127.0.0.1:10102/json_rpc -d '{
  "jsonrpc":"2.0","id":1,"method":"DERO.GetGasEstimate","params":{
    "sc_rpc":[{"name":"SC_ACTION","datatype":"U","value":0},
              {"name":"SC_ID","datatype":"H","value":"<scid>"},
              {"name":"entrypoint","datatype":"S","value":"Anchor"}],
    "transfers":[], "signer":"<your address>"}}'
```

`SC_ACTION` 0 is a call and `SC_ID` names the contract (the wallet adds both itself when it sends; the estimator needs
them given). The answer has `gascompute` and `gasstorage`. The storage gas is paid by the fee: set `fees` on the
transfer to at least the storage gas (the playbooks use 1.3 × the estimate + 100, at least 600, at most 20,000).

---

## 6. Installing a contract

The wallet's `transfer` method installs code given as base64 in `sc`, with ring size 2 (so the contract sees the
installer as `SIGNER()` and `Initialize` can record the owner):

```bash
CODE=$(base64 < gametheory/contracts/gt_pool.bas | tr -d '\n')
curl -s -H 'Content-Type: application/json' http://127.0.0.1:<wallet port>/json_rpc -d "{
  \"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"transfer\",\"params\":{
    \"sc\":\"$CODE\", \"ringsize\":2, \"transfers\":[]}}"
```

The returned `txid` **is the contract id (SCID)**. `Initialize` runs once at install. Wait until the transaction is
in a block (`DERO.GetTransaction` on the node shows its block height), then check the install with
`DERO.GetSC` (section 8). Before trusting an SCID someone gives you, read its code with `DERO.GetSC` (`"code": true`)
and compare it with the file here.

---

## 7. Calling entrypoints

> **Ring size 2 for every call that carries DERO.** A call sent with a larger ring has a zero signer; if it reverts,
> the chain destroys its deposit (section 2, the revert rule; `gt_pool.md` L12, `r34/gt_prize_v32.md` AUD2-P1).

The same `transfer` method calls a contract: `scid`, ring size 2, and `sc_rpc` with the entrypoint name and its
arguments (`S` string, `U` unsigned 64-bit, `H` hash). A DERO deposit is a `burn` amount in `transfers` (the
destination is any registered address; nothing is sent to it, the burn goes to the contract):

```bash
# Register in gt_pool: the deposit is exactly the entry fee (stored "fee", 1000 atomic = 0.01 DERO by default)
curl -s -H 'Content-Type: application/json' http://127.0.0.1:<wallet port>/json_rpc -d '{
  "jsonrpc":"2.0","id":1,"method":"transfer","params":{
    "scid":"<pool scid>", "ringsize":2,
    "sc_rpc":[{"name":"entrypoint","datatype":"S","value":"Register"}],
    "transfers":[{"scid":"0000000000000000000000000000000000000000000000000000000000000000","burn":1000,
                  "destination":"<any registered address>"}]}}'

# Claim epoch 3 (no deposit)
curl -s -H 'Content-Type: application/json' http://127.0.0.1:<wallet port>/json_rpc -d '{
  "jsonrpc":"2.0","id":1,"method":"transfer","params":{
    "scid":"<pool scid>", "ringsize":2, "fees": 1500,
    "sc_rpc":[{"name":"entrypoint","datatype":"S","value":"Claim"},{"name":"e","datatype":"U","value":3}],
    "transfers":[]}}'
```

The wallet also has `scinvoke` (`scid`, `sc_rpc`, `sc_dero_deposit`, `ringsize`), a shorter form for the same call.

---

## 8. Reading a contract's state

```bash
curl -s -H 'Content-Type: application/json' http://127.0.0.1:10102/json_rpc -d '{
  "jsonrpc":"2.0","id":1,"method":"DERO.GetSC","params":{"scid":"<scid>","variables":true,"code":false}}'
```

`balance` is the DERO the contract holds; `stringkeys` holds its variables. **String variables come back
hex-encoded**: decode them before comparing. Anyone can audit a contract this way at any height (`topoheight`
parameter).

---

## 9. Using gt_pool (the verified mining pool)

How a member is paid for mining, step by step:

1. **Register** (section 7) **before** you start mining with your tag. Your tag is the first 8 bytes of
   `SHA3-256(your 33-byte public key)`, as 16 hex digits. It is 8 bytes because other miners already write constant
   values into the 4-byte Flags field, and a 4-byte tag could be matched by grinding keys; 8 bytes cannot. Tags
   `0000000000000000` and `ffffffffffffffff` are refused.
2. **Mine with your tag:** `bin/dero-miner --wallet-address=<your address> --game-tag=<your 16 hex digits> ...`
   (CPU mining; refused with `--gpu`). Every miniblock you mine then carries your tag in bytes 32..39 (the Flags field
   and the first nonce word), covered by the proof of work.
3. **Anchor:** someone calls `Anchor()` (no deposit). The contract stores the id of the block the call executed in;
   only main-chain blocks execute calls.
4. **Prove:** `ProveBlock(h, hx, ntx)` with the anchored block's bytes as hex (`DERO.GetBlock` returns them as
   `blob`; `ntx` is its transaction count). The contract checks `SHA3-256(bytes)` against the stored id, then credits
   every non-final miniblock whose bytes 32..39 equal a member's tag, after checking that every miniblock carries the
   block's height. `ProveParent(h, hx, ntx)` proves the parent of a proven
   block through its single tip, so one anchor lets a whole epoch be proven. A prover is paid `pfee` (2,000 atomic)
   from the epoch pool for each block that credited a member. Proofs of an epoch are accepted until `grace` heights
   after it ends.
5. **Stake (optional):** `Lock()` with a deposit. Stake locked at least one epoch before a credited block raises that
   credit's weight by `min(100 × stake / S, 100)` %, so stake at most doubles a work share and earns nothing without
   mining. `Unlock()` returns it after `lockh` heights.
6. **Claim:** after the epoch's proof window, `Claim(e)` pays `pool × your weight / total weight`, capped at `cap` %
   of the pool per identity. Claims close 4 epochs later, when anyone may `Rollover(e)` what is left into the current
   epoch.
7. **Sponsors** fund an epoch with `Fund(e)` and a deposit. `beta` % of every deposit and entry fee is burned:
   `burned` only grows and nothing can send it, so `balance ≥ burned` always holds (check it with `DERO.GetSC`).

Defaults (fixed at install): fee 1,000 atomic, beta 20 %, epoch 400 heights, grace 100, S 100,000 atomic, cap 30 %,
pfee 2,000, lock 2,000 heights. There is no owner withdrawal. The cap limits one identity only: work split over
several registered identities is paid the same in total (the weight is linear in work), so fairness rests on the
work rule, not on the cap.

What the pool does **not** do: it cannot see or stop peer-to-peer attacks or reorgs (a reorg reverts the anchor
with its block), and it cannot raise the block reward. What it does: pays only work that ended in main-chain blocks,
publishes each proven block's timestamp and per-epoch miner concentration (`k<e>_<keyhash>`, `km<e>`, `kn<e>`), and
burns a fixed share of its inflows.

---

## 10. Using gt_beacon (discovery)

The operator calls `Publish(k, v, from, upto)`: a key (≤ 32 bytes), a value (≤ 512 bytes) and the height range the
figure was measured over (a future range is refused). Readers use `DERO.GetSC` and check each figure against block
headers and the named contracts over that range. Anyone may `Subscribe()` / `Unsubscribe()` (no deposit). The beacon
never holds or sends DERO. Its install headers `nameHdr` / `descrHdr` / `iconURLHdr` let indexers that read them show
it.

---

## 10a. The M1 claim rule (gt_attest; GT-B60, settled R34c)

The contract cannot read block headers, so what a claim's `k` must equal is a rule the claimant, every challenger and
every juror apply off-chain. **The rule: `k` counts the claimant key's NORMAL miniblocks in `[from, upto]`, header
slots 0..8 of a 10-miniblock block (`DERO.GetBlock` `miners`). The final slot 9 does not count.** Slot 9 is the
integrator, filled from the miner tx (`cmd/derod/rpc/blockheader.go` `header_miners`), i.e. the assembling node's
`--integrator-address`; the final miniblock's own `KeyHash` is the block-header hash (`blockchain/miner_block.go`
`ConvertBlockToMiniblock`), so it names no miner. The full reasoning is in `r34/gt_attest_v4.md`; gt_attest v4 also
stores the rule on chain (`m1rule`, with `ver` = 4).

The tools apply it (`playbooks/gtlib.py` `m1_slots`; `gt_cycle.mined_counts`; `gt_playbook.count_miniblocks`;
`harness/gametheory/gt_external.py` `chain_counts` + `b60_rule(k, counts, ver)`):

1. For the claimant's key count **normal** (slots 0..8), **final** (slot 9) and unresolved (`unknown`) slots apart.
2. `k <= normal`: **ok**, never challenged. Our own playbooks claim the normal count.
3. `normal < k <= normal + unknown`: **unresolved**, never challenged (the unknown slots may be the key's).
4. `normal + unknown < k <= normal + final + unknown` on a contract that did not state the rule when the claim was
   made (v3 and older: no `ver` key): **final-band**, an over-claim under the rule that is reported and never
   challenged (grandfathered). The outside claims c3 (k 20 = 18 + 2) and c4 (k 12 = 9 + 3) on the v3 gt_attest are in
   this band.
5. Anything above, and on v4 every `k > normal + unknown`: **over-claim**. The watcher (`playbooks/gt_watch.py`)
   challenges it from one of our wallets inside the challenge window (200 blocks after the claim), and an honest
   juror votes to reject it. On v4 the watcher also pulls the challenger's due after Finalize (`ClaimChallenger`).

So a challenge is never false: on v3 it exceeds every miniblock the key could be named in, on v4 it exceeds the rule
the contract publishes. MAT has no DERO value in our tools until the watcher's coverage (outside claims checked /
outside claims) is measured near 1.

---

## 11. The playbooks (Python, no LLM)

`playbooks/` drives the whole flow against a private simulator chain or mainnet: `gt_playbook.py` (private chain:
create wallets, mine, deploy, play), `gt_earn.py` (mine to the game wallets), `gt_cycle.py` / `gt_ladder.py` (a
measured mainnet cycle), and `harness/gametheory/cycle_audit.py` (re-derive a cycle's payoffs from the chain).
`gt_watch.py` checks every outside gt_attest claim against the headers (rule 10a) and challenges only a definite
over-claim; `gt_sponsor.py` publishes a tip schedule on gt_beacon (the tip is the call's fee: it reaches whoever mines
the block) and pre-funds pool epochs and a sponsor-only prize round before outsiders act (escrow).
Mainnet runs need an explicit `--mainnet-confirm`. They refuse to use a banned wallet address.

---

## 12. Security-audit status

- **R33 independent audit (2026-11-17)** of `gt_attest`, `gt_service`, `gt_prize`, `gt_audit`: 17 findings
  (GT-A01..A17; 2 critical, 5 high), each confirmed by a DVM proof-of-concept test. **All 17 are fixed**, each with a
  regression test (`dvm/r33_audit_test.go`) and a conservation test per contract. Remaining stated risks: any entrant
  can force an audit round into dispute (no gain); keep the prize reveal bond ≥ the prize and `maxn × fee` ≥ the
  prize; a bribed juror majority can still decide an M1 dispute.
- **`gt_pool` and `gt_beacon`** were written in R33. `gt_pool` v2 fixes four defects found by the R33 research (tag-0
  squatting, a shifted parse, a late claim after rollover, an under-priced prover fee), checks every miniblock's
  height, and uses 8-byte tags (4-byte tags were grindable against miners' constant Flags); 6 DVM tests.
- **R33 invariant verification (2026-11-17)** found 5 violations: a repeatable `Freeze` in `gt_prize` (high: it could
  rig a draw or lock principals), a silent juror or payer locking a remainder (`gt_attest`, `gt_service`), a rebate
  wrap at extreme parameters, a stray install deposit in `gt_pool`; all fixed (`Freeze` is one-time everywhere,
  `ClaimJurorFor`, `Sweep`).
- **R34 re-audit (2026-11-18/19)**: every v3 contract (`gt_pool` v3, `gt_beacon` v2, `gt_audit` v3.3, `gt_prize` v3,
  `gt_attest` v3, `gt_service` v3) was re-audited by independent agents with a DVM proof of concept per finding, fixed
  and re-audited until no critical, high or medium finding was open (child rft D-GT-37, D-GT-41). Stated low residuals
  remain (rft §7 GT-B41..44, D-GT-42): read each contract's header before you put funds in. The R33 sources that ran on
  mainnet are frozen in `r33/`. Audits by agents are not a professional audit: size stakes accordingly.
- **R34 closure re-audits (2026-11-20, D-GT-59)**: `gt_attest` v4, `gt_audit` v3.4, `gt_prize` v3.2, `gt_service` v3.1,
  `gt_beacon` v3 and the `gt_pool` v4 contract reached 0 findings before install. Design notes: `r34/gt_attest_v4.md`,
  `r34/gt_audit_v34.md`, `r34/gt_prize_v32.md` and `r34/gt_service_v31.md` beside their sources; pool v4 and beacon v3
  have none in `r34/`: their notes are `gt_pool.md` and `gt_beacon.md` (each source's first line names its notes file).
  Install step 2 (pool v4, beacon v3) was gated on the re-audit of the pool tooling
  (D-GT-59).
