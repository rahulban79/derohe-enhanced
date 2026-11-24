<!-- R34 discovery report, scrubbed copy for the repo (W34-1 coherence, 2026-11-18): local paths, the scratch directory, IPs, addresses, full ids and the author handle are replaced by placeholders; the text is otherwise verbatim. It is a discovery-phase record: statuses in it are as found, the child rft §7/§8.4 carry the current ones. -->

# R34 independent security audit: gametheory/contracts/gt_beacon.bas

- Clone: <scratch>/r34/clones/audit-gt_beacon
- Branch: r34-audit-gt_beacon. Commit: d5dc9a2f (base main 758b9097)
- PoC file: dvm/r34_audit_gt_beacon_test.go. Command: `nice -n 15 go test ./dvm -run 'R34AuditBeacon' -count=1 -v`. Result: 6/6 PASS (output below).
- D-21 classification: tests only. No change to the DVM or to consensus. Every finding is at contract or playbook level. The contract is immutable (it has no UPDATE_SC_CODE), so a fix means a redeploy, which is an owner action.

## 0. The deployed code matches the file
- Read-only `DERO.GetSC` (code + variables) on SCID dcd9e2f0…24e8 at the tip (GetHeight = 7,922,792, above the 7,498,540 floor). The response is saved in scratchpad/r34/dl/audit-gt_beacon/getsc.json. The SCID comes from harness/runtime/gt_pool_mainnet_20261118T115043.json `/scids/beacon`.
- `diff code.bas gametheory/contracts/gt_beacon.bas` printed SAME. The file was last changed in commit 1723e124 (R33 M6).
- Live state: nent=6 with 6 v_ keys, nsub=0, balance 0 DERO, owner 33 bytes. This is consistent with the counters.

## 1. Note on the scope of the earlier audit
gametheory/audit/r33_contract_audit.md covers "the four R32 game-theory contracts" (line 1). `grep -i beacon` finds **no** mention of gt_beacon. The GT-A01/A12/A13 tags in the beacon header (gt_beacon.bas:8-9) are design claims, not audited fixes. This audit re-checks each of them independently below.

## 2. Findings

| id | sev | verdict | title |
|---|---|---|---|
| R34-BC-01 | low | CONFIRMED (PoC) | Non-DERO asset deposits are accepted and stay stuck in the contract for good |
| R34-BC-02 | low | CONFIRMED (live state + code) | The playbook publishes pool_census and pool_scid with a height range that does not cover what was measured |
| R34-BC-03 | info | CONFIRMED (PoC) | Published figures can be overwritten in place: the range can move backwards and the value can be empty |
| R34-BC-04 | info | CONFIRMED (code) | Subscribe is a public, Sybil-inflatable list of addresses (privacy, vanity metric) |
| R34-BC-05 | info | CONFIRMED (code) | Ownership and headers are immutable (no transfer, no header update); owner key loss means a redeploy |
| R34-BC-06 | info | CONFIRMED (code) | The contract does not check from/upto against chain data, so the owner's word is the only binding |

No critical, high or medium findings.

### R34-BC-01 (low, CONFIRMED): asset deposits are held for good
- Code: every entrypoint checks only `DEROVALUE() != 0` (gt_beacon.bas:14,26,43,53). There is no ASSETVALUE check and no SEND_ASSET.
- DVM: the incoming value for **every** payload asset is credited to the SC before execution (dvm/sc.go:209-215). On chain the incoming value is built from each payload's SCID/BurnValue (blockchain/transaction_execute.go:305-307). On success the credit is committed (dvm/sc.go:281-287).
- PoC `TestR34AuditBeaconAssetStuck`: Subscribe, Unsubscribe and Publish each carried 77 units of an asset and each succeeded. The SC holds 231. An install with an asset deposit of 5 also succeeds and holds 5. Log: "CONFIRMED: 231 units of a non-DERO asset are held by the beacon with no path out".
- Impact: the loss falls only on the sender, and only on a call that already succeeds. There is no third-party loss and no effect on DERO. The header claim "nothing can be stuck" (line 8) holds for DERO only.
- Fix (contract, redeploy, NON-CONSENSUS): there is no generic ASSETVALUE-any builtin. Either (a) document the claim as "DERO only", or (b) add an owner-only `Sweep(asset String, amt Uint64)` that runs `SEND_ASSET_TO_ADDRESS(SIGNER(), amt, HEXDECODE(asset))` under the owner check. Option (a) is enough, given the low severity.

### R34-BC-02 (low, CONFIRMED): the beacon's own reproducibility contract is broken by its publisher
- The beacon promises that each figure is reproducible "from block headers and DERO.GetSC over [from, upto]" (gt_beacon.bas:4-6).
- playbooks/gt_pool_cycle.py:284-299 publishes `pool_census` (census over **all** epochs) and `pool_scid` with the `lo, hi` of the **current** epoch's proven range.
- Live: `v_pool_census` = "census epochs 19790-19798: 918 miniblocks …" but `r_pool_census` = 7919229-7919256. Epoch 19790's own range is 7916102-7916324 (`r_pool_e19790`), which lies outside. `r_pool_scid` = 7919229-7919256, which is meaningless for an SCID.
- Impact: integrity and misinformation only. A verifier who replays only [from, upto] cannot reproduce the census. No funds are involved.
- Fix (playbook, NON-CONSENSUS): publish the census with from = min proven height over every epoch and upto = max. Publish pool_scid with from = upto = the install height.

### R34-BC-03 (info, CONFIRMED): figures can be mutated in place
- gt_beacon.bas:33-37. An existing key is rewritten, and nent is not incremented.
- PoC `TestR34AuditBeaconOverwrite`: value "pool 76000" with range 900-950 is overwritten at h=1100 by "pool 999999" with range 10-20. Only h_ changes. An empty value is also accepted, because the code has no lower bound on STRLEN(v), and the entry stays counted.
- Readers can detect a rewrite only through h_ or chain history. Suggest an append-only variant: refuse when EXISTS, and use versioned keys `k#n`.

### R34-BC-04 (info): Subscribe list
- Subscribe stores `sub_<hex signer>` with the height (gt_beacon.bas:45-47). The signer is revealed by design, because ring 2 is required.
- Subscribing therefore links an address publicly to the game suite.
- nsub can be inflated by Sybils at the cost of one tx fee each. Nothing reads nsub for value.

### R34-BC-05 / BC-06 (info)
- Ownership and headers: no owner rotation, and nameHdr/descrHdr/iconURLHdr are fixed at Initialize (lines 16-18).
- from/upto: these are owner-asserted. Only `from <= upto <= BLOCK_HEIGHT` is checked (lines 31-32).

## 3. Checked and found safe (each one tested or cited)
| area | result | evidence |
|---|---|---|
| Initialize / owner (GT-A01) | Runs once: `EXISTS("owner")` (line 12). A re-call by the owner, by eve or by an anonymous caller is refused. | TestR34AuditBeaconAccess; TestR33VerifyBeaconAccess; TestR33Beacon |
| Anonymous owner (GT-A12) | An install with a zero signer fails at line 13. On chain the install error returns before the commit (blockchain/transaction_execute.go:357-366). | TestR34AuditBeaconAnonInstall |
| DERO deposit (GT-A13) | Every entrypoint and the install refuse DEROVALUE != 0. A revert refunds a ring-2 signer (dvm/simulator.go:180-189, transaction_execute.go:411-422). | TestR33VerifyBeaconAccess (install with 5), TestR33VerifyBeaconRandom (600 calls, conservation 0 after each) |
| Access control on Publish | `LOAD("owner") != SIGNER()` is a compare of the raw 33 bytes. An anonymous caller (zero signer) cannot match a valid owner. | TestR34AuditBeaconAccess, TestR33VerifyBeaconAccess |
| Key namespace / collisions | Publish writes only `v_`/`r_`/`h_`+k. Keys named owner, nent, nsub, C or sub_… change nothing. A 32-byte raw Hash-typed k is accepted as a String (dvm/sc.go:229-231) and is harmless. | TestR34AuditBeaconAccess |
| Uint64 under/overflow, div 0 | No division. `nsub - 1` only after EXISTS (line 54), and a double Unsubscribe is refused. `nent + 1` and `nsub + 1` cannot wrap in practice (2^64 txs). | TestR34AuditBeaconCounters |
| Double claim / re-entrancy / ordering | No value flows out (no SEND anywhere: `grep -c SEND` = 0). | code |
| Commit-reveal, RANDOM, BLID/TXID/timestamp, block-proof parsing | Not used by this contract. | code |
| Replay across epochs/rounds | No rounds and no signatures. A replayed Publish is just an idempotent overwrite by the owner. | code |
| String limits / storage gas | k is 1..32 bytes and v ≤ 512. The maximal new-key Publish costs compute 221,000 and storage 1,170 at fee 20,000. Subscribe costs 161,800 / 83. An under-fee call reverts with no state change. The live mainnet Publish was 221,000 / 283 at fee 600 (record above). | TestR34AuditBeaconGasFee, TestR33VerifyBeaconBounds |
| Gas DoS | Every entrypoint is O(1). Nothing iterates over subscribers or entries. | code |
| GOTO / line numbers | Every IF has the form `IF … THEN GOTO`. Every target exists (100 in Publish, 900 in all). The single non-900 target (Publish 80→100) skips only the counter. Each function's line numbers are unique and increasing. | code, tests run |
| SIGNER raw vs ADDRESS_RAW | Raw SIGNER is used consistently: stored at line 40, compared at 27, HEX-keyed at 45/54. | code |

## 4. Test runs (output)
```
--- PASS: TestR34AuditBeaconAssetStuck   (log: CONFIRMED: 231 units ... no path out)
--- PASS: TestR34AuditBeaconAnonInstall
--- PASS: TestR34AuditBeaconAccess
--- PASS: TestR34AuditBeaconOverwrite
--- PASS: TestR34AuditBeaconCounters
--- PASS: TestR34AuditBeaconGasFee        (max Publish: compute 221000 storage 1170; Subscribe: compute 161800 storage 83)
ok  github.com/deroproject/derohe/dvm 0.222s
Existing: TestR33Beacon, TestR33VerifyBeaconAccess, TestR33VerifyBeaconRandom, TestR33VerifyBeaconBounds: PASS (0.252s)
```

## 5. Existing coverage per area
- TestR33Beacon (dvm/r33_beacon_test.go:13): publish and overwrite, owner-only, future range, from>upto, key and value length, no deposit, subscribe once, unsubscribe, Initialize once, holds no DERO.
- TestR33VerifyBeaconAccess (dvm/r33_verify_beacon_test.go:85): re-Initialize, every Publish guard, anonymous Subscribe, install with a deposit.
- TestR33VerifyBeaconRandom (:112): 600 random calls checking the model against nent, nsub, sub_ keys and conservation.
- TestR33VerifyBeaconBounds (:143): maximal key and value under the storage cap.
- Gaps the earlier tests left, now covered by R34 tests: asset deposits, anonymous install, anonymous Publish/Unsubscribe/Initialize, control-key namespace, Hash-typed key, empty value, under-fee storage.
