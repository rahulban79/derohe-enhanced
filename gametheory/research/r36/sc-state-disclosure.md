# Smart-contract state edges: 0x3a SCIDs, transfers to unregistered accounts, own-asset accounting (defensive disclosure note, R36, CL-SC-STATE)

Status: node-local mitigations implemented in R36 for items 1, 2 and 3 (mempool and estimate side); the chain
behaviour is documented and pinned. dvm/ and blockchain/ are consensus and unchanged (rule D-21). Source: rft B327,
B10, B307, B33, B396, B397, child GT-B7 (R23, R31, R33, R36 tests). Class-only.

## Class

1. **An SC install whose SCID starts with 0x3a never commits its contract.** The SCID of an install is its txid
   (`blockchain/transaction_execute.go:281-282`, `scid := txhash`). The state store refuses a tree name that starts
   with ':' (0x3a; `vendor/github.com/deroproject/graviton/snapshot.go:161`, `check_tree_name`). The upstream
   simulator re-draws such an SCID (`dvm/simulator.go:97-99`), but a mined install keeps it: the transaction is in a
   block, the fee is paid, and no contract tree exists. About 1 in 256 install txids hit this.
   Pinned: `TestR31ValueSiteColonSCIDInstallNeverCommits` (`./blockchain`).
2. **A contract transfer to an unregistered account burns value unless that transfer is the last one.**
   `SanityCheckExternalTransfers` (`dvm/simulator.go:236-243`) is documented as checking that all destinations are
   registered, but its condition treats a not-found destination as fine and leaves the not-found result in its named
   return only when the LAST destination is the unregistered one. `ProcessExternal` then commits the SC's writes,
   including the debited SC balance, before it walks the transfers, and panics at the first unregistered destination.
   The caller recovers and keeps the transaction: transfers before the bad one are credited, the bad one and all later
   ones are lost. Value is destroyed, never created, and every node behaves the same.
   Pinned: `TestR23ExternalTransferToUnregisteredBurns` (`./dvm`).
3. **A contract's own asset skips the underflow check** (`dvm/simulator.go:223`, `asset != scid`). The write is
   dropped by `StoreSCValue`, so nothing wraps in state today; the residual needs a holder with 2^64 or more of the
   asset. Pinned: `TestR34RobustGTB7OwnAssetSanityPinned` (`./dvm`).
4. **Store codec edges (B307).** `Variable.UnmarshalBinary` panics on malformed stored bytes instead of returning an
   error (`dvm/dvm_store.go`), and `SC_META_DATA.MarshalBinary` copies DataHash past the end of its 33-byte buffer,
   so DataHash is never stored or read (`dvm/sc.go:43`). Both are reached only from bytes the node itself wrote, never
   from network input; the meta encoding feeds the SC meta tree hash. Pinned by the R31 fuzz targets (`./dvm`).

## Impact

Item 1 loses the installer's fee and leaves an SCID with no contract (no third party is harmed). Item 2 destroys
value that a contract sends; a contract author cannot see it at run time. Item 3 is latent.

## Mitigation in this tree (non-consensus)

- **Item 1, new in R36:** the mempool policy refuses an SC_INSTALL whose SCID (its txid) starts with 0x3a, before it
  is pooled, relayed or put in a template (`glue/dvmscreen.ColonSCID`, `glue/dvmscreen/dvmscreen.go:791`, called from
  `Screen` in `glue/txcanon.Admit`; metric `mempool_sc_hazard_refused_total{class="colonscid"}`). The sender's wallet
  gets the error and rebuilds the transaction, which gives a new txid. Blocks are unchanged.
  Test: `TestR36DvmscreenColonSCIDInstall` (`./glue/dvmscreen`), with two planted mutations caught
  (`gm-r36-dvmscreen-colon-byte`, `gm-r36-dvmscreen-colon-unwired`).
- **Item 2, mitigated estimate-side (R36, B397):** GetGasEstimate runs the call (or the install's Initialize) once on
  its own read-only snapshot, inside the estimate's deadline and reservation, reads the transfer list the call produced
  and refuses the estimate with a typed error (`kind` "transfer", metric `rpc_estimate_unregistered_dest_total`) when
  any destination is not registered (`cmd/derod/rpc/r36_estimate_unregistered.go`). A wallet asks the estimate before
  it pays, so it learns of the burn before the transaction exists. Test:
  `TestR36EstimateRefusesUnregisteredDest` (`./cmd/derod/rpc`), three planted mutations caught. Not possible at
  mempool entry: the destinations are run-time values, and simulating every SC call at pool entry is unbounded work
  against a state that differs at inclusion. On chain the same transaction still burns.
- Item 2, accounting (R36, B33): the emission auditor books a payout that stopped part-way as `ok_sc_partial` with the
  burned rest (`sc_burned`), matched exactly by a discrete-log solve, never as a fallback
  (`TestR36AuditBooksPartialPanicPayout`, `./glue/emission`).
- **Item 3 (R36):** the same estimate probe refuses transfers of the contract's own asset that add up past 2^64 in one
  call (`TestR36CheckExternalTransfersOwnAsset`). Not possible: a holder that accumulates 2^64 across calls (balances
  are encrypted).
- Item 4: no measure needed (node-written bytes; the chain path runs under a recover); storing DataHash changes the
  meta tree hash, so it is fork-only.

## Consensus fix needed (fork rule, not done here)

- Item 1: derive the SCID so it can never start with 0x3a (for example re-hash), or let the store accept the name;
  either changes state layout, so it needs a fork.
- Item 2: refuse the whole transfer set when ANY destination is unregistered (return on the first failure), before
  any debit.
- Item 3: apply the underflow check to the contract's own asset too.
- Item 4: return an error from the store decoder; store DataHash (a state-layout change).

## Disclosure handling

Report through the DERO maintainers' private channel with this note. This public note carries the class, the anchors,
the mitigation and the fix only.
