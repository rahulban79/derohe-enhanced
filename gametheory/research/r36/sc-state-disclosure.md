# Smart-contract state edges: 0x3a SCIDs, transfers to unregistered accounts, own-asset accounting (defensive disclosure note, R36, CL-SC-STATE)

Status: one node-local mitigation implemented in R36 (item 1); items 2 and 3 are documented and pinned. dvm/ and
blockchain/ are consensus and unchanged (rule D-21). Source: rft B327, B10, child GT-B7 (R23, R31, R33 tests).
Class-only.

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
- Item 2: not mitigated node-locally (the destinations are known only at run time). Feasible: GetGasEstimate could
  refuse a simulated call whose transfer list holds an unregistered destination. Booked, not implemented (rft B397).
- Item 3: no measure needed today.

## Consensus fix needed (fork rule, not done here)

- Item 1: derive the SCID so it can never start with 0x3a (for example re-hash), or let the store accept the name;
  either changes state layout, so it needs a fork.
- Item 2: refuse the whole transfer set when ANY destination is unregistered (return on the first failure), before
  any debit.
- Item 3: apply the underflow check to the contract's own asset too.

## Disclosure handling

Report through the DERO maintainers' private channel with this note. This public note carries the class, the anchors,
the mitigation and the fix only.
