<!-- R34 discovery report, scrubbed copy for the repo (W34-1 coherence, 2026-11-18): local paths, the scratch directory, IPs, addresses, full ids and the author handle are replaced by placeholders; the text is otherwise verbatim. It is a discovery-phase record: statuses in it are as found, the child rft §7/§8.4 carry the current ones. -->

# Verify SV-01 (gt_service front-run attribution) - adversarial check

Verdict: NOT REFUTED (mechanism reproduced). Severity: medium kept, with limits (no fund loss; misattribution only).

## Evidence
- Contract (clone 894d24b2): gametheory/contracts/gt_service.bas:112 `IF EXISTS("d"+doc)==1 THEN GOTO 900` (first writer wins), :113-114 store height and `by<doc> = SIGNER()`; :119-128 the copier's call earns rebate weight like any fee payer.
- Ordering is attacker-controllable on real derod: mempool sorted by fee per byte, descending (blockchain/mempool/mempool.go:387), consumed in that order by the block template (blockchain/miner_block.go:229-281). SC_CALL args are plaintext in the tx, so a higher-fee copy of a pending Notarize(doc) is selected first. A miner can also reorder freely.
- PoC run: `nice -n 15 go test ./dvm -run TestR34AuditSvcFrontRunAttribution -count=1 -v` -> PASS ("by<doc> names the copier; the victim's Notarize reverted"). The PoC uses the real DVM through gtWorld/svRun, with real SIGNER and DEROVALUE. It does NOT model the mempool. It only runs copier-then-victim in order. The ordering argument above comes from the code, not from the test.
- History: R33 GT-16 (gametheory/audit/r33_contract_audit.md:229-234) already listed the front-run and named commit-reveal as the cure. A16 implemented only the "store SIGNER" half. mechanisms.json:59 now says "the record shows who notarized", and SV-01 makes that claim false.

## Severity limits
- The victim loses only the tx fee; the deposit is refunded on revert. No contract funds move.
- `doc` is a digest. The copier cannot produce the preimage, so the true author keeps an off-chain proof. What is lost is the on-chain attribution, which is the property A16 added.
- Medium is defensible because attribution is the service's advertised output. It could be argued down to low, since nothing is stolen.

## Proposed fix: correct direction, incomplete as written
SHA256 and ADDRESS_STRING exist (dvm/dvm_functions.go:78,85; gt_attest.bas:200 uses the same pattern), so binding the commit to the signer stops anyone from replaying it. Before redeploying, the fix also needs:
1. Remove the plain Notarize path, or the copier just front-runs the Reveal with Notarize(doc).
2. An explicit override rule. Reveal sets or overwrites by<doc> only if the committer's height is strictly earlier than the recorded one. Commits are hiding, so "earliest" is only known at reveal. by<doc> can therefore change after first being written, and consumers need a finality window (or a reveal deadline per commit).
3. Reveal must require commit height < BLOCK_HEIGHT(). The client must wait until the Commit is mined before broadcasting the Reveal.
4. Bound salt length. Key commits by h+signer, or reject an existing h.
5. Charge the fee and credit rebate weight at Commit. Decide whether an unrevealed commit forfeits the fee.
Classification: NON-CONSENSUS (contract-only redeploy; no DVM or blockchain change).
