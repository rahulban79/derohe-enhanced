<!-- R34 discovery report, scrubbed copy for the repo (W34-1 coherence, 2026-11-18): local paths, the scratch directory, IPs, addresses, full ids and the author handle are replaced by placeholders; the text is otherwise verbatim. It is a discovery-phase record: statuses in it are as found, the child rft §7/§8.4 carry the current ones. -->

# Verify R34-AT-01 (gt_attest free veto via undecided refund)

Verdict: NOT REFUTED (CONFIRMED). Severity: medium (kept). Fix as proposed: INCOMPLETE / partly unsafe.

## Evidence
- Clone audit-gt_attest @ b11a0614, gametheory/contracts/gt_attest.bas (340 lines).
- Tie path: Finalize 235-245 (`yes > no` / `no > yes` else) -> 245-290 refunds claimant b (260) and each challenger b (275), sets s=4, mints nothing.
- No juror => yes=no=0 (initialised at Challenge 120-130) -> same tie path.
- lc: Claim 230 `STORE("lc"+SIGNER(), upto)` and 100-110 `IF from <= LOAD("lc"+SIGNER()) THEN GOTO 900`; nothing resets lc on s=4 -> the range is lost for good.
- Juror weight public: CommitVote 178 `STORE(p+"w"+SIGNER(), w)`; tie restores every juror stake unslashed: jclaim 125 (`win==2` -> 250).
- Griefer uses a second address as juror (challenger itself is refused by CommitVote 105).
- PoC: `nice -n 15 go test ./dvm -run TestR34AuditAttestFreeVeto -count=1 -v` -> PASS, log
  "two honest claims (20 miniblocks, 2000 MAT forgone) vetoed; griefer net DERO 0 (bond 1000000 x2 and juror 300000 refunded)".
- The harness (dvm/r32_gametheory_test.go 38-130) runs the real DVM interpreter through Simulator.RunSC, with a real signer address,
  DEROVALUE deposits, and the block height set by w.at(). Simulator artefact: deposits are not debited; the test accounts for this with w.refund/deroIs.

## Caveats (do not refute)
- "Free" means no DERO loss. The griefer still pays tx fees and locks b (plus Y in part B) for window+commitw+revealw blocks.
- Part B needs the griefer to commit after the defenders (last-block race). Votes are hidden, so it must guess the yes/no split from cw. Honest defenders can still commit later in the same window. Part A (no juror) has no such risk.
- The tie refund is a deliberate R33 A07 design (header line 14). The defect is that an undecided result is permanent for the claimant (lc) and costs the challenger nothing.

## Fix assessment
- "Restore lc on status 4" is UNSAFE as written. lc is one high-water mark per signer. The claimant can make later claims while dispute i is pending: Claim only checks from > lc, and the dispute window is 40 blocks. In that case, rolling lc back to from_i-1 would reopen the later ranges too. Those ranges could then be claimed and minted twice.
  Correct shape: a ReClaim(i) entrypoint, or a per-claim "reopened" key. Only the original claimant may call it, only for s==4 and only once. It re-posts the bond for exactly [f_i, u_i] and leaves lc alone.
- "The challenger pays slash% of b on undecided" makes vetoing cost something. But a cheating claimant could then collect from honest challengers whenever no jurors appear. Better: send the forfeit to the treasury or the juror pot, not to the claimant, and/or require a quorum (minimum revealed weight) before a tie refund. With no quorum, either allow a re-dispute or apply the challenger forfeit.
- Classification: changing the contract source and installing it under a new SCID is NON-CONSENSUS. No DVM or chain change is involved (D-21).
