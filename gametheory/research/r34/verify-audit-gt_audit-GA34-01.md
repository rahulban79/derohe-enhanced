<!-- R34 discovery report, scrubbed copy for the repo (W34-1 coherence, 2026-11-18): local paths, the scratch directory, IPs, addresses, full ids and the author handle are replaced by placeholders; the text is otherwise verbatim. It is a discovery-phase record: statuses in it are as found, the child rft §7/§8.4 carry the current ones. -->

# Verify GA34-01 (gt_audit sponsor free option)

Result: NOT REFUTED. Confirmed from the source and by a test run. Severity: medium (kept).

## Source trace (clone audit-gt_audit @ dc0dad69, gametheory/contracts/gt_audit.bas)
- RevealSponsor (148-150) and Reveal (168-170) use the same window (t, t+revealw]. The sponsor can therefore read q+ans (174) for every honest reveal before it decides what to do.
- (a) Withhold: if p+sa does not exist, 202 jumps to 200, so md stays 2. Every cr is set to the bond (250/255), 320 stores sb=b and 370 sets refund=1. Reclaim 287-290 then pays sb once BLOCK_HEIGHT > dl. The auditors get 0 of the bounty.
- (b) Sybil dispute: Enter only blocks SIGNER()==owner (50), so a second sponsor address can enter. A junk reveal makes nr != m (175), so disp=1 and md=2. Reclaim 289 skips the timeout and pays at once. The Sybil's bond is refunded too (250), so the dispute costs only fees.
- The header (27-28) already lists "Sponsor withholding: path (3), refunds" and "grief-dispute by any single entrant" as accepted. It only considers the auditors' loss, though. It misses that the sponsor gains: it learns whether independent auditors agree and pays nothing.

## PoC run
`nice -n 15 go test ./dvm -run 'TestR34AuditGtAuditSponsorFreeOption' -count=1 -v` gives PASS for both subtests: "withhold: 4 correct auditors earned 0 of 100000; the sponsor reclaimed 100000" and the same for sybil-dispute. The harness calls the real DVM interpreter through w.s.RunSC (r32_gametheory_test.go:104). It sets the block height (at, line 84) and SIGNER per call, and passes DEROVALUE as the deposit. Known simulator artefact: deposits are not debited from the sender (r32a_audit_test.go:7). This does not affect the result, because the test counts what the SC sends. Gas is not modelled. Every path here is O(n) with n<=32, so gas cannot block the scenario.

## Fix assessment
The proposed fix is directionally right but incomplete.
1. Sponsor reveals before the auditors: this closes the information leak in (a). Auditor commits already bind the signer address, so publishing the sponsor answer first does not let anyone copy it. If the sponsor then withholds, paying the bounty to revealers needs a rule (for example, the revealers' majority hash, or a sponsor bond). Otherwise lazy entrants can reveal junk and collect.
2. The split does not fix (b). The Sybil still reveals junk in the auditor window, after it has seen the honest reveals. A dispute fee does not deter this while bond (10,000) < bounty (100,000). Forfeiting one bond to save the bounty is still profitable.
   - Robust variant: a dispute must not return the bounty to the sponsor. Pay the auditors whose answer matches the sponsor's anyway, and keep disp=1 as the public signal. Alternatively, send the disputed bounty to carry for the next round.
   - With that rule, the sponsor gains nothing from a dispute, and A04 (no minority slashing) still holds.
3. Classification: NON-CONSENSUS. This is a new contract version with a new SCID. No DVM change is needed.
