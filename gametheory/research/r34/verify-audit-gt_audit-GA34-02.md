<!-- R34 discovery report, scrubbed copy for the repo (W34-1 coherence, 2026-11-18): local paths, the scratch directory, IPs, addresses, full ids and the author handle are replaced by placeholders; the text is otherwise verbatim. It is a discovery-phase record: statuses in it are as found, the child rft §7/§8.4 carry the current ones. -->

# Verify GA34-02 (gt_audit slot squatting + free dispute)

Verdict: NOT REFUTED. The finding reproduces. Severity: medium (availability/griefing; no funds at risk). The proposed fix is only partly correct.

## Evidence
- Clone audit-gt_audit @ dc0dad69. `nice -n 15 go test ./dvm -run TestR34AuditGtAuditSlotSquat -count=1 -v` gave `--- PASS (0.02s)`.
- Mainnet params: harness/runtime/gt_cycle_mainnet_20261118T050346.json params.audit = {bond 600, commitw 20, maxn 8, revealw 20}.
- gt_audit.bas:124-125: slots are first come (`n >= maxn` revert). Only owner is excluded (:120), and the only per-address dedup is :126, which Sybils get around.
- Settle :175-185: one revealed answer whose hash count differs (nr != m) gives disp=1 and keeps md=2. :250-255 then sets cr=bond for EVERY j, silent ones included, and forf stays 0. :320 sb=b. Reclaim :289 pays out at once when disp=1.
- Without the junk reveal (all silent), md=1 and nw=0, so silent bonds are forfeited (:275). The one junk reveal is what makes the attack free. This matches the scenario.
- PoC modelling: the test uses the real RunSC with signer addresses (SIGNER), DERO deposits (DEROVALUE), w.at() block heights and real gas accounting. It does not model fees or mempool ordering, which is fine for the claim. Its "same block after Post" race is a claim about tx ordering. A squatter could even enter in the Post block if seen in mempool. Neither is tested, and neither changes the result.

## Severity
Header :27-28 already lists "a grief-dispute by any single entrant" as NOT prevented. What is new here is the exclusion: maxn first-come lets one party lock honest auditors out. The disp=1 detection signal also turns into noise. No funds can be stolen (sponsor and bonds are made whole; heldIs 0). Cost to the attacker: fees plus 8x600 atomic units locked for about 41 blocks. Medium is fair; low-medium is defensible because no value is lost.

## Fix assessment
- "No path-2 refund to silent entrants": correct but defeatable. The squatter just reveals junk from all maxn entries (each reveal costs only a fee; :172 accepts any answer committed by that signer), and stays at zero cost.
- "Forfeit the bond of an answer that differs from the sponsor's on a disputed round": this conflicts with R33 A04 (:10-11). Today an auditor can dispute a WRONG sponsor answer for free, and that dispute is the detection signal. Slashing dissent would punish exactly the honest auditor the contract exists for. "Unless a later check proves it right" has no on-chain mechanism, so as written the fix is incomplete.
- "bond >= bounty/maxn": no effect while path 2 refunds every revealed bond. It only adds lock-up.
- "raise maxn toward 32": the squatter fills 32 slots for fees only. The 3.1M gas figure is UNVERIFIED here (not measured in this verification).
- "Entry fee to carry": the only proposed item that actually puts a cost on squatting (maxn x fee per round) without breaking the dispute semantics.
- Other options: a sponsor-curated allowlist; per-round random admission (commit-then-select); or let the sponsor's revealed answer keep path 1 for matching entrants while only differing entrants are refunded (a dispute then no longer cancels honest winners' shares). That last one is a design change that needs its own A04 review.
- Consensus: contract-only change, NON-CONSENSUS (no DVM semantics touched).
