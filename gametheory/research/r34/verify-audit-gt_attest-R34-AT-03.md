<!-- R34 discovery report, scrubbed copy for the repo (W34-1 coherence, 2026-11-18): local paths, the scratch directory, IPs, addresses, full ids and the author handle are replaced by placeholders; the text is otherwise verbatim. It is a discovery-phase record: statuses in it are as found, the child rft §7/§8.4 carry the current ones. -->

# Verify R34-AT-03 (gt_attest: no window floor)

Verdict: NOT REFUTED (reproduced). Severity: medium -> low.

## Evidence
- gt_attest.bas SetParams lines 50/55 check only that window, commitw and revealw are > 0 and <= 10^6. There is no lower bound. Initialize line 40 sets the default window to 20, which is itself below the documented 200.
- Finalize lines 70-90: an unchallenged claim (s==0) mints k*reward when BLOCK_HEIGHT() > h + window.
- Claim line 90 caps k at (span)*maxmb. With span < maxspan 1000 and maxmb <= 100, k is at most 100,000, so the scenario's k is reachable.
- PoC TestR34AuditAttestNoWindowFloor (clone commit b11a0614) PASSES. I ran `nice -n 15 go test ./dvm -run TestR34AuditAttestNoWindowFloor -count=1 -v` and got "window 1 accepted; 100000000000 MAT minted for a 100,000 atomic bond, 2 blocks after the claim". The test models the chain correctly: it uses the owner SIGNER for SetParams and Freeze, a DEROVALUE of k*1 for Claim, block heights set with w.at, a Finalize at h+1 that is refused, and a Finalize at h+2 that succeeds.
- gametheory/mechanisms.json:31 says "deployments set window >= 200 blocks (playbooks mainnet: 200, ~1 h)". params_r32.json has attest window 200/240/240. However, playbooks/gt_cycle.py:159-160 overrides this to window 20 / commitw 10 / revealw 10 whenever --fast or --plan is used. All 5 mainnet records (gt_cycle_mainnet_20261115T102653, 20261116T011609, T050315, T090416, 20261118T050346) have params.attest.window = 20.

## Severity reasoning
- Only the owner can set the parameters (line 10). After Freeze they are public in SC storage, so a participant can read them before trusting MAT.
- The 1/1/1 window plus bond 1 scenario is owner self-abuse, not something an outside attacker can do.
- The real impact: the documented A09 mitigation is false for every mainnet run. Those runs were closed games among the operator's own wallets (D-GT-8), and MAT has no external market.
- Remaining concern: the contract is described as "anti-rug" (Freeze), yet that does not bound the windows. An owner can freeze a short window and mint MAT for itself before watchers can react.
- Conclusion: low, as a documentation/enforcement mismatch with a narrow trust impact.

## Fix review
- Adding a floor in SetParams changes only the contract's .bas code. It does not touch the DVM, so it is NON-CONSENSUS for the DVM. It only affects new deployments.
- Problem 1: a floor of 200/50/50 directly conflicts with D-GT-8, which uses short windows so a mainnet round takes about 15 minutes instead of about 1 hour. The fix must either accept longer rounds (and update D-GT-8 and the sizing/fee plan) or keep a clearly labeled pilot path.
- Problem 2: Initialize still defaults to window 20. If Freeze() is called without SetParams, the floor is bypassed. The fix needs both of these:
  - Initialize defaults set at or above the floor, or
  - Freeze() also checks the floor.
- Problem 3: mechanisms.json:31 ("playbooks mainnet: 200") is false and must be corrected.
- Problem 4: a regression test is needed for each of these cases:
  - a window of 1 reverts;
  - commitw and revealw below the floor revert;
  - Freeze with the defaults is refused (or the defaults are compliant).
