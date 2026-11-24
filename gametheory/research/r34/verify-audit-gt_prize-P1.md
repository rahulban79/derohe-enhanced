<!-- R34 discovery report, scrubbed copy for the repo (W34-1 coherence, 2026-11-18): local paths, the scratch directory, IPs, addresses, full ids and the author handle are replaced by placeholders; the text is otherwise verbatim. It is a discovery-phase record: statuses in it are as found, the child rft §7/§8.4 carry the current ones. -->

# Verify audit-gt_prize P1 (withhold-to-reroll once prize > rbond)

Verdict: NOT REFUTED (CONFIRMED). Severity: medium (kept).

## Evidence
- Contract (clone c72cae0d) gametheory/contracts/gt_prize.bas: Fund :121-126 permissionless and unbounded, takes any DEROVALUE>0;
  empty round (tw==0, :199) jumps to :400 with prize unchanged, carried by :440. Draw pays the whole prize (:311-312).
  A non-revealer loses only rbond (:193-197, Withdraw :235-236 refunds principal anyway). Seed = sum of revealed nums (:174), pick = seed % tw (:200),
  so the last revealer can compute both outcomes from public Reveal args before deciding.
- Ran `nice -n 15 go test ./dvm -run TestR34AuditPrizeWithholdAboveBond -count=1 -v`: PASS. MC gains 0.0 (P=7000,10000), 2505.8 (20000), 10023.4 (50000);
  on-sim run: in 24000, out 62000, net +38000, win1=1, paid1=50000.
- PoC drives the real contract in dvm/simulator via gtWorld: SIGNER per call, DEROVALUE deposits, block heights via w.at (reveal at rs+11, draw at rs+21 match commitw=revealw=10 test params). Gas not modelled but irrelevant (3 entries). Simulator does not debit senders (noted in test header); net is computed from in/out explicitly, so correct.
- Root cause beyond the contract: harness/gametheory/econsim.py:152-160 m3_withholding says withholding is profitable only if prize > rbond*(n-1); wrong — one withhold costs one rbond regardless of n and can flip a win worth the whole prize. econsim.py:363-366 asserts a 17000 prize with rbond 10000, n=3 is "revealer_safe" — per this PoC it is not. sizing.py check (f) `rb*max(n-1,1) >= S` inherits the same error (plans currently pass only because plan_n_wallet sets rbond=max(1000,S)).
- Deployed mainnet params (harness/runtime/gt_cycle_mainnet_20261118T050346.json params.prize): rbond 10000, frozen; I could not confirm current on-chain prize size (UNVERIFIED), so exploitability on mainnet today depends on Fund/carry history.

## Fix judgement
- Draw pay = min(prize, rbond) with carry of the remainder is correct for P1 (switch gain <= cost). The n*fee term belongs to P2. Alternative Fund cap (prize+DEROVALUE <= rbond) also works since carry never exceeds the cap. Both require a new contract (redeploy), NON-CONSENSUS.
- Incomplete as stated: also fix econsim.m3_withholding bound (rbond, not rbond*(n-1)) and its 17000 check, and sizing (f) to S <= rbond.
