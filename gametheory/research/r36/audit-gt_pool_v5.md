# gt_pool v5: independent audit (R36, D-GT-37 review of the v4 -> v5 diff)

Object: `gametheory/contracts/r36/gt_pool_v5.bas`, 18,749 bytes, sha256 prefix **a3cadd4f78e7**. It is byte-identical
(`cmp`) to `gametheory/contracts/r35/gt_pool_v5.bas`, the file the DVM tests load. Spec: `gametheory/gt_pool_v5.md`
§2 (four changes). Predecessor: `gametheory/contracts/r34/gt_pool_v4.bas` (installed); invariants I1..I16 and limits
L1..L16 in `gametheory/contracts/gt_pool.md`.

Method: diff v4 -> v5 (the diff touches only Initialize, credit, pproc 290-312, Claim 155-160 and the new Sunset),
then a whole-contract re-read of every entrypoint against the roles member, non-member, owner, installer, operator
with several identities and anonymous (ring > 2) caller. Every DVM semantic was checked in the interpreter source,
not assumed. Reviewer: separate from the author; read-only; no contract test was written (one-file mandate). The
existing tests pass: `go test -run TestR35PoolV5 -count=1 -v ./dvm/` gives 6 PASS, 1 SKIP (ZRecord).

Line references: `Fn label` is the BASIC line label, `Lnnn` (three digits or fewer, next to a code line) the line in the file (cat -n); "stated limit Ln" names a gt_pool.md limit.

DVM facts used (source lines):

| fact | source |
|---|---|
| Uint64 `+ - *` wrap modulo 2^64; `/` and `%` truncate; division by 0 is a Go panic, recovered as an error | dvm/dvm.go:1190-1199, recover at dvm/dvm.go:376 |
| LOAD of a missing key returns an Invalid variable and panics ("Unhandled data_type") | dvm/dvm_functions.go:120-133 |
| a non-zero RETURN discards every STORE and SEND of the call ("Discarded knowingly") | dvm/sc.go:281-290 |
| on any error the deposit goes back to an identified (ring 2) signer; an anonymous signer's deposit is destroyed, fee kept | blockchain/transaction_execute.go:285-290, 413-421; dvm/simulator.go:251-285; blockchain/sc_revert_log.go:48 |
| SEND_DERO_TO_ADDRESS panics on an undecodable address, queues the transfer; the sum is checked against the SC balance | dvm/dvm_functions.go:376-395; dvm/simulator.go:203-232 |
| IS_ADDRESS_VALID = point decode of the 33 bytes (the anonymous all-zero signer fails) | dvm/dvm_functions.go:323-339 |
| only names starting with an upper-case letter are callable entrypoints (pget, credit, pproc, snap, spread ... are internal) | dvm/dvm.go:383-399 |
| storage gas: every LOAD/EXISTS >= 1, every STORE = value bytes; cap 20,000 per call; compute 10,000,000 | dvm/dvm_store.go:88-136, dvm/dvm.go:477-483, config/config.go:46, dvm/sc.go:241-251 |
| a missing Uint64 entrypoint argument fails the call before execution | dvm/sc.go:221-238 |

## Findings

| id | sev | lines | issue | impact (class level) | recommended fix |
|---|---|---|---|---|---|
| R36-P5-01 | low | Claim 150 (L465); credit 50-110 (L237-249); spread 90 (L94) | The 10,000 weight base raises the largest per-tag weight W of an epoch by 100x: wt <= 10,000 + 10,000 x 100 / 100 = 20,000 per credited miniblock, at most mcount 10 x 400 heights = 4,000 credits per epoch (3,600 at MINIBLOCK_HIGHDIFF 9 normal miniblocks), so W, TW <= 8 x 10^7. `P * W` then wraps (dvm.go:1194) once P > 2^64 / 8 x 10^7 = 2.31 x 10^11 atomic (2.56 x 10^11 at 3,600 credits). The pot guard admits P up to 10^13 (L94). In v4 the same bound was 2.3 x 10^13, above the pot cap, so v4 was exact for every admitted pot. | Conservation-safe: the wrapped product is smaller than the true one and amt is still capped by mx = P x cp / 100 (no wrap: <= 10^15), so a claimant can only be UNDERPAID and the rest rolls over. Needs a single pot of about 2.3 million DERO with one dominant tag, so it is out of reach at today's funding, but it breaks the "exact below POT_CAP" property the pot guard exists for. | Exact floor without the wide product (P = q TW + r, so floor(PW/TW) = qW + floor(rW/TW); r W < TW W <= 6.4 x 10^15): `150 LET amt = P / TW * W + P % TW * W / TW`. Go precedence (* / % left-assoc) parses it as (P/TW)*W + ((P%TW)*W)/TW. Re-run the install-cap test after the change (+29 source bytes). |
| R36-P5-02 | low (spec + test, not the contract) | spec §2 last paragraph; dvm/r35_pool_v5_test.go:139-154; Lock 86 (L173), MakeWhole 90 (L571) | The stated identity `inF + inS + inM = burned + sum P + outP + outC + outM + outZ + stk` is false whenever a stake or an escrow is outstanding: Lock adds stk with no inflow term, and MakeWhole adds inM with no outflow term until ClaimMW. `v5Run.conserve` checks exactly this identity and `balance == burned + pots + stk` (no escrow), and it is called only in tests with stk = 0 and no MakeWhole (test lines 213, 260, 307, 337; the only Lock, test line 364, is never followed by conserve). So the tests never exercised the identity on a state with a stake or an escrow. The contract itself keeps the v4 split identities plus outZ (verified below). | A pool_audit or tooling port that copies the §2 identity reports a false violation on the first live Lock or MakeWhole, or (worse) is "fixed" by a compensating term that hides a real one. | Restate, and use in `conserve` and pool_audit: I1' balance = burned + sum P + stk + (inM - outM); I2' inF + inS = burned + sum P + outP + outC + outZ; I13 inM - outM = sum (mw - mp). Call conserve after the Lock in TestR35PoolV5FineWeights and after a MakeWhole. |
| R36-P5-03 | low (economic, griefing) | credit 130-155 (L251-254); Claim 155-158 (L466-468) | nc<e> counts distinct credited TAGS, not work. Any registered tag credited by one miniblock in e raises nc. Each extra tag costs the entry fee (1,000) and one miniblock carrying it (the tag is chosen by whoever mines, stated limit L10), no extra hash beyond that one miniblock. Raising nc from 1 to 4 lowers every member's cap from 100 % to 30 %. nc can only grow (no path decrements it) and is final when read (see verified V3). | A sole or dual credited member can be pushed back to the v4 outcome (30 % of P0, the rest to Rollover). The griefer gains nothing directly; the excess moves to later pots. The operator's own wallets have the same effect on an outsider: an operator wallet credited in the outsider's epoch lowers the outsider's cap (relevant to the R4 operator-neutral gate). Conversely an operator with >= 30 % weight in an nc >= 4 epoch gains by splitting (the inherited PV4-12). Never worse for a member than v4. | No contract change recommended (any work-weighted count re-opens the whale case the cap exists for). State as stated limit L22, and let the R4 gate / payout_gate count the operator's credited tags in an outsider's epoch as lowering the outsider's cap. |
| R36-P5-04 | low (install) | Initialize 17 (L5); pproc 296-311 (L357-372) | PF may be installed up to 20,000. stated limit L18's bound of 2,200 per crediting proof assumes PF = 1,700. A registered prover banks up to wmax = 8 steps on any provable uncredited heights (each costs one proof fee, about 1,425-1,784) and cashes 8 PF at its next crediting proof. At PF = 20,000 the margin is up to 8 x (20,000 - 1,425) = 148,600 per crediting proof. Steps are per prover and cross epochs, so steps earned anywhere are paid from the pot of the crediting block's epoch. pfee, wmax and pcap have no setter, so an install value is permanent. | Bounded by pcap = 50 % of each epoch's inflow (L366-368) and by the pot (L370-371); conservation holds. But up to half of a sponsor's net inflow can go to provers rather than to credited members, for little real work. | Bound PF near the design point, e.g. `17 IF PF < 500 || PF > 2000 THEN GOTO 900` (2,000 = the v4 fixed pfee; it keeps the farm margin <= 8 x 575 = 4,600), and restate stated limit L18 as wmax x (PF - step fee). |
| R36-P5-05 | info | credit 192-194 (L260-261); Initialize 115 (L18); Sunset 50 (L503) | lastc is the credited BLOCK's epoch, not the epoch of the credit tx. A credit of e can land up to (e+1)L + grace - 1, so Sunset can open 31 L - grace + 1 = 12,301 blocks after the last credit tx, not the 12,800 the spec states. L18 initialises lastc with the literal 400 instead of LOAD("epochlen"); equal today (L12 stores 400, no setter). | Dormancy about 500 blocks shorter than stated; no loss path. | None in code (optionally `115 STORE("lastc", BLOCK_HEIGHT() / LOAD("epochlen"))`); restate stated limit L19 as ">= 31 epochs - grace after the last credit". |
| R36-P5-06 | info | Sunset 40-70 (L502-505); Rollover 40-60 (L485-487) | Sunset(e) and Rollover(e) open at the same height (e+5)L + grace and both need P<e> > 0, so the first ordered wins and the other is refused. Anyone may Rollover a dormant pot forward (targets >= e+6), which delays its Sunset by >= 6 epochs per round at the caller's fee. Sunset reaches every unclaimed remainder, including third-party Fund and Register inflow and the cap leftovers of credited epochs. | Liveness of the owner exit only; no DERO can be taken by anyone but the owner, and never from a pot whose claim window is open, from stakes or from escrow. | None; add the front-running and the third-party-inflow scope to stated limit L19. |
| R36-P5-07 | info | pproc 304-312 (L365-373) | The steps reset (L365) before the pcap/pot checks, so a crediting proof whose refund is cut to 0 (L367, L373) forfeits all banked steps; a partial cut also discards the remainder. | Favours the pot; the prover loses. | None in code; `gtlib.prover_refund` must model the reset-on-credit, not only the cut (stated limit L20). |
| R36-P5-08 | info / unconfirmed | pproc 295-311, credit 155, 192-194 | Worst-case ProveBlock storage gas was 19,673 of 20,000 on v4 (PV4-09 after AP1). v5 adds per proof about 5 EXISTS/LOAD + 1 STORE (ws) and about 10 more LOADs on the pay path, and per credited miniblock 1 LOAD (lastc) plus, once per new (e, tag), an nc EXISTS/LOAD/STORE. My estimate is +60 to +120, still below 20,000, but it was NOT measured. The install fits the cap (TestR35PoolV5InstallAndBounds installs under MAX_STORAGE_GAS_ATOMIC_UNITS), margin not recorded. | If exceeded, the worst-shape hex ProveBlock becomes unprovable (chunk/staged paths remain, stated limit L2); no loss. | Re-run the v4 gas census shapes (dvm/r34_gas_census_v3_test.go pattern) on v5 and record the install storage gas before any install. |
| R36-P5-09 | info | Sunset 110 (L509) | v4 invariant I14 ("no owner path to DERO") no longer holds by design; L16 ("a pot has no exit without credited work") likewise. gt_pool.md still states both. | Documentation drift; tooling checks built on I14 would flag Sunset. | Replace for v5: I14' "the only owner path to DERO is Sunset(e): P<e> only, claim window of e closed, lastc + dorm <= current epoch"; L16' "a pot without credited work leaves by Rollover or, after dormancy, Sunset". |

No finding of medium or above. No critical/high.

## Verified properties (hold)

- V1 Conservation per entrypoint (I1', I2', I13 of R36-P5-02). Register L127-129 and Fund L138-139: inF/inS += v,
  burned += v x 20 / 100, sum P += the rest; spread L87-95 distributes exactly part x M + net % M = net. Lock L173:
  stk += v. Unlock L190-192: stk -= s, sends s. pproc L374-377: sum P -= pay, outP += pay, pay <= pget(e) (L370) and
  <= lim - Fp (L306-308, no underflow: L367 ensures Fp < lim). Claim L473-476: sum P -= amt, outC += amt. Rollover
  L491-493: P<e> -> 0 and the same amount spread (sum P unchanged). Sunset L506-509: sum P -= left, outZ += left.
  MakeWhole L570-571 / ClaimMW L587-589: inM - outM == sum (mw - mp). A spread that would exceed 10^13 returns 1
  (L94) and the whole call is discarded (dvm/sc.go:281-290), so no partial spread persists.
- V2 Claims never exceed the pot: amt <= floor(P0 W / TW) and sum_k floor(P0 W_k / TW) <= P0 = P at the snapshot
  (L460-462). P<e> cannot change between the snapshot and the window end: prover fees and credits need
  height < (e+1)L + grace (L330, L432), Claim needs >= (L452); Fund needs e >= current epoch (L136); Register
  spreads from the current epoch; Rollover targets are >= e'+6 or cur+1, whose claim windows are not open; Rollover
  and Sunset of e need >= (e+5)L + grace = Claim's close (L453, L485, L502). So L473 never underflows.
- V3 nc<e> is final when read: incremented only when W<e>_<tag> is first created (L251-254), credits for e only
  before (e+1)L + grace (pproc L330, Late L432), Claim only from then (L452). Claim reads nc only after W<e>_<t>
  exists (L458), so LOAD("nc") never misses and 100 / nc never divides by 0. cp = max(cap, 100 / nc): nc 1 -> 100,
  2 -> 50, 3 -> 33, >= 4 -> 30 (L466-469). The cap only lowers amt (L470-475).
- V4 TW >= 10,000 whenever W exists (L255, L259), so Claim's division is safe. 10,000 x s <= 10^17 (stake <= 10^13,
  Lock L161; credit L246); s x tierf <= 10^6 (L249). No other product than R36-P5-01 can wrap.
- V5 Walk steps: ws_<tag> is written only for a registered, ring-2 prover whose tag_ equals SIGNER (L353-355), one
  key per registered tag (bounded by registrations at 1,000 each). It saturates at wmax (L360-361), is stored only on
  a successful pproc (any revert discards it), reset on every crediting proof (L365). pay = ws x pfee <= 8 x 20,000.
  Each step needs a distinct unproven anchored or tip-chained height (pr<h>, L331; ProveBlock L386, ProveParent L395)
  and one tx fee. A crediting proof needs a miniblock carrying a registered tag with rh <= h + grace (credit L234-235).
- V6 Sunset: owner only (L501; the owner is a valid ring-2 key, Initialize 20/30, L6/L8; an anonymous caller's all-zero
  SIGNER never equals it), no deposit (L500), claim window of e closed (L502), dormancy (L503), non-zero pot (L505).
  A second Sunset or a Rollover after it sees P = 0 and is refused (L487, L505). A later Claim is refused by the
  window (L453). P<e> is never refilled after its Sunset (no spread can target an epoch <= cur - 5, see V2). A credit
  resets lastc (L260-261), and the test proves Sunset is refused again. Sunset touches no stake (s_, stk) and no
  escrow (mw/mp).
- V7 Initialize: second call refused (L3; callable later as an entrypoint, dvm.go:383-399, guarded); S in
  [25,000, 10^13] (L4); PF in [500, 20,000] (L5; tested 0, 499, 20,001 refused); a missing S or PF fails the install
  (dvm/sc.go:221-238); install signer must be ring 2 (L6); no deposit (L7). No setter exists for fee, beta, cap,
  pcap, pfee, wmax, dorm, K, M, maxtx; SetMcount is dead above height 10^6 (L43).
- V8 Deposits on revert: every RETURN 1 discards state (dvm/sc.go:281-290), and the deposit goes back to an
  identified signer (transaction_execute.go:413-421). Every entrypoint that returns 0 either refuses DEROVALUE != 0
  or books it (Register inF, Fund inS, Lock stk, MakeWhole inM), so no DERO is accepted without an accounting entry.
  Non-DERO assets are not checked (SweepAsset path, stated limit L5 inherited).
- V9 Anonymous (ring > 2) callers: SIGNER is 33 zero bytes; IS_ADDRESS_VALID is 0 (dvm_functions.go:323-339), so
  Register (L116), Stage/DropStage (L516, L527) refuse; every tag-keyed entrypoint fails the tag_ == SIGNER check;
  pproc skips the step/fee block (L353), so an anonymous proof credits members but never accrues steps or pay.
  Anonymous Fund/MakeWhole that revert lose the deposit (stated limit L12 inherited).
- V10 Every SEND_DERO_TO_ADDRESS pays SIGNER() (Unlock L192, pproc L377, Claim L476, Sunset L509, ClaimMW L589),
  and the sum is checked against the SC balance (dvm/simulator.go:220-226).
- V11 Storage growth per call: the new keys are nc<e> and Fz<e> (one per epoch), ws_<tag> (one per registered tag),
  lastc and outZ (single). No new unbounded key family. Inherited families (b<h>, pr/tip/t<h>, u<h>, x<h>_<tag>_<i>,
  W/w/c/mw/mp) are paid for by their caller's storage gas.
- V12 The diff is exactly the four §2 changes plus `ver` 5 and the `outZ` init (diff output re-read line by line);
  every other function is byte-identical to v4, so the v4 audits (pool-v4-reaudit.md and later rounds) still cover
  the proof parsing, Late, Rollover, Fund, Lock/Unlock and the escrow.

## Residual stated limits

- Inherited unchanged: L1-L15 (gt_pool.md). L12 (anonymous revert loses the deposit) applies to Register, Fund,
  Lock and MakeWhole; Sunset takes no deposit.
- Replaced for v5: I14 -> I14' and L16 -> L16' (R36-P5-09).
- v5 spec limits stand as written: L17 (unequal pair leaves excess), L20 (partial refund), L21 (tooling base), with
  these amendments: L18 bound = wmax x (PF - step fee), PF install-dependent up to 20,000 (R36-P5-04); L19 adds the
  31 L - grace effective dormancy, Rollover front-running and third-party inflow in scope (R36-P5-05, -06).
- New L22 (R36-P5-03): nc counts tags, so cheap credited tags (including the operator's own) lower other members'
  cap toward 30 %; never below the v4 outcome.
- Until R36-P5-01 is applied: Claim is exact only for pots below 2.31 x 10^11 atomic; above that a dominant claimant
  can be underpaid (never overpaid).
- Unconfirmed until measured: the v5 worst-case ProveBlock storage gas and the install storage margin (R36-P5-08).

## Resolution (R36 lane L8, after this audit)

The author applied the two code fixes the audit recommends and left the rest as stated limits. The fixed source is
`gametheory/contracts/r36/gt_pool_v5.bas` (sha256 prefix **029e9fba65d3**). It differs from the audited a3cadd4f78e7
only in the header comment and these two lines:

| finding | resolution | test (fails on the pre-fix line; planted mutation caught) |
|---|---|---|
| R36-P5-01 low | FIXED: `150 LET amt = P / TW * W + P % TW * W / TW` (exact floor while (P % TW) W < 2^64) | dvm `TestR36PoolV5ClaimLineExact` (line 150 run in isolation against big.Int up to P 10^13, W = TW 8x10^7) |
| R36-P5-04 low | FIXED: `17 IF PF < 500 \|\| PF > 2000 THEN GOTO 900` | dvm `TestR36PoolV5InstallPFBound` (PF 2,001 and 20,000 revert; 500, 1,700, 2,000 install) |
| R36-P5-02 low | spec / test text: the identities I1', I2', I13 above replace spec §2's single identity; the contract is unchanged | carried to the spec owner (gt_pool_v5.md is not edited by this lane) |
| R36-P5-03 low | STATED as limit L22 (nc counts tags, not work; never worse than v4) | none (no code change) |
| R36-P5-05 info | NOT CHANGED: line 115 runs after line 60 stores epochlen 400, so `/ 400` and `/ LOAD("epochlen")` are equal; the 12,301-block dormancy is added to L19 | none (behaviour-neutral) |
| R36-P5-06, -07, -09 info | STATED (L19 additions; prover_refund models the reset; I14' / L16' replace I14 / L16 at install) | none |
| R36-P5-08 info | OPEN before a mainnet install: re-run the gas census on the fixed v5 (the sim pre-flight install records its storage gas) | the sim pre-flight record |

The r35 scenario paths rerun on the fixed source: `TestR36PoolV5SoloAndConserve`, `TestR36PoolV5TwoMembers`,
`TestR36PoolV5Sunset` (`go test -run TestR36PoolV5 ./dvm/`: 5 PASS). Open critical / high / medium: 0.
