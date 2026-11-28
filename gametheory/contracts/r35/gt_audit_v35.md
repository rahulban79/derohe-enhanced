# gt_audit v3.5 — CANDIDATE (R35 GT-B152), not installed

`gt_audit_v35.bas` is `r34/gt_audit_v34.bas` (the installed v3.4, mainnet r34e-mainnet-v4) with exactly three changes
(`diff r34/gt_audit_v34.bas r35/gt_audit_v35.bas`):

1. the header comment names this file;
2. `Initialize` stores `ver` 35;
3. `wproc` gains the RA1-01 start anchor of gt_pool v4 pproc 115, `115 IF q != 112 + hvl(h) THEN GOTO 900`, with the
   `hvl(h)` function copied from `r34/gt_pool_v4.bas` (the varint length of h: the header is 2 version bytes, 8
   timestamp bytes, the height varint, the 37-byte coinbase header, the 32-byte proof, the tip count and the tip, so
   the miniblock count byte sits at offset 112 + varint length of h). With q fixed from the start and p fixed from the
   end, exactly one claimed tx count fits the block length, so no shifted parse passes (gt_pool.md, RA1-01).

Why: v3.4 wproc has no start anchor. `dvm/r35_contract_assurance_test.go TestR35AuditV34RA101ShiftedParse` CONFIRMS
RA1-01 on v3.4 `Work` and `WorkParent` (a whole-block miner's 1-tx block accepted with claimed ntx 0, a fake tip
stored, the true parse and the walk-back refused, 10 credits to the attacker's tag) and shows v3.5 refuses both shifted
parses while the true parse and the walk-back to the true parent still prove. The go_mutate entry
`gm-r35-v35-start-anchor-off` removes line 115 and the test must fail.

Status: a candidate source only. Credits matter only to a round posted with `pw > 0` (GT-B83); the installed v3.4 has
`pw = 0`. Installing v3.5 is a new generation: the user's decision, after the D-GT-37 re-audit and a sim pre-flight.
Every other design note is `r34/gt_audit_v34.md`.

## v3.5 figures (R36 GT-B162, measured)

Measured by the R36 re-audit and re-measured by `dvm/r36_audit_v35_suite_test.go TestR36AuditV35GasFigures` (the
test fails when a figure moves or this file stops stating it):

- `Work` with 9 distinct tags (the TestR34V34GasBudget block): compute 3,738,800 of the 10,000,000 limit;
- install storage gas 14,285 of the per-transaction cap 20,000 (the D-GT-44 target for gt_audit is 15,000).

`TestR36AuditV35OnlyAnchorDiffers` shows every other function is byte-identical to v3.4, so the v3.4 suite describes
v3.5 outside `wproc`; `dvm/r36_audit_v35_suite_test.go` runs the `wproc`-dependent v3.4 checks (PoW gate, Work guards,
SetWork bound and window, credits by tag, miniblock version, random rounds) on v3.5 with identical results.

## Accepted limits

- **L1 (low, accepted; R36 re-audit):** the start anchor fixes the miniblock-count offset at 112 + the varint length of
  h, i.e. it assumes every other variable-width header field is a 1-byte varint. A modified integrator node whose
  block header uses non-1-byte varints for `Minor_Version` or the coinbase `SourceNetwork` / `DestNetwork` (or any
  other header growth, such as the AUD1-05 +63-byte synthetic header) makes that block uncreditable on v3.5: `Work` /
  `WorkParent` refuse it (it fails closed: no credit is minted, nothing is mis-credited) and the walk-back cannot pass
  it. It matters only to a round posted with `pw > 0`, and only for the miniblocks of that one block. Same class as
  E2-02 (a block above maxtx cuts the chain) and gt_pool v4 pproc 115 (the same anchor). Honest software builds
  1-byte fields; `TestR36AuditV35HeaderAnchor` shows the refusal on v3.5 and the credit on v3.4.
- The tooling mirrors the anchor: `playbooks/gtlib.py audit_v34_credits(..., ver=35)` refuses such a block before the
  `Work` call is sent (KAT `harness/kat/test_audit_v35_tooling_r36b.py`).
