# gt_audit v3.5 — independent re-audit (R36, D-GT-37 rule; child rft GT-B152, GT-B162, D-GT-90)

Target: `gametheory/contracts/r35/gt_audit_v35.bas` (sha256 a33b9e855d57…, the bytes listed in
`gametheory/audit/manifest.json`). It is `r34/gt_audit_v34.bas` (installed, 0 open findings after the R34 closure
rounds) with exactly three changes: the header comment, `Initialize` storing `ver` 35, and the RA1-01 start anchor in
`wproc` (`hvl(h)`, lines 375-385, and `115 IF q != 112 + hvl(h) THEN GOTO 900`, line 403), copied from `r34/gt_pool_v4.bas`
pproc 115 (`hvl` byte-identical).

Two auditors worked independently on 2026-11-27, each read-only over the repository, with different lenses. Neither
saw the other's report.

## Verdict

**0 open critical, 0 open high, 0 open medium** (both auditors).

## Auditor A — parse correctness

- Layout derived from `block/block.go` serialize and `transaction/transaction.go` (coinbase): major / minor version
  uvarints, 8-byte timestamp, height uvarint, 37-byte coinbase header, 32-byte proof, tip count and 32-byte tip, the
  miniblock count byte at 112 + varint length of the height (one tip), 48-byte miniblocks, tx count, tx hashes.
- A Go test injected by `go test -overlay` (the tree untouched) built blocks with the real `Block.Serialize()` at heights
  1, 127, 128, 16383, 16384, 2097151, 2097152, 7915141, 268435455, 268435456 and 34359738367, each with ntx 0, 1, 127,
  128 and 280: v3.5 accepts every true parse and stores the true parent; every wrong claimed ntx from 0 to 300 is
  refused on v3.5; the WorkParent walk-back across the 128 -> 127 boundary proves.
- Shifted parses are impossible by construction: q is fixed from the start and p from the end, the two ntx branches
  differ by 1 modulo 32, so at most one tx count fits; a wrong claimed height is refused by the miniblock-height check
  (consensus forces every miniblock height to the block height).
- `dvm/r35_contract_assurance_test.go` TestR35AuditV34RA101ShiftedParse: RA1-01 CONFIRMED on v3.4 Work and WorkParent,
  FIXED on v3.5.
- Jump targets of the new code exist and are non-empty; no underflow (line 70 bounds p); `hvl` gas negligible.
- Info: `hvl` returns 5 for h >= 2^35 (true length 6), about 19,600 years away; fails closed.
- Info (inherited): the credit tag at wproc 250 is the miniblock's Flags + Nonce[0], a v3.4 design choice.
- Unverified: whether a community-dev HF4 build changes the block serialization (no HF4 source offline); Major_Version
  4 still encodes as one byte in this tree.

## Auditor B — economic and state safety of the whole contract

- `go test ./dvm -run 'TestR34Audit|TestR35'` and the v3.4 audit suites pass; with line 115 removed (overlay) the RA1-01
  test fails, so the guard is load-bearing.
- The v3.4 suite pointed at v3.5 (overlay): 35 pass, 6 differ, every difference traced to the three changes (version
  35, the new function, +23,200 compute on Work: 3,738,800, install storage 14,285 of the 20,000 cap; the synthetic
  "+63-byte header" is refused by design). These checks now run on v3.5 with its own figures in
  `dvm/r36_audit_v35_suite_test.go` (GT-B162).
- Access control, owner powers after Freeze, per-round conservation, overflow / division by zero, bounded loops and
  measured gas, all 156 jump targets over 26 functions (0 missing or number-only), and every earlier fix (GA34-01..06,
  AUD1-01/07/08, AUD2-01/02/05, AUD3-02/05) re-checked present.
- Info: the tooling could not drive v3.5 (AUDIT_SRC, the version check, the credit predictor, the live-version pins):
  fixed in GT-B162 (`harness/kat/test_audit_v35_tooling_r36b.py`).

## Stated residual

**L1 (low, accepted):** both auditors found it independently. The fixed anchor assumes 1-byte header varints (Minor_Version,
coinbase SourceNetwork / DestNetwork); consensus does not bound them, so a modified integrator node can build a valid
block that v3.5 cannot credit (measured by overlay: SourceNetwork 128 / 200 refused on v3.5, credited on v3.4). It
fails closed: no shifted parse can be accepted (the extra header is at most 27 bytes; a wrong ntx needs a 32-byte
shift). It removes only that block's credits, matters only for rounds with `pw > 0` (pw is 0 live), and is the same
class as E2-02 and gt_pool v4 pproc 115. Honest software builds 1-byte fields. Stated in `gt_audit_v35.md`.
