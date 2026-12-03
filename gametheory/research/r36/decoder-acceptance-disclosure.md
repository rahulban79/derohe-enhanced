# Consensus decoders accept non-canonical and truncated encodings (defensive disclosure note, R36, CL-DECODE-CANON)

Status: node-local mitigation implemented (non-consensus: mempool and relay refuse; block transactions are counted,
never refused). The decoders are consensus code (cryptography/, transaction/, rule D-21) and are pinned, not changed:
a stricter check in any of them changes which already-mined transactions are valid, so it needs a coordinated fork.
Source: rft B297, B309, B313 and R35-P25 (R31 and R35 crypto dimensions). Class-only: no crafted bytes.

## Class

Improper input validation in the transaction and proof decoders (CWE-20). Four facts, each pinned by a test:

1. **Points.** `G1.DecodeCompressed` accepts a flag byte outside {0, 1} (an alias of a valid point) and an x
   coordinate at or above the field modulus P, which decodes WITHOUT an error to the identity because `marshal()`
   drops the error of `Unmarshal` (`cryptography/bn256/changes.go:59`). The identity's own encoding does not decode,
   so a transaction that carries such a point re-serializes to bytes no node can decode.
   Tests: `TestR31CompressedDecodeClassCensus`, `TestR31GfpUnmarshalModulusCheck` (`./cryptography/bn256`).
   The registration consequence has its own note: `gametheory/research/r36/reg-identity-disclosure.md`.
2. **Scalars.** `Proof` / `InnerProduct.Deserialize` read each 32-byte scalar with `big.Int.SetBytes` and never
   reject a value at or above the group order (`cryptography/crypto/proof_innerproduct.go:54`); `Serialize` writes it
   back unchanged. Honest provers reduce every scalar.
3. **Short reads.** The proof decoders return the reader's error after a short read, which is nil when fewer bytes
   remain (`cryptography/crypto/proof_innerproduct.go:59-62`; `Statement.Deserialize`,
   `cryptography/crypto/protocol_structures.go:94`). A body cut inside its proof decodes without an error, and
   re-serializing the incomplete proof panics.
   Test: `TestTruncatedTailDecodesThenSerializePanics` (`./glue/txcanon`).
4. **Unknown type.** `Transaction.Deserialize` panics on an unknown transaction type instead of returning an error
   (`transaction/transaction.go:321`, `panic("unknown transaction type")`).
   Test: `TestR31DeserializeUnknownTypePanics` (`./transaction`).

## Impact

Facts 1-3 let one transaction have several byte encodings, or none that round-trips. That breaks any tool that keys
transactions by their bytes and lets a malformed body reach code that panics on re-serialization. Fact 4 turns a
malformed input into a panic in every caller that does not recover. None of them creates value. The range-proof
soundness class is separate and was disclosed by the Foundation (2026-10-20).

## Mitigation in this tree (non-consensus)

All in `glue/txcanon.Admit` / `Check` (`glue/txcanon/txcanon.go:316`), the wrapper of every mempool entry
(`TestR23EveryMempoolEntryRunsTxcanon`):

- A transaction whose canonical re-encoding does not decode back to the same txid and bytes is refused
  (`ErrNotRoundTrip`, `glue/txcanon/txcanon.go:48`, `tx_noncanonical_roundtrip_rejected_total`). A flag-byte alias
  that re-encodes to an equivalent transaction is accepted and counted (`TestFlagAliasAcceptedNonCanonical`);
  an x >= P point is refused (`TestNonCanonicalXRejected`). A body that cannot be re-serialized is refused
  (`TestUnserializableRefused`).
- A proof scalar >= the group order is refused (`TestR25NonReducedProofScalarRefused`).
- Block transactions are only observed (`txcanon.Observe`, a counter), never refused, so this node accepts exactly the
  blocks it accepted before.
- Unknown types: the RPC path reads the type from the header before `Deserialize` and refuses it
  (`glue/txprecheck/window.go:89`); p2p and RPC wrap `Deserialize` in a recover; the emission auditor's `DecodeTx`
  recovers and refuses a body that does not re-serialize to its own length.
- Wallet side (R36, B309 / B297): the wallet decodes the transactions a daemon or a user hands it through a recover
  (`walletapi/r36_wallet_decode.go`, `decode_tx`), so an unknown type is skipped in the history sync instead of ending
  it, and the payment-proof check answers an error instead of panicking (`TestR36WalletDecodeUnknownType`); a
  transfer to an address with non-canonical key bytes is refused before it is built
  (`TestR36TransferRefusesNonCanonicalDestination`). Planted mutations caught 4/4.
- Not possible node-locally: refusing a block that carries such a transaction (a chain split), and the transactions
  already mined (below).

All the tests named in this note pass at this commit.

## Consensus fix needed (fork rule, not done here)

- One rule for every decoder: an encoding is valid only if it is canonical. Points: x < P, flag byte in {0, 1}, the
  bytes equal the re-encoding. Scalars: < the group order. Proof and statement bodies: exactly the bytes their
  structure needs, with a short read as an error. Types: an error, never a panic.
- Activate at a fork height, after a census of the whole mined history shows which mined transactions the rule
  would invalidate. That census exists for heights 0..7,876,000 (R30, rft B248; counts and a list hash only): 0
  non-canonical points of 138,367,234 and 49 accepted transactions with a proof scalar at or above the group order
  among 46,856,956 scalars, in 18 batches across heights 7,156,400..7,251,599, all below the HF3 window (txid list
  sha256 prefix `ef7ec548`; the list itself is kept off-repo). The rule would invalidate those 49 unless it activates
  above them, which any future fork height does.

## Disclosure handling

Report through the DERO maintainers' private channel with this note. This public note carries the class, the anchors,
the mitigation and the fix only.
