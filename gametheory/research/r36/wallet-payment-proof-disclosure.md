# Wallet payment proofs and payload randomness (defensive disclosure note, R36, CL-WALLET-PROOF)

Status: wallet-side mitigations implemented in this tree (walletapi/, non-consensus). The proof format is shared with
explorers and every wallet, so the full fixes are upstream format changes. Source: R22 and R23 crypto dimensions,
rft B32 and B110. Class-only: no forged proof is included.

## Class

1. **A payment proof does not authenticate its amount (CWE-345).** `proof.Prove` (`proof/proof.go:92-99`) accepts a
   proof when `amount*G + B` equals a commitment `C[k]` of the transaction, where both the amount and the point `B`
   come from the proof string. For any amount there is a `B` that satisfies the equation, so a proof can be restated to
   any amount. `ValidatePayloadProofAmount` bounds the amount but does not authenticate it.
   Pinned: `TestR22PaymentProofAmountNotBound` (`./proof`).
2. **A receiver payment proof discloses the V2 payload key for an unbound ephemeral key E.** The proof reveals
   `Keccak(sk*E)`; because E is not bound by the format, a crafted proof can make a receiver disclose the key of
   another V2 payload (payload privacy only, no value).
3. **Payload randomness repeated across payloads.** The wallet derived `r` and the payload keystream from the
   roothash and the ring in order only. All payloads of a transaction share the roothash, so two payloads with the same
   ring in the same order (two transfers to one destination at ring size 2 repeat with probability 1/2) shared them.

## Impact

Item 1 matters to anyone who accepts a payment proof as evidence of an amount (a merchant, an exchange, an explorer):
only the receiver can check the amount. Item 2 leaks payload contents, not funds. For item 3, two payloads
with the same r reveal their amount difference (C[i]-C'[i]) and the XOR of their plaintexts, for transactions built
before the fix.

## Mitigation in this tree (wallet-side, non-consensus)

- Item 1: `VerifyReceivedPaymentProof` (`walletapi/payment_proof_verify.go:132`) authenticates the amount for the
  receiver by checking `B == sk*D`; third parties still cannot. Tests: `TestR23ReceiverProofAcceptsHonest`,
  `TestR23ReceiverProofRefusesRestated`, `TestR23ReceiverProofBindsToStatementD` (`./walletapi`).
- Item 2: proofs that would answer for a repeated ephemeral key are withheld (R24); residual window pinned.
  Tests: `TestR24V2ReceiverProofRepeatIsWithheld`, `TestR26V2ProofGuardWindowResidualPinned` (`./walletapi`).
- Item 3: `pick_ring_order` (`walletapi/transaction_build.go:354`) never gives a payload a ring order that an
  earlier payload of the same transaction used. Tests: `TestPickRingOrderRing2NoReuse`, `TestPickRingOrderParityAndIndependence` (`./walletapi`).
  Residual: reuse across two transactions at the same roothash (the second is a nonce double-spend anyway).

All the tests named in this note pass at this commit.

## Upstream fix needed (format change, not consensus)

- Item 1: put a proof of knowledge in the payment-proof format that binds `B` to the transaction (for example a DLEQ
  between the sender's randomness and `D`), so a third party can check the amount.
- Item 2: bind E in the receiver-proof format.
- Item 3: derive `r` and the keystream from per-payload fresh randomness.

## Disclosure handling

Report through the DERO maintainers' private channel with this note. This public note carries the class, the anchors,
the mitigation and the fix only.
