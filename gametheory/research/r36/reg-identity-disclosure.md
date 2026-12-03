# REG-IDENTITY: registration key bytes that decode to the identity point (defensive disclosure note, R36, CL-REG-IDENTITY)

Status: node-local mitigation implemented (non-consensus: registration pool and relay). Consensus is unchanged
(transaction/ and cryptography/ are consensus, rule D-21), so the fix needs a coordinated fork. Confirmed by reading
the code (rft B297, finding CPT35-01). This note gives the class, the impact, the mitigation and the fix. It carries no
key bytes and no transaction.

## Class

Improper verification of a cryptographic signature (CWE-347), caused by non-canonical point decoding.

- The registration-signature check (`transaction/transaction.go:272`,
  `tmppoint := new(bn256.G1).Add(new(bn256.G1).ScalarMult(crypto.G, s), ...)`) decodes the registration public key
  and verifies a Schnorr-style signature over the DECODED point. It does not require the key bytes to be the canonical
  encoding of that point, and it does not refuse the identity point.
- The bn256 decoder accepts an x coordinate at or above the field modulus P and decodes it, without an error, to the
  identity: `marshal()` drops the error of `Unmarshal` (`cryptography/bn256/changes.go:59`; pinned by
  `TestR31CompressedDecodeClassCensus`, `TestR31GfpUnmarshalModulusCheck`). It also accepts flag bytes outside {0, 1}.
- With the identity as the public key, the signature equation no longer depends on any secret key. A registration with
  such key bytes therefore passes the check without knowledge of a private key, and consensus accepts it in a block.
  The balance tree stores the RAW key bytes, so one point can have several registered keys (aliases).

## Impact

- An account whose key is the identity has no owner: no secret key controls it. The class is latent.
- Measured: the mainnet balance tree held 0 alias keys and 0 identity keys at our full scan (R22, 2,141,950 keys).
  This is a snapshot, not a guarantee for later heights.

## Mitigation in this tree (non-consensus)

`glue/txcanon` (`registration_class`, `glue/txcanon/txcanon.go:107`) classifies a non-canonical REGISTRATION as
`undecodable`, `identity` (the key bytes decode to the identity: x >= P), `alias_flag` (a flag-byte alias of another
point), `s_unreduced` or `c_unreduced` (a signature scalar >= the group order), and `Check` refuses every class with `ErrNonCanonicalRegistration` (`glue/txcanon/txcanon.go:85`) before the regpool or relay:
`tx_registration_noncanonical_rejected_total`. Block transactions are only observed (`TestR35ObserveRegistrationClasses`),
never refused, so this node accepts exactly the blocks it accepted before.

Tests: `TestR23bRegistrationCanonical`, `TestR35ObserveRegistrationClasses` (`./glue/txcanon`);
`TestR31CompressedDecodeClassCensus`, `TestR31GfpUnmarshalModulusCheck` (`./cryptography/bn256`, the decoder facts).
All pass at this commit.

Wallet side (R36, B297): `TransferPayload0` refuses a transfer whose destination is an address with non-canonical key
bytes (an x >= P key names the identity account) before any ring, balance or proof work (`ErrNonCanonicalKey`,
`walletapi/r36_wallet_decode.go`), so this tree's wallet never pays such an account, whichever node it uses.
Test: `TestR36TransferRefusesNonCanonicalDestination` (`./walletapi`), with two planted mutations caught.

Residual: a block mined elsewhere can still carry such a registration; the node-local rule keeps it out of this
node's pool, relay and templates only. Refusing that block would split the node from the chain, so it is observed
and counted, never refused (`harness/loop/disclosure_track.json`, class `mitigations`).

## Consensus fix needed (fork rule, not done here)

- Require the canonical point encoding everywhere a key is decoded (x < P, flag byte in {0, 1}, the bytes equal to the
  re-encoding of the decoded point).
- Reject a registration whose key is the identity point.
- Activate at a fork height; before it, scan the balance tree for alias and identity keys (the scan is read-only).

## Disclosure handling

Report through the DERO maintainers' private channel with this note. This public note carries the class, the anchors,
the mitigation and the fix only.
