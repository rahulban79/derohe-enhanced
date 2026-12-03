# Disclosures to the DERO Foundation — index (R36)

Every class this tree books for disclosure to the DERO Foundation, with its public note. Each note is class-only: the
class, its anchors in the upstream source, the impact, the node-local mitigation in this tree, and the fix it needs.
No note carries a proof-of-concept, a crafted encoding or a block-level trigger. The machine-checked list is
`harness/loop/disclosure_track.json` (`classes`): `harness/intel/disclosure_track.py --check` re-resolves every
anchor each round, and a missing class fails (rule L9).

| class | public note | node-local mitigation in this tree | fix needed |
|---|---|---|---|
| CL-DVM-S1: a jump to an empty line never returns | [`gametheory/research/r34/dvm-s1-disclosure.md`](../r34/dvm-s1-disclosure.md) | GetGasEstimate screen + deadline (`cmd/derod/rpc/r34_estimate_guard.go`); mempool / relay / template screen (`glue/dvmscreen`) | fork (DVM stepping) |
| CL-DVM-HEX: output-amplifying builtins outside the string bound | [`dvm-hex-disclosure.md`](dvm-hex-disclosure.md) | HEX-chain screen in the mempool and GetGasEstimate (`glue/dvmscreen.HexChains`) | fork (builtin result bound) |
| CL-REG-IDENTITY: registration keys that decode to the identity; R36: before HF3 a registration for an existing key reset that account's nonce state (refused from HF3; not restated) | [`reg-identity-disclosure.md`](reg-identity-disclosure.md) | non-canonical registrations refused for the regpool and relay (`glue/txcanon`); the wallet refuses a non-canonical destination key (R36) | fork (canonical keys) |
| CL-DECODE-CANON: decoders accept non-canonical and truncated encodings; R36: TXID and block hash do not commit to proof bytes, so with the post-HF3 byte rule nodes holding different valid bodies can judge a re-inclusion differently | [`decoder-acceptance-disclosure.md`](decoder-acceptance-disclosure.md) | round-trip, scalar and unknown-type refusals at mempool entry (`glue/txcanon`, `glue/txprecheck`); the wallet decodes without the unknown-type panic (R36) | fork (canonical decoding) |
| CL-DVM-GAS: flat gas for input-sized builtin work; MIN / MAX | [`dvm-builtin-gas-disclosure.md`](dvm-builtin-gas-disclosure.md) | hashwork and minmaxarg screens in the mempool, relay, templates and GetGasEstimate (`glue/dvmscreen`, R36); estimate deadline, runaway cap, replay budget | fork (gas pricing) |
| CL-SC-STATE: 0x3a SCIDs, unregistered destinations, own asset; R36: pre-HF3 in-block SC state re-read from the parent (historical, fixed by HF3 going forward, not restated), no domain separation between SC variable keys and foreign-asset holding keys (token supply only), failed-call refunds in non-deterministic order | [`sc-state-disclosure.md`](sc-state-disclosure.md) | 0x3a install refused at mempool entry (`glue/dvmscreen.ColonSCID`); GetGasEstimate refuses an unregistered destination and an own-asset sum past 2^64; the emission auditor books a part-way payout (all R36) | fork |
| CL-WALLET-PROOF: payment proofs, receiver proofs, payload randomness; R36: the representational amount field is shown unauthenticated and the wallet verifies no balance-tree membership proof from its daemon (an exchange crediting from wallet history can over-credit off-chain) | [`wallet-payment-proof-disclosure.md`](wallet-payment-proof-disclosure.md) | receiver-side amount check, repeated-E proofs withheld, ring-order rule (`walletapi`) | proof-format change |
| CL-STATEROOT: fastsync trusts one peer's state; R36: per-block changes after the bootstrap base are committed without re-execution, and a base-topo agreement check does not cover them | [`stateroot-disclosure.md`](stateroot-disclosure.md) | K-of-N peer state-hash agreement in derod, observe only (`p2p`, R36); two independently synced nodes compared by tree hash (`harness/kit/twonode_gate.py`) | committed state root (fork) |
| CL-RANGEPROOF: range-proof (transfer-proof) soundness | disclosed by the Foundation itself (2026-10-20); this tree re-tests claims C1-C8 each round. R36: HF3 (7,504,640) closes the TXID-keyed verdict-cache route going forward; it leaves the verifier unchanged, keeps a 75-transaction exemption from proof verification for replay, and restates no history; the formula supply cannot show value created by any of these | emission auditor bounds plaintext value only | coordinated fork (Foundation) |
| CL-PARITY-BIND (R36) | **reported privately; note withheld until the Foundation responds or 90 days** | withheld with the note | withheld with the note |

Every class also lists, per sub-fact, the node-local measure that covers it (file and test) or the exact reason no
non-consensus measure can (`mitigations` in the track; `disclosure_track.py --check` fails a class without it). A
block is never refused by any of them: the node accepts exactly the blocks consensus accepts.

Status of each send: `due_state` in the track. "due-user-send" means the note is written and the send to the
Foundation is the operator's action; it becomes "sent" when the operator reports the send, and "acknowledged" on the
Foundation's reply.

## R36: HF3 sufficiency and the pre-HF3 forensics (class level)

- HF3 sufficiency: **partly**. It closes, for blocks from 7,504,640 on, the verdict cache keyed by a TXID that excludes
  the proof, re-registration of an existing key, and the in-block SC state reload. It does not close the range-proof
  soundness class, the 75-transaction exemption it introduced, or the class reported privately (CL-PARITY-BIND), and
  it restates no history. Its transition window (a cache key gated on the transaction's own height)
  carried no transaction on mainnet.
- Pre-HF3 window 7,072,640..7,504,640 (90 days), public data only: block-reward emission equals the formula; every
  transaction carried by two blocks is one of the HF3 table's entries; every proof that fails today's verifier where
  state is held is an HF3 table entry. Value inside encrypted amounts stays not decidable from public data: no
  figure of value created can be derived, and an exchange order book is not chain evidence.
- A further pre-HF3 finding belongs to the class reported privately; it is withheld with the class until the
  Foundation responds or 90 days. It states no amount: whether any value was created is not decidable from public
  data.
- Records: the R36 rows of dero-rft.md and of the game-theory rft; the rows of the class reported privately are held
  from this copy until the Foundation responds or 90 days.

