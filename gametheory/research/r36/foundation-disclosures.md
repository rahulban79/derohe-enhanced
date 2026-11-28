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
| CL-REG-IDENTITY: registration keys that decode to the identity | [`reg-identity-disclosure.md`](reg-identity-disclosure.md) | non-canonical registrations refused for the regpool and relay (`glue/txcanon`) | fork (canonical keys) |
| CL-DECODE-CANON: decoders accept non-canonical and truncated encodings | [`decoder-acceptance-disclosure.md`](decoder-acceptance-disclosure.md) | round-trip, scalar and unknown-type refusals at mempool entry (`glue/txcanon`, `glue/txprecheck`) | fork (canonical decoding) |
| CL-DVM-GAS: flat gas for input-sized builtin work; MIN / MAX | [`dvm-builtin-gas-disclosure.md`](dvm-builtin-gas-disclosure.md) | GetGasEstimate deadline, runaway cap, replay budget | fork (gas pricing) |
| CL-SC-STATE: 0x3a SCIDs, unregistered destinations, own asset | [`sc-state-disclosure.md`](sc-state-disclosure.md) | 0x3a install refused at mempool entry (`glue/dvmscreen.ColonSCID`, R36) | fork |
| CL-WALLET-PROOF: payment proofs, receiver proofs, payload randomness | [`wallet-payment-proof-disclosure.md`](wallet-payment-proof-disclosure.md) | receiver-side amount check, repeated-E proofs withheld, ring-order rule (`walletapi`) | proof-format change |
| CL-STATEROOT: fastsync trusts one peer's state | [`stateroot-disclosure.md`](stateroot-disclosure.md) | two independently synced nodes compared by tree hash (`harness/kit/twonode_gate.py`) | committed state root (fork) or K-of-N |
| CL-RANGEPROOF: range-proof (transfer-proof) soundness | disclosed by the Foundation itself (2026-10-20); this tree re-tests claims C1-C8 each round | emission auditor bounds plaintext value only | coordinated fork (Foundation) |

Status of each send: `due_state` in the track. "due-user-send" means the note is written and the send to the
Foundation is the operator's action; it becomes "sent" when the operator reports the send, and "acknowledged" on the
Foundation's reply.
