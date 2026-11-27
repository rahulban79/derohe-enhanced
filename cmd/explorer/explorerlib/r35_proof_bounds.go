package explorerlib

// r35 B361 (CPT35-04): the tx-proof form, bounded and honest.
//
// proof.Prove (a guarded package, unchanged) runs on whatever the form posts: the proof string, and with raw_tx_data a
// transaction of the visitor's choosing, against the ring the daemon gave for the page's txid. It indexes
// tx.Payloads by the ring's length and slices each matched payload without length checks, so a mismatched or short
// input panicked inside the handler (net/http recovers it, the stack goes to the log). The inputs are now bounded and
// checked for shape before proof.Prove runs, and a panic is answered as an error. The page also no longer prints
// "Proof Verified Successfully ... received X DERO": proof.Prove accepts a proof restated to any amount (walletapi
// payment_proof_verify.go, the R23 C4 finding), so the explorer states that the amount is not authenticated and
// points to the receiver-side check (wallet RPC VerifyPaymentProof, dero-wallet-cli verify_payment_proof).

import (
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/deroproject/derohe/config"
	"github.com/deroproject/derohe/proof"
	"github.com/deroproject/derohe/transaction"
)

// MAX_PROOF_STRING bounds the posted proof (a deroproof is an integrated address of a few hundred characters).
const MAX_PROOF_STRING = 4096

// MAX_PROOF_RING bounds the ring members per payload accepted from the daemon answer (the chain's largest ring is 128).
const MAX_PROOF_RING = 128

// prove_inputs_ok checks the shape proof.Prove relies on: a bounded proof, a decodable tx within the chain's size
// bound, one ring per payload, each the size of its statement, and payloads long enough for the slicing Prove does.
func prove_inputs_ok(proof_str, tx_hex string, ring [][]string) error {
	if len(proof_str) == 0 || len(proof_str) > MAX_PROOF_STRING {
		return fmt.Errorf("proof must be 1..%d characters", MAX_PROOF_STRING)
	}
	tx_hex = strings.TrimSpace(tx_hex)
	if len(tx_hex) == 0 || len(tx_hex) > 2*config.STARGATE_HE_MAX_TX_SIZE {
		return fmt.Errorf("transaction must be 1..%d bytes", config.STARGATE_HE_MAX_TX_SIZE)
	}
	raw, err := hex.DecodeString(tx_hex)
	if err != nil {
		return fmt.Errorf("transaction is not hex: %v", err)
	}
	var tx transaction.Transaction
	if err = tx.Deserialize(raw); err != nil {
		return fmt.Errorf("transaction does not decode: %v", err)
	}
	if len(ring) != len(tx.Payloads) {
		return fmt.Errorf("the transaction has %d payloads but %d rings are known (is it mined?)", len(tx.Payloads), len(ring))
	}
	for i := range tx.Payloads {
		if len(ring[i]) == 0 || len(ring[i]) > MAX_PROOF_RING || len(ring[i]) != len(tx.Payloads[i].Statement.C) {
			return fmt.Errorf("payload %d: ring of %d does not match its statement (%d)", i, len(ring[i]), len(tx.Payloads[i].Statement.C))
		}
		min := 1
		if tx.Payloads[i].RPCType == transaction.ENCRYPTED_DEFAULT_PAYLOAD_CBOR_V2 {
			min = 34
		}
		if len(tx.Payloads[i].RPCPayload) < min {
			return fmt.Errorf("payload %d is too short", i)
		}
	}
	return nil
}

// prove_bounded is proof.Prove behind prove_inputs_ok, with a panic answered as an error.
func prove_bounded(proof_str, tx_hex string, ring [][]string, mainnet bool) (receivers []string, amounts []uint64, payload_raw [][]byte, payload_decoded []string, err error) {
	if err = prove_inputs_ok(proof_str, tx_hex, ring); err != nil {
		return nil, nil, nil, nil, err
	}
	defer func() {
		if r := recover(); r != nil {
			receivers, amounts, payload_raw, payload_decoded = nil, nil, nil, nil
			err = fmt.Errorf("the proof could not be checked against this transaction")
		}
	}()
	return proof.Prove(proof_str, tx_hex, ring, mainnet)
}
