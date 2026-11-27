package main

// r35 B361 (CPT35-04): verify_payment_proof, the receiver-side check of a payment proof's amount (R23 C4). A proof
// that the explorer (proof.Prove) accepts may be restated to any amount; this wallet authenticates the amount only when
// the proof's blinder is the one the transaction created for this wallet's key.

import (
	"fmt"

	"github.com/deroproject/derohe/globals"
)

// payment_proof_verifier is what verify_payment_proof needs from the wallet (an interface so a test can stand in).
type payment_proof_verifier interface {
	VerifyPaymentProofByTxid(proof_str, txid string) (uint64, error)
}

func verify_payment_proof_text(w payment_proof_verifier, proof_str, txid string) string {
	amount, err := w.VerifyPaymentProofByTxid(proof_str, txid)
	if err != nil {
		return fmt.Sprintf("payment proof NOT authenticated for this wallet: %v", err)
	}
	return fmt.Sprintf("payment proof authenticated: this wallet received %s DERO in tx %s", globals.FormatMoney(amount), txid)
}
