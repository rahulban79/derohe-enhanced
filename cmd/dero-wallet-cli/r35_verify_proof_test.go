package main

import (
	"errors"
	"strings"
	"testing"
)

type r35_fake_verifier struct {
	amount uint64
	err    error
	proof  string
	txid   string
}

func (f *r35_fake_verifier) VerifyPaymentProofByTxid(p, t string) (uint64, error) {
	f.proof, f.txid = p, t
	return f.amount, f.err
}

// r35 B361: the CLI command reaches the receiver-side verifier with the proof and txid as typed, and reports a refusal
// as NOT authenticated.
func TestR35VerifyPaymentProofCommand(t *testing.T) {
	ok := &r35_fake_verifier{amount: 123456}
	out := verify_payment_proof_text(ok, "deroproof1abc", "ab12")
	if ok.proof != "deroproof1abc" || ok.txid != "ab12" || !strings.Contains(out, "authenticated") || !strings.Contains(out, "1.23456") || strings.Contains(out, "NOT") {
		t.Fatalf("accepted proof: %q (proof %q txid %q)", out, ok.proof, ok.txid)
	}
	bad := &r35_fake_verifier{err: errors.New("payment proof: blinder is not bound to the transaction (restated proof, amount not authenticated)")}
	if out := verify_payment_proof_text(bad, "p", "t"); !strings.Contains(out, "NOT authenticated") || !strings.Contains(out, "restated") {
		t.Fatalf("refused proof: %q", out)
	}
}
