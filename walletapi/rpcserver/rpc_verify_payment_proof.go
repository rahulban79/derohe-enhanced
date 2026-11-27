package rpcserver

// r35 B361 (CPT35-04): the receiver-side payment-proof check (R23 C4, walletapi/payment_proof_verify.go) as a wallet
// RPC method. proof.Prove, and so the explorer, accepts a proof restated to any amount; only the receiving wallet can
// authenticate the amount, by checking the proof's blinder against its own key and the statement's D. Read-only: it
// builds and sends nothing, and answers only the authenticated amount or why the proof is refused.

import (
	"context"
	"fmt"
	"strings"

	"github.com/deroproject/derohe/config"
	"github.com/deroproject/derohe/walletapi"
)

type VerifyPaymentProof_Params struct {
	Proof string `json:"proof"`
	TXID  string `json:"txid,omitempty"` // fetched from the daemon (mined txs) unless tx_hex and ring are given
	// optional: the transaction and the ring members of each payload, as DERO.GetTransaction gives them
	TX_Hex string     `json:"tx_hex,omitempty"`
	Ring   [][]string `json:"ring,omitempty"`
}

type VerifyPaymentProof_Result struct {
	Amount        uint64 `json:"amount"`        // the authenticated amount received by this wallet (atomic units)
	Authenticated bool   `json:"authenticated"` // always true in an answer; a proof that is not bound is an error
}

// verify_bounds caps what the verifier decodes (a tx within the chain's size bound; rings within the largest ring).
func verify_bounds(p VerifyPaymentProof_Params) error {
	if len(p.Proof) == 0 || len(p.Proof) > walletapi.MAX_PAYMENT_PROOF_LEN {
		return fmt.Errorf("proof must be 1..%d characters", walletapi.MAX_PAYMENT_PROOF_LEN)
	}
	if len(strings.TrimSpace(p.TX_Hex)) > 2*config.STARGATE_HE_MAX_TX_SIZE {
		return fmt.Errorf("tx_hex is larger than a transaction may be")
	}
	if len(p.Ring) > 64 {
		return fmt.Errorf("ring: %d payloads", len(p.Ring))
	}
	for _, r := range p.Ring {
		if len(r) > 128 {
			return fmt.Errorf("ring: %d members in one payload", len(r))
		}
	}
	return nil
}

func VerifyPaymentProof(ctx context.Context, p VerifyPaymentProof_Params) (result VerifyPaymentProof_Result, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = handler_panic("VerifyPaymentProof", r)
		}
	}()
	if err = verify_bounds(p); err != nil {
		return
	}
	w := FromContext(ctx)
	var amount uint64
	if strings.TrimSpace(p.TX_Hex) != "" {
		if len(p.Ring) == 0 {
			return result, fmt.Errorf("tx_hex needs the ring members of each payload (ring)")
		}
		amount, err = w.wallet.VerifyReceivedPaymentProof(p.Proof, p.TX_Hex, p.Ring)
	} else {
		amount, err = w.wallet.VerifyPaymentProofByTxid(p.Proof, p.TXID)
	}
	if err != nil {
		return result, err
	}
	return VerifyPaymentProof_Result{Amount: amount, Authenticated: true}, nil
}
