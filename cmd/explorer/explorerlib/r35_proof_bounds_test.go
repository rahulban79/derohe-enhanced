package explorerlib

import (
	"bytes"
	"encoding/hex"
	"html/template"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deroproject/derohe/walletapi"
)

// r35 B361: the tx page never prints a restatable proof as "Proof Verified Successfully ... received X DERO"; it
// renders the not-authenticated disclaimer and names the receiver-side check.
func TestR35ProofDisclaimerRenders(t *testing.T) {
	tpl, err := template.ParseFS(tpls, "templates/*.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	data := map[string]interface{}{"info": txinfo{TransactionType: "NORMAL", Proof_address: "deto1example", Proof_amount: "12.34567"}}
	if err := tpl.ExecuteTemplate(&b, "tx", data); err != nil {
		t.Fatal(err)
	}
	page := b.String()
	for _, want := range []string{`id="proof-amount-disclaimer"`, "amount NOT authenticated", "VerifyPaymentProof", "verify_payment_proof", "12.34567"} {
		if !strings.Contains(page, want) {
			t.Errorf("tx page with a proof lacks %q", want)
		}
	}
	for _, bad := range []string{"Proof Verified Successfully", "</strong> received <strong"} {
		if strings.Contains(page, bad) {
			t.Errorf("tx page still prints %q for a proof whose amount is not authenticated", bad)
		}
	}
}

// r35 B361: proof.Prove runs only on bounded, well-shaped input; a mismatched ring is an error, not a handler panic.
func TestR35ProveBounded(t *testing.T) {
	w, err := walletapi.Create_Encrypted_Wallet_Random(filepath.Join(t.TempDir(), "r35.db"), "x")
	if err != nil {
		t.Fatal(err)
	}
	reg := hex.EncodeToString(w.GetRegistrationTX().Serialize()) // a tx with no payloads
	proofstr := "deroproof1qexample"
	cases := []struct {
		name, proof, tx string
		ring            [][]string
		want            string
	}{
		{"empty proof", "", reg, nil, "proof must be"},
		{"huge proof", strings.Repeat("a", MAX_PROOF_STRING+1), reg, nil, "proof must be"},
		{"huge tx", proofstr, strings.Repeat("00", 300*1024+1), nil, "transaction must be"},
		{"not hex", proofstr, "zz", nil, "not hex"},
		{"no decode", proofstr, "00", nil, "does not decode"},
		{"ring without payload", proofstr, reg, [][]string{{"deto1x"}}, "payloads but 1 rings"},
	}
	for _, c := range cases {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%s: panic %v", c.name, r)
				}
			}()
			_, _, _, _, err := prove_bounded(c.proof, c.tx, c.ring, false)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s: err %v, want %q", c.name, err, c.want)
			}
		}()
	}
}
