package walletapi

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
)

// r35 B360 (WA-07): funds are checked at the build topoheight as well as the tip; a credit newer than the build
// topoheight gets the specific error, before any proof work.
func TestR35FundsCheckedAtBuildTopo(t *testing.T) {
	var zero crypto.Hash
	need := map[crypto.Hash]uint64{zero: 100}
	bal := func(_ crypto.Hash, topo int64) (uint64, error) {
		if topo == -1 {
			return 150, nil // tip: the credit of the last block is counted
		}
		return 60, nil // build topoheight (tip-3): it is not
	}
	if err := funds_sufficient(need, -1, bal); err != nil {
		t.Fatalf("tip check: %v", err)
	}
	err := funds_sufficient(need, 500, bal)
	if err == nil || !strings.Contains(err.Error(), "not yet spendable") || !strings.Contains(err.Error(), "500") {
		t.Fatalf("build-topo check: %v", err)
	}
	if err := funds_sufficient(need, 500, func(crypto.Hash, int64) (uint64, error) { return 0, errors.New("daemon") }); err == nil {
		t.Fatal("a balance error was not returned")
	}
}

// Pin: TransferPayload0 runs the build-topoheight check once the build topoheight is known, and no longer discards
// the error of its GetEncryptedBalanceAtTopoHeight call.
func TestR35TransferPayload0BuildTopoPin(t *testing.T) {
	b, err := os.ReadFile("wallet_transfer.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	i := strings.Index(s, "treehash := er.Merkle_Balance_TreeHash")
	if i < 0 || !strings.Contains(s[i:i+600], "funds_sufficient(total_amount_required, topoheight, balance_at)") {
		t.Fatal("TransferPayload0 does not check the funds at the build topoheight")
	}
	if strings.Contains(s, "self_e, _ = w.GetEncryptedBalanceAtTopoHeight(transfers[0].SCID, topoheight") {
		t.Fatal("the GetEncryptedBalanceAtTopoHeight error is discarded again")
	}
}
