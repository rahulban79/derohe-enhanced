package txcanon

// R35 B347 / GT-B149: txcanon.Admit (the one wrapper of every Add_TX_To_Pool call of RPC and p2p relay) runs the DVM
// resource-bound screen once it is attached: a hazard SC install never reaches add (so it is not pooled, relayed or
// templated); a clean install does; the detached screen is a pass-through.

import (
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/deroproject/derohe/glue/dvmscreen"
	"github.com/deroproject/derohe/rpc"
	"github.com/deroproject/derohe/transaction"
)

func r35InstallBody(t *testing.T, code string) ([]byte, *transaction.Transaction) {
	h, err := os.ReadFile("../emission/testdata/hf3_414f79b8.tx.hex")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(h)))
	if err != nil {
		t.Fatal(err)
	}
	var tx transaction.Transaction
	if err := tx.Deserialize(raw); err != nil {
		t.Fatal(err)
	}
	tx.TransactionType, tx.Value = transaction.SC_TX, 5000
	tx.SCDATA = rpc.Arguments{
		{Name: rpc.SCACTION, DataType: rpc.DataUint64, Value: uint64(rpc.SC_INSTALL)},
		{Name: rpc.SCCODE, DataType: rpc.DataString, Value: code},
	}
	body := tx.Serialize()
	var back transaction.Transaction
	if err := back.Deserialize(body); err != nil {
		t.Fatal(err)
	}
	return body, &back
}

func TestR35AdmitRunsDvmscreen(t *testing.T) {
	defer dvmscreen.Detach()
	hazard := "Function Initialize() Uint64\n10 GOTO 20\n20\n30 RETURN 0\nEnd Function"
	clean := "Function Initialize() Uint64\n10 RETURN 0\nEnd Function"
	calls := 0
	add := func(*transaction.Transaction) error { calls++; return nil }

	dvmscreen.Detach()
	raw, tx := r35InstallBody(t, hazard)
	if err := Admit(raw, tx, add); err != nil || calls != 1 {
		t.Fatalf("detached: err %v calls %d, want a pass-through", err, calls)
	}
	dvmscreen.Attach(nil)
	if err := Admit(raw, tx, add); !errors.Is(err, dvmscreen.ErrHazard) || calls != 1 {
		t.Fatalf("attached: hazard install err %v calls %d, want ErrHazard before add", err, calls)
	}
	raw, tx = r35InstallBody(t, clean)
	if err := Admit(raw, tx, add); err != nil || calls != 2 {
		t.Fatalf("attached: clean install err %v calls %d, want admitted", err, calls)
	}
}
