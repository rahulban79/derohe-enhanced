package main

// R36 B311: the failed-install census. facts() reads SC_ACTION, SCCODE, the DERO deposit and the fee from a tx the way
// transaction_execute.go does; classify() names the outcome. A reverted SC CALL is never counted as an install, a
// good install is not a failure, a parse failure is the ErrorRevert path and a parsing code with no meta key after
// the block is the destroyed-deposit path (init_fail).

import (
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
	"github.com/deroproject/derohe/transaction"
)

var r36ID = crypto.Hash{0xaa, 31: 0xbb}

const r36GoodSC = "Function Initialize() Uint64\n10 RETURN 0\nEnd Function\n"

func r36Tx(action rpc.SC_ACTION, code string, deposit, fee uint64) *transaction.Transaction {
	tx := &transaction.Transaction{}
	tx.TransactionType = transaction.SC_TX
	tx.SCDATA = rpc.Arguments{{Name: rpc.SCACTION, DataType: rpc.DataUint64, Value: uint64(action)}}
	if code != "-" {
		tx.SCDATA = append(tx.SCDATA, rpc.Argument{Name: rpc.SCCODE, DataType: rpc.DataString, Value: code})
	}
	p := transaction.AssetPayload{BurnValue: deposit}
	p.Statement.Fees, p.Statement.RingSize = fee, 2
	tok := transaction.AssetPayload{BurnValue: 999, SCID: crypto.Hash{1}} // a token payload is not a DERO deposit
	tx.Payloads = []transaction.AssetPayload{p, tok}
	return tx
}

func TestR36InstallCensusFacts(t *testing.T) {
	f := facts(r36Tx(rpc.SC_INSTALL, r36GoodSC, 5000, 77), r36ID)
	if f.action != "install" || !f.hasCode || !f.parseOK || f.deposit != 5000 || f.fee != 77 || f.ring != 2 || f.scid != r36ID {
		t.Fatalf("good install facts: %+v", f)
	}
	if f := facts(r36Tx(rpc.SC_INSTALL, "this is not a contract", 1, 1), r36ID); f.action != "install" || !f.hasCode || f.parseOK {
		t.Fatalf("unparsable install facts: %+v", f)
	}
	if f := facts(r36Tx(rpc.SC_INSTALL, "-", 1, 1), r36ID); f.action != "install" || f.hasCode {
		t.Fatalf("install without code facts: %+v", f)
	}
	call := r36Tx(rpc.SC_CALL, "-", 1, 1)
	call.SCDATA = append(call.SCDATA, rpc.Argument{Name: rpc.SCID, DataType: rpc.DataHash, Value: crypto.Hash{7}})
	if f := facts(call, r36ID); f.action != "call" || f.scid != (crypto.Hash{7}) {
		t.Fatalf("call facts: %+v", f)
	}
	tx := r36Tx(rpc.SC_CALL, "-", 1, 1)
	tx.SCDATA = nil
	if f := facts(tx, r36ID); f.action != "none" {
		t.Fatalf("no SC_ACTION facts: %+v", f)
	}
}

func TestR36InstallCensusClassify(t *testing.T) {
	good := facts(r36Tx(rpc.SC_INSTALL, r36GoodSC, 5000, 77), r36ID)
	bad := facts(r36Tx(rpc.SC_INSTALL, "not a contract", 5000, 77), r36ID)
	noc := facts(r36Tx(rpc.SC_INSTALL, "-", 5000, 77), r36ID)
	call := facts(r36Tx(rpc.SC_CALL, "-", 5000, 77), r36ID)
	for _, c := range []struct {
		f         txFacts
		held, ins bool
		want      string
	}{
		{good, true, true, "installed"},
		{good, true, false, "init_fail"},
		{bad, true, false, "parse_fail"},
		{noc, true, false, "no_code"},
		{good, false, false, "not_decidable_no_state"},
		{call, true, false, "not_install"}, // a reverted call is never an install
		{call, true, true, "not_install"},
	} {
		if got := classify(c.f, c.held, c.ins); got != c.want {
			t.Errorf("classify(%s, held=%v, installed=%v) = %s, want %s", c.f.action, c.held, c.ins, got, c.want)
		}
	}
}
