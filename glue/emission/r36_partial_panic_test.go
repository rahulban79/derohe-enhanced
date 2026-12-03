// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.

package emission

import (
	"math/big"
	"testing"

	"github.com/deroproject/derohe/config"
	"github.com/deroproject/derohe/dvm"
	"github.com/deroproject/derohe/rpc"
	"github.com/deroproject/derohe/transaction"
	"github.com/deroproject/graviton"
)

// r36 (rft B33): an SC payout that panics part-way is booked as ok_sc_partial, with the burned rest, instead of
// sc_unexplained. A REAL contract run through the chain's own sequence (r27_exec), with the recover of
// blockchain/transaction_execute.go process_transaction_sc around it: SanityCheckExternalTransfers passes the
// transfer set [registered, unregistered, registered] (the not-found result is kept only for the last one),
// ProcessExternal commits the SC's debit for all three, credits the first and panics at the second.

const r36_pay3_sc = `
Function Pay3(d1 String, d2 String, d3 String, amount Uint64) Uint64
10 SEND_DERO_TO_ADDRESS(d1, amount)
20 SEND_DERO_TO_ADDRESS(d2, amount)
30 SEND_DERO_TO_ADDRESS(d3, amount)
40 RETURN 0
End Function
`

func r36_world(t *testing.T) *world {
	w := newWorld(t)
	ss, err := w.f.State(w.parent)
	if err != nil {
		t.Fatal(err)
	}
	bt, _ := ss.GetTree(config.BALANCE_TREE)
	meta, _ := ss.GetTree(config.SC_META)
	sct, _ := ss.GetTree(string(scid[:]))
	meta.Put(dvm.SC_Meta_Key(scid), dvm.SC_META_DATA{}.MarshalBinary())
	sct.Put(dvm.SC_Code_Key(scid), dvm.Variable{Type: dvm.String, ValueString: r36_pay3_sc}.MarshalBinaryPanic())
	ver, err := graviton.Commit(bt, meta, sct)
	if err != nil {
		t.Fatal(err)
	}
	w.parent = hashOf("parent-r36")
	w.f.versions[w.parent] = ver
	return w
}

func r36_pay3(d1, d2, d3 []byte, amount uint64) rpc.Arguments {
	return r27_args("Pay3", rpc.Argument{Name: "d1", DataType: rpc.DataString, Value: string(d1)},
		rpc.Argument{Name: "d2", DataType: rpc.DataString, Value: string(d2)},
		rpc.Argument{Name: "d3", DataType: rpc.DataString, Value: string(d3)},
		rpc.Argument{Name: "amount", DataType: rpc.DataUint64, Value: amount})
}

// r36_block is r27_block with the chain's recover around the execution (a ProcessExternal panic keeps the tx)
func r36_block(t *testing.T, w *world, name string, deposit uint64, args rpc.Arguments) (r Report, panicked bool) {
	c := w.child(name)
	h := c.transfer(name+"-call", transaction.SC_TX, []acct{w.B, w.C}, r27_fee, deposit, args)
	func() {
		defer func() { panicked = recover() != nil }()
		r27_exec(t, c, h, w.B, deposit, args)
	}()
	c.coinbase(0)
	c.commit(c.sct)
	return c.audit(mainnet), panicked
}

func TestR36AuditBooksPartialPanicPayout(t *testing.T) {
	w := r36_world(t)
	unreg := newAcct()
	r, panicked := r36_block(t, w, "partial", 700, r36_pay3(w.Pay.key, unreg.key, w.Pay.key, 100))
	if !panicked {
		t.Fatal("premise changed: ProcessExternal no longer panics at an unregistered destination")
	}
	wantVerdict(t, r, VerdictOKSCPartial, "")
	// deposit 700 kept, SC debited 300 for three transfers: delta 400; one transfer of 100 credited, 200 burned
	if r.SCPayout != 100 || r.SCBurned != 200 || r.SCDelta != "400" || r.SCDeposits != 700 {
		t.Fatalf("booked payout %d burned %d delta %s deposits %d, want 100 200 400 700", r.SCPayout, r.SCBurned, r.SCDelta, r.SCDeposits)
	}
	// control: the same call with three registered destinations is an exact ok_sc payout of 300, nothing burned
	w = r36_world(t)
	r, panicked = r36_block(t, w, "full", 700, r36_pay3(w.Pay.key, w.Pay.key, w.Pay.key, 100))
	if panicked {
		t.Fatal("three registered destinations panicked")
	}
	wantVerdict(t, r, VerdictOKSC, "")
	if r.SCPayout != 300 || r.SCBurned != 0 {
		t.Fatalf("full payout booked %d burned %d, want 300 0", r.SCPayout, r.SCBurned)
	}
}

// the candidate matches exactly, never as a fallback: a residual that is not v*G for some 0 <= v < P stays unexplained
func TestR36MatchPartialPayoutExact(t *testing.T) {
	deposits := []uint64{700}
	delta := big.NewInt(400) // P = 300
	for v, want := range map[uint64]bool{0: true, 1: true, 299: true, 300: false, 301: false, 1 << 40: false} {
		got, P, ok := matchPartialPayout(mulBaseU(v), deposits, delta)
		if ok != want || (ok && (got != v || P != 300)) {
			t.Errorf("residual %d*G: v %d P %d ok %v, want ok %v", v, got, P, ok, want)
		}
	}
	if _, _, ok := matchPartialPayout(rndPoint(), deposits, delta); ok {
		t.Error("a random residual matched")
	}
	if _, _, ok := matchPartialPayout(mulBaseU(1), deposits, big.NewInt(700)); ok {
		t.Error("P = 0 (nothing left the SC) matched")
	}
}
