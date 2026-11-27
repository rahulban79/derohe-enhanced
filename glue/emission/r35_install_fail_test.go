// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.
// GPG: 0F39 E425 8C65 3947 702A  8234 08B2 0360 A03A 9DE8
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.

package emission

// R35 GT-B156 / B311 (R35-GT31): an SC_INSTALL whose Initialize fails returns from process_transaction's install case
// before ErrorRevert (blockchain/transaction_execute.go, the `if err != nil { return }` after Execute_sc_function in
// the rpc.SC_INSTALL case): the deposit (incoming_value) is neither credited to the new SC nor refunded to the signer,
// and the fee is kept. These tests apply exactly that effect to the fake chain and pin how the auditor books it:
// an SC call (SCCalls 1) whose deposit counts in SCDeposits, explained by the empty payout subset (SCPayout 0,
// SCDelta 0), so the destroyed value is SCDeposits - SCPayout - SCDelta and is never reported as created value.

import (
	"encoding/binary"
	"fmt"
	"math/big"
	"testing"

	"github.com/deroproject/derohe/cryptography/bn256"
	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
	"github.com/deroproject/derohe/transaction"
	"github.com/deroproject/graviton"
)

func scInstall() rpc.Arguments {
	return rpc.Arguments{{Name: rpc.SCACTION, DataType: rpc.DataUint64, Value: uint64(rpc.SC_INSTALL)},
		{Name: rpc.SCCODE, DataType: rpc.DataString, Value: "Function Initialize() Uint64\n10 RETURN 1\nEnd Function"}}
}

// TestR35AuditInstallFailDepositDestroyed: the consensus effect of a failed Initialize (ring applied, fee to the
// coinbase, no SC tree, no meta, no refund) audits OK_SC with the deposit booked and the destroyed value 900.
func TestR35AuditInstallFailDepositDestroyed(t *testing.T) {
	w := newWorld(t)
	c := w.child("installfail")
	c.transfer("install", transaction.SC_TX, []acct{w.B, w.C}, 50, 900, scInstall())
	c.coinbase(0)
	c.commit()
	r := c.audit(mainnet)
	wantVerdict(t, r, VerdictOKSC, "")
	if r.SCCalls != 1 || r.SCDeposits != 900 || r.SCPayout != 0 || r.SCDelta != "0" || r.Burns != 0 || r.Fees != 50 {
		t.Fatalf("install-fail booked as calls %d deposits %d payout %d delta %s burns %d fees %d; want 1 900 0 0 0 50",
			r.SCCalls, r.SCDeposits, r.SCPayout, r.SCDelta, r.Burns, r.Fees)
	}
	if destroyed := r.SCDeposits - r.SCPayout; destroyed != 900 {
		t.Fatalf("destroyed %d, want 900", destroyed)
	}
	if len(r.Alerts) != 0 {
		t.Fatalf("alerts on a consensus-legal failed install: %v", r.Alerts)
	}
}

// TestR35AuditInstallFailRefundWouldShowAsPayout: were the signer refunded (a consensus change, not today's rule), the
// same block audits as a payout of 900; so SCPayout 0 above pins "destroyed", not "refunded".
func TestR35AuditInstallFailRefundWouldShowAsPayout(t *testing.T) {
	w := newWorld(t)
	c := w.child("installrefund")
	c.transfer("install", transaction.SC_TX, []acct{w.B, w.C}, 50, 900, scInstall())
	c.plus(w.B, 900)
	c.coinbase(0)
	c.commit()
	r := c.audit(mainnet)
	wantVerdict(t, r, VerdictOKSC, "")
	if r.SCPayout != 900 {
		t.Fatalf("refunded install payout %d, want 900", r.SCPayout)
	}
}

// TestR35AuditInstallCreditOverDepositAlerts: an install whose new SC (scid = the install txid) holds more than was
// deposited is created value and must alert, so the install's scid is tracked even though no SCID argument exists.
func TestR35AuditInstallCreditOverDepositAlerts(t *testing.T) {
	w := newWorld(t)
	c := w.child("installmint")
	h := c.transfer("install", transaction.SC_TX, []acct{w.B, w.C}, 50, 900, scInstall())
	c.coinbase(0)
	nt, err := c.ss.GetTree(string(h[:]))
	if err != nil {
		t.Fatal(err)
	}
	var z crypto.Hash
	var v [8]byte
	binary.BigEndian.PutUint64(v[:], 901) // one atomic unit more than the deposit
	nt.Put(z[:], v[:])
	c.meta.Put(h[:], []byte("installed"))
	ver, err := graviton.Commit(c.bt, c.meta, nt)
	if err != nil {
		t.Fatal(err)
	}
	c.w.f.versions[c.id] = ver
	c.w.f.blocks[c.id] = c.bl
	r := c.audit(mainnet)
	wantVerdict(t, r, VerdictAlert, "SC-held plaintext DERO grew")
}

// payeeExplained reports the Explained flag of payee a in r.
func payeeExplained(t *testing.T, r Report, a acct) bool {
	t.Helper()
	for _, p := range r.Payees {
		if p.Key == fmt.Sprintf("%x", a.key) {
			return p.Explained
		}
	}
	t.Fatalf("payee %x not in the report", a.key[:4])
	return false
}

// TestR35AuditPayeeWithSCPayoutExplained (R35 B338): on mainnet 7,910,490, 7,916,501, 7,927,082, 7,932,871 and
// 7,933,317 a coinbase payee also received (part of) the block's SC payout; the block audited OK_SC but the payee read
// unexplained. Each account's Left residual is now solved as v*G (splitPayout) and, when the parts sum to the payout,
// every recipient is explained: the whole payout to the payee, a split over the payee and a non-payee. A residual that
// is not a part in (0, P] (here one account up 400 and another down 100: the aggregate still nets 300) explains none.
func TestR35AuditPayeeWithSCPayoutExplained(t *testing.T) {
	for _, tc := range []struct {
		name     string
		m1, pay  int64
		explains bool
		accounts int
	}{{"whole", 300, 0, true, 1}, {"split", 100, 200, true, 2}, {"negative-part", 400, -100, false, 0}} {
		w := newWorld(t)
		c := w.child("payee-payout-" + tc.name)
		c.transfer("call", transaction.SC_TX, []acct{w.B, w.C}, 50, 700, scCall())
		c.setSC(5000 + 700 - 300)
		for _, x := range []struct {
			a acct
			v int64
		}{{w.M1, tc.m1}, {w.Pay, tc.pay}} {
			if x.v == 0 {
				continue
			}
			nb := c.get(x.a)
			nb.Balance.Left = new(bn256.G1).Add(nb.Balance.Left, mulBase(big.NewInt(x.v)))
			c.bt.Put(x.a.key, nb.Serialize())
		}
		c.coinbase(0)
		c.commit(c.sct)
		r := c.audit(mainnet)
		wantVerdict(t, r, VerdictOKSC, "")
		if r.SCPayout != 300 {
			t.Fatalf("%s: payout %d", tc.name, r.SCPayout)
		}
		if got := payeeExplained(t, r, w.M1); got != tc.explains || r.PayoutAccounts != tc.accounts {
			t.Fatalf("%s: payee explained %v, payout_accounts %d; want %v %d", tc.name, got, r.PayoutAccounts, tc.explains, tc.accounts)
		}
		if !payeeExplained(t, r, w.M2) || !payeeExplained(t, r, w.A) {
			t.Fatalf("%s: an untouched payee lost its explanation", tc.name)
		}
	}
}

// TestR35SplitPayoutSolves: splitPayout recovers the parts at the edges (1, P, sqrt boundaries) and refuses a sum that
// is not P, a part above P, a zero part and a payout above its bound.
func TestR35SplitPayoutSolves(t *testing.T) {
	pts := func(vs ...uint64) (out []*bn256.G1) {
		for _, v := range vs {
			out = append(out, mulBaseU(v))
		}
		return
	}
	for _, ok := range []struct {
		P  uint64
		vs []uint64
	}{{1, []uint64{1}}, {205000, []uint64{205000}}, {205000, []uint64{1, 204999}}, {16, []uint64{4, 12}}, {17, []uint64{16, 1}}} {
		got, good := splitPayout(pts(ok.vs...), ok.P)
		if !good || fmt.Sprint(got) != fmt.Sprint(ok.vs) {
			t.Fatalf("P %d parts %v: got %v %v", ok.P, ok.vs, got, good)
		}
	}
	for _, bad := range []struct {
		P  uint64
		vs []uint64
	}{{300, []uint64{100, 100}}, {300, []uint64{301}}, {300, []uint64{0, 300}}, {splitPayoutMax + 1, []uint64{5}}} {
		if _, good := splitPayout(pts(bad.vs...), bad.P); good {
			t.Fatalf("P %d parts %v accepted", bad.P, bad.vs)
		}
	}
}
