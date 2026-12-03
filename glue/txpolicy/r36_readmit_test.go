// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.

package txpolicy

// R36 GT-B139: side-block re-admission (readmit_r36.go). Forged txs and a fake Readmitter (no chain); each rule is
// reverted by a gm-r36-readmit-* mutation.

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/transaction"
)

type fake_readmitter struct {
	main            bool
	err             error
	holds, readmits int
}

func (f *fake_readmitter) MainChainHolds(crypto.Hash) bool { f.holds++; return f.main }
func (f *fake_readmitter) Readmit(*transaction.Transaction) error {
	f.readmits++
	return f.err
}

var mined_err = errors.New("TX 0102 rejected Already mined in some block")

func readmit_test(t *testing.T, r Readmitter) {
	old, oldnow := txid_of, ra.now
	txid_of = forged_txid
	SetReadmitter(r)
	t.Cleanup(func() { SetReadmitter(nil); txid_of = old; ra.now = oldnow })
}

func TestR36ReadmitInactiveWithoutReadmitter(t *testing.T) {
	readmit_test(t, nil)
	tx, raw := forged(100, 1, 300)
	if err := Admit(raw, tx, func(*transaction.Transaction) error { return mined_err }); err != mined_err {
		t.Fatalf("no Readmitter: Admit must return Add_TX_To_Pool's error unchanged, got %v", err)
	}
}

func TestR36ReadmitSideBlockOnly(t *testing.T) {
	for _, attached := range []bool{false, true} {
		f := &fake_readmitter{}
		readmit_test(t, f)
		if attached {
			attach_test(t, new_fake_pool(), 1<<30)
		}
		tx, raw := forged(100, 7, 300)
		if err := Admit(raw, tx, func(*transaction.Transaction) error { return mined_err }); err != nil {
			t.Fatalf("attached %v: a side-block-only tx must be re-admitted, got %v", attached, err)
		}
		if f.holds != 1 || f.readmits != 1 {
			t.Fatalf("attached %v: holds %d readmits %d, want 1 1", attached, f.holds, f.readmits)
		}
		Detach()
	}
}

func TestR36ReadmitMainChainKeepsRefusal(t *testing.T) {
	f := &fake_readmitter{main: true}
	readmit_test(t, f)
	tx, raw := forged(100, 8, 300)
	if err := Admit(raw, tx, func(*transaction.Transaction) error { return mined_err }); err != mined_err {
		t.Fatalf("a tx a main-chain block holds stays refused, got %v", err)
	}
	if f.readmits != 0 {
		t.Fatalf("Readmit called %d times for a main-chain tx", f.readmits)
	}
}

func TestR36ReadmitOtherRefusalsUntouched(t *testing.T) {
	f := &fake_readmitter{}
	readmit_test(t, f)
	tx, raw := forged(100, 9, 300)
	other := errors.New("Incoming TX x nonce verification failed, err y")
	if err := Admit(raw, tx, func(*transaction.Transaction) error { return other }); err != other {
		t.Fatalf("another refusal must pass unchanged, got %v", err)
	}
	if f.holds != 0 || f.readmits != 0 {
		t.Fatalf("the Readmitter was asked about a non-'Already mined' refusal: %d %d", f.holds, f.readmits)
	}
}

func TestR36ReadmitRefusedKeepsClass(t *testing.T) {
	f := &fake_readmitter{err: errors.New("could not be verified, err statement")}
	readmit_test(t, f)
	tx, raw := forged(100, 10, 300)
	err := Admit(raw, tx, func(*transaction.Transaction) error { return mined_err })
	if err == nil || !errors.Is(err, mined_err) || !strings.Contains(err.Error(), "re-admission refused") {
		t.Fatalf("a refused re-admission returns the original error with the reason, got %v", err)
	}
	if pool_refusal_reason(err) != "known" {
		t.Fatalf("the refusal class changed: %s", pool_refusal_reason(err))
	}
}

func TestR36ReadmitLimitPerWindow(t *testing.T) {
	f := &fake_readmitter{}
	readmit_test(t, f)
	clock := time.Unix(1_800_000_000, 0)
	ra.now = func() time.Time { return clock }
	tx, raw := forged(100, 11, 300)
	add := func(*transaction.Transaction) error { return mined_err }
	for i := 0; i < READMIT_MAX; i++ {
		if err := Admit(raw, tx, add); err != nil {
			t.Fatalf("attempt %d: %v", i+1, err)
		}
	}
	if err := Admit(raw, tx, add); err == nil || !errors.Is(err, mined_err) {
		t.Fatalf("attempt %d inside the window must be refused, got %v", READMIT_MAX+1, err)
	}
	if f.readmits != READMIT_MAX {
		t.Fatalf("Readmit ran %d times, want %d", f.readmits, READMIT_MAX)
	}
	clock = clock.Add(READMIT_WINDOW + time.Second)
	if err := Admit(raw, tx, add); err != nil {
		t.Fatalf("after the window the tx may be re-admitted again, got %v", err)
	}
}
