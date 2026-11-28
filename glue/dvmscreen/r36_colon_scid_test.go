// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.

package dvmscreen

import (
	"errors"
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
	"github.com/deroproject/derohe/transaction"
)

// r36 B396 (child GT-B165): the mempool policy refuses an SC_INSTALL whose SCID (its txid) starts with 0x3a, whose
// contract tree consensus can never commit (blockchain/r31_value_sites_test.go TestR31ValueSiteColonSCIDInstallNeverCommits
// pins that); every other install and every other first byte is untouched, and the screen stays off until Attach.
func TestR36DvmscreenColonSCIDInstall(t *testing.T) {
	defer Detach()
	if err := ColonSCID(crypto.Hash{0x3a}); !errors.Is(err, ErrHazard) || !strings.Contains(err.Error(), "colonscid") {
		t.Fatalf("an SCID starting with 0x3a must be refused: %v", err)
	}
	for _, b := range []byte{0x00, 0x39, 0x3b, 0xff} {
		if err := ColonSCID(crypto.Hash{b}); err != nil {
			t.Fatalf("first byte %#x refused: %v", b, err)
		}
	}
	colon, plain := r36InstallWithFirstByte(t, true), r36InstallWithFirstByte(t, false)
	Detach()
	if err := Screen(colon); err != nil {
		t.Fatalf("a detached screen must admit everything: %v", err)
	}
	Attach(func(crypto.Hash) (string, bool) { return "", false })
	bc := m_refused_c.Get()
	if err := Screen(colon); !errors.Is(err, ErrHazard) || !strings.Contains(err.Error(), "colonscid") {
		t.Errorf("a clean install whose txid starts with 0x3a not refused: %v", err)
	}
	if err := Screen(plain); err != nil {
		t.Errorf("a clean install with another first txid byte refused: %v", err)
	}
	if d := m_refused_c.Get() - bc; d != 1 {
		t.Errorf("colonscid counter +%d, want +1", d)
	}
	if strings.Contains(err0(ColonSCID(crypto.Hash{0x3a})), "could not be verified") {
		t.Errorf("the refusal text must not match p2p's proof-failure scoring")
	}
}

func err0(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// r36InstallWithFirstByte varies the install's code by trailing spaces until its txid starts (or does not start)
// with 0x3a; the screen reads only the SC data, so no proof or ring is needed.
func r36InstallWithFirstByte(t *testing.T, colon bool) (tx *transaction.Transaction) {
	for n := 0; n < 1<<16; n++ {
		tx = r35Install(r35Clean + "\n" + strings.Repeat(" ", n))
		tx.Version = 1 // a pool tx is deserialized, so it has a version (GetHash serializes it)
		if (tx.GetHash()[0] == 0x3a) == colon && tx.SCDATA.Has(rpc.SCCODE, rpc.DataString) {
			return tx
		}
	}
	t.Fatal("no install variant with the wanted first txid byte in 65,536 tries")
	return nil
}
