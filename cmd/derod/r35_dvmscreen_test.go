// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.

package main

import (
	"os"
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/dvm"
	"github.com/deroproject/graviton"
)

// R35 B347: the installed-code read of the mempool screen returns the code a contract stored under its code key, and
// nothing for a contract that is absent or whose code key holds a non-string value; main attaches the screen.
func TestR35DvmscreenInstalledCode(t *testing.T) {
	store, _ := graviton.NewMemStore()
	ss, _ := store.LoadSnapshot(0)
	scid, other := crypto.Hash{0x35, 1}, crypto.Hash{0x35, 2}
	tree, _ := ss.GetTree(string(scid[:]))
	tree.Put(dvm.SC_Code_Key(scid), dvm.Variable{Type: dvm.String, ValueString: "Function F() Uint64\n10 RETURN 0\nEnd Function"}.MarshalBinaryPanic())
	bad, _ := ss.GetTree(string(other[:]))
	bad.Put(dvm.SC_Code_Key(other), dvm.Variable{Type: dvm.Uint64, ValueUint64: 7}.MarshalBinaryPanic())
	if _, err := graviton.Commit(tree, bad); err != nil {
		t.Fatal(err)
	}
	ss, _ = store.LoadSnapshot(0)
	if code, ok := sc_code_from_snapshot(ss, scid); !ok || !strings.HasPrefix(code, "Function F()") {
		t.Fatalf("installed code not read: %q %v", code, ok)
	}
	if _, ok := sc_code_from_snapshot(ss, other); ok {
		t.Fatalf("a non-string code value must not be returned")
	}
	if _, ok := sc_code_from_snapshot(ss, crypto.Hash{0x35, 3}); ok {
		t.Fatalf("an absent contract must not be returned")
	}
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "dvmscreen.Attach(sc_code_lookup(chain))") {
		t.Fatalf("main.go does not attach the r35 mempool screen")
	}
}
