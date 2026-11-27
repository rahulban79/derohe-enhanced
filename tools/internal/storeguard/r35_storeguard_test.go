// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.
// GPG: 0F39 E425 8C65 3947 702A  8234 08B2 0360 A03A 9DE8
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.

package storeguard

// R35 B377 (FX-01): the shared store guard on forged probes (home, process list, environment); nothing here reads
// the real process list or a real store.

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func forged(home string, procs []Proc, env map[string]string) Probes {
	return Probes{
		Home:   func() (string, error) { return home, nil },
		Procs:  func() ([]Proc, error) { return procs, nil },
		Getenv: func(k string) string { return env[k] },
		Self:   1,
	}
}

func TestR35StoreguardNode2PathRefused(t *testing.T) {
	home := t.TempDir()
	n2 := filepath.Join(home, "derohe-persist", "node2", "data", "mainnet", "balances")
	if err := os.MkdirAll(n2, 0o700); err != nil {
		t.Fatal(err)
	}
	p := forged(home, nil, nil)
	if err := p.Refuse(n2); err == nil || !strings.Contains(err.Error(), "inside the node's datadir") {
		t.Fatalf("node 2's store was not refused: %v", err)
	}
	if err := p.Refuse(filepath.Join(home, "dero-data", "mainnet")); err == nil {
		t.Fatal("node 1's store was not refused")
	}
	if err := p.Refuse(filepath.Join(home, "Dero-Data", "mainnet")); err == nil {
		t.Fatal("a case variant of node 1's store was not refused (case-insensitive file systems)")
	}
	if err := p.Refuse(filepath.Join(home, "derohe-persist", "node2", "data-copy")); err != nil {
		t.Fatalf("a sibling copy was refused: %v", err)
	}
}

func TestR35StoreguardRunningDerodDataDir(t *testing.T) {
	home, other := t.TempDir(), t.TempDir()
	store := filepath.Join(other, "nodeX")
	procs := []Proc{
		{Pid: 10, Argv: []string{"/opt/bin/derod-darwin-arm64", "--rpc-bind=127.0.0.1:30102", "--data-dir=" + store}},
		{Pid: 11, Argv: []string{"/bin/zsh", "-c", "echo --data-dir=/elsewhere"}}, // not a node
	}
	p := forged(home, procs, nil)
	if err := p.Refuse(filepath.Join(store, "mainnet", "balances")); err == nil {
		t.Fatal("a running derod's --data-dir was not refused")
	}
	procs[0].Argv = []string{"./derod", "--data-dir", store} // the "--flag value" form
	if err := forged(home, procs, nil).Refuse(store); err == nil {
		t.Fatal("--data-dir <v> form not read")
	}
	if err := forged(home, procs[1:], nil).Refuse("/elsewhere"); err != nil {
		t.Fatalf("a non-node argv was read as a store: %v", err)
	}
	// a node whose store cannot be located, or a process list that cannot be read: fail closed
	rel := []Proc{{Pid: 12, Argv: []string{"derod", "--data-dir=relative/dir"}}}
	if err := forged(home, rel, nil).Refuse(filepath.Join(other, "copy")); err == nil {
		t.Fatal("a derod with a relative --data-dir did not fail closed")
	}
	bad := forged(home, nil, nil)
	bad.Procs = func() ([]Proc, error) { return nil, errors.New("ps: not permitted") }
	if err := bad.Refuse(filepath.Join(other, "copy")); err == nil {
		t.Fatal("an unreadable process list did not fail closed")
	}
	nohome := forged("", nil, nil)
	if err := nohome.Refuse(filepath.Join(other, "copy")); err == nil {
		t.Fatal("no home directory did not fail closed")
	}
}

func TestR35StoreguardEnvListSymlinkAndConfirmation(t *testing.T) {
	home, other := t.TempDir(), t.TempDir()
	live := filepath.Join(other, "live")
	if err := os.MkdirAll(live, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(other, "link")
	if err := os.Symlink(live, link); err != nil {
		t.Fatal(err)
	}
	p := forged(home, nil, map[string]string{"DERO_LIVE_STORES": "/nonexistent-x" + string(filepath.ListSeparator) + live})
	if err := p.Refuse(filepath.Join(link, "balances")); err == nil {
		t.Fatal("a symlink into a DERO_LIVE_STORES root was not refused")
	}
	cp := filepath.Join(other, "copy")
	if _, err := p.CheckCopy(cp, "STORE_OK"); err == nil {
		t.Fatal("a copy without the confirmation env opened")
	}
	p.Getenv = func(k string) string {
		if k == "STORE_OK" {
			return cp
		}
		return ""
	}
	if abs, err := p.CheckCopy(cp, "STORE_OK"); err != nil || abs != cp {
		t.Fatalf("a confirmed copy outside every live store was refused: %v", err)
	}
}

func TestR35StoreguardParsePS(t *testing.T) {
	ps := "  101 /usr/local/bin/derod --data-dir=/srv/a\n 102 simulator --data-dir /srv/b\nbad line\n 103\n"
	got := ParsePS(ps)
	if len(got) != 2 || got[0].Pid != 101 || !IsNode(got[0].Argv) || !IsNode(got[1].Argv) {
		t.Fatalf("ParsePS = %+v", got)
	}
	if d, ok := DataDir(got[1].Argv); !ok || d != "/srv/b" {
		t.Fatalf("DataDir = %q %v", d, ok)
	}
	if IsNode([]string{"/usr/bin/derodx"}) || IsNode(nil) {
		t.Fatal("IsNode matched a non-node")
	}
}

func TestR35StoreguardGuardConfirmation(t *testing.T) {
	home := t.TempDir()
	called := false
	p := forged(home, nil, map[string]string{"OK_ENV": filepath.Join(home, "derohe-persist", "node2", "data")})
	p.Procs = func() ([]Proc, error) { called = true; return nil, nil }
	if err := p.GuardConfirmation("OK_ENV"); err == nil || !strings.Contains(err.Error(), "OK_ENV") {
		t.Fatalf("a confirmation naming node 2's store passed: %v", err)
	}
	called = false
	if err := p.GuardConfirmation("UNSET_ENV"); err != nil || called {
		t.Fatalf("an unset confirmation: err %v, process list read %v", err, called)
	}
}

// TestR35StoreguardGoTestBinaryIsNotANode: R35 run 11 (D-45) — cmd/derod's test binary (derod.test -test.*) running in
// parallel made TestR35OpenStateRefusesLiveStores fail closed on "no absolute --data-dir". A go test binary is not a
// node; a binary merely named derod.test (no -test.* flag) still is, and so is every real derod form.
func TestR35StoreguardGoTestBinaryIsNotANode(t *testing.T) {
	for _, argv := range [][]string{
		{"/var/folders/x/T/go-build1/b001/derod.test", "-test.paniconexit0", "-test.timeout=10m0s", "-test.count=1"},
		{"simulator.test", "-test.run=TestX"},
	} {
		if IsNode(argv) {
			t.Fatalf("a go test binary was read as a node: %v", argv)
		}
	}
	for _, argv := range [][]string{
		{"derod.test"},                        // named like a test binary but no -test.* flag
		{"derod.test", "--data-dir=relative"}, // ditto, with a store
		{"/x/derod", "-test.run=X"},           // a real derod name never loses node status
		{"derod.r35"}, {"derod-darwin-arm64"}, {"simulator"},
	} {
		if !IsNode(argv) {
			t.Fatalf("a node was not read as a node: %v", argv)
		}
	}
	// end to end: a running go test binary of cmd/derod no longer makes the guard fail closed, a relative-datadir
	// derod.test without -test.* flags still does
	home, other := t.TempDir(), t.TempDir()
	tb := []Proc{{Pid: 20, Argv: []string{"/tmp/go-build/b001/derod.test", "-test.paniconexit0", "-test.timeout=10m0s"}}}
	if err := forged(home, tb, nil).Refuse(filepath.Join(other, "copy")); err != nil {
		t.Fatalf("a running go test binary made the guard refuse a copy: %v", err)
	}
	if err := forged(home, tb, nil).Refuse(filepath.Join(home, "dero-data", "mainnet")); err == nil {
		t.Fatal("node 1's store was not refused while a go test binary ran")
	}
	fake := []Proc{{Pid: 21, Argv: []string{"derod.test", "--data-dir=relative"}}}
	if err := forged(home, fake, nil).Refuse(filepath.Join(other, "copy")); err == nil {
		t.Fatal("a derod.test without -test.* flags and a relative store did not fail closed")
	}
}
