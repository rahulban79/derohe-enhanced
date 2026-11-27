// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.
// GPG: 0F39 E425 8C65 3947 702A  8234 08B2 0360 A03A 9DE8
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.

package main

// R35 B377 (FX-01, FX-10 guard part): the root decoder's openCopy had no test. It refuses a non-store and a copy the
// confirmation env does not name; the init hook (r35_storeguard.go) refuses a confirmation that names a live store
// (node 1 or node 2), so openCopy can never be confirmed onto one. extract.go itself is pinned by the forensics
// datasets and is not edited.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func r35Store(t *testing.T, dir string) string {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "version_root.bin"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestR35ExtractOpenCopyGuard(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("DERO_LIVE_STORES", "")
	if _, err := openCopy(t.TempDir()); err == nil || !strings.Contains(err.Error(), "not a graviton store") {
		t.Fatalf("a directory without version_root.bin: %v", err)
	}
	cp := r35Store(t, filepath.Join(home, "copies", "balances"))
	t.Setenv("FORENSICS_STORE_COPY_OK", "")
	if _, err := openCopy(cp); err == nil || !strings.Contains(err.Error(), "FORENSICS_STORE_COPY_OK") {
		t.Fatalf("a copy without the confirmation opened: %v", err)
	}
	t.Setenv("FORENSICS_STORE_COPY_OK", cp+"x")
	if _, err := openCopy(cp); err == nil {
		t.Fatal("a copy named by a different confirmation opened")
	}
	t.Setenv("FORENSICS_STORE_COPY_OK", cp)
	if err := confirmGuard(); err != nil {
		t.Fatalf("a confirmation naming a copy outside the live stores was refused: %v", err)
	}
	for _, live := range []string{filepath.Join(home, "derohe-persist", "node2", "data", "mainnet", "balances"),
		filepath.Join(home, "dero-data", "mainnet", "balances")} {
		t.Setenv("FORENSICS_STORE_COPY_OK", live)
		if err := confirmGuard(); err == nil || !strings.Contains(err.Error(), "inside the node's datadir") {
			t.Fatalf("a confirmation naming the live store %s was accepted: %v", live, err)
		}
	}
}

// the init hook itself: a process started with the confirmation on node 2's store exits 2 before any mode runs
func TestR35ExtractInitRefusesLiveConfirmation(t *testing.T) {
	if os.Getenv("R35_STOREGUARD_CHILD") == "1" {
		return // reached only when init let the process through
	}
	home := t.TempDir()
	live := filepath.Join(home, "derohe-persist", "node2", "data", "mainnet", "balances")
	cmd := exec.Command(os.Args[0], "-test.run=^TestR35ExtractInitRefusesLiveConfirmation$", "-test.count=1")
	cmd.Env = append(os.Environ(), "HOME="+home, "DERO_LIVE_STORES=", "R35_STOREGUARD_CHILD=1", "FORENSICS_STORE_COPY_OK="+live)
	out, err := cmd.CombinedOutput()
	ee, ok := err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 2 || !strings.Contains(string(out), "inside the node's datadir") {
		t.Fatalf("init did not refuse a live confirmation (err %v):\n%s", err, out)
	}
}
