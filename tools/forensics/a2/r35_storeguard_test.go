// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.
// GPG: 0F39 E425 8C65 3947 702A  8234 08B2 0360 A03A 9DE8
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.

package main

// R35 B377 (FX-01): a2's datadirGuard knew only a 'dero-data' path component, so node 2's store
// (derohe-persist/node2/data) passed it; the init hook (r35_storeguard.go) refuses a FORENSICS_A2_DATADIR_OK that
// names a live store, and datadirGuard requires that confirmation to equal the path.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestR35A2ConfirmationGuard(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("DERO_LIVE_STORES", "")
	n2 := filepath.Join(home, "derohe-persist", "node2", "data", "a2seed")
	t.Setenv("FORENSICS_A2_DATADIR_OK", n2)
	if _, err := datadirGuard(n2, true); err != nil {
		t.Fatalf("precondition: the pinned datadirGuard alone accepts node 2's path (%v)", err)
	}
	if err := confirmGuard(); err == nil || !strings.Contains(err.Error(), "inside the node's datadir") {
		t.Fatalf("a confirmation naming node 2's store was accepted: %v", err)
	}
	t.Setenv("FORENSICS_A2_DATADIR_OK", filepath.Join(home, "seeds", "a2"))
	if err := confirmGuard(); err != nil {
		t.Fatalf("a confirmation outside the live stores was refused: %v", err)
	}
}

func TestR35A2InitRefusesLiveConfirmation(t *testing.T) {
	if os.Getenv("R35_STOREGUARD_CHILD") == "1" {
		return
	}
	home := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestR35A2InitRefusesLiveConfirmation$", "-test.count=1")
	cmd.Env = append(os.Environ(), "HOME="+home, "DERO_LIVE_STORES=", "R35_STOREGUARD_CHILD=1",
		"FORENSICS_A2_DATADIR_OK="+filepath.Join(home, "derohe-persist", "node2", "data"))
	out, err := cmd.CombinedOutput()
	ee, ok := err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 2 || !strings.Contains(string(out), "inside the node's datadir") {
		t.Fatalf("init did not refuse a live confirmation (err %v):\n%s", err, out)
	}
}
