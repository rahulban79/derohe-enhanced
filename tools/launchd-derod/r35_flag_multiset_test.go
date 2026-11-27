// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.
// GPG: 0F39 E425 8C65 3947 702A  8234 08B2 0360 A03A 9DE8
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.

package main

// R35 B377 (FX-05): -preflight flag parity compares repeated flags as multisets (node 2 runs six
// --add-exclusive-node; before R35 flag_set kept only the last value, so a plist with one of them passed).

import (
	"strings"
	"testing"
)

func TestR35FlagParityRepeatedFlags(t *testing.T) {
	peers := []string{"--add-exclusive-node=192.0.2.1:11011", "--add-exclusive-node=192.0.2.2:11011", "--add-exclusive-node=192.0.2.3:11011"}
	run := flag_set(append([]string{"derod", "--fastsync"}, peers...))
	if len(run["--add-exclusive-node"]) != 3 {
		t.Fatalf("flag_set kept %v", run["--add-exclusive-node"])
	}
	// the plist keeps only the last peer: two are dropped
	d := flag_diffs(run, flag_set([]string{"derod", "--fastsync", peers[2]}))
	if strings.Join(d, "; ") != "plist drops --add-exclusive-node x2" {
		t.Fatalf("drop: %q", d)
	}
	// a reorder is no difference
	if d := flag_diffs(run, flag_set([]string{"derod", peers[2], peers[0], "--fastsync", peers[1]})); len(d) != 0 {
		t.Fatalf("reorder reported: %q", d)
	}
	// one extra peer and one replaced peer
	d = flag_diffs(run, flag_set([]string{"derod", "--fastsync", peers[0], peers[1], "--add-exclusive-node=198.51.100.9:11011",
		"--add-exclusive-node=203.0.113.4:11011"}))
	if strings.Join(d, "; ") != "plist drops --add-exclusive-node x1; plist adds --add-exclusive-node x2" {
		t.Fatalf("add/replace: %q", d)
	}
	// the flag missing on one side names its count
	if d := flag_diffs(run, flag_set([]string{"derod", "--fastsync"})); strings.Join(d, "; ") != "plist drops --add-exclusive-node x3" {
		t.Fatalf("all dropped: %q", d)
	}
	// single-valued flags keep the r25 wording
	if d := flag_diffs(flag_set([]string{"derod", "--min-peers=20"}), flag_set([]string{"derod", "--min-peers=5"})); strings.Join(d, "; ") != "--min-peers differs" {
		t.Fatalf("single: %q", d)
	}
}
