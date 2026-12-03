// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.
// GPG: 0F39 E425 8C65 3947 702A  8234 08B2 0360 A03A 9DE8
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.

package main

// R36 B377 (FX-10): unit tests for the B182 streaming decoder. Fixtures are tier A blobs held in git
// (forensics/r25/raw/blobs): one block and three registrations plus one NORMAL tx. decode must return the node's own id
// (the TXID / block id the sealed dataset lists), the tx type and byte-exact re-serialization; a torn blob must be
// ok=false; the stdin/stdout loop must answer one line per b/t request (bad hex and unknown kinds included) and none
// for a flush line.

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var r36Fx = []struct{ k, sha, id, ty string }{
	{"b", "9c69215a8c6d020e6538c8508d2ff07551b343d0ea6e0d62e84439a2845478b5", "62b7f3dca80f15926153820fb5737fc102d407facdf8cf1130278e3adc64f2a3", ""},
	{"t", "1a47dca9d6437b7d0cb31658b7c3f1a2f3a6fb42c74e33891c2d2507d777df50", "00000007998ef3f504cfd1076a58d7a6f3a8a4b60215584c81924c33129e15ad", "REGISTRATION"},
	{"t", "098d28f40c2a0a2800be49e802b869ddb86ae5f6cf228768a47479c942b32fbe", "0000001b8382a56f29b367251938b473fe10dc1d989b6ae68f7761bd4a33aa25", "REGISTRATION"},
	{"t", "4d410a96e11fa7e4778e2e4af5f8a8ecd6443da52db9bd736b3880a7f2e26867", "0000001e021d2aa3af88d384f90173c5750f4ff6e4f41fd2af3e2f18317279c7", "REGISTRATION"},
	{"t", "dac0126145be6c04c4765be9d04753d28eb4ff0facce0263fad0bc220c23d853", "0045a6d4c51a8578b6c97f2b376415653583505f21032eb6a808cd1643a300a7", "NORMAL"},
}

func r36Blob(t *testing.T, sha string) []byte {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "forensics", "r25", "raw", "blobs", sha))
	if err != nil {
		t.Fatalf("fixture %s: %v", sha[:16], err)
	}
	return b
}

func TestR36B182DeepDecodeFixtures(t *testing.T) {
	for _, fx := range r36Fx {
		o := decode(fx.k, r36Blob(t, fx.sha))
		if !o.OK || o.E != "" || o.ID != fx.id || !o.RS || o.Ty != fx.ty {
			t.Errorf("%s %s: ok=%v e=%q id=%s rs=%v ty=%q", fx.k, fx.id[:16], o.OK, o.E, o.ID, o.RS, o.Ty)
		}
		if fx.k == "b" && (o.H != 7415464 || len(o.Tips) != 1 || len(o.Txs) != 2) {
			t.Errorf("block: h=%d tips=%d txs=%d, want 7415464/1/2", o.H, len(o.Tips), len(o.Txs))
		}
	}
	if o := decode("z", []byte{1}); o.OK || o.E != "unknown kind" {
		t.Errorf("unknown kind: %+v", o)
	}
}

func TestR36B182DeepTornInput(t *testing.T) {
	for _, fx := range r36Fx {
		b := r36Blob(t, fx.sha)
		for _, n := range []int{0, 1, len(b) / 2, len(b) - 1} {
			if o := decode(fx.k, append([]byte(nil), b[:n]...)); o.OK || o.E == "" || o.ID != "" {
				t.Errorf("%s %s torn at %d/%d: ok=%v e=%q id=%q", fx.k, fx.id[:16], n, len(b), o.OK, o.E, o.ID)
			}
		}
	}
}

func TestR36B182DeepStreamLoop(t *testing.T) {
	var in strings.Builder
	for _, fx := range r36Fx {
		in.WriteString(`{"k":"` + fx.k + `","x":"` + hex.EncodeToString(r36Blob(t, fx.sha)) + "\"}\n")
	}
	in.WriteString("{\"k\":\"f\"}\n{\"k\":\"t\",\"x\":\"zz\"}\nnot json\n{\"k\":\"f\"}\n")
	ir, iw, _ := os.Pipe()
	or, ow, _ := os.Pipe()
	oldIn, oldOut := os.Stdin, os.Stdout
	os.Stdin, os.Stdout = ir, ow
	go func() { iw.WriteString(in.String()); iw.Close() }()
	done := make(chan []out)
	go func() {
		var rows []out
		sc := bufio.NewScanner(or)
		for sc.Scan() {
			var o out
			if err := json.Unmarshal(sc.Bytes(), &o); err != nil {
				t.Errorf("output line is not JSON: %q", sc.Text())
			}
			rows = append(rows, o)
		}
		done <- rows
	}()
	main()
	os.Stdin, os.Stdout = oldIn, oldOut
	ow.Close()
	rows := <-done
	if len(rows) != len(r36Fx)+2 {
		t.Fatalf("%d output lines, want %d (one per b/t/bad line, none per flush)", len(rows), len(r36Fx)+2)
	}
	for i, fx := range r36Fx {
		if !rows[i].OK || rows[i].ID != fx.id {
			t.Errorf("line %d: %+v, want id %s", i, rows[i], fx.id[:16])
		}
	}
	if rows[len(r36Fx)].OK || !strings.HasPrefix(rows[len(r36Fx)].E, "bad hex") {
		t.Errorf("bad hex line: %+v", rows[len(r36Fx)])
	}
	if rows[len(r36Fx)+1].OK || !strings.HasPrefix(rows[len(r36Fx)+1].E, "bad request") {
		t.Errorf("bad request line: %+v", rows[len(r36Fx)+1])
	}
}
