// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.
// GPG: 0F39 E425 8C65 3947 702A  8234 08B2 0360 A03A 9DE8
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.

package main

// R36 B377 (FX-10): unit tests for the extract decode modes (block2, tx2). The fixtures are tier A blobs held in git
// (forensics/r25/raw/blobs, content-addressed) and the expected rows are the sealed v1 dataset's own derived rows
// (forensics/r25/derived/extract/{blocks,txs}.jsonl.gz): every field the decoder emits must equal the sealed row, so
// a decode change that would alter a sealed dataset fails here before it fails the G28 replay. A torn blob (any
// strict prefix) must give ok=false with an error, never a row. extract.go itself is pinned and is not edited.

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

const r36DS = "../../forensics/r25"

var r36Fixtures = []struct {
	kind, sha, id string
}{
	{"block2", "9c69215a8c6d020e6538c8508d2ff07551b343d0ea6e0d62e84439a2845478b5", "62b7f3dca80f15926153820fb5737fc102d407facdf8cf1130278e3adc64f2a3"},
	{"tx2", "dac0126145be6c04c4765be9d04753d28eb4ff0facce0263fad0bc220c23d853", "0045a6d4c51a8578b6c97f2b376415653583505f21032eb6a808cd1643a300a7"}, // NORMAL, 1 payload
	{"tx2", "1a47dca9d6437b7d0cb31658b7c3f1a2f3a6fb42c74e33891c2d2507d777df50", "00000007998ef3f504cfd1076a58d7a6f3a8a4b60215584c81924c33129e15ad"}, // REGISTRATION
}

func r36Blob(t *testing.T, sha string) []byte {
	b, err := os.ReadFile(filepath.Join(r36DS, "raw", "blobs", sha))
	if err != nil {
		t.Fatalf("fixture blob %s: %v", sha[:16], err)
	}
	return b
}

// r36SealedRow returns the sealed derived row whose idKey equals id.
func r36SealedRow(t *testing.T, file, idKey, id string) map[string]interface{} {
	f, err := os.Open(filepath.Join(r36DS, "derived", "extract", file))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	g, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(g)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		var m map[string]interface{}
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		if m[idKey] == id {
			return m
		}
	}
	t.Fatalf("%s: no sealed row %s", file, id[:16])
	return nil
}

func r36AsMap(t *testing.T, v interface{}) map[string]interface{} {
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]interface{}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	delete(m, "path") // extract.py strips the path before writing a row
	return m
}

func TestR36ExtractDecodeEqualsSealedRows(t *testing.T) {
	for _, fx := range r36Fixtures {
		buf := r36Blob(t, fx.sha)
		var got, want map[string]interface{}
		if fx.kind == "block2" {
			got, want = r36AsMap(t, decodeBlock2("x", buf)), r36SealedRow(t, "blocks.jsonl.gz", "id", fx.id)
		} else {
			got, want = r36AsMap(t, decodeTx2("x", buf)), r36SealedRow(t, "txs.jsonl.gz", "txid", fx.id)
		}
		if !reflect.DeepEqual(got, want) {
			for k := range want {
				if !reflect.DeepEqual(got[k], want[k]) {
					t.Errorf("%s %s: field %q = %v, sealed row %v", fx.kind, fx.id[:16], k, got[k], want[k])
				}
			}
			for k := range got {
				if _, ok := want[k]; !ok {
					t.Errorf("%s %s: field %q not in the sealed row", fx.kind, fx.id[:16], k)
				}
			}
		}
		if got["ok"] != true || got["reserialize_equal"] != true {
			t.Errorf("%s %s: ok/reserialize not true: %v", fx.kind, fx.id[:16], got)
		}
	}
}

func TestR36ExtractTornInputIsAnError(t *testing.T) {
	for _, fx := range r36Fixtures {
		buf := r36Blob(t, fx.sha)
		for _, n := range []int{0, 1, len(buf) / 2, len(buf) - 1} {
			torn := append([]byte(nil), buf[:n]...)
			var ok bool
			var e string
			if fx.kind == "block2" {
				o := decodeBlock2("x", torn)
				ok, e = o.OK, o.Error
				if o.ID != "" {
					t.Errorf("block2 torn at %d/%d: an id was emitted (%s)", n, len(buf), o.ID[:16])
				}
			} else {
				o := decodeTx2("x", torn)
				ok, e = o.OK, o.Error
				if o.TXID != "" {
					t.Errorf("tx2 torn at %d/%d: a txid was emitted (%s)", n, len(buf), o.TXID[:16])
				}
			}
			if ok || e == "" {
				t.Errorf("%s %s torn at %d/%d: ok=%v error=%q (a torn blob must never yield a row)", fx.kind, fx.id[:16], n, len(buf), ok, e)
			}
		}
	}
}
