package dvm

// R36 GT-B152 (R35-GT27): HF4 (Major_Version 4) parser test for the live block-proof parsers. D-21 NON-CONSENSUS: a
// test only; no contract, DVM or chain code is changed.
//
// The DEROFDN community-dev branch adds a version-4 hard fork at height 8,000,000 (memory: HF4 fork watch): from that
// height Check_Block_Version requires Major_Version 4. Our parsers read the serialized block (block.go serialize:
// Major_Version varint at byte 0, Minor_Version byte 1, Timestamp bytes 2..9, Height varint at byte 10): gt_pool v4
// pproc, gt_audit v3.4 wproc and gt_audit v3.5 wproc (live since R36). TestR36HF4ParserMajorVersion4 builds the same
// synthetic 10-miniblock block of height 8,000,005 twice, with Major_Version 3 (the base block's) and 4, checks the Go
// decoder reads both, and requires each parser to accept both with IDENTICAL stored results (credits, tip, timestamp
// field, proof marks). A planted parser change that reads the version byte (refuses anything but 03) must be caught.
// Re-run on every HF4 watch change. Scope: a miniblock version bump is not covered: block/miniblock.go Deserialize
// refuses any miniblock version but 1, so such a fork would need a decoder change first (and wproc line 235 checks the
// version nibble too).

import (
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/deroproject/derohe/block"
	"github.com/deroproject/derohe/cryptography/crypto"
	"golang.org/x/crypto/sha3"
)

const r36HF4Height = uint64(8000000)

// r36WithMajor returns b re-serialized with Major_Version v (byte 0; versions < 128 are one varint byte).
func r36WithMajor(t *testing.T, b *plBlock, v byte) *plBlock {
	t.Helper()
	raw := append([]byte{}, b.raw...)
	raw[0] = v
	var bl block.Block
	if err := bl.Deserialize(raw); err != nil || bl.Major_Version != uint64(v) || len(bl.MiniBlocks) != 10 {
		t.Fatalf("Major_Version %d block: Go decoder: %v (major %d, %d miniblocks)", v, err, bl.Major_Version, len(bl.MiniBlocks))
	}
	id := sha3.Sum256(raw)
	var blid crypto.Hash
	copy(blid[:], id[:])
	return &plBlock{hx: hex.EncodeToString(raw), id: blid, ntx: b.ntx, raw: raw}
}

// r36ProveState proves blk at h on a fresh contract from src (kind "pool": Register A, ProveBlock by A; kind "audit":
// Work) and returns every stored key written by the proof that a version could influence.
func r36ProveState(t *testing.T, kind, src string, h uint64, blk *plBlock) (map[string]string, error) {
	t.Helper()
	w := gtNew(t, "owner", "A", "x")
	w.at(h - 5)
	var sc crypto.Hash
	if kind == "pool" {
		sc = r36Install(t, w, src, "owner", gtU("S", 100000))
		w.must(sc, "Register", "A", w.readU(sc, "fee"), nil)
	} else {
		sc = r36Install(t, w, src, "owner")
		w.must(sc, "Freeze", "owner", 0, nil)
	}
	if _, _, err := w.runAt(sc, blk.id, h, "Anchor", "x", 0); err != nil {
		t.Fatalf("anchor: %v", err)
	}
	var err error
	if kind == "pool" {
		_, _, err = w.runAt(sc, p4Later(h, 0x46), h+1, "ProveBlock", "A", 20000, gtU("h", h), gtS("hx", blk.hx), gtU("ntx", blk.ntx))
	} else {
		err = r35Work(w, sc, h+1, "Work", h, blk, blk.ntx)
	}
	if err != nil {
		return nil, fmt.Errorf("%s refused the block: %v", kind, err)
	}
	tag := w.poolTag("A")
	out := map[string]string{}
	keys := []string{fmt.Sprintf("pr%d", h), fmt.Sprintf("tip%d", h)}
	if kind == "pool" {
		e := h / w.readU(sc, "epochlen")
		keys = append(keys, fmt.Sprintf("t%d", h), fmt.Sprintf("W%d_%s", e, tag), fmt.Sprintf("w%d_%s", e, tag), fmt.Sprintf("TW%d", e), fmt.Sprintf("kn%d", e), "outP")
	} else {
		keys = append(keys, fmt.Sprintf("w%d_%s", h/w.readU(sc, "pwin"), tag), "np")
	}
	for _, k := range keys {
		out[k] = fmt.Sprintf("%v", w.read(sc, k))
	}
	return out, nil
}

// r36HF4Compare: both versions accepted, identical stored state, A credited 9 times.
func r36HF4Compare(t *testing.T, kind, src string, h uint64) error {
	t.Helper()
	w := gtNew(t, "A")
	tag := w.poolTag("A")
	b3 := p4Synth10(t, h, v34Rep(tag, 9), 4000, make([]byte, 32), 0)
	if b3.raw[0] != 3 {
		t.Fatalf("base block Major_Version %d, want 3", b3.raw[0])
	}
	v3 := r36WithMajor(t, b3, 3)
	v4 := r36WithMajor(t, b3, 4)
	s3, err := r36ProveState(t, kind, src, h, v3)
	if err != nil {
		return fmt.Errorf("Major_Version 3: %v", err)
	}
	s4, err := r36ProveState(t, kind, src, h, v4)
	if err != nil {
		return fmt.Errorf("Major_Version 4: %v", err)
	}
	keys := []string{}
	for k := range s3 {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if s3[k] != s4[k] {
			return fmt.Errorf("%s differs: version 3 %q, version 4 %q", k, s3[k], s4[k])
		}
	}
	var cred string
	for _, k := range keys {
		if strings.HasPrefix(k, "w") && strings.HasSuffix(k, tag) {
			cred = s4[k]
		}
	}
	if cred != "9" {
		return fmt.Errorf("A credited %s miniblocks, want 9", cred)
	}
	return nil
}

func TestR36HF4ParserMajorVersion4(t *testing.T) {
	cases := []struct{ name, kind, file, after string }{
		{"gt_pool v4 pproc", "pool", "r34/gt_pool_v4.bas", "Function pproc("},
		{"gt_audit v3.4 wproc", "audit", v34File, "Function wproc("},
		{"gt_audit v3.5 wproc", "audit", r35V35File, "Function wproc("},
	}
	for _, h := range []uint64{r36HF4Height - 1, r36HF4Height + 5} {
		for _, c := range cases {
			if err := r36HF4Compare(t, c.kind, gtCodeV3(t, c.file), h); err != nil {
				t.Fatalf("%s at %d: %v", c.name, h, err)
			}
		}
	}
	t.Logf("HF4: pool v4 pproc, audit v3.4 and v3.5 wproc accept Major_Version 3 and 4 blocks at %d and %d with identical stored state (9 credits)", r36HF4Height-1, r36HF4Height+5)
	// planted: a parser that reads the version byte (refuses anything but 03) must be caught
	caught := 0
	for _, c := range cases {
		src := gtCodeV3(t, c.file)
		anchor := "40 IF SHA3256(b) != id THEN GOTO 900\n"
		fi := strings.Index(src, c.after)
		if fi < 0 || strings.Count(src[fi:], anchor) < 1 {
			t.Fatalf("%s: mutant anchor not found", c.name)
		}
		i := fi + strings.Index(src[fi:], anchor) + len(anchor)
		mut := src[:i] + "45 IF HEX(SUBSTR(b, 0, 1)) != \"03\" THEN GOTO 900\n" + src[i:]
		if err := r36HF4Compare(t, c.kind, mut, r36HF4Height+5); err != nil {
			caught++
			t.Logf("%s version-reading mutant caught: %v", c.name, err)
		} else {
			t.Errorf("%s version-reading mutant NOT caught", c.name)
		}
	}
	t.Logf("HF4 parser: planted defects caught %d/%d", caught, len(cases))
}
