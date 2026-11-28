package dvm

// R36 GT-B162: the gt_audit v3.4 behaviour suite run on the v3.5 CANDIDATE (gametheory/contracts/r35/gt_audit_v35.bas,
// NOT installed). D-21 NON-CONSENSUS: tests only; no DVM semantics, gas table, chain code or contract source is changed,
// and no existing test is edited. v3.5 = v3.4 + hvl(h) + wproc line 115 (the RA1-01 start anchor, TestR35AuditV34RA101
// ShiftedParse) + "ver" 35, so:
//
//   TestR36AuditV35OnlyAnchorDiffers  every v3.4 function is byte-identical in v3.5 except Initialize (ver 35 only) and
//                                     wproc (line 115 only), hvl is the one added function and is gt_pool v4's: every
//                                     v3.4 test of an unchanged function (rounds, Settle, Withdraw, Reclaim, Transfer /
//                                     Accept, SweepAsset, SetParams / SetFees / SetWork / SetMcount) describes v3.5 as is
//   TestR36AuditV35Defaults           ver 35, pw 0, pwin 400, mcount 10; a round posted with the gate off admits anyone
//   TestR36AuditV35SquatAndEfee       e_r = floor(b / maxn) + efee, gs = floor(b / maxn), a full squat costs maxn * efee
//   TestR36AuditV35PowGate            the v3.4 PowGateOn flow (Work, WorkParent, finals never count, epoch window,
//                                     round snapshot of pw) on v3.4 and v3.5 with identical results
//   TestR36AuditV35WorkGuards         the v3.4 WorkGuards refusals on v3.5, identical
//   TestR36AuditV35SetWorkBoundWindow AUD1-01 bound pw <= pwin * (mcount - 1) and the AUD1-02 epoch window on v3.5
//   TestR36AuditV35CreditsAndVersion  AUD1-06 credits follow the tag; AUD1-07 version nibble / final bit on v3.5
//   TestR36AuditV35HeaderAnchor       standard headers prove at every height-varint width (1..5 bytes, both sides of
//                                     each boundary) and at ntx 127 / 128 / 280 on v3.5; the +63-byte synthetic header
//                                     (AUD1-05) and a non-1-byte Minor_Version varint (accepted limit L1) are REFUSED on
//                                     v3.5 by design and still accepted on v3.4
//   TestR36AuditV35GasFigures         Work (9 distinct tags) compute 3,738,800 and install storage 14,285 (cap 20,000,
//                                     target 15,000) measured on v3.5 and stated in gt_audit_v35.md
//   TestR36AuditV35Random             50 seeded random rounds on v3.5: e_r = gs + efee, share == floor(b / nr) >= gs,
//                                     conservation after every call, nothing stuck
//
// Helpers are prefixed "r36v" so they cannot collide.

import (
	"encoding/hex"
	"fmt"
	mrand "math/rand"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
	"golang.org/x/crypto/sha3"
)

// the v3.5 figures (measured by the R36 auditor, re-measured by TestR36AuditV35GasFigures)
const (
	r36vWorkCompute    = 3738800
	r36vInstallStorage = 14285
)

var r36vFiles = []string{v34File, r35V35File}

// r36vRegrow returns blk with its header changed by f (applied to the raw bytes; id and hex recomputed).
func r36vRegrow(blk *plBlock, f func([]byte) []byte) *plBlock {
	raw := f(append([]byte{}, blk.raw...))
	id := sha3.Sum256(raw)
	var blid crypto.Hash
	copy(blid[:], id[:])
	return &plBlock{hx: hex.EncodeToString(raw), id: blid, ntx: blk.ntx, raw: raw}
}

// r36vWork anchors blk at h and proves it with Work at h + 50; returns compute, storage, err.
func r36vWork(w *gtWorld, sc crypto.Hash, blk *plBlock, h uint64, salt byte) (uint64, uint64, error) {
	w.t.Helper()
	if _, _, err := w.runAt(sc, blk.id, h, "Anchor", "other", 0); err != nil {
		w.t.Fatalf("anchor %d: %v", h, err)
	}
	var later crypto.Hash
	later[0], later[1], later[2], later[3] = byte(h), byte(h>>8), byte(h>>16), salt
	return w.runAt(sc, later, h+50, "Work", "other", 20000, gtU("h", h), gtS("hx", blk.hx), gtU("ntx", blk.ntx))
}

func TestR36AuditV35OnlyAnchorDiffers(t *testing.T) {
	f4, f5 := v34Funcs(t, gtCodeV3(t, v34File)), v34Funcs(t, gtCodeV3(t, r35V35File))
	for k, v := range f4 {
		switch k {
		case "Initialize":
			if strings.Replace(v, "88 STORE(\"ver\", 34)\n", "88 STORE(\"ver\", 35)\n", 1) != f5[k] || v == f5[k] {
				t.Fatalf("Initialize differs from v3.4 beyond ver 35")
			}
		case "wproc":
			if strings.Replace(v, "110 LET q = p - 48 * m - 1\n", "110 LET q = p - 48 * m - 1\n115 IF q != 112 + hvl(h) THEN GOTO 900\n", 1) != f5[k] || v == f5[k] {
				t.Fatalf("wproc differs from v3.4 beyond line 115")
			}
		default:
			if f5[k] != v {
				t.Fatalf("%s differs from v3.4", k)
			}
		}
	}
	for k := range f5 {
		if _, ok := f4[k]; !ok && k != "hvl" {
			t.Fatalf("unexpected new function %s", k)
		}
	}
	pv4 := v34Funcs(t, gtCodeV3(t, "r34/gt_pool_v4.bas"))
	if f5["hvl"] == "" || f5["hvl"] != pv4["hvl"] {
		t.Fatalf("hvl is not gt_pool v4's")
	}
	b, _ := os.ReadFile("../gametheory/contracts/r35/gt_audit_v35.bas")
	if strings.Contains(string(b), "/*") {
		t.Fatalf("v3.5 carries a /* */ comment (GT-B80: comments go to the sidecar)")
	}
	t.Logf("v3.5: %d of %d v3.4 functions byte-identical, Initialize (ver 35) and wproc (line 115) changed, hvl = gt_pool v4's added", len(f4)-2, len(f4))
}

func TestR36AuditV35Defaults(t *testing.T) {
	w, sc := v34Ready(t, r35V35File, 16, 0, "A")
	if w.readU(sc, "ver") != 35 || w.readU(sc, "pw") != 0 || w.readU(sc, "pwin") != 400 || w.readU(sc, "mcount") != 10 {
		t.Fatalf("ver %d pw %d pwin %d mcount %d", w.readU(sc, "ver"), w.readU(sc, "pw"), w.readU(sc, "pwin"), w.readU(sc, "mcount"))
	}
	w.at(apStart)
	a := w.apPost(sc, apFund, apAns("g"), "s")
	if w.readU(sc, w.apKey(a, "pw")) != 0 {
		t.Fatalf("p+pw %d", w.readU(sc, w.apKey(a, "pw")))
	}
	w.r3pEnter(sc, a, "A", apAns("g"))
	if w.readU(sc, w.apEKey(a, 0, "wc")) != 0 {
		t.Fatalf("wc recorded with the gate off")
	}
}

func TestR36AuditV35SquatAndEfee(t *testing.T) {
	const maxn = 16
	good := apAns("good")
	for _, b := range []uint64{100000, 100001} {
		for _, efee := range []uint64{1000, 1} {
			sy := r33Names("Q", maxn)
			w, sc := v34Ready(t, r35V35File, maxn, efee, append(sy, "honest", "other")...)
			w.at(apStart)
			a := w.apPost(sc, b, good, "pepper")
			e, gs := w.r3pE(sc, a), w.readU(sc, w.apKey(a, "gs"))
			if e != b/maxn+efee || gs != b/maxn {
				t.Fatalf("v3.5 b %d efee %d: e_r %d gs %d", b, efee, e, gs)
			}
			for _, nm := range sy {
				w.r3pEnter(sc, a, nm, good)
			}
			w.at(205)
			w.mustFail(sc, "Enter", "honest", apBond+e, nil, "round squatted",
				gtU("a", a), gtS("commit", apAuditorCommit(good, a, "s-honest", w.gtAuditAddr("honest"))))
			w.at(221)
			w.apSponsor(sc, a, good, "pepper")
			w.at(241)
			for j, nm := range sy {
				w.apReveal(sc, a, uint64(j), nm, good)
			}
			w.at(261)
			w.must(sc, "Settle", "other", 0, nil, gtU("a", a))
			share := w.readU(sc, w.apKey(a, "share"))
			var out uint64
			for j, nm := range sy {
				w.must(sc, "Withdraw", nm, 0, nil, gtU("a", a), gtU("j", uint64(j)))
				w.deroIs(nm, apBond+share)
				out += apBond + share
			}
			w.apAuditConserve(sc, "after the squat")
			if net := int64(maxn)*int64(apBond+e) - int64(out); net != int64(maxn)*int64(efee) {
				t.Fatalf("v3.5 b %d efee %d: squat cost %d, want maxn * efee", b, efee, net)
			}
		}
	}
	// a full honest round nets exactly -efee
	hs := r33Names("H", 16)
	w, sc, a, _ := v34Round(t, r35V35File, 16, 100001, 1000, hs, nil, good, v34All(hs, good))
	if int64(w.readU(sc, w.apKey(a, "share")))-int64(w.r3pE(sc, a)) != -1000 {
		t.Fatalf("v3.5 full honest net is not -efee")
	}
	t.Logf("v3.5: e_r = floor(b/maxn) + efee, a full squat costs maxn * efee, a full honest round nets -efee (as v3.4)")
}

// TestR36AuditV35PowGate is TestR34V34PowGateOn on both versions; every observation must be identical.
func TestR36AuditV35PowGate(t *testing.T) {
	obs := map[string]string{}
	for _, file := range r36vFiles {
		names := []string{"A", "B", "C", "D", "E"}
		w, sc := v34Ready(t, file, 8, 1, append(names, "other")...)
		tag := map[string]string{}
		for _, n := range names {
			tag[n] = w.poolTag(n)
		}
		base := r33LoadBlocks(t)[0]
		var log []string
		w.at(apStart)
		a0 := w.apPost(sc, apFund, apAns("g"), "s")
		w.mustFail(sc, "SetWork", "A", 0, nil, "owner only", gtU("pw", 5))
		w.mustFail(sc, "SetWork", "owner", 0, nil, "pw bound", gtU("pw", 1000001))
		w.must(sc, "SetWork", "owner", 0, nil, gtU("pw", 5))
		a1 := w.apPost(sc, apFund, apAns("g"), "s1")
		w.r3pEnter(sc, a0, "A", apAns("g"))
		cm := func(n string, a uint64) rpc.Argument {
			return gtS("commit", apAuditorCommit(apAns("g"), a, "s-"+n, w.gtAuditAddr(n)))
		}
		w.mustFail(sc, "Enter", "A", apBond+w.r3pE(sc, a1), nil, "no credits", gtU("a", a1), cm("A", a1))
		parent := v34Block(t, base, 150, append([]string{tag["B"]}, v34Rep(tag["C"], 8)...), tag["C"], make([]byte, 32))
		child := v34Block(t, base, 151, append(v34Rep(tag["A"], 5), v34Rep(tag["B"], 4)...), tag["A"], parent.id[:])
		if err := v34Prove(w, sc, child, 151, false); err != nil {
			t.Fatalf("%s Work: %v", file, err)
		}
		log = append(log, fmt.Sprintf("after Work A %d B %d", w.readU(sc, "w0_"+tag["A"]), w.readU(sc, "w0_"+tag["B"])))
		w.must(sc, "Enter", "A", apBond+w.r3pE(sc, a1), nil, gtU("a", a1), cm("A", a1))
		w.mustFail(sc, "Enter", "B", apBond+w.r3pE(sc, a1), nil, "4 < pw", gtU("a", a1), cm("B", a1))
		if err := v34Prove(w, sc, child, 151, false); err == nil {
			t.Fatalf("%s: the same block proven twice", file)
		}
		if err := v34Prove(w, sc, parent, 150, true); err != nil {
			t.Fatalf("%s WorkParent: %v", file, err)
		}
		log = append(log, fmt.Sprintf("after WorkParent B %d C %d", w.readU(sc, "w0_"+tag["B"]), w.readU(sc, "w0_"+tag["C"])))
		w.must(sc, "Enter", "B", apBond+w.r3pE(sc, a1), nil, gtU("a", a1), cm("B", a1))
		w.must(sc, "Enter", "C", apBond+w.r3pE(sc, a1), nil, gtU("a", a1), cm("C", a1))
		w.must(sc, "SetWork", "owner", 0, nil, gtU("pw", 0))
		w.mustFail(sc, "Enter", "D", apBond+w.r3pE(sc, a1), nil, "round gate kept after SetWork(0)", gtU("a", a1), cm("D", a1))
		w.must(sc, "SetWork", "owner", 0, nil, gtU("pw", 5))
		w.at(900)
		a2 := w.readU(sc, "na")
		w.must(sc, "Post", "owner", apFund, nil, gtU("task", 1), gtU("from", 150), gtU("upto", 899), gtS("commit", apSponsorCommit(apAns("g"), a2, "s2")))
		w.mustFail(sc, "Enter", "C", apBond+w.r3pE(sc, a2), nil, "credits older than the window", gtU("a", a2), cm("C", a2))
		fresh := v34Block(t, base, 450, v34Rep(tag["E"], 9), tag["E"], make([]byte, 32))
		if err := v34Prove(w, sc, fresh, 450, false); err != nil {
			t.Fatalf("%s Work 450: %v", file, err)
		}
		w.at(905)
		w.must(sc, "Enter", "E", apBond+w.r3pE(sc, a2), nil, gtU("a", a2), cm("E", a2))
		w.apAuditConserve(sc, "after the gated entries")
		log = append(log, fmt.Sprintf("wc %d %d %d E %d np %d", w.readU(sc, w.apEKey(a1, 0, "wc")), w.readU(sc, w.apEKey(a1, 1, "wc")),
			w.readU(sc, w.apEKey(a1, 2, "wc")), w.readU(sc, "w1_"+tag["E"]), w.readU(sc, "np")))
		obs[file] = strings.Join(log, "; ")
	}
	want := "after Work A 5 B 4; after WorkParent B 5 C 8; wc 5 5 8 E 9 np 3"
	if obs[v34File] != want || obs[r35V35File] != want {
		t.Fatalf("PoW gate observations differ:\n v3.4 %s\n v3.5 %s\n want %s", obs[v34File], obs[r35V35File], want)
	}
	t.Logf("PoW gate identical on v3.4 and v3.5: %s", want)
}

func TestR36AuditV35WorkGuards(t *testing.T) {
	w, sc := v34Ready(t, r35V35File, 8, 1, "A", "other")
	base := r33LoadBlocks(t)[0]
	tg := w.poolTag("A")
	blk := v34Block(t, base, 151, v34Rep(tg, 9), tg, make([]byte, 32))
	var later crypto.Hash
	later[0] = 0x51
	try := func(h, at uint64, hx string, ntx uint64) error {
		_, _, err := w.runAt(sc, later, at, "Work", "other", 20000, gtU("h", h), gtS("hx", hx), gtU("ntx", ntx))
		return err
	}
	if try(151, 160, blk.hx, 1) == nil {
		t.Fatalf("a block that was never anchored was proven")
	}
	if _, _, err := w.runAt(sc, blk.id, 151, "Anchor", "other", 0); err != nil {
		t.Fatal(err)
	}
	tam := append([]byte{}, blk.raw...)
	tam[len(tam)-1] ^= 1
	for _, c := range []struct {
		h, at uint64
		hx    string
		ntx   uint64
		why   string
	}{{151, 160, hex.EncodeToString(tam), 1, "tampered bytes"}, {151, 151, blk.hx, 1, "proof in the anchored block itself"},
		{151, 160, blk.hx, 2, "wrong tx count"}, {151, 160, blk.hx, 0, "claimed tx count 0"}, {151, 160, blk.hx, 281, "ntx above maxtx"}} {
		if try(c.h, c.at, c.hx, c.ntx) == nil {
			t.Fatalf("v3.5: %s accepted", c.why)
		}
	}
	wrongH := v34Block(t, base, 152, v34Rep(tg, 9), tg, make([]byte, 32))
	if _, _, err := w.runAt(sc, wrongH.id, 151, "Anchor", "other", 0); err != nil {
		t.Fatal(err)
	}
	if try(151, 160, wrongH.hx, 1) == nil {
		t.Fatalf("miniblocks of another height accepted")
	}
	if _, _, err := w.runAt(sc, blk.id, 151, "Anchor", "other", 0); err != nil {
		t.Fatal(err)
	}
	if err := w.callAt(sc, 160, "Work", "other", 1, gtU("h", 151), gtS("hx", blk.hx), gtU("ntx", 1)); err == nil {
		t.Fatalf("Work with a DERO deposit accepted")
	}
	if err := try(151, 160, blk.hx, 1); err != nil {
		t.Fatalf("v3.5 refused the valid proof: %v", err)
	}
	if w.readU(sc, "w0_"+tg) != 9 || w.readU(sc, "np") != 1 {
		t.Fatalf("credits %d np %d", w.readU(sc, "w0_"+tg), w.readU(sc, "np"))
	}
	if try(151, 161, blk.hx, 1) == nil {
		t.Fatalf("second proof of the same block accepted")
	}
	if _, _, err := w.runAt(sc, later, 170, "WorkParent", "other", 20000, gtU("h", 140), gtS("hx", blk.hx), gtU("ntx", 1)); err == nil {
		t.Fatalf("WorkParent without a proven child accepted")
	}
	w.at(170)
	w.mustFail(sc, "SetMcount", "owner", 0, nil, "after the first proof", gtU("n", 9))
	t.Logf("v3.5 Work guards: unanchored, tampered, h >= height, wrong ntx (2, 0), ntx > maxtx, other height, DERO, double proof, orphan parent refused; the valid proof credits 9")
}

func TestR36AuditV35SetWorkBoundWindow(t *testing.T) {
	w, sc := v34Ready(t, r35V35File, 8, 1, "A", "other")
	base := r33LoadBlocks(t)[0]
	tg := w.poolTag("A")
	for _, pw := range []uint64{1000000, 7201, 3601} {
		w.mustFail(sc, "SetWork", "owner", 0, nil, "pw above pwin * (mcount - 1)", gtU("pw", pw))
	}
	w.must(sc, "SetWork", "owner", 0, nil, gtU("pw", 3600))
	for h := uint64(800); h < 1200; h++ {
		if err := v34Prove(w, sc, v34Block(t, base, h, v34Rep(tg, 9), tg, make([]byte, 32)), h, false); err != nil {
			t.Fatalf("Work %d: %v", h, err)
		}
	}
	if c := w.readU(sc, "w2_"+tg); c != 3600 {
		t.Fatalf("credits epoch 2 %d, want 3600", c)
	}
	a := ra1xPostAt(w, sc, 1200, apAns("g"), "s")
	w.must(sc, "Enter", "A", apBond+w.r3pE(sc, a), nil, gtU("a", a), ra1xCommit(w, "A", apAns("g"), a))
	if w.readU(sc, w.apEKey(a, 0, "wc")) != 3600 {
		t.Fatalf("wc %d", w.readU(sc, w.apEKey(a, 0, "wc")))
	}
	// AUD1-02 window: one block at 400 counts for rounds posted at 800..1199, none at 1200
	w2, sc2 := v34Ready(t, r35V35File, 8, 1, "A", "other")
	tg2 := w2.poolTag("A")
	if err := v34Prove(w2, sc2, v34Block(t, base, 400, v34Rep(tg2, 9), tg2, make([]byte, 32)), 400, false); err != nil {
		t.Fatal(err)
	}
	w2.must(sc2, "SetWork", "owner", 0, nil, gtU("pw", 9))
	for _, h := range []uint64{800, 1199} {
		a := ra1xPostAt(w2, sc2, h, apAns("g"), "s")
		w2.must(sc2, "Enter", "A", apBond+w2.r3pE(sc2, a), nil, gtU("a", a), ra1xCommit(w2, "A", apAns("g"), a))
	}
	late := ra1xPostAt(w2, sc2, 1200, apAns("g"), "s")
	w2.mustFail(sc2, "Enter", "A", apBond+w2.r3pE(sc2, late), nil, "epoch 3 reads epochs 3 and 2 only", gtU("a", late), ra1xCommit(w2, "A", apAns("g"), late))
	w2.apAuditConserve(sc2, "window")
	t.Logf("v3.5 AUD1-01/02: SetWork bound 3600 attainable (400 proofs, all 3600 credits enter at 1200); window 800..1199 for a block at 400")
}

func TestR36AuditV35CreditsAndVersion(t *testing.T) {
	w, sc := v34Ready(t, r35V35File, 8, 1, "A", "B", "other")
	base := r33LoadBlocks(t)[0]
	tg := w.poolTag("A")
	if err := v34Prove(w, sc, v34Block(t, base, 151, v34Rep(tg, 9), tg, make([]byte, 32)), 151, false); err != nil {
		t.Fatal(err)
	}
	if w.readU(sc, "w0_"+tg) != 9 {
		t.Fatalf("A credits %d", w.readU(sc, "w0_"+tg))
	}
	if _, ok := w.vOptU(sc, "w0_"+w.poolTag("B")); ok {
		t.Fatalf("B credited")
	}
	h := uint64(160)
	for hi := 0; hi < 16; hi++ {
		vb := byte(hi<<4 | 1)
		blk := ra1xRebuild(v34Block(t, base, h, v34Rep(tg, 9), tg, make([]byte, 32)), 0, vb)
		before := w.readU(sc, "w0_"+tg)
		if err := v34Prove(w, sc, blk, h, false); err != nil {
			t.Fatalf("version byte %02x refused: %v", vb, err)
		}
		want := uint64(9)
		if vb&0x20 != 0 {
			want = 8
		}
		if w.readU(sc, "w0_"+tg)-before != want {
			t.Fatalf("version byte %02x: +%d credits, want +%d", vb, w.readU(sc, "w0_"+tg)-before, want)
		}
		h++
	}
	for _, vb := range []byte{0x02, 0x42, 0x00, 0x4f} {
		if err := v34Prove(w, sc, ra1xRebuild(v34Block(t, base, h, v34Rep(tg, 9), tg, make([]byte, 32)), 3, vb), h, false); err == nil {
			t.Fatalf("miniblock version byte %02x accepted", vb)
		}
		h++
	}
	t.Logf("v3.5 AUD1-06/07: credits follow the tag; 16 version-1 bytes credit iff bit 0x20 is clear; versions 2, 0, 15 refused")
}

// TestR36AuditV35HeaderAnchor: the start anchor q == 112 + hvl(h) on standard headers of every height-varint width,
// at the tx-count varint boundary and at maxtx, and its refusal of a non-standard header (the AUD1-05 +63-byte growth,
// a 2-byte Minor_Version varint = accepted limit L1), against v3.4 which credits all of them.
func TestR36AuditV35HeaderAnchor(t *testing.T) {
	base := r33LoadBlocks(t)[0]
	nine := func(w *gtWorld) []string {
		tags := make([]string, 9)
		for i := range tags {
			tags[i] = w.poolTag("other")[:14] + []string{"10", "11", "12", "13", "14", "15", "16", "17", "18"}[i]
		}
		return tags
	}
	synth := func(w *gtWorld, h uint64, ntx int) *plBlock {
		tags := nine(w)
		return p3Synth(t, base, h, append(append([]string{}, tags...), tags[0]), []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
			[]bool{false, false, false, false, false, false, false, false, false, true}, make([]byte, 32), ntx)
	}
	for _, file := range r36vFiles {
		v35 := file == r35V35File
		// heights on each side of every varint width boundary (hvl 1..5), ntx 1
		for i, h := range []uint64{150, 127, 128, 16383, 16384, 2097151, 2097152, 268435455, 268435456, 7930647, 12345678} {
			w, sc := v34Ready(t, file, 8, 1, "other")
			if _, _, err := r36vWork(w, sc, synth(w, h, 1), h, byte(i)); err != nil {
				t.Fatalf("%s: standard header at h %d refused: %v", file, h, err)
			}
			if w.readU(sc, fmt.Sprintf("w%d_%s", h/400, nine(w)[0])) != 1 {
				t.Fatalf("%s h %d: not credited", file, h)
			}
		}
		// the tx-count varint boundary and maxtx
		w, sc := v34Ready(t, file, 8, 1, "other")
		for i, ntx := range []int{127, 128, 280} {
			h := uint64(150 + i)
			gc, gs, err := r36vWork(w, sc, synth(w, h, ntx), h, 0x77)
			if err != nil {
				t.Fatalf("%s ntx %d refused: %v", file, ntx, err)
			}
			if gc >= vComputeLimit || gs > vStorageLimit {
				t.Fatalf("%s ntx %d gas %d / %d", file, ntx, gc, gs)
			}
			t.Logf("%-22s Work ntx %d: compute %d storage %d (headroom %d)", file, ntx, gc, gs, vStorageLimit-gs)
		}
		// non-standard headers: +63 bytes after byte 0 (AUD1-05 worst-case growth), a 2-byte Minor_Version varint (L1)
		for i, c := range []struct {
			why string
			f   func([]byte) []byte
		}{
			{"header +63", func(r []byte) []byte {
				return append(append(append([]byte{}, r[:1]...), make([]byte, 63)...), r[1:]...)
			}},
			{"Minor_Version as a 2-byte varint", func(r []byte) []byte {
				return append(append(append([]byte{}, r[:1]...), r[1]|0x80, 0x00), r[2:]...)
			}},
			{"header +1 (minor version 128)", func(r []byte) []byte { return append(append(append([]byte{}, r[:1]...), 0x80, 0x01), r[2:]...) }},
		} {
			w, sc := v34Ready(t, file, 8, 1, "other")
			h := uint64(160 + i)
			blk := r36vRegrow(synth(w, h, 280), c.f)
			_, gs, err := r36vWork(w, sc, blk, h, 0x63)
			if v35 && err == nil {
				t.Fatalf("v3.5 accepted a non-standard header (%s)", c.why)
			}
			if !v35 && (err != nil || gs > vStorageLimit) {
				t.Fatalf("v3.4 refused %s (%v) or storage %d above the cap", c.why, err, gs)
			}
			t.Logf("%-22s %s, ntx 280: err %v", file, c.why, err)
		}
	}
	t.Logf("start anchor: standard headers prove on v3.5 at heights 127..268435456 (hvl 1..5) and ntx 127/128/280; +63, a 2-byte Minor_Version and minor 128 are refused on v3.5 (L1, fails closed) and credited on v3.4")
}

// r36vMD reads the v3.5 sidecar.
func r36vMD(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../gametheory/contracts/r35/gt_audit_v35.md")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestR36AuditV35GasFigures: TestR34V34GasBudget on v3.5 (4 blocks x 9 distinct tags, maxn 32 worst-case Settle with
// the gate on) and the install storage; the figures equal the constants and the sidecar states them.
func TestR36AuditV35GasFigures(t *testing.T) {
	users := r33Names("g", 32)
	w, sc := v34Ready(t, r35V35File, 32, 1, append(users, "other")...)
	inst := w.gas[r35V35File+":Initialize"]
	base := r33LoadBlocks(t)[0]
	var work [2]uint64
	for k := 0; k < 4; k++ {
		tags := make([]string, 9)
		for i := range tags {
			tags[i] = w.poolTag(users[(9*k+i)%32])
		}
		blk := v34Block(t, base, uint64(140+k), tags, tags[0], make([]byte, 32))
		if err := v34Prove(w, sc, blk, uint64(140+k), false); err != nil {
			t.Fatalf("Work %d: %v", k, err)
		}
		if g := w.gas["proof:Work"]; g[0] > work[0] {
			work = g
		}
	}
	w.must(sc, "SetWork", "owner", 0, nil, gtU("pw", 1))
	w.at(apStart)
	good := apAns("good")
	a := w.apPost(sc, apFund, good, "pepper")
	for j, u := range users {
		an := apAns("d" + u)
		if j%2 == 0 {
			an = good
		}
		w.r3pEnter(sc, a, u, an)
	}
	w.at(221)
	w.apSponsor(sc, a, good, "pepper")
	w.at(241)
	for j, u := range users {
		an := apAns("d" + u)
		if j%2 == 0 {
			an = good
		}
		w.apReveal(sc, a, uint64(j), u, an)
	}
	w.at(261)
	w.must(sc, "Settle", "other", 0, nil, gtU("a", a))
	w.must(sc, "Withdraw", users[0], 0, nil, gtU("a", a), gtU("j", 0))
	w.apAuditConserve(sc, "gas world")
	vGas(t, w, r35V35File)
	t.Logf("v3.5 Work (9 distinct tags): compute %d storage %d; install storage %d; Settle %v; Enter (gated) %v", work[0], work[1], inst[1],
		w.gas[r35V35File+":Settle"], w.gas[r35V35File+":Enter"])
	if work[0] != r36vWorkCompute || inst[1] != r36vInstallStorage {
		t.Fatalf("v3.5 figures moved: Work compute %d (want %d), install storage %d (want %d)", work[0], r36vWorkCompute, inst[1], r36vInstallStorage)
	}
	if inst[1] > r34InstallTarget[v34File] || work[1] > vStorageLimit || work[0] >= vComputeLimit {
		t.Fatalf("v3.5 above a limit: install %d, Work %v", inst[1], work)
	}
	md := r36vMD(t)
	for _, s := range []string{r34Comma(r36vWorkCompute), r34Comma(r36vInstallStorage), "20,000"} {
		if !strings.Contains(md, s) {
			t.Fatalf("gt_audit_v35.md does not state %s", s)
		}
	}
	if !regexp.MustCompile(`(?m)^.*\bL1\b.*(Minor_Version|varint)`).MatchString(md) {
		t.Fatalf("gt_audit_v35.md does not state the accepted limit L1")
	}
}

// TestR36AuditV35Random is TestR34V34Random on v3.5.
func TestR36AuditV35Random(t *testing.T) {
	rng := mrand.New(mrand.NewSource(3535))
	names := r33Names("R", 32)
	for it := 0; it < 50; it++ {
		maxn := uint64(1 + rng.Intn(32))
		b := uint64(1 + rng.Intn(300000))
		efee := uint64(1 + rng.Intn(2000))
		n := 1 + rng.Intn(int(maxn))
		w, sc := v34Ready(t, r35V35File, maxn, efee, append(append([]string{}, names...), "other")...)
		w.at(apStart)
		good := apAns("good")
		a := w.apPost(sc, b, good, "pepper")
		e, gs := w.r3pE(sc, a), w.readU(sc, w.apKey(a, "gs"))
		if gs != b/maxn || e != gs+efee {
			t.Fatalf("it %d: gs %d e_r %d", it, gs, e)
		}
		kind, ans := make([]int, n), make([]string, n)
		w.at(210)
		for j := 0; j < n; j++ {
			kind[j], ans[j] = rng.Intn(3), good
			if kind[j] == 1 {
				ans[j] = apAns("junk" + names[j])
			}
			w.r3pEnter(sc, a, names[j], ans[j])
			w.apAuditConserve(sc, "Enter")
		}
		if rng.Intn(4) != 0 {
			w.at(240)
			w.apSponsor(sc, a, good, "pepper")
		}
		w.at(260)
		nr := 0
		for j := 0; j < n; j++ {
			if kind[j] != 2 {
				w.apReveal(sc, a, uint64(j), names[j], ans[j])
				nr++
			}
		}
		w.at(261)
		w.must(sc, "Settle", "other", 0, nil, gtU("a", a))
		w.apAuditConserve(sc, "Settle")
		share, paid := w.readU(sc, w.apKey(a, "share")), w.readU(sc, w.apKey(a, "nw"))
		if nr > 0 && paid > 0 && (share < gs || share != b/uint64(nr)) {
			t.Fatalf("it %d: share %d gs %d nr %d", it, share, gs, nr)
		}
		for j := 0; j < n; j++ {
			if w.readU(sc, w.apEKey(a, uint64(j), "cr")) > 0 {
				w.must(sc, "Withdraw", names[j], 0, nil, gtU("a", a), gtU("j", uint64(j)))
				w.mustFail(sc, "Withdraw", names[j], 0, nil, "twice", gtU("a", a), gtU("j", uint64(j)))
			}
		}
		if w.readU(sc, w.apKey(a, "sb")) > 0 {
			w.must(sc, "Reclaim", "owner", 0, nil, gtU("a", a))
		}
		if held := w.held(sc, crypto.ZEROHASH); held != w.readU(sc, "burned") {
			t.Fatalf("it %d: SC holds %d, burned %d", it, held, w.readU(sc, "burned"))
		}
	}
	t.Logf("v3.5: 50 random rounds, e_r = gs + efee, share >= gs and == floor(b/nr), conservation exact, nothing stuck")
}
