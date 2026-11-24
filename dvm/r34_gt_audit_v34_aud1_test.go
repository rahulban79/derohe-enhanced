package dvm

// R34 closure, independent audit round 1 of gt_audit v3.4 (gametheory/contracts/r34/gt_audit_v34.bas, sidecar
// gt_audit_v34.md "AUDIT ROUND 1"). Tests only (D-21 non-consensus). The auditor's proofs of concept, turned into
// regression tests: a FIXED finding is asserted as the fixed behaviour; an ACCEPTED finding (a stated limit) is
// asserted as the exact bound the sidecar states. Helpers are prefixed "ra1x" so they cannot collide.
//
//   AUD1-01 FIXED     SetWork bound pw <= pwin * (mcount - 1): every allowed pw is attainable at any Post height
//   AUD1-02 ACCEPTED  epoch-aligned window (pwin .. 2 * pwin - 1 blocks back), credits not consumed
//   AUD1-03 ACCEPTED  a wrong sponsor costs each honest revealer exactly gs + efee, never its bond
//   AUD1-04 FIXED     v3.4 answers are bound to (SCID, round): a copied reveal of another deployment is a dissent
//   AUD1-05 ACCEPTED  Work at maxtx 280 fits the 20,000 storage cap with the worst-case header growth
//   AUD1-06 ACCEPTED  credits follow the miniblock tag (hashrate), never the miniblock KeyHash
//   AUD1-07 FIXED     a miniblock version other than 1 refuses the proof; finals = bit 0x20 exactly
//   AUD1-08 FIXED     two-step owner transfer (Transfer / Accept, gt_beacon's code byte for byte)
//   AUD1-09 ACCEPTED  stray assets are kept and only the owner sweeps them; DERO can never be swept

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"regexp"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
	"golang.org/x/crypto/sha3"
)

func ra1xCommit(w *gtWorld, n, ans string, a uint64) rpc.Argument {
	return gtS("commit", apAuditorCommit(ans, a, "s-"+n, w.gtAuditAddr(n)))
}

// ra1xPostAt posts a round at height h (task 1, from 150, upto h-1).
func ra1xPostAt(w *gtWorld, sc crypto.Hash, h uint64, ans, salt string) uint64 {
	w.t.Helper()
	w.at(h)
	a := w.readU(sc, "na")
	w.must(sc, "Post", "owner", apFund, nil, gtU("task", 1), gtU("from", 150), gtU("upto", h-1), gtS("commit", apSponsorCommit(ans, a, salt)))
	return a
}

// ra1xBind is gtlib.audit_answer_v34: HEX(SHA256(digest + ":" + scid + ":" + ITOA(a))).
func ra1xBind(digest, scid string, a uint64) string {
	h := sha256.Sum256([]byte(digest + ":" + scid + ":" + apU(a)))
	return hex.EncodeToString(h[:])
}

// ra1xRebuild returns blk with miniblock i's version byte set to vb (id and hex recomputed).
func ra1xRebuild(blk *plBlock, i int, vb byte) *plBlock {
	raw := append([]byte{}, blk.raw...)
	p := len(raw) - 32*int(blk.ntx) - 1
	if blk.ntx > 127 {
		p--
	}
	q := p - 48*10 - 1
	raw[q+1+48*i] = vb
	id := sha3.Sum256(raw)
	var blid crypto.Hash
	copy(blid[:], id[:])
	return &plBlock{hx: hex.EncodeToString(raw), id: blid, ntx: blk.ntx, raw: raw}
}

// AUD1-01 FIXED. SetWork refuses pw above pwin * (mcount - 1) = 3,600 (ONE full epoch of non-final miniblocks;
// 1,000,000 and 7,201 were accepted before). The bound is attainable wherever Post falls: a round posted at the FIRST
// block of an epoch (the worst case, its own epoch holds nothing yet) reads the complete epoch before it, and a tag
// holding every non-final miniblock of that epoch (3,600) enters at pw 3,600. SetMcount is refused while pw != 0, so
// the bound cannot be moved under a set gate.
func TestR34CAuditR1SetWorkBound(t *testing.T) {
	w, sc := v34Ready(t, v34File, 8, 1, "A", "other")
	base := r33LoadBlocks(t)[0]
	tg := w.poolTag("A")
	for _, pw := range []uint64{1000000, 7201, 7200, 3601} {
		w.mustFail(sc, "SetWork", "owner", 0, nil, "pw above pwin * (mcount - 1)", gtU("pw", pw))
	}
	w.must(sc, "SetWork", "owner", 0, nil, gtU("pw", 3600))
	if w.readU(sc, "pw") != 3600 {
		t.Fatalf("pw %d", w.readU(sc, "pw"))
	}
	for h := uint64(800); h < 1200; h++ { // every block of epoch 2, all 9 non-final miniblocks tagged A
		if err := v34Prove(w, sc, v34Block(t, base, h, v34Rep(tg, 9), tg, make([]byte, 32)), h, false); err != nil {
			t.Fatalf("Work %d: %v", h, err)
		}
	}
	if c := w.readU(sc, "w2_"+tg); c != 3600 {
		t.Fatalf("credits epoch 2 %d, want 3600", c)
	}
	a := ra1xPostAt(w, sc, 1200, apAns("g"), "s") // first block of epoch 3: wcred = w3 (0) + w2 (3600)
	w.must(sc, "Enter", "A", apBond+w.r3pE(sc, a), nil, gtU("a", a), ra1xCommit(w, "A", apAns("g"), a))
	if w.readU(sc, w.apEKey(a, 0, "wc")) != 3600 {
		t.Fatalf("wc %d", w.readU(sc, w.apEKey(a, 0, "wc")))
	}
	// SetMcount moves the bound: refused while a gate is set; with mcount 5 the bound is 400 * 4 = 1,600
	w2, sc2 := v34Ready(t, v34File, 8, 1, "A")
	w2.must(sc2, "SetWork", "owner", 0, nil, gtU("pw", 5))
	w2.mustFail(sc2, "SetMcount", "owner", 0, nil, "pw != 0", gtU("n", 5))
	w2.must(sc2, "SetWork", "owner", 0, nil, gtU("pw", 0))
	w2.must(sc2, "SetMcount", "owner", 0, nil, gtU("n", 5))
	w2.mustFail(sc2, "SetWork", "owner", 0, nil, "above 400 * 4", gtU("pw", 1601))
	w2.must(sc2, "SetWork", "owner", 0, nil, gtU("pw", 1600))
	w2.must(sc2, "SetWork", "owner", 0, nil, gtU("pw", 0))
	w2.must(sc2, "SetMcount", "owner", 0, nil, gtU("n", 1))
	w2.mustFail(sc2, "SetWork", "owner", 0, nil, "mcount 1: no non-final miniblock, only pw 0", gtU("pw", 1))
	t.Logf("AUD1-01 FIXED: SetWork 1000000 / 7201 / 7200 / 3601 refused, 3600 stored; a tag with all 3600 credits of epoch 2 enters a round posted at 1200 (first block of epoch 3); SetMcount refused while pw != 0; mcount 5 bound 1600")
}

// AUD1-02 ACCEPTED (stated limit, sidecar "What it prices"). The window is epoch-aligned: one block at height 400
// counts for a round posted 799 blocks later (1199) and for none posted at 1200; credits are not consumed, so the same
// 9 credits enter every concurrent round. Bound asserted: per round at most floor(C / pw) identities, window length
// between pwin and 2 * pwin - 1 blocks.
func TestR34CAuditR1GateWindowSkew(t *testing.T) {
	w, sc := v34Ready(t, v34File, 8, 1, "A", "other")
	base := r33LoadBlocks(t)[0]
	tg := w.poolTag("A")
	blk := v34Block(t, base, 400, v34Rep(tg, 9), tg, make([]byte, 32)) // first block of epoch 1
	if err := v34Prove(w, sc, blk, 400, false); err != nil {
		t.Fatal(err)
	}
	w.must(sc, "SetWork", "owner", 0, nil, gtU("pw", 9))
	for _, h := range []uint64{800, 1000, 1199} {
		a := ra1xPostAt(w, sc, h, apAns("g"), "s")
		w.must(sc, "Enter", "A", apBond+w.r3pE(sc, a), nil, gtU("a", a), ra1xCommit(w, "A", apAns("g"), a))
	}
	for i := 0; i < 4; i++ {
		a := ra1xPostAt(w, sc, 1199, apAns("g"), "c")
		w.must(sc, "Enter", "A", apBond+w.r3pE(sc, a), nil, gtU("a", a), ra1xCommit(w, "A", apAns("g"), a))
	}
	if w.readU(sc, "w1_"+tg) != 9 {
		t.Fatalf("credits consumed: %d", w.readU(sc, "w1_"+tg))
	}
	late := ra1xPostAt(w, sc, 1200, apAns("g"), "s")
	w.mustFail(sc, "Enter", "A", apBond+w.r3pE(sc, late), nil, "epoch 3 reads epochs 3 and 2 only",
		gtU("a", late), ra1xCommit(w, "A", apAns("g"), late))
	// per round: 9 credits at pw 5 field one identity, never two (credits are per tag; a second key has none)
	w.must(sc, "SetWork", "owner", 0, nil, gtU("pw", 5))
	a := ra1xPostAt(w, sc, 1199, apAns("g"), "p")
	w.must(sc, "Enter", "A", apBond+w.r3pE(sc, a), nil, gtU("a", a), ra1xCommit(w, "A", apAns("g"), a))
	w.mustFail(sc, "Enter", "A", apBond+w.r3pE(sc, a), nil, "one slot per key", gtU("a", a), ra1xCommit(w, "A", apAns("g"), a))
	w.mustFail(sc, "Enter", "other", apBond+w.r3pE(sc, a), nil, "no credits of its own", gtU("a", a), ra1xCommit(w, "other", apAns("g"), a))
	w.apAuditConserve(sc, "after the gated entries")
	t.Logf("AUD1-02 ACCEPTED (bound): one block at 400 admits rounds posted at 800..1199 (up to 799 blocks later), none at 1200; 9 credits entered 8 rounds and stayed 9; per round one identity per tag")
}

// AUD1-03 ACCEPTED (stated limit R6, sidecar). A sponsor that reveals a WRONG answer makes every honest revealer lose
// exactly its non-refundable entry fee e_r = gs + efee (never the bond, never more); a key of the sponsor that
// committed the same wrong answer is paid the matchers' pool b * m / nr. Refunding gs to dissenters would lower the
// junk-dissent price (R3) from gs + efee to efee, and the contract cannot tell an honest dissent from a junk one.
func TestR34CAuditR1WrongSponsorHonestLoss(t *testing.T) {
	for _, b := range []uint64{apFund, apFund + 1, apFund + 15} {
		honest := []string{"H1", "H2", "H3", "H4"}
		wrong := apAns("wrong")
		ans := v34All(honest, apAns("good"))
		ans["S1"] = wrong
		w, sc, a, cost := v34Round(t, v34File, 16, b, 1000, honest, []string{"S1"}, wrong, ans)
		e, gs := w.r3pE(sc, a), w.readU(sc, w.apKey(a, "gs"))
		if e != gs+1000 || gs != b/16 {
			t.Fatalf("e_r %d gs %d", e, gs)
		}
		for j := range honest {
			cr := w.readU(sc, w.apEKey(a, uint64(j), "cr"))
			if cr != apBond {
				t.Fatalf("b %d honest %d credited %d, want exactly the bond %d", b, j, cr, apBond)
			}
			if net := int64(cr) - int64(apBond+e); net != -int64(b/16+1000) {
				t.Fatalf("b %d honest %d net %d", b, j, net)
			}
		}
		pool := b * 1 / 5
		if scr := w.readU(sc, w.apEKey(a, 4, "cr")); scr != apBond+pool || w.readU(sc, w.apKey(a, "disp")) != 1 {
			t.Fatalf("sponsor key cr %d disp %d", scr, w.readU(sc, w.apKey(a, "disp")))
		}
		if cost < int64(b-pool) {
			t.Fatalf("b %d: the wrong sponsor recovered more than its key's pool (cost %d)", b, cost)
		}
		t.Logf("AUD1-03 ACCEPTED (bound): b %d: each honest revealer nets exactly -(gs %d + efee 1000), bond returned; the sponsor's key is paid pool %d; sponsor net cost %d", b, gs, pool, cost)
	}
}

// AUD1-04 FIXED. v3.4 answers are bound to the deployment and the round: answer = SHA256(digest:scid:a)
// (gtlib.audit_answer_v34). Two deployments running the same task with the same salt now hold DIFFERENT sponsor
// commits, and a copier that enters deployment 2 with the answer deployment 1 revealed is a dissenter there (bond
// back, no share), while an auditor that computed the digest itself is paid. The vector is checked against gtlib by
// harness/kat/test_gt_audit_v34_r34.py A11.
func TestR34CAuditR1AnswerBoundToDeployment(t *testing.T) {
	if got := ra1xBind(apSha("aud1-04-digest"), "abababababababababababababababababababababababababababababababab", 7); got != "5d242a65185c1e3a4513cadc67dd6b615fd02d573da26954bf932af591faee2f" {
		t.Fatalf("binding vector %s differs from gtlib.audit_answer_v34", got)
	}
	w := gtNew(t, "owner", "H", "H2", "L", "other")
	w.at(100)
	mk := func() crypto.Hash {
		sc := w.apInstall(v34File, "owner")
		w.must(sc, "SetParams", "owner", 0, nil, gtU("bond", apBond), gtU("commitw", 20), gtU("revealw", 20), gtU("maxn", 8))
		w.must(sc, "Freeze", "owner", 0, nil)
		return sc
	}
	sc1, sc2 := mk(), mk()
	digest := apAns("the-task-digest")
	b1 := ra1xBind(digest, sc1.String(), 0)
	b2 := ra1xBind(digest, sc2.String(), 0)
	if b1 == b2 || b1 == ra1xBind(digest, sc1.String(), 1) {
		t.Fatalf("binding does not separate deployments / rounds")
	}
	a1 := ra1xPostAt(w, sc1, 200, b1, "pepper")
	w.at(205)
	w.r3pEnter(sc1, a1, "H", b1)
	w.at(221)
	w.apSponsor(sc1, a1, b1, "pepper") // deployment 1's answer and salt are public now
	a2 := ra1xPostAt(w, sc2, 222, b2, "pepper")
	if a1 != a2 || w.read(sc1, w.apKey(a1, "sc")) == w.read(sc2, w.apKey(a2, "sc")) {
		t.Fatalf("same salt: the sponsor commits must differ across deployments")
	}
	w.at(223)
	w.r3pEnter(sc2, a2, "L", b1)  // L copies the answer revealed on deployment 1
	w.r3pEnter(sc2, a2, "H2", b2) // H2 computed the digest and bound it to deployment 2
	w.at(243)
	w.apSponsor(sc2, a2, b2, "pepper")
	w.at(263)
	w.apReveal(sc2, a2, 0, "L", b1)
	w.apReveal(sc2, a2, 1, "H2", b2)
	w.at(283)
	w.must(sc2, "Settle", "other", 0, nil, gtU("a", a2))
	if w.readU(sc2, w.apKey(a2, "nw")) != 1 || w.readU(sc2, w.apKey(a2, "nd")) != 1 {
		t.Fatalf("nw %d nd %d", w.readU(sc2, w.apKey(a2, "nw")), w.readU(sc2, w.apKey(a2, "nd")))
	}
	if cr := w.readU(sc2, w.apEKey(a2, 0, "cr")); cr != apBond {
		t.Fatalf("the copier was credited %d (want only its bond %d)", cr, apBond)
	}
	if cr := w.readU(sc2, w.apEKey(a2, 1, "cr")); cr != apBond+apFund/2 {
		t.Fatalf("the honest auditor was credited %d", cr)
	}
	w.apAuditConserve(sc2, "deployment 2")
	t.Logf("AUD1-04 FIXED: bound answers differ per deployment and round; the copier of deployment 1's reveal is a dissenter on deployment 2 (bond only), the computing auditor is paid bond + %d", apFund/2)
}

// AUD1-05 ACCEPTED (measured bound, sidecar GAS). Work at the varint boundary 127/128 and at maxtx 280 stays inside
// 10M compute / 20,000 storage, also with the block header grown by 63 bytes: every variable-width field before the
// tip (block major / minor / height varints, the coinbase version / source / dest / type varints, block/block.go
// serialize and transaction/transaction.go SerializeHeader) at its 10-byte varint maximum adds at most 7 * 9 bytes.
func TestR34CAuditR1WorkMaxTxGas(t *testing.T) {
	w, sc := v34Ready(t, v34File, 8, 1, "other")
	base := r33LoadBlocks(t)[0]
	tags := make([]string, 9)
	for i := range tags {
		tags[i] = w.poolTag("other")[:14] + []string{"10", "11", "12", "13", "14", "15", "16", "17", "18"}[i] // 9 distinct tags
	}
	var s280 uint64
	for i, c := range []struct {
		ntx  int
		grow int
	}{{127, 0}, {128, 0}, {280, 0}, {280, 63}} {
		h := uint64(150 + i)
		blk := p3Synth(t, base, h, append(append([]string{}, tags...), tags[0]), []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
			[]bool{false, false, false, false, false, false, false, false, false, true}, make([]byte, 32), c.ntx)
		if c.grow > 0 { // header growth: c.grow bytes inserted after the first byte (wproc parses from the end)
			raw := append(append(append([]byte{}, blk.raw[:1]...), make([]byte, c.grow)...), blk.raw[1:]...)
			id := sha3.Sum256(raw)
			copy(blk.id[:], id[:])
			blk.raw, blk.hx = raw, hex.EncodeToString(raw)
		}
		if _, _, err := w.runAt(sc, blk.id, h, "Anchor", "other", 0); err != nil {
			t.Fatal(err)
		}
		var later crypto.Hash
		later[0], later[1] = byte(h), 0x77
		gc, gs, err := w.runAt(sc, later, h+50, "Work", "other", 20000, gtU("h", h), gtS("hx", blk.hx), gtU("ntx", uint64(c.ntx)))
		if err != nil {
			t.Fatalf("Work ntx %d grow %d: %v", c.ntx, c.grow, err)
		}
		if gc >= vComputeLimit || gs > vStorageLimit {
			t.Fatalf("ntx %d grow %d gas %d / %d", c.ntx, c.grow, gc, gs)
		}
		if c.ntx == 280 && c.grow == 0 {
			s280 = gs
		}
		t.Logf("Work ntx %d header +%d (hx %d chars): compute %d (%.1f %%) storage %d (headroom %d)", c.ntx, c.grow, len(blk.hx), gc, 100*float64(gc)/float64(vComputeLimit), gs, vStorageLimit-gs)
	}
	if s280 == 0 || vStorageLimit-s280 < 2*63 {
		t.Fatalf("maxtx 280 headroom %d below the worst-case header growth %d", vStorageLimit-s280, 2*63)
	}
	for _, tg := range tags {
		if w.readU(sc, "w0_"+tg) != 4 {
			t.Fatalf("tag %s credits %d", tg, w.readU(sc, "w0_"+tg))
		}
	}
}

// AUD1-06 ACCEPTED (design, D-GT-51: credits price hashrate, not a person). A miniblock credits the key whose
// SHA3-256 tag it carries, whatever key mined it (the miniblock KeyHash is ignored): rented hashrate can mine a tag.
// Bound: only the tag's key gets the credit; a key whose tag is not in the block gets nothing.
func TestR34CAuditR1CreditsFollowTag(t *testing.T) {
	w, sc := v34Ready(t, v34File, 8, 1, "A", "B", "other")
	base := r33LoadBlocks(t)[0]
	tg := w.poolTag("A")
	// KeyHash slots 0..9 differ per miniblock (p3Synth "keyhash-<i>", none of them A's key); every tag is A's
	blk := v34Block(t, base, 151, v34Rep(tg, 9), tg, make([]byte, 32))
	if err := v34Prove(w, sc, blk, 151, false); err != nil {
		t.Fatal(err)
	}
	if w.readU(sc, "w0_"+tg) != 9 {
		t.Fatalf("A credits %d", w.readU(sc, "w0_"+tg))
	}
	if _, ok := w.vOptU(sc, "w0_"+w.poolTag("B")); ok {
		t.Fatalf("B credited")
	}
	w.must(sc, "SetWork", "owner", 0, nil, gtU("pw", 9))
	a := ra1xPostAt(w, sc, 200, apAns("g"), "s")
	w.must(sc, "Enter", "A", apBond+w.r3pE(sc, a), nil, gtU("a", a), ra1xCommit(w, "A", apAns("g"), a))
	w.mustFail(sc, "Enter", "B", apBond+w.r3pE(sc, a), nil, "no credits", gtU("a", a), ra1xCommit(w, "B", apAns("g"), a))
	t.Logf("AUD1-06 ACCEPTED (bound): 9 miniblocks mined under other KeyHashes credit the tag's key A (9) and nobody else")
}

// AUD1-07 FIXED. wproc refuses a block whose miniblock version nibble is not 1 (wproc 235), so a future miniblock
// version can never make final miniblocks count; with the nibble fixed at 1 the isfinal list is exactly the bytes
// with bit 0x20: all 16 high nibbles checked, a credit lands iff bit 0x20 is clear.
func TestR34CAuditR1MiniblockVersion(t *testing.T) {
	w, sc := v34Ready(t, v34File, 8, 1, "A", "other")
	base := r33LoadBlocks(t)[0]
	tg := w.poolTag("A")
	h := uint64(150)
	for hi := 0; hi < 16; hi++ {
		vb := byte(hi<<4 | 1)
		blk := ra1xRebuild(v34Block(t, base, h, v34Rep(tg, 9), tg, make([]byte, 32)), 0, vb)
		before, _ := w.vOptU(sc, "w0_"+tg)
		if err := v34Prove(w, sc, blk, h, false); err != nil {
			t.Fatalf("version byte %02x refused: %v", vb, err)
		}
		after := w.readU(sc, "w0_"+tg)
		want := uint64(9)
		if vb&0x20 != 0 {
			want = 8
		}
		if after-before != want {
			t.Fatalf("version byte %02x: +%d credits, want +%d (final iff bit 0x20)", vb, after-before, want)
		}
		h++
	}
	for _, vb := range []byte{0x02, 0x42, 0x62, 0x00, 0x4f} {
		blk := ra1xRebuild(v34Block(t, base, h, v34Rep(tg, 9), tg, make([]byte, 32)), 3, vb)
		if err := v34Prove(w, sc, blk, h, false); err == nil {
			t.Fatalf("miniblock version byte %02x (version %d) accepted", vb, vb&0x0f)
		}
		h++
	}
	t.Logf("AUD1-07 FIXED: 16 version-1 bytes credit iff bit 0x20 is clear; versions 2, 0, 15 refuse the proof")
}

// AUD1-08 FIXED. Two-step owner transfer: Transfer is gt_beacon.bas's byte for byte; Accept is gt_beacon's plus the
// audit round 2 lines (AUD2-01: refused while the newest round's windows are open; the accepting key is recorded as an
// owner for ever, "ow"+key and the history o<k>). Owner-only, no DERO, a valid address; only the named key accepts; the
// new owner holds every owner path (Post, SetWork, Reclaim of a round the old owner posted, SweepAsset), the old owner
// none, and NEITHER the new nor the old owner can Enter (AUD2-01).
func TestR34CAuditR1OwnerTransfer(t *testing.T) {
	src, _ := os.ReadFile("../gametheory/contracts/gt_beacon.bas")
	fre := regexp.MustCompile(`(?ms)^Function (\w+)\(.*?^End Function\n`)
	bf := map[string]string{}
	for _, m := range fre.FindAllStringSubmatch(string(src), -1) {
		bf[m[1]] = m[0]
	}
	f4 := v34Funcs(t, gtCodeV3(t, v34File))
	if bf["Transfer"] == "" || f4["Transfer"] != bf["Transfer"] {
		t.Fatalf("Transfer is not gt_beacon's")
	}
	// Accept = gt_beacon's with exactly the AUD2-01 lines 32, 34, 42, 44, 46 and the AUD3-02 line 41 inserted
	acc := f4["Accept"]
	for _, ln := range []string{"32 ", "34 ", "41 ", "42 ", "44 ", "46 "} {
		acc = regexp.MustCompile(`(?m)^`+ln+`.*\n`).ReplaceAllString(acc, "")
	}
	if bf["Accept"] == "" || acc != bf["Accept"] {
		t.Fatalf("Accept is not gt_beacon's plus the AUD2-01 lines and the AUD3-02 line")
	}
	w, sc := v34Ready(t, v34File, 8, 1, "A", "next", "eve", "other")
	w.at(apStart)
	a := w.apPost(sc, apFund, apAns("g"), "s") // nobody enters: path 0, the sponsor balance waits for Reclaim
	w.mustFail(sc, "Accept", "next", 0, nil, "nothing pending")
	w.mustFail(sc, "Transfer", "eve", 0, nil, "owner only", gtS("a", w.addr["eve"].String()))
	w.mustFail(sc, "Transfer", "owner", 1, nil, "no DERO", gtS("a", w.addr["next"].String()))
	w.mustFail(sc, "Transfer", "owner", 0, nil, "not an address", gtS("a", "dero1nothing"))
	w.must(sc, "Transfer", "owner", 0, nil, gtS("a", w.addr["next"].String()))
	w.mustFail(sc, "Accept", "eve", 0, nil, "not the named key")
	w.mustFail(sc, "Accept", "next", 1, nil, "no DERO")
	w.mustFail(sc, "Accept", "next", 0, nil, "AUD2-01: round a's windows are open")
	w.at(apStart + 61)
	w.must(sc, "Accept", "next", 0, nil)
	w.mustFail(sc, "Accept", "next", 0, nil, "pend deleted")
	if w.read(sc, "owner") != string(w.addr["next"].Compressed()) {
		t.Fatalf("owner not moved")
	}
	w.must(sc, "Settle", "other", 0, nil, gtU("a", a))
	w.mustFail(sc, "Reclaim", "owner", 0, nil, "old owner", gtU("a", a))
	w.mustFail(sc, "SetWork", "owner", 0, nil, "old owner", gtU("pw", 1))
	w.mustFail(sc, "Post", "owner", apFund, nil, "old owner", gtU("task", 1), gtU("from", 150), gtU("upto", apStart), gtS("commit", apAns("c")))
	w.must(sc, "Reclaim", "next", 0, nil, gtU("a", a))
	w.must(sc, "SetWork", "next", 0, nil, gtU("pw", 0))
	a2 := w.readU(sc, "na")
	w.must(sc, "Post", "next", apFund, nil, gtU("task", 1), gtU("from", 150), gtU("upto", apStart+60), gtS("commit", apSponsorCommit(apAns("g"), a2, "s2")))
	w.mustFail(sc, "Enter", "next", apBond+w.r3pE(sc, a2), nil, "the owner cannot Enter", gtU("a", a2), ra1xCommit(w, "next", apAns("g"), a2))
	w.mustFail(sc, "Enter", "owner", apBond+w.r3pE(sc, a2), nil, "AUD2-01: a former owner cannot Enter", gtU("a", a2), ra1xCommit(w, "owner", apAns("g"), a2))
	w.must(sc, "Enter", "A", apBond+w.r3pE(sc, a2), nil, gtU("a", a2), ra1xCommit(w, "A", apAns("g"), a2))
	w.apAuditConserve(sc, "after the transfer")
	t.Logf("AUD1-08 FIXED: Transfer = gt_beacon's, Accept = gt_beacon's + AUD2-01 lines; guards owner / DERO / address / named key / once; the new owner reclaims the old owner's path-0 round, the old owner holds no owner path")
}

// AUD1-09 ACCEPTED (DVM limit). The DVM reads an asset deposit only by naming its asset id (ASSETVALUE(asset),
// dvm/dvm_functions.go dvm_assetvalue: a 32-byte id argument), so an entrypoint cannot refuse or refund an asset it
// does not know. Bound on v3.4: a token sent with Enter is kept; only the owner sweeps it; DERO is never sweepable.
func TestR34CAuditR1StrayAsset(t *testing.T) {
	w, sc := v34Ready(t, v34File, 8, 1, "A", "other")
	w.at(apStart)
	a := w.apPost(sc, apFund, apAns("g"), "s")
	tok := crypto.HashHexToHash("1111111111111111111111111111111111111111111111111111111111111111")
	w.must(sc, "Enter", "A", apBond+w.r3pE(sc, a), map[crypto.Hash]uint64{tok: 777}, gtU("a", a), ra1xCommit(w, "A", apAns("g"), a))
	if w.held(sc, tok) != 777 {
		t.Fatalf("token held %d", w.held(sc, tok))
	}
	zero := "0000000000000000000000000000000000000000000000000000000000000000"
	w.mustFail(sc, "SweepAsset", "owner", 0, nil, "DERO cannot be swept", gtS("scidhex", zero), gtU("amount", 1))
	w.mustFail(sc, "SweepAsset", "A", 0, nil, "owner only", gtS("scidhex", tok.String()), gtU("amount", 777))
	w.must(sc, "SweepAsset", "owner", 0, nil, gtS("scidhex", tok.String()), gtU("amount", 777))
	if w.held(sc, tok) != 0 {
		t.Fatalf("token held after the sweep")
	}
	if regexp.MustCompile(`ASSETVALUE`).MatchString(gtCodeV3(t, v34File)) {
		t.Fatalf("v3.4 reads ASSETVALUE: the stated limit no longer describes the code")
	}
	w.apAuditConserve(sc, "the sweep moved no DERO")
	t.Logf("AUD1-09 ACCEPTED (bound): a 777-unit token sent with Enter is kept, swept only by the owner; DERO refused")
}
