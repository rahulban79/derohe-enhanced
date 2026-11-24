package dvm

// R34 closure, independent audit round 2 of gt_audit v3.4 (gametheory/contracts/r34/gt_audit_v34.bas, a NEW undeployed
// SCID). The auditor's proofs of concept, turned into regression tests (D-21 non-consensus, tests only). Helpers are
// prefixed "ar2x" so they cannot collide.
//
//   AUD2-01 FIXED     Enter refuses every key that is or ever was the owner ("ow"+key, set by Initialize and Accept);
//                     Accept is refused while the newest round's windows are open, so a round has ONE owner from Post to
//                     the end of its reveal window; Post records the round's sponsor a<n>_own; the owner history is
//                     o<k> / no (read by harness/gametheory/auditor_identity.py, AUD2-04)
//   AUD2-02 FIXED     tag -> key registry t<tag>: the first gated Enter of a tag binds it to its key, another key of the
//                     same tag is refused (gt_pool v3 Register's rule; shown on a 1-byte-tag mutation)
//   AUD2-03 ACCEPTED  WorkParent(h) needs tip<h+1>: a block k behind the newest anchor costs k + 1 proofs (DVM limit:
//                     BLID() is only the executing block's id, a past block cannot be anchored later); bound measured
//   AUD2-05 FIXED     SetParams refuses commitw or revealw below 10 (the gt_attest v3 minimum)

import (
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
)

// AUD2-01 FIXED. The auditor's sequence: "next" enters round a as an ordinary auditor, the owner Transfers to it.
// Accept is now refused through round a's whole window (205 .. 260), so the old owner stays the sponsor (it reveals,
// "next" cannot); "next" Accepts at 261, after the reveal window. It then holds round a's settled entry as a key that
// was NOT the owner while round a ran (a<a>_own = the old owner), and neither it nor the old owner can Enter again.
func TestR34CAuditR2OwnerEntrantSameRound(t *testing.T) {
	w, sc := v34Ready(t, v34File, 8, 1, "A", "next", "other")
	own := string(w.addr["owner"].Compressed())
	if w.read(sc, "o0") != own || w.readU(sc, "no") != 1 {
		t.Fatalf("Initialize did not record the first owner in the history")
	}
	w.at(apStart)
	good := apAns("good")
	a := w.apPost(sc, apFund, good, "pepper")
	if w.read(sc, "a0_own") != own {
		t.Fatalf("Post did not record the round's sponsor")
	}
	w.at(205)
	w.r3pEnter(sc, a, "A", good)
	w.r3pEnter(sc, a, "next", good) // allowed: "next" is not and never was the owner
	w.mustFail(sc, "Enter", "owner", apBond+w.r3pE(sc, a), nil, "the owner cannot Enter", gtU("a", a), ra1xCommit(w, "owner", good, a))
	w.must(sc, "Transfer", "owner", 0, nil, gtS("a", w.addr["next"].String()))
	for _, h := range []uint64{205, 220, 221, 240, 241, 260} {
		w.at(h)
		w.mustFail(sc, "Accept", "next", 0, nil, "round a's windows are open")
	}
	w.at(221)
	w.mustFail(sc, "RevealSponsor", "next", 0, nil, "next is not the owner", gtU("a", a), gtS("answer", good), gtS("salt", "pepper"))
	w.must(sc, "RevealSponsor", "owner", 0, nil, gtU("a", a), gtS("answer", good), gtS("salt", "pepper"))
	w.at(241)
	w.apReveal(sc, a, 0, "A", good)
	w.apReveal(sc, a, 1, "next", good)
	w.at(261)
	w.must(sc, "Accept", "next", 0, nil)
	nxt := string(w.addr["next"].Compressed())
	if w.read(sc, "owner") != nxt || w.read(sc, "o1") != nxt || w.readU(sc, "no") != 2 || w.read(sc, "a0_own") != own {
		t.Fatalf("owner history after Accept: owner moved, o1 = next, no = 2, a0_own stays the old owner")
	}
	w.must(sc, "Settle", "other", 0, nil, gtU("a", a))
	w.must(sc, "Withdraw", "next", 0, nil, gtU("a", a), gtU("j", 1)) // its entry of a round it did not sponsor
	a2 := w.readU(sc, "na")
	w.at(300)
	w.must(sc, "Post", "next", apFund, nil, gtU("task", 1), gtU("from", 150), gtU("upto", 299), gtS("commit", apSponsorCommit(good, a2, "s2")))
	if w.read(sc, w.apKey(a2, "own")) != nxt {
		t.Fatalf("round a2's sponsor is not next")
	}
	w.mustFail(sc, "Enter", "next", apBond+w.r3pE(sc, a2), nil, "the owner cannot Enter", gtU("a", a2), ra1xCommit(w, "next", good, a2))
	w.mustFail(sc, "Enter", "owner", apBond+w.r3pE(sc, a2), nil, "a former owner cannot Enter", gtU("a", a2), ra1xCommit(w, "owner", good, a2))
	w.must(sc, "Enter", "A", apBond+w.r3pE(sc, a2), nil, gtU("a", a2), ra1xCommit(w, "A", good, a2))
	w.apAuditConserve(sc, "owner-entrant round")

	// the fix is load-bearing: the PoC passes again on v3.4 with the AUD2-01 lines reverted
	src := gtCodeV3(t, v34File)
	mut := src
	for _, r := range [][2]string{
		{"50 IF EXISTS(\"ow\" + SIGNER()) == 1 THEN GOTO 900\n", "50 IF SIGNER() == LOAD(\"owner\") THEN GOTO 900\n"},
		{"34 IF BLOCK_HEIGHT() <= LOAD(\"a\" + ITOA(LOAD(\"na\") - 1) + \"_start\") + LOAD(\"commitw\") + LOAD(\"revealw\") + LOAD(\"revealw\") THEN GOTO 900\n", ""},
	} {
		if strings.Count(mut, r[0]) != 1 {
			t.Fatalf("mutation anchor %q", r[0])
		}
		mut = strings.Replace(mut, r[0], r[1], 1)
	}
	m, msc := ar2xReady(t, mut, 8, 1, "A", "next", "other")
	m.at(apStart)
	ma := m.apPost(msc, apFund, good, "pepper")
	m.at(205)
	m.r3pEnter(msc, ma, "next", good)
	m.must(msc, "Transfer", "owner", 0, nil, gtS("a", m.addr["next"].String()))
	m.must(msc, "Accept", "next", 0, nil)                                                                      // inside round a's window
	m.must(msc, "Enter", "owner", apBond+m.r3pE(msc, ma), nil, gtU("a", ma), ra1xCommit(m, "owner", good, ma)) // the former owner enters
	m.at(221)
	m.must(msc, "RevealSponsor", "next", 0, nil, gtU("a", ma), gtS("answer", good), gtS("salt", "pepper")) // sponsor AND entrant 0
	t.Logf("AUD2-01 FIXED: Accept refused at 205..260 (round a open), the old owner stays the sponsor; next owns from 261; a0_own = old owner, o0/o1/no = 2; owner and former owner refused by Enter; reverting the 2 lines re-opens the PoC")
}

// ar2xReady installs src (the chain's capped install) and sets the v34Ready parameters.
func ar2xReady(t *testing.T, src string, maxn, efee uint64, names ...string) (*gtWorld, crypto.Hash) {
	t.Helper()
	w := gtNew(t, append([]string{"owner"}, names...)...)
	w.at(100)
	sc, gc, gs, err := gtInstallCapped(w.s, src, w.addr["owner"])
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	w.note("ar2x:Initialize", gc, gs)
	w.owners[sc] = v34File
	w.must(sc, "SetParams", "owner", 0, nil, gtU("bond", apBond), gtU("commitw", 20), gtU("revealw", 20), gtU("maxn", maxn))
	w.must(sc, "SetFees", "owner", 0, nil, gtU("efee", efee))
	w.must(sc, "Freeze", "owner", 0, nil)
	return w, sc
}

// ar2xTag1 narrows the tag to 1 byte in Enter and wproc (3 anchored replacements), so colliding test keys exist.
func ar2xTag1(t *testing.T, src string) string {
	t.Helper()
	for _, r := range [][2]string{
		{`HEX(SUBSTR(SHA3256(SIGNER()), 0, 8))`, `HEX(SUBSTR(SHA3256(SIGNER()), 0, 1))`},
		{`LET f = HEX(SUBSTR(b, off + 32, 8))`, `LET f = HEX(SUBSTR(b, off + 32, 1))`},
		{`IF f == "0000000000000000" THEN GOTO 270`, `IF f == "00" THEN GOTO 270`},
	} {
		if strings.Count(src, r[0]) != 1 {
			t.Fatalf("mutation anchor %q", r[0])
		}
		src = strings.Replace(src, r[0], r[1], 1)
	}
	return src
}

// ar2xCollide runs the auditor's AUD2-02 sequence on src: 9 credits proven once for the tag of k1, pw 9, k1 and k2
// (same 1-byte tag) and far (another tag) Enter. Returns (k2 admitted, far admitted).
func ar2xCollide(t *testing.T, src string) (bool, bool, string) {
	names := r33Names("c", 64)
	w, sc := ar2xReady(t, src, 8, 1, append(names, "other")...)
	var k1, k2, far string
	seen := map[string]string{}
	for _, n := range names {
		b := w.poolTag(n)[:2]
		if b == "00" {
			continue
		}
		if o, ok := seen[b]; ok && k1 == "" {
			k1, k2 = o, n
		}
		seen[b] = n
	}
	if k1 == "" {
		t.Fatalf("no 1-byte collision among 64 names")
	}
	for _, n := range names {
		if w.poolTag(n)[:2] != w.poolTag(k1)[:2] && w.poolTag(n)[:2] != "00" {
			far = n
			break
		}
	}
	base := r33LoadBlocks(t)[0]
	blk := v34Block(t, base, 150, v34Rep(w.poolTag(k1), 9), w.poolTag(k1), make([]byte, 32))
	if err := v34Prove(w, sc, blk, 150, false); err != nil {
		t.Fatalf("Work: %v", err)
	}
	w.must(sc, "SetWork", "owner", 0, nil, gtU("pw", 9))
	w.at(apStart)
	a := w.apPost(sc, apFund, apAns("g"), "s")
	w.must(sc, "Enter", k1, apBond+w.r3pE(sc, a), nil, gtU("a", a), ra1xCommit(w, k1, apAns("g"), a))
	e2 := w.call(sc, "Enter", k2, apBond+w.r3pE(sc, a), nil, gtU("a", a), ra1xCommit(w, k2, apAns("g"), a))
	e3 := w.call(sc, "Enter", far, apBond+w.r3pE(sc, a), nil, gtU("a", a), ra1xCommit(w, far, apAns("g"), a))
	if e2 == nil {
		w.apAuditConserve(sc, "collision round")
		return true, e3 == nil, w.poolTag(k1)[:2]
	}
	if w.readU(sc, w.apEKey(a, 0, "wc")) != 9 || w.readU(sc, w.apKey(a, "n")) != 1 {
		t.Fatalf("k1 wc %d, entrants %d", w.readU(sc, w.apEKey(a, 0, "wc")), w.readU(sc, w.apKey(a, "n")))
	}
	if w.read(sc, "t"+w.poolTag(k1)[:2]) != string(w.addr[k1].Compressed()) {
		t.Fatalf("t<tag> is not k1's key")
	}
	// the registered key itself passes again in a later round (the registry never locks out its owner)
	w.at(300)
	a2 := w.readU(sc, "na")
	w.must(sc, "Post", "owner", apFund, nil, gtU("task", 1), gtU("from", 150), gtU("upto", 299), gtS("commit", apSponsorCommit(apAns("g"), a2, "s2")))
	w.must(sc, "Enter", k1, apBond+w.r3pE(sc, a2), nil, gtU("a", a2), ra1xCommit(w, k1, apAns("g"), a2))
	w.apAuditConserve(sc, "collision round")
	return false, e3 == nil, w.poolTag(k1)[:2]
}

// AUD2-02 FIXED. v3.4 Enter now binds a tag to the first key that passes the gate with it (t<tag> = SIGNER()) and
// refuses any other key of the same tag. On the 1-byte-tag mutation the auditor's colliding pair is split: k1 enters,
// k2 is refused; with the registry lines removed as well, k2 is admitted again (the PoC), so the test sees the fix.
func TestR34CAuditR2TagCollisionSharesCredits(t *testing.T) {
	src := gtCodeV3(t, v34File)
	pool := gtCodeV3(t, "r34/gt_pool_v3.bas")
	if !strings.Contains(pool, `EXISTS("tag_" + t) == 1`) || !strings.Contains(src, `135 STORE("t" + f, SIGNER())`) {
		t.Fatalf("registry: gt_pool v3 and gt_audit v3.4 both bind a tag to one key")
	}
	k2, far, tg := ar2xCollide(t, ar2xTag1(t, src))
	if k2 || far {
		t.Fatalf("fixed v3.4: k2 admitted %v, other-tag key admitted %v", k2, far)
	}
	reg := "133 IF LOAD(\"t\" + f) != SIGNER() THEN GOTO 900\n"
	if strings.Count(src, reg) != 1 {
		t.Fatalf("registry anchor")
	}
	k2m, farm, _ := ar2xCollide(t, ar2xTag1(t, strings.Replace(src, reg, "", 1)))
	if !k2m || farm {
		t.Fatalf("registry removed: k2 admitted %v (want true), other-tag %v (want false)", k2m, farm)
	}
	t.Logf("AUD2-02 FIXED: 1-byte tag %s..: k1 admitted at pw 9, colliding k2 refused (t<tag> = k1), k1 admitted again next round; registry line removed -> k2 admitted (PoC); another tag refused in both", tg)
}

// AUD2-03 ACCEPTED (DVM limit, bound measured). Crediting a past block needs either an Anchor executed IN that block
// or a WorkParent chain from a later anchored block: WorkParent(h) requires tip<h+1>, which only a proof of h + 1
// writes (wproc 170). BLID() is the executing block's id only (no read of a past block id), so no contract can anchor
// a block after the fact. Bound on a 6-block chain 150..155 anchored at 155: WorkParent(152) refused until 154 and 153
// are proven; 6 proofs; storage per proof within [1,300, 1,500] (sidecar SIZING); an Anchor costs < 200 storage.
func TestR34CAuditR2ProofChainCost(t *testing.T) {
	w, sc := v34Ready(t, v34File, 8, 1, "A", "other")
	tag := w.poolTag("A")
	base := r33LoadBlocks(t)[0]
	blks := map[uint64]*plBlock{}
	tip := make([]byte, 32)
	for h := uint64(150); h <= 155; h++ {
		var mt []string
		if h == 150 {
			mt = v34Rep(tag, 9) // the only block carrying A's tag: 5 blocks behind the anchor
		} else {
			mt = v34Rep(w.poolTag("other"), 9)
		}
		blks[h] = v34Block(t, base, h, mt, tag, tip)
		tip = blks[h].id[:]
	}
	_, ags, err := w.runAt(sc, blks[155].id, 155, "Anchor", "other", 0)
	if err != nil {
		t.Fatalf("anchor: %v", err)
	}
	var later crypto.Hash
	later[0] = 0x55
	proof := func(entry string, h uint64) (uint64, uint64, error) {
		return w.runAt(sc, later, 300, entry, "other", 20000, gtU("h", h), gtS("hx", blks[h].hx), gtU("ntx", blks[h].ntx))
	}
	if _, _, err := proof("Work", 150); err == nil {
		t.Fatalf("Work(150) accepted without an anchor in block 150")
	}
	var st uint64
	gc, gs, err := proof("Work", 155)
	if err != nil {
		t.Fatalf("Work 155: %v", err)
	}
	st += gs
	if _, _, err := proof("WorkParent", 152); err == nil {
		t.Fatalf("WorkParent(152) accepted without tip153")
	}
	n := uint64(1)
	for h := uint64(154); h >= 150; h-- {
		_, gs, err := proof("WorkParent", h)
		if err != nil {
			t.Fatalf("WorkParent %d: %v", h, err)
		}
		if gs < 1300 || gs > 1500 {
			t.Fatalf("WorkParent %d storage %d outside the stated [1300, 1500]", h, gs)
		}
		st += gs
		n++
	}
	if n != 6 || w.readU(sc, "w0_"+tag) != 9 {
		t.Fatalf("proofs %d, A credits %d", n, w.readU(sc, "w0_"+tag))
	}
	if ags >= 200 {
		t.Fatalf("Anchor storage %d", ags)
	}
	t.Logf("AUD2-03 ACCEPTED: 9 credits of a block 5 behind the anchor cost %d proofs, storage %d (first Work compute %d storage %d); one 400-block epoch by chain ~ %d storage units; an Anchor (keeper) costs %d storage", n, st, gc, gs, st*400/n, ags)
}

// AUD2-05 FIXED. v3.3 (live) SetParams accepts 1-block windows; v3.4 refuses commitw or revealw below 10 and accepts 10.
func TestR34CAuditR2WindowMinimums(t *testing.T) {
	w := gtNew(t, "owner")
	w.at(100)
	s3 := w.apInstall(v33File, "owner")
	w.must(s3, "SetParams", "owner", 0, nil, gtU("bond", apBond), gtU("commitw", 1), gtU("revealw", 1), gtU("maxn", 8)) // premise
	s4 := w.apInstall(v34File, "owner")
	for _, c := range [][2]uint64{{1, 20}, {20, 1}, {9, 10}, {10, 9}, {0, 10}} {
		w.mustFail(s4, "SetParams", "owner", 0, nil, "window below 10", gtU("bond", apBond), gtU("commitw", c[0]), gtU("revealw", c[1]), gtU("maxn", 8))
	}
	w.must(s4, "SetParams", "owner", 0, nil, gtU("bond", apBond), gtU("commitw", 10), gtU("revealw", 10), gtU("maxn", 8))
	if w.readU(s4, "commitw") != 10 || w.readU(s4, "revealw") != 10 {
		t.Fatalf("10/10 not stored")
	}
	t.Logf("AUD2-05 FIXED: v3.3 stores 1/1 (premise); v3.4 refuses 1/20, 20/1, 9/10, 10/9, 0/10 and stores 10/10")
}
