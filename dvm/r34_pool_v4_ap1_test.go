package dvm

// R34c independent audit, round 1, on gt_pool v4 (gametheory/contracts/r34/gt_pool_v4.bas) and gt_beacon v3
// (gametheory/contracts/r34/gt_beacon_v3.bas): the auditor's proofs of concept turned into regressions (D-21
// non-consensus: tests only). Each FIXED finding asserts the fixed behaviour; each ACCEPTED one asserts its stated
// bound (gt_pool.md v4 L8..L9, gt_beacon.md stated limits).
//
//   AP1-01 (low)  FIXED: a Lock/Unlock between a block and its proof no longer changes the block's weight          TestR34PoolV4AP101WeightFixedAtBlock
//   AP1-02 (info) ACCEPTED: one unit of work is credited in every pool deployment the miner registered in (bound)  TestR34PoolV4AP102CrossDeploymentBound
//   AP1-03 (info) FIXED: DropStage deletes the caller's own staged part                                           TestR34PoolV4AP103DropStage
//   AP1-04 (info) FIXED: Initialize refuses S < 25,000                                                            TestR34PoolV4AP104SBound
//   AP1-05 (info) FIXED: the Lock / MakeWhole cap checks cannot wrap (DEROVALUE() > 10^13 - s)                   TestR34PoolV4AP105CapNoWrap
//   AB1-01 (info) FIXED: the beacon subscriber key is SHA3256(SCID + key): no prefix in common with the pool tag,
//                 per-SCID; still a pseudonym anyone links from a known key (R34c AB2-01)  TestR34BeaconV3AB101SubKeyScidBound
//   AB1-02 (info) ACCEPTED: Publish lets 'from' move backwards (bound: owner only, upto monotone, history kept)    TestR34BeaconV3AB102FromRegressBound

import (
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"golang.org/x/crypto/sha3"
)

// ap1Prove anchors b at h and proves it at at (> h) as prover; returns the error
func ap1Prove(t *testing.T, w *gtWorld, sc [32]byte, b *plBlock, h, at uint64, x byte) error {
	t.Helper()
	p4Anchor(t, w, sc, b, h)
	_, _, err := w.runAt(sc, p4Later(at, x), at, "ProveBlock", "prover", 20000, gtU("h", h), gtS("hx", b.hx), gtU("ntx", b.ntx))
	return err
}

func ap1Tags(tag string) []string { return []string{tag, tag, tag, tag, tag, tag, tag, tag, tag} }

// AP1-01 FIXED: credit() reads the state in force while block h was mined (the state after block h - 1): the current
// s_/ul_/since_ when the last Lock/Unlock block is before h, else the snapshot ps_/pul_/psince_ that the first
// Lock/Unlock of that block kept (snap). Exact whenever the member changed its lock in at most one block between h and
// the proof; with two or more such blocks the block is credited unboosted (100), never above its at-block weight (L8).
func TestR34PoolV4AP101WeightFixedAtBlock(t *testing.T) {
	S := uint64(100000)
	e := r33E1 + 3
	w, sc := p4World(t, "v4")
	ta, tb, tc, te := w.poolTag("alice"), w.poolTag("bob"), w.poolTag("carol"), w.poolTag("eve")
	w.at(e*r33Len - 900)
	for _, n := range []string{"alice", "bob", "carol", "eve"} {
		w.must(sc, "Register", n, 1000, nil)
	}
	w.must(sc, "Lock", "alice", S, nil, gtU("T", 128000))
	w.must(sc, "Lock", "bob", S, nil, gtU("T", 2000))
	w.must(sc, "Lock", "carol", S, nil, gtU("T", 128000))
	w.must(sc, "Lock", "eve", S, nil, gtU("T", 128000))
	k := func(ep uint64, tag string) string { return fmt.Sprintf("W%d_%s", ep, tag) }

	// 1. control: alice's block h1 proven at once: 9 credits x 200
	h1 := e*r33Len + 20
	if err := ap1Prove(t, w, sc, p4Synth10(t, h1, ap1Tags(ta), 0, make([]byte, 32), 0), h1, h1+1, 1); err != nil {
		t.Fatalf("prove h1: %v", err)
	}
	W1 := w.readU(sc, k(e, ta))
	// 2. h2 mined under the same matured stake; a 1-atomic top-up before the proof no longer removes the boost
	h2 := e*r33Len + 30
	b2 := p4Synth10(t, h2, ap1Tags(ta), 20, make([]byte, 32), 0)
	w.at(h2 + 1)
	w.must(sc, "Lock", "alice", 1, nil, gtU("T", 2000))
	if w.readU(sc, "since_"+ta) != h2+1 || w.readU(sc, "ps_"+ta) != S || w.readU(sc, "psince_"+ta) != e*r33Len-900 {
		t.Fatalf("snap after the top-up: since %d ps %d psince %d", w.readU(sc, "since_"+ta), w.readU(sc, "ps_"+ta), w.readU(sc, "psince_"+ta))
	}
	if err := ap1Prove(t, w, sc, b2, h2, h2+2, 2); err != nil {
		t.Fatalf("prove h2: %v", err)
	}
	W2 := w.readU(sc, k(e, ta)) - W1
	if W1 != 9*200 || W2 != 9*200 {
		t.Fatalf("AP1-01 (Lock) not fixed: h1 weight %d, h2 weight %d, want %d each", W1, W2, 9*200)
	}
	// 3. the top-up restarted maturity: a block mined after it is unboosted until since + epochlen (unchanged rule)
	h2b := h2 + 5
	if err := ap1Prove(t, w, sc, p4Synth10(t, h2b, ap1Tags(ta), 30, make([]byte, 32), 0), h2b, h2b+1, 9); err != nil {
		t.Fatalf("prove h2b: %v", err)
	}
	if got := w.readU(sc, k(e, ta)) - W1 - W2; got != 9*100 {
		t.Fatalf("a block after the top-up weighs %d, want %d (maturity restarts)", got, 9*100)
	}
	t.Logf("AP1-01 FIXED (Lock): block %d proven before the top-up weighs %d, block %d proven after it weighs %d; a block mined after the top-up weighs %d (maturity restart kept)", h1, W1, h2, W2, 9*100)

	// 4. two Locks of carol in the SAME block after her block: exact (the first one keeps the snapshot)
	h4 := e*r33Len + 40
	b4 := p4Synth10(t, h4, ap1Tags(tc), 40, make([]byte, 32), 0)
	w.at(h4 + 1)
	w.must(sc, "Lock", "carol", 1, nil, gtU("T", 2000))
	w.must(sc, "Lock", "carol", 1, nil, gtU("T", 128000))
	if err := ap1Prove(t, w, sc, b4, h4, h4+2, 4); err != nil {
		t.Fatalf("prove h4: %v", err)
	}
	if got := w.readU(sc, k(e, tc)); got != 9*200 {
		t.Fatalf("AP1-01 two Locks in one block: weight %d, want %d", got, 9*200)
	}

	// 5. L8 bound: eve changes her lock in TWO blocks between her block and its proof: unboosted, never above 200
	h5 := e*r33Len + 50
	b5 := p4Synth10(t, h5, ap1Tags(te), 50, make([]byte, 32), 0)
	w.at(h5 + 1)
	w.must(sc, "Lock", "eve", 1, nil, gtU("T", 2000))
	w.at(h5 + 3)
	w.must(sc, "Lock", "eve", 1, nil, gtU("T", 2000))
	if err := ap1Prove(t, w, sc, b5, h5, h5+4, 5); err != nil {
		t.Fatalf("prove h5: %v", err)
	}
	if got := w.readU(sc, k(e, te)); got != 9*100 {
		t.Fatalf("L8: two lock blocks between block and proof: weight %d, want %d (unboosted, <= the at-block %d)", got, 9*100, 9*200)
	}
	t.Logf("AP1-01 L8 bound: two Locks in one block keep %d; Locks in two blocks between block and proof give %d (<= the at-block %d)", 9*200, 9*100, 9*200)

	// 6. bob (T 2000): block h3 < ul mined boosted (tier 25); bob Unlocks at ul AND locks again in the same block, then
	//    h3 is proven: it keeps its at-block weight 9 x 125, the same as a control pool without the Unlock
	ul := w.readU(sc, "ul_"+tb)
	h3 := ul - 10
	b3 := p4Synth10(t, h3, ap1Tags(tb), 60, make([]byte, 32), 0)
	eb := h3 / r33Len
	w.at(ul)
	w.must(sc, "Unlock", "bob", 0, nil)
	w.must(sc, "Lock", "bob", S, nil, gtU("T", 2000))
	if err := ap1Prove(t, w, sc, b3, h3, ul+1, 3); err != nil {
		t.Fatalf("prove h3: %v", err)
	}
	Wb := w.readU(sc, k(eb, tb))
	wc, scc := p4World(t, "v4")
	wc.at(e*r33Len - 900)
	wc.must(scc, "Register", "bob", 1000, nil)
	wc.must(scc, "Lock", "bob", S, nil, gtU("T", 2000))
	if err := ap1Prove(t, wc, scc, b3, h3, ul+1, 3); err != nil {
		t.Fatalf("control prove h3: %v", err)
	}
	Wc := wc.readU(scc, k(eb, tb))
	if Wc != 9*125 || Wb != Wc {
		t.Fatalf("AP1-01 (Unlock) not fixed: W %d, control %d, want %d", Wb, Wc, 9*125)
	}
	p3Identities(t, w, sc, r33E1, r33E1+8, []string{ta, tb, tc, te}) // the four Registers spread over r33E1 .. r33E1+7
	t.Logf("AP1-01 FIXED (Unlock): bob's block %d proven after his Unlock (and re-Lock) at %d weighs %d = the control pool %d", h3, ul, Wb, Wc)
}

// AP1-02 ACCEPTED (L9): the 8-byte tag in a miniblock is SHA3256(key)[0:8] for every pool (v3 and v4 share the proof
// path byte for byte, D-GT-53), so the same work credits once in EACH pool the miner registered in. Bound: once per
// pool (pr<h>), and each pool pays only from its own pot (conservation per pool; the other pool's balance is unchanged).
func TestR34PoolV4AP102CrossDeploymentBound(t *testing.T) {
	w, v4 := p4World(t, "v4")
	v3 := w.installV3("gt_pool.bas", "owner")
	ta := w.poolTag("alice")
	for _, sc := range []crypto.Hash{v4, v3} {
		w.must(sc, "Register", "alice", 1000, nil)
		w.must(sc, "Register", "bob", 1000, nil)
		w.must(sc, "Fund", "sponsor", 800000, nil, gtU("e", r33E1))
	}
	tb := w.poolTag("bob")
	h := r33E1*r33Len + 50
	b := p4Synth10(t, h, []string{ta, ta, ta, tb}, 0, make([]byte, 32), 0)
	if err := ap1Prove(t, w, v4, b, h, h+1, 1); err != nil {
		t.Fatalf("prove v4: %v", err)
	}
	if err := ap1Prove(t, w, v3, b, h, h+1, 2); err != nil {
		t.Fatalf("prove v3: %v", err)
	}
	kw := fmt.Sprintf("w%d_%s", r33E1, ta)
	if w.readU(v4, kw) != 3 || w.readU(v3, kw) != 3 {
		t.Fatalf("L9: credits v4 %d v3 %d, want 3 each", w.readU(v4, kw), w.readU(v3, kw))
	}
	// once per pool: a second proof of h in either pool reverts
	for i, sc := range []crypto.Hash{v4, v3} {
		if _, _, err := w.runAt(sc, p4Later(h+2, byte(10+i)), h+2, "ProveBlock", "prover", 20000, gtU("h", h), gtS("hx", b.hx), gtU("ntx", b.ntx)); err == nil {
			t.Fatalf("L9: a second proof of %d accepted", h)
		}
	}
	// each pool pays from its own pot: alice claims in v4; v3 holds exactly what it held
	ce := (r33E1+1)*r33Len + 100
	w.at(ce)
	held3 := w.held(v3, crypto.ZEROHASH)
	held4 := w.held(v4, crypto.ZEROHASH)
	P04 := w.readU(v4, fmt.Sprintf("P%d", r33E1))
	w.must(v4, "Claim", "alice", 0, nil, gtU("e", r33E1))
	c4 := w.readU(v4, fmt.Sprintf("c%d_%s", r33E1, ta))
	if c4 == 0 || c4 > P04 || w.held(v4, crypto.ZEROHASH) != held4-c4 || w.held(v3, crypto.ZEROHASH) != held3 {
		t.Fatalf("L9: v4 claim %d (pot %d), v4 %d -> %d, v3 %d -> %d", c4, P04, held4, w.held(v4, crypto.ZEROHASH), held3, w.held(v3, crypto.ZEROHASH))
	}
	w.must(v3, "Claim", "alice", 0, nil, gtU("e", r33E1))
	c3 := w.readU(v3, fmt.Sprintf("c%d_%s", r33E1, ta))
	if c3 == 0 || w.held(v3, crypto.ZEROHASH) != held3-c3 {
		t.Fatalf("L9: v3 claim %d, v3 %d -> %d", c3, held3, w.held(v3, crypto.ZEROHASH))
	}
	p3Identities(t, w, v4, r33E1, r33E1+8, []string{ta, tb})
	p3Identities(t, w, v3, r33E1, r33E1+8, []string{ta, tb})
	t.Logf("AP1-02 ACCEPTED (L9 bound): block %d credits alice 3 times in each pool, once per pool; v4 pays %d from its own pot %d, v3 pays %d from its own; conservation holds in both", h, c4, P04, c3)
}

// AP1-03 FIXED: DropStage(h, i) deletes the caller's own part x<h>_<tag>_<i> at any time (proven or not); it never
// touches another stager's part and reverts on a missing part
func TestR34PoolV4AP103DropStage(t *testing.T) {
	w, sc := p4World(t, "v4")
	ta, tb := w.poolTag("alice"), w.poolTag("bob")
	w.must(sc, "Register", "alice", 1000, nil)
	w.must(sc, "Register", "bob", 1000, nil)
	h := r33E1*r33Len + 60
	b := p4Synth10(t, h, []string{ta, ta}, 0, make([]byte, 32), 0)
	p4Anchor(t, w, sc, b, h)
	parts := p4Parts(b.raw, 300)
	at := h + 1
	stage := func(who string, i uint64, x string) {
		t.Helper()
		if _, _, err := w.runAt(sc, p4Later(at, 1), at, "Stage", who, 20000, gtU("h", h), gtU("i", i), gtS("hx", x)); err != nil {
			t.Fatalf("%s Stage %d: %v", who, i, err)
		}
	}
	drop := func(who string, i uint64) error {
		_, _, err := w.runAt(sc, p4Later(at, 6), at, "DropStage", who, 20000, gtU("h", h), gtU("i", i))
		return err
	}
	for i, x := range parts {
		stage("alice", uint64(i), x)
		stage("bob", uint64(i), x)
	}
	stage("bob", 63, "00")
	// before the proof: bob withdraws a part he staged by mistake; alice's part with the same index stays
	stage("bob", 62, "00")
	if err := drop("bob", 62); err != nil || w.vExists(sc, fmt.Sprintf("x%d_%s_62", h, tb)) {
		t.Fatalf("DropStage before the proof: %v", err)
	}
	if _, _, err := w.runAt(sc, p4Later(at, 3), at, "ProveS", "bob", 20000, gtU("h", h), gtU("ntx", b.ntx), gtU("n", uint64(len(parts))), gtU("par", 0)); err != nil {
		t.Fatalf("bob ProveS: %v", err)
	}
	// bob cannot delete alice's parts: his DropStage(h, 0) names x<h>_<bob>_0, which ProveS already deleted
	if err := drop("bob", 0); err == nil {
		t.Fatalf("DropStage of a missing part accepted")
	}
	for i := range parts {
		if !w.vExists(sc, fmt.Sprintf("x%d_%s_%d", h, ta, i)) {
			t.Fatalf("alice's part %d deleted by someone else", i)
		}
	}
	// after the proof the leftovers can now be removed by their stagers
	for i := range parts {
		if err := drop("alice", uint64(i)); err != nil {
			t.Fatalf("alice DropStage %d: %v", i, err)
		}
	}
	if err := drop("bob", 63); err != nil {
		t.Fatalf("bob DropStage 63: %v", err)
	}
	left := 0
	for _, tg := range []string{ta, tb} {
		for i := 0; i < 64; i++ {
			if w.vExists(sc, fmt.Sprintf("x%d_%s_%d", h, tg, i)) {
				left++
			}
		}
	}
	if left != 0 {
		t.Fatalf("AP1-03 not fixed: %d staged parts left", left)
	}
	if err := drop("alice", 0); err == nil {
		t.Fatalf("a second DropStage of the same part accepted")
	}
	if _, _, err := w.runAt(sc, p4Later(at, 7), at, "DropStage", "alice", 20000, gtU("h", h), gtU("i", 0)); err == nil {
		t.Fatalf("DropStage of a deleted part accepted")
	}
	w.mustFail(sc, "DropStage", "alice", 1, nil, "GT-A13: no deposit expected", gtU("h", h), gtU("i", 0))
	t.Logf("AP1-03 FIXED: after bob's ProveS of %d, alice's %d leftover parts and bob's stray part 63 are deleted by their own DropStage; no part is left; nobody deletes another's part", h, len(parts))
}

// AP1-04 FIXED: Initialize refuses S < 25,000 (the smallest WS4 lock_leverage candidate; the mainnet S is 500,000,
// D-GT-56): a 1-atomic lock can no longer saturate the boost
func TestR34PoolV4AP104SBound(t *testing.T) {
	w := gtNew(t, "owner", "alice", "prover")
	w.at(r33E1*r33Len - 900)
	for _, S := range []uint64{1, 2, 24999} {
		if _, _, _, err := p4InstallArgs(w, "owner", S, true); err == nil {
			t.Fatalf("AP1-04 not fixed: Initialize(S = %d) installed", S)
		}
	}
	sc := p4Install(w, "owner", 25000)
	ta := w.poolTag("alice")
	w.must(sc, "Register", "alice", 1000, nil)
	w.must(sc, "Lock", "alice", 1, nil, gtU("T", 128000))
	h := r33E1*r33Len + 20
	if err := ap1Prove(t, w, sc, p4Synth10(t, h, []string{ta}, 0, make([]byte, 32), 0), h, h+1, 1); err != nil {
		t.Fatalf("prove: %v", err)
	}
	if W := w.readU(sc, fmt.Sprintf("W%d_%s", r33E1, ta)); W != 100 {
		t.Fatalf("a 1-atomic lock at the smallest S weighs %d, want 100", W)
	}
	t.Logf("AP1-04 FIXED: Initialize(S) refuses 1, 2 and 24,999; at S = 25,000 a 1-atomic 128,000-block lock weighs 100 (boost 0)")
}

// AB1-01 FIXED: Subscribe keys sub_<SHA3256(SCID + key)>: the key no longer starts with the gt_pool tag, differs per
// beacon deployment, and Unsubscribe finds it. It does NOT unlink: anyone holding the key (the pool's tag_<t>, the
// ring-2 signer of the tx) recomputes it (R34c AB2-01, TestR34BeaconV3AB201SubKeyPseudonym)
func TestR34BeaconV3AB101SubKeyScidBound(t *testing.T) {
	w, bc := bc3World(t, bc3File, "alice")
	bc2 := w.installV3(bc3File, "owner")
	key := func(sc crypto.Hash) string {
		h := sha3.Sum256(append(append([]byte{}, sc[:]...), w.addr["alice"].Compressed()...))
		return "sub_" + hex.EncodeToString(h[:])
	}
	plain := sha3.Sum256(w.addr["alice"].Compressed())
	w.must(bc, "Subscribe", "alice", 0, nil)
	w.must(bc2, "Subscribe", "alice", 0, nil)
	if !w.vExists(bc, key(bc)) || !w.vExists(bc2, key(bc2)) || key(bc) == key(bc2) {
		t.Fatalf("AB1-01: subscriber keys not SCID-bound")
	}
	if w.vExists(bc, "sub_"+hex.EncodeToString(plain[:])) || key(bc)[4:20] == w.poolTag("alice") {
		t.Fatalf("AB1-01 not fixed: the subscriber key carries the pool tag")
	}
	w.mustFail(bc, "Subscribe", "alice", 0, nil, "subscribed once")
	w.must(bc, "Unsubscribe", "alice", 0, nil)
	if w.vExists(bc, key(bc)) || w.readU(bc, "nsub") != 0 || !w.vExists(bc2, key(bc2)) {
		t.Fatalf("Unsubscribe")
	}
	t.Logf("AB1-01 FIXED: sub key %s... (12-hex) != the pool tag %s...; it differs per beacon SCID", key(bc)[4:16], w.poolTag("alice")[:12])
}

// AB1-02 ACCEPTED: a figure re-measured over a wider range (a later ProveParent of an earlier height widens the
// pool_e<e> range the cycle computes from pr<h>, gt_pool_cycle.beacon_ranges) is republished with a smaller from, so v3
// keeps from free. Bound: only the owner publishes, upto never falls, and the history keeps the replaced range.
func TestR34BeaconV3AB102FromRegressBound(t *testing.T) {
	w, bc := bc3World(t, bc3File, "alice")
	w.must(bc, "Publish", "owner", 0, nil, gtS("k", "hashrate"), gtS("v", "96k"), gtU("from", 900), gtU("upto", 950))
	w.mustFail(bc, "Publish", "alice", 0, nil, "owner only", gtS("k", "hashrate"), gtS("v", "96k"), gtU("from", 1), gtU("upto", 950))
	w.mustFail(bc, "Publish", "owner", 0, nil, "upto monotone", gtS("k", "hashrate"), gtS("v", "96k"), gtU("from", 1), gtU("upto", 949))
	w.must(bc, "Publish", "owner", 0, nil, gtS("k", "hashrate"), gtS("v", "96k"), gtU("from", 1), gtU("upto", 950))
	if w.read(bc, "r_hashrate").(string) != "1-950" {
		t.Fatalf("AB1-02: the wider range is refused")
	}
	o := w.read(bc, "o1_hashrate").(string)
	if p := strings.SplitN(o, " | ", 3); len(p) != 3 || p[0] != "900-950" || p[2] != "96k" {
		t.Fatalf("AB1-02 bound: history %q does not keep the replaced range", o)
	}
	t.Logf("AB1-02 ACCEPTED (bound): from 900 -> 1 accepted for the owner only, upto 949 < 950 refused, history o1 = %q", o)
}

// AP1-05 (PLAUSIBLE: unreachable on chain, the deposit is a real balance of a ~2.1e12-atomic supply) FIXED anyway: the
// stake-cap and escrow-cap checks are written without a sum that can wrap (DEROVALUE() > 10^13 - s). The simulator
// does not bound a deposit by a balance, so the wrap is driven here: a deposit of 2^64 - 5 on a stake of 10 is refused
// and nothing changes
func TestR34PoolV4AP105CapNoWrap(t *testing.T) {
	w, sc := p4World(t, "v4")
	ta := w.poolTag("alice")
	w.must(sc, "Register", "alice", 1000, nil)
	w.must(sc, "Lock", "alice", 10, nil, gtU("T", 2000))
	huge := ^uint64(0) - 4
	if err := w.call(sc, "Lock", "alice", huge, nil, gtU("T", 2000)); err == nil || w.readU(sc, "s_"+ta) != 10 || w.readU(sc, "stk") != 10 {
		t.Fatalf("AP1-05: a wrapping Lock deposit: err %v, s_ %d, stk %d", err, w.readU(sc, "s_"+ta), w.readU(sc, "stk"))
	}
	h := r33E1*r33Len + 20
	if err := ap1Prove(t, w, sc, p4Synth10(t, h, []string{ta}, 0, make([]byte, 32), 0), h, h+1, 1); err != nil {
		t.Fatalf("prove: %v", err)
	}
	w.at(h + 2)
	w.must(sc, "MakeWhole", "sponsor", 10, nil, gtU("e", r33E1), gtS("x", ta))
	k := fmt.Sprintf("mw%d_%s", r33E1, ta)
	if err := w.call(sc, "MakeWhole", "sponsor", huge, nil, gtU("e", r33E1), gtS("x", ta)); err == nil || w.readU(sc, k) != 10 {
		t.Fatalf("AP1-05: a wrapping MakeWhole deposit: err %v, mw %d", err, w.readU(sc, k))
	}
	w.must(sc, "Lock", "alice", plPmax-10, nil, gtU("T", 2000)) // exactly to the cap: accepted
	w.mustFail(sc, "Lock", "alice", 1, nil, "stake cap", gtU("T", 2000))
	t.Logf("AP1-05 FIXED: deposits of 2^64 - 5 on Lock (s 10) and MakeWhole (mw 10) refused, nothing stored; the cap 10^13 still reachable exactly")
}
