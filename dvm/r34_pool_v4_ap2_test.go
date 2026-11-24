package dvm

// R34c independent audit, round 2, on gt_pool v4 (gametheory/contracts/r34/gt_pool_v4.bas) and gt_beacon v3: the
// auditor's proofs of concept (dvm/r34c_audit_pool_r2_test.go, uncommitted) turned into regressions (FIXED) or into
// bound tests of a stated limit (ACCEPTED). D-21: non-consensus, tests only.
//
//   AP2-01 (low)  FIXED: credit() line 35 refuses a tag registered after h + grace, so a delayed proof treats it as a
//                 non-member (u<h>) exactly as Late line 85 does                       TestR34PoolV4AP201DelayedProofGraceBound
//   AP2-02 (low)  ACCEPTED as L10: the boost is per credit and the tag is miner-chosen, so work mined under a staked
//                 tag is boosted (rentable); bound: weight <= 200, 30 % cap, transfer <= 3 - 2 sqrt 2 of P0
//                                                                                         TestR34PoolV4AP202BoostRentalBound
//   AP2-03 (info) ACCEPTED as L11: a make-whole deposit is the named tag's for good (no expiry, no return); bound: only
//                 a credited (e, tag), only that tag's key takes it, never lost, I1/I13   TestR34PoolV4AP203EscrowHeldForTag
//   AB2-01 (info) ACCEPTED (doc corrected): sub_<SHA3256(SCID + key)> is a pseudonym anyone links from a known key;
//                 bound: a key the observer does not know stays unlinked from storage     TestR34BeaconV3AB201SubKeyPseudonym
//   AP2-04 (info) ACCEPTED as L12: a reverted anonymous Fund/MakeWhole loses its deposit (chain revert rule); no DVM
//                 test (the simulator cannot refund a zero signer); the tooling pre-check pool_v4.deposit_precheck is
//                 the bound (KAT K21)

import (
	"encoding/hex"
	"fmt"
	"testing"

	"golang.org/x/crypto/sha3"
)

// AP2-01 FIXED: the same block, the same registration heights, a proof at h + 301: a member registered after h + grace
// is not credited (no W key, its tag is in u<h>, Late refuses it); a member registered exactly at h + grace is
// credited by the same delayed proof (the bound is the one Late line 85 applies)
func TestR34PoolV4AP201DelayedProofGraceBound(t *testing.T) {
	e := r33E1 + 1
	h := e*r33Len + 20
	for _, c := range []struct {
		reg    uint64 // registration height - h
		credit bool
	}{{300, false}, {101, false}, {100, true}, {50, true}} {
		w, sc := p4World(t, "v4")
		tc := w.poolTag("carol")
		b := p4Synth10(t, h, ap1Tags(tc), 0, make([]byte, 32), 0)
		G := w.readU(sc, "grace")
		p4Anchor(t, w, sc, b, h)
		w.at(h + c.reg)
		w.must(sc, "Register", "carol", 1000, nil)
		if rh := w.readU(sc, "rh_"+tc); rh != h+c.reg {
			t.Fatalf("rh %d", rh)
		}
		if _, _, err := w.runAt(sc, p4Later(h+301, 2), h+301, "ProveBlock", "prover", 20000, gtU("h", h), gtS("hx", b.hx), gtU("ntx", b.ntx)); err != nil {
			t.Fatalf("delayed proof: %v", err)
		}
		wk := fmt.Sprintf("W%d_%s", e, tc)
		if c.credit {
			if W := w.readU(sc, wk); W != 9*100 || w.vExists(sc, fmt.Sprintf("u%d", h)) {
				t.Fatalf("AP2-01: registered at h + %d (<= h + grace %d): W %d, u<h> %v", c.reg, G, W, w.vExists(sc, fmt.Sprintf("u%d", h)))
			}
		} else {
			if w.vExists(sc, wk) || w.vExists(sc, fmt.Sprintf("TW%d", e)) {
				t.Fatalf("AP2-01 NOT FIXED: carol registered at h + %d (> h + grace %d) credited by a proof at h + 301", c.reg, G)
			}
			u, _ := w.read(sc, fmt.Sprintf("u%d", h)).(string)
			if len(u) != 9*8 || hex.EncodeToString([]byte(u[:8])) != tc {
				t.Fatalf("AP2-01: carol's miniblocks not stored as a non-member's in u<h> (%d bytes)", len(u))
			}
			w.mustFail(sc, "Late", "carol", 0, nil, "PA-03: registered after h + grace", gtU("h", h))
		}
		p3Identities(t, w, sc, r33E1, r33E1+10, []string{tc})
		t.Logf("AP2-01 FIXED: carol registered at h + %d (grace %d), block h proven at h + 301: credited %v", c.reg, G, c.credit)
	}
}

// AP2-02 ACCEPTED (L10): the boost is per credited miniblock and the tag is chosen by whoever mines, so work moved
// onto a staked tag is boosted by that tag's one stake. The contract cannot tell whose hash power produced a
// miniblock; a volume-proportional boost would still be rentable up to its quota, would change I6 (the weight of a
// block would depend on the proof order, breaking AP1-01's weight-fixed-at-block rule). Bound, measured over the
// moved volume: every credit weighs <= 200 (the merged TW grows by exactly 9 x 100 per moved block), the merged
// identity is paid <= cap % of P0, and the coalition gains <= (3 - 2 sqrt 2) P0 over the split world.
func TestR34PoolV4AP202BoostRentalBound(t *testing.T) {
	S := uint64(100000)
	e := r33E1 + 3
	run := func(nb int, merged bool) (ca, cb, TW, P0, cap uint64) {
		w, sc := p4World(t, "v4")
		ta, tb, tc := w.poolTag("alice"), w.poolTag("bob"), w.poolTag("carol")
		w.at(e*r33Len - 900)
		for _, n := range []string{"alice", "bob", "carol"} {
			w.must(sc, "Register", n, 1000, nil)
		}
		w.must(sc, "Lock", "alice", S, nil, gtU("T", 128000))
		w.must(sc, "Fund", "sponsor", 8000000, nil, gtU("e", e))
		k := 0
		prove := func(tag string) {
			h := e*r33Len + 20 + uint64(k)
			if err := ap1Prove(t, w, sc, p4Synth10(t, h, ap1Tags(tag), 10*k, make([]byte, 32), 0), h, h+1, byte(k)); err != nil {
				t.Fatalf("prove %d: %v", h, err)
			}
			k++
		}
		prove(ta) // alice's own block
		for i := 0; i < nb; i++ {
			if merged {
				prove(ta) // bob's work mined under alice's tag
			} else {
				prove(tb)
			}
		}
		for i := 0; i < 10; i++ {
			prove(tc) // carol: unboosted outside work
		}
		w.at((e+1)*r33Len + 100)
		w.must(sc, "Claim", "alice", 0, nil, gtU("e", e))
		ca = w.readU(sc, fmt.Sprintf("c%d_%s", e, ta))
		if !merged {
			w.must(sc, "Claim", "bob", 0, nil, gtU("e", e))
			cb = w.readU(sc, fmt.Sprintf("c%d_%s", e, tb))
		}
		TW = w.readU(sc, fmt.Sprintf("TW%d", e))
		P0 = w.readU(sc, fmt.Sprintf("P0_%d", e))
		cap = w.readU(sc, "cap")
		p3Identities(t, w, sc, r33E1, e+8, []string{ta, tb, tc})
		return
	}
	for _, nb := range []int{1, 2, 4} {
		sa, sb, stw, P0, cp := run(nb, false)
		ma, _, mtw, mP0, _ := run(nb, true)
		if P0 != mP0 {
			t.Fatalf("P0 differs: %d vs %d", P0, mP0)
		}
		if mtw-stw != uint64(nb)*9*100 {
			t.Fatalf("L10 bound fails: moved %d blocks add %d to TW (want %d: weight <= 200)", nb, mtw-stw, nb*9*100)
		}
		if ma > P0*cp/100 {
			t.Fatalf("L10 bound fails: merged identity paid %d > cap %d %% of P0 %d", ma, cp, P0)
		}
		gain := int64(ma) - int64(sa) - int64(sb)
		if gain > 0 && uint64(gain)*1000000 > 171573*P0 {
			t.Fatalf("L10 bound fails: gain %d > (3 - 2 sqrt 2) P0 (P0 %d)", gain, P0)
		}
		t.Logf("AP2-02 ACCEPTED (L10): %d of bob's blocks under alice's staked tag: split %d + %d, merged %d (gain %+d = %+.4f P0, bound 0.1716; cap %d = %d %% of P0); TW %d -> %d",
			nb, sa, sb, ma, gain, float64(gain)/float64(P0), P0*cp/100, cp, stw, mtw)
	}
}

// AP2-03 ACCEPTED (L11): MakeWhole(e, x) holds the deposit for the credited tag x; nobody else (the depositor, the
// owner, another member, SweepAsset) can take or return it, and it does not expire. A return path would need the
// depositor's key per deposit (an anonymous depositor has none) and would let the operator take back a make-whole,
// which is what GT-B86 moved into the contract to prevent. Bound: only a credited (e, x), never lost, only x's key,
// once, I1/I13; the playbook pre-checks x is owed and the amount equals owed (pool_v4.deposit_precheck, KAT K21).
func TestR34PoolV4AP203EscrowHeldForTag(t *testing.T) {
	w, sc := p4World(t, "v4")
	ta, tb := w.poolTag("alice"), w.poolTag("bob")
	w.must(sc, "Register", "alice", 1000, nil)
	w.must(sc, "Register", "bob", 1000, nil)
	h := r33E1*r33Len + 30
	if err := ap1Prove(t, w, sc, p4Synth10(t, h, []string{ta, tb}, 0, make([]byte, 32), 0), h, h+1, 1); err != nil {
		t.Fatalf("prove: %v", err)
	}
	w.mustFail(sc, "MakeWhole", "sponsor", 5000, nil, "uncredited tag", gtU("e", r33E1), gtS("x", w.poolTag("carol")))
	w.mustFail(sc, "MakeWhole", "sponsor", 5000, nil, "uncredited epoch", gtU("e", r33E1+1), gtS("x", tb))
	w.must(sc, "MakeWhole", "sponsor", 5000, nil, gtU("e", r33E1), gtS("x", tb))
	for _, who := range []string{"sponsor", "owner", "alice"} {
		w.mustFail(sc, "ClaimMW", who, 0, nil, "only the tag's key", gtU("e", r33E1))
	}
	w.mustFail(sc, "SweepAsset", "owner", 0, nil, "DERO never swept", gtS("asset", hex.EncodeToString(make([]byte, 32))), gtU("amt", 5000), gtS("to", w.addr["sponsor"].String()))
	w.at((r33E1 + 40) * r33Len)
	if held := w.readU(sc, "inM") - w.readU(sc, "outM"); held != 5000 || w.readU(sc, fmt.Sprintf("mw%d_%s", r33E1, tb)) != 5000 {
		t.Fatalf("L11 bound fails: escrow %d after 40 epochs", held)
	}
	w.must(sc, "ClaimMW", "bob", 0, nil, gtU("e", r33E1))
	w.mustFail(sc, "ClaimMW", "bob", 0, nil, "once per deposit", gtU("e", r33E1))
	if w.readU(sc, "outM") != 5000 || w.readU(sc, fmt.Sprintf("mp%d_%s", r33E1, tb)) != 5000 {
		t.Fatalf("L11: ClaimMW")
	}
	p3Identities(t, w, sc, r33E1, r33E1+8, []string{ta, tb})
	t.Logf("AP2-03 ACCEPTED (L11): a 5,000 deposit to bob's credited tag is refused to the sponsor, the owner and alice, is not sweepable, is held 40 epochs later, and only bob takes it, once")
}

// AB2-01 ACCEPTED (documentation corrected): sub_<SHA3256(SCID + key)> is a public function of a public key, so an
// observer that knows a key (every pool member's full key is in tag_<t>; the ring-2 signer of Subscribe is in the tx)
// links it to its subscription. Bound: from storage alone, a subscriber whose key the observer does not hold (dave,
// subscribed, never a pool member) stays unlinked, and the key differs per beacon SCID.
func TestR34BeaconV3AB201SubKeyPseudonym(t *testing.T) {
	w, pool := p4World(t, "v4", "dave")
	w.at(1000)
	bc := w.installV3(bc3File, "owner")
	w.at(r33E1*r33Len + 20)
	for _, n := range []string{"alice", "bob", "carol"} {
		w.must(pool, "Register", n, 1000, nil)
	}
	for _, n := range []string{"alice", "carol", "dave"} {
		w.must(bc, "Subscribe", n, 0, nil)
	}
	pv, bv := p4Vars(t, w, pool), p4Vars(t, w, bc)
	linked := map[string]bool{}
	members := 0
	for k, v := range pv {
		if len(k) != 20 || k[:4] != "tag_" {
			continue
		}
		members++
		key, _ := hex.DecodeString(v.(string))
		hsh := sha3.Sum256(append(append([]byte{}, bc[:]...), key...))
		if _, ok := bv["sub_"+hex.EncodeToString(hsh[:])]; ok {
			linked["sub_"+hex.EncodeToString(hsh[:])] = true
		}
	}
	subs := 0
	for k := range bv {
		if len(k) == 68 && k[:4] == "sub_" {
			subs++
		}
	}
	if members != 3 || subs != 3 || len(linked) != 2 {
		t.Fatalf("AB2-01 bound: members %d, subscribers %d, linked from pool storage %d (want 3, 3, 2)", members, subs, len(linked))
	}
	dk := sha3.Sum256(append(append([]byte{}, bc[:]...), w.addr["dave"].Compressed()...))
	if linked["sub_"+hex.EncodeToString(dk[:])] || bv["sub_"+hex.EncodeToString(dk[:])] == nil {
		t.Fatalf("AB2-01 bound: dave (no published key) linked or not subscribed")
	}
	t.Logf("AB2-01 ACCEPTED: %d of %d subscribers linked from the pool's published keys (a pseudonym, not unlinkable); the subscriber with no published key stays unlinked from storage", len(linked), subs)
}
