package dvm

// R34d independent audit round 5 of gt_prize v3.2 / gt_service v3.1: regressions for AUD5-S1 (service: the boost no
// longer moves another payer's rebate part) and AUD5-P1 (prize: the worst-case Draw gas). The auditor's PoCs
// (TestR34dAud5SvcOwnerBoostWash, TestR34dAud5PrizeDrawWorstGas, TestR34dAud5PrizeDrawWorstGasMixed, file
// dvm/r34d_audit_prizesvc_r2_test.go, never committed) are turned into the passing tests below (D-21: test file only).

import (
	"fmt"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
)

// aud5Wash: 9 honest unboosted payers of epoch 13 and n boosted owner Commits (the owner stakes 100 MAT), no sponsor.
// Returns the honest rebate each, the owner's net (its claim + the whole treasury it withdraws - its n fees) and the
// rebate part r of one fee.
func aud5Wash(t *testing.T, n int, boost, rho, minw uint64) (honestEach uint64, ownerNet int64, r uint64) {
	t.Helper()
	hs := r33Names("h", 9)
	sv := svcStart(t, svcV31, hs...)
	w := sv.w
	w.at(1000)
	sv.earn("owner")
	w.at(1201)
	sv.finalizeEarn(0)
	if boost != 100 || rho != 50 {
		w.must(sv.sc, "SetParams", "owner", 0, nil, gtU("fee", 1000), gtU("rho", rho), gtU("boost", boost), gtU("epoch", 100), gtU("minmat", 100))
	}
	if minw != 10000 {
		w.must(sv.sc, "SetMinW", "owner", 0, nil, gtU("minw", minw))
	}
	w.must(sv.sc, "Freeze", "owner", 0, nil)
	w.must(sv.sc, "StakeMAT", "owner", 0, map[crypto.Hash]uint64{sv.mat: 100})
	w.at(1300)
	for _, h := range hs {
		sv.commit(h, "doc-"+h, "s")
	}
	for i := 0; i < n; i++ {
		sv.commit("owner", fmt.Sprintf("wash-%d", i), "s")
	}
	k := "13:" + w.raw("owner")
	if n > 0 && w.readU(sv.sc, "w"+k) != uint64(n)*1000*(100+boost)/100 {
		t.Fatalf("scenario: owner weight %d, want boosted %d", w.readU(sv.sc, "w"+k), uint64(n)*1000*(100+boost)/100)
	}
	sv.check31()
	w.at(1400)
	var claimed uint64
	for i, h := range hs {
		b := w.held(sv.sc, crypto.ZEROHASH)
		w.must(sv.sc, "ClaimRebate", h, 0, nil, gtU("e", 13))
		got := b - w.held(sv.sc, crypto.ZEROHASH)
		if i > 0 && got != honestEach {
			t.Fatalf("n=%d: honest rebates differ %d / %d", n, got, honestEach)
		}
		honestEach = got
	}
	if n > 0 {
		b := w.held(sv.sc, crypto.ZEROHASH)
		w.must(sv.sc, "ClaimRebate", "owner", 0, nil, gtU("e", 13))
		claimed = b - w.held(sv.sc, crypto.ZEROHASH)
	}
	sv.check31()
	if w.readU(sv.sc, "burned") != 0 {
		t.Fatalf("n=%d: burned %d in an unsubsidised epoch", n, w.readU(sv.sc, "burned"))
	}
	tr := w.readU(sv.sc, "treasury")
	w.must(sv.sc, "WithdrawTreasury", "owner", 0, nil, gtU("amount", tr))
	sv.check31()
	if w.held(sv.sc, crypto.ZEROHASH) != 0 {
		t.Fatalf("n=%d: %d DERO left after every claim and the withdrawal", n, w.held(sv.sc, crypto.ZEROHASH))
	}
	return honestEach, int64(claimed) + int64(tr) - int64(n)*1000, 1000 * rho / 100
}

// AUD5-S1 regression: in an unsubsidised epoch every payer gets exactly its own rebate parts back (f<e>:<signer>,
// ClaimRebate 94) and only epool - F<e> is shared by boosted weight (ClaimRebate 80), so the owner's boosted wash
// Commits take nothing from the honest payers and net the owner exactly 0 over its no-wash baseline (it pays n fees,
// gets back n * r as rebate and n * (f - r) through the treasury). On the round-4 source the auditor measured, at the
// default boost 100: n=10 honest 327 (baseline 500), owner extra 1,557; n=200 honest 255, owner extra 2,205.
func TestR34dAud5SvcOwnerBoostWashBounded(t *testing.T) {
	for _, c := range []struct{ boost, rho, minw uint64 }{{100, 50, 10000}, {1000, 9, 55000}} {
		h0, net0, r := aud5Wash(t, 0, c.boost, c.rho, c.minw)
		if h0 != r {
			t.Fatalf("boost %d: baseline honest rebate %d, want r = %d", c.boost, h0, r)
		}
		for _, n := range []int{10, 50, 200} {
			h1, net1, _ := aud5Wash(t, n, c.boost, c.rho, c.minw)
			t.Logf("AUD5-S1 boost %d rho %d, owner boosted wash n=%d: honest rebate each %d (baseline %d = r), owner net %d (baseline %d), owner extra %d, honest loss %d",
				c.boost, c.rho, n, h1, h0, net1, net0, net1-net0, 9*(int64(h0)-int64(h1)))
			if h1 != r {
				t.Fatalf("boost %d n=%d: honest rebate %d, want r = %d", c.boost, n, h1, r)
			}
			if net1-net0 > 0 {
				t.Fatalf("boost %d n=%d: the owner's wash gains %d", c.boost, n, net1-net0)
			}
		}
	}
}

// AUD5-S1 control: the boost still works on a subsidy. Epoch 13: 9 unboosted payers and 1 boosted staker (b1, 100 MAT)
// reach W = 11,000 >= minw with a known 1,000,000 sponsorship: each payer gets its own 500 back plus the subsidy by
// boosted weight (1,000,000 * 1,000 / 11,000 = 90,909 unboosted; * 2,000 / 11,000 = 181,818 boosted); settle burns
// all of T = 5,000 (AUD6-S1; MIN(T, epool - F) gave the same here) and the claim rounding (1) goes to the treasury.
func TestR34dAud5SvcSubsidyStillBoosted(t *testing.T) {
	hs := r33Names("h", 9)
	sv := svcStart(t, svcV31, append([]string{"b1", "sp"}, hs...)...)
	w := sv.w
	w.at(1000)
	sv.earn("b1")
	w.at(1201)
	sv.finalizeEarn(0)
	w.must(sv.sc, "Freeze", "owner", 0, nil)
	w.must(sv.sc, "StakeMAT", "b1", 0, map[crypto.Hash]uint64{sv.mat: 100})
	w.at(1300)
	w.must(sv.sc, "Sponsor", "sp", 1000000, nil)
	for _, h := range hs {
		sv.commit(h, "doc-"+h, "s")
	}
	sv.commit("b1", "doc-b1", "s")
	if w.readU(sv.sc, "W13") != 11000 {
		t.Fatalf("W13 %d, want 11,000", w.readU(sv.sc, "W13"))
	}
	w.at(1400)
	for _, h := range hs {
		b := w.held(sv.sc, crypto.ZEROHASH)
		w.must(sv.sc, "ClaimRebate", h, 0, nil, gtU("e", 13))
		if got := b - w.held(sv.sc, crypto.ZEROHASH); got != 500+90909 {
			t.Fatalf("unboosted payer %s got %d, want 91,409", h, got)
		}
	}
	b := w.held(sv.sc, crypto.ZEROHASH)
	w.must(sv.sc, "ClaimRebate", "b1", 0, nil, gtU("e", 13))
	if got := b - w.held(sv.sc, crypto.ZEROHASH); got != 500+181818 {
		t.Fatalf("boosted payer got %d, want 182,318", got)
	}
	if w.readU(sv.sc, "burned") != 5000 || w.readU(sv.sc, "treasury") != 1000000-9*90909-181818 {
		t.Fatalf("burned %d treasury %d", w.readU(sv.sc, "burned"), w.readU(sv.sc, "treasury"))
	}
	sv.check31()
	t.Logf("AUD5-S1 control: subsidy shared by boosted weight (91,409 unboosted, 182,318 boosted), burned 5,000, treasury %d", w.readU(sv.sc, "treasury"))
}

// AUD5-P1 bound: the worst-case Draw. 64 entries; (a) all revealed, the pick on the last entry (also asserted in
// TestR34cPrizeV32Gas); (b) 63 forfeits and only j = 63 reveals and wins. Both within the 10M compute limit; (a) is the
// figure the sidecar states (7,120,000, 71.2 %).
func TestR34dAud5PrizeDrawWorstGas(t *testing.T) {
	for _, mixed := range []bool{false, true} {
		users := r33Names("g", 64)
		w, _, pz := pzcReady(t, pzcV32, nil, users...)
		w.must(pz, "SetParams", "owner", 0, nil, pzcParams(pzcRB, 10, 20, 64, 100, 100)...)
		w.must(pz, "Freeze", "owner", 0, nil)
		rs := w.readU(pz, "rs")
		w.at(rs)
		w.must(pz, "Fund", "sponsor", 5000, nil)
		nums := make([]uint64, 64)
		nums[63] = 63500
		if mixed {
			nums[63] = 7
		}
		for i, u := range users {
			w.apPEnter(pz, u, 1000, nums[i])
		}
		w.at(rs + 11)
		for i, u := range users {
			if !mixed || i == 63 {
				w.apPReveal(pz, u, uint64(i), nums[i])
			}
		}
		w.at(w.pzcEnd(pz, rs))
		w.must(pz, "Draw", "x", 0, nil)
		if w.readU(pz, "win0") != 63 {
			t.Fatalf("mixed=%v: winner %d, want 63", mixed, w.readU(pz, "win0"))
		}
		g := w.gas[pzcV32+":Draw"]
		t.Logf("AUD5-P1 worst-case Draw (mixed=%v, winner j=63): compute %d (%.1f %% of 10M), storage %d", mixed, g[0], 100*float64(g[0])/float64(vComputeLimit), g[1])
		if g[0] >= vComputeLimit || g[1] > vStorageLimit {
			t.Fatalf("mixed=%v: Draw gas %v over the limits", mixed, g)
		}
		if !mixed && g[0] != 7120000 {
			t.Fatalf("the stated worst case is 7,120,000, measured %d: restate the sidecar", g[0])
		}
	}
}
