package dvm

// R34 closure round 2 (r34d), INDEPENDENT AUDIT round 3 regressions for gt_prize v3.2 / gt_service v3.1 (D-21
// NON-CONSENSUS: test file only). The auditor's uncommitted PoCs (TestR34cAud3SvcRho100FreeCapture,
// TestR34cAud3SvcStakeLocksWithoutCommit) are kept here as regressions that assert the FIXED outcome.
//   AUD3-S1 service: Freeze 18 tied minw to 5 boosted fees but ignored rho; at rho 100 (boost 0, accepted by SetParams)
//           T<e> = f - r = 0 and a sniper that buys W = minw nets the whole known subsidy. FIXED: Freeze 19 refuses
//           unless minw / wmax * (fee - fee * rho / 100) >= fee, wmax = fee * (100 + boost) / 100: a capture of a known
//           subsidy costs at least one full fee of non-refundable contract fees (the f - r part of the Commits
//           needed to reach minw, which settle burns or the treasury keeps).
//   AUD3-S2 service + prize: StakeMAT stored ml = the current epoch / round, locking a fresh stake with no boosted
//           Commit / Enter. FIXED: StakeMAT stores no ml; UnstakeMAT 15 skips the lock when ml does not exist; the
//           service Commit 260 creates ml on the first boosted Commit (prize Enter 170 already STOREs it).
//   AUD3-C1 (client, reorg across the deadline) is closed in playbooks/gt_cycle.py (reveal_after, REORG_DEPTH 8) and
//           guarded by KAT IG5 of harness/kat/test_gt_integrate_r34c.py; the DVM simulator cannot reorg.

import (
	"fmt"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
)

// aud3dSnipe: fee 1,000, the given rho / boost / minw; a known Sponsor of 1,000,000 at 200; at 299 (last block of
// epoch 2) ONE address commits n minimum-fee Commits; RefundSponsor is refused and the sniper claims. Returns the
// sniper's net (received - fees paid) and the measured capture price (fees paid - rebates received excluding S).
func aud3dSnipe(t *testing.T, rho, boost, minw uint64, n int) (net int64, price uint64) {
	t.Helper()
	r := svcStart(t, svcV31, "sp", "atk")
	w := r.w
	w.must(r.sc, "SetParams", "owner", 0, nil, svParams(1000, rho, boost, 100, 100)...)
	w.must(r.sc, "SetMinW", "owner", 0, nil, gtU("minw", minw))
	w.must(r.sc, "Freeze", "owner", 0, nil)
	w.at(200)
	w.must(r.sc, "Sponsor", "sp", 1000000, nil)
	w.at(299)
	for i := 0; i < n; i++ {
		r.commit("atk", fmt.Sprintf("snipe-%d", i), "s")
	}
	if W := w.readU(r.sc, "W2"); W < minw {
		t.Fatalf("W %d below minw %d", W, minw)
	}
	w.at(300)
	w.mustFail(r.sc, "RefundSponsor", "sp", 0, nil, "W reached minw", gtU("e", 2))
	w.must(r.sc, "ClaimRebate", "atk", 0, nil, gtU("e", 2))
	r.check31()
	got := uint64(1000000) + uint64(n)*(1000*rho/100)
	w.deroIs("atk", got)
	paid := uint64(n) * 1000
	return int64(got) - int64(paid), paid - uint64(n)*(1000*rho/100)
}

// aud3dFreezeOK: SetParams(fee 1,000, rho, boost) + SetMinW(minw) succeed; returns whether Freeze is accepted.
func aud3dFreezeOK(t *testing.T, rho, boost, minw uint64) bool {
	t.Helper()
	r := svcStart(t, svcV31)
	r.w.must(r.sc, "SetParams", "owner", 0, nil, svParams(1000, rho, boost, 100, 100)...)
	r.w.must(r.sc, "SetMinW", "owner", 0, nil, gtU("minw", minw))
	return r.w.call(r.sc, "Freeze", "owner", 0, nil) == nil
}

// AUD3-S1 regression. Before the fix: rho 100 froze at minw 10,000 and the sniper netted 1,000,000 (the auditor's
// PoC output). Now: rho 100 never freezes (f - r = 0 whatever minw), rho 99 freezes only at minw >= 100,000 (100
// Commits x 10 retained = 1,000 = one fee), and at every accepted setting the measured capture price is >= one fee.
func TestR34dAud3SvcRhoPricedCapture(t *testing.T) {
	cases := []struct {
		rho, boost, minw uint64
		ok               bool
	}{
		{100, 0, 10000, false}, {100, 0, 10000000000000, false}, // rho 100: no price at any minw
		{99, 0, 10000, false}, {99, 0, 99999, false}, {99, 0, 100000, true},
		{50, 100, 10000, true}, {50, 0, 10000, true}, {9, 1000, 55000, true}, {80, 0, 5000, true}, {90, 0, 9999, false},
	}
	for _, c := range cases {
		if got := aud3dFreezeOK(t, c.rho, c.boost, c.minw); got != c.ok {
			t.Fatalf("rho %d boost %d minw %d: Freeze accepted %v, want %v", c.rho, c.boost, c.minw, got, c.ok)
		}
	}
	n50, p50 := aud3dSnipe(t, 50, 100, 10000, 10) // unboosted sniper at the default parameters
	n99, p99 := aud3dSnipe(t, 99, 0, 100000, 100) // the cheapest accepted rho-99 setting
	n80, p80 := aud3dSnipe(t, 80, 0, 5000, 5)     // minw 5 fees at rho 80: 5 x 200
	t.Logf("capture of a known 1,000,000: rho 50 net %d price %d; rho 99 net %d price %d; rho 80 net %d price %d", n50, p50, n99, p99, n80, p80)
	if n50 != 995000 || p50 != 5000 || n99 != 999000 || p99 != 1000 || n80 != 999000 || p80 != 1000 {
		t.Fatalf("capture nets %d/%d/%d prices %d/%d/%d", n50, n99, n80, p50, p99, p80)
	}
	t.Logf("AUD3-S1 FIXED: rho 100 refused at Freeze; every accepted setting prices a capture at >= one fee (1,000)")
}

// AUD3-S2 regression (service). Before the fix: a 100-MAT stake at 1201 with no Commit was refused at 1299 (the
// auditor's PoC). Now it unstakes in the same block and at 1299; StakeMAT leaves no ml key. A boosted Commit still
// locks the stake until the next epoch (the lock the AUD2-S3 design keeps).
func TestR34dAud3SvcStakeNoLockWithoutCommit(t *testing.T) {
	r := svcStart(t, svcV31, "u1")
	w := r.w
	w.at(1000)
	r.earn("u1")
	w.at(1201)
	r.finalizeEarn(0)
	w.must(r.sc, "Freeze", "owner", 0, nil)
	w.must(r.sc, "StakeMAT", "u1", 0, map[crypto.Hash]uint64{r.mat: 100})
	if w.read(r.sc, "ml"+w.raw("u1")) != nil {
		t.Fatalf("StakeMAT stored a lock %#v", w.read(r.sc, "ml"+w.raw("u1")))
	}
	w.must(r.sc, "UnstakeMAT", "u1", 0, nil, gtU("amount", 40)) // same block, epoch 12
	w.at(1299)
	w.must(r.sc, "UnstakeMAT", "u1", 0, nil, gtU("amount", 60))
	r.check31()
	w.must(r.sc, "StakeMAT", "u1", 0, map[crypto.Hash]uint64{r.mat: 100})
	r.commit("u1", "doc-u1", "s") // boosted (100 >= minmat 100): locks epoch 12
	if w.readU(r.sc, "w12:"+w.raw("u1")) != 2000 || w.readU(r.sc, "ml"+w.raw("u1")) != 12 {
		t.Fatalf("boosted commit: weight %d lock %#v", w.readU(r.sc, "w12:"+w.raw("u1")), w.read(r.sc, "ml"+w.raw("u1")))
	}
	w.mustFail(r.sc, "UnstakeMAT", "u1", 0, nil, "boosted Commit locks its epoch", gtU("amount", 100))
	w.at(1300)
	w.must(r.sc, "UnstakeMAT", "u1", 0, nil, gtU("amount", 100))
	if w.held(r.sc, r.mat) != 0 {
		t.Fatalf("MAT left: %d", w.held(r.sc, r.mat))
	}
	r.check31()
	t.Logf("AUD3-S2 FIXED (service): a stake with no Commit unstakes at once; a boosted Commit locks to the next epoch")
}

// AUD3-S2 regression (prize). Before the fix: StakeMAT stored ml = rd, so a stake with no Enter was locked until the
// next Draw (rd > ml). Now it unstakes in the same round; a boosted Enter (Enter 170) still locks it until the Draw.
func TestR34dAud3PrizeStakeNoLockWithoutEnter(t *testing.T) {
	w, mat, pz := pzcReady(t, pzcV32, []string{"m1"}, "m1")
	w.must(pz, "SetParams", "owner", 0, nil, pzcParams(pzcRB, 20, 20, 32, 100, 100)...)
	w.must(pz, "Freeze", "owner", 0, nil)
	w.must(pz, "StakeMAT", "m1", 0, map[crypto.Hash]uint64{mat: 100})
	if w.read(pz, "ml"+w.raw("m1")) != nil {
		t.Fatalf("StakeMAT stored a lock %#v", w.read(pz, "ml"+w.raw("m1")))
	}
	w.must(pz, "UnstakeMAT", "m1", 0, nil, gtU("amount", 100)) // round 0, no Enter, no Draw yet
	w.must(pz, "StakeMAT", "m1", 0, map[crypto.Hash]uint64{mat: 100})
	rs := w.readU(pz, "rs")
	w.at(rs)
	w.apPEnter(pz, "m1", 1000, 7) // boosted: t = 1,000 * 200 / 100
	if w.readU(pz, "t0_0") != 2000 || w.readU(pz, "ml"+w.raw("m1")) != 0 {
		t.Fatalf("boosted enter: weight %d lock %#v", w.readU(pz, "t0_0"), w.read(pz, "ml"+w.raw("m1")))
	}
	w.mustFail(pz, "UnstakeMAT", "m1", 0, nil, "boosted Enter locks until the Draw", gtU("amount", 100))
	w.at(rs + 21)
	w.apPReveal(pz, "m1", 0, 7)
	w.mustFail(pz, "UnstakeMAT", "m1", 0, nil, "still before the Draw", gtU("amount", 100))
	w.at(rs + 41)
	w.must(pz, "Draw", "x", 0, nil)
	w.must(pz, "UnstakeMAT", "m1", 0, nil, gtU("amount", 100))
	if w.held(pz, mat) != 0 {
		t.Fatalf("MAT left: %d", w.held(pz, mat))
	}
	w.pzcConserve(pz, "after the unstake")
	t.Logf("AUD3-S2 FIXED (prize): a stake with no Enter unstakes in its round; a boosted Enter locks it until the Draw")
}
