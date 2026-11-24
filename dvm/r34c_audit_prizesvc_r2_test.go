package dvm

// R34 closure, INDEPENDENT AUDIT round 2 regressions for gt_prize v3.2 / gt_service v3.1 (D-21 NON-CONSENSUS: test
// file only). Each PoC of the audit is kept as a regression that now asserts the fixed outcome.
//   AUD2-S1 service: a 1-atomic Sponsor (anonymous at any W, or known once W >= minw) made epool > F, and settle burned
//           the epoch's WHOLE treasury share T<e>. FIXED: settle burns MIN(T<e>, epool(e) - F<e>) (the subsidy actually
//           shared) and sends the rest of T<e> to the treasury. The AUD1-S1 owner-capture bound still holds: an owner
//           capturing S alone nets MAX(0, S - T) <= S - minw * 100 / (100 + boost) * (100 - rho) / 100.
//           The roll variant (1 atomic placed in a payer-less epoch, rolled into the payers' epoch) is fixed the same way.
//           SUPERSEDED in closure round 3 by AUD6-S1 (dvm/r34e_audit_prizesvc_r6_test.go): MIN(T, epool - F) let the
//           owner's f - r come back through the treasury whenever epool - F <= the other payers' T, so settle again
//           burns ALL of T<e> in a subsidised epoch, and the dust grief is bounded instead by Sponsor 20 (a sponsorship
//           below one fee is refused). The three AUD2-S1 tests below now assert that rule.
//   AUD2-S3 service: Commit locked the MAT stake of a staker below minmat (no boost). FIXED: Commit 255 skips the ml
//           update when the Commit was not boosted (w == f); SetParams 37 bounds minmat <= 10^12.
//   AUD2-P2 prize: locks lasted up to commitw + revealw + dly <= 2,001,000 blocks. FIXED: SetParams 35 bounds commitw and
//           revealw to 10^5 each, so a deposit is locked at most dly + commitw + revealw + 1 <= 201,001 blocks after
//           Freeze or a Draw (stated in the sidecar); anyone can Draw then, so nothing depends on the owner.
//   AUD2-P1 (anonymous revert destroys the deposit) is not reachable in the DVM simulator (it panics on an anonymous
//           revert that carries a deposit); ACCEPTED as a stated limit, bounded by KAT Q15 (every gt_cycle SC call and
//           install uses ringsize 2, so the helpers can never send one).

import (
	"fmt"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
)

func aud2Payers(n int) []string {
	s := make([]string, n)
	for i := range s {
		s[i] = fmt.Sprintf("p%d", i)
	}
	return s
}

// AUD2-S1 regression, restated by AUD6-S1 (closure round 3). Defaults (fee 1,000, rho 50, minw 10,000). Ten payers
// commit in each of epochs 2..5 (W = minw, T = 5,000, F = 5,000 each). A known Sponsor of 1 atomic and of 999 (below
// one fee) is REFUSED (Sponsor 20); an anonymous one cannot be replayed (the simulator panics on an anonymous revert
// that carries a deposit), Sponsor 20 is checked statically by KAT Q19. Epoch 2: no sponsor -> treasury +5,000.
// Epoch 3: an anonymous Sponsor of exactly one fee (1,000) -> burned +5,000 (all of T), treasury +0, each payer 500 +
// 100. Epoch 4: a known 1,000 -> the same. Epoch 5: a known 7,000 -> burned +5,000, each payer 500 + 700. The grief
// bound: the cheapest sponsorship (one fee) removes T<e> from the owner's treasury and pays all of itself to the payers.
func TestR34cAud2SvcDustSponsorBounded(t *testing.T) {
	ps := aud2Payers(10)
	r := svcStart(t, svcV31, append(ps, "grief")...)
	w := r.w
	w.must(r.sc, "Freeze", "owner", 0, nil)
	for _, e := range []uint64{2, 3, 4, 5} {
		w.at(e * 100)
		for i, p := range ps {
			r.commit(p, fmt.Sprintf("d%d-%d", e, i), "s")
		}
		switch e {
		case 3:
			w.mustFail(r.sc, "Sponsor", "grief", 1, nil, "a 1-atomic sponsorship (below one fee)")
			w.mustFail(r.sc, "Sponsor", "grief", 999, nil, "a sponsorship below one fee")
			if err := w.callAnon(r.sc, "Sponsor", 1000); err != nil {
				t.Fatalf("anonymous one-fee Sponsor: %v", err)
			}
		case 4:
			w.must(r.sc, "Sponsor", "grief", 1000, nil)
		case 5:
			w.must(r.sc, "Sponsor", "grief", 7000, nil)
		}
		r.check31()
	}
	w.at(600)
	claimAll := func(e uint64) (dt, db, each uint64) {
		t0, b0 := w.readU(r.sc, "treasury"), w.readU(r.sc, "burned")
		for i, p := range ps {
			h0 := w.held(r.sc, crypto.ZEROHASH)
			w.must(r.sc, "ClaimRebate", p, 0, nil, gtU("e", e))
			got := h0 - w.held(r.sc, crypto.ZEROHASH)
			if i > 0 && got != each {
				t.Fatalf("epoch %d: unequal rebates %d / %d", e, got, each)
			}
			each = got
		}
		r.check31()
		return w.readU(r.sc, "treasury") - t0, w.readU(r.sc, "burned") - b0, each
	}
	want := map[uint64][3]uint64{2: {5000, 0, 500}, 3: {0, 5000, 600}, 4: {0, 5000, 600}, 5: {0, 5000, 1200}}
	for _, e := range []uint64{2, 3, 4, 5} {
		dt, db, each := claimAll(e)
		t.Logf("epoch %d: treasury +%d burned +%d, each payer %d", e, dt, db, each)
		if dt != want[e][0] || db != want[e][1] || each != want[e][2] {
			t.Fatalf("AUD2-S1/AUD6-S1 epoch %d: treasury +%d burned +%d each %d, want +%d / +%d / %d", e, dt, db, each, want[e][0], want[e][1], want[e][2])
		}
	}
	t.Logf("AUD2-S1 restated by AUD6-S1: a sponsorship below one fee is refused; the cheapest one (1,000, anonymous or known) burns T 5,000 and pays the payers +100 each; a no-subsidy epoch pays the treasury 5,000")
}

// AUD2-S1 roll variant, restated by AUD6-S1: a known 999 is refused; one fee (1,000) sponsored anonymously into an
// EARLIER payer-less epoch rolls into the payers' epoch, which is then subsidised: all of T (5,000) is burned and the
// 1,000 goes to the payers (600 each). The roll can carry only sponsorships of at least one fee.
func TestR34cAud2SvcDustRollBounded(t *testing.T) {
	ps := aud2Payers(10)
	r := svcStart(t, svcV31, ps...)
	w := r.w
	w.must(r.sc, "Freeze", "owner", 0, nil)
	w.at(200)
	w.mustFail(r.sc, "Sponsor", "p0", 999, nil, "below one fee")
	if err := w.callAnon(r.sc, "Sponsor", 1000); err != nil { // epoch 2, nobody pays
		t.Fatalf("anonymous Sponsor: %v", err)
	}
	w.at(300)
	for i, p := range ps {
		r.commit(p, fmt.Sprintf("d%d", i), "s") // the first Commit of epoch 3 rolls the 1 atomic in
	}
	if w.readU(r.sc, "R2") != 3 {
		t.Fatalf("no roll")
	}
	w.at(400)
	for _, p := range ps {
		w.must(r.sc, "ClaimRebate", p, 0, nil, gtU("e", 3))
		w.deroIs(p, 600)
	}
	r.check31()
	tr, b := w.readU(r.sc, "treasury"), w.readU(r.sc, "burned")
	t.Logf("epoch 3 after a rolled-in 1,000: treasury %d burned %d, each payer 600", tr, b)
	if b != 5000 || tr != 0 {
		t.Fatalf("AUD6-S1 roll variant: treasury %d burned %d, want 0 / 5,000", tr, b)
	}
}

// AUD2-S1 bound re-check, restated by AUD6-S1: the owner alone buys W = minw (10 Commits) to capture a known S smaller
// than T. With all of T burned in a subsidised epoch the owner's net is S - T = S - n * (f - r) exactly (the stated
// bound): S = 3,000 < T = 5,000 nets -2,000 (rebate 8,000, treasury 0, WithdrawTreasury refused, 10,000 of fees).
func TestR34cAud2SvcOwnerCaptureSmallS(t *testing.T) {
	r := svcStart(t, svcV31, "sp")
	w := r.w
	w.must(r.sc, "Freeze", "owner", 0, nil)
	w.at(200)
	w.must(r.sc, "Sponsor", "sp", 3000, nil)
	w.at(299)
	for i := 0; i < 10; i++ {
		r.commit("owner", fmt.Sprintf("own-%d", i), "s")
	}
	w.at(300)
	w.must(r.sc, "ClaimRebate", "owner", 0, nil, gtU("e", 2))
	r.check31()
	if w.readU(r.sc, "burned") != 5000 || w.readU(r.sc, "treasury") != 0 {
		t.Fatalf("settle: burned %d treasury %d", w.readU(r.sc, "burned"), w.readU(r.sc, "treasury"))
	}
	w.mustFail(r.sc, "WithdrawTreasury", "owner", 0, nil, "an empty treasury", gtU("amount", 1))
	w.deroIs("owner", 8000) // received 8,000 rebate for 10,000 of fees: net -2,000 = S - n * (f - r)
	r.check31()
	net := int64(8000) - int64(10*1000)
	bound := int64(3000) - int64(10*(1000-500))
	if net != bound {
		t.Fatalf("owner net %d (bound %d)", net, bound)
	}
	t.Logf("AUD6-S1 owner bound: S 3,000 < T 5,000 -> owner net %d = S - n * (f - r); burned 5,000 = all of T", net)
}

// AUD2-S3 regression: minmat is bounded to 1..10^12; a staker below minmat (no boost) is NOT locked by its Commit and
// may unstake in the same epoch; a boosted staker is locked for the epoch of its boosted Commit, as before.
func TestR34cAud2SvcUnboostedCommitNoLock(t *testing.T) {
	r := svcStart(t, svcV31, "u1", "u2")
	w := r.w
	w.mustFail(r.sc, "SetParams", "owner", 0, nil, "minmat above 10^12", svParams(1000, 50, 100, 100, 1000000000001)...)
	w.must(r.sc, "SetParams", "owner", 0, nil, svParams(1000, 50, 100, 100, 1000000000000)...)
	w.must(r.sc, "SetParams", "owner", 0, nil, svParams(1000, 50, 100, 100, 100)...)
	w.at(1000)
	r.earn("u1")
	r.earn("u2")
	w.at(1201)
	r.finalizeEarn(0)
	r.finalizeEarn(1)
	w.must(r.sc, "Freeze", "owner", 0, nil)
	w.must(r.sc, "StakeMAT", "u1", 0, map[crypto.Hash]uint64{r.mat: 50})  // below minmat 100: no boost
	w.must(r.sc, "StakeMAT", "u2", 0, map[crypto.Hash]uint64{r.mat: 100}) // boosted
	w.at(1300)
	r.commit("u1", "doc-u1", "s")
	r.commit("u2", "doc-u2", "s")
	if a, b := w.readU(r.sc, "w13:"+w.raw("u1")), w.readU(r.sc, "w13:"+w.raw("u2")); a != 1000 || b != 2000 {
		t.Fatalf("weights u1 %d (want 1000) u2 %d (want 2000)", a, b)
	}
	// r34d AUD3-S2: StakeMAT no longer stores ml, so the unboosted staker has NO lock key at all (was ml = 12)
	if w.read(r.sc, "ml"+w.raw("u1")) != nil || w.readU(r.sc, "ml"+w.raw("u2")) != 13 {
		t.Fatalf("locks: u1 %#v (want none) u2 %d (want 13)", w.read(r.sc, "ml"+w.raw("u1")), w.readU(r.sc, "ml"+w.raw("u2")))
	}
	w.at(1301)
	w.must(r.sc, "UnstakeMAT", "u1", 0, nil, gtU("amount", 50))
	w.mustFail(r.sc, "UnstakeMAT", "u2", 0, nil, "boosted Commit locks the epoch", gtU("amount", 100))
	r.check31()
	w.at(1400)
	w.must(r.sc, "UnstakeMAT", "u2", 0, nil, gtU("amount", 100))
	if w.held(r.sc, r.mat) != 0 {
		t.Fatalf("MAT left: %d", w.held(r.sc, r.mat))
	}
	r.check31()
	t.Logf("AUD2-S3 FIXED: minmat 10^12+1 refused; an unboosted staker unstakes in its Commit epoch, a boosted one only after it")
}

// AUD2-P2 regression: commitw and revealw are bounded to 10^5 (10^5 + 1 refused), dly to 1,000. At the maxima a
// deposit made at the first block of the commit phase is withdrawable 200,001 blocks later: Draw is refused at
// rs + commitw + revealw and accepted one block later from a stranger, then Withdraw returns principal + bond.
// Measured from Freeze the lock is dly + commitw + revealw + 1 = 201,001 blocks (the stated maximum).
func TestR34cAud2PrizeLockBounded(t *testing.T) {
	w, _, pz := pzcReady(t, pzcV32, nil, "b")
	w.mustFail(pz, "SetParams", "owner", 0, nil, "commitw above 10^5", pzcParams(pzcRB, 100001, 20, 32, 100, 100)...)
	w.mustFail(pz, "SetParams", "owner", 0, nil, "revealw above 10^5", pzcParams(pzcRB, 10, 100001, 32, 100, 100)...)
	w.mustFail(pz, "SetDelay", "owner", 0, nil, "dly above 1000", gtU("dly", 1001))
	w.must(pz, "SetParams", "owner", 0, nil, pzcParams(pzcRB, 100000, 100000, 32, 100, 100)...)
	w.must(pz, "SetDelay", "owner", 0, nil, gtU("dly", 1000))
	fz := w.s.height
	w.must(pz, "Freeze", "owner", 0, nil)
	rs := w.readU(pz, "rs")
	if rs != fz+1000 {
		t.Fatalf("rs %d", rs)
	}
	w.at(rs)
	w.apPEnter(pz, "b", 1000, 7)
	w.at(rs + 100001)
	w.apPReveal(pz, "b", 0, 7)
	w.at(rs + 200000)
	w.mustFail(pz, "Draw", "x", 0, nil, "Draw before the reveal phase ended")
	w.mustFail(pz, "Withdraw", "b", 0, nil, "principal locked until Draw", gtU("r", 0), gtU("j", 0))
	w.at(rs + 200001)
	w.must(pz, "Draw", "x", 0, nil)
	w.must(pz, "Withdraw", "b", 0, nil, gtU("r", 0), gtU("j", 0))
	w.deroIs("b", 1000+pzcRB)
	w.pzcConserve(pz, "after the withdraw")
	if lock := w.s.height - fz; lock != 201001 {
		t.Fatalf("lock from Freeze %d, want the stated maximum 201,001", lock)
	}
	t.Logf("AUD2-P2 FIXED: windows <= 10^5; maximum lock 201,001 blocks from Freeze (was 2,001,001); Draw by a stranger frees it")
}
