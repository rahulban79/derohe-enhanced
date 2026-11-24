package dvm

// R34 round 3, independent re-audit 2 of gametheory/contracts/gt_audit.bas v3.3. D-21 NON-CONSENSUS: tests only.
//   RA2-01  a squatter that knows the answer fills all maxn slots at (near) zero net cost (header R5 says
//           "cost maxn * e + fees, burned"); honest auditors are shut out of the round.
//   RA2-02  the v3.2 deposit change leaves the legacy v3 audit tests sending bond + efee; they are refused, so
//           `go test ./dvm` is red at the fix head (one panics inside the simulator).
//   RA2-V1  I4 (every paid share >= p+gs = floor(b/maxn)) and conservation re-checked on random rounds
//           (random maxn, bounty, honest/junk/silent mix, sponsor reveal or withhold).

import (
	"math/rand"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
)

// TestR34R3RA2SquatFreeWithAnswer: RA2-01.
func TestR34R3RA2SquatFreeWithAnswer(t *testing.T) {
	const maxn = 16
	for _, b := range []uint64{100000, 100001} {
		sy := r33Names("Q", maxn)
		w, sc := apAuditReady(t, maxn, append(sy, "honest", "other")...)
		w.at(apStart)
		good := apAns("good")
		a := w.apPost(sc, b, good, "pepper")
		e := w.r3pE(sc, a)
		gs := w.readU(sc, w.apKey(a, "gs"))
		w.at(apStart) // the Post block itself: the squat lands before any honest auditor can react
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
		in := uint64(maxn) * (apBond + e)
		net := int64(in) - int64(out)
		claimed := int64(maxn) * int64(e) // header R5: "cost maxn * e + fees, burned"
		t.Logf("b=%d: squat of %d slots, e %d gs %d share %d: squatter net cost %d (header R5 claims %d); honest Enter refused",
			b, maxn, e, gs, share, net, claimed)
		if net != int64(maxn)*int64(e-gs) || net > int64(maxn) {
			t.Fatalf("b=%d: squatter net cost %d, want maxn*(e-gs) = %d <= maxn", b, net, int64(maxn)*int64(e-gs))
		}
		if net >= claimed {
			t.Fatalf("b=%d: squat cost %d is not below the claimed %d", b, net, claimed)
		}
	}
	t.Logf("RA2-01 CONFIRMED: a squatter that computes the answer excludes every honest auditor for <= maxn atomic units + fees")
}

// TestR34R3RA2LegacyDepositRefused: RA2-02. The 13 legacy TestR34V3Audit* tests call apEnter with bond + efee
// (1,000); v3.2+ requires bond + efee_r (6,250 at bounty 100,000, maxn 16), so their Enter is refused.
func TestR34R3RA2LegacyDepositRefused(t *testing.T) {
	w, sc := apAuditReady(t, 16, "A", "other")
	w.at(apStart)
	good := apAns("good")
	a := w.apPost(sc, apFund, good, "pepper")
	w.at(201)
	cm := apAuditorCommit(good, a, "s-A", w.gtAuditAddr("A"))
	w.mustFail(sc, "Enter", "A", apBond+apEfee, nil, "legacy deposit bond+efee refused", gtU("a", a), gtS("commit", cm))
	e := w.r3pE(sc, a)
	if e == apEfee {
		t.Fatalf("efee_r %d equals the legacy efee", e)
	}
	w.must(sc, "Enter", "A", apBond+e, nil, gtU("a", a), gtS("commit", cm))
	t.Logf("RA2-02 CONFIRMED: legacy deposit %d refused, current %d accepted", apBond+apEfee, apBond+e)
}

// TestR34R3RA2GuaranteedShareRandom: RA2-V1.
func TestR34R3RA2GuaranteedShareRandom(t *testing.T) {
	rng := rand.New(rand.NewSource(3402))
	names := r33Names("R", 32)
	for it := 0; it < 60; it++ {
		maxn := uint64(1 + rng.Intn(32))
		b := uint64(1 + rng.Intn(300000))
		if it%10 == 0 {
			b = uint64(1 + rng.Intn(int(maxn))) // gs = 0 / tiny-bounty edge
		}
		n := 1 + rng.Intn(int(maxn))
		w, sc := apAuditReady(t, maxn, append(append([]string{}, names...), "other")...)
		w.at(apStart)
		good := apAns("good")
		a := w.apPost(sc, b, good, "pepper")
		e := w.r3pE(sc, a)
		gs := w.readU(sc, w.apKey(a, "gs"))
		if gs != b/maxn {
			t.Fatalf("it %d: gs %d want %d", it, gs, b/maxn)
		}
		if ce := (b + maxn - 1) / maxn; e != ce && !(ce < apEfee && e == apEfee) {
			t.Fatalf("it %d: efee_r %d (ceil %d)", it, e, ce)
		}
		kind := make([]int, n) // 0 honest, 1 junk, 2 silent
		ans := make([]string, n)
		w.at(210)
		for j := 0; j < n; j++ {
			kind[j] = rng.Intn(3)
			ans[j] = good
			if kind[j] == 1 {
				ans[j] = apAns("junk" + names[j])
			}
			w.r3pEnter(sc, a, names[j], ans[j])
		}
		withhold := rng.Intn(4) == 0
		if !withhold {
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
		share := w.readU(sc, w.apKey(a, "share"))
		paid := w.readU(sc, w.apKey(a, "nw"))
		if nr > 0 && paid > 0 && share < gs {
			t.Fatalf("it %d: share %d below gs %d (maxn %d b %d nr %d)", it, share, gs, maxn, b, nr)
		}
		if nr > 0 && paid > 0 && share != b/uint64(nr) {
			t.Fatalf("it %d: share %d != floor(b/nr) %d", it, share, b/uint64(nr))
		}
		for j := 0; j < n; j++ {
			if w.readU(sc, w.apEKey(a, uint64(j), "cr")) > 0 {
				w.must(sc, "Withdraw", names[j], 0, nil, gtU("a", a), gtU("j", uint64(j)))
			}
		}
		if w.readU(sc, w.apKey(a, "sb")) > 0 {
			w.must(sc, "Reclaim", "owner", 0, nil, gtU("a", a))
		}
		w.apAuditConserve(sc, "random round")
		if held := w.held(sc, crypto.ZEROHASH); held != w.readU(sc, "burned") {
			t.Fatalf("it %d: after every withdrawal SC holds %d, burned %d", it, held, w.readU(sc, "burned"))
		}
	}
	t.Logf("RA2-V1: 60 random rounds, I4 share >= gs and share == floor(b/nr), conservation exact")
}
