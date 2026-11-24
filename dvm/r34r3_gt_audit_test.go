package dvm

// R34 round 3 (audit3) of gametheory/contracts/gt_audit.bas v3.2, D-21 NON-CONSENSUS: tests only, no DVM semantics,
// gas schedule or chain code is changed. Every test installs the CURRENT source through gtCodeV3.
//
// v3.2 (D-GT-41, fixes RR2-01 of the loop-2 re-audit): Post stores a per-round entry fee
//   efee_r = max(LOAD("efee"), ceil(bounty / maxn))   as p+"efee"
// and Enter charges (and burns) efee_r instead of the global efee. Part 1 re-runs the RR2-01 scenario and the
// fee arithmetic; part 2 is a port of every gt_audit test of r34_v3_audit_prize_test.go (GA34-01..07, GA34R-01,
// GA34R-02, the random conservation model and the maxn-32 gas bound) with the Enter deposit changed from
// bond + efee to bond + efee_r and every burn expectation recomputed from efee_r. Nothing else in those tests is
// changed, so the earlier fixes are checked against v3.2 with the same assertions. The originals in
// r34_v3_audit_prize_test.go still send bond + efee and therefore fail against v3.2 by design (api_changes).
// Helpers of this file are prefixed "r3" / "r3p"; the "ap" helpers of r34_v3_audit_prize_test.go are reused.

import (
	"math"
	mrand "math/rand"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
)

// r3pE reads round a's entry fee efee_r (v3.2 key p+"efee").
func (w *gtWorld) r3pE(sc crypto.Hash, a uint64) uint64 {
	w.t.Helper()
	return w.readU(sc, w.apKey(a, "efee"))
}

// r3pEnter is apEnter with the v3.2 deposit bond + efee_r.
func (w *gtWorld) r3pEnter(sc crypto.Hash, a uint64, name, answer string) {
	w.t.Helper()
	w.must(sc, "Enter", name, apBond+w.r3pE(sc, a), nil, gtU("a", a), gtS("commit", apAuditorCommit(answer, a, "s-"+name, w.gtAuditAddr(name))))
}

// r3Ceil is the contract's ceil(b / m) = (b + m - 1) / m.
func r3Ceil(b, m uint64) uint64 { return (b + m - 1) / m }

// r3Round plays one round: honest auditors enter at h = 205, k sponsor Sybils enter at h = 220 (the LAST commit
// block, nobody can react), the sponsor reveals honestly, every entrant reveals the sponsor's answer, Settle, and
// every entrant withdraws (each payment checked with deroIs). It returns the share, efee_r and the sponsor's net
// cost = bounty + k * (bond + efee_r) - (what its k Sybils withdrew).
func r3Round(t *testing.T, maxn, bounty uint64, honest, sybils []string, setEfee uint64) (share, efeeR uint64, cost int64, w *gtWorld, sc crypto.Hash) {
	t.Helper()
	w = gtNew(t, append(append([]string{"owner", "other"}, honest...), sybils...)...)
	w.at(100)
	sc = w.apInstall("gt_audit.bas", "owner")
	w.must(sc, "SetParams", "owner", 0, nil, gtU("bond", apBond), gtU("commitw", 20), gtU("revealw", 20), gtU("maxn", maxn))
	if setEfee != 0 {
		w.must(sc, "SetFees", "owner", 0, nil, gtU("efee", setEfee))
	}
	w.must(sc, "Freeze", "owner", 0, nil)
	w.at(apStart)
	good := apAns("good")
	a := w.apPost(sc, bounty, good, "pepper")
	efeeR = w.r3pE(sc, a)
	w.at(205)
	for _, nm := range honest {
		w.r3pEnter(sc, a, nm, good)
	}
	if len(sybils) > 0 {
		w.at(220)
		for _, nm := range sybils {
			w.r3pEnter(sc, a, nm, good) // the sponsor knows the answer it committed
		}
	}
	all := append(append([]string{}, honest...), sybils...)
	w.at(221)
	w.apSponsor(sc, a, good, "pepper")
	w.at(241)
	for j, nm := range all {
		w.apReveal(sc, a, uint64(j), nm, good)
	}
	w.at(261)
	w.must(sc, "Settle", "other", 0, nil, gtU("a", a))
	share = w.readU(sc, w.apKey(a, "share"))
	var back uint64
	for j, nm := range all {
		w.must(sc, "Withdraw", nm, 0, nil, gtU("a", a), gtU("j", uint64(j)))
		w.deroIs(nm, apBond+share)
		if j >= len(honest) {
			back += apBond + share
		}
	}
	w.mustFail(sc, "Reclaim", "owner", 0, nil, "an answered round returns nothing to the sponsor", gtU("a", a))
	w.deroIs("owner", 0)
	w.apAuditConserve(sc, "after the round")
	w.heldIs(sc, w.readU(sc, "burned"), "only the burn remains")
	cost = int64(bounty) + int64(len(sybils))*int64(apBond+efeeR) - int64(back)
	return
}

// ---------------------------------------------------------------- part 1: RR2-01, RR2-02, the fee arithmetic

// RR2-01 re-run (maxn 16, bounty 100,000, 4 honest + 12 Sybils at the last commit block). v3.1 measured: sponsor
// net cost 37,000, honest share 6,250 (TestR34Reaudit2GtAuditSponsorSybilFill). v3.2: efee_r = 6,250, so each Sybil
// slot costs exactly the 6,250 share it takes: sponsor net cost = 100,000 >= bounty, honest net = 6,250 - 6,250 =
// 0 >= 0; without the fill the honest net is 25,000 - 6,250 = 18,750.
func TestR34R3GtAuditSybilFillRR201(t *testing.T) {
	const maxn, bounty = 16, 100000
	honest, syb := r33Names("H", 4), r33Names("Y", 12)
	// the old deposit (bond + global efee) is refused: Enter charges the round's efee_r
	{
		w, sc := apAuditReady(t, maxn, "A")
		w.at(apStart)
		a := w.apPost(sc, bounty, apAns("good"), "pepper")
		if w.r3pE(sc, a) != 6250 || w.readU(sc, "efee") != apEfee {
			t.Fatalf("efee_r %d global efee %d", w.r3pE(sc, a), w.readU(sc, "efee"))
		}
		c := apAuditorCommit(apAns("good"), a, "s-A", w.gtAuditAddr("A"))
		w.mustFail(sc, "Enter", "A", apBond+apEfee, nil, "v3.1 deposit bond + efee", gtU("a", a), gtS("commit", c))
		w.mustFail(sc, "Enter", "A", apBond+6249, nil, "one below bond + efee_r", gtU("a", a), gtS("commit", c))
		w.mustFail(sc, "Enter", "A", apBond+6251, nil, "one above bond + efee_r", gtU("a", a), gtS("commit", c))
		w.must(sc, "Enter", "A", apBond+6250, nil, gtU("a", a), gtS("commit", c))
		if w.readU(sc, "burned") != 6250 {
			t.Fatalf("burned %d, want efee_r 6250", w.readU(sc, "burned"))
		}
	}
	share0, e0, cost0, _, _ := r3Round(t, maxn, bounty, honest, nil, 0)
	share1, e1, cost1, _, _ := r3Round(t, maxn, bounty, honest, syb, 0)
	t.Logf("fill=false: n=4  efee_r=%d share=%d honest net=%d sponsor net cost=%d", e0, share0, int64(share0)-int64(e0), cost0)
	t.Logf("fill=true:  n=16 efee_r=%d share=%d honest net=%d sponsor net cost=%d (v3.1 measured 37000)", e1, share1, int64(share1)-int64(e1), cost1)
	if e0 != 6250 || e1 != 6250 || share0 != 25000 || share1 != 6250 || cost0 != bounty || cost1 != bounty {
		t.Fatalf("efee_r %d/%d share %d/%d cost %d/%d", e0, e1, share0, share1, cost0, cost1)
	}
	if cost1 < bounty {
		t.Fatalf("inequality 1 broken: the fill costs the sponsor %d < bounty", cost1)
	}
	if share1 < e1 || share0 < e0 {
		t.Fatalf("inequality 2 broken: honest net %d / %d", int64(share1)-int64(e1), int64(share0)-int64(e0))
	}
	t.Logf("RR2-01 CLOSED for the full fill: sponsor net cost %d >= bounty %d; honest net %d >= 0 (fill) and %d (no fill)",
		cost1, bounty, share1-e1, share0-e0)
}

// What D-GT-41 does NOT close (measured, stated in the header): a PARTIAL fill. A Sybil slot costs efee_r =
// ceil(b/maxn) but takes floor(b/nr) with nr <= maxn, so for nr < maxn it still nets floor(b/nr) - efee_r >= 0.
// With h honest revealers and k Sybils the sponsor's gain is k * (floor(b/(h+k)) - efee_r) <= b * (1 - sqrt(h/maxn))^2,
// zero only at h + k = maxn. Measured here for h = 4 and h = 1, every k, and compared with the v3.1 model (efee 1000).
func TestR34R3GtAuditPartialFillResidual(t *testing.T) {
	const maxn, bounty = 16, uint64(100000)
	for _, h := range []int{4, 1} {
		honest := r33Names("H", h)
		bound := float64(bounty) * math.Pow(1-math.Sqrt(float64(h)/maxn), 2)
		var best int64
		bestK := 0
		for k := 0; k <= maxn-h; k++ {
			share, e, cost, _, _ := r3Round(t, maxn, bounty, honest, r33Names("Y", k), 0)
			gain := int64(bounty) - cost
			model := int64(k) * (int64(bounty/uint64(h+k)) - int64(r3Ceil(bounty, maxn)))
			old := int64(k) * (int64(bounty/uint64(h+k)) - int64(apEfee))
			if gain != model {
				t.Fatalf("h=%d k=%d: measured gain %d, model %d", h, k, gain, model)
			}
			if share < e {
				t.Fatalf("h=%d k=%d: honest net %d < 0", h, k, int64(share)-int64(e))
			}
			if float64(gain) > bound+0.5 {
				t.Fatalf("h=%d k=%d: gain %d above the bound %.0f", h, k, gain, bound)
			}
			if gain > best {
				best, bestK = gain, k
			}
			t.Logf("h=%d k=%2d: share %6d efee_r %d honest net %6d sponsor net cost %6d gain %6d (v3.1 model gain %6d)",
				h, k, share, e, int64(share)-int64(e), cost, gain, old)
			if k == maxn-h && gain != 0 {
				t.Fatalf("h=%d: the full fill gains %d", h, gain)
			}
		}
		t.Logf("h=%d: max partial-fill gain %d at k=%d (bound b*(1-sqrt(h/maxn))^2 = %.0f); full fill gain 0", h, best, bestK, bound)
	}
}

// The per-round fee: max(efee, ceil(b/maxn)), stored at Post (later SetFees is impossible: frozen), and the
// rounding edge of inequality 2: an honest matcher nets floor(b/nr) - efee_r, which is >= 0 iff nr * efee_r <= b.
func TestR34R3GtAuditEfeeRounding(t *testing.T) {
	cases := []struct {
		maxn, bounty, setEfee, want uint64
	}{
		{16, 100000, 0, 6250},      // ceil dominates
		{16, 100001, 0, 6251},      // ceil rounds up
		{16, 5, 0, apEfee},         // global efee dominates
		{16, 100000, 10000, 10000}, // owner-set efee dominates
		{32, 100000, 0, 3125},      // maxn 32
		{1, 100000, 0, 100000},     // maxn 1: the only slot costs the whole bounty
		{16, 16000, 0, 1000},       // equal: ceil = efee
		{16, 1000000000000, 0, 62500000000},
	}
	for _, c := range cases {
		w, sc := apAuditReady(t, c.maxn, "A")
		if c.setEfee != 0 {
			// apAuditReady freezes; use a fresh world for the owner-set efee
			w = gtNew(t, "owner", "A")
			w.at(100)
			sc = w.apInstall("gt_audit.bas", "owner")
			w.must(sc, "SetParams", "owner", 0, nil, gtU("bond", apBond), gtU("commitw", 20), gtU("revealw", 20), gtU("maxn", c.maxn))
			w.must(sc, "SetFees", "owner", 0, nil, gtU("efee", c.setEfee))
			w.must(sc, "Freeze", "owner", 0, nil)
		}
		w.at(apStart)
		a := w.apPost(sc, c.bounty, apAns("g"), "s")
		if got := w.r3pE(sc, a); got != c.want {
			t.Fatalf("maxn %d bounty %d efee %d: efee_r %d, want %d", c.maxn, c.bounty, c.setEfee, got, c.want)
		}
		w.r3pEnter(sc, a, "A", apAns("g"))
		if w.readU(sc, "burned") != c.want {
			t.Fatalf("burned %d, want efee_r %d", w.readU(sc, "burned"), c.want)
		}
		t.Logf("maxn %2d bounty %13d efee %5d -> efee_r %d", c.maxn, c.bounty, c.setEfee, c.want)
	}
	// rounding edge: bounty 100,001, a full round of 16 honest matchers: share 6,250 < efee_r 6,251 (net -1)
	share, e, cost, _, _ := r3Round(t, 16, 100001, r33Names("H", 16), nil, 0)
	t.Logf("bounty 100001, 16 honest: share %d efee_r %d honest net %d sponsor cost %d", share, e, int64(share)-int64(e), cost)
	if share != 6250 || e != 6251 || cost != 100001 {
		t.Fatalf("share %d efee_r %d cost %d", share, e, cost)
	}
	// owner-set efee above b/maxn: a full round nets the honest auditors 6,250 - 10,000 < 0 (owner's parameter)
	share, e, _, _, _ = r3Round(t, 16, 100000, r33Names("H", 16), nil, 10000)
	t.Logf("efee 10000, 16 honest: share %d efee_r %d honest net %d", share, e, int64(share)-int64(e))
	if share != 6250 || e != 10000 {
		t.Fatalf("share %d efee_r %d", share, e)
	}
	// a full Sybil fill at bounty 100,001: the sponsor pays MORE than the bounty (ceil)
	_, _, cost, _, _ = r3Round(t, 16, 100001, r33Names("H", 4), r33Names("Y", 12), 0)
	if cost != 100001+12 {
		t.Fatalf("fill cost %d, want 100013", cost)
	}
	t.Logf("bounty 100001, 4 honest + 12 Sybils: sponsor net cost %d (>= bounty by 12 x 1 of rounding)", cost)
}

// RR2-02 (documented, not changed): one junk revealer still sets disp = 1 on a round where the sponsor and every
// honest auditor agree and burns b/nr of the honest pool; under v3.2 the spoof costs its author efee_r =
// ceil(b/maxn) = 6,250 (v3.1: 1,000). The stored nd and nw (= m) show the size of the dissent: nd = 1 of nr = 4.
func TestR34R3GtAuditDisputeSpoofRR202(t *testing.T) {
	w, sc := apAuditReady(t, 16, "H00", "H01", "H02", "J", "other")
	w.at(apStart)
	good := apAns("good")
	a := w.apPost(sc, apFund, good, "pepper")
	for _, nm := range []string{"H00", "H01", "H02"} {
		w.r3pEnter(sc, a, nm, good)
	}
	w.r3pEnter(sc, a, "J", apAns("junk"))
	w.at(221)
	w.apSponsor(sc, a, good, "pepper")
	w.at(241)
	for j, nm := range []string{"H00", "H01", "H02"} {
		w.apReveal(sc, a, uint64(j), nm, good)
	}
	w.apReveal(sc, a, 3, "J", apAns("junk"))
	w.at(261)
	w.must(sc, "Settle", "other", 0, nil, gtU("a", a))
	if w.readU(sc, w.apKey(a, "disp")) != 1 || w.readU(sc, w.apKey(a, "nd")) != 1 || w.readU(sc, w.apKey(a, "nw")) != 3 ||
		w.readU(sc, w.apKey(a, "share")) != apFund/4 || w.readU(sc, w.apKey(a, "rem")) != apFund/4 {
		t.Fatalf("disp %d nd %d nw %d share %d rem %d", w.readU(sc, w.apKey(a, "disp")), w.readU(sc, w.apKey(a, "nd")),
			w.readU(sc, w.apKey(a, "nw")), w.readU(sc, w.apKey(a, "share")), w.readU(sc, w.apKey(a, "rem")))
	}
	w.must(sc, "Withdraw", "J", 0, nil, gtU("a", a), gtU("j", 3))
	w.deroIs("J", apBond) // in bond + efee_r, out bond: the spoof cost efee_r
	t.Logf("RR2-02 (documented residual): disp=1 nd=1 nw=3 for efee_r %d (v3.1: %d); honest share %d instead of %d; %d burned",
		w.r3pE(sc, a), apEfee, apFund/4, apFund/3, apFund/4)
}

// ---------------------------------------------------------------- part 2: port of the v3/v3.1 gt_audit regressions

// GA34-01 (a) withhold, (b) Sybil dispute, (c) wrong answer matched by the sponsor's own entrant: in v3 the sponsor
// can never take the bounty back as cash. (a) pays every revealer, (b) pays the matching auditors their
// proportional pool, (c) gives the sponsor's own entrant at most bounty * k / nr (plain Sybil dilution); the rest
// is burned (v3.1: no Post and no party can spend it). The auditors' answers are not public before the
// sponsor's reveal window closes (split windows).
func TestR34R3PortAuditSponsorFreeOptionClosed(t *testing.T) {
	honest := []string{"H0", "H1", "H2", "H3"}
	good, junk := apAns("good"), apAns("junk")
	for _, mode := range []string{"withhold", "sybil-dispute", "wrong-answer"} {
		t.Run(mode, func(t *testing.T) {
			w, sc := apAuditReady(t, 16, append(honest, "spSybil", "other")...)
			w.at(apStart)
			sAns := good
			if mode == "wrong-answer" {
				sAns = junk // the sponsor commits a wrong answer at Post, before any entry
			}
			a := w.apPost(sc, apFund, sAns, "pepper")
			apEfee := w.r3pE(sc, a) // D-GT-41: the round's efee_r = max(1000, ceil(100000 / 16)) = 6250
			for _, nm := range honest {
				w.r3pEnter(sc, a, nm, good)
			}
			if mode != "withhold" {
				w.r3pEnter(sc, a, "spSybil", junk) // a second address of the sponsor
			}
			w.at(221)
			// split windows: no auditor answer can be public while the sponsor may still reveal
			w.mustFail(sc, "Reveal", "H0", 0, nil, "auditors reveal only after the sponsor window",
				gtU("a", a), gtU("j", 0), gtS("answer", good), gtS("salt", "s-H0"))
			if mode != "withhold" {
				w.apSponsor(sc, a, sAns, "pepper")
			}
			w.at(240)
			w.mustFail(sc, "Reveal", "H0", 0, nil, "still the sponsor window",
				gtU("a", a), gtU("j", 0), gtS("answer", good), gtS("salt", "s-H0"))
			w.at(241)
			w.mustFail(sc, "RevealSponsor", "owner", 0, nil, "the sponsor window is over",
				gtU("a", a), gtS("answer", sAns), gtS("salt", "pepper"))
			for j, nm := range honest {
				w.apReveal(sc, a, uint64(j), nm, good)
			}
			if mode != "withhold" {
				w.apReveal(sc, a, uint64(len(honest)), "spSybil", junk)
			}
			w.mustFail(sc, "Settle", "other", 0, nil, "auditor window open", gtU("a", a))
			w.at(261)
			w.must(sc, "Settle", "other", 0, nil, gtU("a", a))
			w.apAuditConserve(sc, "after Settle")
			w.mustFail(sc, "Reclaim", "owner", 0, nil, "v3: no bounty goes back to a sponsor whose round was answered", gtU("a", a))
			var honestEach, sybil, burnRem uint64
			switch mode {
			case "withhold": // mode 2: every revealer splits the whole bounty
				if w.readU(sc, w.apKey(a, "mode")) != 2 || w.readU(sc, w.apKey(a, "nw")) != 4 || w.readU(sc, w.apKey(a, "pool")) != apFund {
					t.Fatalf("mode %d nw %d", w.readU(sc, w.apKey(a, "mode")), w.readU(sc, w.apKey(a, "nw")))
				}
				honestEach = apBond + apFund/4
			case "sybil-dispute": // mode 1: m = 4 of nr = 5 match: pool = 4/5 of the bounty; the dissent fifth is burned
				if w.readU(sc, w.apKey(a, "disp")) != 1 || w.readU(sc, w.apKey(a, "nd")) != 1 || w.readU(sc, w.apKey(a, "pool")) != apFund*4/5 {
					t.Fatalf("disp %d nd %d pool %d", w.readU(sc, w.apKey(a, "disp")), w.readU(sc, w.apKey(a, "nd")), w.readU(sc, w.apKey(a, "pool")))
				}
				honestEach, sybil, burnRem = apBond+apFund/5, apBond, apFund/5
			case "wrong-answer": // m = 1 (the sponsor's own entrant), nd = 4 honest: the own entrant takes 1/5 at most
				if w.readU(sc, w.apKey(a, "nw")) != 1 || w.readU(sc, w.apKey(a, "nd")) != 4 || w.readU(sc, w.apKey(a, "disp")) != 1 {
					t.Fatalf("nw %d nd %d", w.readU(sc, w.apKey(a, "nw")), w.readU(sc, w.apKey(a, "nd")))
				}
				honestEach, sybil, burnRem = apBond, apBond+apFund/5, apFund*4/5
			}
			for j, nm := range honest {
				w.must(sc, "Withdraw", nm, 0, nil, gtU("a", a), gtU("j", uint64(j)))
				w.deroIs(nm, honestEach)
				w.mustFail(sc, "Withdraw", nm, 0, nil, "double withdraw", gtU("a", a), gtU("j", uint64(j)))
			}
			nEnt := uint64(len(honest))
			if mode != "withhold" {
				nEnt++
				w.must(sc, "Withdraw", "spSybil", 0, nil, gtU("a", a), gtU("j", uint64(len(honest))))
				w.deroIs("spSybil", sybil)
			}
			w.deroIs("owner", 0) // the sponsor took nothing back as cash
			if got := w.readU(sc, "burned"); got != burnRem+nEnt*apEfee {
				t.Fatalf("burned %d, want %d", got, burnRem+nEnt*apEfee)
			}
			w.apAuditConserve(sc, "after the withdrawals")
			// the sponsor's cash recovery is bounded by the dilution share k/nr of its own entrants, and in (a) it is 0
			if sybil > apBond && sybil-apBond > apFund*1/nEnt {
				t.Fatalf("own-entrant take %d above the dilution bound %d", sybil-apBond, apFund/nEnt)
			}
			t.Logf("%s: each honest auditor %d, sponsor's own entrant %d, burned %d (no exit)", mode, honestEach, sybil, w.readU(sc, "burned"))
		})
	}
}

// GA34-02: 8 Sybils squat every slot of a maxn 8 round. v3: the squat gains nothing and is not free: every entry
// paid efee (burned), the 7 silent entrants forfeit their bond (burned), the one junk dissent gets only its bond
// back, and the bounty is not returned to anyone: it is burned (v3.1 GA34R-01: there is no carry a later Post could
// spend; a zero-deposit Post is refused). The control (all 8 reveal junk) loses exactly 8 * efee.
func TestR34R3PortAuditSlotSquatCosts(t *testing.T) {
	const maxn = 8
	sy := r33Names("S", maxn)
	for _, allReveal := range []bool{false, true} {
		w, sc := apAuditReady(t, maxn, append(sy, "honest", "other")...)
		w.at(apStart)
		good := apAns("good")
		a := w.apPost(sc, apFund, good, "pepper")
		apEfee := w.r3pE(sc, a) // D-GT-41: max(1000, ceil(100000 / 8)) = 12500
		w.at(201)
		for _, nm := range sy {
			w.r3pEnter(sc, a, nm, apAns("junk-"+nm))
		}
		w.mustFail(sc, "Enter", "honest", apBond+apEfee, nil, "round full",
			gtU("a", a), gtS("commit", apAuditorCommit(good, a, "s-honest", w.gtAuditAddr("honest"))))
		w.at(221)
		w.apSponsor(sc, a, good, "pepper")
		w.at(241)
		nrev := 1
		if allReveal {
			nrev = maxn
		}
		for j := 0; j < nrev; j++ {
			w.apReveal(sc, a, uint64(j), sy[j], apAns("junk-"+sy[j]))
		}
		w.at(261)
		w.must(sc, "Settle", "other", 0, nil, gtU("a", a))
		silent := uint64(maxn - nrev)
		if w.readU(sc, w.apKey(a, "disp")) != 1 || w.readU(sc, w.apKey(a, "nw")) != 0 || w.readU(sc, w.apKey(a, "forf")) != silent*apBond ||
			w.readU(sc, w.apKey(a, "pool")) != 0 || w.readU(sc, w.apKey(a, "share")) != 0 {
			t.Fatalf("disp %d nw %d forf %d", w.readU(sc, w.apKey(a, "disp")), w.readU(sc, w.apKey(a, "nw")), w.readU(sc, w.apKey(a, "forf")))
		}
		var out uint64
		for j, nm := range sy {
			if j < nrev {
				w.must(sc, "Withdraw", nm, 0, nil, gtU("a", a), gtU("j", uint64(j)))
				out += apBond
			} else {
				w.mustFail(sc, "Withdraw", nm, 0, nil, "a silent entrant is not refunded (v3)", gtU("a", a), gtU("j", uint64(j)))
			}
		}
		w.mustFail(sc, "Reclaim", "owner", 0, nil, "a disputed bounty is not returned", gtU("a", a))
		in := uint64(maxn) * (apBond + apEfee)
		t.Logf("squat (reveal %d of %d): in %d, out %d, net %d; burned %d", nrev, maxn, in, out, int64(out)-int64(in), w.readU(sc, "burned"))
		if want := uint64(maxn)*apEfee + silent*apBond; in-out != want {
			t.Fatalf("squatter loss %d, want %d", in-out, want)
		}
		if got := w.readU(sc, "burned"); got != apFund+uint64(maxn)*apEfee+silent*apBond {
			t.Fatalf("burned %d", got)
		}
		w.apAuditConserve(sc, "after the squat")
		// v3.1: the burned amount funds nothing: a zero-deposit Post is refused, and the next round's bounty is
		// exactly its own deposit
		burned := w.readU(sc, "burned")
		w.at(300)
		a1 := w.readU(sc, "na")
		w.mustFail(sc, "Post", "owner", 0, nil, "v3.1: no carry-only Post", gtU("task", 1), gtU("from", 250), gtU("upto", 299), gtS("commit", apSponsorCommit(good, a1, "p2")))
		w.must(sc, "Post", "owner", apFund, nil, gtU("task", 1), gtU("from", 250), gtU("upto", 299), gtS("commit", apSponsorCommit(good, a1, "p2")))
		if w.readU(sc, w.apKey(a1, "bounty")) != apFund {
			t.Fatalf("round %d bounty %d, want its own deposit %d", a1, w.readU(sc, w.apKey(a1, "bounty")), apFund)
		}
		w.r3pEnter(sc, a1, "honest", good)
		w.at(321)
		w.apSponsor(sc, a1, good, "p2")
		w.at(341)
		w.apReveal(sc, a1, 0, "honest", good)
		w.at(361)
		w.must(sc, "Settle", "other", 0, nil, gtU("a", a1))
		w.must(sc, "Withdraw", "honest", 0, nil, gtU("a", a1), gtU("j", 0))
		w.deroIs("honest", apFund+apBond)
		w.heldIs(sc, burned+apEfee, "only the burned amount remains")
		w.apAuditConserve(sc, "after the next round")
	}
}

// GA34-03: v3 has no timeout path, so nothing can pre-empt an unsettled round: thousands of blocks later Withdraw
// and Reclaim still refuse, and Settle still pays path 1 (two correct revealers 50,000 + bond each; the silent
// entrant forfeits).
func TestR34R3PortAuditNoTimeoutPreempt(t *testing.T) {
	w, sc := apAuditReady(t, 16, "A", "B", "lazy", "other")
	w.at(apStart)
	good := apAns("good")
	a := w.apPost(sc, apFund, good, "pepper")
	apEfee := w.r3pE(sc, a)
	w.r3pEnter(sc, a, "A", good)
	w.r3pEnter(sc, a, "B", good)
	w.r3pEnter(sc, a, "lazy", good)
	w.at(221)
	w.apSponsor(sc, a, good, "pepper")
	w.at(241)
	w.apReveal(sc, a, 0, "A", good)
	w.apReveal(sc, a, 1, "B", good)
	w.at(apStart + 20 + 40 + 2000 + 1000)
	w.mustFail(sc, "Reclaim", "owner", 0, nil, "no timeout reclaim in v3", gtU("a", a))
	w.mustFail(sc, "Withdraw", "lazy", 0, nil, "no timeout withdraw in v3", gtU("a", a), gtU("j", 2))
	w.mustFail(sc, "Withdraw", "A", 0, nil, "not settled", gtU("a", a), gtU("j", 0))
	w.must(sc, "Settle", "other", 0, nil, gtU("a", a))
	w.mustFail(sc, "Settle", "other", 0, nil, "settle once", gtU("a", a))
	w.must(sc, "Withdraw", "A", 0, nil, gtU("a", a), gtU("j", 0))
	w.must(sc, "Withdraw", "B", 0, nil, gtU("a", a), gtU("j", 1))
	w.mustFail(sc, "Withdraw", "lazy", 0, nil, "silent: forfeited", gtU("a", a), gtU("j", 2))
	w.deroIs("A", apFund/2+apBond)
	w.deroIs("B", apFund/2+apBond)
	w.deroIs("lazy", 0)
	w.deroIs("owner", 0)
	if w.readU(sc, "burned") != 3*apEfee+apBond {
		t.Fatalf("burned %d", w.readU(sc, "burned"))
	}
	w.apAuditConserve(sc, "after the round")
}

// GA34-04: v3 answers are exactly 64 lower-case hex characters, so a ':'-joined preimage opens to one answer only;
// the round number is in both preimages, so a commit made for round 0 does not open in round 1; upper-case or
// non-hex commits and answers are refused.
func TestR34R3PortAuditCommitUnique(t *testing.T) {
	w, sc := apAuditReady(t, 16, "A", "other")
	w.at(apStart)
	good := apAns("good")
	// the v2 ambiguity: the commit of "good:x" + salt "pepper" == "good" + salt "x:pepper"; both answers are refused
	amb := apSha("good:x:0:pepper")
	w.must(sc, "Post", "owner", apFund, nil, gtU("task", 1), gtU("from", 150), gtU("upto", 199), gtS("commit", amb))
	w.mustFail(sc, "Post", "owner", apFund, nil, "upper-case commit", gtU("task", 1), gtU("from", 150), gtU("upto", 199),
		gtS("commit", "AB"+amb[2:]))
	w.mustFail(sc, "Post", "owner", apFund, nil, "non-hex commit", gtU("task", 1), gtU("from", 150), gtU("upto", 199),
		gtS("commit", "zz"+amb[2:]))
	up := []byte(apAuditorCommit(good, 0, "s-A", w.gtAuditAddr("A")))
	for i := range up {
		if up[i] >= 'a' && up[i] <= 'f' {
			up[i] -= 32
		}
	}
	w.mustFail(sc, "Enter", "A", apBond+w.r3pE(sc, 0), nil, "upper-case auditor commit", gtU("a", 0), gtS("commit", string(up)))
	w.mustFail(sc, "Enter", "A", apBond, nil, "deposit must be bond + efee", gtU("a", 0), gtS("commit", apAuditorCommit(good, 0, "s-A", w.gtAuditAddr("A"))))
	w.r3pEnter(sc, 0, "A", good)
	w.at(221)
	w.mustFail(sc, "RevealSponsor", "owner", 0, nil, "answer must be 64 hex", gtU("a", 0), gtS("answer", "good"), gtS("salt", "x:pepper"))
	w.mustFail(sc, "RevealSponsor", "owner", 0, nil, "answer must be 64 hex", gtU("a", 0), gtS("answer", "good:x"), gtS("salt", "pepper"))
	upAns := "AB" + good[2:]
	w.mustFail(sc, "RevealSponsor", "owner", 0, nil, "upper-case answer", gtU("a", 0), gtS("answer", upAns), gtS("salt", "x"))
	// round binding: a second round whose commit was computed for round 0 cannot be opened
	w.must(sc, "Post", "owner", apFund, nil, gtU("task", 1), gtU("from", 150), gtU("upto", 199), gtS("commit", apSponsorCommit(good, 0, "pepper")))
	w.mustFail(sc, "RevealSponsor", "owner", 0, nil, "commit of round 0 replayed in round 1", gtU("a", 1), gtS("answer", good), gtS("salt", "pepper"))
	// an auditor commit for round 0 cannot be revealed as round 1 either
	w.must(sc, "Enter", "A", apBond+w.r3pE(sc, 1), nil, gtU("a", 1), gtS("commit", apAuditorCommit(good, 0, "s-A", w.gtAuditAddr("A"))))
	w.at(241)
	w.mustFail(sc, "Reveal", "A", 0, nil, "auditor commit bound to round 0", gtU("a", 1), gtU("j", 0), gtS("answer", good), gtS("salt", "s-A"))
	w.mustFail(sc, "Reveal", "A", 0, nil, "answer must be 64 hex", gtU("a", 0), gtU("j", 0), gtS("answer", "good"), gtS("salt", "s-A"))
	w.apReveal(sc, 0, 0, "A", good)
	w.at(261)
	w.must(sc, "Settle", "other", 0, nil, gtU("a", 0))
	if w.readU(sc, w.apKey(0, "mode")) != 2 { // the ambiguous sponsor commit could not be opened: withheld
		t.Fatalf("round 0 mode %d", w.readU(sc, w.apKey(0, "mode")))
	}
	w.must(sc, "Withdraw", "A", 0, nil, gtU("a", 0), gtU("j", 0))
	w.deroIs("A", apFund+apBond)
	w.apAuditConserve(sc, "after the rounds")
}

// GA34-05: a foreign asset sent with a call is no longer stuck: the owner sweeps it. DERO can never be swept (the
// zero asset id is refused, so bonds and bounties are safe), and only the owner can sweep.
func TestR34R3PortAuditSweepAsset(t *testing.T) {
	w, sc := apAuditReady(t, 16, "A", "other")
	w.at(apStart)
	good := apAns("good")
	a := w.apPost(sc, apFund, good, "pepper")
	tok := crypto.HashHexToHash("1111111111111111111111111111111111111111111111111111111111111111")
	w.must(sc, "Enter", "A", apBond+w.r3pE(sc, a), map[crypto.Hash]uint64{tok: 777},
		gtU("a", a), gtS("commit", apAuditorCommit(good, a, "s-A", w.gtAuditAddr("A"))))
	if got := w.held(sc, tok); got != 777 {
		t.Fatalf("token held %d", got)
	}
	zero := "0000000000000000000000000000000000000000000000000000000000000000"
	w.mustFail(sc, "SweepAsset", "owner", 0, nil, "DERO cannot be swept", gtS("scidhex", zero), gtU("amount", 1))
	w.mustFail(sc, "SweepAsset", "other", 0, nil, "owner only", gtS("scidhex", tok.String()), gtU("amount", 777))
	w.mustFail(sc, "SweepAsset", "owner", 0, nil, "more than held", gtS("scidhex", tok.String()), gtU("amount", 778))
	w.mustFail(sc, "SweepAsset", "owner", 0, nil, "zero amount", gtS("scidhex", tok.String()), gtU("amount", 0))
	w.mustFail(sc, "SweepAsset", "owner", 1, nil, "no DERO deposit", gtS("scidhex", tok.String()), gtU("amount", 777))
	w.must(sc, "SweepAsset", "owner", 0, nil, gtS("scidhex", tok.String()), gtU("amount", 777))
	if got := w.held(sc, tok); got != 0 {
		t.Fatalf("token held %d after the sweep", got)
	}
	w.apAuditConserve(sc, "the sweep moved no DERO")
}

func TestR34R3PortAuditInstallDepositRefused(t *testing.T) {
	w := gtNew(t, "owner")
	w.at(100)
	if _, _, _, err := w.s.SCInstall(gtCodeV3(t, "gt_audit.bas"), map[crypto.Hash]uint64{crypto.ZEROHASH: 5}, nil, w.addr["owner"], 0); err == nil {
		t.Fatalf("v3 install with a 5-atomic deposit succeeded")
	}
	if _, _, _, err := w.s.SCInstall(gtCodeV3(t, "gt_audit.bas"), map[crypto.Hash]uint64{}, nil, w.addr["owner"], 0); err != nil {
		t.Fatalf("v3 install without a deposit: %v", err)
	}
}

func TestR34R3PortAuditRevealForOther(t *testing.T) {
	w, sc := apAuditReady(t, 16, "A", "eve")
	w.at(apStart)
	good := apAns("good")
	a := w.apPost(sc, apFund, good, "pepper")
	w.r3pEnter(sc, a, "A", good)
	w.at(241)
	w.mustFail(sc, "Reveal", "eve", 0, nil, "not entrant 0", gtU("a", a), gtU("j", 0), gtS("answer", good), gtS("salt", "s-A"))
	if err := w.callAnon(sc, "Reveal", 0, gtU("a", a), gtU("j", 0), gtS("answer", good), gtS("salt", "s-A")); err == nil {
		t.Fatalf("anonymous Reveal for entrant 0 succeeded")
	}
	w.apReveal(sc, a, 0, "A", good)
}

// Access, run-once and parameter guards of v3 (R33 A01/A12/A13/A15 carried; SetFees new).
func TestR34R3PortAuditGuards(t *testing.T) {
	w := gtNew(t, "owner", "x")
	w.at(100)
	sc := w.apInstall("gt_audit.bas", "owner")
	w.mustFail(sc, "Initialize", "owner", 0, nil, "run once")
	w.mustFail(sc, "Initialize", "x", 0, nil, "run once")
	w.mustFail(sc, "SetFees", "x", 0, nil, "owner only", gtU("efee", 5))
	w.mustFail(sc, "SetFees", "owner", 0, nil, "bound", gtU("efee", 1000000000001))
	w.mustFail(sc, "SetFees", "owner", 0, nil, "v3.1 GA34R-02: efee 0", gtU("efee", 0))
	w.mustFail(sc, "SetFees", "owner", 1, nil, "no deposit", gtU("efee", 5))
	w.must(sc, "SetFees", "owner", 0, nil, gtU("efee", 5))
	w.mustFail(sc, "SetParams", "owner", 0, nil, "maxn 33", gtU("bond", 1), gtU("commitw", 1), gtU("revealw", 1), gtU("maxn", 33))
	w.mustFail(sc, "Post", "owner", apFund, nil, "not frozen", gtU("task", 1), gtU("from", 1), gtU("upto", 2), gtS("commit", apSha("c")))
	w.must(sc, "Freeze", "owner", 0, nil)
	w.mustFail(sc, "Freeze", "owner", 0, nil, "once")
	w.mustFail(sc, "SetFees", "owner", 0, nil, "frozen", gtU("efee", 6))
	w.mustFail(sc, "Post", "owner", 0, nil, "no deposit (v3.1: never a carry)", gtU("task", 1), gtU("from", 1), gtU("upto", 2), gtS("commit", apSha("c")))
	w.mustFail(sc, "Post", "x", apFund, nil, "owner only", gtU("task", 1), gtU("from", 1), gtU("upto", 2), gtS("commit", apSha("c")))
	if w.readU(sc, "efee") != 5 {
		t.Fatalf("efee %d", w.readU(sc, "efee"))
	}
	if err := w.callAnon(sc, "SweepAsset", 0, gtS("scidhex", apSha("t")), gtU("amount", 1)); err == nil {
		t.Fatalf("anonymous SweepAsset accepted")
	}
}

// A random model over many rounds: random entrants, honest / wrong / silent auditors, honest / wrong / withholding
// sponsors, random call order and heights, random attempts at double withdraw and wrong-signer calls. After EVERY
// call the SC balance must equal the liability; every paid share is the rule's; at the end every credit is
// withdrawn, every refund reclaimed, and the SC holds exactly "burned", which equals the model's sum of efees,
// forfeits and unpaid bounty (v3.1): nothing owed is stuck, and nothing burned is ever spent. Gas of every entrypoint stays below the mainnet limits (maxn 32 included).
func TestR34R3PortAuditInvariants(t *testing.T) {
	users := r33Names("u", 32)
	for _, seed := range []int64{1, 2, 3} {
		rng := mrand.New(mrand.NewSource(seed))
		w, sc := apAuditReady(t, 32, append(users, "other")...)
		h := uint64(apStart)
		withdrawn := map[string]bool{}
		burnTotal := uint64(0)
		for round := 0; round < 6; round++ {
			w.at(h)
			good, wrong := apAns("good"+apU(uint64(round))), apAns("wrong"+apU(uint64(round)))
			sAns := good
			sKind := rng.Intn(4) // 0,1 honest, 2 wrong answer, 3 withhold
			if sKind == 2 {
				sAns = wrong
			}
			fund := uint64(rng.Intn(5)) * 25000
			if fund == 0 {
				w.mustFail(sc, "Post", "owner", 0, nil, "v3.1: no zero-deposit Post", gtU("task", 1), gtU("from", 150), gtU("upto", h-1), gtS("commit", apSha("z")))
				fund = 1
			}
			a := w.readU(sc, "na")
			w.must(sc, "Post", "owner", fund, nil, gtU("task", 1), gtU("from", 150), gtU("upto", h-1), gtS("commit", apSponsorCommit(sAns, a, "salt")))
			w.apAuditConserve(sc, "Post")
			n := rng.Intn(33)
			if round == 0 {
				n = 32 // the gas bound at maxn
			}
			kinds := make([]int, n) // 0 correct, 1 wrong, 2 silent
			ans := make([]string, n)
			for j := 0; j < n; j++ {
				kinds[j] = rng.Intn(3)
				ans[j] = good
				if kinds[j] == 1 {
					ans[j] = apAns("junk" + users[j])
				}
				w.r3pEnter(sc, a, users[j], ans[j])
				w.apAuditConserve(sc, "Enter")
			}
			if n < 32 {
				w.mustFail(sc, "Enter", users[0], apBond+w.r3pE(sc, a), nil, "one entry per signer", gtU("a", a), gtS("commit", apSha("dup")))
			}
			w.at(h + 21)
			if sKind != 3 {
				w.apSponsor(sc, a, sAns, "salt")
				w.apAuditConserve(sc, "RevealSponsor")
			}
			w.at(h + 41)
			nr, m := uint64(0), uint64(0)
			for j := 0; j < n; j++ {
				if kinds[j] == 2 {
					continue
				}
				w.apReveal(sc, a, uint64(j), users[j], ans[j])
				w.apAuditConserve(sc, "Reveal")
				nr++
				if ans[j] == sAns {
					m++
				}
			}
			w.at(h + 61 + uint64(rng.Intn(5000)))
			b := w.readU(sc, w.apKey(a, "bounty"))
			if b != fund {
				t.Fatalf("seed %d round %d: bounty %d, deposit %d (v3.1: no carry)", seed, a, b, fund)
			}
			burned0 := w.readU(sc, "burned")
			w.must(sc, "Settle", users[0], 0, nil, gtU("a", a))
			w.apAuditConserve(sc, "Settle")
			// the rule's credits
			var share uint64
			switch {
			case nr == 0:
				if w.readU(sc, w.apKey(a, "sb")) != w.readU(sc, w.apKey(a, "fund")) {
					t.Fatalf("seed %d round %d: nobody revealed, sb %d fund %d", seed, a, w.readU(sc, w.apKey(a, "sb")), w.readU(sc, w.apKey(a, "fund")))
				}
			case sKind == 3:
				share = b / nr
			case m > 0:
				share = b * m / nr / m
			}
			// the model's burn: forfeited bonds + (nr > 0) the bounty not paid as shares
			burnWant := (uint64(n) - nr) * apBond
			paidM := uint64(0)
			if nr > 0 {
				if sKind == 3 {
					paidM = share * nr
				} else {
					paidM = share * m
				}
				burnWant += b - paidM
			}
			if got := w.readU(sc, "burned") - burned0; got != burnWant {
				t.Fatalf("seed %d round %d: Settle burned %d, model %d", seed, a, got, burnWant)
			}
			burnTotal += burnWant + uint64(n)*w.r3pE(sc, a)
			if sKind != 3 && nr > 0 && w.readU(sc, w.apKey(a, "sb")) != 0 {
				t.Fatalf("seed %d round %d: an answered round returned %d to the sponsor", seed, a, w.readU(sc, w.apKey(a, "sb")))
			}
			if sKind == 3 && nr > 0 && w.readU(sc, w.apKey(a, "sb")) != 0 {
				t.Fatalf("seed %d round %d: a withheld round returned %d to the sponsor", seed, a, w.readU(sc, w.apKey(a, "sb")))
			}
			for j := 0; j < n; j++ {
				want := uint64(0)
				if kinds[j] != 2 {
					want = apBond
					if sKind == 3 || ans[j] == sAns {
						want += share
					}
				}
				if got := w.readU(sc, w.apEKey(a, uint64(j), "cr")); got != want {
					t.Fatalf("seed %d round %d entrant %d (kind %d, sponsor %d): credit %d, want %d", seed, a, j, kinds[j], sKind, got, want)
				}
			}
			// pull payments in random order, with double-withdraw and wrong-signer attempts
			for _, j := range rng.Perm(n) {
				cr := w.readU(sc, w.apEKey(a, uint64(j), "cr"))
				if rng.Intn(4) == 0 && n > 1 {
					w.mustFail(sc, "Withdraw", users[(j+1)%n], 0, nil, "wrong signer", gtU("a", a), gtU("j", uint64(j)))
				}
				if cr == 0 {
					w.mustFail(sc, "Withdraw", users[j], 0, nil, "nothing owed", gtU("a", a), gtU("j", uint64(j)))
					continue
				}
				if rng.Intn(5) == 0 {
					continue // left for the final drain
				}
				w.must(sc, "Withdraw", users[j], 0, nil, gtU("a", a), gtU("j", uint64(j)))
				withdrawn[apU(a)+"/"+apU(uint64(j))] = true
				w.apAuditConserve(sc, "Withdraw")
				w.mustFail(sc, "Withdraw", users[j], 0, nil, "double withdraw", gtU("a", a), gtU("j", uint64(j)))
			}
			if w.readU(sc, w.apKey(a, "sb")) > 0 {
				w.must(sc, "Reclaim", "owner", 0, nil, gtU("a", a))
				w.mustFail(sc, "Reclaim", "owner", 0, nil, "reclaim once", gtU("a", a))
				w.apAuditConserve(sc, "Reclaim")
			} else {
				w.mustFail(sc, "Reclaim", "owner", 0, nil, "nothing to reclaim", gtU("a", a))
			}
			h = w.s.height + 10
		}
		// drain: every remaining credit
		na := w.readU(sc, "na")
		for a := uint64(0); a < na; a++ {
			n := w.readU(sc, w.apKey(a, "n"))
			for j := uint64(0); j < n; j++ {
				if w.readU(sc, w.apEKey(a, j, "x")) == 0 && w.readU(sc, w.apEKey(a, j, "cr")) > 0 {
					w.must(sc, "Withdraw", users[j], 0, nil, gtU("a", a), gtU("j", j))
				}
			}
		}
		w.apAuditConserve(sc, "drained")
		if held := w.held(sc, crypto.ZEROHASH); held != w.readU(sc, "burned") || held != burnTotal {
			t.Fatalf("seed %d: after the drain the SC holds %d, burned %d, model %d", seed, held, w.readU(sc, "burned"), burnTotal)
		}
		// v3.1: the burned amount is never spent: a zero-deposit Post is refused, and a final funded round pays
		// exactly its own deposit
		burned := w.readU(sc, "burned")
		w.at(h)
		a := w.readU(sc, "na")
		g := apAns("final")
		w.mustFail(sc, "Post", "owner", 0, nil, "v3.1: no carry-only Post", gtU("task", 1), gtU("from", 150), gtU("upto", h-1), gtS("commit", apSponsorCommit(g, a, "s")))
		w.must(sc, "Post", "owner", 7, nil, gtU("task", 1), gtU("from", 150), gtU("upto", h-1), gtS("commit", apSponsorCommit(g, a, "s")))
		w.r3pEnter(sc, a, users[0], g)
		w.at(h + 21)
		w.apSponsor(sc, a, g, "s")
		w.at(h + 41)
		w.apReveal(sc, a, 0, users[0], g)
		w.at(h + 61)
		w.must(sc, "Settle", "other", 0, nil, gtU("a", a))
		w.must(sc, "Withdraw", users[0], 0, nil, gtU("a", a), gtU("j", 0))
		w.heldIs(sc, burned+w.r3pE(sc, a), "only the burned amount remains")
		w.apAuditConserve(sc, "final")
		t.Logf("seed %d: %d rounds, burned %d (= model), never spent", seed, na, burned)
	}
	vGas(t, func() *gtWorld { w, _ := r3pAuditGasWorld(t); return w }(), "gt_audit.bas")
}

// r3pAuditGasWorld measures the worst case at maxn 32: every entrant reveals a distinct answer (32 tally keys) and
// the sponsor reveals; then Settle and a Withdraw. Returns the world so vGas checks the limits.
func r3pAuditGasWorld(t *testing.T) (*gtWorld, crypto.Hash) {
	users := r33Names("g", 32)
	w, sc := apAuditReady(t, 32, append(users, "other")...)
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
	g := w.gas["gt_audit.bas:Settle"]
	t.Logf("gt_audit v3 Settle at n = 32 (16 match, 16 distinct dissents): compute %d (%.1f %%), storage %d", g[0], 100*float64(g[0])/float64(vComputeLimit), g[1])
	return w, sc
}

// Each refusal below differs from a call that then succeeds only in the guarded condition, so neutralising that
// guard (IF 0 == 1 THEN GOTO ...) makes the test fail. Guards a simulator cannot drive are listed in the commit
// report: anonymous calls WITH a deposit (the simulator cannot refund a nil signer), and guards made redundant by a
// later check (LOAD of a missing key reverts; the commit binds the signer address).
func TestR34R3PortAuditGuardSweep(t *testing.T) {
	w := gtNew(t, "owner", "A", "B", "x")
	w.at(100)
	if _, _, _, err := w.s.SCInstall(gtCodeV3(t, "gt_audit.bas"), map[crypto.Hash]uint64{}, rpc.Arguments{}, nil, 0); err == nil {
		t.Fatalf("anonymous install accepted")
	}
	sc := w.apInstall("gt_audit.bas", "owner")
	sp := func(bond, cw, rw, maxn uint64) []rpc.Argument {
		return []rpc.Argument{gtU("bond", bond), gtU("commitw", cw), gtU("revealw", rw), gtU("maxn", maxn)}
	}
	w.mustFail(sc, "SetParams", "x", 0, nil, "owner only", sp(apBond, 20, 20, 16)...)
	for _, bad := range [][4]uint64{{0, 20, 20, 16}, {apBond, 0, 20, 16}, {apBond, 20, 0, 16}, {1000000000001, 20, 20, 16},
		{apBond, 1000001, 20, 16}, {apBond, 20, 1000001, 16}, {apBond, 20, 20, 0}, {apBond, 20, 20, 33}} {
		w.mustFail(sc, "SetParams", "owner", 0, nil, "bounds", sp(bad[0], bad[1], bad[2], bad[3])...)
	}
	w.noDep(sc, "SetParams", "owner", sp(apBond, 20, 20, 16)...)
	w.mustFail(sc, "Freeze", "x", 0, nil, "owner only")
	w.noDep(sc, "Freeze", "owner")
	w.mustFail(sc, "SetParams", "owner", 0, nil, "frozen", sp(apBond, 20, 20, 16)...)
	w.at(apStart)
	good := apAns("good")
	short := "abcd"          // valid lower-case hex, but not 64 characters
	upper := "AB" + good[2:] // 64 characters, not lower-case
	long := good + "ab"      // 66 hex characters
	post := func(commit string, from, upto uint64) []rpc.Argument {
		return []rpc.Argument{gtU("task", 1), gtU("from", from), gtU("upto", upto), gtS("commit", commit)}
	}
	w.mustFail(sc, "Post", "owner", apFund, nil, "upto < from", post(apSponsorCommit(good, 0, "s0"), 199, 150)...)
	w.mustFail(sc, "Post", "owner", apFund, nil, "upto >= height", post(apSponsorCommit(good, 0, "s0"), 150, apStart)...)
	w.mustFail(sc, "Post", "owner", apFund, nil, "commit of 66 hex", post(long, 150, 199)...)
	w.must(sc, "Post", "owner", apFund, nil, post(apSponsorCommit(good, 0, "s0"), 150, 199)...)  // a0
	w.must(sc, "Post", "owner", apFund, nil, post(apSponsorCommit(short, 1, "s1"), 150, 199)...) // a1: a short answer
	w.must(sc, "Post", "owner", apFund, nil, post(apSponsorCommit(upper, 2, "s2"), 150, 199)...) // a2: an upper-case answer
	enter := func(a uint64, name, commit string) []rpc.Argument {
		return []rpc.Argument{gtU("a", a), gtS("commit", commit)}
	}
	w.mustFail(sc, "Enter", "owner", apBond+w.r3pE(sc, 0), nil, "the owner cannot enter", enter(0, "owner", apAuditorCommit(good, 0, "s-owner", w.gtAuditAddr("owner")))...)
	w.mustFail(sc, "Enter", "A", apBond+w.r3pE(sc, 0), nil, "commit of 66 hex", enter(0, "A", long)...)
	w.r3pEnter(sc, 0, "A", good)
	w.r3pEnter(sc, 0, "B", good)
	w.must(sc, "Enter", "A", apBond+w.r3pE(sc, 1), nil, enter(1, "A", apAuditorCommit(short, 1, "s-A", w.gtAuditAddr("A")))...)
	w.must(sc, "Enter", "B", apBond+w.r3pE(sc, 2), nil, enter(2, "B", apAuditorCommit(upper, 2, "s-B", w.gtAuditAddr("B")))...)
	w.at(215)
	w.mustFail(sc, "RevealSponsor", "owner", 0, nil, "commit window open", gtU("a", 0), gtS("answer", good), gtS("salt", "s0"))
	w.at(221)
	w.mustFail(sc, "Enter", "x", apBond+w.r3pE(sc, 0), nil, "commit window closed", enter(0, "x", apAuditorCommit(good, 0, "s-x", w.gtAuditAddr("x")))...)
	w.mustFail(sc, "RevealSponsor", "x", 0, nil, "owner only", gtU("a", 0), gtS("answer", good), gtS("salt", "s0"))
	w.mustFail(sc, "RevealSponsor", "owner", 0, nil, "wrong salt", gtU("a", 0), gtS("answer", good), gtS("salt", "s9"))
	w.mustFail(sc, "RevealSponsor", "owner", 0, nil, "answer not 64 characters", gtU("a", 1), gtS("answer", short), gtS("salt", "s1"))
	w.mustFail(sc, "RevealSponsor", "owner", 0, nil, "answer not lower-case", gtU("a", 2), gtS("answer", upper), gtS("salt", "s2"))
	w.noDep(sc, "RevealSponsor", "owner", gtU("a", 0), gtS("answer", good), gtS("salt", "s0"))
	w.mustFail(sc, "RevealSponsor", "owner", 0, nil, "once", gtU("a", 0), gtS("answer", good), gtS("salt", "s0"))
	w.at(241)
	w.mustFail(sc, "Reveal", "A", 0, nil, "wrong salt", gtU("a", 0), gtU("j", 0), gtS("answer", good), gtS("salt", "s-B"))
	w.mustFail(sc, "Reveal", "A", 0, nil, "answer not 64 characters", gtU("a", 1), gtU("j", 0), gtS("answer", short), gtS("salt", "s-A"))
	w.mustFail(sc, "Reveal", "B", 0, nil, "answer not lower-case", gtU("a", 2), gtU("j", 0), gtS("answer", upper), gtS("salt", "s-B"))
	w.noDep(sc, "Reveal", "A", gtU("a", 0), gtU("j", 0), gtS("answer", good), gtS("salt", "s-A"))
	w.mustFail(sc, "Reveal", "A", 0, nil, "once", gtU("a", 0), gtU("j", 0), gtS("answer", good), gtS("salt", "s-A"))
	w.at(261)
	w.mustFail(sc, "Reveal", "B", 0, nil, "auditor window closed", gtU("a", 0), gtU("j", 1), gtS("answer", good), gtS("salt", "s-B"))
	w.noDep(sc, "Settle", "x", gtU("a", 0))
	w.must(sc, "Settle", "x", 0, nil, gtU("a", 1))
	w.must(sc, "Settle", "x", 0, nil, gtU("a", 2))
	// a0: one match, nobody dissents: not disputed; a1/a2: nobody revealed: the fund goes back (path 0)
	if w.readU(sc, w.apKey(0, "disp")) != 0 || w.readU(sc, w.apKey(0, "mode")) != 1 || w.readU(sc, w.apKey(0, "nw")) != 1 {
		t.Fatalf("a0 disp %d mode %d nw %d", w.readU(sc, w.apKey(0, "disp")), w.readU(sc, w.apKey(0, "mode")), w.readU(sc, w.apKey(0, "nw")))
	}
	for _, a := range []uint64{1, 2} {
		if w.readU(sc, w.apKey(a, "mode")) != 0 || w.readU(sc, w.apKey(a, "sb")) != apFund {
			t.Fatalf("a%d mode %d sb %d", a, w.readU(sc, w.apKey(a, "mode")), w.readU(sc, w.apKey(a, "sb")))
		}
	}
	w.apAuditConserve(sc, "settled")
	w.noDep(sc, "Withdraw", "A", gtU("a", 0), gtU("j", 0))
	w.deroIs("A", apFund+apBond)
	w.mustFail(sc, "Withdraw", "B", 0, nil, "silent: forfeited", gtU("a", 0), gtU("j", 1))
	w.mustFail(sc, "Reclaim", "x", 0, nil, "owner only", gtU("a", 1))
	w.noDep(sc, "Reclaim", "owner", gtU("a", 1))
	w.mustFail(sc, "Reclaim", "owner", 0, nil, "once", gtU("a", 1))
	w.must(sc, "Reclaim", "owner", 0, nil, gtU("a", 2))
	w.deroIs("owner", 2*apFund)
	w.apAuditConserve(sc, "after the guard sweep")
	if w.readU(sc, "burned") != 4*w.r3pE(sc, 0)+3*apBond { // 4 entry fees, B and the two refused entrants forfeit
		t.Fatalf("burned %d", w.readU(sc, "burned"))
	}
}

// GA34R-01 (re-audit PoC TestR34ReauditGtAuditCarryDrain, branch r34r-gt_audit-1): in v3 the owner's carry-only
// Post plus its own Sybils (filling maxn in the Post block with an answer only the owner knew) took back the whole
// bounty a lying or Sybil-diluting sponsor "lost" to carry. v3.1 burns every unpaid amount and Post takes its bounty
// only from its own deposit (>= 1). The same sequence is replayed: the zero-deposit Post is refused, the best the
// owner can do is Post the minimum (1) and fill it, and the coalition's net cost is then never below the honest cost
// (apFund: the bounty paid to the auditors when the sponsor reveals honestly and nobody else enters).
// efee-zero: SetFees(0) is refused (GA34R-02), so the variant runs at the minimum efee 1.
func TestR34R3PortV31AuditCarryDrainClosed(t *testing.T) {
	const maxn = 8
	honest := []string{"H0", "H1", "H2", "H3"}
	sy := r33Names("S", maxn)
	for _, mode := range []string{"wrong-answer", "junk-sybils", "efee-zero"} {
		t.Run(mode, func(t *testing.T) {
			w := gtNew(t, append(append([]string{"owner", "late", "other"}, honest...), sy...)...)
			w.at(100)
			sc := w.apInstall("gt_audit.bas", "owner")
			w.must(sc, "SetParams", "owner", 0, nil, gtU("bond", apBond), gtU("commitw", 20), gtU("revealw", 20), gtU("maxn", maxn))
			efee := apEfee
			if mode == "efee-zero" {
				w.mustFail(sc, "SetFees", "owner", 0, nil, "GA34R-02: efee 0", gtU("efee", 0))
				efee = 1
				w.must(sc, "SetFees", "owner", 0, nil, gtU("efee", efee))
			}
			w.must(sc, "Freeze", "owner", 0, nil)
			good, wrong := apAns("good"), apAns("wrong")
			enter := func(a uint64, nm, ans string) {
				w.must(sc, "Enter", nm, apBond+w.r3pE(sc, a), nil, gtU("a", a), gtS("commit", apAuditorCommit(ans, a, "s-"+nm, w.gtAuditAddr(nm))))
			}
			var coalIn, coalOut uint64
			// ---- round 0: as in the PoC
			w.at(apStart)
			sAns := wrong
			if mode == "junk-sybils" {
				sAns = good
			}
			a0 := w.apPost(sc, apFund, sAns, "pepper")
			coalIn += apFund
			for _, nm := range honest {
				enter(a0, nm, good)
			}
			nSy0 := 0
			if mode == "junk-sybils" {
				nSy0 = 4
				for _, nm := range sy[:nSy0] {
					enter(a0, nm, apAns("junk-"+nm))
					coalIn += apBond + w.r3pE(sc, a0)
				}
			}
			w.at(221)
			w.apSponsor(sc, a0, sAns, "pepper")
			w.at(241)
			for j, nm := range honest {
				w.apReveal(sc, a0, uint64(j), nm, good)
			}
			for j, nm := range sy[:nSy0] {
				w.must(sc, "Reveal", nm, 0, nil, gtU("a", a0), gtU("j", uint64(len(honest)+j)), gtS("answer", apAns("junk-"+nm)), gtS("salt", "s-"+nm))
			}
			w.at(261)
			w.must(sc, "Settle", "other", 0, nil, gtU("a", a0))
			w.mustFail(sc, "Reclaim", "owner", 0, nil, "no Reclaim of an answered round", gtU("a", a0))
			var honestPaid uint64
			for j, nm := range honest {
				cr := w.readU(sc, w.apEKey(a0, uint64(j), "cr"))
				w.must(sc, "Withdraw", nm, 0, nil, gtU("a", a0), gtU("j", uint64(j)))
				honestPaid += cr - apBond
			}
			for j, nm := range sy[:nSy0] {
				coalOut += w.readU(sc, w.apEKey(a0, uint64(len(honest)+j), "cr"))
				w.must(sc, "Withdraw", nm, 0, nil, gtU("a", a0), gtU("j", uint64(len(honest)+j)))
			}
			burned0 := w.readU(sc, "burned")
			if want := apFund - honestPaid + uint64(len(honest)+nSy0)*w.r3pE(sc, a0); burned0 != want {
				t.Fatalf("round 0 burned %d, want %d", burned0, want)
			}
			// ---- round 1: the drain attempt
			w.at(300)
			x := apAns("only-the-owner-knows")
			a1 := w.readU(sc, "na")
			w.mustFail(sc, "Post", "owner", 0, nil, "GA34R-01: no carry-only Post", gtU("task", 0xdead), gtU("from", 250), gtU("upto", 299), gtS("commit", apSponsorCommit(x, a1, "p1")))
			w.must(sc, "Post", "owner", 1, nil, gtU("task", 0xdead), gtU("from", 250), gtU("upto", 299), gtS("commit", apSponsorCommit(x, a1, "p1")))
			coalIn++
			if w.readU(sc, w.apKey(a1, "bounty")) != 1 {
				t.Fatalf("bounty %d, want only its own deposit 1", w.readU(sc, w.apKey(a1, "bounty")))
			}
			for _, nm := range sy {
				enter(a1, nm, x)
				coalIn += apBond + w.r3pE(sc, a1)
			}
			w.mustFail(sc, "Enter", "late", apBond+w.r3pE(sc, a1), nil, "round full (residual: exclusion, no gain)",
				gtU("a", a1), gtS("commit", apAuditorCommit(good, a1, "s-late", w.gtAuditAddr("late"))))
			w.at(321)
			w.apSponsor(sc, a1, x, "p1")
			w.at(341)
			for j, nm := range sy {
				w.must(sc, "Reveal", nm, 0, nil, gtU("a", a1), gtU("j", uint64(j)), gtS("answer", x), gtS("salt", "s-"+nm))
			}
			w.at(361)
			w.must(sc, "Settle", "other", 0, nil, gtU("a", a1))
			for j, nm := range sy {
				coalOut += w.readU(sc, w.apEKey(a1, uint64(j), "cr"))
				w.must(sc, "Withdraw", nm, 0, nil, gtU("a", a1), gtU("j", uint64(j)))
			}
			w.apAuditConserve(sc, "after the drain attempt")
			cost := int64(coalIn) - int64(coalOut)
			t.Logf("GA34R-01 CLOSED (%s): coalition in %d, out %d, net cost %d (v3: 4000 / 54000 / 0); honest paid %d; burned %d",
				mode, coalIn, coalOut, cost, honestPaid, w.readU(sc, "burned"))
			if cost < int64(apFund) {
				t.Fatalf("deviation is cheaper than the honest cost %d: %d", apFund, cost)
			}
			// the round-1 bounty of 1 splits into shares of 1 / 8 = 0, so it is burned too (+1)
			// D-GT-41: round 0 efee_r = ceil(100000 / 8) = 12500; round 1 (bounty 1) efee_r = max(efee, 1) = efee
			if w.r3pE(sc, a0) != 12500 || w.r3pE(sc, a1) != efee {
				t.Fatalf("efee_r %d / %d", w.r3pE(sc, a0), w.r3pE(sc, a1))
			}
			if want := int64(apFund) + int64(nSy0)*int64(w.r3pE(sc, a0)) + int64(maxn)*int64(efee) + 1; cost != want {
				t.Fatalf("coalition net cost %d, want %d", cost, want)
			}
			if b := w.readU(sc, "burned"); b != burned0+uint64(maxn)*efee+1 {
				t.Fatalf("burned %d: the drain round spent burned DERO (was %d)", b, burned0)
			}
			w.heldIs(sc, w.readU(sc, "burned"), "only the burn remains, unspent")
		})
	}
}

// GA34R-02 (re-audit PoC TestR34ReauditGtAuditFreeSquatEfeeZero): efee 0 is refused, so a maxn squat always costs
// at least maxn * efee (burned). At the minimum efee 1 the 8 squatters lose exactly 8.
func TestR34R3PortV31AuditSquatNeverFree(t *testing.T) {
	const maxn = 8
	sy := r33Names("Q", maxn)
	w := gtNew(t, append([]string{"owner", "honest", "other"}, sy...)...)
	w.at(100)
	sc := w.apInstall("gt_audit.bas", "owner")
	w.must(sc, "SetParams", "owner", 0, nil, gtU("bond", apBond), gtU("commitw", 20), gtU("revealw", 20), gtU("maxn", maxn))
	w.mustFail(sc, "SetFees", "owner", 0, nil, "efee 0", gtU("efee", 0))
	w.must(sc, "SetFees", "owner", 0, nil, gtU("efee", 1))
	w.must(sc, "Freeze", "owner", 0, nil)
	good := apAns("good")
	w.at(apStart)
	a := w.apPost(sc, apFund, good, "pepper")
	e := w.r3pE(sc, a) // D-GT-41: max(1, ceil(100000 / 8)) = 12500
	w.at(201)
	for _, nm := range sy {
		w.mustFail(sc, "Enter", nm, apBond+1, nil, "deposit with the global efee only (D-GT-41: efee_r applies)", gtU("a", a), gtS("commit", apAuditorCommit(apAns("junk-"+nm), a, "s-"+nm, w.gtAuditAddr(nm))))
		w.mustFail(sc, "Enter", nm, apBond, nil, "deposit without the efee", gtU("a", a), gtS("commit", apAuditorCommit(apAns("junk-"+nm), a, "s-"+nm, w.gtAuditAddr(nm))))
		w.must(sc, "Enter", nm, apBond+e, nil, gtU("a", a), gtS("commit", apAuditorCommit(apAns("junk-"+nm), a, "s-"+nm, w.gtAuditAddr(nm))))
	}
	w.at(221)
	w.apSponsor(sc, a, good, "pepper")
	w.at(241)
	for j, nm := range sy {
		w.must(sc, "Reveal", nm, 0, nil, gtU("a", a), gtU("j", uint64(j)), gtS("answer", apAns("junk-"+nm)), gtS("salt", "s-"+nm))
	}
	w.at(261)
	w.must(sc, "Settle", "other", 0, nil, gtU("a", a))
	for j, nm := range sy {
		w.must(sc, "Withdraw", nm, 0, nil, gtU("a", a), gtU("j", uint64(j)))
		w.deroIs(nm, apBond) // in apBond + e, out apBond
	}
	if b := w.readU(sc, "burned"); b != apFund+maxn*e {
		t.Fatalf("burned %d, want the bounty plus %d efees", b, maxn)
	}
	w.apAuditConserve(sc, "after the squat")
	t.Logf("GA34R-02 CLOSED: efee 0 refused; %d squatters lose %d (burned, efee_r %d)", maxn, maxn*e, e)
}

// The wrong-answer deviation under v3.2 (header claim): the sponsor commits a wrong answer x, k own entrants reveal
// x, h = 4 honest auditors reveal the true answer. The own entrants take floor(b * k / nr / k) each for efee_r each,
// so the sponsor's cash gain over an honest round is the same k * (floor(b/nr) - efee_r) as a partial Sybil fill,
// zero at nr = maxn; the honest auditors get their bond only (they lose efee_r) and the round shows disp = 1, nd = h.
func TestR34R3GtAuditWrongAnswerResidual(t *testing.T) {
	const maxn, h = 16, 4
	for _, k := range []int{1, 4, 12} {
		honest, syb := r33Names("H", h), r33Names("Y", k)
		w, sc := apAuditReady(t, maxn, append(append([]string{"other"}, honest...), syb...)...)
		w.at(apStart)
		good, wrong := apAns("good"), apAns("wrong")
		a := w.apPost(sc, apFund, wrong, "pepper")
		e := w.r3pE(sc, a)
		for _, nm := range honest {
			w.r3pEnter(sc, a, nm, good)
		}
		w.at(220)
		for _, nm := range syb {
			w.r3pEnter(sc, a, nm, wrong)
		}
		w.at(221)
		w.apSponsor(sc, a, wrong, "pepper")
		w.at(241)
		for j, nm := range honest {
			w.apReveal(sc, a, uint64(j), nm, good)
		}
		for j, nm := range syb {
			w.apReveal(sc, a, uint64(h+j), nm, wrong)
		}
		w.at(261)
		w.must(sc, "Settle", "other", 0, nil, gtU("a", a))
		share := w.readU(sc, w.apKey(a, "share"))
		var back uint64
		for j, nm := range honest {
			w.must(sc, "Withdraw", nm, 0, nil, gtU("a", a), gtU("j", uint64(j)))
			w.deroIs(nm, apBond)
		}
		for j, nm := range syb {
			w.must(sc, "Withdraw", nm, 0, nil, gtU("a", a), gtU("j", uint64(h+j)))
			w.deroIs(nm, apBond+share)
			back += apBond + share
		}
		w.mustFail(sc, "Reclaim", "owner", 0, nil, "answered round", gtU("a", a))
		cost := int64(apFund) + int64(k)*int64(apBond+e) - int64(back)
		gain := int64(apFund) - cost
		if want := int64(k) * (int64(apFund/uint64(h+k)) - int64(e)); gain != want {
			t.Fatalf("k=%d: gain %d, model %d", k, gain, want)
		}
		if w.readU(sc, w.apKey(a, "disp")) != 1 || w.readU(sc, w.apKey(a, "nd")) != h {
			t.Fatalf("k=%d: disp %d nd %d", k, w.readU(sc, w.apKey(a, "disp")), w.readU(sc, w.apKey(a, "nd")))
		}
		w.apAuditConserve(sc, "after the round")
		t.Logf("wrong answer + k=%2d own entrants: share %d efee_r %d sponsor net cost %d gain %d; each honest auditor nets -%d; disp 1 nd %d",
			k, share, e, cost, gain, e, h)
	}
}

// Port of the gt_audit half of TestR34V3CommitVector (gt_audit_commit.md worked example) with the v3.2 deposit.
func TestR34R3PortCommitVector(t *testing.T) {
	const (
		ans   = "829e58c1aec4ad7a4f8d57cf50b2455151d0188551f3efec357f78e6a2574d0c" // sha256("d1g3st")
		sCom  = "6656009a92c7c156889aa98f9574a8ff1b137873b78ce75bd6e8871f6584a5e2"
		aCom  = "b5b3f461ecc1f3e891dd3fd7a0e36657a4a82f5e21c1af08195b7bf2414450d2"
		addrA = "dero1qytvxapwej9x08rsk7eclpaxxw4l9uwnmuhl6l7axqxvhrgt6g8lgqqtjgzva"
	)
	w, sc := apAuditReady(t, 16, "A", "other")
	if w.gtAuditAddr("A") != addrA || apSha("d1g3st") != ans {
		t.Fatalf("test key A address %s", w.gtAuditAddr("A"))
	}
	if apSponsorCommit(ans, 0, "pepper") != sCom || apAuditorCommit(ans, 0, "s-A", addrA) != aCom {
		t.Fatalf("vector: %s %s", apSponsorCommit(ans, 0, "pepper"), apAuditorCommit(ans, 0, "s-A", addrA))
	}
	w.at(apStart)
	w.must(sc, "Post", "owner", apFund, nil, gtU("task", 1), gtU("from", 150), gtU("upto", 199), gtS("commit", sCom))
	w.must(sc, "Enter", "A", apBond+w.r3pE(sc, 0), nil, gtU("a", 0), gtS("commit", aCom))
	w.at(221)
	w.apSponsor(sc, 0, ans, "pepper")
	w.at(241)
	w.apReveal(sc, 0, 0, "A", ans)
	w.at(261)
	w.must(sc, "Settle", "other", 0, nil, gtU("a", 0))
	w.must(sc, "Withdraw", "A", 0, nil, gtU("a", 0), gtU("j", 0))
	w.deroIs("A", apBond+apFund)
}
