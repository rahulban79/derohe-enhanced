package dvm

// R34 round 3, independent re-audit 1 of gametheory/contracts/gt_audit.bas v3.2 (D-GT-41). D-21 NON-CONSENSUS:
// tests only. Each test is the PoC of one finding (RA1-xx) of the re-audit report; the contract is installed from
// the current source (gtCodeV3) unless a test says it installs a one-line variant to check a proposed fix.

import (
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
)

// ra1Round is r3Round with the source given as a string (so a fix variant can be measured with the same flow).
// Honest entrants enter at 205, sybils at 220 (last commit block), everyone reveals the sponsor's answer.
// Returns share, efee_r, and the sponsor's net cost = bounty + k*(bond+efee_r) - withdrawn by its k sybils.
func ra1Round(t *testing.T, code string, maxn, bounty uint64, honest, sybils []string) (share, e uint64, cost int64) {
	t.Helper()
	w := gtNew(t, append(append([]string{"owner", "other"}, honest...), sybils...)...)
	w.at(100)
	sc, _, _, err := w.s.SCInstall(code, map[crypto.Hash]uint64{}, rpc.Arguments{}, w.addr["owner"], 0)
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	w.owners[sc] = "gt_audit.bas"
	w.must(sc, "SetParams", "owner", 0, nil, gtU("bond", apBond), gtU("commitw", 20), gtU("revealw", 20), gtU("maxn", maxn))
	w.must(sc, "Freeze", "owner", 0, nil)
	w.at(apStart)
	good := apAns("good")
	a := w.apPost(sc, bounty, good, "pepper")
	e = w.r3pE(sc, a)
	w.at(205)
	for _, nm := range honest {
		w.r3pEnter(sc, a, nm, good)
	}
	w.at(220)
	for _, nm := range sybils {
		w.r3pEnter(sc, a, nm, good)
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
	w.apAuditConserve(sc, "ra1 round")
	cost = int64(bounty) + int64(len(sybils))*int64(apBond+e) - int64(back)
	return
}

// RA1-01 (RR2-01 still open for a partial fill). maxn 16, bounty 100,000. With h honest revealers the sponsor adds
// k entrants at the last commit block (it sees the honest Enter count). h=4,k=4: the sponsor's net cost falls to
// 75,000 (saves 25,000 in cash via its own Withdraws) and each honest auditor's net falls 18,750 -> 6,250.
// h=1,k=3: cost 43,750 (saves 56,250), honest net 93,750 -> 18,750.
func TestR34R3RA1PartialFillStillOpen(t *testing.T) {
	code := gtCodeV3(t, "gt_audit.bas")
	for _, c := range []struct {
		h, k     int
		wantCost int64
		netNo    int64
		netFill  int64
	}{{4, 4, 75000, 18750, 6250}, {1, 3, 43750, 93750, 18750}} {
		s0, e0, c0 := ra1Round(t, code, 16, 100000, r33Names("H", c.h), nil)
		s1, e1, c1 := ra1Round(t, code, 16, 100000, r33Names("H", c.h), r33Names("Y", c.k))
		n0, n1 := int64(s0)-int64(e0), int64(s1)-int64(e1)
		t.Logf("h=%d: no fill cost %d honest net %d | k=%d fill cost %d honest net %d (sponsor saves %d; honest lose %d each)",
			c.h, c0, n0, c.k, c1, n1, 100000-c1, n0-n1)
		if c0 != 100000 || c1 != c.wantCost || n0 != c.netNo || n1 != c.netFill {
			t.Fatalf("h=%d k=%d: cost %d/%d net %d/%d", c.h, c.k, c0, c1, n0, n1)
		}
	}
}

// RA1-02 (header R5 overstates the squat cost). A single party that knows the answer takes all 16 slots in the
// Post block; a later honest auditor is refused (round full); the squatter reveals correctly and withdraws
// 16 * (bond + floor(b/16)) = exactly its 16 * (bond + efee_r) deposit: exclusion of every other auditor at net
// cost 0 (plus tx fees), not "maxn * e, burned".
func TestR34R3RA1SquatIsFree(t *testing.T) {
	q := r33Names("Q", 16)
	w, sc := apAuditReady(t, 16, append([]string{"H", "other"}, q...)...)
	w.at(apStart)
	good := apAns("good")
	a := w.apPost(sc, 100000, good, "pepper")
	e := w.r3pE(sc, a)
	for _, nm := range q {
		w.r3pEnter(sc, a, nm, good)
	}
	w.at(205)
	w.mustFail(sc, "Enter", "H", apBond+e, nil, "round full", gtU("a", a),
		gtS("commit", apAuditorCommit(good, a, "s-H", w.gtAuditAddr("H"))))
	w.at(221)
	w.apSponsor(sc, a, good, "pepper")
	w.at(241)
	for j, nm := range q {
		w.apReveal(sc, a, uint64(j), nm, good)
	}
	w.at(261)
	w.must(sc, "Settle", "other", 0, nil, gtU("a", a))
	var in, out uint64
	for j, nm := range q {
		w.must(sc, "Withdraw", nm, 0, nil, gtU("a", a), gtU("j", uint64(j)))
		in += apBond + e
		out += apBond + w.readU(sc, w.apKey(a, "share"))
	}
	t.Logf("squatter: deposited %d, withdrew %d, net %d; honest auditor excluded; burned %d", in, out, int64(out)-int64(in), w.readU(sc, "burned"))
	if in != out {
		t.Fatalf("squat net %d, want 0", int64(out)-int64(in))
	}
	w.apAuditConserve(sc, "squat")
}

// RA1-03 (ceil is not needed for RR2-01; floor removes the -1). Variant: line 165 with floor
// e = DEROVALUE() / maxn (still max'd with efee). bounty 100,001, maxn 16:
//
//	v3.2 (ceil): 16 honest net -1 each; full fill (4+12) sponsor cost 100,013.
//	floor variant: 16 honest net 0 each; full fill sponsor cost exactly 100,001 (>= bounty, I2 still holds);
//	partial fill gains differ only by k (rounding), so R1 is unchanged.
func TestR34R3RA1CeilRoundingFloorFix(t *testing.T) {
	code := gtCodeV3(t, "gt_audit.bas")
	old := `LET e = (DEROVALUE() + LOAD("maxn") - 1) / LOAD("maxn")`
	if strings.Count(code, old) != 1 {
		t.Fatalf("line 165 not found")
	}
	floor := strings.Replace(code, old, `LET e = DEROVALUE() / LOAD("maxn")`, 1)
	const b = 100001
	sC, eC, _ := ra1Round(t, code, 16, b, r33Names("H", 16), nil)
	sF, eF, _ := ra1Round(t, floor, 16, b, r33Names("H", 16), nil)
	_, _, fillC := ra1Round(t, code, 16, b, r33Names("H", 4), r33Names("Y", 12))
	_, _, fillF := ra1Round(t, floor, 16, b, r33Names("H", 4), r33Names("Y", 12))
	_, _, partC := ra1Round(t, code, 16, b, r33Names("H", 4), r33Names("Y", 4))
	_, _, partF := ra1Round(t, floor, 16, b, r33Names("H", 4), r33Names("Y", 4))
	t.Logf("ceil : full honest net %d, full-fill cost %d, partial(4+4) cost %d", int64(sC)-int64(eC), fillC, partC)
	t.Logf("floor: full honest net %d, full-fill cost %d, partial(4+4) cost %d", int64(sF)-int64(eF), fillF, partF)
	if int64(sC)-int64(eC) != -1 || int64(sF)-int64(eF) != 0 || fillC != b+12 || fillF != b || partF-partC != -4 {
		t.Fatalf("unexpected: %d %d %d %d %d %d", int64(sC)-int64(eC), int64(sF)-int64(eF), fillC, fillF, partC, partF)
	}
}

// RA1-V1 (refuted): window edges are exact, one entry per signer, owner cannot Enter, maxn cap, Withdraw and
// Reclaim once only, and an auditor commit for round a does not open in round a' (ITOA(a) binding).
func TestR34R3RA1EdgesHold(t *testing.T) {
	w, sc := apAuditReady(t, 2, "A", "B", "C", "other")
	w.at(apStart)
	good := apAns("good")
	a0 := w.apPost(sc, 100000, good, "pepper")
	a1 := w.apPost(sc, 100000, good, "pepper1") // same block, round 1
	e := w.r3pE(sc, a0)
	cm := func(nm string, a uint64) rpc.Argument {
		return gtS("commit", apAuditorCommit(good, a, "s-"+nm, w.gtAuditAddr(nm)))
	}
	w.mustFail(sc, "Enter", "owner", apBond+e, nil, "owner", gtU("a", a0), cm("owner", a0))
	w.at(220) // t = 220: last commit block
	w.must(sc, "Enter", "A", apBond+e, nil, gtU("a", a0), cm("A", a0))
	w.mustFail(sc, "Enter", "A", apBond+e, nil, "twice", gtU("a", a0), cm("A", a0))
	w.must(sc, "Enter", "B", apBond+e, nil, gtU("a", a0), cm("B", a0))
	w.mustFail(sc, "Enter", "C", apBond+e, nil, "maxn", gtU("a", a0), cm("C", a0))
	// C enters round 1 with a commit built for round 0: accepted (opaque) but can never open in round 1
	w.must(sc, "Enter", "C", apBond+e, nil, gtU("a", a1), cm("C", a0))
	w.at(221)
	w.mustFail(sc, "Enter", "C", apBond+e, nil, "t+1", gtU("a", a0), cm("C", a0))
	w.at(220)
	w.mustFail(sc, "RevealSponsor", "owner", 0, nil, "at t", gtU("a", a0), gtS("answer", good), gtS("salt", "pepper"))
	w.at(240)
	w.mustFail(sc, "Reveal", "A", 0, nil, "at t+rw", gtU("a", a0), gtU("j", 0), gtS("answer", good), gtS("salt", "s-A"))
	w.apSponsor(sc, a0, good, "pepper") // t + revealw: last sponsor block
	w.at(241)
	w.mustFail(sc, "RevealSponsor", "owner", 0, nil, "t+rw+1", gtU("a", a1), gtS("answer", good), gtS("salt", "pepper1"))
	w.at(260)
	w.mustFail(sc, "Settle", "other", 0, nil, "at t+2rw", gtU("a", a0))
	w.apReveal(sc, a0, 0, "A", good) // t + 2*revealw: last auditor block
	w.mustFail(sc, "Reveal", "C", 0, nil, "round-0 commit in round 1", gtU("a", a1), gtU("j", 0), gtS("answer", good), gtS("salt", "s-C"))
	w.at(261)
	w.mustFail(sc, "Reveal", "B", 0, nil, "t+2rw+1", gtU("a", a0), gtU("j", 1), gtS("answer", good), gtS("salt", "s-B"))
	w.must(sc, "Settle", "other", 0, nil, gtU("a", a0))
	w.mustFail(sc, "Settle", "other", 0, nil, "twice", gtU("a", a0))
	w.must(sc, "Withdraw", "A", 0, nil, gtU("a", a0), gtU("j", 0))
	w.mustFail(sc, "Withdraw", "A", 0, nil, "twice", gtU("a", a0), gtU("j", 0))
	w.mustFail(sc, "Withdraw", "B", 0, nil, "silent: nothing", gtU("a", a0), gtU("j", 1))
	w.mustFail(sc, "Reclaim", "owner", 0, nil, "answered round", gtU("a", a0))
	w.must(sc, "Settle", "other", 0, nil, gtU("a", a1)) // nr == 0: path 0
	w.must(sc, "Reclaim", "owner", 0, nil, gtU("a", a1))
	w.mustFail(sc, "Reclaim", "owner", 0, nil, "twice", gtU("a", a1))
	w.apAuditConserve(sc, "edges")
	t.Logf("edges hold: A paid %d, B bond forfeited, round 1 reclaimed %d", apBond+w.readU(sc, w.apKey(a0, "share")), w.readU(sc, w.apKey(a1, "sb")))
}
