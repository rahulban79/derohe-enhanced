package dvm

// R34 round 3, fix of re-audit 1 finding RA1-01 in gametheory/contracts/gt_audit.bas (v3.3). D-21 NON-CONSENSUS:
// tests only. RA1-01: a partial Sybil fill still lets the sponsor save up to b*(1-sqrt(h/M))^2. Decision (option b
// of the finding): the residual is inherent (saving = k * net of one paid revealer at nr = h+k), so v3.3 keeps the
// v3.2 payouts, stores the guaranteed share p+gs = floor(b/maxn) and this test bounds the residual exhaustively.

import (
	"math"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
)

// ra1fRound plays one round of the CURRENT gt_audit.bas: honest entrants enter at 205, sybils (the sponsor's own
// entrants) at 220, the last commit block, after the sponsor has seen the honest count; everyone reveals the
// sponsor's answer. Returns the paid share, efee_r, the stored guaranteed share gs and the sponsor's net cost
// bounty + k*(bond+efee_r) - what its k sybils withdraw. Conservation is checked after every Withdraw.
func ra1fRound(t *testing.T, maxn, bounty uint64, honest, sybils []string) (share, e, gs uint64, cost int64) {
	t.Helper()
	code := gtCodeV3(t, "gt_audit.bas")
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
	gs = w.readU(sc, w.apKey(a, "gs"))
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
	w.apAuditConserve(sc, "ra1 fix round")
	cost = int64(bounty) + int64(len(sybils))*int64(apBond+e) - int64(back)
	return
}

// TestR34R3RA1PartialFillBounded is the regression of RA1-01 on the fixed contract (v3.3). For maxn 16, bounties
// 100,000 and 100,001 (rounding), every honest count h = 1..15 and every sponsor fill k = 0..16-h:
//
//	(1) p+gs == floor(b/16) and every paid share >= gs (I4): a fill never pushes a paid auditor below the quoted share;
//	(2) the sponsor's saving b - cost == k * (share - e) exactly: it is k times the net of one paid revealer (the
//	    reason R1 cannot be zero while honest entry pays; RA1-01 option b);
//	(3) saving <= b * (1 - sqrt(h/16))^2 (the stated bound, header R1) and the full fill k = 16-h saves <= 0 (I2);
//	(4) the PoC figures are pinned: h 4 -> max saving 25,000 at k 4 (honest net 18,750 -> 6,250); h 1 -> 56,250 at k 3
//	    (93,750 -> 18,750), so any change to the residual is noticed.
func TestR34R3RA1PartialFillBounded(t *testing.T) {
	const M = 16
	for _, b := range []uint64{100000, 100001} {
		for h := 1; h < M; h++ {
			best, bestK := int64(math.MinInt64), -1
			var net0 int64
			for k := 0; k <= M-h; k++ {
				share, e, gs, cost := ra1fRound(t, M, b, r33Names("H", h), r33Names("Y", k))
				saving := int64(b) - cost
				net := int64(share) - int64(e)
				if gs != b/M {
					t.Fatalf("b=%d h=%d k=%d: gs %d, want %d", b, h, k, gs, b/M)
				}
				if share < gs {
					t.Fatalf("b=%d h=%d k=%d: share %d below guaranteed %d", b, h, k, share, gs)
				}
				if saving != int64(k)*net {
					t.Fatalf("b=%d h=%d k=%d: saving %d != k*(share-e) %d", b, h, k, saving, int64(k)*net)
				}
				bound := float64(b) * math.Pow(1-math.Sqrt(float64(h)/M), 2)
				if float64(saving) > bound {
					t.Fatalf("b=%d h=%d k=%d: saving %d above bound %.2f", b, h, k, saving, bound)
				}
				if k == M-h && saving > 0 {
					t.Fatalf("b=%d h=%d full fill k=%d: saving %d > 0", b, h, k, saving)
				}
				if k == 0 {
					net0 = net
				}
				if saving > best {
					best, bestK = saving, k
				}
			}
			t.Logf("b=%d h=%2d: max saving %6d at k=%2d (bound %9.2f), undiluted honest net %d", b, h, best, bestK,
				float64(b)*math.Pow(1-math.Sqrt(float64(h)/M), 2), net0)
			if b == 100000 && h == 4 && (best != 25000 || bestK != 4 || net0 != 18750) {
				t.Fatalf("h=4 pin: saving %d at k %d, net0 %d", best, bestK, net0)
			}
			if b == 100000 && h == 1 && (best != 56250 || bestK != 3 || net0 != 93750) {
				t.Fatalf("h=1 pin: saving %d at k %d, net0 %d", best, bestK, net0)
			}
		}
	}
	// the PoC's diluted honest nets, unchanged by v3.3 (stated residual, not claimed away)
	for _, c := range []struct {
		h, k int
		net  int64
	}{{4, 4, 6250}, {1, 3, 18750}} {
		share, e, gs, _ := ra1fRound(t, M, 100000, r33Names("H", c.h), r33Names("Y", c.k))
		if int64(share)-int64(e) != c.net || share < gs {
			t.Fatalf("h=%d k=%d: honest net %d (share %d gs %d), want %d", c.h, c.k, int64(share)-int64(e), share, gs, c.net)
		}
	}
}
