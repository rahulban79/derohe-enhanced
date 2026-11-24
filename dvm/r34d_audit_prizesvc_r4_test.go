package dvm

// R34d independent audit round 4 of gt_prize v3.2 / gt_service v3.1: regressions for AUD4-P1, AUD4-P2, AUD4-S1 and the
// bounding test of the stated limit AUD4-S2. The auditor's PoCs (TestR34dAud4PrizeUnboostedEnterLocksStake,
// TestR34dAud4PrizeRevealwBelowClientFloor, TestR34dAud4SvcSidecarInvariantWrong, TestR34dAud4SvcCrossDeploymentAuthorship)
// are turned into the passing tests below (D-21: test file only).

import (
	"encoding/hex"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
)

// AUD4-P1 regression: Enter 165 skips the ml lock when the boost adds no weight (w == a): boost 0, or a principal so
// small that a * (100 + boost) / 100 == a. Such a staker may unstake in the commit phase; a boosted Enter still locks
// (control). On the round-3 source both cases stored ml and the unstake was refused until the Draw (auditor output:
// "AUD4-P1 CONFIRMED: boost 0 principal 1000 -> weight 1000 ... stake locked until the Draw").
func TestR34dAud4PrizeUnboostedEnterNoLock(t *testing.T) {
	for _, c := range []struct {
		boost, minp, principal, weight uint64
		locked                         bool
	}{{0, 1000, 1000, 1000, false}, {1, 1, 50, 50, false}, {1, 1, 100, 101, true}, {100, 1000, 1000, 2000, true}} {
		w, mat, pz := pzcReady(t, pzcV32, []string{"m1"}, "m1")
		w.must(pz, "SetParams", "owner", 0, nil, pzcParams(pzcRB, 20, 20, 32, c.boost, 100)...)
		w.must(pz, "SetFees", "owner", 0, nil, gtU("fee", 1000), gtU("minp", c.minp))
		w.must(pz, "Freeze", "owner", 0, nil)
		w.must(pz, "StakeMAT", "m1", 0, map[crypto.Hash]uint64{mat: 100})
		rs := w.readU(pz, "rs")
		w.at(rs)
		w.apPEnter(pz, "m1", c.principal, 7)
		if tw := w.readU(pz, "t0_0"); tw != c.weight {
			t.Fatalf("boost %d principal %d: weight %d, want %d", c.boost, c.principal, tw, c.weight)
		}
		if got := w.read(pz, "ml"+w.raw("m1")) != nil; got != c.locked {
			t.Fatalf("boost %d principal %d: ml stored %v, want %v", c.boost, c.principal, got, c.locked)
		}
		err := w.call(pz, "UnstakeMAT", "m1", 0, nil, gtU("amount", 100))
		if (err == nil) == c.locked {
			t.Fatalf("boost %d principal %d: unstake in the commit phase err %v, want locked=%v", c.boost, c.principal, err, c.locked)
		}
		w.pzcConserve(pz, "after the commit-phase unstake attempt")
		w.at(rs + 21)
		w.apPReveal(pz, "m1", 0, 7)
		w.at(w.pzcEnd(pz, rs))
		w.must(pz, "Draw", "x", 0, nil)
		if c.locked {
			w.must(pz, "UnstakeMAT", "m1", 0, nil, gtU("amount", 100))
		}
		if w.held(pz, mat) != 0 {
			t.Fatalf("boost %d: MAT left %d", c.boost, w.held(pz, mat))
		}
		w.must(pz, "Withdraw", "m1", 0, nil, gtU("r", 0), gtU("j", 0))
		w.pzcConserve(pz, "after Draw and Withdraw")
		t.Logf("AUD4-P1 FIXED: boost %d principal %d -> weight %d, lock %v, unstake in the commit phase accepted=%v", c.boost, c.principal, c.weight, c.locked, !c.locked)
	}
}

// AUD4-P2 regression: the contract enforces the AUD3-C1 reveal floor itself. Initialize 40 stores revealw 20 (was 10);
// SetParams 30 refuses revealw < 11 (= STABLE_LIMIT 8 + 1 + margin 2, gt_cycle.reveal_after); 11 is accepted and a
// Reveal sent at deadline + 9 (the client rule) still lands inside the window, with 2 blocks to spare.
func TestR34dAud4PrizeRevealwFloor(t *testing.T) {
	w, _, pz := pzcReady(t, pzcV32, nil, "e")
	if rw := w.readU(pz, "revealw"); rw != 20 {
		t.Fatalf("default revealw %d, want 20", rw)
	}
	for _, rw := range []uint64{1, 9, 10} {
		w.mustFail(pz, "SetParams", "owner", 0, nil, "AUD4-P2: revealw below 11", pzcParams(pzcRB, 20, rw, 32, 100, 100)...)
		if got := w.readU(pz, "revealw"); got != 20 {
			t.Fatalf("revealw %d stored after a refused SetParams", got)
		}
	}
	w.must(pz, "SetParams", "owner", 0, nil, pzcParams(pzcRB, 20, 11, 32, 100, 100)...)
	w.must(pz, "Freeze", "owner", 0, nil)
	rs := w.readU(pz, "rs")
	w.at(rs)
	w.apPEnter(pz, "e", 1000, 5)
	dl := rs + 20    // the commit deadline block
	w.at(dl + 8 + 1) // gt_cycle.reveal_after(dl, 11) = dl + 9
	w.apPReveal(pz, "e", 0, 5)
	w.at(dl + 11)
	w.mustFail(pz, "Draw", "x", 0, nil, "reveal phase still open at dl + revealw")
	w.at(dl + 12)
	w.must(pz, "Draw", "x", 0, nil)
	if w.readU(pz, "win0") != 0 || w.readU(pz, "tw0") != 1000 {
		t.Fatalf("the deadline + 9 reveal did not count: win %d tw %d", w.readU(pz, "win0"), w.readU(pz, "tw0"))
	}
	w.pzcConserve(pz, "after the floor round")
	t.Logf("AUD4-P2 FIXED: default revealw 20; SetParams revealw 1 / 9 / 10 refused, 11 accepted; reveal at deadline + 9 counted")
}

// AUD4-S1 regression (sidecar): the stated invariant now reads DERO held == treasury + burned + every unsettled T<e> +
// the per-epoch terms. After one default 1,000 Commit held = 1,000; the corrected formula (= svcLiab31) gives 1,000,
// the round-3 sidecar formula (without burned and T) gave 500.
func TestR34dAud4SvcSidecarInvariant(t *testing.T) {
	r := svcStart(t, svcV31, "u1")
	w := r.w
	w.must(r.sc, "Freeze", "owner", 0, nil)
	w.at(200)
	r.commit("u1", "doc-a", "s")
	held := w.held(r.sc, crypto.ZEROHASH)
	W, P, S, Q, T := w.readU(r.sc, "W2"), w.readU(r.sc, "P2"), w.readU(r.sc, "S2"), w.readU(r.sc, "Q2"), w.readU(r.sc, "T2")
	if W == 0 || W >= w.readU(r.sc, "minw") {
		t.Fatalf("scenario: W %d must be in (0, minw)", W)
	}
	old := w.readU(r.sc, "treasury") + S + (P - S) - Q
	stated := w.readU(r.sc, "treasury") + w.readU(r.sc, "burned") + T + S + (P - S) - Q
	r.check31()
	if held != stated || held == old || held-old != T+w.readU(r.sc, "burned") {
		t.Fatalf("held %d, corrected sidecar formula %d, old formula %d (T2 %d)", held, stated, old, T)
	}
	t.Logf("AUD4-S1 FIXED (sidecar): held %d == treasury + burned + T2 + S + epool - Q = %d (old formula %d)", held, stated, old)
}

// ACCEPTED AUD4-S2: authorship is ordered per deployment. A doc already revealed on the live v3 SCID (its Notarize
// arguments are public) can be committed first on the new v3.1 SCID by a copier; no contract can prevent that (the doc
// is public, and binding h to the SCID does not stop a copier from building its own h). Bound checked here: the v3
// record (victim, commit 200) is unchanged by anything on v3.1; on v3.1 the copier is recorded, the victim's later
// Notarize is refused, and the victim's loss there is its fee minus its rebate (500 of 1,000), never more than one fee.
// Client rule (gt_service_v31.md Stated limits): never re-notarize on v3.1 a doc revealed on v3; cite the v3 record.
func TestR34dAud4SvcCrossDeploymentBounded(t *testing.T) {
	r := svcStart(t, svcLive, "victim", "copier")
	w := r.w
	sc2 := w.atsvInstall(svcV31, "owner")
	w.must(sc2, "SetMAT", "owner", 0, nil, gtS("scidhex", hex.EncodeToString(r.mat[:])))
	w.must(r.sc, "Freeze", "owner", 0, nil)
	w.must(sc2, "Freeze", "owner", 0, nil)
	doc := "victim-original-document-digest-0001"
	w.at(200)
	r.commit("victim", doc, "pepper")
	w.at(201)
	if err := r.reveal("victim", doc, "pepper"); err != nil {
		t.Fatalf("victim reveal on v3: %v", err)
	}
	w.at(202)
	w.must(sc2, "Commit", "copier", 1000, nil, gtS("h", sv3H(doc, w.gtAuditAddr("copier"), "mine")))
	w.at(203)
	w.must(sc2, "Commit", "victim", 1000, nil, gtS("h", sv3H(doc, w.gtAuditAddr("victim"), "pepper2")))
	w.at(204)
	w.must(sc2, "Notarize", "copier", 0, nil, gtS("doc", doc), gtS("salt", "mine"))
	w.mustFail(sc2, "Notarize", "victim", 0, nil, "AUD4-S2: a later commit on v3.1 loses", gtS("doc", doc), gtS("salt", "pepper2"))
	if w.read(sc2, "by"+doc) != w.raw("copier") || w.readU(sc2, "d"+doc) != 202 {
		t.Fatalf("v3.1 record: by %#v d %d", w.read(sc2, "by"+doc), w.readU(sc2, "d"+doc))
	}
	if w.read(r.sc, "by"+doc) != w.raw("victim") || w.readU(r.sc, "d"+doc) != 200 {
		t.Fatalf("the v3 record changed: by %#v d %d", w.read(r.sc, "by"+doc), w.readU(r.sc, "d"+doc))
	}
	w.at(300) // epoch 2 ended: the victim's v3.1 fee still earns its rebate share
	w.must(sc2, "ClaimRebate", "victim", 0, nil, gtU("e", 2))
	w.deroIs("victim", 500)
	t.Logf("ACCEPTED AUD4-S2: v3 record = victim (commit 200) unchanged; v3.1 record = copier (commit 202); victim's v3.1 loss = fee 1000 - rebate 500 = 500 <= one fee")
}
