package dvm

// R34f closure round 3 fix 2 (contracts/pool): regression for the independent audit finding R34f-P2-F1 on the pool
// tooling (the auditor PoC harness/kat/r34f_audit_pool_r2_kat.py, never committed, turned into passing assertions in
// KAT test_gt_pool_r34f_p1 Q2 'later' and here). The contract gt_pool_v4.bas is unchanged.
//
//	TestR34fAuditP2F1LaterProof  R34f-P2-F1: our ProveBlock(h) executes in block Hs and reverts for a reason other
//	                             than pr<h> (here: a storage-gas fee below the call's storage, 'Insufficient Storage
//	                             Gas', the estimate-to-block drift the audit names); eve's ProveBlock(h) stores pr<h>
//	                             in block Hs + 2, before our read. prove_call must record our call as a reverted copy
//	                             (not a proof, fee kept in reverted_copies), h proven, exec_h = eve's block Hs + 2
//	                             (the block that first stored pr<h>), never our block Hs

import (
	"encoding/json"
	"fmt"
	"testing"
)

func TestR34fAuditP2F1LaterProof(t *testing.T) {
	w, sc := p4World(t, "v4")
	h0 := r33E1*r33Len + 10
	w.at(h0)
	w.must(sc, "Register", "alice", 1000, nil)
	w.must(sc, "Register", "eve", 1000, nil)
	e := h0 / r33Len
	w.must(sc, "Fund", "sponsor", 1000000, nil, gtU("e", e))
	ta := w.poolTag("alice")
	h := h0 + 20
	A := p4Synth10(t, h, []string{ta, ta, ta, ta, ta, ta, ta, ta, ta}, 0, make([]byte, 32), 1)
	w.at(h)
	p4Anchor(t, w, sc, A, h)
	Hs := h + 2
	pre := p4Vars(t, w, sc)
	// ours: the fee is below the call's storage gas, so it reverts with pr<h> still absent
	if _, _, err := w.runAt(sc, p4Later(Hs, 1), Hs, "ProveBlock", "alice", 100, gtU("h", h), gtS("hx", A.hx), gtU("ntx", A.ntx)); err == nil {
		t.Fatalf("shape: our under-fee ProveBlock must revert")
	} else {
		t.Logf("our ProveBlock(%d) at %d reverted: %v", h, Hs, err)
	}
	if _, ok := p4Vars(t, w, sc)[fmtPr(h)]; ok {
		t.Fatalf("shape: our reverted call stored pr<h>")
	}
	if _, _, err := w.runAt(sc, p4Later(Hs+2, 2), Hs+2, "ProveBlock", "eve", 20000, gtU("h", h), gtS("hx", A.hx), gtU("ntx", A.ntx)); err != nil {
		t.Fatalf("eve ProveBlock: %v", err)
	}
	post := p4Vars(t, w, sc)
	if _, ok := post[fmtPr(h)]; !ok {
		t.Fatalf("shape: eve's proof did not store pr<h>")
	}
	in := map[string]interface{}{"ta": ta, "tb": ta, "epoch": e, "h": h, "hx": A.hx, "ntx": A.ntx,
		"pre_st": pre, "post_st": post, "late_st": post, "claim_st": post, "later": []uint64{Hs + 2, Hs},
		"epochlen": w.readU(sc, "epochlen"), "grace": w.readU(sc, "grace")}
	out := r34fPy(t, r34fP1Driver, in)
	t.Logf("driver: %s", out)
	var r struct {
		Later r34fP1Race `json:"later"`
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("driver output: %v", err)
	}
	x := r.Later
	if x.Raised != nil || x.Sent != 1 || x.Proofs != 0 || x.Reverted != 1 || !x.Proven || x.ProofH == nil || *x.ProofH != Hs+2 ||
		!r34fHas(x.Events, "proof_reverted_copy") || r34fHas(x.Events, "proof") || x.Spent != 1700 {
		t.Fatalf("R34f-P2-F1: our reverted call must not be our proof, exec_h = eve's later block %d (not ours %d): %+v", Hs+2, Hs, x)
	}
	t.Logf("later: our ProveBlock(%d) at %d reverted, eve's stored pr<h> at %d: proofs %d, reverted_copies %d, exec_h %d",
		h, Hs, Hs+2, x.Proofs, x.Reverted, *x.ProofH)
}

func fmtPr(h uint64) string { return fmt.Sprintf("pr%d", h) }
