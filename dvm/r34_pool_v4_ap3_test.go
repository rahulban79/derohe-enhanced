package dvm

// R34d closure round 2 (contracts/pool): regressions for the R34c independent audit round 3 findings on gt_pool v4.
// D-21: tests only. The auditor's PoCs (r34c_audit_pool_r3_test.go, uncommitted) live on here.
//
//   AP3-01 (low)  ProveS hit the 10M compute limit before the storage limit L2 stated (worst case 4,663 txs, the auditor's
//                 bisection to 10 txs; 4,668 to 1 tx)
//                 FIXED: ProveS deletes each part inside the join loop (one loop, not two)   TestR34PoolV4AP301StagedWorstCase
//   AP3-03 (info) GasBudget did not cover the snapshot path of the hex proofs
//                 FIXED: TestR34PoolV4GasBudget runs it (p4AP3HexSnapshot); sidecar figures from that measurement
//   AP3-02 / AP3-04 (tooling) are closed in playbooks/gt_pool_cycle.py; KATs test_gt_integrate_r34c IG2 / IG3.

import (
	"fmt"
	"strings"
	"testing"
)

// p4AP3Worst builds the worst case for one staged proof of block h with ntx txs: 9 distinct registered members, each
// boosted (10 x S on the 128,000 tier, matured), each with a Lock top-up in a block AFTER h (credit takes the snapshot
// path, credit lines 56-58), every miniblock a distinct keyhash (9 new census keys), the first proof of the epoch (new
// TW, kn, km, Fp keys), the prover a member (prover fee paid). one = true: one credited tag (the RA1-02 limit's shape).
// fee = the storage gas the ProveS call buys (20,000 on mainnet, the cap at dvm/sc.go:248; 0 sets no storage check,
// used only to measure the compute bound alone; the parts above 64 still refuse).
func p4AP3Worst(t *testing.T, ntx int, one bool, part int, fee uint64) (w *gtWorld, gc, gs uint64, nparts int, err error) {
	t.Helper()
	names := []string{}
	for i := 0; i < 9; i++ {
		names = append(names, fmt.Sprintf("m%d", i))
	}
	w, sc := p4World(t, "v4", names...)
	e := r33E1 + 2
	h := e*r33Len + 60
	tags := []string{}
	for _, n := range names {
		w.must(sc, "Register", n, 1000, nil)
		w.must(sc, "Lock", n, 1000000, nil, gtU("T", 128000))
		tags = append(tags, w.poolTag(n))
	}
	w.must(sc, "Fund", "sponsor", 1000000, nil, gtU("e", e))
	if one {
		tags = tags[:1]
	}
	b := p4Synth10(t, h, tags, 300, make([]byte, 32), ntx)
	p4Anchor(t, w, sc, b, h)
	if !one {
		w.at(h + 1)
		for _, n := range names {
			w.must(sc, "Lock", n, 1, nil, gtU("T", 2000)) // top-up after h: snapshot path
		}
	}
	at := h + 2
	later := p4Later(at, 2)
	parts := p4Parts(b.raw, part)
	nparts = len(parts)
	if len(parts) > 64 {
		return w, 0, 0, nparts, fmt.Errorf("%d parts", len(parts))
	}
	for i, x := range parts {
		if _, _, err := w.runAt(sc, later, at, "Stage", "m0", 20000, gtU("h", h), gtU("i", uint64(i)), gtS("hx", x)); err != nil {
			return w, 0, 0, nparts, fmt.Errorf("Stage %d: %v", i, err)
		}
	}
	gc, gs, err = w.runAt(sc, later, at, "ProveS", "m0", fee, gtU("h", h), gtU("ntx", b.ntx), gtU("n", uint64(len(parts))), gtU("par", 0))
	if err == nil && !one {
		if W := w.readU(sc, "W"+plKey(e, tags[1])); W != 200 {
			t.Fatalf("worst case not boosted: W %d", W)
		}
		if w.readU(sc, "Fp"+fmt.Sprint(e)) == 0 {
			t.Fatalf("worst case: the prover fee was not paid")
		}
	}
	return
}

// p4AP3Limit is the largest staged block (txs) whose ProveS passes with the given storage fee, by bisection to 1 tx
func p4AP3Limit(t *testing.T, one bool, part int, fee uint64, lo, hi int) (int, error) {
	var last error
	for hi-lo > 1 {
		mid := (lo + hi) / 2
		if _, _, _, _, err := p4AP3Worst(t, mid, one, part, fee); err == nil {
			lo = mid
		} else {
			hi, last = mid, err
		}
	}
	_, _, _, _, last = p4AP3Worst(t, hi, one, part, fee)
	return lo, last
}

// AP3-01 (low): CONFIRMED on the pre-fix v4 (ProveS joined the parts in one loop and deleted them in a second, each
// 63,600 compute per part together): with the worst-case credit path a 5,000-tx block ran out of the 10,000,000 compute
// ('Insufficient Gas') and the largest provable block was 4,668 txs, below the storage bound L2 stated. FIXED: ProveS
// deletes each part right after its LOAD (ProveS line 145; the second loop is gone). A failing pproc returns 1 and the
// call reverts, so the parts are restored (checked below). R34d audit round 1 AUD-P1: the shape used here is not the
// worst case, and compute (not storage) binds first on the worst shape: the L2 search below is over every shape.
func TestR34PoolV4AP301StagedWorstCase(t *testing.T) {
	type m struct{ gc, gs uint64 }
	got := map[int]m{}
	for _, n := range []int{400, 2000, 4000, 5000, 6000} {
		_, gc, gs, np, err := p4AP3Worst(t, n, false, 6000, 20000)
		if err != nil {
			t.Fatalf("AP3-01 NOT FIXED: worst-case staged block of %d txs (%d parts) refused: %.80s", n, np, fmt.Sprint(err))
		}
		got[n] = m{gc, gs}
		t.Logf("%d txs (%d parts of 6,000 bytes), worst-case credit path: ProveS compute %d (%.1f%%) storage %d (%.1f%%)",
			n, np, gc, 100*float64(gc)/float64(vComputeLimit), gs, 100*float64(gs)/float64(vStorageLimit))
		if gc >= vComputeLimit || gs > vStorageLimit {
			t.Fatalf("gas over the limits")
		}
	}
	// the per-part compute of the join loop (2,000 txs = 11 parts, 4,000 txs = 22 parts)
	per := (got[4000].gc - got[2000].gc) / 11
	t.Logf("ProveS compute per 6,000-byte part: %d (pre-fix about 63,600: the join loop and the delete loop)", per)
	if per > 50000 {
		t.Fatalf("AP3-01 NOT FIXED: %d compute per part", per)
	}
	// a failing ProveS (wrong ntx: pproc returns 1) reverts: every part is still there, and the right ProveS proves
	{
		w, sc := p4World(t, "v4", "alice")
		w.must(sc, "Register", "alice", 1000, nil)
		h := (r33E1+2)*r33Len + 60
		b := p4Synth10(t, h, []string{w.poolTag("alice")}, 7, make([]byte, 32), 3000)
		p4Anchor(t, w, sc, b, h)
		parts := p4Parts(b.raw, 6000)
		for i, x := range parts {
			w.must(sc, "Stage", "alice", 0, nil, gtU("h", h), gtU("i", uint64(i)), gtS("hx", x))
		}
		ta := w.poolTag("alice")
		for _, bad := range []struct {
			ntx, n uint64
			why    string
		}{{b.ntx - 1, uint64(len(parts)), "wrong ntx"}, {b.ntx, uint64(len(parts) - 1), "a part short (hash)"}, {b.ntx, uint64(len(parts) + 1), "a part past the last (LOAD of a missing key)"}} {
			if _, _, err := w.runAt(sc, p4Later(h+1, 3), h+1, "ProveS", "alice", 20000, gtU("h", h), gtU("ntx", bad.ntx), gtU("n", bad.n), gtU("par", 0)); err == nil {
				t.Fatalf("ProveS accepted %s", bad.why)
			}
			for i := range parts {
				if !w.vExists(sc, fmt.Sprintf("x%d_%s_%d", h, ta, i)) {
					t.Fatalf("INVARIANT FAILS: a refused ProveS (%s) deleted part %d (the in-loop DELETE was not reverted)", bad.why, i)
				}
			}
		}
		if _, _, err := w.runAt(sc, p4Later(h+1, 4), h+1, "ProveS", "alice", 20000, gtU("h", h), gtU("ntx", b.ntx), gtU("n", uint64(len(parts))), gtU("par", 0)); err != nil {
			t.Fatalf("ProveS after the refusals: %v", err)
		}
		for i := range parts {
			if w.vExists(sc, fmt.Sprintf("x%d_%s_%d", h, ta, i)) {
				t.Fatalf("part %d not deleted by the proof", i)
			}
		}
		t.Logf("a refused ProveS (wrong ntx, a part short, a part past the last) keeps all %d parts; the proof deletes them", len(parts))
	}
	// the stated limit L2, 6,000-byte parts. R34d audit round 1 AUD-P1: the shape above (128,000 tier, distinct
	// keyhashes) is NOT the worst case; the bound is the minimum over every credit shape (p4StagedMin: tier x keyhash
	// x Fr x prior proof x tag pattern), it is compute-bound ('Insufficient Gas'), and the playbook constant must equal
	// it: this test fails when any shape bisects below STAGE_PROVABLE_TX
	lw, errw := p4AP3Limit(t, false, 6000, 20000, 4000, 9000)
	lmin, ws, errmin, _ := p4StagedMin(t)
	t.Logf("L2 (6,000-byte parts): the 128,000-tier / distinct-keyhash shape %d txs (one more: %.40s); the minimum over every shape %d txs (%v; one more: %.40s)",
		lw, fmt.Sprint(errw), lmin, ws, fmt.Sprint(errmin))
	if !strings.Contains(fmt.Sprint(errmin), "Insufficient Gas") || strings.Contains(fmt.Sprint(errmin), "Storage") {
		t.Fatalf("AUD-P1: the minimum staged limit (%d txs) is not compute-bound as L2 states: %v", lmin, errmin)
	}
	if lmin > lw {
		t.Fatalf("the shape search missed the 128,000-tier shape (%d > %d)", lmin, lw)
	}
	// AP3-02 tooling: gt_pool_cycle refuses to stage above STAGE_PROVABLE_TX with STAGE_PART-byte parts; both must be
	// this measurement (a larger constant pays for Stage calls whose ProveS reverts, a smaller one leaves blocks unproven)
	if c, p := p4PlaybookConst(t, "STAGE_PROVABLE_TX"), p4PlaybookConst(t, "STAGE_PART"); c != lmin || p != 6000 {
		t.Fatalf("AUD-P1 NOT FIXED: gt_pool_cycle STAGE_PROVABLE_TX %d / STAGE_PART %d, the minimum over every shape %d txs with 6000-byte parts", c, p, lmin)
	}
}

// p4AP3HexSnapshot (AP3-03): the hex ProveBlock / ProveParent worst case on the snapshot path (every member tops its
// lock up in the block after h, so credit reads ps_/pul_/psince_), which TestR34PoolV4GasBudget's first world (no
// lock change after the block) did not cover. R34d audit round 1 AUD-P6: the maximum over every credit shape
// (p4HexMax: tier x keyhash x Fr x prior proof x tag pattern), not one shape. Returns ProveBlock and ProveParent gas.
func p4AP3HexSnapshot(t *testing.T) (gc, gs, gc2, gs2 uint64) {
	t.Helper()
	gc, gs, gc2, gs2, _, _ = p4HexMax(t)
	return
}

// p4Commas formats n with thousands separators, as the sidecars write gas figures
func p4Commas(n uint64) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}
