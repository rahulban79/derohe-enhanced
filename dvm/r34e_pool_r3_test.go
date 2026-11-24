package dvm

// R34e closure round 3 (contracts/pool): the R3-P1 regression vectors. The contract is unchanged (0 findings); the
// finding is in the tooling: harness/gametheory/pool_audit.py weighed a proven block from storage (or from a partial
// lock history with exec_h {}) instead of from the member state AT THE PROOF. These tests replay the auditor's two
// PoC shapes (outsider double top-up; own Unlock + re-Lock) and a third shape (a Lock of the credited tag in the
// proof's own block, ahead of the proof) on gt_pool_v4.bas, and write each as a pool_audit --state-file input with
// the state at the proof (at_proof {h: {H, before, after}}): harness/kat/data/r34e_pool_atproof.json. The KAT
// harness/kat/test_gt_pool_r34e.py runs pool_audit.py on them: each must PASS, and planted defects must FAIL.
//
//	TestR34ePoolR3AtProofVectors  the four shapes (the third also with the proof ahead of the same-block Lock); W as the contract stored it; the committed vectors file equals
//	                              the one this test builds (R34E_ATPROOF_OUT=<path> writes it instead)

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
)

const r34eVectors = "../harness/kat/data/r34e_pool_atproof.json"

// r34eSanitize is p4Vars in the committed-record form: the member tag pseudonymized, owner / tag_ values replaced,
// block ids (b<h>, tip<h>) dropped
func r34eSanitize(t *testing.T, w *gtWorld, sc crypto.Hash, ps map[string]string) map[string]interface{} {
	t.Helper()
	out := map[string]interface{}{}
	for k, v := range p4Vars(t, w, sc) {
		switch {
		case k == "owner" || len(k) > 4 && k[:4] == "tag_":
			v = hex.EncodeToString([]byte("sim"))
		case k[0] == 'b' && len(k) > 1 && k[1] >= '0' && k[1] <= '9', len(k) > 3 && k[:3] == "tip", k == "C":
			continue // block ids, and the contract source (pool_audit reads neither)
		case k[0] == 'u' && len(k) > 1 && k[1] >= '0' && k[1] <= '9':
			raw, _ := hex.DecodeString(v.(string))
			v = hex.EncodeToString(p4PseudoBytes(raw, ps))
		}
		out[p4PseudoStr(k, ps)] = v
	}
	return out
}

// r34eTagVars: only the six per-tag keys credit() reads (the at-proof record)
func r34eTagVars(all map[string]interface{}, tag string) map[string]interface{} {
	out := map[string]interface{}{}
	for _, k := range []string{"s_", "since_", "ul_", "ps_", "pul_", "psince_"} {
		if v, ok := all[k+tag]; ok {
			out[k+tag] = v
		}
	}
	return out
}

type r34eCase struct {
	name, who string
	// steps after the member's first Lock at h0: pre runs at heights before the proof (relative to h), same runs in
	// the proof's own block before the proof, post runs after the proof
	h, H     uint64
	same     func(w *gtWorld, sc crypto.Hash)
	sameNext func(w *gtWorld, sc crypto.Hash) // in the proof's own block, after the proof
	pre      func(w *gtWorld, sc crypto.Hash, h uint64)
	post     func(w *gtWorld, sc crypto.Hash, h, ul uint64)
	wantW    uint64
	wantNote string
}

func r34eRun(t *testing.T, c r34eCase) (map[string]interface{}, map[string]uint64) {
	w, sc := p4World(t, "v4")
	h0 := r33E1*r33Len + 10
	w.at(h0)
	w.must(sc, "Register", c.who, 1000, nil)
	w.must(sc, "Lock", c.who, 100000, nil, gtU("T", 2000))
	tag := w.poolTag(c.who)
	ps := map[string]string{tag: "a5a5a5a5a5a5a5e1"}
	ul := w.readU(sc, "ul_"+tag)
	h := c.h
	if h == 0 {
		h = ul - 5 // mature, 5 blocks left: tier factor 25 -> weight 125
	}
	H := h + 1
	if c.H != 0 {
		H = h + c.H
	}
	b := p4Synth10(t, h, ap1Tags(tag), 0, make([]byte, 32), 1)
	w.at(h)
	p4Anchor(t, w, sc, b, h)
	if c.pre != nil {
		c.pre(w, sc, h)
	}
	w.at(H - 1)
	before := r34eTagVars(r34eSanitize(t, w, sc, ps), ps[tag]) // the state after block H - 1
	w.at(H)
	if c.same != nil {
		c.same(w, sc)
	}
	if _, _, err := w.runAt(sc, p4Later(H, 1), H, "ProveBlock", "prover", 20000, gtU("h", h), gtS("hx", b.hx), gtU("ntx", b.ntx)); err != nil {
		t.Fatalf("%s: prove: %v", c.name, err)
	}
	e := h / r33Len
	W := w.readU(sc, fmt.Sprintf("W%d_%s", e, tag))
	if c.sameNext != nil {
		c.sameNext(w, sc)
	}
	after := r34eTagVars(r34eSanitize(t, w, sc, ps), ps[tag]) // the state after block H
	if c.post != nil {
		c.post(w, sc, h, ul)
	}
	st := r34eSanitize(t, w, sc, ps)
	got := map[string]uint64{"h": h, "H": H, "W": W, "since": w.readU(sc, "since_"+tag), "psince": w.readU(sc, "psince_"+tag)}
	if W != c.wantW {
		t.Fatalf("%s: contract W %d, want %d (%s)", c.name, W, c.wantW, c.wantNote)
	}
	raw := p4PseudoBytes(append([]byte{}, b.raw...), ps)
	rec := map[string]interface{}{"name": c.name, "note": c.wantNote, "epoch": e, "storage": st, "balance": w.held(sc, crypto.ZEROHASH),
		"blocks":   map[string]interface{}{fmt.Sprint(h): map[string]interface{}{"blob": hex.EncodeToString(raw), "txcount": b.ntx}},
		"at_proof": map[string]interface{}{fmt.Sprint(h): map[string]interface{}{"H": H, "before": before, "after": after}},
		"contract": got}
	return rec, got
}

func TestR34ePoolR3AtProofVectors(t *testing.T) {
	cases := []r34eCase{
		{name: "outsider_double_topup", who: "eve", wantW: 9 * 125,
			wantNote: "R3-T2: an outside member's block proven at h + 1 while boosted; two 1-atomic Lock top-ups at h + 2 and h + 3 leave since_ >= h and psince_ >= h: storage alone weighs 9 x 100",
			post: func(w *gtWorld, sc crypto.Hash, h, ul uint64) {
				w.at(h + 2)
				w.must(sc, "Lock", "eve", 1, nil, gtU("T", 2000))
				w.at(h + 3)
				w.must(sc, "Lock", "eve", 1, nil, gtU("T", 2000))
			}},
		{name: "own_unlock_relock", who: "alice", wantW: 9 * 125,
			wantNote: "R3-T1: our own block proven at h + 1 while boosted; Unlock at ul and a re-Lock 90 blocks later leave since_ >= h, ps_ 0, psince_ >= h: storage alone weighs 9 x 100",
			post: func(w *gtWorld, sc crypto.Hash, h, ul uint64) {
				w.at(ul)
				w.must(sc, "Unlock", "alice", 0, nil)
				w.at(ul + 90)
				w.must(sc, "Lock", "alice", 100000, nil, gtU("T", 2000))
			}},
		{name: "same_block_lock_before_proof", who: "eve", h: r33E1*r33Len + 10 + 500, H: 2, wantW: 9 * 100,
			wantNote: "R34e: a top-up at h + 1 (since_ >= h), then in the proof's own block h + 2 a second top-up ahead of the proof: the proof reads the snapshot taken at h + 2 (psince_ = h + 1 >= h, not matured) and weighs 9 x 100; the state after block h + 1 alone would weigh 9 x 125",
			pre: func(w *gtWorld, sc crypto.Hash, h uint64) {
				w.at(h + 1)
				w.must(sc, "Lock", "eve", 1, nil, gtU("T", 2000))
			},
			same: func(w *gtWorld, sc crypto.Hash) {
				w.must(sc, "Lock", "eve", 1, nil, gtU("T", 2000))
			}},
		{name: "same_block_lock_after_proof", who: "eve", h: r33E1*r33Len + 10 + 500, H: 2, wantW: 9 * 125,
			wantNote: "R34e: the same top-up at h + 1, but in block h + 2 the proof runs AHEAD of the second top-up: it reads the state after block h + 1 (since_ = h + 1 >= h, snapshot psince_ < h, matured) and weighs 9 x 125; the state after block h + 2 alone would weigh 9 x 100",
			pre: func(w *gtWorld, sc crypto.Hash, h uint64) {
				w.at(h + 1)
				w.must(sc, "Lock", "eve", 1, nil, gtU("T", 2000))
			},
			sameNext: func(w *gtWorld, sc crypto.Hash) {
				w.must(sc, "Lock", "eve", 1, nil, gtU("T", 2000))
			}},
	}
	recs := []interface{}{}
	for _, c := range cases {
		rec, got := r34eRun(t, c)
		h := got["h"]
		switch c.name {
		case "outsider_double_topup", "own_unlock_relock": // storage alone is L8-ambiguous (the R3-P1 shape)
			if got["since"] < h || got["psince"] < h {
				t.Fatalf("%s: storage is not ambiguous: since %d psince %d h %d", c.name, got["since"], got["psince"], h)
			}
		}
		t.Logf("%s: h %d proven at H %d: contract W %d; storage since_ %d psince_ %d", c.name, h, got["H"], got["W"], got["since"], got["psince"])
		recs = append(recs, rec)
	}
	out, _ := json.MarshalIndent(map[string]interface{}{"kind": "r34e_pool_atproof_vectors",
		"source": "gametheory/contracts/r34/gt_pool_v4.bas via dvm/r34e_pool_r3_test.go (DVM simulator)",
		"note":   "pool_audit.py --state-file inputs: one member tag pseudonymized (a5a5a5a5a5a5a5e1), addresses and block ids dropped",
		"cases":  recs}, "", " ")
	out = append(out, '\n')
	for _, c := range cases { // privacy: no full 16-hex member tag in the committed vectors
		w := gtNew(t, c.who)
		if strings.Contains(string(out), w.poolTag(c.who)) {
			t.Fatalf("the vectors hold a full 16-hex tag")
		}
	}
	if p := os.Getenv("R34E_ATPROOF_OUT"); p != "" {
		if err := os.WriteFile(p, out, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	have, err := os.ReadFile(r34eVectors)
	if err != nil {
		t.Fatalf("%s: %v (R34E_ATPROOF_OUT=%s writes it)", r34eVectors, err, r34eVectors)
	}
	if !bytes.Equal(have, out) {
		t.Fatalf("%s differs from the vectors the contract produces now (regenerate with R34E_ATPROOF_OUT)", r34eVectors)
	}
}
