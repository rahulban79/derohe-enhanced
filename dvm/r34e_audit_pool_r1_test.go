package dvm

// R34e closure round 3 fix 1 (contracts/pool): the regressions for the independent audit round 1 findings on the
// pool tooling (harness/gametheory/pool_audit.py, pool_v4.py, playbooks/gt_pool_cycle.py). The contract
// gt_pool_v4.bas is unchanged. Each test builds a real gt_pool_v4.bas state in the DVM simulator, runs pool_audit.py
// (or pool_v4.py) on it and asserts the verdict the fix gives; the auditor's PoCs asserted the pre-fix FAIL.
//
//	TestR34eAuditPoolA1HistoryEmptyScopeTag  A1 + A2: a scoped history with a tag of ours that has no event, and
//	                                         --tags with a subset of the credited tags: both PASS a correct epoch
//	TestR34eAuditPoolA3AtProofMissingTag     A3: an at_proof record without a credited tag's keys falls back to storage
//	TestR34eAuditPoolA4L8PendingUnanchored   A4: l8_pending lists an unanchored block of the member (mined heights)
//	TestR34eAuditPoolR1Vectors               the committed vectors (harness/kat/data/r34e_pool_audit_r1.json) equal
//	                                         the ones these shapes produce now (R34E_AUDIT_R1_OUT=<path> writes them)

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
)

const r34eAuditR1Vectors = "../harness/kat/data/r34e_pool_audit_r1.json"

func r34eA1Audit(t *testing.T, rec map[string]interface{}, extra ...string) (int, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "state.json")
	b, _ := json.Marshal(rec)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("python3", append([]string{"-I", "../harness/gametheory/pool_audit.py", "--state-file", p}, extra...)...)
	out, _ := cmd.CombinedOutput()
	return cmd.ProcessState.ExitCode(), string(out)
}

func r34eA1Block(t *testing.T, h uint64, tags []string) *plBlock {
	return p4Synth10(t, h, tags, 0, make([]byte, 32), 1)
}

func r34eCopy(m map[string]interface{}) map[string]interface{} {
	b, _ := json.Marshal(m)
	out := map[string]interface{}{}
	_ = json.Unmarshal(b, &out)
	return out
}

func r34eAdd(st map[string]interface{}, k string, d uint64) {
	var x uint64
	fmt.Sscan(fmt.Sprint(st[k]), &x)
	st[k] = x + d
}

// A1 shape: bob (ours) locked by an earlier process, matured; block h = ul - 5 credits bob 5x and alice 4x; bob is
// Unlocked at ul (gt_pool_close); alice Locks at ul + 1 (this process); ProveBlock(h) runs at ul + 2.
func r34eA1World(t *testing.T) (map[string]interface{}, map[string]interface{}) {
	w, sc := p4World(t, "v4")
	h0 := r33E1*r33Len + 10
	w.at(h0)
	w.must(sc, "Register", "alice", 1000, nil)
	w.must(sc, "Register", "bob", 1000, nil)
	w.must(sc, "Lock", "bob", 100000, nil, gtU("T", 2000))
	ta, tb := w.poolTag("alice"), w.poolTag("bob")
	ps := map[string]string{ta: "a5a5a5a5a5a5a5a1", tb: "a5a5a5a5a5a5a5b1"}
	ul := w.readU(sc, "ul_"+tb)
	h := ul - 5
	b := r34eA1Block(t, h, []string{tb, tb, tb, tb, tb, ta, ta, ta, ta})
	w.at(h)
	p4Anchor(t, w, sc, b, h)
	w.at(ul)
	w.must(sc, "Unlock", "bob", 0, nil)
	w.at(ul + 1)
	w.must(sc, "Lock", "alice", 100000, nil, gtU("T", 2000))
	H := ul + 2
	w.at(H)
	if _, _, err := w.runAt(sc, p4Later(H, 1), H, "ProveBlock", "prover", 20000, gtU("h", h), gtS("hx", b.hx), gtU("ntx", b.ntx)); err != nil {
		t.Fatalf("prove: %v", err)
	}
	e := h / r33Len
	Wb, Wa := w.readU(sc, fmt.Sprintf("W%d_%s", e, tb)), w.readU(sc, fmt.Sprintf("W%d_%s", e, ta))
	t.Logf("contract: W bob %d (5 x 125), W alice %d (4 x 100); bob since_ %d psince_ %d (h %d)", Wb, Wa, w.readU(sc, "since_"+tb), w.readU(sc, "psince_"+tb), h)
	if Wb != 5*125 || Wa != 4*100 {
		t.Fatalf("unexpected contract weights")
	}
	st := r34eSanitize(t, w, sc, ps)
	raw := p4PseudoBytes(append([]byte{}, b.raw...), ps)
	rec := map[string]interface{}{"storage": st, "balance": w.held(sc, crypto.ZEROHASH), "epoch": e,
		"blocks": map[string]interface{}{fmt.Sprint(h): map[string]interface{}{"blob": fmt.Sprintf("%x", raw), "txcount": b.ntx}}}
	meta := map[string]interface{}{"h": h, "H": H, "ul": ul, "lock_h": ul + 1, "alice": ps[ta], "bob": ps[tb], "W_bob": Wb, "W_alice": Wa}
	return rec, meta
}

func TestR34eAuditPoolA1HistoryEmptyScopeTag(t *testing.T) {
	rec, m := r34eA1World(t)
	alice, bob := m["alice"].(string), m["bob"].(string)
	h, H, lockH := m["h"].(uint64), m["H"].(uint64), m["lock_h"].(uint64)
	ev := []interface{}{map[string]interface{}{"member": alice, "h": lockH, "kind": "lock", "value": 100000, "T": 2000}}
	run := func(what string, r map[string]interface{}, want int, extra ...string) string {
		code, out := r34eA1Audit(t, r, extra...)
		t.Logf("%s: exit %d: %s", what, code, strings.TrimSpace(out))
		if code != want {
			t.Fatalf("%s: exit %d, want %d", what, code, want)
		}
		return out
	}
	run("storage only", rec, 0)
	old := r34eCopy(rec) // the pre-fix lock_history form: scope = every tag of ours, events of this process only
	old["history"] = map[string]interface{}{"events": ev, "exec_h": map[string]interface{}{fmt.Sprint(h): H}, "scope": []string{alice, bob}}
	out := run("history, scope [alice, bob] (bob without events)", old, 0)
	if !strings.Contains(out, "'storage': 9") {
		t.Fatalf("A1: every credit of the shape is storage-exact and must be weighed from storage")
	}
	nw := r34eCopy(rec) // the fixed lock_history form: scope = the tags with events
	nw["history"] = map[string]interface{}{"events": ev, "exec_h": map[string]interface{}{fmt.Sprint(h): H}, "scope": []string{alice}}
	run("history, scope [alice]", nw, 0)
	bad := r34eCopy(nw) // a contract W of bob 25 above the chain still FAILs
	st := bad["storage"].(map[string]interface{})
	e := fmt.Sprint(rec["epoch"])
	r34eAdd(st, "W"+e+"_"+bob, 25)
	r34eAdd(st, "TW"+e, 25)
	if o := run("tampered W bob + 25", bad, 3); !strings.Contains(o, bob+": contract w 5 W 650 vs chain 5 625") {
		t.Fatalf("A1: the tamper is not named")
	}
	// A2: --tags with a subset of the credited tags: TW is still over every tag (PASS); bob's own W off still FAILs
	if o := run("--tags bob", rec, 0, "--tags", bob); !strings.Contains(o, "tags checked ['"+bob[:12]+"']") {
		t.Fatalf("A2: the output does not name the checked tags")
	}
	b2 := r34eCopy(rec)
	r34eAdd(b2["storage"].(map[string]interface{}), "W"+e+"_"+bob, 25)
	run("--tags bob, W bob + 25", b2, 3, "--tags", bob)
}

// A3 shape: outsiders eve and bob both boosted; block h credits eve 5x and bob 4x; the proof runs at h + 1; eve
// tops up at h + 2 and h + 3 (storage-ambiguous), bob stays exact.
func r34eA3World(t *testing.T) (map[string]interface{}, map[string]interface{}) {
	w, sc := p4World(t, "v4")
	h0 := r33E1*r33Len + 10
	w.at(h0)
	w.must(sc, "Register", "eve", 1000, nil)
	w.must(sc, "Register", "bob", 1000, nil)
	w.must(sc, "Lock", "eve", 100000, nil, gtU("T", 2000))
	w.must(sc, "Lock", "bob", 100000, nil, gtU("T", 2000))
	te, tb := w.poolTag("eve"), w.poolTag("bob")
	ps := map[string]string{te: "a5a5a5a5a5a5a5e1", tb: "a5a5a5a5a5a5a5b1"}
	ul := w.readU(sc, "ul_"+te)
	h := ul - 5
	b := r34eA1Block(t, h, []string{te, te, te, te, te, tb, tb, tb, tb})
	w.at(h)
	p4Anchor(t, w, sc, b, h)
	H := h + 1
	w.at(H - 1)
	all0 := r34eSanitize(t, w, sc, ps)
	w.at(H)
	if _, _, err := w.runAt(sc, p4Later(H, 1), H, "ProveBlock", "prover", 20000, gtU("h", h), gtS("hx", b.hx), gtU("ntx", b.ntx)); err != nil {
		t.Fatalf("prove: %v", err)
	}
	all1 := r34eSanitize(t, w, sc, ps)
	w.at(h + 2)
	w.must(sc, "Lock", "eve", 1, nil, gtU("T", 2000))
	w.at(h + 3)
	w.must(sc, "Lock", "eve", 1, nil, gtU("T", 2000))
	e := h / r33Len
	t.Logf("contract: W eve %d, W bob %d", w.readU(sc, fmt.Sprintf("W%d_%s", e, te)), w.readU(sc, fmt.Sprintf("W%d_%s", e, tb)))
	st := r34eSanitize(t, w, sc, ps)
	raw := p4PseudoBytes(append([]byte{}, b.raw...), ps)
	only := map[string]interface{}{"H": H, "before": r34eTagVars(all0, ps[te]), "after": r34eTagVars(all1, ps[te])}
	both := map[string]interface{}{"H": H, "before": map[string]interface{}{}, "after": map[string]interface{}{}}
	for _, tg := range []string{ps[te], ps[tb]} {
		for k, v := range r34eTagVars(all0, tg) {
			both["before"].(map[string]interface{})[k] = v
		}
		for k, v := range r34eTagVars(all1, tg) {
			both["after"].(map[string]interface{})[k] = v
		}
	}
	mk := func(ap map[string]interface{}) map[string]interface{} {
		return map[string]interface{}{"storage": st, "balance": w.held(sc, crypto.ZEROHASH), "epoch": e,
			"blocks":   map[string]interface{}{fmt.Sprint(h): map[string]interface{}{"blob": fmt.Sprintf("%x", raw), "txcount": b.ntx}},
			"at_proof": map[string]interface{}{fmt.Sprint(h): ap}}
	}
	return map[string]interface{}{"both": mk(both), "only": mk(only)}, map[string]interface{}{"eve": ps[te], "bob": ps[tb], "h": h, "H": H}
}

func TestR34eAuditPoolA3AtProofMissingTag(t *testing.T) {
	v, m := r34eA3World(t)
	bob := m["bob"].(string)
	cb, ob := r34eA1Audit(t, v["both"].(map[string]interface{}))
	co, oo := r34eA1Audit(t, v["only"].(map[string]interface{}))
	t.Logf("at_proof with both tags: exit %d: %s", cb, strings.TrimSpace(ob))
	t.Logf("at_proof with eve's keys only: exit %d: %s", co, strings.TrimSpace(oo))
	if cb != 0 || co != 0 {
		t.Fatalf("A3: both records must PASS (bob is storage-exact when the record does not hold him)")
	}
	if !strings.Contains(oo, "'at_proof': 5") || !strings.Contains(oo, "'storage': 4") {
		t.Fatalf("A3: eve must be weighed at her proof and bob from storage")
	}
	bad := r34eCopy(v["only"].(map[string]interface{}))
	st := bad["storage"].(map[string]interface{})
	e := fmt.Sprint(bad["epoch"])
	r34eAdd(st, "W"+e+"_"+bob, 100)
	r34eAdd(st, "TW"+e, 100)
	cx, ox := r34eA1Audit(t, bad)
	t.Logf("only-eve record, W bob + 100: exit %d: %s", cx, strings.TrimSpace(ox))
	if cx != 3 || !strings.Contains(ox, bob+": contract w 4 W 600 vs chain 4 500") {
		t.Fatalf("A3: a wrong W of the fallback tag must FAIL")
	}
}

// A4 shape: bob matured; his block at h = ul - 2 is not anchored; bob is Unlocked at ul. A re-Lock at ul + 1, an
// Anchor at ul + 2 and a ProveParent walk down to h weigh bob 9 x 100; without the re-Lock 9 x 125.
func r34eA4Run(t *testing.T, relock bool) (uint64, map[string]interface{}) {
	w, sc := p4World(t, "v4")
	h0 := r33E1*r33Len + 10
	w.at(h0)
	w.must(sc, "Register", "bob", 1000, nil)
	w.must(sc, "Lock", "bob", 100000, nil, gtU("T", 2000))
	tb := w.poolTag("bob")
	ps := map[string]string{tb: "a5a5a5a5a5a5a5b1"}
	ul := w.readU(sc, "ul_"+tb)
	h := ul - 2
	chain := []*plBlock{r34eA1Block(t, h, ap1Tags(tb))}
	for hh := h + 1; hh <= ul+2; hh++ {
		chain = append(chain, p4Synth10(t, hh, nil, int(hh-h)*20, chain[len(chain)-1].id[:], 1))
	}
	w.at(ul)
	w.must(sc, "Unlock", "bob", 0, nil)
	meta := map[string]interface{}{"storage": r34eSanitize(t, w, sc, ps), "tag": ps[tb], "h": h, "ul": ul, "lock_h": ul + 1}
	if relock {
		w.at(ul + 1)
		w.must(sc, "Lock", "bob", 100000, nil, gtU("T", 2000))
	}
	A := ul + 2
	w.at(A)
	top := chain[len(chain)-1]
	p4Anchor(t, w, sc, top, A)
	H := A + 1
	w.at(H)
	if _, _, err := w.runAt(sc, p4Later(H, 1), H, "ProveBlock", "prover", 20000, gtU("h", A), gtS("hx", top.hx), gtU("ntx", top.ntx)); err != nil {
		t.Fatalf("prove %d: %v", A, err)
	}
	for i := len(chain) - 2; i >= 0; i-- {
		hh := h + uint64(i)
		if _, _, err := w.runAt(sc, p4Later(H, byte(2+len(chain)-i)), H, "ProveParent", "prover", 20000, gtU("h", hh), gtS("hx", chain[i].hx), gtU("ntx", chain[i].ntx)); err != nil {
			t.Fatalf("prove parent %d: %v", hh, err)
		}
	}
	return w.readU(sc, fmt.Sprintf("W%d_%s", h/r33Len, tb)), meta
}

func r34eL8(t *testing.T, sv map[string]interface{}, tag string, height uint64, mined string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "sv.json")
	b, _ := json.Marshal(sv)
	_ = os.WriteFile(p, b, 0o600)
	out, err := exec.Command("python3", "-I", "-c", "import json,sys; sys.path.insert(0,'../harness/gametheory'); import pool_v4 as P; "+
		"sv=json.load(open(sys.argv[1])); m=json.loads(sys.argv[4]); "+
		"print(json.dumps({'window': P.l8_window(sv, sys.argv[2], int(sys.argv[3])), 'pending': P.l8_pending(sv, sys.argv[2], int(sys.argv[3]), m), "+
		"'anchored_only': P.l8_pending(sv, sys.argv[2], int(sys.argv[3]))}))", p, tag, fmt.Sprint(height), mined).CombinedOutput()
	if err != nil {
		t.Fatalf("pool_v4: %v %s", err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestR34eAuditPoolA4L8PendingUnanchored(t *testing.T) {
	wNo, m := r34eA4Run(t, false)
	wRe, _ := r34eA4Run(t, true)
	h, ul := m["h"].(uint64), m["ul"].(uint64)
	t.Logf("bob W at h: proof after the Unlock only %d; proof after a re-Lock %d (the loss the guard prevents)", wNo, wRe)
	if wNo != 9*125 || wRe != 9*100 {
		t.Fatalf("shape not reproduced")
	}
	got := r34eL8(t, m["storage"].(map[string]interface{}), m["tag"].(string), ul+1, fmt.Sprintf("[%d]", h))
	t.Logf("before the re-Lock at %d: %s", ul+1, got)
	var r struct {
		Window       []uint64 `json:"window"`
		Pending      []uint64 `json:"pending"`
		AnchoredOnly []uint64 `json:"anchored_only"`
	}
	if err := json.Unmarshal([]byte(got), &r); err != nil {
		t.Fatal(err)
	}
	if len(r.Window) != 2 || r.Window[0] > h || r.Window[1] < h {
		t.Fatalf("A4: l8_window %v does not cover the unanchored block %d", r.Window, h)
	}
	if len(r.Pending) != 1 || r.Pending[0] != h {
		t.Fatalf("A4: l8_pending with the member's mined heights must list %d, got %v", h, r.Pending)
	}
	if len(r.AnchoredOnly) != 0 {
		t.Fatalf("A4: the anchored-only list should be empty here (the pre-fix guard), got %v", r.AnchoredOnly)
	}
}

func TestR34eAuditPoolR1Vectors(t *testing.T) {
	a1, m1 := r34eA1World(t)
	a3, m3 := r34eA3World(t)
	_, m4 := r34eA4Run(t, false)
	out, _ := json.MarshalIndent(map[string]interface{}{"kind": "r34e_pool_audit_r1_vectors",
		"source": "gametheory/contracts/r34/gt_pool_v4.bas via dvm/r34e_audit_pool_r1_test.go (DVM simulator)",
		"note":   "pool_audit.py --state-file inputs for R34e-A1/A2/A3 and the A4 storage after the Unlock; tags pseudonymized, addresses and block ids dropped",
		"a1":     map[string]interface{}{"rec": a1, "meta": m1},
		"a3":     map[string]interface{}{"rec": a3, "meta": m3},
		"a4":     m4}, "", " ")
	out = append(out, '\n')
	w := gtNew(t, "alice", "bob", "eve")
	for _, n := range []string{"alice", "bob", "eve"} {
		if strings.Contains(string(out), w.poolTag(n)) {
			t.Fatalf("the vectors hold a full 16-hex tag")
		}
	}
	if p := os.Getenv("R34E_AUDIT_R1_OUT"); p != "" {
		if err := os.WriteFile(p, out, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	have, err := os.ReadFile(r34eAuditR1Vectors)
	if err != nil {
		t.Fatalf("%s: %v (R34E_AUDIT_R1_OUT=%s writes it)", r34eAuditR1Vectors, err, r34eAuditR1Vectors)
	}
	if !bytes.Equal(have, out) {
		t.Fatalf("%s differs from the vectors the contract produces now (regenerate with R34E_AUDIT_R1_OUT)", r34eAuditR1Vectors)
	}
}
