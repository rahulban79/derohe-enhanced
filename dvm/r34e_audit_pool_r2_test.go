package dvm

// R34e closure round 3 fix 2 (contracts/pool): the regressions for the independent audit round 2 findings on the
// pool tooling. The contract gt_pool_v4.bas is unchanged. The auditor's PoC (R2-F1, two blocks of one height) is turned
// into a regression: it builds the real gt_pool_v4.bas state in the DVM simulator, runs the fixed pool_audit.py /
// gt_pool_cycle.py helpers on it over a fake read-only node holding a given topo order, and asserts what the fix gives.
//
//	TestR34eAuditR2F1TwoIdsAtOneHeight  R2-F1: X (alice x9, b<h>) and Y (bob x9, the tip of Z at h + 1, proven by
//	                                    ProveParent) share height h. pool_audit PASSes the epoch with X first AND with Y
//	                                    first (proven_block keeps the block the stored traces agree with); the id
//	                                    prove_call sends for ProveParent(h) is tip<h + 1> = Y and the contract accepts
//	                                    Y's bytes; walk_ids derives Y from Z's bytes before any proof of h
//	TestR34eAuditPoolR2Vectors          the committed vectors (harness/kat/data/r34e_pool_audit_r2.json) equal the ones
//	                                    this shape produces now (R34E_AUDIT_R2_OUT=<path> writes them); tags are
//	                                    pseudonymized and block ids dropped (the KAT recomputes them from the blobs)

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
)

const r34eAuditR2Vectors = "../harness/kat/data/r34e_pool_audit_r2.json"

// the driver: a fake read-only node over a topo-ordered chain, the fixed pool_audit / gt_pool_cycle helpers on it
const r34eR2Driver = `import importlib.util, json, sys
repo, inp = sys.argv[1], json.load(open(sys.argv[2]))
sys.path.insert(0, repo + '/playbooks')
sp = importlib.util.spec_from_file_location('pa', repo + '/harness/gametheory/pool_audit.py')
PA = importlib.util.module_from_spec(sp); sp.loader.exec_module(PA)
chain = inp['chain']
by_topo = {c['topo']: c for c in chain}
by_hash = {c['hash']: c for c in chain}
hi = max(by_topo)
def hdr(c):
    return {'height': c['height'], 'hash': c['hash'], 'topoheight': c['topo'], 'txcount': c['txcount']}
def call(m, p):
    if m == 'DERO.GetInfo':
        return {'topoheight': hi}
    if m == 'DERO.GetBlockHeaderByTopoHeight':
        return {'block_header': hdr(by_topo[int(p['topoheight'])])}
    if m == 'DERO.GetBlock':
        c = by_hash[p['hash']] if 'hash' in p else by_topo[int(p['height'])]
        return {'block_header': hdr(c), 'blob': c['blob']}
    raise KeyError(m)
v, h = inp['storage'], int(inp['h'])
res = PA.audit_state(v, int(inp['balance']), int(inp['epoch']), None, lambda x: PA.proven_block(call, v, x, hi))
pick = lambda e: PA.block_at_height(call, h, PA.entry_ids(v, h, e), hi)['block_header']['hash']
z = PA.block_at_height(call, h + 1, PA.entry_ids(v, h + 1, 'ProveBlock'), hi)
print(json.dumps({'verdict': res['verdict'], 'problems': res['problems'][:4], 'unverified': res['unverified'][:2],
                  'credits': {k[:8]: x for k, x in res['credits'].items()}, 'block_ids_checked': res['block_ids_checked'],
                  'parent_pick': pick('ProveParent'), 'block_pick': pick('ProveBlock'),
                  'z_tip': PA.blob_tip(z['blob'], z['block_header']['txcount'], int(v.get('mcount', 10)))}))
`

type r34eR2Out struct {
	Verdict    string         `json:"verdict"`
	Problems   []string       `json:"problems"`
	Unverified []string       `json:"unverified"`
	Credits    map[string]int `json:"credits"`
	IDs        int            `json:"block_ids_checked"`
	ParentPick string         `json:"parent_pick"`
	BlockPick  string         `json:"block_pick"`
	ZTip       string         `json:"z_tip"`
}

func r34eR2Run(t *testing.T, in map[string]interface{}) (r34eR2Out, string) {
	t.Helper()
	d := t.TempDir()
	drv, p := filepath.Join(d, "drv.py"), filepath.Join(d, "in.json")
	b, _ := json.Marshal(in)
	if os.WriteFile(drv, []byte(r34eR2Driver), 0o600) != nil || os.WriteFile(p, b, 0o600) != nil {
		t.Fatal("temp files")
	}
	repo, _ := filepath.Abs("..")
	out, err := exec.Command("python3", "-I", drv, repo, p).CombinedOutput()
	if err != nil {
		t.Fatalf("driver: %v %s", err, out)
	}
	var r r34eR2Out
	if err := json.Unmarshal(out, &r); err != nil {
		t.Fatalf("driver output: %v %s", err, out)
	}
	return r, strings.TrimSpace(string(out))
}

type r34eR2World struct {
	w       *gtWorld
	sc      crypto.Hash
	h       uint64
	e       uint64
	X, Y, Z *plBlock
	ta, tb  string
}

// the R2-F1 shape: X carries alice x9 and holds the Anchor (b<h> = X); Y carries bob x9 and is the single tip of Z at
// h + 1 (tip<h + 1> = Y, stored by the proof of h + 1); ProveParent(h) proves Y
func r34eR2Build(t *testing.T) *r34eR2World {
	w, sc := p4World(t, "v4")
	h0 := r33E1*r33Len + 10
	w.at(h0)
	w.must(sc, "Register", "alice", 1000, nil)
	w.must(sc, "Register", "bob", 1000, nil)
	ta, tb := w.poolTag("alice"), w.poolTag("bob")
	h := h0 + 20
	X := p4Synth10(t, h, ap1Tags(ta), 0, make([]byte, 32), 1)
	Y := p4Synth10(t, h, ap1Tags(tb), 100, make([]byte, 32), 1)
	Z := p4Synth10(t, h+1, nil, 200, Y.id[:], 1)
	if X.id == Y.id {
		t.Fatalf("X and Y must differ")
	}
	w.at(h)
	p4Anchor(t, w, sc, X, h) // b<h> = X
	w.at(h + 1)
	p4Anchor(t, w, sc, Z, h+1) // b<h+1> = Z
	H := h + 2
	w.at(H)
	if _, _, err := w.runAt(sc, p4Later(H, 1), H, "ProveBlock", "prover", 20000, gtU("h", h+1), gtS("hx", Z.hx), gtU("ntx", Z.ntx)); err != nil {
		t.Fatalf("prove %d: %v", h+1, err)
	}
	// the pre-fix prove_call (block_of with both ids, X first) sent X to ProveParent: the contract refuses it
	if _, _, err := w.runAt(sc, p4Later(H, 2), H, "ProveParent", "prover", 20000, gtU("h", h), gtS("hx", X.hx), gtU("ntx", X.ntx)); err == nil {
		t.Fatalf("ProveParent with X must revert")
	}
	// the fixed prove_call sends tip<h + 1> = Y (asserted on the driver's parent_pick below)
	if _, _, err := w.runAt(sc, p4Later(H, 3), H, "ProveParent", "prover", 20000, gtU("h", h), gtS("hx", Y.hx), gtU("ntx", Y.ntx)); err != nil {
		t.Fatalf("prove parent %d: %v", h, err)
	}
	e := h / r33Len
	if w.readU(sc, fmt.Sprintf("W%d_%s", e, tb)) != 900 || w.read(sc, fmt.Sprintf("W%d_%s", e, ta)) != nil {
		t.Fatalf("contract shape not reproduced")
	}
	return &r34eR2World{w: w, sc: sc, h: h, e: e, X: X, Y: Y, Z: Z, ta: ta, tb: tb}
}

func (r *r34eR2World) input(order []*plBlock) map[string]interface{} {
	ent := func(topo, height uint64, b *plBlock) map[string]interface{} {
		return map[string]interface{}{"topo": topo, "height": height, "hash": fmt.Sprintf("%x", b.id[:]), "blob": b.hx, "txcount": b.ntx}
	}
	ch := []interface{}{ent(r.h, r.h, order[0]), ent(r.h+1, r.h, order[1]), ent(r.h+2, r.h+1, r.Z)}
	return map[string]interface{}{"storage": p4Vars(r.w.t, r.w, r.sc), "balance": r.w.held(r.sc, crypto.ZEROHASH), "epoch": r.e, "h": r.h, "chain": ch}
}

func TestR34eAuditR2F1TwoIdsAtOneHeight(t *testing.T) {
	r := r34eR2Build(t)
	yid := fmt.Sprintf("%x", r.Y.id[:])
	xid := fmt.Sprintf("%x", r.X.id[:])
	for _, c := range []struct {
		name  string
		order []*plBlock
	}{{"topo order X, Y (b<h> first, the PoC's FAIL)", []*plBlock{r.X, r.Y}}, {"topo order Y, X", []*plBlock{r.Y, r.X}}} {
		o, raw := r34eR2Run(t, r.input(c.order))
		t.Logf("%s: %s", c.name, raw)
		if o.Verdict != "PASS" || o.IDs != 2 {
			t.Fatalf("R2-F1 %s: the audit must PASS the correct epoch with both proven ids checked, got %s %v", c.name, o.Verdict, o.Problems)
		}
		if o.Credits[r.tb[:8]] != 9 || o.Credits[r.ta[:8]] != 0 {
			t.Fatalf("R2-F1 %s: the audit parsed the block the contract never proved: %v", c.name, o.Credits)
		}
		if o.ParentPick != yid || o.BlockPick != xid {
			t.Fatalf("R2-F1 %s: prove_call ids: ProveParent must read tip<h+1> = Y (%s), ProveBlock b<h> = X (%s); got %s / %s",
				c.name, yid[:12], xid[:12], o.ParentPick[:12], o.BlockPick[:12])
		}
		if o.ZTip != yid {
			t.Fatalf("R2-F1: blob_tip(Z) %s is not Y %s (walk_ids)", o.ZTip, yid[:12])
		}
	}
}

func TestR34eAuditPoolR2Vectors(t *testing.T) {
	r := r34eR2Build(t)
	ps := map[string]string{r.ta: "a5a5a5a5a5a5a5a1", r.tb: "a5a5a5a5a5a5a5b1"}
	blk := func(b *plBlock) map[string]interface{} {
		return map[string]interface{}{"blob": hex.EncodeToString(p4PseudoBytes(append([]byte{}, b.raw...), ps)), "txcount": b.ntx}
	}
	st := r34eSanitize(t, r.w, r.sc, ps)
	zb := blk(r.Z) // Z's tip bytes are Y's id: zeroed here, the KAT writes SHA3(Y') there
	zb["blob"] = strings.Replace(zb["blob"].(string), fmt.Sprintf("%x", r.Y.id[:]), strings.Repeat("00", 32), 1)
	if strings.Contains(zb["blob"].(string), fmt.Sprintf("%x", r.Y.id[:])) || zb["blob"] == blk(r.Z)["blob"] {
		t.Fatalf("Z's tip not zeroed")
	}
	out, _ := json.MarshalIndent(map[string]interface{}{"kind": "r34e_pool_audit_r2_vectors",
		"source": "gametheory/contracts/r34/gt_pool_v4.bas via dvm/r34e_audit_pool_r2_test.go (DVM simulator)",
		"note": "R2-F1: X (alice x9, b<h>) and Y (bob x9, tip<h+1>, proven by ProveParent) share height h; Z at h + 1 has Y as its tip. " +
			"Tags pseudonymized, block ids dropped: the KAT sets b<h> = SHA3(X), b<h+1> = SHA3(Z'), tip<h+1> = SHA3(Y), tip<h> from Y, " +
			"with Z' = Z whose (zeroed) tip bytes are set to SHA3(Y)",
		"rec":    map[string]interface{}{"storage": st, "balance": r.w.held(r.sc, crypto.ZEROHASH), "epoch": r.e},
		"meta":   map[string]interface{}{"h": r.h, "alice": ps[r.ta], "bob": ps[r.tb]},
		"blocks": map[string]interface{}{"X": blk(r.X), "Y": blk(r.Y), "Z": zb}}, "", " ")
	out = append(out, '\n')
	for _, x := range []string{r.ta, r.tb, fmt.Sprintf("%x", r.X.id[:]), fmt.Sprintf("%x", r.Y.id[:]), fmt.Sprintf("%x", r.Z.id[:])} {
		if strings.Contains(string(out), x) {
			t.Fatalf("the vectors hold a full tag or block id")
		}
	}
	if p := os.Getenv("R34E_AUDIT_R2_OUT"); p != "" {
		if err := os.WriteFile(p, out, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	have, err := os.ReadFile(r34eAuditR2Vectors)
	if err != nil {
		t.Fatalf("%s: %v (R34E_AUDIT_R2_OUT=%s writes it)", r34eAuditR2Vectors, err, r34eAuditR2Vectors)
	}
	if !bytes.Equal(have, out) {
		t.Fatalf("%s differs from the vectors the contract produces now (regenerate with R34E_AUDIT_R2_OUT)", r34eAuditR2Vectors)
	}
}
