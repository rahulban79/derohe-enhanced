package dvm

// R34f closure round 3 (contracts/pool): the regressions for the independent audit round 3 findings R3-F1..F4 on the
// pool tooling. The contract gt_pool_v4.bas is unchanged. Each auditor PoC (dvm/r34e_audit_pool_r3_test.go, never
// committed) is turned into a regression: the real gt_pool_v4.bas state is built in the DVM simulator and the fixed
// gt_pool_cycle.py / pool_audit.py / pool_v4.py code is run on it (a fake read-only node, nothing sent).
//
//	TestR34fAuditR3F1RaceProvenSkipped     R3-F1: eve proves h between our ProveBlock(h + 1) and our ProveParent(h).
//	                                       prove_call skips h (pr<h> read before the estimate, and again when the
//	                                       estimate reverts mid-race) instead of raising; a height nobody proved still
//	                                       raises 'no gas estimate' (AP3-04 stands); measure_epoch runs Late, Claim and
//	                                       the audit after a failed walk; claimable lists the credited epoch inside the
//	                                       contract's Claim window and the Claim it drives pays min(P W / TW, 30 % P)
//	                                       (R34f-P1-F1: the window ends margin blocks before Claim line 45's deadline)
//	TestR34fAuditR3F2TagsRefused           R3-F2: pool_audit --tags with an 8-hex label or an unregistered 16-hex tag is
//	                                       refused (exit 2); the full registered tag still FAILs the planted swap
//	TestR34fAuditR3F3GateRefusesUnverified R3-F3: pool_v4.check_audit_input refuses an UNVERIFIED audit and a history
//	                                       without exec_h for a proven height; with exec_h the gate has neither problem
//	TestR34fAuditR3F4StorageExactWins      R3-F4: a stale state-file at_proof record for a storage-exact credit is
//	                                       ignored (listed in at_proof_ignored): the audit PASSes from storage

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
)

const r34fRaceDriver = `import json, sys, types
repo, inp = sys.argv[1], json.load(open(sys.argv[2]))
sys.path.insert(0, repo + '/playbooks')
import gt_pool_cycle as G
bl = inp['blocks']
by_topo = {b['topo']: b for b in bl}; by_hash = {b['hash']: b for b in bl}
hi = max(by_topo)
hdr = lambda b: {'height': b['height'], 'hash': b['hash'], 'topoheight': b['topo'], 'txcount': b['txcount']}
def run(mode):
    c = object.__new__(G.PoolCycle)
    evs, sent, est = [], [], {'n': 0}
    after, h = inp['storage'], int(inp['h'])
    before = {k: x for k, x in after.items() if k != 'pr%d' % h}
    def daemon(m, p=None):
        if m == 'DERO.GetInfo':
            return {'topoheight': hi, 'height': inp['height']}
        if m == 'DERO.GetBlockHeaderByTopoHeight':
            return {'block_header': hdr(by_topo[int(p['topoheight'])])}
        if m == 'DERO.GetBlock':
            b = by_hash[p['hash']] if 'hash' in p else by_topo[int(p['height'])]
            return {'block_header': hdr(b), 'blob': b['blob']}
        if m == 'DERO.GetGasEstimate':   # derod answers an error for a call the DVM reverts (rpc_dero_estimategas.go)
            est['n'] += 1
            raise RuntimeError('DERO.GetGasEstimate: SC reverted')
        raise KeyError(m)
    # 'proven': eve's proof is in storage before we start; 'race': it lands while we estimate; 'none': nobody proved h
    def vars_(key):
        if mode == 'proven' or (mode == 'race' and est['n']):
            return after, inp['balance']
        return before, inp['balance']
    c.daemon, c.vars = daemon, vars_
    c.ev = lambda kind, **kw: evs.append([kind, kw.get('when')])
    def send(*a, **k):
        sent.append(1)
        raise RuntimeError('a tx was sent')
    c.send = send
    c.balance = lambda n: 0
    c.height = lambda: int(inp['height'])
    c.pool_version, c.ver = 4, 4
    c.a = types.SimpleNamespace(chunks=False)
    c.addr = {'alice': 'a'}
    c.tags = {'alice': inp['tag']}
    c.run = types.SimpleNamespace(state={'scids': {'pool': '00' * 32}})
    c.fees, c.proofs, c.proven, c.proof_h = [], [], set(), {}
    out = {'raised': None}
    try:
        c.prove_call('alice', 'ProveParent', h)
    except RuntimeError as ex:
        out['raised'] = type(ex).__name__ + ': ' + str(ex)
    out.update(events=evs, sent=len(sent), proven=h in c.proven, estimates=est['n'])
    return out
# measure_epoch after a failed walk: Late, Claim and the audit still run
calls = []
class F:
    def ev(self, kind, **kw): calls.append(kind)
    def prove(self, e, L): calls.append('prove'); raise RuntimeError('ProveParent(1): no gas estimate')
    def late(self, e, L): calls.append('late'); return []
    def claim(self, e, L, g): calls.append('claim'); return {'alice': 1}
    def audit(self, e, m): calls.append('audit'); return {'ok': True}
me = G.measure_epoch(F(), types.SimpleNamespace(follow=False, anchor_source='headers', max_proofs=40), 7, 400, 100, 10)
L, g, e, ta = int(inp['epochlen']), int(inp['grace']), int(inp['epoch']), inp['tag']
st = inp['claim_storage']
print(json.dumps({'proven': run('proven'), 'race': run('race'), 'none': run('none'), 'measure_calls': calls,
                  'measure_prove_error': me[3], 'measure_claims': me[1],
                  'claimable_open': G.claimable(st, {'alice': ta}, (e + 1) * L + g, L, g),
                  'claimable_early': G.claimable(st, {'alice': ta}, (e + 1) * L + g - 1, L, g),
                  'claimable_last': G.claimable(st, {'alice': ta}, (e + 5) * L + g - G.window_margin() - 1, L, g),
                  'claimable_margin': G.claimable(st, {'alice': ta}, (e + 5) * L + g - G.window_margin(), L, g),
                  'claimable_deadline_1': G.claimable(st, {'alice': ta}, (e + 5) * L + g - 1, L, g),
                  'claimable_closed': G.claimable(st, {'alice': ta}, (e + 5) * L + g, L, g)}))
`

func r34fPy(t *testing.T, drv string, in map[string]interface{}) string {
	t.Helper()
	d := t.TempDir()
	dp, ip := filepath.Join(d, "drv.py"), filepath.Join(d, "in.json")
	b, _ := json.Marshal(in)
	if os.WriteFile(dp, []byte(drv), 0o600) != nil || os.WriteFile(ip, b, 0o600) != nil {
		t.Fatal("temp files")
	}
	repo, _ := filepath.Abs("..")
	out, err := exec.Command("python3", "-I", dp, repo, ip).CombinedOutput()
	if err != nil {
		t.Fatalf("driver: %v %s", err, out)
	}
	return strings.TrimSpace(string(out))
}

type r34fRun struct {
	Raised    *string         `json:"raised"`
	Events    [][]interface{} `json:"events"`
	Sent      int             `json:"sent"`
	Proven    bool            `json:"proven"`
	Estimates int             `json:"estimates"`
}

func (r r34fRun) has(kind, when string) bool {
	for _, e := range r.Events {
		if fmt.Sprint(e[0]) == kind && (when == "" || fmt.Sprint(e[1]) == when) {
			return true
		}
	}
	return false
}

func TestR34fAuditR3F1RaceProvenSkipped(t *testing.T) {
	w, sc := p4World(t, "v4")
	h0 := r33E1*r33Len + 10
	w.at(h0)
	w.must(sc, "Register", "alice", 1000, nil)
	w.must(sc, "Register", "eve", 1000, nil)
	e := h0 / r33Len
	w.must(sc, "Fund", "sponsor", 1000000, nil, gtU("e", e))
	ta := w.poolTag("alice")
	h := h0 + 20
	A := p4Synth10(t, h, ap1Tags(ta), 0, make([]byte, 32), 1)
	B := p4Synth10(t, h+1, ap1Tags(ta), 100, A.id[:], 1)
	w.at(h + 1)
	p4Anchor(t, w, sc, B, h+1)
	H := h + 3
	w.at(H)
	if _, _, err := w.runAt(sc, p4Later(H, 1), H, "ProveBlock", "alice", 20000, gtU("h", h+1), gtS("hx", B.hx), gtU("ntx", B.ntx)); err != nil {
		t.Fatalf("our ProveBlock: %v", err)
	}
	if _, _, err := w.runAt(sc, p4Later(H+1, 2), H+1, "ProveParent", "eve", 20000, gtU("h", h), gtS("hx", A.hx), gtU("ntx", A.ntx)); err != nil {
		t.Fatalf("eve ProveParent: %v", err)
	}
	if _, _, perr := w.runAt(sc, p4Later(H+3, 3), H+3, "ProveParent", "alice", 20000, gtU("h", h), gtS("hx", A.hx), gtU("ntx", A.ntx)); perr == nil {
		t.Fatalf("shape: our ProveParent after eve's must revert (what the estimator simulates)")
	}
	st := p4Vars(t, w, sc)
	L, G := w.readU(sc, "epochlen"), w.readU(sc, "grace")
	blocks := []interface{}{
		map[string]interface{}{"topo": h, "height": h, "hash": fmt.Sprintf("%x", A.id[:]), "blob": A.hx, "txcount": A.ntx},
		map[string]interface{}{"topo": h + 1, "height": h + 1, "hash": fmt.Sprintf("%x", B.id[:]), "blob": B.hx, "txcount": B.ntx},
	}
	out := r34fPy(t, r34fRaceDriver, map[string]interface{}{"storage": st, "balance": w.held(sc, crypto.ZEROHASH), "blocks": blocks,
		"height": H + 3, "h": h, "tag": ta, "epochlen": L, "grace": G, "epoch": e, "claim_storage": st})
	t.Logf("driver: %s", out)
	var r struct {
		Proven, Race, None r34fRun
		Calls              []string
		PErr               *string
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		t.Fatalf("driver output: %v", err)
	}
	_ = json.Unmarshal(raw["proven"], &r.Proven)
	_ = json.Unmarshal(raw["race"], &r.Race)
	_ = json.Unmarshal(raw["none"], &r.None)
	_ = json.Unmarshal(raw["measure_calls"], &r.Calls)
	_ = json.Unmarshal(raw["measure_prove_error"], &r.PErr)
	// (1) eve's proof already in storage: skipped before any estimate, nothing sent, h is proven, no raise
	if r.Proven.Raised != nil || r.Proven.Sent != 0 || !r.Proven.Proven || r.Proven.Estimates != 0 || !r.Proven.has("proof_skip_proven", "before") {
		t.Fatalf("R3-F1: a height another prover proved must be skipped before the estimate: %+v", r.Proven)
	}
	// (2) eve's proof lands while we estimate: the reverted estimate is read as 'proven', not an error
	if r.Race.Raised != nil || r.Race.Sent != 0 || !r.Race.Proven || r.Race.Estimates != 1 || !r.Race.has("proof_skip_proven", "estimate") {
		t.Fatalf("R3-F1: a mid-race estimate failure on an already-proven h must be 'proven': %+v", r.Race)
	}
	// (3) control: nobody proved h and the estimate fails: AP3-04 still refuses to send with a guessed fee
	if r.None.Raised == nil || !strings.Contains(*r.None.Raised, "no gas estimate") || r.None.Sent != 0 || r.None.Proven {
		t.Fatalf("R3-F1 control: an unproven height with no estimate must still raise and send nothing: %+v", r.None)
	}
	// (4) measure_epoch: a failed walk does not skip Late, Claim and the audit
	if strings.Join(r.Calls, ",") != "prove,prove_failed,late,claim,audit" || r.PErr == nil || !strings.Contains(*r.PErr, "no gas estimate") {
		t.Fatalf("R3-F1: measure_epoch after a failed walk: calls %v prove_error %v", r.Calls, r.PErr)
	}
	// (5) claimable inside Claim lines 40-45 only, and the Claim it drives pays the credited share
	want := fmt.Sprintf(`[[%d,"alice"]]`, e)
	// R34f-P1-F1: the last height a Claim is sent at is (e + 5) L + grace - margin - 1 (it executes at tip + 1 or later,
	// Claim line 45); at deadline - margin and at deadline - 1 nothing is sent (was: claimable_last at deadline - 1)
	for k, x := range map[string]string{"claimable_open": want, "claimable_last": want, "claimable_early": "[]", "claimable_closed": "[]",
		"claimable_margin": "[]", "claimable_deadline_1": "[]"} {
		if strings.ReplaceAll(string(raw[k]), " ", "") != x {
			t.Fatalf("R3-F1: %s = %s, want %s", k, raw[k], x)
		}
	}
	Wa, TW, P := w.readU(sc, fmt.Sprintf("W%d_%s", e, ta)), w.readU(sc, fmt.Sprintf("TW%d", e)), w.readU(sc, fmt.Sprintf("P%d", e))
	w.at((e+1)*L + G)
	w.must(sc, "Claim", "alice", 0, nil, gtU("e", e))
	c := w.readU(sc, fmt.Sprintf("c%d_%s", e, ta))
	t.Logf("epoch %d: alice W %d of TW %d, P %d: claim_open's Claim paid %d (min(P W / TW, 30 %% P) = %d)", e, Wa, TW, P, c, minU64(P*Wa/TW, P*30/100))
	if Wa != 18*100 || c != minU64(P*Wa/TW, P*30/100) || c == 0 {
		t.Fatalf("R3-F1: the swept Claim must pay the credited share")
	}
	out2 := r34fPy(t, r34fRaceDriver, map[string]interface{}{"storage": st, "balance": w.held(sc, crypto.ZEROHASH), "blocks": blocks,
		"height": H + 3, "h": h, "tag": ta, "epochlen": L, "grace": G, "epoch": e, "claim_storage": p4Vars(t, w, sc)})
	var raw2 map[string]json.RawMessage
	_ = json.Unmarshal([]byte(out2), &raw2)
	if strings.ReplaceAll(string(raw2["claimable_open"]), " ", "") != "[]" {
		t.Fatalf("R3-F1: a claimed epoch must not be claimable again: %s", raw2["claimable_open"])
	}
}

func minU64(a, b uint64) uint64 {
	if a < b {
		return a
	}
	return b
}

func TestR34fAuditR3F2TagsRefused(t *testing.T) {
	w, sc := p4World(t, "v4")
	h0 := r33E1*r33Len + 10
	w.at(h0)
	for _, n := range []string{"alice", "bob", "carol"} {
		w.must(sc, "Register", n, 1000, nil)
	}
	e := h0 / r33Len
	w.must(sc, "Fund", "sponsor", 1000000, nil, gtU("e", e))
	ta, tb, tc := w.poolTag("alice"), w.poolTag("bob"), w.poolTag("carol")
	h := h0 + 20
	b := p4Synth10(t, h, []string{ta, ta, tb, tc, tc, tc, tc, tc, tc}, 0, make([]byte, 32), 1)
	w.at(h)
	p4Anchor(t, w, sc, b, h)
	w.at(h + 2)
	if _, _, err := w.runAt(sc, p4Later(h+2, 1), h+2, "ProveBlock", "prover", 20000, gtU("h", h), gtS("hx", b.hx), gtU("ntx", b.ntx)); err != nil {
		t.Fatalf("prove: %v", err)
	}
	w.at((e+1)*r33Len + 100)
	for _, n := range []string{"alice", "bob", "carol"} {
		w.must(sc, "Claim", n, 0, nil, gtU("e", e))
	}
	st := p4Vars(t, w, sc)
	mk := func(s map[string]interface{}) map[string]interface{} {
		return map[string]interface{}{"storage": s, "balance": w.held(sc, crypto.ZEROHASH), "epoch": e,
			"blocks": map[string]interface{}{fmt.Sprint(h): map[string]interface{}{"blob": b.hx, "txcount": b.ntx}}}
	}
	good := mk(st)
	if c, o := r34eA1Audit(t, good, "--tags", ta); c != 0 {
		t.Fatalf("the genuine epoch with the full alice tag must PASS: exit %d %s", c, o)
	}
	bad := r34eCopy(st)
	ka, kb := fmt.Sprintf("c%d_%s", e, ta), fmt.Sprintf("c%d_%s", e, tb)
	if fmt.Sprint(bad[ka]) == fmt.Sprint(bad[kb]) {
		t.Fatalf("shape: claims must differ")
	}
	bad[ka], bad[kb] = bad[kb], bad[ka] // planted: the alice and bob claims swapped (sums, pots, balance unchanged)
	rec := mk(bad)
	cases := []struct {
		name, tags string
		exit       int
		has        string
	}{
		{"no --tags", "", 3, "FAIL"},
		{"--tags <alice 16-hex>", ta, 3, "FAIL"},
		{"--tags <alice 8-hex label>", ta[:8], 2, "not a 16-hex tag"},
		{"--tags <alice upper-case>", strings.ToUpper(ta), 2, "not a 16-hex tag"},
		{"--tags <unregistered 16-hex>", "0123456789abcdef", 2, "not a registered tag"},
		{"--tags <alice,label>", ta + "," + tb[:8], 2, "not a 16-hex tag"},
		{"--tags <empty>", "", 2, "not a 16-hex tag"},
	}
	for i, c := range cases {
		var code int
		var o string
		if i == 0 {
			code, o = r34eA1Audit(t, rec)
		} else {
			code, o = r34eA1Audit(t, rec, "--tags", c.tags)
		}
		t.Logf("%s: exit %d %s", c.name, code, strings.TrimSpace(o)[:minInt(len(strings.TrimSpace(o)), 200)])
		if code != c.exit || !strings.Contains(o, c.has) {
			t.Fatalf("R3-F2: %s: exit %d (want %d, %q): %s", c.name, code, c.exit, c.has, o)
		}
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

const r34fGateDriver = `import json, sys, importlib.util
repo, inp = sys.argv[1], json.load(open(sys.argv[2]))
def load(n, p):
    sp = importlib.util.spec_from_file_location(n, repo + p); m = importlib.util.module_from_spec(sp); sp.loader.exec_module(m); return m
PV = load('pv4', '/harness/gametheory/pool_v4.py')
PA = load('pa', '/harness/gametheory/pool_audit.py')
out = {}
for k in ('no_exec_h', 'exec_h'):
    ai, rec = inp[k], inp['rec']
    blocks = {int(h): b for h, b in ai['blocks'].items()}
    res = PA.audit_state(ai['storage'], int(ai['balance']), int(rec['epoch']), None,
                         lambda h: {'blob': blocks[h]['blob'], 'block_header': {'txcount': blocks[h]['txcount']}}, history=ai['history'])
    out[k] = {'verdict': res['verdict'], 'unverified': res['unverified'], 'gate_problems': PV.check_audit_input(ai, rec)}
print(json.dumps(out))
`

func TestR34fAuditR3F3GateRefusesUnverified(t *testing.T) {
	w, sc := p4World(t, "v4")
	h0 := r33E1*r33Len + 10
	w.at(h0)
	w.must(sc, "Register", "bob", 1000, nil)
	w.must(sc, "Lock", "bob", 100000, nil, gtU("T", 2000))
	tb := w.poolTag("bob")
	h := h0 + 500
	b := p4Synth10(t, h, ap1Tags(tb), 0, make([]byte, 32), 1)
	w.at(h)
	p4Anchor(t, w, sc, b, h)
	H := h + 1
	w.at(H)
	if _, _, err := w.runAt(sc, p4Later(H, 1), H, "ProveBlock", "prover", 20000, gtU("h", h), gtS("hx", b.hx), gtU("ntx", b.ntx)); err != nil {
		t.Fatalf("prove: %v", err)
	}
	w.at(H + 1)
	w.must(sc, "Lock", "bob", 1000, nil, gtU("T", 2000))
	w.at(H + 2)
	w.must(sc, "Lock", "bob", 1000, nil, gtU("T", 2000))
	e := h / r33Len
	TW := w.readU(sc, fmt.Sprintf("TW%d", e))
	ev := []interface{}{
		map[string]interface{}{"member": tb, "h": h0, "kind": "lock", "value": 100000, "T": 2000},
		map[string]interface{}{"member": tb, "h": H + 1, "kind": "lock", "value": 1000, "T": 2000},
		map[string]interface{}{"member": tb, "h": H + 2, "kind": "lock", "value": 1000, "T": 2000},
	}
	ai := func(eh map[string]interface{}) map[string]interface{} {
		return map[string]interface{}{"storage": p4Vars(t, w, sc), "balance": w.held(sc, crypto.ZEROHASH),
			"blocks":  map[string]interface{}{fmt.Sprint(h): map[string]interface{}{"blob": b.hx, "txcount": b.ntx}},
			"history": map[string]interface{}{"events": ev, "exec_h": eh}}
	}
	rec := map[string]interface{}{"epoch": e, "storage": map[string]interface{}{"TW": TW, "P0": 0}, "members": map[string]interface{}{}}
	out := r34fPy(t, r34fGateDriver, map[string]interface{}{"no_exec_h": ai(map[string]interface{}{}),
		"exec_h": ai(map[string]interface{}{fmt.Sprint(h): H}), "rec": rec})
	t.Logf("pool_audit + check_audit_input: %s", out)
	var r map[string]struct {
		Verdict string   `json:"verdict"`
		Gate    []string `json:"gate_problems"`
	}
	_ = json.Unmarshal([]byte(out), &r)
	has := func(g []string, s string) bool {
		for _, x := range g {
			if strings.Contains(x, s) {
				return true
			}
		}
		return false
	}
	n := r["no_exec_h"]
	if n.Verdict != "UNVERIFIED" || !has(n.Gate, "verdict UNVERIFIED, not PASS") || !has(n.Gate, "no exec_h") {
		t.Fatalf("R3-F3: the gate must refuse an UNVERIFIED audit and a history without exec_h: %+v", n)
	}
	x := r["exec_h"]
	if x.Verdict != "PASS" || has(x.Gate, "not PASS") || has(x.Gate, "no exec_h") {
		t.Fatalf("R3-F3 control: with exec_h the audit PASSes and the gate has neither problem: %+v", x)
	}
}

const r34fStaleDriver = `import json, sys, importlib.util
repo, inp = sys.argv[1], json.load(open(sys.argv[2]))
sp = importlib.util.spec_from_file_location('pa', repo + '/harness/gametheory/pool_audit.py')
PA = importlib.util.module_from_spec(sp); sp.loader.exec_module(PA)
blocks = {int(h): b for h, b in inp['blocks'].items()}
gb = lambda h: {'blob': blocks[h]['blob'], 'block_header': {'txcount': blocks[h]['txcount']}}
out = {}
for k in ('none', 'genuine', 'stale'):
    res = PA.audit_state(inp['storage'], int(inp['balance']), int(inp['epoch']), None, gb, at_proof=inp['at_proof'].get(k))
    out[k] = {'verdict': res['verdict'], 'problems': res['problems'][:2], 'weighed_from': res['weighed_from'],
              'at_proof_ignored': res.get('at_proof_ignored')}
print(json.dumps(out))
`

func TestR34fAuditR3F4StorageExactWins(t *testing.T) {
	w, sc := p4World(t, "v4")
	h0 := r33E1*r33Len + 10
	w.at(h0)
	w.must(sc, "Register", "alice", 1000, nil)
	ta := w.poolTag("alice")
	e := h0 / r33Len
	h := h0 + 20
	b := p4Synth10(t, h, ap1Tags(ta), 0, make([]byte, 32), 1)
	w.at(h)
	p4Anchor(t, w, sc, b, h)
	H := h + 2
	w.at(H)
	if _, _, err := w.runAt(sc, p4Later(H, 1), H, "ProveBlock", "prover", 20000, gtU("h", h), gtS("hx", b.hx), gtU("ntx", b.ntx)); err != nil {
		t.Fatalf("prove: %v", err)
	}
	st := p4Vars(t, w, sc)
	S := w.readU(sc, "S")
	// genuine: alice never locked (her keys are absent, the record names her tag); stale: a record that says she was
	// locked S since long before h to long after (a boosted weight the contract never credited)
	genuine := map[string]interface{}{"H": H, "before": map[string]interface{}{}, "after": map[string]interface{}{}, "tags": map[string]interface{}{ta: true}}
	sv := map[string]interface{}{"s_" + ta: S, "since_" + ta: h - 5000, "ul_" + ta: h + 4000}
	stale := map[string]interface{}{"H": H, "before": sv, "after": sv}
	out := r34fPy(t, r34fStaleDriver, map[string]interface{}{"storage": st, "balance": w.held(sc, crypto.ZEROHASH), "epoch": e,
		"blocks":   map[string]interface{}{fmt.Sprint(h): map[string]interface{}{"blob": b.hx, "txcount": b.ntx}},
		"at_proof": map[string]interface{}{"genuine": map[string]interface{}{fmt.Sprint(h): genuine}, "stale": map[string]interface{}{fmt.Sprint(h): stale}}})
	t.Logf("contract W alice %d; audits: %s", w.readU(sc, fmt.Sprintf("W%d_%s", e, ta)), out)
	var r map[string]struct {
		Verdict string         `json:"verdict"`
		From    map[string]int `json:"weighed_from"`
		Ignored []string       `json:"at_proof_ignored"`
	}
	_ = json.Unmarshal([]byte(out), &r)
	for _, k := range []string{"none", "genuine", "stale"} {
		if r[k].Verdict != "PASS" || r[k].From["storage"] != 9 || len(r[k].From) != 1 {
			t.Fatalf("R3-F4: %s record: a storage-exact credit is weighed from storage and PASSes: %+v", k, r[k])
		}
	}
	if len(r["genuine"].Ignored) != 0 || len(r["stale"].Ignored) != 1 || !strings.HasPrefix(r["stale"].Ignored[0], fmt.Sprintf("%d/%s", h, ta[:8])) {
		t.Fatalf("R3-F4: only the stale record is listed in at_proof_ignored: %+v / %+v", r["genuine"], r["stale"])
	}
}
