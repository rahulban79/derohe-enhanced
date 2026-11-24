package dvm

// R34f closure round 3 fix 1 (contracts/pool): regressions for the independent audit findings R34f-P1-F1 / F2 on the
// pool tooling (the auditor PoC TestR34fAuditPoolR1Tooling, never committed, turned into passing assertions). The
// contract gt_pool_v4.bas is unchanged. The real gt_pool_v4.bas state is built in the DVM simulator and the fixed
// gt_pool_cycle.py code is driven on it through fakes (a fake read-only node, nothing sent).
//
//	TestR34fAuditP1F1DeadlineMargin  R34f-P1-F1: claim_open / claim / late send nothing at tip deadline - 1 (a tx
//	                                 sent at tip H executes at BLOCK_HEIGHT >= H + 1, where Claim line 45 / Late
//	                                 line 90 revert and keep the fee) and log claim_window_closing / late_window_closing;
//	                                 at tip deadline - margin - 1 they send, and the call executed at the first block it
//	                                 can land in (tip + 1) passes in the DVM
//	TestR34fAuditP1F2RevertedCopy    R34f-P1-F2: eve's ProveBlock(h) lands first, ours reverts in the next block;
//	                                 prove_call records it as a reverted copy (not a proof, fee kept in
//	                                 reverted_copies), h proven, exec_h = eve's block (the block that stored pr<h>);
//	                                 control: alone, our ProveBlock(h) is our proof with exec_h = our block

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
)

const r34fP1Driver = `import json, sys, types
repo, inp = sys.argv[1], json.load(open(sys.argv[2]))
sys.path.insert(0, repo + '/playbooks')
import gt_pool_cycle as G
L, g, e, h = int(inp['epochlen']), int(inp['grace']), int(inp['epoch']), int(inp['h'])
M = G.window_margin()
tags = {'alice': inp['ta'], 'bob': inp['tb']}
def mk(st, height):
    c = object.__new__(G.PoolCycle)
    c.sent, c.evs = [], []
    c.vars = lambda key: (st, 0)
    c.height = lambda: height
    c.ev = lambda kind, **kw: c.evs.append(kind)
    c.call = lambda n, key, entry, args=(), dero=0, asset=None: c.sent.append([n, entry, [a['value'] for a in args]]) or 'ab' * 32
    c.wait_height = lambda hh, timeout=0: None
    c.members, c.tags, c.ver, c.pool_version, c.lockex = ['alice', 'bob'], tags, 4, 4, None
    return c
cd, dl = (e + 5) * L + g, (h // L + 1) * L + g
out = {'margin': M, 'cd': cd, 'dl': dl}
for k, x in (('d1', 1), ('last', M + 1)):
    cl = mk(inp['claim_st'], cd - x); G.PoolCycle.claim_open(cl, L, g)
    c2 = mk(inp['claim_st'], cd - x); G.PoolCycle.claim(c2, e, L, g)
    lt = mk(inp['late_st'], dl - x); G.PoolCycle.late(lt, e, L)
    out[k] = {'claim_open': cl.sent, 'claim_open_evs': cl.evs, 'claim': c2.sent, 'claim_evs': c2.evs, 'late': lt.sent, 'late_evs': lt.evs}
def race(first, our):
    # the chain: topoheight == height; pr<h> is in the state after block 'first' (DERO.GetSC at a topoheight)
    st = {'n': 0}
    c = object.__new__(G.PoolCycle)
    c.evs = []
    def daemon(m, p=None):
        if m == 'DERO.GetGasEstimate':
            return {'gascompute': 90000, 'gasstorage': 1500}
        if m == 'DERO.GetSC':
            return {'valuesstring': ['1' if int(p['topoheight']) >= first else 'NOT AVAILABLE err: key not found']}
        if m == 'DERO.GetBlock':
            x = int(p['height'])
            return {'block_header': {'height': x, 'topoheight': x, 'hash': '%064x' % x, 'txcount': 1}, 'blob': ''}
        if m == 'DERO.GetBlockHeaderByTopoHeight':
            x = int(p['topoheight'])
            return {'block_header': {'height': x, 'topoheight': x, 'hash': '%064x' % x}}
        if m == 'DERO.GetInfo':
            return {'topoheight': our + 5, 'height': our + 5}
        raise KeyError(m)
    def vars_(key):
        return (inp['post_st'] if st['n'] else inp['pre_st']), 0
    def send(n, p, what):
        st['n'] += 1
        c.bh_of['cd' * 32] = our
        return 'cd' * 32
    c.daemon, c.vars, c.send = daemon, vars_, send
    c.ev = lambda kind, **kw: c.evs.append(kind)
    c.balance, c.fee_of, c.height = (lambda n: 0), (lambda n, t: 1700), (lambda: our + 5)
    c.pool_version, c.ver = 4, 4
    c.a = types.SimpleNamespace(chunks=False)
    c.addr, c.tags = {'alice': 'a'}, {'alice': inp['ta']}
    c.run = types.SimpleNamespace(state={'scids': {'pool': '00' * 32}})
    c.fees, c.proofs, c.proven, c.proof_h, c.bh_of, c.reverted_copies, c.stage_abandoned = [], [], set(), {}, {}, [], []
    G.block_of = lambda c_, hh, ids=(): {'block_header': {'txcount': int(inp['ntx'])}, 'blob': inp['hx']}
    G.entry_ids_of = lambda c_, hh, en: set()
    raised = None
    try:
        G.PoolCycle.prove_call(c, 'alice', 'ProveBlock', h)
    except RuntimeError as ex:
        raised = str(ex)
    return {'raised': raised, 'sent': st['n'], 'proven': h in c.proven, 'proofs': len(c.proofs),
            'reverted': len(c.reverted_copies), 'proof_h': c.proof_h.get(h), 'events': c.evs,
            'spent': G.proof_spent(c.proofs, c.stage_abandoned, c.reverted_copies)}
if 'Hs' in inp:
    out['race'] = race(int(inp['Hs']), int(inp['Hs']) + 1)
    out['alone'] = race(int(inp['Hs']), int(inp['Hs']))
if 'later' in inp:      # R34f-P2-F1: [first storing block, our tx's block]
    out['later'] = race(int(inp['later'][0]), int(inp['later'][1]))
print(json.dumps(out))
`

type r34fP1Sends struct {
	ClaimOpen    [][]interface{} `json:"claim_open"`
	ClaimOpenEvs []string        `json:"claim_open_evs"`
	Claim        [][]interface{} `json:"claim"`
	ClaimEvs     []string        `json:"claim_evs"`
	Late         [][]interface{} `json:"late"`
	LateEvs      []string        `json:"late_evs"`
}

type r34fP1Race struct {
	Raised   *string  `json:"raised"`
	Sent     int      `json:"sent"`
	Proven   bool     `json:"proven"`
	Proofs   int      `json:"proofs"`
	Reverted int      `json:"reverted"`
	ProofH   *uint64  `json:"proof_h"`
	Events   []string `json:"events"`
	Spent    int      `json:"spent"`
}

func r34fHas(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

func TestR34fAuditP1F1DeadlineMargin(t *testing.T) {
	w, sc := p4World(t, "v4")
	h0 := r33E1*r33Len + 10
	w.at(h0)
	w.must(sc, "Register", "alice", 1000, nil)
	e := h0 / r33Len
	w.must(sc, "Fund", "sponsor", 1000000, nil, gtU("e", e))
	ta, tb := w.poolTag("alice"), w.poolTag("bob")
	h := h0 + 20
	A := p4Synth10(t, h, []string{ta, ta, ta, ta, ta, ta, ta, ta, tb}, 0, make([]byte, 32), 1)
	w.at(h)
	p4Anchor(t, w, sc, A, h)
	if _, _, err := w.runAt(sc, p4Later(h+2, 1), h+2, "ProveBlock", "prover", 20000, gtU("h", h), gtS("hx", A.hx), gtU("ntx", A.ntx)); err != nil {
		t.Fatalf("prove: %v", err)
	}
	w.at(h + 4)
	w.must(sc, "Register", "bob", 1000, nil) // registered after the proof, by h + grace: u<h> holds bob's tag
	st := p4Vars(t, w, sc)
	L, G := w.readU(sc, "epochlen"), w.readU(sc, "grace")
	out := r34fPy(t, r34fP1Driver, map[string]interface{}{"late_st": st, "claim_st": st, "epochlen": L, "grace": G,
		"epoch": e, "h": h, "ta": ta, "tb": tb})
	t.Logf("driver: %s", out)
	var r struct {
		Margin uint64      `json:"margin"`
		D1     r34fP1Sends `json:"d1"`
		Last   r34fP1Sends `json:"last"`
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("driver output: %v", err)
	}
	M := r.Margin
	if M < 4 {
		t.Fatalf("R34f-P1-F1: margin %d below 1 + CONFIRM_DEPTH", M)
	}
	cd, dl := (e+5)*L+G, (h/L+1)*L+G
	// at tip deadline - 1 nothing is sent (it would execute at >= deadline and revert), the closing is logged
	if len(r.D1.ClaimOpen) != 0 || len(r.D1.Claim) != 0 || len(r.D1.Late) != 0 {
		t.Fatalf("R34f-P1-F1: a call sent at tip deadline - 1: claim_open %v claim %v late %v", r.D1.ClaimOpen, r.D1.Claim, r.D1.Late)
	}
	if !r34fHas(r.D1.ClaimOpenEvs, "claim_window_closing") || !r34fHas(r.D1.ClaimEvs, "claim_window_closing") || !r34fHas(r.D1.LateEvs, "late_window_closing") {
		t.Fatalf("R34f-P1-F1: no window_closing event at deadline - 1: %v %v %v", r.D1.ClaimOpenEvs, r.D1.ClaimEvs, r.D1.LateEvs)
	}
	// the shape the driver avoids: at the deadline both entries revert (the auditor's PoC)
	if _, _, err := w.runAt(sc, p4Later(dl, 3), dl, "Late", "bob", 20000, gtU("h", h)); err == nil {
		t.Fatalf("shape: Late must revert at (h / L + 1) L + grace")
	}
	if _, _, err := w.runAt(sc, p4Later(cd, 5), cd, "Claim", "alice", 20000, gtU("e", e)); err == nil {
		t.Fatalf("shape: Claim must revert at (e + 5) L + grace")
	}
	// at tip deadline - margin - 1 each sends, and the call passes in the first block it can land in (tip + 1)
	if len(r.Last.Late) != 1 || fmt.Sprintf("%v %v", r.Last.Late[0][0], r.Last.Late[0][1]) != "bob Late" {
		t.Fatalf("R34f-P1-F1: late() at deadline - margin - 1 sent %v", r.Last.Late)
	}
	if len(r.Last.ClaimOpen) != 1 || fmt.Sprintf("%v %v", r.Last.ClaimOpen[0][0], r.Last.ClaimOpen[0][1]) != "alice Claim" || len(r.Last.Claim) != 1 {
		t.Fatalf("R34f-P1-F1: claim_open / claim at deadline - margin - 1 sent %v / %v", r.Last.ClaimOpen, r.Last.Claim)
	}
	if _, _, err := w.runAt(sc, p4Later(dl-M, 4), dl-M, "Late", "bob", 20000, gtU("h", h)); err != nil {
		t.Fatalf("R34f-P1-F1: Late sent at tip %d, executed at %d: %v", dl-M-1, dl-M, err)
	}
	if _, _, err := w.runAt(sc, p4Later(cd-M, 6), cd-M, "Claim", "alice", 20000, gtU("e", e)); err != nil {
		t.Fatalf("R34f-P1-F1: Claim sent at tip %d, executed at %d: %v", cd-M-1, cd-M, err)
	}
	paid := w.readU(sc, fmt.Sprintf("c%d_%s", e, ta))
	t.Logf("margin %d: Late(%d) and Claim(%d) sent at tips %d / %d pass at %d / %d (paid %d); at tips %d / %d nothing is sent",
		M, h, e, dl-M-1, cd-M-1, dl-M, cd-M, paid, dl-1, cd-1)
	if paid == 0 {
		t.Fatalf("R34f-P1-F1: the in-margin Claim paid nothing")
	}
}

func TestR34fAuditP1F2RevertedCopy(t *testing.T) {
	setup := func() (*gtWorld, crypto.Hash, map[string]interface{}, uint64, *plBlock) {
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
		return w, sc, map[string]interface{}{"ta": ta, "tb": ta, "epoch": e, "h": h, "hx": A.hx, "ntx": A.ntx}, h, A
	}
	// the race: eve's proof in block Hs, ours (estimated on the pre-proof state) in block Hs + 1 reverts
	w, sc, in, h, A := setup()
	Hs := h + 2
	pre := p4Vars(t, w, sc)
	if _, _, err := w.runAt(sc, p4Later(Hs, 1), Hs, "ProveBlock", "eve", 20000, gtU("h", h), gtS("hx", A.hx), gtU("ntx", A.ntx)); err != nil {
		t.Fatalf("eve ProveBlock: %v", err)
	}
	_, _, aerr := w.runAt(sc, p4Later(Hs+1, 2), Hs+1, "ProveBlock", "alice", 20000, gtU("h", h), gtS("hx", A.hx), gtU("ntx", A.ntx))
	if aerr == nil {
		t.Fatalf("shape: our copy of the proof must revert")
	}
	post := p4Vars(t, w, sc)
	if _, ok := pre[fmt.Sprintf("pr%d", h)]; ok {
		t.Fatalf("shape: pr<h> before the race")
	}
	if _, ok := post[fmt.Sprintf("pr%d", h)]; !ok {
		t.Fatalf("shape: eve's proof did not store pr<h>")
	}
	in["pre_st"], in["post_st"], in["late_st"], in["claim_st"], in["Hs"] = pre, post, post, post, Hs
	in["epochlen"], in["grace"] = w.readU(sc, "epochlen"), w.readU(sc, "grace")
	out := r34fPy(t, r34fP1Driver, in)
	t.Logf("driver: %s", out)
	var r struct {
		Race  r34fP1Race `json:"race"`
		Alone r34fP1Race `json:"alone"`
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("driver output: %v", err)
	}
	x := r.Race
	if x.Raised != nil || x.Sent != 1 || x.Proofs != 0 || x.Reverted != 1 || !x.Proven || x.ProofH == nil || *x.ProofH != Hs ||
		!r34fHas(x.Events, "proof_reverted_copy") || r34fHas(x.Events, "proof") || x.Spent != 1700 {
		t.Fatalf("R34f-P1-F2: our reverted copy must not be our proof, exec_h = eve's block %d: %+v", Hs, x)
	}
	// control: alone in a fresh world, our ProveBlock(h) at Hs stores pr<h>: our proof, exec_h = our block
	w2, sc2, in2, h2, A2 := setup()
	pre2 := p4Vars(t, w2, sc2)
	if _, _, err := w2.runAt(sc2, p4Later(Hs, 1), Hs, "ProveBlock", "alice", 20000, gtU("h", h2), gtS("hx", A2.hx), gtU("ntx", A2.ntx)); err != nil {
		t.Fatalf("our ProveBlock alone: %v", err)
	}
	post2 := p4Vars(t, w2, sc2)
	in2["pre_st"], in2["post_st"], in2["late_st"], in2["claim_st"], in2["Hs"] = pre2, post2, post2, post2, Hs
	in2["epochlen"], in2["grace"] = w2.readU(sc2, "epochlen"), w2.readU(sc2, "grace")
	out2 := r34fPy(t, r34fP1Driver, in2)
	var r2 struct {
		Alone r34fP1Race `json:"alone"`
	}
	if err := json.Unmarshal([]byte(out2), &r2); err != nil {
		t.Fatalf("driver output: %v", err)
	}
	a := r2.Alone
	if a.Raised != nil || a.Proofs != 1 || a.Reverted != 0 || !a.Proven || a.ProofH == nil || *a.ProofH != Hs || !r34fHas(a.Events, "proof") {
		t.Fatalf("R34f-P1-F2 control: our proof alone must be our proof with exec_h %d: %+v", Hs, a)
	}
	if !strings.Contains(out, `"proof_reverted_copy"`) {
		t.Fatalf("R34f-P1-F2: no proof_reverted_copy event")
	}
	t.Logf("race: our ProveBlock(%d) at %d reverted after eve's at %d: proofs %d, reverted_copies %d, exec_h %d; alone: proofs %d, exec_h %d",
		h, Hs+1, Hs, x.Proofs, x.Reverted, *x.ProofH, a.Proofs, *a.ProofH)
}
