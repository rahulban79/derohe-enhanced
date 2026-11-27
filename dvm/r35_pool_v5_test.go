package dvm

// R35 GT-B140 / GT-B141 (child rft D-GT-86): the gt_pool v5 DESIGN, run on the DVM simulator only. The contract
// gametheory/contracts/r35/gt_pool_v5.bas is NOT INSTALLED on any network (spec gametheory/gt_pool_v5.md); these tests
// are its pre-flight (D-21 non-consensus: tests only, no DVM semantics or gas change). v5 = v4 plus four changes:
//   Initialize(S, PF)  the prover fee PF (500..20,000) is an install argument; wmax 8, dorm 32, lastc = the install epoch
//   pproc              a registered prover's successful proof adds one walk step (ws_<tag>, saturating at wmax); a
//                      proof that credits pays pfee x steps (this one included), cut to what pcap % of the epoch
//                      inflow and the pot still hold, and resets the steps: the walk that reaches member work is paid,
//                      not only its last proof (v4 paid one pfee per crediting proof, so a walk of k proofs lost k - 1 fees)
//   credit / Claim     weights are on a 10,000 base (a lock of 3.4 % of S on the 2,000 tier boosts by 85 / 10,000; v4's
//                      100 base floored it to 0); nc<e> counts the distinct credited tags of e and Claim caps at
//                      max(cap, 100 / nc) %: one credited member takes its whole pot, two take up to half each
//   Sunset(e)          owner only, once e's claim window closed AND no tag was credited for dorm epochs: the pot of e
//                      leaves to the owner (outZ, Fz<e>): the exit path v4 lacked (pots only moved by Rollover)

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/deroproject/derohe/config"
	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
)

const (
	v5PF    = uint64(1700) // econsim R35_V5_PF: one chunk step (median 1,425) + one Anchor (229) = 1,654 <= 1,700
	v5S     = uint64(500000)
	v5Other = "0100000000000000"
)

func v5Code(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../gametheory/contracts/r35/gt_pool_v5.bas")
	if err != nil {
		t.Fatalf("read v5: %v", err)
	}
	return string(b)
}

type v5Run struct {
	t    *testing.T
	w    *gtWorld
	sc   crypto.Hash
	base []r33Block
	b    map[uint64]*plBlock
	H    uint64
}

func v5InstallArgs(w *gtWorld, owner string, S, PF uint64) (crypto.Hash, error) {
	code := v5Code(w.t)
	a := append(rpc.Arguments{gtU("S", S), gtU("PF", PF)}, gtInstallSCDATA(code)...)
	scid, gc, gs, err := w.s.SCInstall(code, map[crypto.Hash]uint64{}, a, w.addr[owner], config.MAX_STORAGE_GAS_ATOMIC_UNITS)
	if err == nil {
		w.note("gt_pool_v5.bas:Initialize", gc, gs)
		w.owners[scid] = "gt_pool_v5.bas"
	}
	return scid, err
}

func v5Start(t *testing.T, names ...string) *v5Run {
	t.Helper()
	w := gtNew(t, append([]string{"owner", "sponsor"}, names...)...)
	w.at(plBase)
	sc, err := v5InstallArgs(w, "owner", v5S, v5PF)
	if err != nil {
		t.Fatalf("install v5: %v", err)
	}
	r := &v5Run{t: t, w: w, sc: sc, base: r33LoadBlocks(t), b: map[uint64]*plBlock{}, H: plBase}
	for _, n := range names {
		w.must(sc, "Register", n, plFee, nil)
	}
	return r
}

func (r *v5Run) at(h uint64) { r.H = h; r.w.at(h) }

// blk synthesizes block h (tip = block h-1's id) whose first k normal miniblocks carry tag
func (r *v5Run) blk(h uint64, tags ...string) {
	tip := make([]byte, 32)
	if pb := r.b[h-1]; pb != nil {
		copy(tip, pb.id[:])
	}
	t10 := make([]string, 10)
	kh := make([]int, 10)
	fin := make([]bool, 10)
	for i := range t10 {
		t10[i], kh[i] = v5Other, i
		if i < len(tags) {
			t10[i] = tags[i]
		}
	}
	fin[9] = true
	r.b[h] = p3Synth(r.t, r.base[0], h, t10, kh, fin, tip, 0)
}

func (r *v5Run) u(k string) uint64 { v, _ := r.w.vOptU(r.sc, k); return v }

func (r *v5Run) anchorAt(h uint64, who string) {
	r.t.Helper()
	r.at(h)
	if _, _, err := r.w.runAt(r.sc, r.b[h].id, h, "Anchor", who, plProver); err != nil {
		r.t.Fatalf("Anchor at %d: %v", h, err)
	}
}

// walk proves H (ProveBlock) then H-1 .. lo (ProveParent) at height at, prover who; returns the SC DERO paid out
func (r *v5Run) walk(who string, H, lo, at uint64) uint64 {
	r.t.Helper()
	r.at(at)
	before := r.w.held(r.sc, crypto.ZEROHASH)
	var blid crypto.Hash
	blid[0], blid[1] = 0x75, byte(at)
	for h := H; ; h-- {
		entry := "ProveParent"
		if h == H {
			entry = "ProveBlock"
		}
		if _, _, err := r.w.runAt(r.sc, blid, at, entry, who, plProver, gtU("h", h), gtS("hx", r.b[h].hx), gtU("ntx", r.b[h].ntx)); err != nil {
			r.t.Fatalf("%s(%d) by %s: %v", entry, h, who, err)
		}
		if h == lo {
			break
		}
	}
	return before - r.w.held(r.sc, crypto.ZEROHASH)
}

func (r *v5Run) claim(who string, e uint64) uint64 {
	r.t.Helper()
	before := r.w.held(r.sc, crypto.ZEROHASH)
	r.w.must(r.sc, "Claim", who, 0, nil, gtU("e", e))
	return before - r.w.held(r.sc, crypto.ZEROHASH)
}

// conserve: balance == burned + every pot + stakes + escrow, and inflow == burned + pots + every outflow (v5 adds outZ)
func (r *v5Run) conserve(lo, hi uint64) {
	r.t.Helper()
	var pots uint64
	for e := lo; e <= hi; e++ {
		pots += r.u(fmt.Sprintf("P%d", e))
	}
	bal := r.w.held(r.sc, crypto.ZEROHASH)
	if bal != r.u("burned")+pots+r.u("stk") {
		r.t.Fatalf("INVARIANT FAILS (balance): %d != burned %d + pots %d + stk %d", bal, r.u("burned"), pots, r.u("stk"))
	}
	in := r.u("inF") + r.u("inS") + r.u("inM")
	out := r.u("burned") + pots + r.u("outP") + r.u("outC") + r.u("outM") + r.u("outZ") + r.u("stk")
	if in != out {
		r.t.Fatalf("INVARIANT FAILS (provenance): in %d != burned + pots + outP + outC + outM + outZ + stk %d", in, out)
	}
}

var v5Rec = map[string]interface{}{}

func TestR35PoolV5InstallAndBounds(t *testing.T) {
	w := gtNew(t, "owner")
	w.at(plBase)
	for _, pf := range []uint64{0, 499, 20001} {
		if _, err := v5InstallArgs(w, "owner", v5S, pf); err == nil {
			t.Fatalf("install with PF %d succeeded, want a revert", pf)
		}
	}
	sc, err := v5InstallArgs(w, "owner", v5S, v5PF)
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	for k, want := range map[string]uint64{"ver": 5, "pfee": v5PF, "wmax": 8, "dorm": 32, "lastc": plBase / plLen, "cap": 30, "pcap": 50, "outZ": 0, "S": v5S} {
		if got := w.readU(sc, k); got != want {
			t.Fatalf("%s = %d, want %d", k, got, want)
		}
	}
}

// One member proves its own work: a 4-proof walk to one block with 3 member miniblocks. v4 refunds 1 pfee and pays the
// member 30 % of the pot; v5 refunds the 4 walk steps and pays the whole pot (nc = 1).
func TestR35PoolV5SoloWalkAndCap(t *testing.T) {
	r := v5Start(t, "alice")
	tag := r.w.poolTag("alice")
	e := plBase / plLen
	h0 := plBase + 10
	r.at(plBase + 1)
	r.w.must(r.sc, "Fund", "sponsor", 200000, nil, gtU("e", e)) // P_e 20,100: pcap room 10,050 >= 4 steps
	for h := h0 - 1; h <= h0+3; h++ {
		if h == h0 {
			r.blk(h, tag, tag, tag)
		} else {
			r.blk(h)
		}
	}
	r.anchorAt(h0+3, "alice")
	if r.u("ws_"+tag) != 0 {
		t.Fatalf("an Anchor counted a walk step")
	}
	paid := r.walk("alice", h0+3, h0, h0+4)
	if paid != 4*v5PF || r.u(fmt.Sprintf("Fp%d", e)) != 4*v5PF || r.u("outP") != 4*v5PF {
		t.Fatalf("walk refund %d (Fp %d, outP %d), want 4 x %d", paid, r.u(fmt.Sprintf("Fp%d", e)), r.u("outP"), v5PF)
	}
	if r.u("ws_"+tag) != 0 {
		t.Fatalf("ws_ not reset after the crediting proof: %d", r.u("ws_"+tag))
	}
	if r.u(fmt.Sprintf("nc%d", e)) != 1 || r.u(fmt.Sprintf("W%d_%s", e, tag)) != 30000 || r.u("lastc") != e {
		t.Fatalf("nc %d, W %d, lastc %d: want 1, 30000 (3 x the 10,000 base), %d", r.u(fmt.Sprintf("nc%d", e)), r.u(fmt.Sprintf("W%d_%s", e, tag)), r.u("lastc"), e)
	}
	pot := r.u(fmt.Sprintf("P%d", e))
	r.at((e+1)*plLen + plGrace)
	got := r.claim("alice", e)
	if got != pot || r.u(fmt.Sprintf("P%d", e)) != 0 {
		t.Fatalf("solo claim %d of pot %d (left %d): want the whole pot (cap max(30, 100/1))", got, pot, r.u(fmt.Sprintf("P%d", e)))
	}
	r.conserve(e-1, e+16)
	v5Rec["solo"] = map[string]uint64{"walk_proofs": 4, "refund": paid, "pot": pot, "claim": got, "v4_pot_would_be": pot + paid - 2000, "v4_claim_would_be": (pot + paid - 2000) * 30 / 100, "v4_refund_would_be": 2000}
}

// Two members: equal work takes the whole pot (50 % each); 3:1 work leaves the excess above 50 % to Rollover (L17)
func TestR35PoolV5TwoMembersCap(t *testing.T) {
	for _, c := range []struct {
		na, nb int
		name   string
	}{{2, 2, "equal"}, {3, 1, "unequal"}} {
		r := v5Start(t, "alice", "bob")
		ta, tb := r.w.poolTag("alice"), r.w.poolTag("bob")
		e := plBase / plLen
		h0 := plBase + 10
		r.at(plBase + 1)
		r.w.must(r.sc, "Fund", "sponsor", 100000, nil, gtU("e", e))
		r.blk(h0 - 1)
		tags := []string{}
		for i := 0; i < c.na; i++ {
			tags = append(tags, ta)
		}
		for i := 0; i < c.nb; i++ {
			tags = append(tags, tb)
		}
		r.blk(h0, tags...)
		r.blk(h0 + 1)
		r.anchorAt(h0+1, "alice")
		r.walk("alice", h0+1, h0, h0+2)
		pot := r.u(fmt.Sprintf("P%d", e))
		r.at((e+1)*plLen + plGrace)
		ga, gb := r.claim("alice", e), r.claim("bob", e)
		left := r.u(fmt.Sprintf("P%d", e))
		tw := uint64(c.na+c.nb) * 10000
		wa, wb := uint64(c.na)*10000, uint64(c.nb)*10000
		ea, eb := pot*wa/tw, pot*wb/tw
		if mx := pot * 50 / 100; ea > mx {
			ea = mx
		}
		if mx := pot * 50 / 100; eb > mx {
			eb = mx
		}
		if ga != ea || gb != eb || left != pot-ga-gb {
			t.Fatalf("%s: claims %d / %d of pot %d (left %d), model %d / %d", c.name, ga, gb, pot, left, ea, eb)
		}
		if c.na == c.nb && left > 1 {
			t.Fatalf("equal: %d left over, want only rounding dust", left)
		}
		r.conserve(e-1, e+16)
		v5Rec["two_"+c.name] = map[string]uint64{"pot": pot, "alice": ga, "bob": gb, "left": left, "v4_left_would_be": pot - min64(pot*wa/tw, pot*30/100) - min64(pot*wb/tw, pot*30/100)}
	}
}

func min64(a, b uint64) uint64 {
	if a < b {
		return a
	}
	return b
}

// The step counter saturates at wmax, and the refund never passes pcap % of the epoch inflow or the pot
func TestR35PoolV5WmaxAndPcap(t *testing.T) {
	for _, fund := range []uint64{100000, 1000000} { // pcap binds (room 5,050) / wmax binds (room 50,050)
		r := v5Start(t, "alice")
		tag := r.w.poolTag("alice")
		e := plBase / plLen
		h0 := plBase + 10
		r.at(plBase + 1)
		r.w.must(r.sc, "Fund", "sponsor", fund, nil, gtU("e", e))
		for h := h0 - 1; h <= h0+12; h++ {
			if h == h0 {
				r.blk(h, tag)
			} else {
				r.blk(h)
			}
		}
		r.anchorAt(h0+12, "alice")
		if paid := r.walk("alice", h0+12, h0+1, h0+13); paid != 0 || r.u("ws_"+tag) != 8 {
			t.Fatalf("12 uncredited steps paid %d, ws_ %d: want 0 and the wmax 8 saturation", paid, r.u("ws_"+tag))
		}
		var blid crypto.Hash
		blid[0] = 0x76
		if _, _, err := r.w.runAt(r.sc, blid, h0+13, "ProveParent", "alice", plProver, gtU("h", h0), gtS("hx", r.b[h0].hx), gtU("ntx", r.b[h0].ntx)); err != nil {
			t.Fatalf("ProveParent(%d): %v", h0, err)
		}
		in := r.u(fmt.Sprintf("Ff%d", e)) + r.u(fmt.Sprintf("Fs%d", e)) + r.u(fmt.Sprintf("Fr%d", e))
		lim := in * 50 / 100
		want := 8 * v5PF
		if want > lim {
			want = lim / v5PF * v5PF
		}
		got := r.u(fmt.Sprintf("Fp%d", e))
		if got != want || got > lim {
			t.Fatalf("fund %d: refund %d, want min(wmax 8 x %d, pcap room %d) = %d", fund, got, v5PF, lim, want)
		}
		r.conserve(e-1, e+16)
		v5Rec[fmt.Sprintf("wmax_pcap_%d", fund)] = map[string]uint64{"walk_proofs": 13, "refund": got, "pcap_room": lim, "inflow_e": in}
	}
}

// Sunset: owner only, after the claim window, only when no tag was credited for dorm epochs
func TestR35PoolV5Sunset(t *testing.T) {
	r := v5Start(t, "alice")
	e := plBase / plLen
	r.at(plBase + 1)
	r.w.must(r.sc, "Fund", "sponsor", 100000, nil, gtU("e", e))
	pot := r.u(fmt.Sprintf("P%d", e))
	r.at((e+5)*plLen + plGrace - 1)
	r.w.mustFail(r.sc, "Sunset", "owner", 0, nil, "claim window still open", gtU("e", e))
	r.at((e+5)*plLen + plGrace)
	r.w.mustFail(r.sc, "Sunset", "owner", 0, nil, "dormant only after dorm epochs", gtU("e", e))
	r.at((e + 32) * plLen)
	r.w.mustFail(r.sc, "Sunset", "alice", 0, nil, "owner only", gtU("e", e))
	r.w.mustFail(r.sc, "Sunset", "owner", 1, nil, "no deposit", gtU("e", e))
	before := r.w.held(r.sc, crypto.ZEROHASH)
	r.w.must(r.sc, "Sunset", "owner", 0, nil, gtU("e", e))
	out := before - r.w.held(r.sc, crypto.ZEROHASH)
	if out != pot || r.u("outZ") != pot || r.u(fmt.Sprintf("Fz%d", e)) != pot || r.u(fmt.Sprintf("P%d", e)) != 0 {
		t.Fatalf("Sunset paid %d (outZ %d, Fz %d, P %d), want the pot %d", out, r.u("outZ"), r.u(fmt.Sprintf("Fz%d", e)), r.u(fmt.Sprintf("P%d", e)), pot)
	}
	r.w.mustFail(r.sc, "Sunset", "owner", 0, nil, "an empty pot", gtU("e", e))
	// dormant, but a pot whose own claim window is still open stays (a Fund into the current epoch)
	cur := (e + 32)
	r.w.must(r.sc, "Fund", "sponsor", 100000, nil, gtU("e", cur))
	r.w.mustFail(r.sc, "Sunset", "owner", 0, nil, "the pot's claim window is open", gtU("e", cur))
	r.conserve(e-1, cur+8)
	// a credit inside the dormancy window blocks Sunset again
	r2 := v5Start(t, "alice")
	tag := r2.w.poolTag("alice")
	r2.at(plBase + 1)
	r2.w.must(r2.sc, "Fund", "sponsor", 100000, nil, gtU("e", e))
	ec := e + 3
	h0 := ec*plLen + 10
	r2.blk(h0 - 1)
	r2.blk(h0, tag)
	r2.blk(h0 + 1)
	r2.anchorAt(h0+1, "alice")
	r2.walk("alice", h0+1, h0, h0+2)
	r2.at((e + 32) * plLen)
	r2.w.mustFail(r2.sc, "Sunset", "owner", 0, nil, "credited 29 epochs ago (< dorm 32)", gtU("e", e))
	r2.at((ec + 32) * plLen)
	r2.w.must(r2.sc, "Sunset", "owner", 0, nil, gtU("e", e))
	v5Rec["sunset"] = map[string]uint64{"pot": pot, "dorm": 32}
}

// The 10,000 weight base: a lock of 17,146 (the R34 sizing surplus) on the 2,000 tier boosts v5 credit by 85 / 10,000;
// v4's 100 base floors the same boost to 0 (GT-B146: an O9 lock exercise at the surplus is transfer-free on v4)
func TestR35PoolV5FineWeights(t *testing.T) {
	r := v5Start(t, "alice")
	tag := r.w.poolTag("alice")
	e := plBase / plLen
	r.at(plBase + 1)
	r.w.must(r.sc, "Lock", "alice", 17146, nil, gtU("T", 2000))
	h0 := plBase + plLen + 20 // >= since + epochlen: the stake is mature
	r.blk(h0 - 1)
	r.blk(h0, tag)
	r.blk(h0 + 1)
	r.anchorAt(h0+1, "alice")
	r.walk("alice", h0+1, h0, h0+2)
	got := r.u(fmt.Sprintf("W%d_%s", e+1, tag))
	// s = 10000 * 17146 / 500000 = 342; remaining ul - h = 2000 - (h0 - plBase - 1) <= 2000 -> tierf 25; 342 * 25 / 100 = 85
	if got != 10085 {
		t.Fatalf("v5 weight %d, want 10085", got)
	}
	v4 := 100 + (100*17146/500000)*25/100
	if v4 != 100 {
		t.Fatalf("v4 model weight %d, want 100 (the floor)", v4)
	}
	v5Rec["fine_weights"] = map[string]uint64{"lock": 17146, "tier": 2000, "v5_weight": got, "v5_base": 10000, "v4_weight": uint64(v4), "v4_base": 100}
}

// TestR35PoolV5ZRecord writes the scenarios of the tests above (run them in one go test call) to GT_V5_SIM_OUT
func TestR35PoolV5ZRecord(t *testing.T) {
	out := os.Getenv("GT_V5_SIM_OUT")
	if out == "" {
		t.Skip("GT_V5_SIM_OUT not set")
	}
	b, _ := json.MarshalIndent(map[string]interface{}{"contract": "gametheory/contracts/r35/gt_pool_v5.bas", "installed": false,
		"network": "dvm-simulator", "pfee": v5PF, "S": v5S, "scenarios": v5Rec}, "", " ")
	if err := os.WriteFile(out, b, 0o644); err != nil {
		t.Fatalf("write %s: %v", out, err)
	}
}
