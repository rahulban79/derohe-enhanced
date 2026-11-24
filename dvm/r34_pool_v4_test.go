package dvm

// R34 WS5 (D-GT-53, GT-B78/79): the gt_pool v4 suite (gametheory/contracts/r34/gt_pool_v4.bas; D-21 non-consensus:
// tests only, no DVM semantics or gas change). v4 changes four entrypoints of v3 and adds one helper:
//   Initialize(S)  S is an install argument (bounded 25,000..10^13 since R34c AP1-04), "lockh" is gone, "stk" and "lkb" start at 0, ver 4
//   Register       also stores ul_<tag> = 0
//   Lock(T)        T in {2,000; 8,000; 32,000; 128,000}: ul_<tag> = max(ul_<tag>, h + T) (extend-only), s += value,
//                  since = h (snap: the first Lock/Unlock of a block keeps the state in force before it, AP1-01), stk += value, lkb += (s + value)(ul' - h) - s * max(ul - h, 0)
//   Unlock         only from h >= ul_<tag>; returns s in full to the owner; stk -= s
//   credit         weight = 100 + min(100 s / S, 100) * tierf(ul, h) / 100, tierf = 100 / 75 / 50 / 25 while the
//                  remaining commitment ul - h is > 32,000 / > 8,000 / > 2,000 / > 0, and 0 from h >= ul; for a block
//                  h <= since (a Lock/Unlock at or after h) it reads the snapshot ps_/pul_/psince_ (R34c AP1-01)
// Everything else is byte-identical to v3 (TestR34PoolV4ProofPathsIdentical). The v3 model of r34_pool_v3_test.go
// runs next to the contract with the v4 rules, after EVERY call: conservation, provenance, smoothing, cap, burn locked,
// credits, and the v4 identities stk == sum s_<tag>, lkb == sum of the model's increments, ul_ extend-only.

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/deroproject/derohe/config"
	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
)

var p4Tiers = []uint64{2000, 8000, 32000, 128000}

// p4TransferBound is 3 - 2*sqrt(2): the largest share of a pot a weight-2 member can take from weight-1 work,
// max over a of 2a/(1+a) - a, reached at a = sqrt(2) - 1.
var p4TransferBound = 3 - 2*math.Sqrt2

func gtCodeV4(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../gametheory/contracts/r34/gt_pool_v4.bas")
	if err != nil {
		t.Fatalf("read v4: %v", err)
	}
	return string(b)
}

// p4InstallArgs installs v4 exactly as a wallet install tx does (rpc_transfer.go: the caller's sc_rpc arguments, then
// SC_ACTION and SC_CODE), with the storage-gas cap as the limit. withS false leaves S out.
func p4InstallArgs(w *gtWorld, owner string, S uint64, withS bool) (crypto.Hash, uint64, uint64, error) {
	code := gtCodeV4(w.t)
	a := rpc.Arguments{}
	if withS {
		a = append(a, gtU("S", S))
	}
	a = append(a, gtInstallSCDATA(code)...)
	return w.s.SCInstall(code, map[crypto.Hash]uint64{}, a, w.addr[owner], config.MAX_STORAGE_GAS_ATOMIC_UNITS)
}

func p4Install(w *gtWorld, owner string, S uint64) crypto.Hash {
	w.t.Helper()
	scid, gc, gs, err := p4InstallArgs(w, owner, S, true)
	if err != nil {
		w.t.Fatalf("install v4 (S %d): %v", S, err)
	}
	w.note("gt_pool_v4.bas:Initialize", gc, gs)
	w.owners[scid] = "gt_pool_v4.bas"
	return scid
}

func p4Tierf(ul, h uint64) uint64 {
	if ul <= h {
		return 0
	}
	switch r := ul - h; {
	case r > 32000:
		return 100
	case r > 8000:
		return 75
	case r > 2000:
		return 50
	}
	return 25
}

type p4LockRec struct {
	Who      string `json:"who"`
	H        uint64 `json:"h"`
	T        uint64 `json:"T"`
	Dep      uint64 `json:"deposit"`
	OK       bool   `json:"ok"`
	ULBefore uint64 `json:"ul_before"`
	ULAfter  uint64 `json:"ul_after"`
	SBefore  uint64 `json:"s_before"`
	SAfter   uint64 `json:"s_after"`
	Inc      uint64 `json:"lkb_increment"`
}

type p4Run struct {
	*p3Run
	S        uint64
	ul       map[string]uint64    // by tag
	snapS    map[string][3]uint64 // by tag: ps_, pul_, psince_ (R34c AP1-01: the state before the last Lock/Unlock block)
	stk, lkb uint64
	locks    []p4LockRec
	unlocks  []map[string]interface{}
	weights  []map[string]interface{} // per credited miniblock group: who, h, wt, f
	proofH   map[uint64]uint64        // proven height -> the height its proof executed at (pool_audit history)
	// R34c AP2-01: miniblocks of a member registered after h + grace, which a (delayed) proof of h treats as a
	// non-member's (credit line 35, the same bound as Late line 85)
	rhRefused int
}

func p4Start(t *testing.T, seed int64, S uint64, names ...string) *p4Run {
	r3 := p3Start(t, seed, names...) // a v3 run: its world, chain and model; the v4 pool replaces its contract
	w := r3.w
	sc := p4Install(w, "owner", S)
	r3.sc = sc
	r3.l = vNewLedger(t, w, sc)
	r3.v4 = true
	return &p4Run{p3Run: r3, S: S, ul: map[string]uint64{}, snapS: map[string][3]uint64{}, proofH: map[uint64]uint64{}}
}

// check4: the v3 invariants (conservation with stakes, provenance, smoothing, burn) plus the v4 identities
func (r *p4Run) check4() {
	r.t.Helper()
	r.check()
	var sum uint64
	for tag, m := range r.mem {
		if got := r.w.readU(r.sc, "s_"+tag); got != m.s {
			r.t.Fatalf("s_%s = %d, model %d", tag, got, m.s)
		}
		if got := r.w.readU(r.sc, "ul_"+tag); got != r.ul[tag] {
			r.t.Fatalf("ul_%s = %d, model %d", tag, got, r.ul[tag])
		}
		sum += m.s
	}
	if sum != r.stk || r.w.readU(r.sc, "stk") != r.stk {
		r.t.Fatalf("INVARIANT FAILS (stk): stk %d, model %d, sum s_ %d", r.w.readU(r.sc, "stk"), r.stk, sum)
	}
	if got := r.w.readU(r.sc, "lkb"); got != r.lkb {
		r.t.Fatalf("INVARIANT FAILS (lkb): lkb %d, model %d", got, r.lkb)
	}
}

func p4ValidTier(T uint64) bool {
	for _, x := range p4Tiers {
		if T == x {
			return true
		}
	}
	return false
}

// lock4 mirrors v4 Lock(T)
func (r *p4Run) lock4(u string, dep, T uint64) bool {
	r.t.Helper()
	m := r.byName[u]
	ok := dep > 0 && p4ValidTier(T) && m != nil && m.s+dep <= plPmax
	rec := p4LockRec{Who: u, H: r.H, T: T, Dep: dep}
	var nu, inc uint64
	if m != nil {
		rec.ULBefore, rec.SBefore = r.ul[m.tag], m.s
	}
	if ok {
		u0 := r.ul[m.tag]
		if u0 < r.H {
			u0 = r.H
		}
		old := m.s * (u0 - r.H)
		nu = u0
		if nu < r.H+T {
			nu = r.H + T
		}
		inc = (m.s+dep)*(nu-r.H) - old
		if r.lkb+inc < inc {
			ok = false
		}
	}
	r.l.do(ok, "Lock", u, dep, nil, nil, gtU("T", T))
	rec.OK = ok
	if ok {
		if nu < r.ul[m.tag] {
			r.t.Fatalf("INVARIANT FAILS (extend-only): ul %d -> %d", r.ul[m.tag], nu)
		}
		r.snap4(m)
		m.s += dep
		r.ul[m.tag] = nu
		r.stk += dep
		r.lkb += inc
		rec.ULAfter, rec.SAfter, rec.Inc = nu, m.s, inc
		r.l.loss[u] += 0 // stake is a deposit the owner gets back: neither loss nor award
	}
	r.locks = append(r.locks, rec)
	r.check4()
	return ok
}

// unlock4 mirrors v4 Unlock: only from h >= ul, the whole stake to its owner
func (r *p4Run) unlock4(u string) bool {
	r.t.Helper()
	m := r.byName[u]
	ok := m != nil && m.s > 0 && r.H >= r.ul[m.tag]
	var pay map[string]uint64
	amt := uint64(0)
	if ok {
		amt = m.s
		pay = map[string]uint64{u: m.s}
	}
	burned := r.w.readU(r.sc, "burned")
	r.l.do(ok, "Unlock", u, 0, nil, pay)
	if ok {
		r.snap4(m)
		m.s = 0
		r.stk -= amt
	}
	if r.w.readU(r.sc, "burned") != burned {
		r.t.Fatalf("INVARIANT FAILS (no burn on Unlock): burned %d -> %d", burned, r.w.readU(r.sc, "burned"))
	}
	ulv := uint64(0)
	if m != nil {
		ulv = r.ul[m.tag]
	}
	r.unlocks = append(r.unlocks, map[string]interface{}{"who": u, "h": r.H, "ul": ulv, "ok": ok, "returned": amt})
	r.check4()
	return ok
}

// snap4 mirrors v4 snap(t, h): the first Lock/Unlock of a block keeps the state in force before it (R34c AP1-01)
func (r *p4Run) snap4(m *plMember) {
	if m.since < r.H {
		r.snapS[m.tag] = [3]uint64{m.s, r.ul[m.tag], m.since}
	}
	m.since = r.H
}

// eff4 is the (s, ul, since) v4 credit() reads for a block h: the current values when the last Lock/Unlock was before
// h, else the snapshot (R34c AP1-01)
func (r *p4Run) eff4(m *plMember, h uint64) (s, ul, since uint64) {
	if m.since < h {
		return m.s, r.ul[m.tag], m.since
	}
	x := r.snapS[m.tag]
	return x[0], x[1], x[2]
}

// credit4 mirrors v4 credit(): boost min(100 s / S, 100) after one epoch of maturity, scaled by the tier factor
func (r *p4Run) credit4(m *plMember, h uint64) uint64 {
	e := h / plLen
	wt := uint64(100)
	s, ul, since := r.eff4(m, h)
	if s > 0 && since+plLen <= h {
		wt += vMin(100*s/r.S, 100) * p4Tierf(ul, h) / 100
	}
	if wt > 200 {
		r.t.Fatalf("INVARIANT FAILS (weight <= 200): %d", wt)
	}
	k := plKey(e, m.tag)
	r.W[k] += wt
	r.wc[k]++
	r.TW[e] += wt
	r.credits++
	return wt
}

// prove4 is p3Run.prove with the v4 credit (the proof path itself is v3's, byte for byte)
func (r *p4Run) prove4(prover string, h uint64, parent, wrongNtx, chunk bool) {
	r.t.Helper()
	b := r.ch.b[h]
	e := h / plLen
	chunk = chunk && len(b.raw) <= 704
	ok := !r.pr[h] && r.H < (e+1)*plLen+plGrace && !wrongNtx
	if parent {
		ok = ok && r.pr[h+1]
	} else {
		ok = ok && h < r.H && r.anch[h]
	}
	ntx := b.ntx
	if wrongNtx {
		ntx++
	}
	pay := map[string]uint64{}
	if ok {
		flags, khs := plDecode(r.t, b.raw)
		n := 0
		per := map[string]uint64{}
		for i, f := range flags {
			r.kcount[plKey(e, khs[i])]++
			r.kn[e]++
			if c := r.kcount[plKey(e, khs[i])]; c > r.km[e] {
				r.km[e] = c
			}
			if m := r.mem[f]; m != nil && r.rh[m.tag] <= h+plGrace { // v4 AP2-01: registered by h + grace
				per[m.name] = r.credit4(m, h)
				n++
			} else {
				if m != nil {
					r.rhRefused++
				}
				r.unk[h] = append(r.unk[h], f)
			}
		}
		whos := make([]string, 0, len(per)) // sorted: the pre-flight record is byte-stable across runs
		for who := range per {
			whos = append(whos, who)
		}
		sort.Strings(whos)
		for _, who := range whos {
			wt := per[who]
			m := r.byName[who]
			s, ul, since := r.eff4(m, h)
			r.weights = append(r.weights, map[string]interface{}{"who": who, "h": h, "ph": r.H, "wt": wt, "f": p4Tierf(ul, h),
				"s": s, "mature": s > 0 && since+plLen <= h, "remaining": int64(ul) - int64(h)})
		}
		pf := fmt.Sprintf("Fp%d", e)
		in := r.F[fmt.Sprintf("Ff%d", e)] + r.F[fmt.Sprintf("Fs%d", e)] + r.F[fmt.Sprintf("Fr%d", e)]
		if n > 0 && r.byName[prover] != nil && r.P[e] >= plPfee && r.F[pf]+plPfee <= in*p3Pcap/100 {
			r.P[e] -= plPfee
			r.F[pf] += plPfee
			r.outP += plPfee
			pay[prover] = plPfee
			r.l.award[prover] += plPfee
		}
		r.pr[h] = true
		r.proofH[h] = r.H
	}
	var blid crypto.Hash
	blid[0], blid[1], blid[2] = 0x74, byte(r.H), byte(r.H>>8)
	entry := "ProveBlock"
	if parent {
		entry = "ProveParent"
	}
	if chunk {
		r.chunks++
		r.doAt(ok, blid, entry+"C", prover, pay, p3ChunkArgs(h, ntx, b.raw)...)
	} else {
		r.doAt(ok, blid, entry, prover, pay, gtU("h", h), gtS("hx", b.hx), gtU("ntx", ntx))
	}
	if ok {
		for _, m := range r.mem {
			k := plKey(e, m.tag)
			if got, _ := r.w.vOptU(r.sc, "W"+k); got != r.W[k] {
				r.t.Fatalf("W%s = %d, model %d", k, got, r.W[k])
			}
			if got, _ := r.w.vOptU(r.sc, "w"+k); got != r.wc[k] {
				r.t.Fatalf("w%s = %d, model %d", k, got, r.wc[k])
			}
		}
		if got, _ := r.w.vOptU(r.sc, fmt.Sprintf("TW%d", e)); got != r.TW[e] {
			r.t.Fatalf("TW%d = %d, model %d", e, got, r.TW[e])
		}
	}
	r.check4()
}

func (r *p4Run) late4(u string, h uint64) {
	r.t.Helper()
	m := r.byName[u]
	e := h / plLen
	n := 0
	if m != nil {
		for _, f := range r.unk[h] {
			if f == m.tag {
				n++
			}
		}
	}
	ok := m != nil && n > 0 && !r.late[fmt.Sprintf("%d_%s", h, m.tag)] && r.H < (e+1)*plLen+plGrace
	ok = ok && r.rh[m.tag] <= h+plGrace // v4 PA-03: Late only for a member registered by h + grace
	r.l.do(ok, "Late", u, 0, nil, nil, gtU("h", h))
	if ok {
		for i := 0; i < n; i++ {
			r.credit4(m, h)
		}
		r.late[fmt.Sprintf("%d_%s", h, m.tag)] = true
		if got := r.w.readU(r.sc, "W"+plKey(e, m.tag)); got != r.W[plKey(e, m.tag)] {
			r.t.Fatalf("late W = %d, model %d", got, r.W[plKey(e, m.tag)])
		}
	}
	r.check4()
}

// claim4 is the v3 claim plus: no burn on Claim
func (r *p4Run) claim4(u string, e uint64) {
	r.t.Helper()
	b := r.w.readU(r.sc, "burned")
	r.claim(u, e)
	if r.w.readU(r.sc, "burned") != b {
		r.t.Fatalf("INVARIANT FAILS (no burn on Claim): burned %d -> %d", b, r.w.readU(r.sc, "burned"))
	}
	r.check4()
}

// block puts one synthesized block at height h (tip = the block below when known) with the given tags
func (r *p4Run) block(h uint64, tags []string) {
	tip := make([]byte, 32)
	if pb := r.ch.b[h-1]; pb != nil {
		copy(tip, pb.id[:])
	}
	fin := make([]bool, 10)
	fin[9] = true
	t10 := append(append([]string{}, tags...), make([]string, 10)...)[:10]
	for i := range t10 {
		if t10[i] == "" {
			t10[i] = "0100000000000000"
		}
	}
	r.ch.b[h] = p3Synth(r.t, r.ch.base[0], h, t10, []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, fin, tip, 0)
	if h > r.ch.top {
		r.ch.top = h
	}
}

// proveOne anchors block h (synthesized with tags) at h and proves it at h + 1; returns the W delta per member
func (r *p4Run) proveOne(h uint64, tags []string) map[string]uint64 {
	r.t.Helper()
	r.at(h)
	r.block(h, tags)
	before := map[string]uint64{}
	for n, m := range r.byName {
		before[n] = r.W[plKey(h/plLen, m.tag)]
	}
	r.anchor("prover")
	r.at(h + 1)
	r.prove4("prover", h, false, false, false)
	out := map[string]uint64{}
	for n, m := range r.byName {
		if d := r.W[plKey(h/plLen, m.tag)] - before[n]; d > 0 {
			out[n] = d
		}
	}
	return out
}

func p4Tags(tag string, n int, other string) []string {
	out := make([]string, 9)
	for i := range out {
		if i < n {
			out[i] = tag
		} else {
			out[i] = other
		}
	}
	return out
}

// ---------------------------------------------------------------------------------------------------------- tests

func TestR34PoolV4InstallAndBounds(t *testing.T) {
	w := gtNew(t, "owner")
	w.at(plBase)
	for _, c := range []struct {
		S    uint64
		with bool
		ok   bool
	}{{0, true, false}, {plPmax + 1, true, false}, {100000, false, false}, {1, true, false}, {24999, true, false}, // R34c AP1-04: S >= 25,000
		{25000, true, true}, {plPmax, true, true}, {100000, true, true}} {
		scid, _, gs, err := p4InstallArgs(w, "owner", c.S, c.with)
		if (err == nil) != c.ok {
			t.Fatalf("install S %d (given %v): err %v, want ok %v", c.S, c.with, err, c.ok)
		}
		if err == nil {
			if w.readU(scid, "S") != c.S || w.readU(scid, "ver") != 4 || w.readU(scid, "stk") != 0 || w.readU(scid, "lkb") != 0 {
				t.Fatalf("Initialize stores")
			}
			if w.read(scid, "lockh") != nil {
				t.Fatalf("v4 must not store lockh (the unlock height is ul_<tag>)")
			}
			if gs > r34InstallTarget["r34/gt_pool_v4.bas"] {
				t.Fatalf("install storage gas %d above the target %d", gs, r34InstallTarget["r34/gt_pool_v4.bas"])
			}
			t.Logf("S %14d: install storage gas %d (target %d, cap %d)", c.S, gs, r34InstallTarget["r34/gt_pool_v4.bas"], config.MAX_STORAGE_GAS_ATOMIC_UNITS)
		}
	}
	scid := p4Install(w, "owner", 100000)
	w.mustFail(scid, "Initialize", "owner", 0, nil, "runs once", gtU("S", 5))
}

// the four tiers, invalid T, extend-only, maturity restart on every Lock, f = 0 from ul, decay across every boundary
func TestR34PoolV4TiersDecayExpiry(t *testing.T) {
	S := uint64(100000)
	r := p4Start(t, 1, S, "alice", "bob", "eve")
	r.register("alice", plFee)
	r.register("bob", plFee)
	ta, tb := r.w.poolTag("alice"), r.w.poolTag("bob")
	for _, bad := range []uint64{0, 1999, 2001, 4000, 64000, 128001, 1 << 40} {
		if r.lock4("alice", S, bad) {
			t.Fatalf("Lock(T %d) accepted", bad)
		}
	}
	if r.lock4("alice", 0, 2000) || r.lock4("eve", S, 2000) {
		t.Fatalf("Lock without deposit / by a non-member accepted")
	}
	h0 := r.H
	if !r.lock4("alice", S, 128000) {
		t.Fatalf("Lock 128000 refused")
	}
	ul := h0 + 128000
	r.at(h0 + 10)
	r.lock4("alice", 1, 2000) // a shorter tier never shortens the commitment
	if r.ul[ta] != ul {
		t.Fatalf("INVARIANT FAILS (extend-only): ul %d, want %d", r.ul[ta], ul)
	}
	since := r.H
	// weight by remaining commitment r = ul - h (stake >= S: boost 100 before the tier factor)
	cases := []struct {
		r  int64
		wt uint64
	}{{int64(ul - (since + plLen)), 200}, {32001, 200}, {32000, 175}, {8001, 175}, {8000, 150}, {2001, 150}, {2000, 125}, {1, 125}, {0, 100}, {-7, 100}}
	for _, c := range cases {
		h := uint64(int64(ul) - c.r)
		d := r.proveOne(h, p4Tags(ta, 9, tb))
		if d["alice"] != 9*c.wt || d["bob"] != 0 {
			t.Fatalf("remaining %d (h %d): alice W += %d, want 9 x %d (f %d)", c.r, h, d["alice"], c.wt, p4Tierf(ul, h))
		}
		t.Logf("remaining %6d: weight %d per miniblock (f %3d)", c.r, c.wt, p4Tierf(ul, h))
	}
	// a Lock restarts maturity: no boost for blocks within one epoch after it, even with a longer commitment
	r.at(ul + 50)
	if r.unlock4("bob") {
		t.Fatalf("Unlock with no stake accepted")
	}
	r.lock4("bob", S, 8000)
	hb := r.H
	if d := r.proveOne(hb+plLen-1, p4Tags(tb, 9, ta)); d["bob"] != 900 {
		t.Fatalf("immature stake boosted: %d", d["bob"])
	}
	if d := r.proveOne(hb+plLen, p4Tags(tb, 9, ta)); d["bob"] != 9*150 {
		t.Fatalf("matured 8000-tier stake (remaining 7600): %d, want 1350", d["bob"])
	}
	// half the saturating stake: boost 50 x f
	r.at(r.H + 3*plLen)
	r.unlock4("alice")
	r.lock4("alice", S/2, 32000)
	ha := r.H
	if d := r.proveOne(ha+plLen+1, p4Tags(ta, 9, tb)); d["alice"] != 9*(100+50*75/100) {
		t.Fatalf("half stake, 32000 tier: %d", d["alice"])
	}
}

// Unlock is refused before ul, accepted from ul, returns the stake exactly, once, only to the owner; no burn
func TestR34PoolV4UnlockRules(t *testing.T) {
	S := uint64(100000)
	r := p4Start(t, 2, S, "alice", "bob")
	r.register("alice", plFee)
	r.register("bob", plFee)
	for i, T := range p4Tiers {
		dep := S*uint64(i+1) + 17
		h0 := r.H
		if !r.lock4("alice", dep, T) {
			t.Fatalf("lock %d", T)
		}
		ul := r.ul[r.w.poolTag("alice")]
		if ul != h0+T {
			t.Fatalf("ul %d, want %d", ul, h0+T)
		}
		r.at(ul - 1)
		if r.unlock4("alice") {
			t.Fatalf("Unlock at ul - 1 accepted (tier %d)", T)
		}
		if r.unlock4("bob") {
			t.Fatalf("Unlock by a member without stake accepted")
		}
		r.at(ul)
		if !r.unlock4("alice") {
			t.Fatalf("Unlock at ul refused (tier %d)", T)
		}
		if r.unlock4("alice") {
			t.Fatalf("second Unlock accepted")
		}
		r.at(r.H + 3)
	}
	r.l.balances("alice") // received == deposited stakes exactly (the entry fee is the only loss)
	if r.stk != 0 || r.w.readU(r.sc, "stk") != 0 {
		t.Fatalf("stk after every unlock: %d", r.w.readU(r.sc, "stk"))
	}
	if l := r.w.readU(r.sc, "lkb"); l == 0 {
		t.Fatalf("lkb is cumulative and stays: %d", l)
	}
}

// the weight a full boost moves: W_A / TW - work share <= 3 - 2 sqrt 2 for every tier, stake and work share
func TestR34PoolV4TierTransfer(t *testing.T) {
	S := uint64(100000)
	worst := 0.0
	for _, T := range p4Tiers {
		for _, stake := range []uint64{S / 4, S, 3 * S} {
			for a := 1; a <= 8; a++ {
				r := p4Start(t, 3, S, "a", "b1", "b2", "b3")
				for _, n := range []string{"a", "b1", "b2", "b3"} {
					r.register(n, plFee)
				}
				r.lock4("a", stake, T)
				e := r.H/plLen + 2
				ta := r.w.poolTag("a")
				for k := uint64(0); k < 3; k++ {
					tags := p4Tags(ta, a, "")
					for i := a; i < 9; i++ {
						tags[i] = r.w.poolTag([]string{"b1", "b2", "b3"}[i%3])
					}
					r.proveOne(e*plLen+10+k, tags)
				}
				k := plKey(e, ta)
				share := float64(r.w.readU(r.sc, "W"+k)) / float64(r.w.readU(r.sc, fmt.Sprintf("TW%d", e)))
				work := float64(r.w.readU(r.sc, "w"+k)) / 27
				tr := share - work
				if tr > worst {
					worst = tr
				}
				if tr > p4TransferBound+1e-12 {
					t.Fatalf("INVARIANT FAILS (tier transfer): T %d stake %d a %d/9: transfer %.6f > %.6f", T, stake, a, tr, p4TransferBound)
				}
			}
		}
	}
	t.Logf("largest transfer over 4 tiers x 3 stakes x 8 work shares: %.6f (bound 3 - 2 sqrt 2 = %.6f)", worst, p4TransferBound)
	if worst < 0.17 {
		t.Fatalf("the grid did not reach the bound's neighbourhood (%.4f): the test lost its power", worst)
	}
}

// split-neutral: the same work and stake on one identity or split over two never weighs (and so pays) more
func TestR34PoolV4SplitNeutral(t *testing.T) {
	S := uint64(100000)
	run := func(split bool, stake, T uint64, share int, uneven bool) (uint64, uint64, bool) {
		names := []string{"a1", "a2", "o1", "o2", "o3", "o4", "o5", "o6", "o7", "o8"}
		r := p4Start(t, 4, S, names...)
		for _, n := range names {
			r.register(n, plFee)
		}
		switch {
		case !split:
			r.lock4("a1", stake, T)
		case uneven:
			r.lock4("a1", stake, T) // all stake on one identity, work over both
		default:
			r.lock4("a1", stake/2+stake%2, T)
			r.lock4("a2", stake/2, T)
		}
		e := r.H/plLen + 2
		r.fund("sponsor", e, 5000000)
		t1, t2 := r.w.poolTag("a1"), r.w.poolTag("a2")
		for k := uint64(0); k < 3; k++ {
			tags := make([]string, 9)
			for i := range tags {
				if i < share {
					tags[i] = t1
					if split && (i+int(k))%2 == 1 {
						tags[i] = t2
					}
				} else {
					tags[i] = r.w.poolTag(names[2+i%8])
				}
			}
			r.proveOne(e*plLen+20+k, tags)
		}
		W := r.W[plKey(e, t1)] + r.W[plKey(e, t2)]
		r.at((e+1)*plLen + plGrace)
		var pay uint64
		capped := false
		for _, n := range []string{"a1", "a2"} {
			k := plKey(e, r.w.poolTag(n))
			if _, ok := r.W[k]; ok {
				r.claim4(n, e)
				pay += r.w.readU(r.sc, "c"+k)
				capped = capped || r.P0[e]*r.W[k]/r.TW[e] > r.P0[e]*plCap/100
			}
		}
		return W, pay, capped
	}
	n, paid := 0, 0
	for _, T := range p4Tiers {
		for _, stake := range []uint64{S / 3, S, 2 * S, 5 * S} {
			for _, share := range []int{1, 2, 3} {
				w1, p1, capped := run(false, stake, T, share, false)
				for _, uneven := range []bool{false, true} {
					w2, p2, _ := run(true, stake, T, share, uneven)
					if w2 > w1 {
						t.Fatalf("INVARIANT FAILS (split-neutral weight): T %d stake %d share %d uneven %v: split W %d > one W %d", T, stake, share, uneven, w2, w1)
					}
					n++
					if capped { // above the 30 % cap a second identity adds a second cap: the documented v3 limit, unchanged
						continue
					}
					if p2 > p1 {
						t.Fatalf("INVARIANT FAILS (split-neutral pay): T %d stake %d share %d uneven %v: split pays %d > one %d", T, stake, share, uneven, p2, p1)
					}
					paid++
				}
			}
		}
	}
	t.Logf("%d split cases never weigh more than one identity; %d of them under the cap never pay more", n, paid)
	if paid < 16 {
		t.Fatalf("only %d pay cases under the cap", paid)
	}
}

// a stake without credited work earns nothing; the 30 % cap holds with a full boost; no burn on Claim
func TestR34PoolV4StakeNoWorkAndCap(t *testing.T) {
	S := uint64(100000)
	r := p4Start(t, 5, S, "rich", "miner", "solo")
	for _, n := range []string{"rich", "miner", "solo"} {
		r.register(n, plFee)
	}
	r.lock4("rich", 50*S, 128000) // locks a lot, mines nothing
	r.lock4("solo", S, 128000)    // full boost and nearly all the work
	e := r.H/plLen + 2
	r.fund("sponsor", e, 9000000)
	ts, tm := r.w.poolTag("solo"), r.w.poolTag("miner")
	for k := uint64(0); k < 4; k++ {
		r.proveOne(e*plLen+30+k, p4Tags(ts, 8, tm))
	}
	r.at((e+1)*plLen + plGrace)
	r.claim("rich", e) // the model predicts the revert: rich has no W key
	if r.w.vExists(r.sc, "c"+plKey(e, r.w.poolTag("rich"))) {
		t.Fatalf("a stake without credits was paid")
	}
	r.claim4("solo", e)
	P0 := r.w.readU(r.sc, fmt.Sprintf("P0_%d", e))
	c := r.w.readU(r.sc, "c"+plKey(e, ts))
	if c != P0*plCap/100 {
		t.Fatalf("full boost with 8/9 of the work: claim %d, want the cap %d", c, P0*plCap/100)
	}
	r.claim4("miner", e)
	if r.l.award["rich"] != 0 {
		t.Fatalf("rich was awarded %d", r.l.award["rich"])
	}
}

// lkb never wraps: the Lock that would overflow it is refused and keeps nothing
func TestR34PoolV4LkbOverflowRefused(t *testing.T) {
	names := []string{}
	for i := 0; i < 15; i++ {
		names = append(names, fmt.Sprintf("w%d", i))
	}
	r := p4Start(t, 6, 100000, names...)
	for _, n := range names {
		r.register(n, plFee)
	}
	refused := 0
	for _, n := range names {
		if !r.lock4(n, plPmax, 128000) {
			refused++
		}
	}
	if refused != 1 || r.lkb != 14*plPmax*128000 {
		t.Fatalf("overflow guard: %d refused, lkb %d", refused, r.lkb)
	}
}

// v4 changes only Initialize, Register, Lock, Unlock, credit and adds tierf: every other function (every proof path,
// Late, Claim, Rollover, Fund, the burn) is byte-identical to the archived v3 source
func TestR34PoolV4ProofPathsIdentical(t *testing.T) {
	split := func(src string) map[string]string {
		out := map[string]string{}
		rx := regexp.MustCompile(`(?s)Function (\w+)\(.*?End Function`)
		for _, m := range rx.FindAllStringSubmatch(src, -1) {
			out[m[1]] = m[0]
		}
		return out
	}
	b3, err := os.ReadFile("../gametheory/contracts/r34/gt_pool_v3.bas")
	if err != nil {
		t.Fatal(err)
	}
	cur, _ := os.ReadFile("../gametheory/contracts/gt_pool.bas")
	if string(cur) != string(b3) {
		t.Fatalf("gametheory/contracts/r34/gt_pool_v3.bas is not the v3 source (gametheory/contracts/gt_pool.bas)")
	}
	v3, v4 := split(string(b3)), split(gtCodeV4(t))
	changed := map[string]bool{"Initialize": true, "Register": true, "Lock": true, "Unlock": true, "credit": true,
		// R34 GT-B47 revision: each of these differs from v3 by exactly the lines r34_pool_v4_ra_test.go names
		// (TestR34PoolV4RevisionDiffExact): pproc RA1-01, Rollover RA1-03, Late PA-03, SweepAsset RA1-05
		"pproc": true, "Rollover": true, "Late": true, "SweepAsset": true}
	same := []string{}
	for name, body := range v3 {
		nb, ok := v4[name]
		if !ok {
			t.Fatalf("v4 dropped %s", name)
		}
		if changed[name] {
			if nb == body {
				t.Fatalf("%s is listed as changed but is identical", name)
			}
			continue
		}
		if nb != body {
			t.Fatalf("INVARIANT FAILS (proof paths identical): %s differs from v3", name)
		}
		same = append(same, name)
	}
	for name := range v4 {
		if _, ok := v3[name]; !ok && !p4NewFunctions[name] {
			t.Fatalf("v4 adds an unexpected function %s", name)
		}
	}
	sort.Strings(same)
	for _, p := range []string{"ProveBlock", "ProveParent", "ProveBlockC", "ProveParentC", "isfinal", "census", "hexh", "Anchor", "Claim", "spread", "inflow", "Fund"} {
		if v4[p] != v3[p] {
			t.Fatalf("%s changed", p)
		}
	}
	t.Logf("%d functions byte-identical to v3: %s", len(same), strings.Join(same, ", "))
	// the burn: only inflow() adds to "burned", and only Register and Fund call inflow
	for name, body := range v4 {
		if name == "Initialize" {
			if !strings.Contains(body, `STORE("burned", 0)`) {
				t.Fatalf("Initialize must start burned at 0")
			}
			continue
		}
		if strings.Contains(body, `STORE("burned"`) && name != "inflow" {
			t.Fatalf("%s writes burned", name)
		}
		if strings.Contains(body, "inflow(") && name != "Register" && name != "Fund" && name != "inflow" {
			t.Fatalf("%s calls inflow (a burn path)", name)
		}
		for _, l := range strings.Split(body, "\n") {
			if strings.Contains(l, "SEND_DERO_TO_ADDRESS") && !strings.Contains(l, "SEND_DERO_TO_ADDRESS(SIGNER(),") {
				t.Fatalf("%s sends DERO to someone else than the caller: %s", name, l)
			}
		}
	}
	if strings.Contains(v4["Unlock"], "owner") || strings.Contains(v4["Lock"], "owner") {
		t.Fatalf("an owner path to stakes")
	}
}

// randomized: register, Lock(T) with valid and invalid tiers, top-ups, early and matured Unlocks, funding, mining,
// proofs (hex and chunks), Late, claims, rollovers; every v3 invariant and the v4 identities after every call
func TestR34PoolV4Random(t *testing.T) {
	for _, seed := range []int64{44, 4402} {
		t.Run(fmt.Sprintf("seed%d", seed), func(t *testing.T) {
			S := uint64(60000 + 40000*uint64(seed%2))
			members := []string{"alice", "bob", "carol", "dave"}
			r := p4Start(t, seed, S, append(members, "eve", "x")...)
			rng := r.rng
			pick := func(s ...string) string { return s[rng.Intn(len(s))] }
			tagPool := []string{"0100000000000000", r.w.poolTag("eve")}
			for _, m := range members {
				tagPool = append(tagPool, r.w.poolTag(m), r.w.poolTag(m))
			}
			r.gen(r.H, tagPool)
			for _, m := range members {
				r.register(m, plFee)
			}
			early, matured := 0, 0
			for step := 0; step < 700; step++ {
				if step == 350 { // R34c AP2-01: a block with eve's tag, proven after eve registered later than h + grace
					h0 := (r.H/plLen+1)*plLen + 5
					r.gen(h0-1, tagPool)
					r.at(h0)
					te := r.w.poolTag("eve")
					r.block(h0, []string{te, te, te, te, te, r.w.poolTag("alice")})
					r.anchor("prover")
					r.at(h0 + plGrace + 50)
					r.gen(r.H, tagPool)
					r.register("eve", plFee)
					before := r.rhRefused
					r.prove4("prover", h0, false, false, false)
					if r.rhRefused-before != 5 {
						t.Fatalf("AP2-01: %d of eve's 5 miniblocks refused", r.rhRefused-before)
					}
					r.late4("eve", h0) // refused: registered after h0 + grace (Late line 85 and credit line 35 agree)
				}
				r.at(r.H + uint64(rng.Intn(14)))
				r.gen(r.H, tagPool)
				cur := r.H / plLen
				switch a := rng.Intn(100); {
				case a < 6:
					r.fund(pick("sponsor", "x"), cur+uint64(rng.Intn(9)), uint64(1+rng.Intn(400000)))
				case a < 16:
					T := p4Tiers[rng.Intn(4)]
					if rng.Intn(8) == 0 {
						T = uint64(rng.Intn(130000))
					}
					dep := uint64(1 + rng.Intn(int(2*S)))
					if rng.Intn(10) == 0 {
						dep = 0
					}
					r.lock4(pick(append(members, "x")...), dep, T)
				case a < 21:
					u := pick(members...)
					m := r.byName[u]
					wasEarly := m.s > 0 && r.H < r.ul[m.tag]
					if r.unlock4(u) {
						matured++
					} else if wasEarly {
						early++
					}
				case a < 36:
					r.anchor(pick("prover", "x"))
				case a < 55:
					hs := []uint64{}
					for h := range r.anch {
						if !r.pr[h] {
							hs = append(hs, h)
						}
					}
					sort.Slice(hs, func(i, j int) bool { return hs[i] < hs[j] })
					if len(hs) > 0 {
						h := hs[rng.Intn(len(hs))]
						if r.ch.b[h] != nil {
							r.prove4(pick("prover", "carol", "alice", "x"), h, false, rng.Intn(25) == 0, rng.Intn(2) == 0)
						}
					}
				case a < 72:
					hs := []uint64{}
					for h := range r.pr {
						if !r.pr[h-1] && r.ch.b[h-1] != nil {
							hs = append(hs, h-1)
						}
					}
					sort.Slice(hs, func(i, j int) bool { return hs[i] < hs[j] })
					if len(hs) > 0 {
						r.prove4(pick("prover", "bob"), hs[rng.Intn(len(hs))], true, false, rng.Intn(2) == 0)
					}
				case a < 88:
					r.claim4(pick(append(members, "x")...), cur-uint64(rng.Intn(7)))
				default:
					r.rollover(pick("x", "eve"), cur-5-uint64(rng.Intn(4)))
					r.check4()
				}
			}
			// drain: claims, then every stake from its ul on, then rollovers; what stays is burned + open pots
			wk := []string{}
			for k := range r.W {
				wk = append(wk, k)
			}
			sort.Strings(wk)
			for _, k := range wk {
				var e uint64
				var tag string
				fmt.Sscanf(k, "%d_%s", &e, &tag)
				if !r.claimed[k] {
					if r.H < (e+1)*plLen+plGrace {
						r.at((e+1)*plLen + plGrace)
					}
					if r.H < (e+5)*plLen+plGrace {
						r.claim4(r.mem[tag].name, e)
					}
				}
			}
			var last uint64
			for _, u := range r.ul {
				if u > last {
					last = u
				}
			}
			if last > r.H {
				r.at(last)
			}
			for _, m := range members {
				if r.byName[m].s > 0 {
					if !r.unlock4(m) {
						t.Fatalf("matured Unlock refused at drain")
					}
					matured++
				}
			}
			for pass := 0; pass < 3; pass++ {
				es := []uint64{}
				for e, v := range r.P {
					if v > 0 && r.H >= (e+5)*plLen+plGrace {
						es = append(es, e)
					}
				}
				sort.Slice(es, func(i, j int) bool { return es[i] < es[j] })
				for _, e := range es {
					r.rollover("x", e)
				}
				r.at(r.H + 6*plLen + plGrace)
			}
			r.l.balances(r.names...)
			ok := 0
			for _, l := range r.locks {
				if l.OK {
					ok++
				}
			}
			t.Logf("seed %d (S %d): %d calls, %d locks (%d ok), %d early Unlocks refused, %d matured Unlocks, %d credits, %d member miniblocks refused by the h + grace bound (AP2-01), lkb %d, burned %d",
				seed, S, r.l.calls, len(r.locks), ok, early, matured, r.credits, r.rhRefused, r.lkb, r.burned)
			if r.credits == 0 || ok == 0 || early == 0 || matured == 0 || r.rhRefused == 0 {
				t.Fatalf("the sequence did not exercise credits / locks / early and matured Unlocks / the AP2-01 registration bound")
			}
			vGas(t, r.w, "gt_pool_v4.bas")
		})
	}
}

// D-GT-5 sim pre-flight of one full epoch on the DVM simulator: four tiers on four members (a small miner on the low
// tier), a member without stake, a top-up that only extends, an early-Unlock refusal, a matured Unlock, claims, and
// the record the KIT check (harness/gametheory/pool_v4.py --check) verifies independently. GT_V4_PREFLIGHT_OUT=<file>
// writes it (8-hex tag prefixes, names m1..m5, no address or key).
func TestR34PoolV4SimPreflight(t *testing.T) {
	S := uint64(100000) // the sim uses the v3 value of S; the mainnet S comes from the WS4 lock_leverage table
	names := []string{"m1", "m2", "m3", "m4", "m5"}
	r := p4Start(t, 7, S, names...)
	_, _, gsInstall, _ := p4InstallArgs(r.w, "owner", S, true)
	for _, n := range names {
		r.register(n, plFee)
	}
	plan := map[string][2]uint64{"m1": {S / 4, 2000}, "m2": {S, 8000}, "m3": {2 * S, 32000}, "m4": {S, 128000}}
	for _, n := range []string{"m1", "m2", "m3", "m4"} {
		r.lock4(n, plan[n][0], plan[n][1])
	}
	e := r.H/plLen + 2
	r.fund("sponsor", e, 1000000)
	ul2 := r.ul[r.w.poolTag("m2")]
	r.at(e*plLen - 50)
	r.lock4("m2", 1000, 2000) // top-up inside the 8000 commitment: extends nothing, restarts maturity
	if r.ul[r.w.poolTag("m2")] != ul2 {
		t.Fatalf("top-up moved ul")
	}
	tg := map[string]string{}
	for _, n := range names {
		tg[n] = r.w.poolTag(n)
	}
	mix := []string{tg["m1"], tg["m1"], tg["m2"], tg["m3"], tg["m3"], tg["m4"], tg["m4"], tg["m5"], tg["m5"]}
	for k := uint64(0); k < 6; k++ {
		r.proveOne(e*plLen+10+40*k, mix)
	}
	r.at(e*plLen + 300)
	if r.unlock4("m4") {
		t.Fatalf("early Unlock accepted")
	}
	r.at((e+1)*plLen + plGrace)
	claims := map[string]uint64{}
	for _, n := range names {
		r.claim4(n, e)
		claims[n] = r.w.readU(r.sc, "c"+plKey(e, tg[n]))
	}
	ul1 := r.ul[tg["m1"]]
	if r.H < ul1 {
		r.at(ul1)
	}
	if !r.unlock4("m1") {
		t.Fatalf("matured Unlock refused")
	}
	r.l.balances("m1", "m5")
	for _, n := range []string{"m2", "m3", "m4"} { // still locked: received + lost + stake held == deposited + awarded
		if r.l.recv[n]+r.l.loss[n]+r.byName[n].s != r.l.dep[n]+r.l.award[n] {
			t.Fatalf("INVARIANT FAILS (participant ledger with stake): %s", n)
		}
	}
	store := map[string]interface{}{"S": r.w.readU(r.sc, "S"), "stk": r.w.readU(r.sc, "stk"), "lkb": r.w.readU(r.sc, "lkb"),
		"ver": r.w.readU(r.sc, "ver"), "burned": r.w.readU(r.sc, "burned"), "epochlen": plLen,
		"TW": r.w.readU(r.sc, fmt.Sprintf("TW%d", e)), "P0": r.w.readU(r.sc, fmt.Sprintf("P0_%d", e)), "cap": plCap,
		"grace": r.w.readU(r.sc, "grace")} // R34c AP2-01: pool_v4.check_preflight checks rh <= h + grace per weight
	mem := map[string]interface{}{}
	for _, n := range names {
		m := r.byName[n]
		Wv, _ := r.w.vOptU(r.sc, "W"+plKey(e, m.tag))
		wv, _ := r.w.vOptU(r.sc, "w"+plKey(e, m.tag))
		mem[n] = map[string]interface{}{"tag8": m.tag[:8], "s": r.w.readU(r.sc, "s_"+m.tag), "ul": r.w.readU(r.sc, "ul_"+m.tag),
			"since": r.w.readU(r.sc, "since_"+m.tag), "W": Wv, "w": wv, "claim": claims[n], "label": "ours",
			"rh": r.w.readU(r.sc, "rh_"+m.tag)}
	}
	rec := map[string]interface{}{"kind": "gt_pool_v4_sim_preflight", "network": "sim (DVM simulator, dvm/r34_pool_v4_test.go)",
		"source": "gametheory/contracts/r34/gt_pool_v4.bas", "S_note": "sim S = the v3 value 100000; mainnet S from the WS4 lock_leverage table",
		"tiers": p4Tiers, "epoch": e, "install_storage_gas": gsInstall, "storage": store, "members": mem,
		"locks": r.locks, "unlocks": r.unlocks, "weights": r.weights, "transfer_bound": p4TransferBound,
		// B1/B2 (verifier, 2026-11-20): no r4 literal. pool_v4.check_preflight computes the neutrality from the members,
		// runs harness/gametheory/pool_audit.py on audit_input (full storage, proven blocks, lock history), and checks
		// the make-whole formula against the contract with r4_drill
		"audit_input": p4AuditInput(r, e), "r4_drill": p4OperatorDrill(t)}
	b, _ := json.MarshalIndent(rec, "", " ")
	for _, tag := range tg {
		if strings.Contains(string(b), tag) {
			t.Fatalf("the record holds a full 16-hex tag")
		}
	}
	if out := os.Getenv("GT_V4_PREFLIGHT_OUT"); out != "" {
		if err := os.WriteFile(out, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("pre-flight epoch %d: TW %v, claims %v, stk %v, lkb %v, install storage gas %d", e, store["TW"], claims, store["stk"], store["lkb"], gsInstall)
}

// CRIT-08 for v4: the worst cases of TestR34PoolV3GasBudget with every credited member holding a matured stake on a
// tier (the extra ul_ read and tierf call per credited miniblock), Lock with a top-up, Unlock, against the 10,000,000
// compute limit and the 20,000 storage gas a mainnet call can buy.
func TestR34PoolV4GasBudget(t *testing.T) {
	names := []string{}
	for i := 0; i < 9; i++ {
		names = append(names, fmt.Sprintf("m%d", i))
	}
	r := p4Start(t, 9, 100000, append(names, "late")...)
	w, sc := r.w, r.sc
	gas := map[string][2]uint64{}
	note := func(k string, gc, gs uint64, err error) {
		if err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		g := gas[k]
		if gc > g[0] {
			g[0] = gc
		}
		if gs > g[1] {
			g[1] = gs
		}
		gas[k] = g
	}
	callF := func(entry, who string, dero uint64, args ...rpc.Argument) {
		gc, gs, err := w.callFee(sc, entry, who, dero, 20000, args...)
		note("gt_pool_v4:"+entry, gc, gs, err)
	}
	tags := make([]string, 10)
	for i, n := range names {
		callF("Register", n, plFee)
		callF("Lock", n, 1000000, gtU("T", p4Tiers[i%4]))
		callF("Lock", n, 1, gtU("T", 128000)) // a top-up that extends
		tags[i] = w.poolTag(n)
	}
	tags[9] = "0000000000000000"
	note("gt_pool_v4:Initialize", w.gas["gt_pool_v4.bas:Initialize"][0], w.gas["gt_pool_v4.bas:Initialize"][1], nil)
	h := plBase + plLen + 10
	for i := uint64(0); i < p3K; i++ {
		callF("Fund", "sponsor", 1000000, gtU("e", h/plLen+i))
	}
	r.at(h)
	fin := make([]bool, 10)
	fin[9] = true
	run := func(entry string, blid crypto.Hash, at uint64, who string, args ...rpc.Argument) {
		gc, gs, err := w.runAt(sc, blid, at, entry, who, 20000, args...)
		note("gt_pool_v4:"+entry, gc, gs, err)
	}
	pb := p3Synth(t, r.ch.base[0], h-1, tags, []int{10, 11, 12, 13, 14, 15, 16, 17, 18, 19}, fin, make([]byte, 32), int(p3MaxTx))
	cb := p3Synth(t, r.ch.base[0], h, tags, []int{20, 21, 22, 23, 24, 25, 26, 27, 28, 29}, fin, pb.id[:], int(p3MaxTx))
	run("Anchor", cb.id, h, "prover")
	var later crypto.Hash
	later[0] = 0xb4
	run("ProveBlock", later, h+1, "m0", gtU("h", h), gtS("hx", cb.hx), gtU("ntx", cb.ntx))
	run("ProveParent", later, h+1, "m0", gtU("h", h-1), gtS("hx", pb.hx), gtU("ntx", pb.ntx))
	k := plKey(h/plLen, w.poolTag("m0"))
	if got := w.readU(sc, "W"+k); got != 2*200 { // m0 holds 10 x S on the 2000 tier topped up to 128000: f 100
		t.Fatalf("worst-case proof did not apply the boost: W%s = %d", k, got)
	}
	lt := w.poolTag("late")
	lts := []string{lt, lt, lt, lt, lt, lt, lt, lt, lt, lt}
	h2 := h + 20
	pc := p3Synth(t, r.ch.base[0], h2-1, lts, []int{30, 31, 32, 33, 34, 35, 36, 37, 38, 39}, fin, make([]byte, 32), 3)
	cc := p3Synth(t, r.ch.base[0], h2, lts, []int{40, 41, 42, 43, 44, 45, 46, 47, 48, 49}, fin, pc.id[:], 3)
	run("Anchor", cc.id, h2, "prover")
	run("ProveBlockC", later, h2+1, "m1", p3ChunkArgs(h2, cc.ntx, cc.raw)...)
	run("ProveParentC", later, h2+1, "m1", p3ChunkArgs(h2-1, pc.ntx, pc.raw)...)
	w.at(h2 + 2)
	callF("Register", "late", plFee)
	callF("Late", "late", 0, gtU("h", h2))
	w.at((h/plLen+1)*plLen + plGrace)
	for _, n := range names {
		callF("Claim", n, 0, gtU("e", h/plLen))
	}
	w.at(plBase + 128000 + 10)
	callF("Unlock", "m0", 0)
	// R34d AP3-03: the snapshot path (every member tops its lock up in the block after h) is the hex worst case
	sgc, sgs, sgc2, sgs2 := p4AP3HexSnapshot(t)
	note("gt_pool_v4:ProveBlock snapshot", sgc, sgs, nil)
	note("gt_pool_v4:ProveParent snapshot", sgc2, sgs2, nil)
	if sgc <= gas["gt_pool_v4:ProveBlock"][0] || sgs <= gas["gt_pool_v4:ProveBlock"][1] {
		t.Fatalf("AP3-03: the snapshot path (%d / %d) is not above the no-change worst case %v: the stated worst case is the larger", sgc, sgs, gas["gt_pool_v4:ProveBlock"])
	}
	// the sidecar states the measured worst case (gt_pool.md 'Worst-case gas'), so a stale figure fails here
	md, err := os.ReadFile("../gametheory/contracts/gt_pool.md")
	if err != nil {
		t.Fatalf("read gt_pool.md: %v", err)
	}
	flat := strings.ReplaceAll(string(md), "\n  ", " ")
	for _, want := range []string{"ProveBlock with 280 txs and 9 boosted members " + p4Commas(sgc) + " compute", p4Commas(sgs) + " storage",
		"ProveParent " + p4Commas(sgc2) + " / " + p4Commas(sgs2)} {
		if !strings.Contains(flat, want) {
			t.Fatalf("AP3-03: gt_pool.md does not state the measured hex worst case %q", want)
		}
	}
	keys := []string{}
	for k := range gas {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		g := gas[k]
		t.Logf("%-28s compute %8d %5.1f%%  storage %6d %5.1f%%", k, g[0], 100*float64(g[0])/float64(vComputeLimit), g[1], 100*float64(g[1])/float64(vStorageLimit))
		if g[0] >= vComputeLimit || g[1] > vStorageLimit {
			t.Errorf("INVARIANT FAILS (gas): %s compute %d storage %d", k, g[0], g[1])
		}
	}
}

// re-audit PV4-02: a commitment added after a block cannot boost that block. A member mines on an 8,000 lock, then
// extends to 128,000 (and tops up) before the block is proven: the proof applies no boost at all (maturity restarted),
// never the longer tier; a block mined one epoch after the extension gets the 128,000 factor.
func TestR34PoolV4NoRetroactiveExtension(t *testing.T) {
	S := uint64(100000)
	r := p4Start(t, 8, S, "alice", "bob")
	r.register("alice", plFee)
	r.register("bob", plFee)
	ta, tb := r.w.poolTag("alice"), r.w.poolTag("bob")
	r.lock4("alice", S, 8000)
	h := r.H + plLen + 5
	r.at(h)
	r.block(h, p4Tags(ta, 9, tb))
	r.anchor("prover")
	r.at(h + 1)
	r.lock4("alice", 1, 128000) // extend before the proof
	r.at(h + 2)
	r.prove4("prover", h, false, false, false)
	// R34c AP1-01: block h keeps the weight of the 8,000 lock in force at h (remaining 7,595: tier 50, 9 x 150); the
	// 128,000 extension made after h gives it nothing (it would weigh 9 x 200), and the top-up no longer removes the boost
	if got := r.W[plKey(h/plLen, ta)]; got != 9*150 {
		t.Fatalf("INVARIANT FAILS (no retroactive commitment, weight fixed at the block): W %d, want %d", got, 9*150)
	}
	if got := r.w.readU(r.sc, "W"+plKey(h/plLen, ta)); got != 9*150 {
		t.Fatalf("contract W %d, want %d", got, 9*150)
	}
	d := r.proveOne(h+1+plLen, p4Tags(ta, 9, tb))
	if d["alice"] != 1800 {
		t.Fatalf("matured extension: %d, want 1800", d["alice"])
	}
}
