package dvm

// R36 GT-B141 (lane L8): the gt_pool v5 INSTALL CANDIDATE gametheory/contracts/r36/gt_pool_v5.bas = the r35 design
// plus the fixes of the independent re-audit (gametheory/research/r36/audit-gt_pool_v5.md):
//   R36-P5-01  Claim 150: P * W / TW wrapped (mod 2^64) for P * W >= 2^64, reachable on the 10,000 weight base below the
//              10^13 pot cap; now P / TW * W + P % TW * W / TW (the exact floor of P W / TW while (P % TW) W < 2^64)
//   R36-P5-04  Initialize 17: PF <= 2,000 (was 20,000), so the walk-step allowance stays within L18's bound
// Tests only (D-21: no DVM semantics or gas change). The scenario tests rerun the r35 solo / two-member / Sunset paths
// on the r36 source, so the candidate keeps every r35 property.

import (
	"fmt"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/deroproject/derohe/config"
	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
)

const r36V5File = "../gametheory/contracts/r36/gt_pool_v5.bas"

func r36V5Code(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(r36V5File)
	if err != nil {
		t.Fatalf("read r36 v5: %v", err)
	}
	return string(b)
}

func r36V5Install(w *gtWorld, owner string, S, PF uint64) (crypto.Hash, error) {
	code := r36V5Code(w.t)
	a := append(rpc.Arguments{gtU("S", S), gtU("PF", PF)}, gtInstallSCDATA(code)...)
	scid, gc, gs, err := w.s.SCInstall(code, map[crypto.Hash]uint64{}, a, w.addr[owner], config.MAX_STORAGE_GAS_ATOMIC_UNITS)
	if err == nil {
		w.note("r36/gt_pool_v5.bas:Initialize", gc, gs)
		w.owners[scid] = "r36/gt_pool_v5.bas"
	}
	return scid, err
}

func r36V5Start(t *testing.T, names ...string) *v5Run {
	t.Helper()
	w := gtNew(t, append([]string{"owner", "sponsor"}, names...)...)
	w.at(plBase)
	sc, err := r36V5Install(w, "owner", v5S, v5PF)
	if err != nil {
		t.Fatalf("install r36 v5: %v", err)
	}
	r := &v5Run{t: t, w: w, sc: sc, base: r33LoadBlocks(t), b: map[uint64]*plBlock{}, H: plBase}
	for _, n := range names {
		w.must(sc, "Register", n, plFee, nil)
	}
	return r
}

// R36-P5-04: PF is bounded to 500..2,000 at install; the design value 1,700 installs
func TestR36PoolV5InstallPFBound(t *testing.T) {
	w := gtNew(t, "owner")
	w.at(plBase)
	for _, pf := range []uint64{0, 499, 2001, 20000} {
		if _, err := r36V5Install(w, "owner", v5S, pf); err == nil {
			t.Fatalf("install with PF %d succeeded, want a revert (R36-P5-04: PF <= 2,000)", pf)
		}
	}
	for _, pf := range []uint64{500, v5PF, 2000} {
		sc, err := r36V5Install(w, "owner", v5S, pf)
		if err != nil {
			t.Fatalf("install PF %d: %v", pf, err)
		}
		if got := w.readU(sc, "pfee"); got != pf || w.readU(sc, "ver") != 5 {
			t.Fatalf("pfee %d ver %d, want %d / 5", got, w.readU(sc, "ver"), pf)
		}
	}
}

// R36-P5-01: the contract's own Claim line 150, run in isolation over (P, W, TW) up to the pot cap and the largest
// per-epoch weights, must equal the exact floor(P W / TW) (big.Int). The pre-fix line P * W / TW wraps here.
func TestR36PoolV5ClaimLineExact(t *testing.T) {
	var line string
	for _, l := range strings.Split(r36V5Code(t), "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "150 LET amt = ") {
			line = strings.TrimSpace(l)
			break
		}
	}
	if line == "" {
		t.Fatalf("Claim line 150 not found")
	}
	expr := strings.TrimPrefix(line, "150 LET amt = ")
	code := "Function Initialize() Uint64\n10 RETURN 0\nEnd Function\n\nFunction F(P Uint64, W Uint64, TW Uint64) Uint64\n" +
		"10 DIM amt as Uint64\n20 LET amt = " + expr + "\n30 STORE(\"amt\", amt)\n40 RETURN 0\nEnd Function\n"
	w := gtNew(t, "owner")
	w.at(plBase)
	sc, _, _, err := w.s.SCInstall(code, map[crypto.Hash]uint64{}, gtInstallSCDATA(code), w.addr["owner"], config.MAX_STORAGE_GAS_ATOMIC_UNITS)
	if err != nil {
		t.Fatalf("install the line-150 harness: %v", err)
	}
	cases := [][3]uint64{
		{1000, 3, 7}, {20100, 30000, 30000}, {20100, 20000, 30000},
		{10000000000000, 80000000, 80000000}, // the pot cap, one tag holding every weight of the epoch
		{10000000000000, 40000000, 80000000}, // half the weight
		{231000000000, 80000000, 160000000},  // just above the audit's wrap threshold 2.31e11
		{9999999999999, 79999999, 80000001},
	}
	for _, c := range cases {
		P, W, TW := c[0], c[1], c[2]
		w.must(sc, "F", "owner", 0, nil, gtU("P", P), gtU("W", W), gtU("TW", TW))
		want := new(big.Int).Div(new(big.Int).Mul(new(big.Int).SetUint64(P), new(big.Int).SetUint64(W)), new(big.Int).SetUint64(TW))
		if got := w.readU(sc, "amt"); got != want.Uint64() {
			t.Fatalf("line 150 %q at P %d W %d TW %d = %d, want floor(P W / TW) = %s", expr, P, W, TW, got, want)
		}
	}
}

// the r35 solo path on the r36 source: a 4-proof walk refunds 4 steps, the sole credited member takes the whole pot
func TestR36PoolV5SoloAndConserve(t *testing.T) {
	r := r36V5Start(t, "alice")
	tag := r.w.poolTag("alice")
	e := plBase / plLen
	h0 := plBase + 10
	r.at(plBase + 1)
	r.w.must(r.sc, "Fund", "sponsor", 200000, nil, gtU("e", e))
	for h := h0 - 1; h <= h0+3; h++ {
		if h == h0 {
			r.blk(h, tag, tag, tag)
		} else {
			r.blk(h)
		}
	}
	r.anchorAt(h0+3, "alice")
	paid := r.walk("alice", h0+3, h0, h0+4)
	if paid != 4*v5PF {
		t.Fatalf("walk refund %d, want 4 x %d", paid, v5PF)
	}
	pot := r.u(fmt.Sprintf("P%d", e))
	r.at((e+1)*plLen + plGrace)
	if got := r.claim("alice", e); got != pot || r.u(fmt.Sprintf("P%d", e)) != 0 {
		t.Fatalf("solo claim %d of pot %d: want the whole pot", got, pot)
	}
	r.conserve(e-1, e+16)
}

// two members, 3:1 work: each claim is min(P W / TW, 50 %) exactly (the fixed line 150 at small values)
func TestR36PoolV5TwoMembers(t *testing.T) {
	r := r36V5Start(t, "alice", "bob")
	ta, tb := r.w.poolTag("alice"), r.w.poolTag("bob")
	e := plBase / plLen
	h0 := plBase + 10
	r.at(plBase + 1)
	r.w.must(r.sc, "Fund", "sponsor", 100000, nil, gtU("e", e))
	r.blk(h0 - 1)
	r.blk(h0, ta, ta, ta, tb)
	r.blk(h0 + 1)
	r.anchorAt(h0+1, "alice")
	r.walk("alice", h0+1, h0, h0+2)
	pot := r.u(fmt.Sprintf("P%d", e))
	r.at((e+1)*plLen + plGrace)
	ga, gb := r.claim("alice", e), r.claim("bob", e)
	ea, eb := min64(pot*30000/40000, pot*50/100), min64(pot*10000/40000, pot*50/100)
	if ga != ea || gb != eb || r.u(fmt.Sprintf("P%d", e)) != pot-ga-gb {
		t.Fatalf("claims %d / %d of pot %d, model %d / %d", ga, gb, pot, ea, eb)
	}
	r.conserve(e-1, e+16)
}

// Sunset on the r36 source: refused before dormancy and to anyone but the owner, then pays exactly the pot once
func TestR36PoolV5Sunset(t *testing.T) {
	r := r36V5Start(t, "alice")
	e := plBase / plLen
	r.at(plBase + 1)
	r.w.must(r.sc, "Fund", "sponsor", 100000, nil, gtU("e", e))
	pot := r.u(fmt.Sprintf("P%d", e))
	r.at((e+5)*plLen + plGrace)
	r.w.mustFail(r.sc, "Sunset", "owner", 0, nil, "dormant only after dorm epochs", gtU("e", e))
	r.at((e + 32) * plLen)
	r.w.mustFail(r.sc, "Sunset", "alice", 0, nil, "owner only", gtU("e", e))
	before := r.w.held(r.sc, crypto.ZEROHASH)
	r.w.must(r.sc, "Sunset", "owner", 0, nil, gtU("e", e))
	if out := before - r.w.held(r.sc, crypto.ZEROHASH); out != pot || r.u("outZ") != pot {
		t.Fatalf("Sunset paid %d (outZ %d), want the pot %d", out, r.u("outZ"), pot)
	}
	r.w.mustFail(r.sc, "Sunset", "owner", 0, nil, "an empty pot", gtU("e", e))
	r.conserve(e-1, e+40)
}
