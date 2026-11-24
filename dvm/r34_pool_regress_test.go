package dvm

// R34 W34-2: the phase-1 PoCs of the gt_pool audit (dvm/r34_audit_gt_pool_test.go, run against the FROZEN R33 v2
// source, where each defect stays CONFIRMED) flipped into regression tests of gt_pool v3 (gametheory/contracts/
// gt_pool.bas): each test drives the same scenario against v3 and asserts the fix. D-21 non-consensus: contract code
// and tests only, no DVM or chain change.

import (
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"golang.org/x/crypto/sha3"
)

// p3Checks is the v3 pproc structure check in Go (1-byte count up to 127, 2-byte varint from 128): how many of the
// 13 checks pass and whether all do.
func p3Checks(raw []byte, ntx, m int, h uint64) (int, bool) {
	L := len(raw)
	if ntx > int(p3MaxTx) || L <= 32*ntx+48*m+47 {
		return 0, false
	}
	n, all := 1, true
	p := L - 32*ntx - 1
	if ntx <= 127 {
		if int(raw[p]) == ntx {
			n++
		} else {
			all = false
		}
	} else {
		if int(raw[p]) == ntx/128 && int(raw[p-1]) == 128+ntx%128 {
			n++
		} else {
			all = false
		}
		p--
	}
	q := p - 48*m - 1
	if int(raw[q]) == m {
		n++
	} else {
		all = false
	}
	if raw[q-33] == 1 {
		n++
	} else {
		all = false
	}
	H := plBE5(h)
	for i := 0; i < m; i++ {
		off := q + 1 + 48*i
		if string(raw[off+3:off+8]) == string(H) {
			n++
		} else {
			all = false
		}
	}
	return n, all
}

// PA-01 fixed: blocks with 128..maxtx transactions (2-byte tx count) are proven and credited, and ProveParent walks
// back through them; one tx more than maxtx is refused. The largest provable block fits the storage gas a call can buy.
func TestR34PoolV3Fix128Tx(t *testing.T) {
	p := p3PoolReady(t)
	w, sc := p.w, p.scid
	ta := w.poolTag("alice")
	w.at(r33E1*r33Len + 10)
	w.must(sc, "Register", "alice", 1000, nil)
	w.must(sc, "Fund", "sponsor", 1000000, nil, gtU("e", r33E1))
	tags, kh, final := p3Tags10(ta)
	var later crypto.Hash
	later[0] = 0x81
	h := r33E1*r33Len + 50
	credits := uint64(0)
	for _, n := range []int{128, 129, 200, 255, 256, int(p3MaxTx)} {
		parent := p3Synth(t, p.blk[0], h-1, tags, kh, final, make([]byte, 32), 0)
		child := p3Synth(t, p.blk[0], h, tags, kh, final, parent.id[:], n)
		if _, _, err := w.runAt(sc, child.id, h, "Anchor", "prover", 0); err != nil {
			t.Fatalf("anchor: %v", err)
		}
		if _, _, err := w.runAt(sc, later, h+1, "ProveBlock", "prover", 20000, gtU("h", h), gtS("hx", child.hx), gtU("ntx", uint64(n-1))); err == nil {
			t.Fatalf("%d-tx block proven with ntx %d", n, n-1)
		}
		gc, gs, err := w.runAt(sc, later, h+1, "ProveBlock", "prover", 20000, gtU("h", h), gtS("hx", child.hx), gtU("ntx", uint64(n)))
		if err != nil {
			t.Fatalf("PA-01 not fixed: %d-tx block refused: %v", n, err)
		}
		if _, _, err := w.runAt(sc, later, h+1, "ProveParent", "prover", 20000, gtU("h", h-1), gtS("hx", parent.hx), gtU("ntx", 0)); err != nil {
			t.Fatalf("walk-back through the %d-tx block: %v", n, err)
		}
		credits += 18
		t.Logf("PA-01 fixed: %d txs proven (compute %d, storage %d), parent proven through its tip", n, gc, gs)
		h += 3
	}
	if got := w.readU(sc, fmt.Sprintf("w%d_%s", r33E1, ta)); got != credits {
		t.Fatalf("credits %d, want %d", got, credits)
	}
	big := p3Synth(t, p.blk[0], h, tags, kh, final, make([]byte, 32), int(p3MaxTx)+1)
	if _, _, err := w.runAt(sc, big.id, h, "Anchor", "prover", 0); err != nil {
		t.Fatalf("anchor: %v", err)
	}
	if _, _, err := w.runAt(sc, later, h+1, "ProveBlock", "prover", 20000, gtU("h", h), gtS("hx", big.hx), gtU("ntx", p3MaxTx+1)); err == nil {
		t.Fatalf("a block above maxtx was proven")
	}
	p3Identities(t, w, sc, r33E1-1, r33E1+20, []string{ta})
}

// PA-09 re-checked for the v3 parser: no alternative parse with any claimed tx count 0..maxtx passes the checks, on
// the real blocks and on synthesized blocks with 0..maxtx txs (1- and 2-byte counts); the contract refuses every
// wrong ntx on a real anchored block and on a 130-tx block.
func TestR34PoolV3AltParseRefuted(t *testing.T) {
	blks := r33LoadBlocks(t)
	best := 0
	try := func(raw []byte, truth int, h uint64) {
		for ntx := 0; ntx <= int(p3MaxTx); ntx++ {
			n, all := p3Checks(raw, ntx, 10, h)
			if ntx == truth {
				if !all {
					t.Fatalf("true parse fails (%d txs at %d)", truth, h)
				}
				continue
			}
			if all {
				t.Fatalf("height %d (%d txs): alternative parse ntx=%d passes", h, truth, ntx)
			}
			if n > best {
				best = n
			}
		}
	}
	for _, rb := range blks {
		raw, _ := hex.DecodeString(rb.Blob)
		try(raw, int(rb.Txcount), rb.Height)
	}
	tags, kh, final := p3Tags10("a1b2c3d4e5f60718")
	for n := 0; n <= int(p3MaxTx); n += 1 + n/40 {
		b := p3Synth(t, blks[0], 7915141, tags, kh, final, make([]byte, 32), n)
		try(b.raw, n, 7915141)
	}
	t.Logf("v3 alternative parses: at most %d of 13 checks pass", best)
	p := p3PoolReady(t)
	w, sc := p.w, p.scid
	w.at(r33E1*r33Len + 10)
	w.must(sc, "Register", "alice", 1000, nil)
	ta := w.poolTag("alice")
	var later crypto.Hash
	later[0] = 0x09
	hx, blid, _ := r33Tagged(t, p.blk[0], []string{ta})
	hh := p.blk[0].Height
	w.runAt(sc, blid, hh, "Anchor", "prover", 0)
	t2, kh2, f2 := p3Tags10(ta)
	b130 := p3Synth(t, p.blk[0], hh+3, t2, kh2, f2, make([]byte, 32), 130)
	w.runAt(sc, b130.id, hh+3, "Anchor", "prover", 0)
	for ntx := uint64(0); ntx <= p3MaxTx+1; ntx++ {
		if ntx != 0 {
			if _, _, err := w.runAt(sc, later, hh+4, "ProveBlock", "prover", 20000, gtU("h", hh), gtS("hx", hx), gtU("ntx", ntx)); err == nil {
				t.Fatalf("ProveBlock accepted wrong ntx %d", ntx)
			}
		}
		if ntx != 130 {
			if _, _, err := w.runAt(sc, later, hh+4, "ProveBlock", "prover", 20000, gtU("h", hh+3), gtS("hx", b130.hx), gtU("ntx", ntx)); err == nil {
				t.Fatalf("130-tx block accepted wrong ntx %d", ntx)
			}
		}
	}
	for _, c := range []struct {
		h uint64
		x string
		n uint64
	}{{hh, hx, 0}, {hh + 3, b130.hx, 130}} {
		if _, _, err := w.runAt(sc, later, hh+4, "ProveBlock", "prover", 20000, gtU("h", c.h), gtS("hx", c.x), gtU("ntx", c.n)); err != nil {
			t.Fatalf("true ntx %d refused: %v", c.n, err)
		}
	}
}

// PA-02 fixed: whenever Rollover(e) is called, the leftover goes to 8 FUTURE epochs fixed by the rule (from e + 6 when
// called before epoch e + 6 starts, else from the next epoch); the caller's current epoch never receives it.
func TestR34PoolV3FixRolloverTarget(t *testing.T) {
	open := r33RolloverOpen(r33E1)
	for _, c := range []struct{ at, start uint64 }{
		{open, r33E1 + 6}, {open + r33Len/2, r33E1 + 6}, {(r33E1 + 6) * r33Len, r33E1 + 7}, {open + 3*r33Len, open/r33Len + 3 + 1},
	} {
		p := p3PoolReady(t)
		w, sc := p.w, p.scid
		w.at(r33E1*r33Len + 10)
		w.must(sc, "Fund", "sponsor", 1000000, nil, gtU("e", r33E1))
		left := w.readU(sc, fmt.Sprintf("P%d", r33E1))
		w.at(c.at)
		cur := c.at / r33Len
		before := map[uint64]uint64{}
		for e := cur; e < c.start+p3M+1; e++ {
			before[e], _ = w.vOptU(sc, fmt.Sprintf("P%d", e))
		}
		w.must(sc, "Rollover", "alice", 0, nil, gtU("e", r33E1))
		var moved uint64
		for e := cur; e < c.start+p3M+1; e++ {
			v, _ := w.vOptU(sc, fmt.Sprintf("P%d", e))
			d := v - before[e]
			in := e >= c.start && e < c.start+p3M
			if !in && d != 0 {
				t.Fatalf("PA-02: called at %d, epoch %d (outside %d..%d) received %d", c.at, e, c.start, c.start+p3M-1, d)
			}
			if in && d == 0 {
				t.Fatalf("PA-02: epoch %d received nothing", e)
			}
			moved += d
		}
		if moved != left || w.readU(sc, fmt.Sprintf("Fo%d", r33E1)) != left {
			t.Fatalf("moved %d of %d", moved, left)
		}
		if c.start <= cur {
			t.Fatalf("target not in the future")
		}
		t.Logf("PA-02 fixed: Rollover at %d (epoch %d) spreads %d over epochs %d..%d (rule, not the caller)", c.at, cur, left, c.start, c.start+p3M-1)
		p3Identities(t, w, sc, r33E1-1, c.start+p3M+16, nil)
	}
}

// PA-03 fixed: a block proven before its miner registered is credited to it by Late (the proof kept the non-member
// tags); Late is once per member and block, only for one's own tag, and only inside the proof window.
func TestR34PoolV3FixProveBeforeRegister(t *testing.T) {
	p := p3PoolReady(t)
	w, sc := p.w, p.scid
	ta, tb := w.poolTag("alice"), w.poolTag("bob")
	w.at(r33E1*r33Len + 10)
	w.must(sc, "Register", "bob", 1000, nil)
	w.must(sc, "Fund", "sponsor", 1000000, nil, gtU("e", r33E1))
	if err := p.proveAt(t, 0, []string{ta, ta, ta, ta, ta, ta, tb}, "bob"); err != nil {
		t.Fatalf("prove: %v", err)
	}
	h := p.blk[0].Height
	w.mustFail(sc, "Late", "alice", 0, nil, "not a member yet", gtU("h", h))
	w.must(sc, "Register", "alice", 1000, nil)
	w.mustFail(sc, "Late", "bob", 0, nil, "bob was credited at proof time; alice's tags are not his", gtU("h", h))
	w.mustFail(sc, "Late", "alice", 3, nil, "no deposit", gtU("h", h))
	w.must(sc, "Late", "alice", 0, nil, gtU("h", h))
	w.mustFail(sc, "Late", "alice", 0, nil, "once", gtU("h", h))
	if got := w.readU(sc, fmt.Sprintf("w%d_%s", r33E1, ta)); got != 6 {
		t.Fatalf("PA-03 not fixed: alice credits %d, want 6", got)
	}
	if got := w.readU(sc, fmt.Sprintf("TW%d", r33E1)); got != 700 {
		t.Fatalf("TW %d, want 700", got)
	}
	// outside the proof window: refused
	if err := p.proveAt(t, 3, []string{tb, "c0ffeec0ffeec0ff"}, "bob"); err != nil {
		t.Fatalf("prove 3: %v", err)
	}
	w.at(r33ClaimOpen(r33E0))
	w.mustFail(sc, "Late", "alice", 0, nil, "window closed", gtU("h", p.blk[3].Height))
	w.at(r33ClaimOpen(r33E1))
	P0 := w.readU(sc, fmt.Sprintf("P%d", r33E1))
	w.must(sc, "Claim", "alice", 0, nil, gtU("e", r33E1))
	w.must(sc, "Claim", "bob", 0, nil, gtU("e", r33E1))
	ca, cb := w.readU(sc, fmt.Sprintf("c%d_%s", r33E1, ta)), w.readU(sc, fmt.Sprintf("c%d_%s", r33E1, tb))
	if ca != vMin(P0*600/700, P0*30/100) || cb != P0*100/700 {
		t.Fatalf("claims %d %d of %d", ca, cb, P0)
	}
	t.Logf("PA-03 fixed: alice's 6 miniblocks proven before her Register credited by Late; claims alice %d bob %d of %d", ca, cb, P0)
	p3Identities(t, w, sc, r33E0-1, r33E1+20, []string{ta, tb})
}

// PA-04 fixed: at mainnet heights SetMcount is refused even for the owner before the first member, so mcount stays
// 10 and the real blocks prove; below height 1,000,000 (a private chain) it still works before the first member.
func TestR34PoolV3FixSetMcount(t *testing.T) {
	p := p3PoolReady(t)
	w, sc := p.w, p.scid
	ta := w.poolTag("alice")
	w.at(7911000)
	w.mustFail(sc, "SetMcount", "owner", 0, nil, "mainnet height", gtU("n", 9))
	w.mustFail(sc, "SetMcount", "owner", 0, nil, "mainnet height", gtU("n", 10))
	if w.readU(sc, "mcount") != 10 {
		t.Fatalf("mcount changed")
	}
	w.must(sc, "Register", "alice", 1000, nil)
	w.at(r33E1*r33Len + 10)
	w.must(sc, "Fund", "sponsor", 1000000, nil, gtU("e", r33E1))
	if err := p.proveAt(t, 0, []string{ta}, "prover"); err != nil {
		t.Fatalf("PA-04: real block refused: %v", err)
	}
	w2 := gtNew(t, "owner", "alice")
	w2.at(5000)
	sc2 := w2.installV3("gt_pool.bas", "owner")
	w2.mustFail(sc2, "SetMcount", "alice", 0, nil, "owner only", gtU("n", 3))
	w2.must(sc2, "SetMcount", "owner", 0, nil, gtU("n", 3))
	w2.must(sc2, "Register", "alice", 1000, nil)
	w2.mustFail(sc2, "SetMcount", "owner", 0, nil, "after the first member", gtU("n", 10))
	if w2.readU(sc2, "mcount") != 3 {
		t.Fatalf("private-chain mcount")
	}
}

// PA-05 fixed: a non-DERO asset sent by mistake is returned by the owner with SweepAsset; nobody else can sweep, the
// DERO id (32 zero bytes) is refused, more than held is refused, and the DERO balance never moves.
func TestR34PoolV3FixAssetSweep(t *testing.T) {
	p := p3PoolReady(t)
	w, sc := p.w, p.scid
	var tok crypto.Hash
	tok[0], tok[31] = 0x7a, 0x01
	w.at(r33E1*r33Len + 10)
	w.must(sc, "Register", "alice", 1000, nil)
	if err := w.call(sc, "Fund", "eve", 100000, map[crypto.Hash]uint64{tok: 7000}, gtU("e", r33E1)); err != nil {
		t.Fatalf("fund with an asset: %v", err)
	}
	dero := w.held(sc, crypto.ZEROHASH)
	x := hex.EncodeToString(tok[:])
	w.mustFail(sc, "SweepAsset", "eve", 0, nil, "owner only", gtS("asset", x), gtU("amt", 7000))
	w.mustFail(sc, "SweepAsset", "owner", 0, nil, "DERO is never swept", gtS("asset", strings.Repeat("00", 32)), gtU("amt", 1000))
	w.mustFail(sc, "SweepAsset", "owner", 0, nil, "not 32 bytes", gtS("asset", x[:62]), gtU("amt", 7000))
	w.mustFail(sc, "SweepAsset", "owner", 0, nil, "more than held", gtS("asset", x), gtU("amt", 7001))
	w.must(sc, "SweepAsset", "owner", 0, nil, gtS("asset", x), gtU("amt", 7000))
	if w.held(sc, tok) != 0 || w.held(sc, crypto.ZEROHASH) != dero {
		t.Fatalf("PA-05: asset %d left, DERO %d -> %d", w.held(sc, tok), dero, w.held(sc, crypto.ZEROHASH))
	}
	w.tokenIs(tok, "owner", 7000)
	p3Identities(t, w, sc, r33E1-1, r33E1+20, []string{w.poolTag("alice")})
}

// PA-06 fixed: an anonymous (ring > 2, zero signer) ProveBlock no longer reverts: the credits count, no prover fee.
func TestR34PoolV3FixAnonymousProver(t *testing.T) {
	p := p3PoolReady(t)
	w, sc := p.w, p.scid
	ta := w.poolTag("alice")
	w.at(r33E1*r33Len + 10)
	w.must(sc, "Register", "alice", 1000, nil)
	w.must(sc, "Fund", "sponsor", 1000000, nil, gtU("e", r33E1))
	pe := fmt.Sprintf("P%d", r33E1)
	before := w.readU(sc, pe)
	if err := p.proveAt(t, 0, []string{ta, ta}, "nobody"); err != nil {
		t.Fatalf("PA-06 not fixed: anonymous proof reverted: %v", err)
	}
	if w.readU(sc, pe) != before || w.readU(sc, "outP") != 0 {
		t.Fatalf("a fee left the pot for an anonymous prover")
	}
	if got := w.readU(sc, fmt.Sprintf("w%d_%s", r33E1, ta)); got != 2 {
		t.Fatalf("credits %d", got)
	}
	p3Identities(t, w, sc, r33E1-1, r33E1+20, []string{ta})
}

// PA-07 fixed: Fund(e) only for cur <= e <= cur + K; a far or wrapped epoch is refused.
func TestR34PoolV3FixFundHorizon(t *testing.T) {
	p := p3PoolReady(t)
	w, sc := p.w, p.scid
	w.at(r33E1*r33Len + 10)
	w.mustFail(sc, "Fund", "sponsor", 500000, nil, "far future", gtU("e", r33E1+1000000000))
	w.mustFail(sc, "Fund", "sponsor", 500000, nil, "K + 1", gtU("e", r33E1+p3K+1))
	w.mustFail(sc, "Fund", "sponsor", 1000, nil, "wrapped", gtU("e", (^uint64(0))/400-2))
	w.mustFail(sc, "Fund", "sponsor", 1000, nil, "past", gtU("e", r33E1-1))
	w.must(sc, "Fund", "sponsor", 500000, nil, gtU("e", r33E1+p3K))
	w.must(sc, "Fund", "sponsor", 500000, nil, gtU("e", r33E1))
	p3Identities(t, w, sc, r33E1-1, r33E1+30, nil)
}

// PA-08 fixed: the prover fee goes only to a registered member, only from a block with a credit, and the fees paid
// from one epoch stay within pcap % of its inflow; beyond the budget proofs still count, unpaid.
func TestR34PoolV3FixProverFee(t *testing.T) {
	p := p3PoolReady(t)
	w, sc := p.w, p.scid
	ta := w.poolTag("alice")
	w.at(r33E1*r33Len + 10)
	w.must(sc, "Register", "alice", 1000, nil)
	w.must(sc, "Register", "carol", 1000, nil)
	w.must(sc, "Fund", "sponsor", 50000, nil, gtU("e", r33E1)) // a small pot: 5,000 net in this epoch + 200 entry fees
	in := w.readU(sc, fmt.Sprintf("Fs%d", r33E1)) + w.readU(sc, fmt.Sprintf("Ff%d", r33E1))
	budget := in * p3Pcap / 100
	// non-member prover: credited, unpaid
	if err := p.proveAt(t, 0, []string{ta}, "prover"); err != nil {
		t.Fatalf("prove: %v", err)
	}
	if w.readU(sc, "outP") != 0 {
		t.Fatalf("a non-member was paid")
	}
	w.deroIs("prover", 0)
	// member prover: paid while within the budget
	h := r33E1*r33Len + 60
	tags, kh, final := p3Tags10(ta)
	var later crypto.Hash
	paid := uint64(0)
	for i := uint64(0); i < 4; i++ {
		b := p3Synth(t, p.blk[0], h+2*i, tags, kh, final, make([]byte, 32), 0)
		w.runAt(sc, b.id, h+2*i, "Anchor", "prover", 0)
		later[0] = byte(i)
		if _, _, err := w.runAt(sc, later, h+2*i+1, "ProveBlock", "carol", 20000, gtU("h", h+2*i), gtS("hx", b.hx), gtU("ntx", 0)); err != nil {
			t.Fatalf("prove: %v", err)
		}
		if paid+plPfee <= budget {
			paid += plPfee
		}
		if got := w.readU(sc, "outP"); got != paid {
			t.Fatalf("after proof %d: prover fees %d, want %d (budget %d of inflow %d)", i, got, paid, budget, in)
		}
	}
	w.deroIs("carol", paid)
	if w.readU(sc, fmt.Sprintf("Fp%d", r33E1)) > budget {
		t.Fatalf("budget passed")
	}
	t.Logf("PA-08 fixed: inflow %d, budget %d, paid %d to the member prover, 0 to the non-member", in, budget, paid)
	p3Identities(t, w, sc, r33E1-1, r33E1+20, []string{ta, w.poolTag("carol")})
}

// ALT-N9-a measured: the chunked proof (22 raw 32-byte Hash arguments) against the hex proof on the same real blocks,
// ProveBlock and ProveParent; credits identical; the chunk form's storage gas must be lower (the reason it exists).
// Safety: a wrong chunk, a wrong L or L > 704 is refused like a wrong hex string.
func TestR34PoolV3ChunkProof(t *testing.T) {
	blks := r33LoadBlocks(t)
	for _, k := range []int{0, 3} {
		res := map[string][3]uint64{}
		for _, mode := range []string{"hex", "chunk"} {
			p := p3PoolReady(t)
			w, sc := p.w, p.scid
			ta := w.poolTag("alice")
			h := blks[k].Height
			w.at(h - 10)
			w.must(sc, "Register", "alice", 1000, nil)
			w.must(sc, "Register", "prover", 1000, nil)
			w.must(sc, "Fund", "sponsor", 1000000, nil, gtU("e", h/400))
			// child h (anchored) -> parent h-1 via its tip: both from the real block k
			tags := []string{ta, ta, "", ta}
			pr := p3Synth(t, blks[k], h-1, append(tags, "", "", "", "", "", ""), []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
				[]bool{false, false, false, false, false, false, false, false, false, true}, make([]byte, 32), int(blks[k].Txcount))
			ch := p3Synth(t, blks[k], h, append(tags, "", "", "", "", "", ""), []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
				[]bool{false, false, false, false, false, false, false, false, false, true}, pr.id[:], int(blks[k].Txcount))
			w.runAt(sc, ch.id, h, "Anchor", "prover", 0)
			var later crypto.Hash
			later[0] = 0x9a
			var g1c, g1s, g2c, g2s uint64
			var err error
			if mode == "hex" {
				g1c, g1s, err = w.runAt(sc, later, h+1, "ProveBlock", "prover", 20000, gtU("h", h), gtS("hx", ch.hx), gtU("ntx", ch.ntx))
				if err == nil {
					g2c, g2s, err = w.runAt(sc, later, h+1, "ProveParent", "prover", 20000, gtU("h", h-1), gtS("hx", pr.hx), gtU("ntx", pr.ntx))
				}
			} else {
				bad := p3ChunkArgs(h, ch.ntx, ch.raw)
				bad[5].Value = crypto.Hash{0x01}
				if _, _, e := w.runAt(sc, later, h+1, "ProveBlockC", "prover", 20000, bad...); e == nil {
					t.Fatalf("a wrong chunk was accepted")
				}
				bad = p3ChunkArgs(h, ch.ntx, ch.raw)
				bad[2] = gtU("L", uint64(len(ch.raw))-1)
				if _, _, e := w.runAt(sc, later, h+1, "ProveBlockC", "prover", 20000, bad...); e == nil {
					t.Fatalf("a wrong L was accepted")
				}
				bad[2] = gtU("L", 705)
				if _, _, e := w.runAt(sc, later, h+1, "ProveBlockC", "prover", 20000, bad...); e == nil {
					t.Fatalf("L > 704 was accepted")
				}
				g1c, g1s, err = w.runAt(sc, later, h+1, "ProveBlockC", "prover", 20000, p3ChunkArgs(h, ch.ntx, ch.raw)...)
				if err == nil {
					g2c, g2s, err = w.runAt(sc, later, h+1, "ProveParentC", "prover", 20000, p3ChunkArgs(h-1, pr.ntx, pr.raw)...)
				}
			}
			if err != nil {
				t.Fatalf("%s block %d: %v", mode, h, err)
			}
			cr := w.readU(sc, fmt.Sprintf("w%d_%s", h/400, ta))
			res[mode] = [3]uint64{g1s, g2s, cr}
			t.Logf("block %d (%d B, ntx %d) %-5s ProveBlock compute %d storage %d · ProveParent compute %d storage %d · credits %d",
				h, len(ch.raw), ch.ntx, mode, g1c, g1s, g2c, g2s, cr)
			p3Identities(t, w, sc, h/400-1, h/400+20, []string{ta, w.poolTag("prover")})
		}
		hx, c := res["hex"], res["chunk"]
		if c[2] != hx[2] || c[2] != 6 {
			t.Fatalf("credits differ: hex %d chunk %d", hx[2], c[2])
		}
		if c[0] >= hx[0] || c[1] >= hx[1] {
			t.Fatalf("ALT-N9-a not cheaper: ProveBlock %d vs %d, ProveParent %d vs %d", c[0], hx[0], c[1], hx[1])
		}
		t.Logf("ALT-N9-a: storage gas ProveBlock %d -> %d (%.1f %%), ProveParent %d -> %d (%.1f %%)", hx[0], c[0],
			100*(float64(c[0])/float64(hx[0])-1), hx[1], c[1], 100*(float64(c[1])/float64(hx[1])-1))
	}
}

// the tag of a key as the contract computes it (used by the sweep/asset tests)
func p3TagOf(b []byte) string { h := sha3.Sum256(b); return hex.EncodeToString(h[:8]) }
