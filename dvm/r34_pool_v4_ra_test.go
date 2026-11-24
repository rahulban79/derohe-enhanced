package dvm

// R34 GT-B47 / GT-B78 / GT-B86 (D-21 non-consensus: tests only, no DVM semantics or gas change): the gt_pool v3 /
// gt_beacon v2 re-audit (loop 1) low/info findings, each as (1) a proof of concept against the LIVE contract
// (gametheory/contracts/gt_pool.bas = r34/gt_pool_v3.bas, byte-identical), (2) the fix in the revised gt_pool v4
// (gametheory/contracts/r34/gt_pool_v4.bas, not yet deployed) and (3) a regression test on v4. Findings that cannot be
// fixed without breaking a stated invariant are written as stated limits in gametheory/contracts/gt_pool.md (v4,
// "Revision R34 GT-B47") with a test that bounds the damage.
//
//   RA1-01 (low)  shifted parse of a whole-block miner storing a fake tip   TestR34PoolV4RA101ShiftedParse
//   RA1-02 (info) a block with more than 280 txs cannot be proven            TestR34PoolV4RA102StagedBigBlock
//   RA1-03 (info) the Rollover caller's timing picks the start epoch         TestR34PoolV4RA103RolloverWindow
//   RA1-04 (info) a block producer copies a pending proof (prover fee)       TestR34PoolV4RA104CopiedProofBound
//   RA1-05 (info) SweepAsset pays a mistaken asset to the owner              TestR34PoolV4RA105SweepRecipient
//   PA-03  (note) Late lets a miner register only once an epoch looks rich   TestR34PoolV4PA03LateRegisterBound
//   GT-B86        R4 make-whole as a private transfer                        TestR34PoolV4MakeWholeEscrow
//   GT-B78        audit readiness: every entrypoint tested, invariants stated TestR34PoolV4EveryEntrypointTested,
//                 TestR34PoolV4NoDepositRefused, TestR34PoolV4RevisionDiffExact, TestR34PoolV4RevisionGas

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/deroproject/derohe/block"
	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
	"golang.org/x/crypto/sha3"
)

// p4NewFunctions are the functions v4 adds to v3 (TestR34PoolV4ProofPathsIdentical)
var p4NewFunctions = map[string]bool{"tierf": true, "hvl": true, "Stage": true, "ProveS": true, "MakeWhole": true, "ClaimMW": true,
	"snap": true, "DropStage": true} // R34c AP1-01 snapshot, AP1-03 DropStage

// p4World is a world with the live v3 pool or the revised v4 pool at a mainnet height
func p4World(t *testing.T, ver string, extra ...string) (*gtWorld, crypto.Hash) {
	t.Helper()
	w := gtNew(t, append([]string{"owner", "alice", "bob", "carol", "prover", "sponsor", "eve"}, extra...)...)
	w.at(r33E1*r33Len + 10)
	if ver == "v3" {
		return w, w.installV3("gt_pool.bas", "owner")
	}
	return w, p4Install(w, "owner", 100000)
}

func p4Later(h uint64, x byte) crypto.Hash {
	var b crypto.Hash
	b[0], b[1], b[2], b[3] = 0xc4, x, byte(h), byte(h>>8)
	return b
}

// p4Anchor anchors block b at height h (the executing block's id is b.id)
func p4Anchor(t *testing.T, w *gtWorld, sc crypto.Hash, b *plBlock, h uint64) {
	t.Helper()
	if _, _, err := w.runAt(sc, b.id, h, "Anchor", "prover", 0); err != nil {
		t.Fatalf("anchor %d: %v", h, err)
	}
}

// p4Synth10 is a block of height h whose 10 miniblocks carry tags (the last one final), tip and ntx txs
func p4Synth10(t *testing.T, h uint64, tags []string, khBase int, tip []byte, ntx int) *plBlock {
	t.Helper()
	t10 := append(append([]string{}, tags...), make([]string, 10)...)[:10]
	for i := range t10 {
		if t10[i] == "" {
			t10[i] = "0100000000000000"
		}
	}
	kh := make([]int, 10)
	for i := range kh {
		kh[i] = khBase + i
	}
	fin := make([]bool, 10)
	fin[9] = true
	return p3Synth(t, p4Base(t), h, t10, kh, fin, tip, ntx)
}

var p4BaseCache []r33Block

// p4Base is the first real mainnet test block (read once)
func p4Base(t *testing.T) r33Block {
	if p4BaseCache == nil {
		p4BaseCache = r33LoadBlocks(t)
	}
	return p4BaseCache[0]
}

// p4GrindParent synthesizes a block of height h whose id ends in byte last (the RA1-01 attacker mines the parent
// too and keeps a PoW solution whose block id ends in 0x01; here the keyhash indices are varied instead)
func p4GrindParent(t *testing.T, h uint64, last byte) *plBlock {
	t.Helper()
	for k := 0; k < 100000; k += 10 {
		b := p4Synth10(t, h, nil, 1000+k, make([]byte, 32), 0)
		if b.id[31] == last {
			return b
		}
	}
	t.Fatalf("no parent id ending in %02x", last)
	return nil
}

// p4ShiftBlock is the RA1-01 attack block of height h with ONE tx: every miniblock is the attacker's (its bytes
// 32..39, flags and the first nonce word, are free to the miner: aa bb cc + the 5-byte height), mb0's KeyHash ends in
// 0x0a, mb1..mb9 KeyHash and tx0 bytes 15..22 start with the attacker's tag, tx0 ends in 0x00 and the tip ends in 0x01.
// Parsed with the claimed tx count 0 instead of 1, every byte check of the v3 pproc passes on the window shifted by
// 32 bytes: the tx-count byte is tx0's last byte, the miniblock count is mb0's KeyHash byte 15, the tip count is the
// tip's last byte, and each shifted height field is the true miniblock's bytes 35..39. The real Go decoder accepts
// the block.
func p4ShiftBlock(t *testing.T, h uint64, tag string, tip []byte) *plBlock {
	t.Helper()
	if tip[31] != 0x01 {
		t.Fatalf("the attack needs a tip ending in 01")
	}
	b := p4Synth10(t, h, nil, 0, tip, 1)
	raw := append([]byte{}, b.raw...)
	p := len(raw) - 32 - 1
	q := p - 48*10 - 1
	tg, _ := hex.DecodeString(tag)
	for i := 0; i < 10; i++ {
		off := q + 1 + 48*i
		raw[off+32], raw[off+33], raw[off+34] = 0xaa, 0xbb, 0xcc
		copy(raw[off+35:off+40], plBE5(h))
		if i >= 1 {
			copy(raw[off+16:off+24], tg)
		}
	}
	raw[q+1+16+15] = 0x0a
	copy(raw[p+1+15:p+1+23], tg)
	raw[p+1+31] = 0x00
	var bl block.Block
	if err := bl.Deserialize(raw); err != nil || len(bl.Tx_hashes) != 1 || len(bl.MiniBlocks) != 10 {
		t.Fatalf("attack block: Go decoder: %v", err)
	}
	id := sha3.Sum256(raw)
	var blid crypto.Hash
	copy(blid[:], id[:])
	return &plBlock{hx: hex.EncodeToString(raw), id: blid, ntx: 1, raw: raw}
}

// p4Checks is the v4 pproc structure check in Go: the v3 checks (p3Checks, maxtx 16,383) plus the start anchor q == 112 + the
// varint length of h (block.go serialize: 2 version bytes, 8 timestamp bytes, the height varint, the 37-byte coinbase
// header, the 32-byte proof, the tip count, the tip)
func p4Checks(raw []byte, ntx, m int, h uint64) bool {
	L := len(raw)
	if ntx > 16383 || L <= 32*ntx+48*m+47 {
		return false
	}
	p := L - 32*ntx - 1
	if ntx <= 127 {
		if int(raw[p]) != ntx {
			return false
		}
	} else {
		if int(raw[p]) != ntx/128 || int(raw[p-1]) != 128+ntx%128 {
			return false
		}
		p--
	}
	q := p - 48*m - 1
	if int(raw[q]) != m || raw[q-33] != 1 {
		return false
	}
	var vb [10]byte
	if q != 112+binary.PutUvarint(vb[:], h) {
		return false
	}
	H := plBE5(h)
	for i := 0; i < m; i++ {
		off := q + 1 + 48*i
		if string(raw[off+3:off+8]) != string(H) {
			return false
		}
	}
	return true
}

// RA1-01 (low): CONFIRMED on v3 — a whole-block miner gets the shifted parse (claimed ntx = true - 1) accepted; it
// stores a fake tip, so the walk-back to the true parent is refused for good, and the true proof is refused because
// the height is marked proven. FIXED on v4 by the start anchor (pproc line 115): the shifted proof is refused in the
// hex and the chunk form, the true one is accepted and the parent proves through its tip. The Go mirror shows that no
// claimed count other than the true one passes v4 on the real blocks, on synthesized blocks of 0..maxtx txs and on
// the attack block (where v3's checks pass at the shifted count).
func TestR34PoolV4RA101ShiftedParse(t *testing.T) {
	h := r33E1*r33Len + 50
	for _, ver := range []string{"v3", "v4"} {
		for _, chunk := range []bool{false, true} {
			w, sc := p4World(t, ver)
			ta := w.poolTag("alice")
			w.must(sc, "Register", "alice", 1000, nil)
			w.must(sc, "Fund", "sponsor", 1000000, nil, gtU("e", r33E1))
			parent := p4GrindParent(t, h-1, 0x01)
			child := p4ShiftBlock(t, h, ta, parent.id[:])
			p4Anchor(t, w, sc, child, h)
			later := p4Later(h, 1)
			prove := func(entry string, hh uint64, b *plBlock, ntx uint64) error {
				var err error
				if chunk {
					_, _, err = w.runAt(sc, later, h+1, entry+"C", "alice", 20000, p3ChunkArgs(hh, ntx, b.raw)...)
				} else {
					_, _, err = w.runAt(sc, later, h+1, entry, "alice", 20000, gtU("h", hh), gtS("hx", b.hx), gtU("ntx", ntx))
				}
				return err
			}
			shifted := prove("ProveBlock", h, child, 0)
			if ver == "v3" {
				if shifted != nil {
					t.Fatalf("RA1-01 PoC: v3 refused the shifted parse (chunk %v): %v", chunk, shifted)
				}
				tip, _ := w.read(sc, fmt.Sprintf("tip%d", h)).(string)
				if tip == string(parent.id[:]) || len(tip) != 32 {
					t.Fatalf("RA1-01 PoC: the stored tip is the true parent")
				}
				if prove("ProveBlock", h, child, 1) == nil {
					t.Fatalf("the true proof was accepted after the shifted one")
				}
				if prove("ProveParent", h-1, parent, 0) == nil {
					t.Fatalf("the walk-back passed a fake tip")
				}
				t.Logf("RA1-01 CONFIRMED on v3 (chunk %v): ntx 0 for a 1-tx block accepted, fake tip %x.., true parent refused, alice credited %d",
					chunk, tip[:4], w.readU(sc, fmt.Sprintf("w%d_%s", r33E1, ta)))
				continue
			}
			if shifted == nil {
				t.Fatalf("RA1-01 not fixed: v4 accepted the shifted parse (chunk %v)", chunk)
			}
			if err := prove("ProveBlock", h, child, 1); err != nil {
				t.Fatalf("v4 refused the true parse: %v", err)
			}
			if tip, _ := w.read(sc, fmt.Sprintf("tip%d", h)).(string); tip != string(parent.id[:]) {
				t.Fatalf("v4 stored a wrong tip")
			}
			if err := prove("ProveParent", h-1, parent, 0); err != nil {
				t.Fatalf("v4 walk-back to the true parent refused: %v", err)
			}
			if w.vExists(sc, fmt.Sprintf("w%d_%s", r33E1, ta)) {
				t.Fatalf("the true parse credited the attacker's non-member tags")
			}
			t.Logf("RA1-01 FIXED on v4 (chunk %v): shifted refused, true accepted, parent proven through the true tip", chunk)
			p3Identities(t, w, sc, r33E1-1, r33E1+20, []string{ta})
		}
	}
	// the Go mirror over every claimed count
	parent := p4GrindParent(t, h-1, 0x01)
	atk := p4ShiftBlock(t, h, "a1b2c3d4e5f60718", parent.id[:])
	if _, all := p3Checks(atk.raw, 0, 10, h); !all {
		t.Fatalf("the v3 checks refuse the attack block at ntx 0 (PoC broken)")
	}
	try := func(raw []byte, truth int, hh uint64) {
		for ntx := 0; ntx <= int(p3MaxTx)+60; ntx++ {
			if got := p4Checks(raw, ntx, 10, hh); got != (ntx == truth) {
				t.Fatalf("height %d (%d txs): v4 check at ntx %d = %v", hh, truth, ntx, got)
			}
		}
	}
	try(atk.raw, 1, h)
	for _, rb := range r33LoadBlocks(t) {
		raw, _ := hex.DecodeString(rb.Blob)
		try(raw, int(rb.Txcount), rb.Height)
	}
	tags, kh, final := p3Tags10("a1b2c3d4e5f60718")
	for _, hh := range []uint64{100, 20000, 3000000, plBase, 7915141} {
		for n := 0; n <= 340; n += 1 + n/30 {
			b := p3Synth(t, p4Base(t), hh, tags, kh, final, make([]byte, 32), n)
			try(b.raw, n, hh)
		}
	}
}

// p4StageArgs splits raw into Stage(h, i, hx) parts of at most part bytes
func p4Parts(raw []byte, part int) []string {
	out := []string{}
	for i := 0; i < len(raw); i += part {
		j := i + part
		if j > len(raw) {
			j = len(raw)
		}
		out = append(out, hex.EncodeToString(raw[i:j]))
	}
	return out
}

// p4StageProve stages b in parts of `part` bytes as signer and proves it with ProveS (par 0: anchored, 1: parent);
// returns the largest Stage storage gas and ProveS's compute and storage gas
func p4StageProve(t *testing.T, w *gtWorld, sc crypto.Hash, signer string, at, h uint64, b *plBlock, part int, par uint64) (uint64, uint64, uint64, error) {
	t.Helper()
	later := p4Later(at, 2)
	var stMax uint64
	parts := p4Parts(b.raw, part)
	for i, x := range parts {
		_, gs, err := w.runAt(sc, later, at, "Stage", signer, 20000, gtU("h", h), gtU("i", uint64(i)), gtS("hx", x))
		if err != nil {
			t.Fatalf("Stage %d/%d (%d bytes): %v", i, len(parts), len(x)/2, err)
		}
		if gs > stMax {
			stMax = gs
		}
	}
	gc, gs, err := w.runAt(sc, later, at, "ProveS", signer, 20000, gtU("h", h), gtU("ntx", b.ntx), gtU("n", uint64(len(parts))), gtU("par", par))
	return stMax, gc, gs, err
}

// RA1-02 (info): CONFIRMED on v3 — a main-chain block with more than maxtx = 280 txs can never be proven (maxtx, and
// the hex form of 280 txs already needs 19,6xx of the 20,000 storage gas a call can buy), and because its tip is never
// stored the walk-back through it stops. FIXED on v4 by the staged proof: Stage(h, i, hx) stores the block bytes in up
// to 64 parts under the stager's own tag (each part one call within the storage cap), ProveS(h, ntx, n, par) joins them,
// runs the same pproc (hash, start anchor, parse, credit, prover fee) and deletes them; maxtx is 16,383 (the 2-byte
// count). Measured: 400, 2,000 and 5,000 txs proven, a parent proven through a staged block's tip, a parent proven
// staged (par 1); the stated limit is the ProveS storage gas (LOAD charges len/10): measured below.
func TestR34PoolV4RA102StagedBigBlock(t *testing.T) {
	h := r33E1*r33Len + 60
	// v3 PoC
	{
		w, sc := p4World(t, "v3")
		ta := w.poolTag("alice")
		w.must(sc, "Register", "alice", 1000, nil)
		parent := p4Synth10(t, h-1, []string{ta, ta}, 0, make([]byte, 32), 0)
		big := p4Synth10(t, h, []string{ta, ta}, 20, parent.id[:], 400)
		p4Anchor(t, w, sc, big, h)
		later := p4Later(h, 3)
		if _, _, err := w.runAt(sc, later, h+1, "ProveBlock", "alice", 20000, gtU("h", h), gtS("hx", big.hx), gtU("ntx", 400)); err == nil {
			t.Fatalf("RA1-02 PoC: v3 proved a 400-tx block")
		}
		if _, _, err := w.runAt(sc, later, h+1, "ProveParent", "alice", 20000, gtU("h", h-1), gtS("hx", parent.hx), gtU("ntx", 0)); err == nil {
			t.Fatalf("RA1-02 PoC: the walk-back passed an unproven block")
		}
		t.Logf("RA1-02 CONFIRMED on v3: a 400-tx block is refused and its parent cannot be walked back to")
	}
	// v4
	w, sc := p4World(t, "v4")
	ta, tb := w.poolTag("alice"), w.poolTag("bob")
	w.must(sc, "Register", "alice", 1000, nil)
	w.must(sc, "Register", "bob", 1000, nil)
	w.must(sc, "Fund", "sponsor", 1000000, nil, gtU("e", r33E1))
	if w.readU(sc, "maxtx") != 16383 {
		t.Fatalf("v4 maxtx %d", w.readU(sc, "maxtx"))
	}
	credits := uint64(0)
	for k, n := range []int{400, 2000, 5000} {
		hh := h + uint64(10*k)
		parent := p4Synth10(t, hh-1, []string{ta, ta, ta}, 40*k, make([]byte, 32), 300)
		big := p4Synth10(t, hh, []string{ta, ta}, 40*k+20, parent.id[:], n)
		p4Anchor(t, w, sc, big, hh)
		later := p4Later(hh, 4)
		if _, _, err := w.runAt(sc, later, hh+1, "ProveBlock", "alice", 20000, gtU("h", hh), gtS("hx", big.hx), gtU("ntx", uint64(n))); err == nil {
			t.Fatalf("the hex form proved %d txs within the storage cap", n)
		}
		// a copier cannot use another's staged parts: bob's ProveS reads bob's own (absent) parts
		parts := p4Parts(big.raw, 6000)
		for i, x := range parts {
			if _, _, err := w.runAt(sc, later, hh+1, "Stage", "alice", 20000, gtU("h", hh), gtU("i", uint64(i)), gtS("hx", x)); err != nil {
				t.Fatalf("Stage: %v", err)
			}
		}
		if _, _, err := w.runAt(sc, later, hh+1, "ProveS", "bob", 20000, gtU("h", hh), gtU("ntx", uint64(n)), gtU("n", uint64(len(parts))), gtU("par", 0)); err == nil {
			t.Fatalf("bob proved with alice's staged parts")
		}
		if _, _, err := w.runAt(sc, later, hh+1, "ProveS", "alice", 20000, gtU("h", hh), gtU("ntx", uint64(n-1)), gtU("n", uint64(len(parts))), gtU("par", 0)); err == nil {
			t.Fatalf("ProveS accepted a wrong ntx")
		}
		if _, _, err := w.runAt(sc, later, hh+1, "ProveS", "alice", 20000, gtU("h", hh), gtU("ntx", uint64(n)), gtU("n", uint64(len(parts)-1)), gtU("par", 0)); err == nil {
			t.Fatalf("ProveS accepted a missing part")
		}
		gc, gs, err := w.runAt(sc, later, hh+1, "ProveS", "alice", 20000, gtU("h", hh), gtU("ntx", uint64(n)), gtU("n", uint64(len(parts))), gtU("par", 0))
		if err != nil {
			t.Fatalf("RA1-02 not fixed: a %d-tx block (%d bytes, %d parts) not proven staged: %v", n, len(big.raw), len(parts), err)
		}
		for i := range parts {
			if w.vExists(sc, fmt.Sprintf("x%d_%s_%d", hh, ta, i)) {
				t.Fatalf("staged part %d not deleted", i)
			}
		}
		if tip, _ := w.read(sc, fmt.Sprintf("tip%d", hh)).(string); tip != string(parent.id[:]) {
			t.Fatalf("staged proof stored a wrong tip")
		}
		// the parent (300 txs) walks back staged, par 1
		st, gc2, gs2, err := p4StageProve(t, w, sc, "alice", hh+1, hh-1, parent, 6000, 1)
		if err != nil {
			t.Fatalf("staged parent: %v", err)
		}
		credits += 2 + 3
		t.Logf("RA1-02 FIXED on v4: %d txs (%d bytes, %d parts) ProveS compute %d storage %d; parent 300 txs par 1: Stage max storage %d, ProveS %d / %d",
			n, len(big.raw), len(parts), gc, gs, st, gc2, gs2)
		if gs > vStorageLimit || gs2 > vStorageLimit || gc >= vComputeLimit {
			t.Fatalf("gas over the limits")
		}
	}
	if got := w.readU(sc, fmt.Sprintf("w%d_%s", r33E1, ta)); got != credits {
		t.Fatalf("credits %d, want %d", got, credits)
	}
	if w.vExists(sc, fmt.Sprintf("w%d_%s", r33E1, tb)) {
		t.Fatalf("bob credited")
	}
	// refusals: a proven height, an index >= 64, an anonymous stager, n 0 / 65, par 2, an unanchored height
	hh := h + 100
	later := p4Later(hh, 5)
	if _, _, err := w.runAt(sc, later, hh, "Stage", "alice", 20000, gtU("h", h), gtU("i", 0), gtS("hx", "00")); err == nil {
		t.Fatalf("Stage on a proven height")
	}
	if _, _, err := w.runAt(sc, later, hh, "Stage", "alice", 20000, gtU("h", hh), gtU("i", 64), gtS("hx", "00")); err == nil {
		t.Fatalf("Stage index 64")
	}
	if _, _, err := w.runAt(sc, later, hh, "Stage", "nobody", 20000, gtU("h", hh), gtU("i", 0), gtS("hx", "00")); err == nil {
		t.Fatalf("anonymous Stage")
	}
	w.must(sc, "Stage", "alice", 0, nil, gtU("h", hh), gtU("i", 0), gtS("hx", "00"))
	for _, c := range []struct {
		n, par uint64
		why    string
	}{{0, 0, "n 0"}, {65, 0, "n 65"}, {1, 2, "par 2"}, {1, 0, "not anchored"}, {1, 1, "no tip of h + 1"}} {
		if _, _, err := w.runAt(sc, later, hh+1, "ProveS", "alice", 20000, gtU("h", hh), gtU("ntx", 0), gtU("n", c.n), gtU("par", c.par)); err == nil {
			t.Fatalf("ProveS accepted %s", c.why)
		}
	}
	w.mustFail(sc, "Stage", "alice", 1, nil, "no deposit", gtU("h", hh), gtU("i", 1), gtS("hx", "00"))
	p3Identities(t, w, sc, r33E1-1, r33E1+20, []string{ta, tb})
	// the stated limit: the largest staged block a ProveS can read under the 20,000 storage gas
	lo, hi := 5000, 9000
	for hi-lo > 100 {
		mid := (lo + hi) / 2
		w2, sc2 := p4World(t, "v4")
		t2 := w2.poolTag("alice")
		w2.must(sc2, "Register", "alice", 1000, nil)
		b := p4Synth10(t, h, []string{t2}, 7, make([]byte, 32), mid)
		p4Anchor(t, w2, sc2, b, h)
		if _, _, _, err := p4StageProve(t, w2, sc2, "alice", h+1, h, b, 6000, 0); err == nil {
			lo = mid
		} else {
			hi = mid
		}
	}
	t.Logf("RA1-02 stated limit: ProveS proves blocks up to about %d txs (~%d bytes); a larger block stays unprovable (LOAD storage gas len/10)", lo, 630+32*lo)
	if lo < 5000 {
		t.Fatalf("the staged limit fell below 5,000 txs: %d", lo)
	}
	// R34d AP3-01: the same search on the 128,000-tier credit path (9 boosted members on the snapshot path, census,
	// first proof of the epoch, prover fee paid)
	lw, errw := p4AP3Limit(t, false, 6000, 20000, 4000, 9000)
	t.Logf("RA1-02 / AP3-01 stated limit on the worst-case credit path: %d txs (one more refused: %.40s)", lw, fmt.Sprint(errw))
	// R34d AUD-P1: this is the 128,000-tier / distinct-keyhash shape; the every-shape minimum (the playbook bound) is
	// TestR34dPoolR1StagedEveryShape. This shape must prove at least that bound.
	if lw < p4PlaybookConst(t, "STAGE_PROVABLE_TX") || lw > lo+100 {
		t.Fatalf("the 128,000-tier staged limit %d (one tag about %d, STAGE_PROVABLE_TX %d)", lw, lo, p4PlaybookConst(t, "STAGE_PROVABLE_TX"))
	}
}

// RA1-03 (info): CONFIRMED on v3 — a Rollover called after epoch e + 6 started spreads from the epoch after the call,
// so the caller's timing picks the start epoch. FIXED on v4 for the whole window [(e+5)L + grace, (e+7)L + grace): the
// leftover always goes to epochs e + 6 .. e + 13 (epoch e + 6 may have started, but its claims open only at
// (e+7)L + grace, so its members are paid from it). Stated limit (liveness): a call after (e+7)L + grace (nobody called
// for 800 blocks) spreads from the next epoch, as v3 does; no rule can be both caller-independent and live for any
// call height (a fixed target is in the past for a late enough call), the window bounds when timing can matter.
func TestR34PoolV4RA103RolloverWindow(t *testing.T) {
	e := r33E1
	L, G := r33Len, uint64(100)
	cases := []struct {
		at       uint64
		v3, v4   uint64
		inWindow bool
	}{
		{(e+5)*L + G, e + 6, e + 6, true},
		{(e+6)*L + 5, e + 7, e + 6, true},
		{(e+7)*L + G - 1, e + 8, e + 6, true},
		{(e+7)*L + G, e + 8, e + 8, false},
		{(e+9)*L + 3, e + 10, e + 10, false},
	}
	for _, ver := range []string{"v3", "v4"} {
		for _, c := range cases {
			w, sc := p4World(t, ver)
			w.must(sc, "Fund", "sponsor", 1000000, nil, gtU("e", e))
			left := w.readU(sc, fmt.Sprintf("P%d", e))
			w.at(c.at)
			before := map[uint64]uint64{}
			for x := e + 1; x < e+30; x++ {
				before[x], _ = w.vOptU(sc, fmt.Sprintf("P%d", x))
			}
			w.must(sc, "Rollover", "alice", 0, nil, gtU("e", e))
			start := uint64(0)
			var moved uint64
			for x := e + 1; x < e+30; x++ {
				v, _ := w.vOptU(sc, fmt.Sprintf("P%d", x))
				if d := v - before[x]; d > 0 {
					if start == 0 {
						start = x
					}
					moved += d
				}
			}
			want := c.v3
			if ver == "v4" {
				want = c.v4
			}
			if start != want || moved != left {
				t.Fatalf("%s Rollover at %d: start %d (want %d), moved %d of %d", ver, c.at, start, want, moved, left)
			}
			// never into an epoch whose claims have opened
			if c.at >= (start+1)*L+G {
				t.Fatalf("%s: rollover into epoch %d whose claims opened", ver, start)
			}
			p3Identities(t, w, sc, e-1, e+30, nil)
		}
	}
	t.Logf("RA1-03 CONFIRMED on v3: calls at %d / %d / %d start at %d / %d / %d (the caller's timing); FIXED on v4: all three start at %d; stated limit: from %d the start is the next epoch (liveness)",
		cases[0].at, cases[1].at, cases[2].at, cases[0].v3, cases[1].v3, cases[2].v3, e+6, (e+7)*L+G)
	// v4: the members of e + 6 are paid from a part rolled in after e + 6 started
	w, sc := p4World(t, "v4")
	ta := w.poolTag("alice")
	w.must(sc, "Register", "alice", 1000, nil)
	w.must(sc, "Fund", "sponsor", 800000, nil, gtU("e", e))
	h6 := (e+6)*L + 20
	w.at(h6)
	b := p4Synth10(t, h6, []string{ta}, 0, make([]byte, 32), 0)
	p4Anchor(t, w, sc, b, h6)
	if _, _, err := w.runAt(sc, p4Later(h6, 6), h6+1, "ProveBlock", "prover", 20000, gtU("h", h6), gtS("hx", b.hx), gtU("ntx", 0)); err != nil {
		t.Fatalf("prove: %v", err)
	}
	P6 := w.readU(sc, fmt.Sprintf("P%d", e+6))
	w.at((e+7)*L + G - 1)
	w.must(sc, "Rollover", "bob", 0, nil, gtU("e", e))
	P6b := w.readU(sc, fmt.Sprintf("P%d", e+6))
	w.at((e+7)*L + G)
	w.must(sc, "Claim", "alice", 0, nil, gtU("e", e+6))
	if P6b <= P6 || w.readU(sc, fmt.Sprintf("P0_%d", e+6)) != P6b || w.readU(sc, fmt.Sprintf("c%d_%s", e+6, ta)) != P6b*30/100 {
		t.Fatalf("the late part of e + 6 was not paid from: P %d -> %d, P0 %d", P6, P6b, w.readU(sc, fmt.Sprintf("P0_%d", e+6)))
	}
	p3Identities(t, w, sc, e-1, e+30, []string{ta})
}

// RA1-04 (info, PLAUSIBLE -> DECIDED stated limit): a member that orders the block copies alice's pending proof and
// takes the 2,000 prover fee; the credits are exactly those of alice's proof (the fee is a reward for ordering the
// first valid proof, and a block's bytes are public, so any member can prove any anchored block: no commit-reveal can
// hide them from the producer, who also orders commits). Bound measured on v3 and v4: per proof the copier gains at
// most pfee and the honest prover loses only its reverted call; per epoch all prover fees stay <= pcap % of the
// epoch's inflow; credits, TW and claims are unchanged.
func TestR34PoolV4RA104CopiedProofBound(t *testing.T) {
	for _, ver := range []string{"v3", "v4"} {
		run := func(copy bool) (*gtWorld, crypto.Hash) {
			w, sc := p4World(t, ver)
			ta, tc := w.poolTag("alice"), w.poolTag("carol")
			w.must(sc, "Register", "alice", 1000, nil)
			w.must(sc, "Register", "bob", 1000, nil)
			w.must(sc, "Register", "carol", 1000, nil)
			w.must(sc, "Fund", "sponsor", 100000, nil, gtU("e", r33E1))
			for k := uint64(0); k < 40; k++ {
				h := r33E1*r33Len + 20 + 5*k
				w.at(h)
				b := p4Synth10(t, h, []string{ta, ta, tc}, int(20*k), make([]byte, 32), 1)
				p4Anchor(t, w, sc, b, h)
				later := p4Later(h, 7)
				args := []rpc.Argument{gtU("h", h), gtS("hx", b.hx), gtU("ntx", 1)}
				if copy {
					if _, _, err := w.runAt(sc, later, h+1, "ProveBlock", "bob", 20000, args...); err != nil {
						t.Fatalf("copier: %v", err)
					}
					if _, _, err := w.runAt(sc, later, h+1, "ProveBlock", "alice", 20000, args...); err == nil {
						t.Fatalf("the copied proof was accepted twice")
					}
				} else if _, _, err := w.runAt(sc, later, h+1, "ProveBlock", "alice", 20000, args...); err != nil {
					t.Fatalf("honest: %v", err)
				}
			}
			return w, sc
		}
		wh, sh := run(false)
		wc, scc := run(true)
		e := r33E1
		for _, n := range []string{"alice", "carol"} {
			k := fmt.Sprintf("W%d_%s", e, wh.poolTag(n))
			if wh.readU(sh, k) != wc.readU(scc, k) {
				t.Fatalf("%s: credits differ under a copied proof", ver)
			}
		}
		if wh.readU(sh, fmt.Sprintf("TW%d", e)) != wc.readU(scc, fmt.Sprintf("TW%d", e)) {
			t.Fatalf("TW differs")
		}
		fp := wc.readU(scc, fmt.Sprintf("Fp%d", e))
		in := wc.readU(scc, fmt.Sprintf("Ff%d", e)) + wc.readU(scc, fmt.Sprintf("Fs%d", e))
		if fp != wh.readU(sh, fmt.Sprintf("Fp%d", e)) || fp > in*p3Pcap/100 || fp%plPfee != 0 || fp/plPfee > 40 {
			t.Fatalf("%s: prover fees %d (honest run %d) above pcap %% of %d", ver, fp, wh.readU(sh, fmt.Sprintf("Fp%d", e)), in)
		}
		t.Logf("RA1-04 %s: 40 copied proofs: copier took %d atomic in fees (%d proofs paid, cap pcap %% of inflow %d = %d), credits and TW identical to the honest run",
			ver, fp, fp/plPfee, in, in*p3Pcap/100)
	}
}

// RA1-05 / RA-BC-I2 (info): CONFIRMED on v3 — SweepAsset pays a mistaken asset to the owner, not the sender. FIXED on
// v4 as far as the DVM allows: SweepAsset(asset, amt, to) pays the address the owner names (the call's arguments are
// public, so the return to the sender is on chain); an invalid address and DERO are refused. Stated limit: the DVM
// cannot list the assets a call deposited nor recall a past caller, so the contract cannot itself identify the
// sender; the owner chooses `to` (it can still name itself, measured here), and only mistaken non-DERO assets are
// ever at stake.
func TestR34PoolV4RA105SweepRecipient(t *testing.T) {
	var tok crypto.Hash
	tok[0], tok[31] = 0x7a, 0x05
	x := hex.EncodeToString(tok[:])
	for _, ver := range []string{"v3", "v4"} {
		w, sc := p4World(t, ver)
		w.must(sc, "Register", "alice", 1000, nil)
		if err := w.call(sc, "Fund", "eve", 100000, map[crypto.Hash]uint64{tok: 7000}, gtU("e", r33E1)); err != nil {
			t.Fatalf("fund with an asset: %v", err)
		}
		dero := w.held(sc, crypto.ZEROHASH)
		if ver == "v3" {
			w.must(sc, "SweepAsset", "owner", 0, nil, gtS("asset", x), gtU("amt", 7000))
			w.tokenIs(tok, "owner", 7000)
			w.tokenIs(tok, "eve", 0)
			t.Logf("RA1-05 CONFIRMED on v3: eve's 7,000 mistaken token went to the owner")
			continue
		}
		to := gtS("to", w.addr["eve"].String())
		w.mustFail(sc, "SweepAsset", "eve", 0, nil, "owner only", gtS("asset", x), gtU("amt", 7000), to)
		w.mustFail(sc, "SweepAsset", "owner", 0, nil, "DERO", gtS("asset", strings.Repeat("00", 32)), gtU("amt", 1), to)
		w.mustFail(sc, "SweepAsset", "owner", 0, nil, "not an address", gtS("asset", x), gtU("amt", 7000), gtS("to", "dero1nothing"))
		w.mustFail(sc, "SweepAsset", "owner", 0, nil, "more than held", gtS("asset", x), gtU("amt", 7001), to)
		w.mustFail(sc, "SweepAsset", "owner", 3, nil, "no deposit", gtS("asset", x), gtU("amt", 7000), to)
		w.must(sc, "SweepAsset", "owner", 0, nil, gtS("asset", x), gtU("amt", 6000), to)
		w.tokenIs(tok, "eve", 6000)
		w.tokenIs(tok, "owner", 0)
		w.must(sc, "SweepAsset", "owner", 0, nil, gtS("asset", x), gtU("amt", 1000), gtS("to", w.addr["owner"].String()))
		w.tokenIs(tok, "owner", 1000) // the stated limit: the owner names the recipient
		if w.held(sc, tok) != 0 || w.held(sc, crypto.ZEROHASH) != dero {
			t.Fatalf("v4 sweep: asset %d left, DERO %d -> %d", w.held(sc, tok), dero, w.held(sc, crypto.ZEROHASH))
		}
		t.Logf("RA1-05 FIXED on v4: 6,000 returned to the named sender; limit measured: the owner may name itself (1,000)")
		p3Identities(t, w, sc, r33E1-1, r33E1+20, []string{w.poolTag("alice")})
	}
}

// PA-03 (verifier note): CONFIRMED on v3 — a miner mines tagged but unregistered, waits until the epoch has run (here
// 440 blocks after its block, inside the proof window) and registers only then; Late still credits it, so the entry
// fee is an option it exercises only on a rich epoch. FIXED on v4: Late credits block h only to a member registered by
// h + grace (Register stores rh_<tag>; the registration lag a real join needs), so the option is at most grace blocks.
func TestR34PoolV4PA03LateRegisterBound(t *testing.T) {
	e := r33E1
	h := e*r33Len + 10
	for _, ver := range []string{"v3", "v4"} {
		for _, lag := range []uint64{100, 101, 440} {
			w, sc := p4World(t, ver)
			ta, tb := w.poolTag("alice"), w.poolTag("bob")
			w.must(sc, "Register", "bob", 1000, nil)
			w.must(sc, "Fund", "sponsor", 1000000, nil, gtU("e", e))
			w.at(h)
			b := p4Synth10(t, h, []string{ta, ta, ta, tb}, int(lag), make([]byte, 32), 0)
			p4Anchor(t, w, sc, b, h)
			if _, _, err := w.runAt(sc, p4Later(h, 8), h+1, "ProveBlock", "bob", 20000, gtU("h", h), gtS("hx", b.hx), gtU("ntx", 0)); err != nil {
				t.Fatalf("prove: %v", err)
			}
			w.at(h + lag)
			w.must(sc, "Register", "alice", 1000, nil)
			err := w.call(sc, "Late", "alice", 0, nil, gtU("h", h))
			want := ver == "v3" || lag <= 100
			if (err == nil) != want {
				t.Fatalf("%s: Late after a registration lag of %d: accepted %v, want %v", ver, lag, err == nil, want)
			}
			if err == nil && w.readU(sc, fmt.Sprintf("w%d_%s", e, ta)) != 3 {
				t.Fatalf("Late credits")
			}
			if ver == "v4" && w.readU(sc, "rh_"+ta) != h+lag {
				t.Fatalf("rh_ not stored")
			}
			p3Identities(t, w, sc, e-1, e+20, []string{ta, tb})
		}
	}
	t.Logf("PA-03 CONFIRMED on v3: Late accepted after a 440-block registration lag; FIXED on v4: accepted at lag <= grace (100), refused at 101 and 440")
}

// GT-B86: on v3 the R4 make-whole is a private DERO transfer (playbooks/gt_pool_cycle.py makewhole: transfers to the
// outsider's address), so the pool's storage carries no trace and only the recipient's wallet sees the amount:
// CONFIRMED (v3 has no make-whole entrypoint; nothing in its storage changes). FIXED on v4 with a contract-held escrow:
// MakeWhole(e, x) deposits DERO owed to a tag credited in epoch e (mw<e>_<x> cumulative, inM), ClaimMW(e) pays the
// tag's own key what it has not yet taken (mp<e>_<x>, outM). Anyone reads owed (from W / w / P0), deposited and claimed
// with DERO.GetSC: the record is chain-verifiable. Measured on the operator drill: owed = unboosted - boosted claim.
func TestR34PoolV4MakeWholeEscrow(t *testing.T) {
	S := uint64(100000)
	e := r33E1
	{
		w, sc := p4World(t, "v3")
		w.must(sc, "Register", "eve", 1000, nil)
		if err := w.call(sc, "MakeWhole", "alice", 500, nil, gtU("e", e), gtS("x", w.poolTag("eve"))); err == nil {
			t.Fatalf("v3 has a MakeWhole entrypoint")
		}
		t.Logf("GT-B86 CONFIRMED on v3: no on-chain make-whole path (the call reverts); the playbook pays a private transfer")
	}
	w, sc := p4World(t, "v4")
	op, ox := w.poolTag("alice"), w.poolTag("eve")
	w.at(e*r33Len - 900)
	for _, n := range []string{"alice", "eve", "bob", "carol"} {
		w.must(sc, "Register", n, 1000, nil)
	}
	tb, tc := w.poolTag("bob"), w.poolTag("carol")
	w.must(sc, "Lock", "alice", S, nil, gtU("T", 2000))
	w.at(e*r33Len + 10)
	w.must(sc, "Fund", "sponsor", 1000000, nil, gtU("e", e))
	h := e*r33Len + 20
	w.at(h)
	b := p4Synth10(t, h, []string{op, op, op, ox, ox, tb, tb, tc, tc}, 0, make([]byte, 32), 0)
	p4Anchor(t, w, sc, b, h)
	if _, _, err := w.runAt(sc, p4Later(h, 9), h+1, "ProveBlock", "prover", 20000, gtU("h", h), gtS("hx", b.hx), gtU("ntx", 0)); err != nil {
		t.Fatalf("prove: %v", err)
	}
	k := func(tag string) string { return fmt.Sprintf("%d_%s", e, tag) }
	Wop, Wx, TW := w.readU(sc, "W"+k(op)), w.readU(sc, "W"+k(ox)), w.readU(sc, fmt.Sprintf("TW%d", e))
	B := Wop - 100*w.readU(sc, "w"+k(op))
	if B == 0 {
		t.Fatalf("no operator boost (W %d)", Wop)
	}
	w.mustFail(sc, "MakeWhole", "alice", 5, nil, "epoch has no credit for that tag", gtU("e", e+1), gtS("x", ox))
	w.at((e+1)*r33Len + 100)
	w.must(sc, "Claim", "eve", 0, nil, gtU("e", e))
	w.must(sc, "Claim", "alice", 0, nil, gtU("e", e))
	P0 := w.readU(sc, fmt.Sprintf("P0_%d", e))
	mx := P0 * 30 / 100
	owed := vMin(P0*Wx/(TW-B), mx) - vMin(P0*Wx/TW, mx)
	if owed == 0 || w.readU(sc, "c"+k(ox)) != vMin(P0*Wx/TW, mx) {
		t.Fatalf("drill: owed %d, eve's claim %d", owed, w.readU(sc, "c"+k(ox)))
	}
	w.mustFail(sc, "MakeWhole", "alice", 0, nil, "no deposit", gtU("e", e), gtS("x", ox))
	w.mustFail(sc, "MakeWhole", "alice", 5, nil, "not a credited tag", gtU("e", e), gtS("x", "0123456789abcdef"))
	w.mustFail(sc, "ClaimMW", "eve", 0, nil, "nothing deposited yet", gtU("e", e))
	w.must(sc, "MakeWhole", "alice", owed-10, nil, gtU("e", e), gtS("x", ox))
	w.must(sc, "MakeWhole", "carol", 10, nil, gtU("e", e), gtS("x", ox)) // anyone may top it up
	if w.readU(sc, "mw"+k(ox)) != owed || w.readU(sc, "mp"+k(ox)) != 0 || w.readU(sc, "inM") != owed || w.readU(sc, "outM") != 0 {
		t.Fatalf("escrow record: mw %d mp %d inM %d", w.readU(sc, "mw"+k(ox)), w.readU(sc, "mp"+k(ox)), w.readU(sc, "inM"))
	}
	p3Identities(t, w, sc, e-4, e+20, []string{op, ox, tb, tc})
	w.mustFail(sc, "ClaimMW", "alice", 0, nil, "alice is owed nothing", gtU("e", e))
	w.mustFail(sc, "ClaimMW", "eve", 1, nil, "no deposit", gtU("e", e))
	if err := w.callAnon(sc, "ClaimMW", 0, gtU("e", e)); err == nil {
		t.Fatalf("anonymous ClaimMW")
	}
	w.must(sc, "ClaimMW", "eve", 0, nil, gtU("e", e))
	w.mustFail(sc, "ClaimMW", "eve", 0, nil, "claimed", gtU("e", e))
	if w.readU(sc, "mp"+k(ox)) != owed || w.readU(sc, "outM") != owed {
		t.Fatalf("claim record")
	}
	w.must(sc, "MakeWhole", "alice", 7, nil, gtU("e", e), gtS("x", ox))
	w.must(sc, "ClaimMW", "eve", 0, nil, gtU("e", e))
	if w.readU(sc, "mp"+k(ox)) != owed+7 || w.readU(sc, "inM") != w.readU(sc, "outM") {
		t.Fatalf("top-up claim")
	}
	w.mustFail(sc, "MakeWhole", "alice", 10000000000000, nil, "pot bound", gtU("e", e), gtS("x", ox))
	p3Identities(t, w, sc, e-4, e+20, []string{op, ox, tb, tc})
	t.Logf("GT-B86 FIXED on v4: owed %d (P0 %d, Wx %d, TW %d, B %d) deposited in escrow mw, claimed by the outsider's key (mp), inM == outM after claims; conservation holds",
		owed, P0, Wx, TW, B)
}

// GT-B78: every v4 entrypoint is called by a v4 DVM test, and the sidecar states every entrypoint and invariant
func TestR34PoolV4EveryEntrypointTested(t *testing.T) {
	src := gtCodeV4(t)
	rx := regexp.MustCompile(`(?m)^Function ([A-Z]\w*)\(`)
	files, _ := filepath.Glob("r34_pool_v4*_test.go")
	var tests strings.Builder
	for _, f := range files {
		b, _ := os.ReadFile(f)
		tests.Write(b)
	}
	all := tests.String()
	md, err := os.ReadFile("../gametheory/contracts/gt_pool.md")
	if err != nil {
		t.Fatal(err)
	}
	i := strings.Index(string(md), "## v4")
	if i < 0 {
		t.Fatalf("gt_pool.md has no v4 section")
	}
	v4md := string(md[i:])
	eps := []string{}
	for _, m := range rx.FindAllStringSubmatch(src, -1) {
		name := m[1]
		eps = append(eps, name)
		if name == "Initialize" {
			continue
		}
		if !strings.Contains(all, `"`+name+`"`) {
			t.Errorf("GT-B78: entrypoint %s is called by no r34_pool_v4*_test.go test", name)
		}
		if !strings.Contains(v4md, name) {
			t.Errorf("GT-B78: entrypoint %s is not described in gt_pool.md (v4)", name)
		}
	}
	for n := 1; n <= 15; n++ {
		if !regexp.MustCompile(fmt.Sprintf(`\| I%d \|`, n)).MatchString(v4md) {
			t.Errorf("GT-B78: invariant I%d is not stated in gt_pool.md (v4)", n)
		}
	}
	sort.Strings(eps)
	t.Logf("%d v4 entrypoints, each called by a v4 test and described in the sidecar: %s", len(eps), strings.Join(eps, ", "))
}

// GT-A13 for v4: every entrypoint that expects no deposit refuses a 1-atomic DERO deposit
func TestR34PoolV4NoDepositRefused(t *testing.T) {
	w, sc := p4World(t, "v4")
	w.must(sc, "Register", "alice", 1000, nil)
	tg := w.poolTag("alice")
	for _, c := range []struct {
		entry string
		args  []rpc.Argument
	}{
		{"SetMcount", []rpc.Argument{gtU("n", 9)}}, {"SweepAsset", []rpc.Argument{gtS("asset", strings.Repeat("11", 32)), gtU("amt", 0), gtS("to", w.addr["alice"].String())}},
		{"Anchor", nil}, {"Unlock", nil}, {"ProveBlock", []rpc.Argument{gtU("h", 1), gtS("hx", "00"), gtU("ntx", 0)}},
		{"ProveParent", []rpc.Argument{gtU("h", 1), gtS("hx", "00"), gtU("ntx", 0)}}, {"ProveBlockC", p3ChunkArgs(1, 0, []byte{0})},
		{"ProveParentC", p3ChunkArgs(1, 0, []byte{0})}, {"Late", []rpc.Argument{gtU("h", 1)}}, {"Claim", []rpc.Argument{gtU("e", 1)}},
		{"Rollover", []rpc.Argument{gtU("e", 1)}}, {"Stage", []rpc.Argument{gtU("h", 1), gtU("i", 0), gtS("hx", "00")}},
		{"ProveS", []rpc.Argument{gtU("h", 1), gtU("ntx", 0), gtU("n", 1), gtU("par", 0)}}, {"ClaimMW", []rpc.Argument{gtU("e", 1)}},
		{"DropStage", []rpc.Argument{gtU("h", 1), gtU("i", 0)}},
	} {
		w.mustFail(sc, c.entry, "owner", 1, nil, "GT-A13: no deposit expected", c.args...)
	}
	w.must(sc, "Stage", "alice", 0, nil, gtU("h", 1), gtU("i", 0), gtS("hx", "00")) // the same call without a deposit
	// and statically: every entrypoint except the four that take DERO starts by refusing a deposit
	rx := regexp.MustCompile(`(?s)Function ([A-Z]\w*)\(.*?End Function`)
	for _, m := range rx.FindAllStringSubmatch(gtCodeV4(t), -1) {
		switch m[1] {
		case "Register", "Fund", "Lock", "MakeWhole":
			if strings.Contains(m[0], "IF DEROVALUE() != 0 THEN GOTO 900") {
				t.Fatalf("%s refuses a deposit", m[1])
			}
			continue
		}
		if !strings.Contains(m[0], "IF DEROVALUE() != 0 THEN GOTO 900") {
			t.Fatalf("GT-A13: %s does not refuse a deposit", m[1])
		}
	}
	if !w.vExists(sc, "x1_"+tg+"_0") {
		t.Fatalf("Stage stored nothing")
	}
}

// the revision's diff to v3 is exactly the named lines (no other statement of a v3 function moved)
func TestR34PoolV4RevisionDiffExact(t *testing.T) {
	split := func(src string) map[string][]string {
		out := map[string][]string{}
		rx := regexp.MustCompile(`(?s)Function (\w+)\(.*?End Function`)
		for _, m := range rx.FindAllStringSubmatch(src, -1) {
			out[m[1]] = strings.Split(m[0], "\n")
		}
		return out
	}
	v3 := split(gtCodeV3(t, "r34/gt_pool_v3.bas"))
	v4 := split(gtCodeV4(t))
	want := map[string][2][]string{
		"pproc":    {{"115 IF q != 112 + hvl(h) THEN GOTO 900"}, nil},
		"Rollover": {{`75 IF BLOCK_HEIGHT() < (e + 7) * LOAD("epochlen") + LOAD("grace") THEN GOTO 80`}, {`75 IF BLOCK_HEIGHT() < s * LOAD("epochlen") THEN GOTO 80`}},
		"Late":     {{`85 IF LOAD("rh_" + t) > h + LOAD("grace") THEN GOTO 900`}, nil},
		"SweepAsset": {{"Function SweepAsset(asset String, amt Uint64, to String) Uint64", "10 DIM a, r as String", "62 LET r = ADDRESS_RAW(to)",
			"64 IF IS_ADDRESS_VALID(r) == 0 THEN GOTO 900", "70 SEND_ASSET_TO_ADDRESS(r, amt, a)"},
			{"Function SweepAsset(asset String, amt Uint64) Uint64", "10 DIM a as String", "70 SEND_ASSET_TO_ADDRESS(SIGNER(), amt, a)"}},
	}
	diff := func(a, b []string) []string {
		in := map[string]int{}
		for _, x := range b {
			in[x]++
		}
		out := []string{}
		for _, x := range a {
			if in[x] > 0 {
				in[x]--
				continue
			}
			out = append(out, x)
		}
		return out
	}
	eq := func(a, b []string) bool { return strings.Join(a, "\n") == strings.Join(b, "\n") }
	for fn, wd := range want {
		add, del := diff(v4[fn], v3[fn]), diff(v3[fn], v4[fn])
		if !eq(add, wd[0]) || !eq(del, wd[1]) {
			t.Fatalf("%s: added %q removed %q, want %q / %q", fn, add, del, wd[0], wd[1])
		}
	}
	// Initialize: maxtx 16,383 and the escrow counters; Register: rh_
	if !strings.Contains(strings.Join(v4["Initialize"], "\n"), `165 STORE("maxtx", 16383)`) ||
		!strings.Contains(strings.Join(v4["Initialize"], "\n"), `189 STORE("inM", 0)`) ||
		!strings.Contains(strings.Join(v4["Register"], "\n"), `87 STORE("rh_" + t, BLOCK_HEIGHT())`) {
		t.Fatalf("Initialize / Register revision lines missing")
	}
}

// CRIT-08 for the revision: the new and changed entrypoints at their worst cases within the 10,000,000 compute and
// 20,000 storage gas of a mainnet call (the 280-tx hex proof keeps its v3 budget; ProveS is measured by RA1-02)
func TestR34PoolV4RevisionGas(t *testing.T) {
	w, sc := p4World(t, "v4")
	ta := w.poolTag("alice")
	gas := map[string][2]uint64{}
	note := func(k string, gc, gs uint64, err error) {
		if err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		if gc >= vComputeLimit || gs > vStorageLimit {
			t.Errorf("INVARIANT FAILS (gas): %s compute %d storage %d", k, gc, gs)
		}
		gas[k] = [2]uint64{gc, gs}
	}
	gc, gs, err := w.callFee(sc, "Register", "alice", 1000, 20000)
	note("Register", gc, gs, err)
	w.must(sc, "Register", "eve", 1000, nil)
	w.must(sc, "Fund", "sponsor", 1000000, nil, gtU("e", r33E1))
	h := r33E1*r33Len + 30
	tags := make([]string, 10)
	for i := range tags {
		tags[i] = ta
	}
	tags[9] = w.poolTag("eve")
	b := p4Synth10(t, h, tags, 0, make([]byte, 32), int(p3MaxTx))
	p4Anchor(t, w, sc, b, h)
	gc, gs, err = w.runAt(sc, p4Later(h, 10), h+1, "ProveBlock", "alice", 20000, gtU("h", h), gtS("hx", b.hx), gtU("ntx", p3MaxTx))
	note("ProveBlock 280 txs", gc, gs, err)
	part := strings.Repeat("ab", 6000)
	gc, gs, err = w.runAt(sc, p4Later(h, 10), h+2, "Stage", "alice", 20000, gtU("h", h+5), gtU("i", 63), gtS("hx", part))
	note("Stage 6,000 bytes", gc, gs, err)
	w.at(h + 3)
	gc, gs, err = w.callFee(sc, "MakeWhole", "sponsor", 1000, 20000, gtU("e", r33E1), gtS("x", ta))
	note("MakeWhole", gc, gs, err)
	w.at((r33E1+1)*r33Len + 100)
	gc, gs, err = w.callFee(sc, "ClaimMW", "alice", 0, 20000, gtU("e", r33E1))
	note("ClaimMW", gc, gs, err)
	var tok crypto.Hash
	tok[0] = 0x55
	if err := w.call(sc, "Fund", "eve", 1, map[crypto.Hash]uint64{tok: 5}, gtU("e", r33E1+1)); err != nil {
		t.Fatal(err)
	}
	gc, gs, err = w.callFee(sc, "SweepAsset", "owner", 0, 20000, gtS("asset", hex.EncodeToString(tok[:])), gtU("amt", 5), gtS("to", w.addr["eve"].String()))
	note("SweepAsset", gc, gs, err)
	keys := []string{}
	for k := range gas {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		t.Logf("%-22s compute %8d %5.1f%%  storage %6d %5.1f%%", k, gas[k][0], 100*float64(gas[k][0])/float64(vComputeLimit), gas[k][1], 100*float64(gas[k][1])/float64(vStorageLimit))
	}
}
