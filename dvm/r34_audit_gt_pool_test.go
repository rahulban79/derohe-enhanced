package dvm

// R34 independent security audit of gametheory/contracts/gt_pool.bas (D-21 non-consensus: tests only, no DVM
// semantics, gas or contract change). Each test is a proof of concept for one finding (PA-xx) of the report
// r34/reports/audit-gt_pool.md, or the evidence that refutes a suspected attack. Helpers come from
// r33_pool_test.go (r33Pool, r33Tagged, proveAt), r33_verify_pool_test.go (plChain.synth, plBE5) and
// r33_blockproof_test.go (runAt, r33LoadBlocks).

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/deroproject/derohe/block"
	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
	"golang.org/x/crypto/sha3"
)

// paChecks reproduces pproc's structural checks (gt_pool.bas:230-251) for a claimed tx count ntx and miniblock
// count m on raw block bytes, and returns how many of the 13 checks pass (L bound, tx-count byte, miniblock-count
// byte, tip-count byte, 10 height fields minus the ones that fail) and whether all pass.
func paChecks(raw []byte, ntx, m int, h uint64) (int, bool) {
	L := len(raw)
	if ntx > 127 || L <= 32*ntx+48*m+46 {
		return 0, false
	}
	n := 1
	p := L - 32*ntx - 1
	all := true
	if int(raw[p]) == ntx {
		n++
	} else {
		all = false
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

// PA-09 (REFUTED): no alternative parse. For every real mainnet block of the test data, every synthesized block with
// 0..127 transactions, and every claimed tx count other than the true one, at least one pproc check fails, so a
// caller cannot shift the parse onto bytes it controls. The contract itself refuses every wrong ntx on a real block.
// Also: the stored tip slot q-32 is never 32-byte aligned with a tx hash (offset 48m+34 = 2 or 18 mod 32), so a shifted
// "tip" can never be a whole tx id whose preimage an attacker knows.
func TestR34AuditPoolAltParseRefuted(t *testing.T) {
	blks := r33LoadBlocks(t)
	best := 0
	for _, rb := range blks {
		raw, _ := hex.DecodeString(rb.Blob)
		for ntx := 0; ntx <= 127; ntx++ {
			n, all := paChecks(raw, ntx, 10, rb.Height)
			if ntx == int(rb.Txcount) {
				if !all {
					t.Fatalf("true parse of %d fails", rb.Height)
				}
				continue
			}
			if all {
				t.Fatalf("height %d: alternative parse ntx=%d passes every pproc check", rb.Height, ntx)
			}
			if n > best {
				best = n
			}
		}
	}
	// synthesized blocks with every tx count 0..127 (random tx hashes)
	c := &plChain{t: t, base: blks, b: map[uint64]*plBlock{}}
	tags := make([]string, 10)
	for i := range tags {
		tags[i] = "a1b2c3d4e5f60718"
	}
	kh := []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	final := make([]bool, 10)
	final[9] = true
	h := uint64(7915141)
	for extra := 0; extra <= 127; extra++ {
		b := c.synth(blks[0], h, tags, kh, final, make([]byte, 32), extra)
		for ntx := 0; ntx <= 127; ntx++ {
			n, all := paChecks(b.raw, ntx, 10, h)
			if ntx == extra {
				if !all {
					t.Fatalf("true parse with %d txs fails", extra)
				}
				continue
			}
			if all {
				t.Fatalf("%d txs: alternative parse ntx=%d passes", extra, ntx)
			}
			if n > best {
				best = n
			}
		}
	}
	t.Logf("alternative parses: at most %d of 13 checks pass (the 10 height fields are the binding part)", best)
	for m := 1; m <= 10; m++ {
		if (48*m+34)%32 == 0 {
			t.Fatalf("tip slot aligned for m=%d", m)
		}
	}
	// the contract refuses every wrong ntx on a real anchored block
	p := r33PoolReady(t)
	w, sc := p.w, p.scid
	ta := w.poolTag("alice")
	w.at(r33E1*r33Len + 10)
	w.must(sc, "Register", "alice", 1000, nil)
	hx, blid, _ := r33Tagged(t, p.blk[0], []string{ta})
	hh := p.blk[0].Height
	if _, _, err := w.runAt(sc, blid, hh, "Anchor", "prover", 0); err != nil {
		t.Fatalf("anchor: %v", err)
	}
	var later crypto.Hash
	later[0] = 0x34
	for ntx := uint64(1); ntx <= 127; ntx++ {
		if _, _, err := w.runAt(sc, later, hh+1, "ProveBlock", "prover", 20000, gtU("h", hh), gtS("hx", hx), gtU("ntx", ntx)); err == nil {
			t.Fatalf("ProveBlock accepted wrong ntx %d", ntx)
		}
	}
	if _, _, err := w.runAt(sc, later, hh+1, "ProveBlock", "prover", 20000, gtU("h", hh), gtS("hx", hx), gtU("ntx", 0)); err != nil {
		t.Fatalf("true ntx refused: %v", err)
	}
}

// paBlock128 builds a valid block (Go decoder accepts it) with n >= 128 transactions: the tx count is a 2-byte varint
func paBlock128(t *testing.T, base r33Block, h uint64, tag string, tip []byte, n int) (string, crypto.Hash, []byte) {
	t.Helper()
	c := &plChain{t: t, base: nil, b: map[uint64]*plBlock{}}
	tags := make([]string, 10)
	for i := range tags {
		tags[i] = tag
	}
	final := make([]bool, 10)
	final[9] = true
	b := c.synth(base, h, tags, []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, final, tip, 0)
	raw := b.raw[:len(b.raw)-1] // drop the 1-byte tx count 0
	var vb [10]byte
	k := binary.PutUvarint(vb[:], uint64(n))
	raw = append(raw, vb[:k]...)
	for i := 0; i < n; i++ {
		x := sha3.Sum256([]byte(fmt.Sprintf("pa-tx-%d-%d", h, i)))
		raw = append(raw, x[:]...)
	}
	var bl block.Block
	if err := bl.Deserialize(raw); err != nil || len(bl.Tx_hashes) != n {
		t.Fatalf("synth %d-tx block refused by the Go decoder: %v", n, err)
	}
	id := sha3.Sum256(raw)
	var blid crypto.Hash
	copy(blid[:], id[:])
	return hex.EncodeToString(raw), blid, raw
}

// PA-01 (low, CONFIRMED): a main-chain block with >= 128 transactions can never be proven (ntx > 127 is refused and a
// 2-byte tx-count varint never matches the 1-byte table), so its members' miniblocks are never credited and the
// ProveParent walk-back stops at it: every earlier block of the epoch needs its own Anchor. Storage gas also bounds
// the provable size: the measured slope per tx is reported.
func TestR34AuditPool128TxUnprovable(t *testing.T) {
	p := r33PoolReady(t)
	w, sc := p.w, p.scid
	ta := w.poolTag("alice")
	w.at(r33E1*r33Len + 10)
	w.must(sc, "Register", "alice", 1000, nil)
	w.must(sc, "Fund", "sponsor", 1000000, nil, gtU("e", r33E1))
	h := r33E1*r33Len + 50
	// parent at h-1 (0 txs) and the stuffed child at h (128 txs) whose tip is the parent
	c := &plChain{t: t, b: map[uint64]*plBlock{}}
	tags := make([]string, 10)
	for i := range tags {
		tags[i] = ta
	}
	final := make([]bool, 10)
	final[9] = true
	parent := c.synth(p.blk[0], h-1, tags, []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, final, make([]byte, 32), 0)
	chx, cid, _ := paBlock128(t, p.blk[0], h, ta, parent.id[:], 128)
	if _, _, err := w.runAt(sc, cid, h, "Anchor", "prover", 0); err != nil {
		t.Fatalf("anchor: %v", err)
	}
	var later crypto.Hash
	later[0] = 0x80
	for ntx := uint64(0); ntx <= 128; ntx++ {
		if _, _, err := w.runAt(sc, later, h+1, "ProveBlock", "prover", 20000, gtU("h", h), gtS("hx", chx), gtU("ntx", ntx)); err == nil {
			t.Fatalf("a 128-tx block was proven with ntx=%d", ntx)
		}
	}
	if _, _, err := w.runAt(sc, later, h+1, "ProveParent", "prover", 20000, gtU("h", h-1), gtS("hx", parent.hx), gtU("ntx", 0)); err == nil {
		t.Fatalf("parent proven through an unproven child")
	}
	if w.vExists(sc, fmt.Sprintf("W%d_%s", r33E1, ta)) {
		t.Fatalf("credited")
	}
	t.Logf("PA-01: the 128-tx block at %d and its parent stay unproven: alice's 18 tagged miniblocks earn nothing", h)
	// storage-gas slope: proofs of 0 and 127 txs (fresh heights, same members)
	gs := map[int]uint64{}
	for i, n := range []int{0, 127} {
		hh := h + 10 + uint64(i)
		b := c.synth(p.blk[0], hh, tags, []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, final, make([]byte, 32), n)
		if _, _, err := w.runAt(sc, b.id, hh, "Anchor", "prover", 0); err != nil {
			t.Fatalf("anchor: %v", err)
		}
		_, g, err := w.runAt(sc, later, hh+1, "ProveBlock", "prover", 20000, gtU("h", hh), gtS("hx", b.hx), gtU("ntx", uint64(n)))
		if err != nil {
			t.Fatalf("prove %d txs: %v", n, err)
		}
		gs[n] = g
	}
	slope := float64(gs[127]-gs[0]) / 127
	t.Logf("storage gas: 0 txs %d, 127 txs %d, slope %.1f per tx -> a 1-byte-varint parser would exhaust 20000 at ~%d txs",
		gs[0], gs[127], slope, int(float64(20000-gs[0])/slope))
}

// PA-02 (low, CONFIRMED): Rollover(e) moves epoch e's leftover into the CURRENT epoch of the caller's block, and the
// call is open forever after (e+5)*len+grace, so whoever calls first chooses which later epoch receives it. A member
// that dominates one epoch's credits calls Rollover in that epoch (or waits for one) and collects the leftover there.
func TestR34AuditPoolRolloverSteering(t *testing.T) {
	open := r33RolloverOpen(r33E1)
	got := map[uint64]uint64{}
	for _, at := range []uint64{open, open + 3*r33Len} {
		p := r33PoolReady(t)
		w, sc := p.w, p.scid
		ta := w.poolTag("alice")
		w.at(r33E1*r33Len + 10)
		w.must(sc, "Register", "alice", 1000, nil)
		w.must(sc, "Fund", "sponsor", 1000000, nil, gtU("e", r33E1)) // nobody mines in r33E1: all of it is leftover
		left := w.readU(sc, fmt.Sprintf("P%d", r33E1))
		w.at(at)
		w.must(sc, "Rollover", "alice", 0, nil, gtU("e", r33E1))
		cur := at / r33Len
		if v := w.readU(sc, fmt.Sprintf("P%d", cur)); v != left {
			t.Fatalf("rollover at %d: P%d = %d, want %d", at, cur, v, left)
		}
		got[cur] = left
		_ = ta
		t.Logf("PA-02: Rollover called at height %d moves %d into epoch %d (the caller's timing picks the epoch)", at, left, cur)
	}
	if len(got) != 2 {
		t.Fatalf("both timings landed in one epoch")
	}
}

// PA-03 (low, CONFIRMED): credit is decided at PROOF time. A block proven before its miner's Register leaves that
// miner's tagged miniblocks uncredited forever (pr<h> = 1 refuses a second proof). Anyone may prove, so a rival can
// front-run a pending Register with ProveBlock of the miner's recent blocks.
func TestR34AuditPoolProveBeforeRegister(t *testing.T) {
	p := r33PoolReady(t)
	w, sc := p.w, p.scid
	ta, tb := w.poolTag("alice"), w.poolTag("bob")
	w.at(r33E1*r33Len + 10)
	w.must(sc, "Register", "bob", 1000, nil) // the rival
	w.must(sc, "Fund", "sponsor", 1000000, nil, gtU("e", r33E1))
	// alice mined 6 tagged miniblocks before registering; bob 1
	if err := p.proveAt(t, 0, []string{ta, ta, ta, ta, ta, ta, tb}, "bob"); err != nil {
		t.Fatalf("prove: %v", err)
	}
	w.must(sc, "Register", "alice", 1000, nil)
	hx, _, _ := r33Tagged(t, p.blk[0], []string{ta, ta, ta, ta, ta, ta, tb})
	var later crypto.Hash
	later[0] = 0x03
	if _, _, err := w.runAt(sc, later, p.blk[0].Height+2, "ProveBlock", "alice", 20000, gtU("h", p.blk[0].Height), gtS("hx", hx), gtU("ntx", 0)); err == nil {
		t.Fatalf("re-proof accepted")
	}
	if w.vExists(sc, fmt.Sprintf("W%d_%s", r33E1, ta)) {
		t.Fatalf("alice credited")
	}
	w.at(r33ClaimOpen(r33E1))
	w.mustFail(sc, "Claim", "alice", 0, nil, "no credit", gtU("e", r33E1))
	pool := w.readU(sc, fmt.Sprintf("P%d", r33E1))
	w.must(sc, "Claim", "bob", 0, nil, gtU("e", r33E1))
	t.Logf("PA-03: alice's 6 miniblocks lost; bob (1 miniblock, TW %d) claims %d of %d (cap 30 %%)", w.readU(sc, fmt.Sprintf("TW%d", r33E1)),
		w.readU(sc, fmt.Sprintf("c%d_%s", r33E1, tb)), pool)
}

// PA-04 (low, CONFIRMED): SetMcount is an owner power that survives deployment. Set to anything but 10 before the
// first Register, no mainnet block (10 miniblocks by consensus) can ever be proven, so no credit, no Claim, and every
// sponsor Fund and entry fee only rolls from epoch to epoch forever (net of the burn). Members can read mcount first.
func TestR34AuditPoolSetMcountBricks(t *testing.T) {
	p := r33PoolReady(t)
	w, sc := p.w, p.scid
	ta := w.poolTag("alice")
	w.at(7911000)
	w.must(sc, "SetMcount", "owner", 0, nil, gtU("n", 9))
	w.must(sc, "Register", "alice", 1000, nil)
	w.mustFail(sc, "SetMcount", "owner", 0, nil, "after the first member", gtU("n", 10))
	w.at(r33E1*r33Len + 10)
	w.must(sc, "Fund", "sponsor", 1000000, nil, gtU("e", r33E1))
	for k := range p.blk {
		if err := p.proveAt(t, k, []string{ta}, "prover"); err == nil {
			t.Fatalf("block %d proven with mcount 9", p.blk[k].Height)
		}
	}
	w.at(r33ClaimOpen(r33E1))
	w.mustFail(sc, "Claim", "alice", 0, nil, "no credit can exist", gtU("e", r33E1))
	w.at(r33RolloverOpen(r33E1))
	w.must(sc, "Rollover", "eve", 0, nil, gtU("e", r33E1))
	t.Logf("PA-04: with mcount 9 all %d real mainnet blocks are unprovable; the sponsor's %d only rolls forward", len(p.blk), w.readU(sc, fmt.Sprintf("P%d", r33RolloverOpen(r33E1)/r33Len)))
}

// PA-05 (info, CONFIRMED): no entrypoint reads ASSETVALUE, and none sends an asset, so a token deposited with any call
// is accepted and held forever (GT-A13 covers DERO only).
func TestR34AuditPoolAssetStuck(t *testing.T) {
	p := r33PoolReady(t)
	w, sc := p.w, p.scid
	var tok crypto.Hash
	tok[0], tok[31] = 0x7a, 0x01
	w.at(r33E1*r33Len + 10)
	if err := w.call(sc, "Anchor", "eve", 0, map[crypto.Hash]uint64{tok: 5000}); err != nil {
		t.Fatalf("anchor with an asset: %v", err)
	}
	if err := w.call(sc, "Fund", "eve", 100, map[crypto.Hash]uint64{tok: 7000}, gtU("e", r33E1)); err != nil {
		t.Fatalf("fund with an asset: %v", err)
	}
	if got := w.held(sc, tok); got != 12000 {
		t.Fatalf("asset held %d", got)
	}
	t.Logf("PA-05: SC holds 12000 units of a foreign asset with no path out")
}

// PA-06 (info, CONFIRMED): anonymous (ring > 2) callers. SIGNER() is 33 zero bytes: Register, Lock, Unlock and Claim
// refuse it (IS_ADDRESS_VALID / tag lookup); Anchor and Fund accept it; an anonymous ProveBlock that earns the prover
// fee REVERTS (SEND to the zero key panics), so provers must use ring size 2.
func TestR34AuditPoolAnonymous(t *testing.T) {
	p := r33PoolReady(t)
	w, sc := p.w, p.scid
	ta := w.poolTag("alice")
	w.at(r33E1*r33Len + 10)
	w.must(sc, "Register", "alice", 1000, nil)
	// (simulator artefact: a reverted anonymous call WITH a deposit panics in ErrorRevert, simulator.go:192/278,
	// because the zero key has no balance leaf; on chain the deposit is burned and the fee kept. So the refusals
	// are shown without a deposit, and Lock's refusal by the missing tag of the zero key.)
	if w.callAnon(sc, "Register", 0) == nil {
		t.Fatalf("anonymous Register")
	}
	z := sha3.Sum256(make([]byte, 33))
	if w.vExists(sc, "tag_"+hex.EncodeToString(z[:8])) {
		t.Fatalf("the zero key has a tag")
	}
	if w.callAnon(sc, "Unlock", 0) == nil {
		t.Fatalf("anonymous Unlock")
	}
	if w.callAnon(sc, "Fund", 5000, gtU("e", r33E1)) != nil { // success: no revert path
		t.Fatalf("anonymous Fund refused")
	}
	if w.callAnon(sc, "Anchor", 0) != nil {
		t.Fatalf("anonymous Anchor refused")
	}
	h := p.blk[0].Height
	hx, blid, _ := r33Tagged(t, p.blk[0], []string{ta})
	if _, _, err := w.runAt(sc, blid, h, "Anchor", "nobody", 0); err != nil {
		t.Fatalf("anon anchor: %v", err)
	}
	var later crypto.Hash
	later[0] = 0x06
	if _, _, err := w.runAt(sc, later, h+1, "ProveBlock", "nobody", 20000, gtU("h", h), gtS("hx", hx), gtU("ntx", 0)); err == nil {
		t.Fatalf("anonymous ProveBlock with a prover fee succeeded")
	}
	if _, _, err := w.runAt(sc, later, h+1, "ProveBlock", "prover", 20000, gtU("h", h), gtS("hx", hx), gtU("ntx", 0)); err != nil {
		t.Fatalf("ring-2 ProveBlock: %v", err)
	}
	w.at(r33ClaimOpen(r33E1))
	if w.callAnon(sc, "Claim", 0, gtU("e", r33E1)) == nil {
		t.Fatalf("anonymous Claim")
	}
}

// PA-07 (info, CONFIRMED): Fund(e) has no upper bound on e. A sponsor typo (e = cur + 10^9) locks the deposit until
// that epoch comes (never in practice); Rollover refuses it. A wrapped e (where (e+5)*epochlen overflows) is harmless:
// it can be rolled over at once into the current epoch, and no credit can exist for it, so Claim never pays from it.
func TestR34AuditPoolFarFutureFund(t *testing.T) {
	p := r33PoolReady(t)
	w, sc := p.w, p.scid
	w.at(r33E1*r33Len + 10)
	far := r33E1 + 1000000000
	w.must(sc, "Fund", "sponsor", 500000, nil, gtU("e", far))
	w.at(r33E1*r33Len + 100*r33Len)
	w.mustFail(sc, "Rollover", "eve", 0, nil, "far-future pool locked", gtU("e", far))
	// wrapped epoch: (e+5)*400+100 mod 2^64 <= height
	H := w.s.height
	var e uint64
	for x := uint64(0); x < 400; x++ { // smallest e with (e+5)*400 >= 2^64, then shift so the wrapped value is <= H
		cand := (^uint64(0))/400 - 4 + x
		if (cand+5)*400+100 <= H && (cand+5)*400 < 1<<40 && cand > H {
			e = cand
			break
		}
	}
	if e == 0 {
		t.Fatalf("no wrapped epoch found")
	}
	w.must(sc, "Fund", "sponsor", 1000, nil, gtU("e", e))
	cur := H / r33Len
	before := w.read(sc, fmt.Sprintf("P%d", cur))
	w.must(sc, "Rollover", "eve", 0, nil, gtU("e", e))
	b0 := uint64(0)
	if before != nil {
		b0 = before.(uint64)
	}
	if got := w.readU(sc, fmt.Sprintf("P%d", cur)); got != b0+800 {
		t.Fatalf("wrapped rollover moved %d", got-b0)
	}
	if w.callAnon(sc, "Claim", 0, gtU("e", e)) == nil {
		t.Fatalf("claim of a wrapped epoch")
	}
	w.mustFail(sc, "Claim", "alice", 0, nil, "no member, no credit", gtU("e", e))
	t.Logf("PA-07: Fund(cur+1e9) locked; wrapped e=%d rolled at once into epoch %d (no loss)", e, cur)
}

// R33 fixes re-checked on the deployed code: GT-A01 (Initialize once), GT-A12 (no anonymous owner), GT-A13 (every
// no-deposit entrypoint refuses DERO), GT-A15 (no parameter setter except SetMcount, which is owner-only, bounded
// 1..10 and closed after the first member). Internal functions are not callable (lower-case first letter,
// dvm/dvm.go:370-372).
func TestR34AuditPoolR33FixesHold(t *testing.T) {
	w := gtNew(t, "owner", "eve", "alice")
	w.at(7911000)
	if _, _, _, err := w.s.SCInstall(gtCode(t, "gt_pool.bas"), map[crypto.Hash]uint64{}, rpc.Arguments{}, nil, 0); err == nil {
		t.Fatalf("A12: anonymous install accepted")
	}
	sc := w.install("gt_pool.bas", "owner")
	w.mustFail(sc, "Initialize", "eve", 0, nil, "A01")
	w.mustFail(sc, "Initialize", "owner", 0, nil, "A01")
	if w.read(sc, "owner") != w.raw("owner") {
		t.Fatalf("owner changed")
	}
	w.must(sc, "Register", "alice", 1000, nil)
	for _, c := range []struct {
		e    string
		args []rpc.Argument
	}{
		{"SetMcount", []rpc.Argument{gtU("n", 10)}},
		{"Anchor", nil},
		{"Unlock", nil},
		{"ProveBlock", []rpc.Argument{gtU("h", 1), gtS("hx", "00"), gtU("ntx", 0)}},
		{"ProveParent", []rpc.Argument{gtU("h", 1), gtS("hx", "00"), gtU("ntx", 0)}},
		{"Claim", []rpc.Argument{gtU("e", 1)}},
		{"Rollover", []rpc.Argument{gtU("e", 1)}},
	} {
		w.mustFail(sc, c.e, "owner", 1, nil, "A13 deposit", c.args...)
	}
	w.mustFail(sc, "Register", "eve", 1001, nil, "exact fee")
	for _, f := range []string{"SetParams", "pproc", "credit", "inflow", "census", "hexh", "mytag", "isfinal", "pget"} {
		if err := w.call(sc, f, "owner", 0, nil); err == nil {
			t.Fatalf("%s callable", f)
		}
	}
	w.mustFail(sc, "SetMcount", "owner", 0, nil, "A15: closed after the first member", gtU("n", 5))
}
