package dvm

// R34 W34-2 gt_pool v3 / gt_beacon v2 test helpers (D-21 non-consensus: tests only, no DVM semantics or gas change).
// The v3 sources are read with gtCodeV3 (gametheory/contracts/); the R33 tests keep reading the frozen
// gametheory/contracts/r33/ copies through gtCode, so both versions are tested side by side.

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

// v3 parameters (gt_pool.bas v3 Initialize)
const (
	p3M     = uint64(8)  // smoothing epochs
	p3K     = uint64(8)  // Fund horizon
	p3Pcap  = uint64(50) // prover fees per epoch <= pcap % of the epoch's inflow
	p3MaxTx = uint64(280)
)

// installV3 installs the current (R34) source of a contract.
func (w *gtWorld) installV3(file, owner string) crypto.Hash {
	w.t.Helper()
	scid, gc, gs, err := gtInstallCapped(w.s, gtCodeV3(w.t, file), w.addr[owner]) // R34 D-GT-44: the chain's SCDATA and storage-gas cap
	if err != nil {
		w.t.Fatalf("install v3 %s: %v", file, err)
	}
	w.note(file+":Initialize", gc, gs)
	w.owners[scid] = file
	return scid
}

// p3Synth builds a valid block of height h from real block base: 10 miniblocks carrying height h, the given tags,
// keyhash indices and final bits, the given tip, and ntx fresh tx hashes with a varint tx count (1 or 2 bytes). The
// Go decoder must accept it.
func p3Synth(t *testing.T, base r33Block, h uint64, tags []string, kh []int, final []bool, tip []byte, ntx int) *plBlock {
	t.Helper()
	raw, _ := hex.DecodeString(base.Blob)
	bt := int(base.Txcount)
	p := len(raw) - 32*bt - 1
	q := p - 48*10 - 1
	if raw[q] != 10 || raw[q-33] != 1 {
		t.Fatalf("base block layout")
	}
	raw = raw[:p] // drop the tx count and the tx hashes
	copy(raw[q-32:q], tip)
	for i := 0; i < 10; i++ {
		off := q + 1 + 48*i
		raw[off] = 0x41
		if final[i] {
			raw[off] |= 0x20
		}
		copy(raw[off+3:off+8], plBE5(h))
		k := sha3.Sum256([]byte(fmt.Sprintf("keyhash-%d", kh[i])))
		copy(raw[off+16:off+32], k[:16])
		tg, _ := hex.DecodeString(tags[i])
		copy(raw[off+32:off+40], tg)
	}
	// R34 GT-B47 RA1-01: the header carries height h as a real block of height h does (block.go serialize: the height
	// varint at byte 10), so a start-anchored layout check (gt_pool v4 pproc: q == 112 + varint length of h) sees the
	// true layout of a block at any height; v3 never reads the header height
	var hb [10]byte
	nh := binary.PutUvarint(hb[:], h)
	var ob [10]byte
	no := binary.PutUvarint(ob[:], base.Height)
	raw = append(append(append([]byte{}, raw[:10]...), hb[:nh]...), raw[10+no:]...)
	var vb [10]byte
	raw = append(raw, vb[:binary.PutUvarint(vb[:], uint64(ntx))]...)
	for i := 0; i < ntx; i++ {
		x := sha3.Sum256([]byte(fmt.Sprintf("p3-tx-%d-%d", h, i)))
		raw = append(raw, x[:]...)
	}
	var bl block.Block
	if err := bl.Deserialize(raw); err != nil || len(bl.Tx_hashes) != ntx {
		t.Fatalf("p3Synth %d txs: Go decoder: %v", ntx, err)
	}
	id := sha3.Sum256(raw)
	var blid crypto.Hash
	copy(blid[:], id[:])
	return &plBlock{hx: hex.EncodeToString(raw), id: blid, ntx: uint64(ntx), raw: raw}
}

// p3Tags10 is 10 copies of tag with the last miniblock final
func p3Tags10(tag string) ([]string, []int, []bool) {
	tags := make([]string, 10)
	kh := make([]int, 10)
	final := make([]bool, 10)
	for i := range tags {
		tags[i] = tag
		kh[i] = i
	}
	final[9] = true
	return tags, kh, final
}

// p3ChunkArgs are the ProveBlockC / ProveParentC arguments: h, ntx, L and 22 Hash-typed 32-byte chunks
func p3ChunkArgs(h, ntx uint64, raw []byte) []rpc.Argument {
	args := []rpc.Argument{gtU("h", h), gtU("ntx", ntx), gtU("L", uint64(len(raw)))}
	for i := 0; i < 22; i++ {
		var c crypto.Hash
		if 32*i < len(raw) {
			copy(c[:], raw[32*i:])
		}
		args = append(args, rpc.Argument{Name: fmt.Sprintf("c%c", 'a'+i), DataType: rpc.DataHash, Value: c})
	}
	return args
}

// p3Pool is a v3 pool with the real mainnet test blocks
type p3Pool struct {
	w    *gtWorld
	scid crypto.Hash
	blk  []r33Block
}

func p3PoolReady(t *testing.T, extra ...string) *p3Pool {
	w := gtNew(t, append([]string{"owner", "alice", "bob", "carol", "prover", "sponsor", "eve"}, extra...)...)
	w.at(7911000)
	scid := w.installV3("gt_pool.bas", "owner")
	return &p3Pool{w: w, scid: scid, blk: r33LoadBlocks(t)}
}

// proveAt anchors real block k at its height with the tags and proves it at h + 1 (hex form)
func (p *p3Pool) proveAt(t *testing.T, k int, tags []string, prover string) error {
	t.Helper()
	h := p.blk[k].Height
	hx, blid, _ := r33Tagged(t, p.blk[k], tags)
	if _, _, err := p.w.runAt(p.scid, blid, h, "Anchor", "prover", 0); err != nil {
		t.Fatalf("anchor %d: %v", h, err)
	}
	var later crypto.Hash
	later[0], later[1] = byte(h), 0x34
	_, _, err := p.w.runAt(p.scid, later, h+1, "ProveBlock", prover, 20000, gtU("h", h), gtS("hx", hx), gtU("ntx", p.blk[k].Txcount))
	return err
}

// p3Liab reads the v3 conservation terms from the contract's storage over epochs lo..hi and checks both identities:
// balance == burned + sum P + sum stakes, and inF + inS == burned + sum P + outP + outC; and per epoch
// P<e> == Ff + Fs + Fr - Fp - claims - Fo. Returns sum P.
func p3Identities(t *testing.T, w *gtWorld, sc crypto.Hash, lo, hi uint64, tags []string) uint64 {
	t.Helper()
	opt := func(k string) uint64 { v, _ := w.vOptU(sc, k); return v }
	var sumP, stakes uint64
	for e := lo; e <= hi; e++ {
		P := opt(fmt.Sprintf("P%d", e))
		sumP += P
		var claims uint64
		for _, tg := range tags {
			claims += opt(fmt.Sprintf("c%d_%s", e, tg))
		}
		in := opt(fmt.Sprintf("Ff%d", e)) + opt(fmt.Sprintf("Fs%d", e)) + opt(fmt.Sprintf("Fr%d", e))
		out := opt(fmt.Sprintf("Fp%d", e)) + claims + opt(fmt.Sprintf("Fo%d", e))
		if in-out != P {
			t.Fatalf("INVARIANT FAILS (epoch provenance) e %d: Ff+Fs+Fr %d - Fp-claims-Fo %d != P %d", e, in, out, P)
		}
	}
	for _, tg := range tags {
		stakes += opt("s_" + tg)
	}
	burned := w.readU(sc, "burned")
	esc := opt("inM") - opt("outM") // v4 make-whole escrow (GT-B86); 0 on v3
	if held := w.held(sc, crypto.ZEROHASH); held != burned+sumP+stakes+esc {
		t.Fatalf("INVARIANT FAILS (conservation): SC holds %d, burned %d + pots %d + stakes %d + escrow %d", held, burned, sumP, stakes, esc)
	}
	if w.readU(sc, "inF")+w.readU(sc, "inS") != burned+sumP+w.readU(sc, "outP")+w.readU(sc, "outC") {
		t.Fatalf("INVARIANT FAILS (inflow provenance): inF %d + inS %d != burned %d + pots %d + outP %d + outC %d",
			w.readU(sc, "inF"), w.readU(sc, "inS"), burned, sumP, w.readU(sc, "outP"), w.readU(sc, "outC"))
	}
	return sumP
}
