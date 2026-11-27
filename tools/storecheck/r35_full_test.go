package main

// R35 B344/B345 (findings BC-01..BC-04): the --full store gate. Each test damages the 3-block fixture store the way
// a crash or an ignored write error would, and requires the one problem kind that names it.

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deroproject/derohe/block"
	"github.com/deroproject/derohe/transaction"
)

func full(t *testing.T, fx *fixture) report {
	t.Helper()
	r, err := full_check(fx.store)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func has(r report, kind string) bool {
	for _, p := range r.Problems {
		if p.Kind == kind {
			return true
		}
	}
	return false
}

func put_record(t *testing.T, fx *fixture, i int64, id [32]byte, version uint64, height int64) {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(fx.store, "topo.map"), os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var rec [toporecord_size]byte
	copy(rec[:], id[:])
	binary.LittleEndian.PutUint64(rec[32:], version)
	binary.LittleEndian.PutUint64(rec[40:], uint64(height))
	if _, err := f.WriteAt(rec[:], i*toporecord_size); err != nil {
		t.Fatal(err)
	}
}

func TestR35StorecheckFullClean(t *testing.T) {
	fx := make_store(t)
	r := full(t, fx)
	if len(r.Problems) != 0 || r.Full == nil || r.Full.TxFiles != 1 || r.Full.BlockFiles != 3 || r.Full.SideBlocks != 0 ||
		r.Full.FirstTopo != 0 || r.Full.TxsUnreferenced != 0 {
		t.Fatalf("clean store: %+v %+v", r, r.Full)
	}
}

// a torn .tx is found by the file walk even when no topo record in any window lists it (BC-01)
func TestR35StorecheckFullTornTxOutsideAnyBlock(t *testing.T) {
	for _, keep := range []int{0, 3} {
		fx := make_store(t)
		var tx transaction.Transaction
		tx.Version, tx.TransactionType, tx.Value = 1, transaction.PREMINE, 77
		h := tx.GetHash()
		dir := filepath.Join(fx.store, "bltx_store", fmt.Sprintf("%02x", h[16]), fmt.Sprintf("%02x", h[17]))
		os.MkdirAll(dir, 0700)
		os.WriteFile(filepath.Join(dir, fmt.Sprintf("%x.tx", h[:])), tx.Serialize()[:keep], 0600)
		if r, _ := check(fx.store, 100); len(r.Problems) != 0 {
			t.Fatalf("the window scan cannot see an unlisted tx, got %v", kinds(r))
		}
		r := full(t, fx)
		if !has(r, "tx_file_torn") || r.Full.TxsUnreferenced != 1 {
			t.Fatalf("keep %d: torn unlisted tx not found: %v %+v", keep, kinds(r), r.Full)
		}
	}
}

func TestR35StorecheckFullTxHashAndPlace(t *testing.T) {
	fx := make_store(t)
	var other transaction.Transaction
	other.Version, other.TransactionType, other.Value = 1, transaction.PREMINE, 6
	os.WriteFile(fx.txp, other.Serialize(), 0600)
	if r := full(t, fx); !has(r, "tx_file_hash_mismatch") {
		t.Fatalf("hash mismatch not found: %v", kinds(r))
	}
	fx = make_store(t)
	wrong := filepath.Join(fx.store, "bltx_store", "ee", "ee")
	os.MkdirAll(wrong, 0700)
	os.Rename(fx.txp, filepath.Join(wrong, filepath.Base(fx.txp)))
	if r := full(t, fx); !has(r, "tx_file_misplaced") {
		t.Fatalf("misplaced tx not found: %v", kinds(r))
	}
}

// a lost topo write (BC-04) leaves a clean record inside the written range
func TestR35StorecheckFullTopoHole(t *testing.T) {
	fx := make_store(t)
	put_record(t, fx, 1, [32]byte{}, 0, 0)
	r := full(t, fx)
	if !has(r, "topo_hole") {
		t.Fatalf("hole not found: %v", kinds(r))
	}
}

func TestR35StorecheckFullTopoOrderRules(t *testing.T) {
	fx := make_store(t)
	put_record(t, fx, 2, fx.ids[0], 12, 2) // block 0's id again at topo 2
	if r := full(t, fx); !has(r, "topo_duplicate_id") {
		t.Fatalf("duplicate id not found: %v", kinds(r))
	}
	fx = make_store(t)
	put_record(t, fx, 2, fx.ids[2], 9, 2) // version 9 after 11
	if r := full(t, fx); !has(r, "topo_version_regress") {
		t.Fatalf("version regress not found: %v", kinds(r))
	}
	fx = make_store(t)
	put_record(t, fx, 1, fx.ids[1], 11, 5) // height 5 then 2
	if r := full(t, fx); !has(r, "topo_height_regress") {
		t.Fatalf("height regress not found: %v", kinds(r))
	}
}

// fastsync placeholders (zero id over a state version) are neither problems nor holes
func TestR35StorecheckFullPlaceholders(t *testing.T) {
	fx := make_store(t)
	put_record(t, fx, 0, [32]byte{}, 10, 0)
	os.Remove(fx.paths[0])
	r := full(t, fx)
	if len(r.Problems) != 0 || r.Placeholders != 1 || r.Full.FirstTopo != 1 {
		t.Fatalf("placeholder: %v %+v", kinds(r), r.Full)
	}
}

func TestR35StorecheckFullSideAndTornBlockFile(t *testing.T) {
	fx := make_store(t)
	var side block.Block
	side.Major_Version, side.Height, side.Timestamp = 1, 2, 9999
	side.Miner_TX.Version, side.Miner_TX.TransactionType = 1, transaction.PREMINE
	side.Tx_hashes = append(side.Tx_hashes, fx.txid)
	id := side.GetHash()
	dir := filepath.Join(fx.store, "bltx_store", fmt.Sprintf("%02x", id[0]), fmt.Sprintf("%02x", id[1]))
	os.MkdirAll(dir, 0700)
	p := filepath.Join(dir, fmt.Sprintf("%x.block_1_1_2", id[:]))
	os.WriteFile(p, side.Serialize(), 0600)
	r := full(t, fx)
	if len(r.Problems) != 0 || r.Full.SideBlocks != 1 || r.Full.TxsSideOnly != 0 {
		t.Fatalf("side block: %v %+v", kinds(r), r.Full)
	}
	os.WriteFile(p, side.Serialize()[:7], 0600)
	if r = full(t, fx); !has(r, "block_file_torn") {
		t.Fatalf("torn side block not found: %v", kinds(r))
	}
}

// --full refuses a live store before reading it (the shared store guard); the window mode is unchanged
func TestR35StorecheckFullStoreGuard(t *testing.T) {
	fx := make_store(t)
	parent := filepath.Dir(fx.store)
	saved := refuse_live
	defer func() { refuse_live = saved }()
	refuse_live = func(string) error { return errors.New("refused: live") }
	if rc := run([]string{"--full", "--data-dir", parent}); rc != 2 {
		t.Fatalf("guarded --full returned %d, want 2", rc)
	}
	if rc := run([]string{"--data-dir", parent}); rc != 0 {
		t.Fatalf("window mode returned %d, want 0", rc)
	}
	refuse_live = func(string) error { return nil }
	if rc := run([]string{"--full", "--data-dir", parent}); rc != 0 {
		t.Fatalf("--full on a copy returned %d, want 0", rc)
	}
}

// the live node stores are refused by the default guard (node 2's datadir under the home directory)
func TestR35StorecheckDefaultGuardRefusesNode2(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip("no home")
	}
	if err := refuse_live(filepath.Join(home, "derohe-persist", "node2", "data")); err == nil {
		t.Fatal("the default guard accepted node 2's live datadir")
	}
}

// a real NORMAL body cut inside its proof decodes without error and keeps its txid: only the re-serialization byte
// compare finds it, in both the window scan and the full walk
func TestR35StorecheckProofCutTx(t *testing.T) {
	h, err := os.ReadFile("../../glue/emission/testdata/hf3_414f79b8.tx.hex")
	if err != nil {
		t.Fatal(err)
	}
	body, err := hex.DecodeString(strings.TrimSpace(string(h)))
	if err != nil {
		t.Fatal(err)
	}
	var tx transaction.Transaction
	if err := tx.Deserialize(body); err != nil {
		t.Fatal(err)
	}
	txid := tx.GetHash()
	fx := make_store(t)
	dir := filepath.Join(fx.store, "bltx_store", fmt.Sprintf("%02x", txid[16]), fmt.Sprintf("%02x", txid[17]))
	os.MkdirAll(dir, 0700)
	p := filepath.Join(dir, fmt.Sprintf("%x.tx", txid[:]))
	os.WriteFile(p, body, 0600)
	if r := full(t, fx); len(r.Problems) != 0 {
		t.Fatalf("intact real body: %v", kinds(r))
	}
	for _, cut := range []int{1, 40} {
		os.WriteFile(p, body[:len(body)-cut], 0600)
		var c transaction.Transaction
		if err := c.Deserialize(body[:len(body)-cut]); err != nil || c.GetHash() != txid {
			t.Fatalf("premise (cut %d): decodes to the same txid: %v", cut, err)
		}
		if r := full(t, fx); !has(r, "tx_file_torn") {
			t.Fatalf("cut %d: proof-cut tx not found: %v", cut, kinds(r))
		}
	}
}
