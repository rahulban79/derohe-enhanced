package blockchain

// R36 B345 (guard class storage-crash-safety, user decision D-58 2026-11-28): storage-order fixes, proven to accept
// the same blocks. All tests run on throw-away simulator chains / storefs trees in t.TempDir(), never a real datadir.
//
//   write-first block storage: StoreBlock wrote the new file only after deleting the old copies, so a failed write (or a
//     crash between the two) left no file for an accepted block. It writes first now, then deletes the other copies.
//   write-first tx migration: migrate_old_tx deleted the legacy tx file before writing the new-layout copy.
//   topo write error: the error of Topo_store.Write in Add_Complete_Block was dropped (TestR35TopoWriteFailureRefused).
//
//   differential: one block sequence (main chain, siblings at the same height, duplicates, a block with an unknown
//     tip) is replayed on a fresh chain with the pre-r36 order (r36_legacy_storage) and with the r36 order. Every
//     accept/reject verdict, the top, the topo height, the state merkle root, topo.map and every file of bltx_store
//     (name and bytes) must be identical after every step.

import (
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/deroproject/derohe/block"
	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/globals"
	"github.com/deroproject/derohe/rpc"
)

// the regular files of block h in its bltx_store directory
func r36_block_files(t *testing.T, s *storefs, h crypto.Hash) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	dir := s.getpath(h)
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), fmt.Sprintf("%x.block", h[:])) && e.Type().IsRegular() {
			b, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			out[e.Name()] = b
		}
	}
	return out
}

func r36_store_panics(c *Blockchain, bl *block.Block, v uint64) (p interface{}) {
	defer func() { p = recover() }()
	c.StoreBlock(bl, v)
	return nil
}

// A re-store that cannot write its file keeps the block's existing copy (the pre-r36 order deleted it first).
func TestR36StoreBlockFailedWriteKeepsCopy(t *testing.T) {
	c := r35_istart(t)
	for i := 0; i < 3; i++ {
		if err, ok := c.mine(t); err != nil || !ok {
			t.Fatalf("premise: block %d: %v", i, err)
		}
	}
	top := c.chain.Get_Top_ID()
	bl, err := c.chain.Load_BL_FROM_ID(top)
	if err != nil {
		t.Fatal(err)
	}
	ss, err := c.chain.ReadBlockSnapshotVersion(top)
	if err != nil {
		t.Fatal(err)
	}
	s := &c.chain.Store.Block_tx_store
	diff := c.chain.Get_Difficulty_At_Tips(bl.Tips)
	have := block_filename(top, diff, ss, bl.Height)
	if got := r36_block_files(t, s, top); len(got) != 1 || got[have] == nil {
		t.Fatalf("premise: one stored copy named %s, got %v", have, len(got))
	}

	for _, legacy := range []bool{false, true} {
		t.Run(fmt.Sprintf("legacy=%v", legacy), func(t *testing.T) {
			// a non-empty directory where the new file must go: the write fails, os.Remove cannot remove it
			trap := filepath.Join(s.getpath(top), block_filename(top, diff, ss+1000, bl.Height))
			if err := os.MkdirAll(filepath.Join(trap, "x"), 0700); err != nil {
				t.Fatal(err)
			}
			old := r36_legacy_storage
			r36_legacy_storage = legacy
			p := r36_store_panics(c.chain, bl, ss+1000)
			r36_legacy_storage = old
			if p == nil {
				t.Fatal("premise: the write into a directory must fail (StoreBlock panics)")
			}
			got := r36_block_files(t, s, top)
			if legacy {
				if len(got) != 0 {
					t.Fatalf("the pre-r36 order should have lost the copy (documents the defect), got %d files", len(got))
				}
			} else if len(got) != 1 || string(got[have]) != string(bl.Serialize()) {
				t.Fatalf("the failed re-store lost the block's stored copy: %d files", len(got))
			}
			if err := os.RemoveAll(trap); err != nil {
				t.Fatal(err)
			}
			c.chain.StoreBlock(bl, ss) // restore (the legacy case deleted it)
		})
	}

	// a re-store with a new version leaves exactly one copy: the new one (the old one is deleted after the write)
	c.chain.StoreBlock(bl, ss+1)
	got := r36_block_files(t, s, top)
	if len(got) != 1 || got[block_filename(top, diff, ss+1, bl.Height)] == nil {
		t.Fatalf("after a re-store: want only the new copy, got %d files", len(got))
	}
	c.chain.StoreBlock(bl, ss)
	if v, err := c.chain.ReadBlockSnapshotVersion(top); err != nil || v != ss {
		t.Fatalf("restore: version %d err %v, want %d", v, err, ss)
	}
}

// the regular files under root: relative path -> sha256 of the bytes
func r36_tree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().IsRegular() {
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			rel, _ := filepath.Rel(root, p)
			out[rel] = fmt.Sprintf("%x", sha256.Sum256(b))
		}
		return nil
	})
	return out
}

// migrate_one_tx: the r36 order leaves the files the pre-r36 order left, in every layout case, and keeps the legacy copy
// when the new copy cannot be written (the pre-r36 order lost it).
func TestR36MigrateOneTxWriteFirst(t *testing.T) {
	old := r36_legacy_storage
	defer func() { r36_legacy_storage = old }()

	var differ, same, fresh [32]byte
	differ[0], differ[1], differ[16], differ[17] = 0x11, 0x22, 0x33, 0x44
	same[0], same[1], same[16], same[17] = 0x55, 0x66, 0x55, 0x66 // legacy dir == new dir
	fresh[0], fresh[1], fresh[16], fresh[17] = 0x77, 0x01, 0x02, 0x03
	data := []byte("tx bytes")

	type layout func(s *storefs)
	put := func(dir string, h [32]byte, b []byte) {
		os.MkdirAll(dir, 0700)
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%x.tx", h[:])), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		name string
		h    [32]byte
		set  layout
	}{
		{"legacy-only", differ, func(s *storefs) { put(s.getpath(differ), differ, data) }},
		{"legacy-and-new", differ, func(s *storefs) {
			put(s.getpath(differ), differ, data)
			put(s.getpathtx(differ), differ, []byte("stale"))
		}},
		{"new-only-stale", differ, func(s *storefs) { put(s.getpathtx(differ), differ, []byte("stale")) }},
		{"same-dir", same, func(s *storefs) { put(s.getpath(same), same, []byte("stale")) }},
		{"nothing", fresh, func(s *storefs) {}},
	}
	for _, cs := range cases {
		trees := map[bool]map[string]string{}
		for _, legacy := range []bool{true, false} {
			s := &storefs{basedir: t.TempDir()}
			cs.set(s)
			r36_legacy_storage = legacy
			s.migrate_one_tx(cs.h, data)
			trees[legacy] = r36_tree(t, s.basedir)
			if b, err := s.ReadTX(cs.h); err != nil || string(b) != string(data) {
				t.Fatalf("%s legacy=%v: ReadTX after migration = %q, %v", cs.name, legacy, b, err)
			}
		}
		if fmt.Sprint(trees[true]) != fmt.Sprint(trees[false]) {
			t.Fatalf("%s: r36 order left %v, pre-r36 order left %v", cs.name, trees[false], trees[true])
		}
	}

	// the new-layout directory cannot be created (a file is in the way): the legacy copy must survive
	for _, legacy := range []bool{false, true} {
		s := &storefs{basedir: t.TempDir()}
		put(s.getpath(differ), differ, data)
		blocker := filepath.Dir(s.getpathtx(differ))
		os.MkdirAll(filepath.Dir(blocker), 0700)
		os.RemoveAll(blocker)
		if err := os.WriteFile(blocker, []byte("not a dir"), 0600); err != nil {
			t.Fatal(err)
		}
		r36_legacy_storage = legacy
		s.migrate_one_tx(differ, data)
		_, err := os.Stat(filepath.Join(s.getpath(differ), fmt.Sprintf("%x.tx", differ[:])))
		if legacy && err == nil {
			t.Fatal("premise: the pre-r36 order deletes the legacy copy before the failing write")
		}
		if !legacy && err != nil {
			t.Fatalf("the failed migration lost the legacy copy: %v", err)
		}
	}
}

type r36_step struct {
	verdict string
	top     crypto.Hash
	topo    int64
	height  int64
	merkle  crypto.Hash
	topomap string
	files   string
}

func r36_copy_cbl(t *testing.T, cbl *block.Complete_Block) *block.Complete_Block {
	var bl block.Block
	if err := bl.Deserialize(cbl.Bl.Serialize()); err != nil {
		t.Fatal(err)
	}
	return &block.Complete_Block{Bl: &bl, Txs: cbl.Txs}
}

func r36_observe(t *testing.T, c *Blockchain, err error, ok bool) r36_step {
	t.Helper()
	st := r36_step{verdict: fmt.Sprintf("%v/%v", ok, err), top: c.Get_Top_ID(), topo: c.Load_TOPO_HEIGHT(), height: c.Get_Height()}
	if v, e := c.ReadBlockSnapshotVersion(st.top); e == nil {
		st.merkle, _ = c.Load_Merkle_Hash(v)
	}
	c.Store.Topo_store.Sync()
	if b, e := os.ReadFile(c.Store.Topo_store.topomapping.Name()); e == nil {
		st.topomap = fmt.Sprintf("%x", sha256.Sum256(b))
	}
	tree := r36_tree(t, filepath.Join(c.Store.Block_tx_store.basedir, "bltx_store"))
	keys := make([]string, 0, len(tree))
	for k := range tree {
		keys = append(keys, k+"="+tree[k])
	}
	sort.Strings(keys)
	st.files = strings.Join(keys, "\n")
	return st
}

// a fresh simulator chain in its own t.TempDir() (r35_istart)
func r36_fresh(t *testing.T) (*Blockchain, rpc.Address) {
	t.Helper()
	c := r35_istart(t)
	return c.chain, c.miner
}

func TestR36StorageDifferentialSameBlocks(t *testing.T) {
	old := r36_legacy_storage
	defer func() { r36_legacy_storage = old }()
	globals.InitializeLog(io.Discard, io.Discard)

	// 1. generate a block sequence on a chain running the r36 order
	r36_legacy_storage = false
	gen, miner := r36_fresh(t)
	var seq []*block.Complete_Block
	add := func(cbl *block.Complete_Block) {
		seq = append(seq, r36_copy_cbl(t, cbl))
		gen.Add_Complete_Block(r36_copy_cbl(t, cbl))
	}
	seal := func(cbl *block.Complete_Block) *block.Complete_Block {
		cbl.Bl.MiniBlocks = append(cbl.Bl.MiniBlocks[:0], ConvertBlockToMiniblock(*cbl.Bl, miner))
		return cbl
	}
	for i := 0; i < 14; i++ {
		cbl, _, err := gen.Create_new_miner_block(miner)
		if err != nil {
			t.Fatal(err)
		}
		main := seal(r36_copy_cbl(t, cbl))
		add(main)
		if i%3 == 1 { // a sibling at the same height (another timestamp), after the main block
			sib := r36_copy_cbl(t, cbl)
			sib.Bl.Timestamp += 7
			add(seal(sib))
		}
		if i%4 == 2 { // the same block again
			add(main)
		}
		if i%5 == 3 { // a block whose tip is unknown
			bad := r36_copy_cbl(t, cbl)
			bad.Bl.Tips = []crypto.Hash{{0xde, 0xad, byte(i)}}
			add(seal(bad))
		}
	}

	// 2. replay it on fresh chains, pre-r36 order and r36 order, and compare after every step
	run := func(legacy bool) []r36_step {
		r36_legacy_storage = legacy
		c, _ := r36_fresh(t)
		var out []r36_step
		for _, cbl := range seq {
			err, ok := c.Add_Complete_Block(r36_copy_cbl(t, cbl))
			out = append(out, r36_observe(t, c, err, ok))
		}
		return out
	}
	legacy, current := run(true), run(false)
	accepted, rejected := 0, 0
	for i := range seq {
		if legacy[i] != current[i] {
			t.Fatalf("step %d differs:\n pre-r36 %+v\n r36     %+v", i, legacy[i], current[i])
		}
		if strings.HasPrefix(current[i].verdict, "true/") {
			accepted++
		} else {
			rejected++
		}
	}
	if accepted < 14 || rejected < 3 {
		t.Fatalf("premise: the sequence must exercise both verdicts (accepted %d, rejected %d)", accepted, rejected)
	}
	t.Logf("%d steps identical (accepted %d, rejected %d); final top %s topo %d", len(seq), accepted, rejected, current[len(seq)-1].top, current[len(seq)-1].topo)
}
