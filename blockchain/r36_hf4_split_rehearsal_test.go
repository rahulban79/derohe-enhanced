package blockchain

// R36 B336 (rft B184, CD3): the HF4 split rehearsal as a test-only pin on throw-away simulator chains (t.TempDir()).
//
// DEROFDN community-dev carries a new version row (version 4 at MAJOR_HF4_HEIGHT 8,000,000); this tree's table has
// none. The rehearsal replays that situation at a low height with the simulator's own table: the "upgraded" node runs
// the simulator table plus one extra mandatory row (the next version at R36_SPLIT_HEIGHT), the "old" node runs the
// unchanged simulator table. The table override is test-only (current_hard_forks is set and restored here; no non-test
// version table changes).
//
//   below the split  the old node accepts every upgraded block and ends with the same top, topo height and state
//                    merkle root after every block (supply and balances are in that root)
//   at the split     the old node rejects the first upgraded block (Check_Block_Version: invalid fork version), and the
//                    upgraded node rejects the old node's block at the same height; Check_Block_Version flips exactly
//                    at R36_SPLIT_HEIGHT

import (
	"testing"

	"github.com/deroproject/derohe/block"
	"github.com/deroproject/derohe/cryptography/crypto"
)

const R36_SPLIT_HEIGHT = 6

func r36_tables() (old, upgraded []Hard_fork) {
	old = append([]Hard_fork(nil), Simulation_hard_forks...)
	upgraded = append(append([]Hard_fork(nil), Simulation_hard_forks...),
		Hard_fork{Version: Simulation_hard_forks[len(Simulation_hard_forks)-1].Version + 1, Height: R36_SPLIT_HEIGHT, Voted: true})
	return
}

func TestR36HF4SplitRehearsal(t *testing.T) {
	saved := current_hard_forks
	defer func() { current_hard_forks = saved }()
	old_table, new_table := r36_tables()

	// the upgraded node mines past the split
	up := r35_istart(t)
	current_hard_forks = new_table
	var seq []*block.Complete_Block
	for i := 0; i < R36_SPLIT_HEIGHT+3; i++ {
		cbl, _, err := up.chain.Create_new_miner_block(up.miner)
		if err != nil {
			t.Fatal(err)
		}
		cbl.Bl.MiniBlocks = append(cbl.Bl.MiniBlocks, ConvertBlockToMiniblock(*cbl.Bl, up.miner))
		seq = append(seq, r36_copy_cbl(t, cbl))
		if err, ok := up.chain.Add_Complete_Block(cbl); err != nil || !ok {
			t.Fatalf("premise: the upgraded node accepts its own block %d: %v", i, err)
		}
	}
	want_v := new_table[len(new_table)-1].Version
	if seq[len(seq)-1].Bl.Major_Version != uint64(want_v) {
		t.Fatalf("premise: blocks past the split carry version %d, got %d", want_v, seq[len(seq)-1].Bl.Major_Version)
	}

	// the old node replays them
	oldc := r35_istart(t) // Blockchain_Start sets current_hard_forks to the simulator table
	current_hard_forks = old_table
	split_at := -1
	for i, cbl := range seq {
		h := int64(cbl.Bl.Height)
		err, ok := oldc.chain.Add_Complete_Block(r36_copy_cbl(t, cbl))
		if h < R36_SPLIT_HEIGHT {
			if err != nil || !ok {
				t.Fatalf("height %d (below the split): the old node rejects an upgraded block: %v", h, err)
			}
			continue
		}
		if ok {
			t.Fatalf("height %d (at/after the split): the old node ACCEPTED a version-%d block", h, cbl.Bl.Major_Version)
		}
		if split_at < 0 {
			split_at = i
		}
	}
	if split_at < 0 {
		t.Fatal("no block was rejected: the split did not happen")
	}

	// below the split both nodes hold the same chain: same top, topo height and state root at the old node's top
	ot := oldc.chain.Get_Top_ID()
	if oh := oldc.chain.Get_Height(); oh != R36_SPLIT_HEIGHT-1 {
		t.Fatalf("the old node's height %d, want %d (the last block below the split)", oh, R36_SPLIT_HEIGHT-1)
	}
	if ot != seq[split_at-1].Bl.GetHash() {
		t.Fatalf("the old node's top %s is not the last upgraded block below the split", ot)
	}
	ov, err := oldc.chain.ReadBlockSnapshotVersion(ot)
	if err != nil {
		t.Fatal(err)
	}
	uv, err := up.chain.ReadBlockSnapshotVersion(ot)
	if err != nil {
		t.Fatal(err)
	}
	om, _ := oldc.chain.Load_Merkle_Hash(ov)
	um, _ := up.chain.Load_Merkle_Hash(uv)
	if om != um || om == (crypto.Hash{}) {
		t.Fatalf("state root at the last common block differs: old %s upgraded %s", om, um)
	}

	// the old node's own block at the split height carries the old version: the upgraded table refuses it
	ocbl, _, err := oldc.chain.Create_new_miner_block(oldc.miner)
	if err != nil {
		t.Fatal(err)
	}
	if int64(ocbl.Bl.Height) != R36_SPLIT_HEIGHT {
		t.Fatalf("premise: the old node's next block is at the split height, got %d", ocbl.Bl.Height)
	}
	if !oldc.chain.Check_Block_Version(ocbl.Bl) {
		t.Fatal("the old table must accept the old node's own block")
	}
	current_hard_forks = new_table
	if oldc.chain.Check_Block_Version(ocbl.Bl) {
		t.Fatal("the upgraded table accepted an old-version block at the split height")
	}
	// one height below the split both tables agree
	for _, tbl := range [][]Hard_fork{old_table, new_table} {
		current_hard_forks = tbl
		if v := oldc.chain.Get_Current_Version_at_Height(R36_SPLIT_HEIGHT - 1); v != old_table[len(old_table)-1].Version {
			t.Fatalf("version below the split %d, want %d for both tables", v, old_table[len(old_table)-1].Version)
		}
	}
	t.Logf("split at height %d: %d blocks below shared (state root %s), block %d refused by the old node", R36_SPLIT_HEIGHT, split_at, om, split_at)
}
