package blockchain

// R35 B345 (findings BC-03, BC-04, BC-09): internal test-only PINS on a throw-away simulator chain (t.TempDir()).
//
//   topo write failure (BC-04): Add_Complete_Block calls Topo_store.Write for the new block and drops its error,
//     then reports the block accepted. With a topo.map that cannot be written, the block is stored and reported
//     accepted while no topo record names it, so the node's top does not move. The storecheck --full gate finds the
//     resulting holes on a store copy; the proposed storage-only change (propagate the error before result=true,
//     count topo_write_errors_total) goes to the consensus guard, it is not made here.
//   rewind at the prune floor (BC-03): with pruned_till set, a rewind that would reach it returns false and changes
//     nothing (the try_again loop in Blockchain_Start ignores that and spins).

import (
	"io"
	"os"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/globals"
	"github.com/deroproject/derohe/rpc"
)

type r35_ichain struct {
	chain *Blockchain
	miner rpc.Address
	dir   string
}

func r35_istart(t *testing.T) *r35_ichain {
	old_args, old_cfg := globals.Arguments, globals.Config
	globals.InitializeLog(io.Discard, io.Discard)
	dir := t.TempDir()
	globals.Arguments = map[string]interface{}{"--data-dir": dir, "--testnet": true, "--simulator": true}
	globals.Initialize()
	chain, err := Blockchain_Start(map[string]interface{}{"--simulator": true})
	if err != nil {
		globals.Arguments, globals.Config = old_args, old_cfg
		t.Fatalf("simulator chain start: %s", err)
	}
	c := &r35_ichain{chain: chain, dir: dir}
	t.Cleanup(func() {
		chain.Shutdown()
		globals.Arguments, globals.Config = old_args, old_cfg
	})
	gbl := Generate_Genesis_Block()
	var p crypto.Point
	if err := p.DecodeCompressed(gbl.Miner_TX.MinerAddress[:]); err != nil {
		t.Fatal(err)
	}
	c.miner = *rpc.NewAddressFromKeys(&p)
	return c
}

func (c *r35_ichain) mine(t *testing.T) (error, bool) {
	t.Helper()
	cbl, _, err := c.chain.Create_new_miner_block(c.miner)
	if err != nil {
		t.Fatalf("create block: %s", err)
	}
	cbl.Bl.MiniBlocks = append(cbl.Bl.MiniBlocks, ConvertBlockToMiniblock(*cbl.Bl, c.miner))
	return c.chain.Add_Complete_Block(cbl)
}

func TestR35TopoWriteFailureIgnored(t *testing.T) {
	c := r35_istart(t)
	for i := 0; i < 3; i++ {
		if err, ok := c.mine(t); err != nil || !ok {
			t.Fatalf("premise: block %d: %v", i, err)
		}
	}
	topo := c.chain.Load_TOPO_HEIGHT()
	if err := c.chain.Store.Topo_store.Write(topo+1, [32]byte{1}, 1, 1); err != nil {
		t.Fatalf("premise: the writable topo.map accepts a write: %s", err)
	}
	c.chain.Store.Topo_store.Clean(topo + 1)

	// swap in a read-only handle of the same topo.map: every WriteAt now fails
	rw := c.chain.Store.Topo_store.topomapping
	ro, err := os.Open(rw.Name())
	if err != nil {
		t.Fatal(err)
	}
	c.chain.Store.Topo_store.topomapping = ro
	defer func() { c.chain.Store.Topo_store.topomapping = rw; ro.Close() }()
	if err := c.chain.Store.Topo_store.Write(topo+1, [32]byte{1}, 1, 1); err == nil {
		t.Fatal("premise: a read-only topo.map must refuse the write")
	}

	err, ok := c.mine(t)
	if err != nil || !ok {
		t.Fatalf("today the block is reported accepted although its topo write failed; got (%v, %v)", err, ok)
	}
	if got := c.chain.Load_TOPO_HEIGHT(); got != topo {
		t.Fatalf("the topo record was written anyway? top %d, want %d", got, topo)
	}
	if rec, err := c.chain.Store.Topo_store.Read(topo + 1); err == nil && !rec.IsClean() {
		t.Fatalf("a topo record exists after a failed write: %s", rec)
	}
}

func TestR35RewindAtPruneFloorIsNoop(t *testing.T) {
	c := r35_istart(t)
	for i := 0; i < 6; i++ {
		if err, ok := c.mine(t); err != nil || !ok {
			t.Fatalf("premise: block %d: %v", i, err)
		}
	}
	old := pruned_till
	defer func() { pruned_till = old }()
	topo, top := c.chain.Load_TOPO_HEIGHT(), c.chain.Get_Top_ID()
	pruned_till = topo - 2 // as if history below topo-2 were pruned
	for _, n := range []int{2, 3} {
		if c.chain.Rewind_Chain(n) {
			t.Fatalf("Rewind_Chain(%d) to the prune floor returned true", n)
		}
		if c.chain.Load_TOPO_HEIGHT() != topo || c.chain.Get_Top_ID() != top {
			t.Fatalf("Rewind_Chain(%d) at the floor changed the chain", n)
		}
	}
	if !c.chain.Rewind_Chain(1) || c.chain.Load_TOPO_HEIGHT() != topo-1 {
		t.Fatal("a rewind above the floor must work")
	}
}
