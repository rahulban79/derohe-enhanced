package blockchain

// R35 B345 (findings BC-03, BC-04, BC-09): internal test-only PINS on a throw-away simulator chain (t.TempDir()).
//
//   topo write failure (BC-04): Add_Complete_Block called Topo_store.Write for the new block and dropped its error,
//     then reported the block accepted while no topo record named it. R36 B345 (guard class storage-crash-safety,
//     user decision D-58) made the error a panic before result=true, counted in topo_write_errors_total: the
//     deferred recover reports (ErrPanic, false). TestR35TopoWriteFailureRefused is the flipped pin (was
//     TestR35TopoWriteFailureIgnored).
//   rewind at the prune floor (BC-03): with pruned_till set, a rewind that would reach it returns false and changes
//     nothing (the try_again loop in Blockchain_Start ignores that and spins).

import (
	"io"
	"os"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/errormsg"
	"github.com/deroproject/derohe/globals"
	"github.com/deroproject/derohe/metrics"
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

func TestR35TopoWriteFailureRefused(t *testing.T) {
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

	before := metrics.Set.GetOrCreateCounter(TOPO_WRITE_ERRORS_SERIES).Get()
	err, ok := c.mine(t)
	if ok || err != errormsg.ErrPanic {
		t.Fatalf("a block whose topo write failed must be refused (ErrPanic, false); got (%v, %v)", err, ok)
	}
	if got := metrics.Set.GetOrCreateCounter(TOPO_WRITE_ERRORS_SERIES).Get(); got != before+1 {
		t.Fatalf("topo_write_errors_total %d, want %d", got, before+1)
	}
	if got := c.chain.Load_TOPO_HEIGHT(); got != topo {
		t.Fatalf("the topo record was written anyway? top %d, want %d", got, topo)
	}
	if rec, err := c.chain.Store.Topo_store.Read(topo + 1); err == nil && !rec.IsClean() {
		t.Fatalf("a topo record exists after a failed write: %s", rec)
	}

	// the disk is writable again: the chain goes on from where it stopped
	c.chain.Store.Topo_store.topomapping = rw
	if err, ok := c.mine(t); err != nil || !ok {
		t.Fatalf("after the topo.map is writable again the next block must be accepted: (%v, %v)", err, ok)
	}
	if got := c.chain.Load_TOPO_HEIGHT(); got != topo+1 {
		t.Fatalf("top after recovery %d, want %d", got, topo+1)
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
