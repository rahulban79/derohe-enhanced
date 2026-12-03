package blockchain

// R36 B345 (guard class startup-rewind-bound, user decision D-60): the Blockchain_Start try_again loop rewound one
// block per failed snapshot read and retried with no bound. Rewind_Chain is a no-op when the top topo record is at
// height 1 and at the prune floor, so a top block whose file is missing there spun the start forever. Now
// startup_settle_top returns an error after STARTUP_REWIND_NOPROGRESS_MAX rewinds in a row that leave the topo height
// unchanged; a rewind that progresses resets the count (identity: TestR36StartupRewindProgresses).
//
//	go test ./blockchain/ -run 'TestR36Startup' -count=1
//
// Without the fix the two NoProgress tests fail on their deadline (the start never returns).

import (
	"io"
	"testing"
	"time"

	"github.com/deroproject/derohe/globals"
)

// r36_restart starts a second chain over the store of c (same --data-dir) and returns its result, or fails after
// the deadline when Blockchain_Start does not return (the old unbounded loop).
func r36_restart(t *testing.T, c *r35_ichain, deadline time.Duration) (*Blockchain, error) {
	t.Helper()
	globals.InitializeLog(io.Discard, io.Discard)
	type res struct {
		chain *Blockchain
		err   error
	}
	done := make(chan res, 1)
	go func() {
		ch, err := Blockchain_Start(map[string]interface{}{"--simulator": true})
		done <- res{ch, err}
	}()
	select {
	case r := <-done:
		if r.chain != nil {
			t.Cleanup(r.chain.Shutdown)
		}
		return r.chain, r.err
	case <-time.After(deadline):
		t.Fatalf("Blockchain_Start did not return within %s: the startup rewind loop spins", deadline)
	}
	return nil, nil
}

// r36_drop_top_blocks deletes the block files of the n top topo blocks (as a torn copy or a lost write leaves them)
func r36_drop_top_blocks(t *testing.T, c *r35_ichain, n int) {
	t.Helper()
	topo := c.chain.Load_TOPO_HEIGHT()
	for i := int64(0); i < int64(n); i++ {
		r, err := c.chain.Store.Topo_store.Read(topo - i)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.chain.Store.Block_tx_store.DeleteBlock(r.BLOCK_ID); err != nil {
			t.Fatal(err)
		}
		if _, err := c.chain.ReadBlockSnapshotVersion(r.BLOCK_ID); err == nil {
			t.Fatalf("premise: block file at topo %d still readable", topo-i)
		}
	}
}

func TestR36StartupRewindNoProgressAtHeightOne(t *testing.T) {
	c := r35_istart(t)
	if err, ok := c.mine(t); err != nil || !ok {
		t.Fatalf("premise: block 1: %v", err)
	}
	if c.chain.Load_TOPO_HEIGHT() != 1 || c.chain.Get_Height() != 1 {
		t.Fatalf("premise: topo %d height %d, want 1/1", c.chain.Load_TOPO_HEIGHT(), c.chain.Get_Height())
	}
	r36_drop_top_blocks(t, c, 1) // the height-1 top is unreadable; Rewind_Chain(1) at height 1 is a no-op
	ch, err := r36_restart(t, c, 20*time.Second)
	if err == nil || ch != nil {
		t.Fatalf("a start whose rewinds make no progress must return an error; got chain=%v err=%v", ch != nil, err)
	}
}

func TestR36StartupRewindNoProgressAtPruneFloor(t *testing.T) {
	c := r35_istart(t)
	for i := 0; i < 6; i++ {
		if err, ok := c.mine(t); err != nil || !ok {
			t.Fatalf("premise: block %d: %v", i, err)
		}
	}
	topo := c.chain.Load_TOPO_HEIGHT()
	r36_drop_top_blocks(t, c, 1)
	old := pruned_till
	t.Cleanup(func() { pruned_till = old })
	pruned_till = topo - 1 // as if history below the top were pruned: Rewind_Chain(1) returns false, changes nothing
	ch, err := r36_restart(t, c, 20*time.Second)
	if err == nil || ch != nil {
		t.Fatalf("a start at the prune floor with an unreadable top must return an error; got chain=%v err=%v", ch != nil, err)
	}
}

// identity: rewinds that progress run exactly as before, however many are needed (here 4 > the no-progress bound)
func TestR36StartupRewindProgresses(t *testing.T) {
	c := r35_istart(t)
	for i := 0; i < 8; i++ {
		if err, ok := c.mine(t); err != nil || !ok {
			t.Fatalf("premise: block %d: %v", i, err)
		}
	}
	topo := c.chain.Load_TOPO_HEIGHT()
	want, err := c.chain.Load_Block_Topological_order_at_index(topo - 4)
	if err != nil {
		t.Fatal(err)
	}
	r36_drop_top_blocks(t, c, 4)
	ch, err := r36_restart(t, c, 60*time.Second)
	if err != nil || ch == nil {
		t.Fatalf("a start whose rewinds progress must succeed: %v", err)
	}
	if got := ch.Load_TOPO_HEIGHT(); got != topo-4 {
		t.Fatalf("top topo after start %d, want %d (one rewind per unreadable block)", got, topo-4)
	}
	if ch.Get_Top_ID() != want {
		t.Fatalf("top after start %x, want %x", ch.Get_Top_ID(), want)
	}
}

// identity: a clean store starts with no rewind at all
func TestR36StartupCleanStoreNoRewind(t *testing.T) {
	c := r35_istart(t)
	for i := 0; i < 3; i++ {
		if err, ok := c.mine(t); err != nil || !ok {
			t.Fatalf("premise: block %d: %v", i, err)
		}
	}
	topo, top := c.chain.Load_TOPO_HEIGHT(), c.chain.Get_Top_ID()
	ch, err := r36_restart(t, c, 60*time.Second)
	if err != nil || ch == nil {
		t.Fatalf("a clean store must start: %v", err)
	}
	if ch.Load_TOPO_HEIGHT() != topo || ch.Get_Top_ID() != top {
		t.Fatalf("a clean start changed the top: topo %d/%d", ch.Load_TOPO_HEIGHT(), topo)
	}
}
