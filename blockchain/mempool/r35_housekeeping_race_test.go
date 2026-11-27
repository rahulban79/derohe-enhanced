//go:build r35race

// R35 B382 (finding BC-10): a DEMONSTRATION, not a suite test. HouseKeeping writes pool.height without the pool lock
// (mempool.go HouseKeeping: `pool.height = height`, called from the chain's cron goroutine) while sort_list reads it
// (`if v.Height <= pool.height`), reached unlocked through Mempool_List_TX_SortedInfo from the block template.
// Mempool_Delete_TX has its lock commented out. blockchain/mempool/ is a guarded package (harness/consensus_guard.py
// CONSENSUS 'blockchain/'), so the fix (an atomic height, a locked Delete wrapper) is a guard proposal, not made here.
//
//	go test -race -tags r35race ./blockchain/mempool/ -run TestR35HouseKeepingHeightRace -count=1
//
// fails with "race detected" today; that failure is the evidence. Without -tags r35race this file is not built.

package mempool

import (
	"encoding/hex"
	"sync"
	"testing"

	"github.com/deroproject/derohe/transaction"
)

func TestR35HouseKeepingHeightRace(t *testing.T) {
	raw, _ := hex.DecodeString(r28_tx_hex)
	var tx transaction.Transaction
	if err := tx.Deserialize(raw); err != nil {
		t.Fatal(err)
	}
	pool, err := Init_Mempool(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !pool.Mempool_Add_TX(&tx, 0) {
		t.Fatal("add refused")
	}
	keep := tx.Height - 1 // below the tx height: HouseKeeping keeps the tx, only writes pool.height
	if tx.Height == 0 {
		t.Skip("fixture tx has height 0")
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 2000; i++ {
			pool.HouseKeeping(keep)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 2000; i++ {
			pool.Mempool_List_TX_SortedInfo()
		}
	}()
	wg.Wait()
}
