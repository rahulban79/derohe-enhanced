// R36 B382 (guard class mempool-delete-locked, user decision D-60): Mempool_Delete_TX had its pool lock commented
// out. It wrote pool.modified without the mutex that Mempool_Add_TX, Monitor and HasChanged hold (a data race the
// race detector flags), and it removed a tx and its nonces while an add of the same tx could run in between. It now
// takes the pool lock; no caller holds that lock when it calls Mempool_Delete_TX, so nothing self-deadlocks.
//
//	go test -race ./blockchain/mempool/ -run 'TestR36DeleteTX' -count=1
//
// Without the fix TestR36DeleteTXLockedUnderRace reports "WARNING: DATA RACE" (write at Mempool_Delete_TX, read at
// HasChanged) and fails under -race.

package mempool

import (
	"encoding/hex"
	"sync"
	"testing"
	"time"

	"github.com/deroproject/derohe/transaction"
)

func r36_fixture_tx(t *testing.T) *transaction.Transaction {
	t.Helper()
	raw, _ := hex.DecodeString(r28_tx_hex)
	var tx transaction.Transaction
	if err := tx.Deserialize(raw); err != nil {
		t.Fatal(err)
	}
	return &tx
}

// the delete does what it did: the tx and its nonces leave the pool, the pool is marked modified
func TestR36DeleteTXSemantics(t *testing.T) {
	tx := r36_fixture_tx(t)
	pool, err := Init_Mempool(nil)
	if err != nil {
		t.Fatal(err)
	}
	if pool.Mempool_Delete_TX(tx.GetHash()) != nil {
		t.Fatal("deleting an absent tx must return nil")
	}
	if !pool.Mempool_Add_TX(tx, 0) {
		t.Fatal("add refused")
	}
	pool.Monitor()
	if got := pool.Mempool_Delete_TX(tx.GetHash()); got != tx {
		t.Fatal("delete must return the pooled tx")
	}
	if !pool.HasChanged() {
		t.Fatal("a delete must mark the pool modified")
	}
	if pool.Mempool_TX_Exist(tx.GetHash()) {
		t.Fatal("the tx is still in the pool")
	}
	for i := range tx.Payloads {
		if pool.Mempool_Nonce_Used(tx.Payloads[i].Proof.Nonce()) {
			t.Fatal("a nonce of the deleted tx is still held")
		}
	}
	if !pool.Mempool_Add_TX(tx, 0) {
		t.Fatal("the tx must re-enter after its delete (nonces freed)")
	}
}

// add/delete on one goroutine, Monitor/HasChanged on another: -race flags the unlocked write of pool.modified
func TestR36DeleteTXLockedUnderRace(t *testing.T) {
	tx := r36_fixture_tx(t)
	pool, err := Init_Mempool(nil)
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer close(stop)
		for i := 0; i < 2000; i++ {
			if !pool.Mempool_Add_TX(tx, 0) {
				t.Error("re-add refused")
				return
			}
			if pool.Mempool_Delete_TX(tx.GetHash()) == nil {
				t.Error("delete found nothing")
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			pool.HasChanged()
			pool.Monitor()
		}
	}()
	wg.Wait()
}

// a caller pattern that already holds no lock (HouseKeeping, Mempool_flush) must not deadlock on the new lock
func TestR36DeleteTXNoSelfDeadlock(t *testing.T) {
	tx := r36_fixture_tx(t)
	pool, err := Init_Mempool(nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		pool.Mempool_Add_TX(tx, 0)
		pool.HouseKeeping(tx.Height) // height >= tx.Height: deletes it
		if pool.Mempool_TX_Exist(tx.GetHash()) {
			t.Error("HouseKeeping did not delete the expired tx")
		}
		pool.Mempool_Add_TX(tx, 0)
		pool.Mempool_flush()
		if pool.Mempool_TX_Exist(tx.GetHash()) {
			t.Error("Mempool_flush did not delete the tx")
		}
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("HouseKeeping/Mempool_flush deadlocked on the delete lock")
	}
}
