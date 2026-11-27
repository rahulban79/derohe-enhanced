package rpc

// R35 B346 / GT-B149 (D-21 non-consensus, estimate side only): GetGasEstimate refuses a HEX-chain contract before
// simulating it (install and installed call), bounds sc_code by STARGATE_HE_MAX_TX_SIZE before decoding it, refuses
// sc_code with scid, and reserves a simulation slot atomically (at most estimate_runaway_max simulations, abandoned
// ones included, however many callers race; a full table answers -32029). R35 merge: the reservation is the one
// RPC35-05 estimate_reserve (estimate_reserved), shared with TestR35EstimateRunawayCapAtomic / TestR35EstimateNonlocalBusy.

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/creachadair/jrpc2"

	"github.com/deroproject/derohe/config"
	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/dvm"
	"github.com/deroproject/derohe/rpc"
	"github.com/deroproject/graviton"
)

const r35HexChain = "Function Initialize() Uint64\n10 RETURN 0\nEnd Function\nFunction F(s String) String\n10 LET s = HEX(s)\n20 IF STRLEN(s) < 99 THEN GOTO 10\n30 RETURN s\nEnd Function\n"

func TestR35EstimateHexChainRefused(t *testing.T) {
	before := estimate_hex_refused.Get()
	_, err := GetGasEstimate(context.Background(), rpc.GasEstimate_Params{SC_Code: r35HexChain})
	var ie *InputRefusedError
	if !errors.As(err, &ie) || ie.Kind != "sc_code" || !strings.Contains(err.Error(), "HEX") {
		t.Fatalf("HEX-chain install: err %v", err)
	}
	if estimate_hex_refused.Get() != before+1 {
		t.Fatal("rpc_estimate_hexchain_refused_total not counted")
	}
	// the installed-call screen refuses an installed HEX-chain contract too
	store, _ := graviton.NewMemStore()
	ss, _ := store.LoadSnapshot(0)
	scid := crypto.Hash{0x35, 0x46}
	tree, _ := ss.GetTree(string(scid[:]))
	tree.Put(dvm.SC_Code_Key(scid), dvm.Variable{Type: dvm.String, ValueString: r35HexChain}.MarshalBinaryPanic())
	meta, _ := ss.GetTree(config.SC_META)
	if _, err := graviton.Commit(tree, meta); err != nil {
		t.Fatal(err)
	}
	ss, _ = store.LoadSnapshot(0)
	args := rpc.Arguments{{Name: rpc.SCACTION, DataType: rpc.DataUint64, Value: uint64(rpc.SC_CALL)}, {Name: rpc.SCID, DataType: rpc.DataHash, Value: scid}}
	if err := screen_installed_scid(ss, args); !errors.As(err, &ie) || ie.Kind != "scid" || estimate_hex_refused.Get() != before+2 {
		t.Fatalf("installed HEX-chain contract: %v", err)
	}
}

func TestR35EstimateInputBounds(t *testing.T) {
	var ie *InputRefusedError
	huge := strings.Repeat("A", base64.StdEncoding.EncodedLen(config.STARGATE_HE_MAX_TX_SIZE)+4) // refused before decoding
	if _, err := GetGasEstimate(context.Background(), rpc.GasEstimate_Params{SC_Code: huge}); !errors.As(err, &ie) || ie.Kind != "sc_code" || !strings.Contains(err.Error(), "base64") {
		t.Fatalf("oversized sc_code: %v", err)
	}
	plain := "Function Initialize() Uint64\n10 RETURN 0\nEnd Function\n" + strings.Repeat(" ", config.STARGATE_HE_MAX_TX_SIZE)
	if _, err := GetGasEstimate(context.Background(), rpc.GasEstimate_Params{SC_Code: plain}); !errors.As(err, &ie) || !strings.Contains(err.Error(), "STARGATE_HE_MAX_TX_SIZE") {
		t.Fatalf("plain sc_code over the tx size: %v", err)
	}
	both := rpc.GasEstimate_Params{SC_Code: "Function Initialize() Uint64\n10 RETURN 0\nEnd Function\n", SC_ID: strings.Repeat("ab", 32)}
	if _, err := GetGasEstimate(context.Background(), both); !errors.As(err, &ie) || !strings.Contains(err.Error(), "exclusive") {
		t.Fatalf("sc_code with scid: %v", err)
	}
}

func TestR35EstimateActiveReservation(t *testing.T) {
	estimate_guard_mu.Lock()
	old_d, old_max := estimate_deadline, estimate_runaway_max
	base := atomic.LoadInt64(&estimate_reserved)
	estimate_deadline, estimate_runaway_max = 10*time.Second, base+2
	estimate_guard_mu.Unlock()
	defer func() {
		estimate_guard_mu.Lock()
		estimate_deadline, estimate_runaway_max = old_d, old_max
		estimate_guard_mu.Unlock()
	}()
	// two simulations hold both slots
	release := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			estimate_bounded(context.Background(), func() gas_estimate_out { <-release; return gas_estimate_out{} })
		}()
	}
	for i := 0; i < 400 && atomic.LoadInt64(&estimate_reserved) != base+2; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	busy := estimate_busy_refused.Get()
	o := estimate_bounded(context.Background(), func() gas_estimate_out { t.Error("a third simulation ran"); return gas_estimate_out{} })
	var je *jrpc2.Error
	if !errors.As(o.err, &je) || je.Code != RPC_CODE_RATE_LIMITED || estimate_busy_refused.Get() != busy+1 {
		t.Fatalf("full table: %v", o.err)
	}
	close(release)
	wg.Wait()
	for i := 0; i < 400 && atomic.LoadInt64(&estimate_reserved) != base; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	if n := atomic.LoadInt64(&estimate_reserved); n != base {
		t.Fatalf("slots not released: %d", n-base)
	}
	// the reservation is atomic: 64 racing callers, 2 free slots, exactly 2 win
	var won int64
	var mu sync.Mutex
	var releases []func()
	var start sync.WaitGroup
	start.Add(1)
	var racers sync.WaitGroup
	for i := 0; i < 64; i++ {
		racers.Add(1)
		go func() {
			defer racers.Done()
			start.Wait()
			if rel, err := estimate_reserve(base+2, false, time.Second); err == nil {
				atomic.AddInt64(&won, 1)
				mu.Lock()
				releases = append(releases, rel)
				mu.Unlock()
			}
		}()
	}
	start.Done()
	racers.Wait()
	if won != 2 {
		t.Fatalf("%d of 64 racing callers reserved a slot, want 2", won)
	}
	for _, rel := range releases {
		rel()
	}
	if n := atomic.LoadInt64(&estimate_reserved); n != base {
		t.Fatalf("racing reservations not released: %d", n-base)
	}
}
