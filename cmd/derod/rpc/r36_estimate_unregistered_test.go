package rpc

// r36 (rft B397, CL-SC-STATE): GetGasEstimate refuses a simulated call whose external transfers name an unregistered
// destination, or whose own-asset transfers wrap uint64 (r36_estimate_unregistered.go). Simulator chain.

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/deroproject/derohe/config"
	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/dvm"
	"github.com/deroproject/derohe/rpc"
)

func r36_unregistered_address(t *testing.T) string {
	t.Helper()
	a := rpc.NewAddressFromKeys(crypto.GPoint.ScalarMult(crypto.RandomScalarBNRed()))
	a.Mainnet = false
	return a.String()
}

// r36_send is an install whose Initialize sends 10 to each destination in order (SIGNER() is a registered account).
func r36_send(dests ...string) string {
	var b strings.Builder
	b.WriteString("Function Initialize() Uint64\n")
	n := 10
	for _, d := range dests {
		if d == "SIGNER" {
			fmt.Fprintf(&b, "%d SEND_DERO_TO_ADDRESS(SIGNER(), 10)\n", n)
		} else {
			fmt.Fprintf(&b, "%d SEND_DERO_TO_ADDRESS(ADDRESS_RAW(\"%s\"), 10)\n", n, d)
		}
		n += 10
	}
	fmt.Fprintf(&b, "%d RETURN 0\nEnd Function\n", n)
	return b.String()
}

func TestR36EstimateRefusesUnregisteredDest(t *testing.T) {
	_, miner, done := r25_sim(t, 2)
	defer done()
	ctx := context.Background()
	unreg := r36_unregistered_address(t)
	est := func(code string) error {
		_, err := GetGasEstimate(ctx, rpc.GasEstimate_Params{SC_Code: code, Signer: miner, Transfers: []rpc.Transfer{{Burn: 100}}})
		return err
	}
	if err := est(r36_send("SIGNER")); err != nil {
		t.Fatalf("a transfer to a registered destination must estimate OK: %v", err)
	}
	var ie *InputRefusedError
	before := estimate_unregistered_dest.Get()
	for _, order := range [][]string{{unreg, "SIGNER"}, {"SIGNER", unreg}, {unreg}} {
		err := est(r36_send(order...))
		if !errors.As(err, &ie) || ie.Kind != "transfer" || !strings.Contains(ie.Detail, "not registered") {
			t.Fatalf("order %v: want the typed unregistered-destination refusal, got %v", order, err)
		}
	}
	if got := estimate_unregistered_dest.Get() - before; got != 3 {
		t.Fatalf("rpc_estimate_unregistered_dest_total grew by %d, want 3", got)
	}
	// the upstream answer, for the record: with the probe off, the [unregistered, registered] order is not refused
	// with this reason (the simulator's ProcessExternal panics or a store error is answered)
	atomic.StoreInt32(&estimate_transfer_probe_off, 1)
	defer atomic.StoreInt32(&estimate_transfer_probe_off, 0)
	if err := est(r36_send(unreg, "SIGNER")); errors.As(err, &ie) && ie.Kind == "transfer" {
		t.Fatalf("probe off still refused as transfer: %v", err)
	} else {
		t.Logf("upstream answer without the probe: %v", err)
	}
}

func TestR36CheckExternalTransfersOwnAsset(t *testing.T) {
	_, miner, done := r25_sim(t, 1)
	defer done()
	m, err := rpc.NewAddress(miner)
	if err != nil {
		t.Fatal(err)
	}
	ss, err := chain.Store.Balance_store.LoadSnapshot(0)
	if err != nil {
		t.Fatal(err)
	}
	bt, err := ss.GetTree(config.BALANCE_TREE)
	if err != nil {
		t.Fatal(err)
	}
	reg := string(m.Compressed())
	scid := crypto.Hash{0x42}
	half := uint64(1) << 63
	ok := []dvm.TransferExternal{{Address: reg, Amount: 5}, {Address: reg, Asset: scid, Amount: math.MaxUint64}}
	if err := check_external_transfers(ok, bt, scid); err != nil {
		t.Fatalf("registered destinations, own asset MaxUint64 in one transfer: %v", err)
	}
	wrap := []dvm.TransferExternal{{Address: reg, Asset: scid, Amount: half}, {Address: reg, Asset: scid, Amount: half}}
	if err := check_external_transfers(wrap, bt, scid); err == nil || !strings.Contains(err.Error(), "own asset") {
		t.Fatalf("own asset 2^63 + 2^63 must be refused: %v", err)
	}
	zero := []dvm.TransferExternal{{Address: "not-a-key", Amount: 0}}
	if err := check_external_transfers(zero, bt, scid); err != nil {
		t.Fatalf("a zero-amount transfer is skipped on chain, so here too: %v", err)
	}
}

// r36 (B10/B306/B292): the install estimate refuses the hashwork and minmaxarg classes before simulating
func TestR36EstimateRefusesGasClasses(t *testing.T) {
	_, _, done := r25_sim(t, 2)
	defer done()
	ctx := context.Background()
	grown := "Function Initialize() Uint64\n10 DIM s as String\n20 DIM i as Uint64\n30 LET s = \"x\"\n40 LET s = s + s\n50 IF STRLEN(s) < 1000000 THEN GOTO 40\n60 LET i = i + 1\n70 STORE(\"h\", SHA256(s))\n80 IF i < 400 THEN GOTO 60\n90 RETURN 0\nEnd Function"
	minmax := "Function Initialize() Uint64\n10 RETURN MIN(1, \"a\")\nEnd Function"
	var ie *InputRefusedError
	before := estimate_gas_refused.Get()
	for name, code := range map[string]string{"hashwork": grown, "minmaxarg": minmax} {
		_, err := GetGasEstimate(ctx, rpc.GasEstimate_Params{SC_Code: code})
		if !errors.As(err, &ie) || ie.Kind != "sc_code" || !strings.Contains(ie.Detail, "CL-DVM-GAS") {
			t.Fatalf("%s install estimate: want the CL-DVM-GAS refusal, got %v", name, err)
		}
	}
	if d := estimate_gas_refused.Get() - before; d != 2 {
		t.Fatalf("rpc_estimate_gas_class_refused_total +%d, want +2", d)
	}
	if _, err := GetGasEstimate(ctx, rpc.GasEstimate_Params{SC_Code: "Function Initialize() Uint64\n10 RETURN MIN(0, 2)\nEnd Function"}); err != nil {
		t.Fatalf("a clean MIN must estimate: %v", err)
	}
}
