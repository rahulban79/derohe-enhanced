package rpc

// r34 dvm-integration (DVM-I1, I2, I5, I6, I7): GetSC / GetGasEstimate answer what the chain would. Simulator chain.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
)

const r34SignerProbe = `Function Initialize() Uint64
10 IF IS_ADDRESS_VALID(SIGNER()) == 1 THEN GOTO 30
20 RETURN 1
30 STORE("a", "0123456789012345678901234567890123456789")
40 RETURN 0
End Function
`

func TestR34GetSCMalformedScidRefused(t *testing.T) {
	_, _, done := r25_sim(t, 2)
	defer done()
	var ie *InputRefusedError
	for _, s := range []string{"zz", "", strings.Repeat("g", 64), strings.Repeat("a", 63)} {
		if _, err := GetSC(context.Background(), rpc.GetSC_Params{SCID: s, Code: true}); !errors.As(err, &ie) || ie.Kind != "scid" {
			t.Fatalf("scid %q: err %v", s, err)
		}
	}
	// an ordinary unknown 64-hex SCID answers OK, as before (no client sees a change)
	r, err := GetSC(context.Background(), rpc.GetSC_Params{SCID: strings.Repeat("ab", 32), Code: true})
	if err != nil || r.Status != "OK" {
		t.Fatalf("unknown scid: %v %+v", err, r)
	}
}

func TestR34GasEstimateFidelity(t *testing.T) {
	_, miner, done := r25_sim(t, 2)
	defer done()
	ctx := context.Background()
	base := rpc.GasEstimate_Params{SC_Code: r34SignerProbe, Signer: miner}
	r, err := GetGasEstimate(ctx, base)
	if err != nil || r.GasStorage == 0 {
		t.Fatalf("named signer: %v %+v", err, r)
	}
	t.Logf("install estimate gascompute=%d gasstorage=%d code=%d bytes", r.GasCompute, r.GasStorage, len(r34SignerProbe))
	if r.GasStorage < uint64(len(r34SignerProbe)) { // DVM-I8: the code travels in SCDATA and is charged
		t.Fatalf("install gasstorage %d < code bytes %d", r.GasStorage, len(r34SignerProbe))
	}
	// DVM-I6: ringsize 16 runs anonymously on chain, so SIGNER() is zero and Initialize returns 1
	p := base
	p.Ringsize = 16
	if _, err := GetGasEstimate(ctx, p); err == nil {
		t.Fatalf("ringsize 16 estimate kept the signer")
	}
	p.Ringsize = 2
	if _, err := GetGasEstimate(ctx, p); err != nil {
		t.Fatalf("ringsize 2: %v", err)
	}
	// DVM-I5: a fee below the storage gas reverts exactly as on chain; the estimate's own figure passes
	p = base
	p.Fees = r.GasStorage - 1
	if _, err := GetGasEstimate(ctx, p); err == nil || !strings.Contains(err.Error(), "Storage") {
		t.Fatalf("fee %d below gasstorage %d: err %v", p.Fees, r.GasStorage, err)
	}
	p.Fees = r.GasStorage
	if _, err := GetGasEstimate(ctx, p); err != nil {
		t.Fatalf("fee == gasstorage: %v", err)
	}
}

// DVM-I7: scid without SC_ACTION gets the wallet's arguments; with them present nothing is added (playbooks unchanged)
func TestR34GasEstimateScidArgs(t *testing.T) {
	_, _, done := r25_sim(t, 2)
	defer done()
	ctx := context.Background()
	scid := strings.Repeat("ab", 32)
	_, err := GetGasEstimate(ctx, rpc.GasEstimate_Params{SC_ID: scid, SC_RPC: rpc.Arguments{{Name: "entrypoint", DataType: rpc.DataString, Value: "X"}}})
	if err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Fatalf("scid-only call should reach the SC lookup: %v", err)
	}
	h := crypto.HashHexToHash(scid)
	_, err = GetGasEstimate(ctx, rpc.GasEstimate_Params{SC_ID: "zz", SC_RPC: rpc.Arguments{{Name: rpc.SCACTION, DataType: rpc.DataUint64, Value: uint64(rpc.SC_CALL)}, {Name: rpc.SCID, DataType: rpc.DataHash, Value: h}, {Name: "entrypoint", DataType: rpc.DataString, Value: "X"}}})
	if err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Fatalf("explicit args must be used as given (scid field ignored): %v", err)
	}
}

const r34HeightProbe = `Function Initialize() Uint64
10 RETURN 0
End Function

Function HeightIs(h Uint64) Uint64
10 IF BLOCK_HEIGHT() == h THEN GOTO 30
20 RETURN 1
30 RETURN 0
End Function
`

// DVM-I3: an install estimate runs Initialize at BLOCK_HEIGHT() = tip height + 1, the first block that can include it
func TestR34GasEstimateNextBlockHeight(t *testing.T) {
	c, _, done := r25_sim(t, 3)
	defer done()
	ctx := context.Background()
	code := strings.Replace(r34HeightProbe, "10 RETURN 0\nEnd Function", "10 IF BLOCK_HEIGHT() == "+fmt.Sprint(c.Get_Height()+1)+" THEN GOTO 30\n20 RETURN 1\n30 RETURN 0\nEnd Function", 1)
	if _, err := GetGasEstimate(ctx, rpc.GasEstimate_Params{SC_Code: code}); err != nil {
		t.Fatalf("estimate at tip %d did not run at height tip+1: %v", c.Get_Height(), err)
	}
	code = strings.Replace(r34HeightProbe, "10 RETURN 0\nEnd Function", "10 IF BLOCK_HEIGHT() == "+fmt.Sprint(c.Get_Height())+" THEN GOTO 30\n20 RETURN 1\n30 RETURN 0\nEnd Function", 1)
	if _, err := GetGasEstimate(ctx, rpc.GasEstimate_Params{SC_Code: code}); err == nil {
		t.Fatalf("estimate still runs at the tip height")
	}
}
