package dvm

// R34 dvm-integration (DVM-I*): measurements and fidelity pins of the RPC-facing simulator path
// (dvm/simulator.go, used by DERO.GetGasEstimate). Tests only; nothing here changes execution.

import (
	"crypto/sha256"
	"os"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
)

const r34Probe = `Function Initialize() Uint64
10 RETURN 0
End Function

Function TxIsScid() Uint64
10 IF TXID() == SCID() THEN GOTO 30
20 RETURN 1
30 RETURN 0
End Function

Function HeightIs(h Uint64) Uint64
10 IF BLOCK_HEIGHT() != h THEN GOTO 40
30 RETURN 0
40 RETURN 1
End Function
`

func r34call(scid crypto.Hash, entry string, extra ...rpc.Argument) rpc.Arguments {
	a := rpc.Arguments{
		{Name: rpc.SCACTION, DataType: rpc.DataUint64, Value: uint64(rpc.SC_CALL)},
		{Name: rpc.SCID, DataType: rpc.DataHash, Value: scid},
		{Name: "entrypoint", DataType: rpc.DataString, Value: entry},
	}
	return append(a, extra...)
}

// DVM-I3: the simulator runs an SC_CALL with TXID() == SCID() (simulator.go:177 passes scid in the txid slot) and with
// BLOCK_HEIGHT() == the topoheight it was given (GetGasEstimate passes chain topoheight);
// the chain passes the tx hash and the block's own height (blockchain/transaction_execute.go:395).
func TestR34SimulatorFidelityPins(t *testing.T) {
	s := SimulatorInitialize(nil, 1234)
	scid, _, _, err := s.SCInstall(r34Probe, map[crypto.Hash]uint64{}, rpc.Arguments{}, nil, 0)
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	if _, _, err := s.RunSC(map[crypto.Hash]uint64{}, r34call(scid, "TxIsScid"), nil, 0); err != nil {
		t.Fatalf("pin changed: simulator TXID() is no longer SCID() for a call: %v", err)
	}
	if _, _, err := s.RunSC(map[crypto.Hash]uint64{}, r34call(scid, "HeightIs", rpc.Argument{Name: "h", DataType: rpc.DataUint64, Value: uint64(1234)}), nil, 0); err != nil {
		t.Fatalf("pin changed: simulator BLOCK_HEIGHT() is no longer the given topoheight: %v", err)
	}
}

// DVM-I5: with fees = 0 (what GetGasEstimate passes) the storage-gas limit is off, so an estimate can never report
// the "Insufficient Storage Gas" revert that the same call meets on chain with a too-small fee (sc.go:247-253).
func TestR34EstimateIgnoresStorageLimit(t *testing.T) {
	s := SimulatorInitialize(nil, 10)
	scid, _, _, err := s.SCInstall(r34Probe, map[crypto.Hash]uint64{}, rpc.Arguments{}, nil, 0)
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	_, gs0, err0 := s.RunSC(map[crypto.Hash]uint64{}, r34call(scid, "TxIsScid"), nil, 0)
	_, _, err1 := s.RunSC(map[crypto.Hash]uint64{}, r34call(scid, "TxIsScid"), nil, 1)
	t.Logf("fees=0: gasstorage=%d err=%v ; fees=1: err=%v", gs0, err0, err1)
	if err0 != nil || err1 == nil {
		t.Fatalf("expected fees=0 to pass and fees=1 (below the SCDATA charge) to revert")
	}
}

func BenchmarkR34ParseGtPool(b *testing.B) {
	src, err := os.ReadFile("../gametheory/contracts/gt_pool.bas")
	if err != nil {
		b.Skip(err)
	}
	b.SetBytes(int64(len(src)))
	for i := 0; i < b.N; i++ {
		if _, _, err := ParseSmartContract(string(src)); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkR34SimulatorCallGtPool(b *testing.B) {
	src, err := os.ReadFile("../gametheory/contracts/gt_pool.bas")
	if err != nil {
		b.Skip(err)
	}
	s := SimulatorInitialize(nil, 7911000)
	sum := sha256.Sum256([]byte("r34-bench-owner"))
	owner := rpc.NewAddressFromKeys(crypto.GPoint.ScalarMult(new(crypto.BNRed).SetBytes(sum[:])))
	owner.Mainnet = false
	s.AccountAddBalance(*owner, crypto.ZEROHASH, 0)
	scid, _, _, err := s.SCInstall(string(src), map[crypto.Hash]uint64{}, rpc.Arguments{}, owner, 0)
	if err != nil {
		b.Skip("install:", err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := s.RunSC(map[crypto.Hash]uint64{}, r34call(scid, "Anchor"), owner, 0); err != nil && i == 0 {
			b.Logf("Anchor: %v", err)
		}
	}
}

// DVM-I4 headroom measurement (lines 498/2000, evals 2190/11000, gas 6,312,400/10M for ProveBlock) used a
// simulator-only hook in dvm/sc.go, kept in commit 3b0c0934 and reverted here: consensus_guard flags any non-logging
// line in dvm/; shipping it needs an ALLOWED entry (see the r34 dvm-integration report, DVM-I4).
