package blockchain_test

// R35 B384 / R35-P25 (findings DVM35-08, DVM35-09): a sim-vs-chain DIFFERENTIAL KAT, as a test wrapper only
// (dvm/simulator.go and the block path are not changed).
//
// The DVM simulator (dvm.Simulator: DERO.GetGasEstimate and every gametheory DVM test) calls Execute_sc_function with
// TXID() = SCID, balance_at_start 0 and timestamp = now, not the chain's inputs. A contract that branches on TXID()
// therefore takes one path in the simulator and another on the chain, and the storage gas the simulator estimates is
// the gas of the path the chain does not run. The same contract is executed on a throw-away simulator CHAIN
// (blockchain.Blockchain_Start --simulator, t.TempDir()) and on dvm.Simulator, and the stored branch is compared.
//
// The namespace part (DVM35-09) pins the cross-layer invariant that keeps a user String key from aliasing an SC
// asset-balance key: every DVM value type byte is < 0x80, an SC asset key is the raw 32-byte asset id, and the chain
// only installs SCIDs whose first and last byte are >= 0x80 (blockchain.go, "Invalid SCID"); the last byte of a
// marshalled String key is its type byte 0x05, so no 31-byte String key equals a chain-drawn asset key. The
// simulator's SCID draw (only != 0x3a in the first byte) does not keep that rule.

import (
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/dvm"
	"github.com/deroproject/derohe/rpc"
	"github.com/deroproject/derohe/walletapi"
)

const r35_txid_branch_sc = `
Function Initialize() Uint64
10 RETURN 0
End Function

Function Probe() Uint64
10 IF TXID() == SCID() THEN GOTO 40
20 STORE("path", "chain-chain-chain-chain-chain-chain-chain-chain-chain-chain-chain-chain-chain-chain")
30 RETURN 0
40 STORE("path", "sim")
50 RETURN 0
End Function
`

func r35_probe_call(scid crypto.Hash) rpc.Arguments { return r28_call(scid, "Probe") }

func TestR35SimVsChainTXIDBranch(t *testing.T) {
	// chain side
	e := r28_start(t)
	alice, bob := r28_wallet(t), r28_wallet(t)
	for _, w := range []*walletapi.Wallet_Memory{alice, bob} {
		if err := e.chain.Add_TX_To_Pool(w.GetRegistrationTX()); err != nil {
			t.Fatalf("registration refused: %s", err)
		}
	}
	e.mine()
	e.mine()
	pair := []*walletapi.Wallet_Memory{alice, bob}
	scid := e.sc_tx(pair, 0, r28_install(r35_txid_branch_sc)).GetHash()
	if scid[0] < 0x80 || scid[31] < 0x80 {
		t.Fatalf("premise: a chain SCID has first and last byte >= 0x80: %s", scid)
	}
	e.sc_tx(pair, 0, r35_probe_call(scid))
	d, ok := e.sc_data(scid)
	if !ok {
		t.Fatal("chain: SC not installed")
	}
	chain_path, _ := r28_sc_value(t, d, scid, "path").(string)

	// simulator side
	s := dvm.SimulatorInitialize(nil, 10)
	addr := alice.GetAddress()
	sim_scid, _, _, err := s.SCInstall(r35_txid_branch_sc, map[crypto.Hash]uint64{}, rpc.Arguments{}, &addr, 0)
	if err != nil {
		t.Fatalf("sim install: %v", err)
	}
	_, gas_storage, err := s.RunSC(map[crypto.Hash]uint64{}, r35_probe_call(sim_scid), &addr, 0)
	if err != nil {
		t.Fatalf("sim call: %v", err)
	}
	// the simulator commits nothing to a store we can reopen here; its gas estimate is the evidence of the path

	if !strings.HasPrefix(chain_path, "chain") {
		t.Fatalf("chain ran path %q, want the chain branch (TXID of a call != SCID)", chain_path)
	}
	// the simulator takes the other branch: its storage-gas estimate is that of the short "sim" value. Running the
	// chain branch's contract in the simulator gives the larger estimate the wallet would actually need.
	_, gas_chain_branch, err := r35_sim_gas_of(t, strings.Replace(r35_txid_branch_sc, "IF TXID() == SCID() THEN GOTO 40", "IF 1 == 0 THEN GOTO 40", 1))
	if err != nil {
		t.Fatal(err)
	}
	if gas_storage >= gas_chain_branch {
		t.Fatalf("the simulator estimate %d is not below the chain branch's %d: the TXID input difference is gone? update DVM35-08", gas_storage, gas_chain_branch)
	}
	t.Logf("DVM35-08: chain path %q; simulator storage gas %d (sim branch) vs %d (chain branch): under-estimate by %d",
		chain_path[:5], gas_storage, gas_chain_branch, gas_chain_branch-gas_storage)
}

func r35_sim_gas_of(t *testing.T, code string) (uint64, uint64, error) {
	s := dvm.SimulatorInitialize(nil, 10)
	w := r28_wallet(t)
	addr := w.GetAddress()
	scid, _, _, err := s.SCInstall(code, map[crypto.Hash]uint64{}, rpc.Arguments{}, &addr, 0)
	if err != nil {
		return 0, 0, err
	}
	return s.RunSC(map[crypto.Hash]uint64{}, r35_probe_call(scid), &addr, 0)
}

func TestR35UserKeyAssetKeyNamespace(t *testing.T) {
	for _, vt := range []dvm.Vtype{dvm.None, dvm.Invalid, dvm.Uint64, dvm.String} {
		if vt >= 0x80 {
			t.Fatalf("Vtype %d >= 0x80", vt)
		}
	}
	key31 := strings.Repeat("k", 31)
	ser := dvm.Variable{Type: dvm.String, ValueString: key31}.MarshalBinaryPanic()
	if len(ser) != 32 || ser[31] != byte(dvm.String) {
		t.Fatalf("premise: a 31-byte String key marshals to 32 bytes ending in its type byte: %x", ser)
	}
	var asset crypto.Hash
	copy(asset[:], ser)
	if string(dvm.SC_Asset_Key(asset)) != string(ser) {
		t.Fatal("premise: the asset key is the raw asset id")
	}
	// the asset id equal to that user key ends in 0x05 < 0x80: the chain never installs such an SCID
	if asset[31] >= 0x80 {
		t.Fatal("the aliasing asset id would pass the chain's SCID rule")
	}
	// the simulator's SCID draw does not keep the chain rule: over many installs some SCIDs end below 0x80
	s := dvm.SimulatorInitialize(nil, 10)
	w := r28_wallet(t)
	addr := w.GetAddress()
	below := 0
	for i := 0; i < 64; i++ {
		scid, _, _, err := s.SCInstall("Function Initialize() Uint64\n10 RETURN 0\nEnd Function\n", map[crypto.Hash]uint64{}, rpc.Arguments{}, &addr, 0)
		if err != nil {
			t.Fatal(err)
		}
		if scid[0] < 0x80 || scid[31] < 0x80 {
			below++
		}
	}
	if below == 0 {
		t.Fatal("64 simulator SCIDs all kept the chain's >= 0x80 rule: the simulator draw was fixed? update DVM35-08/09")
	}
	t.Logf("DVM35-09: %d of 64 simulator SCIDs break the chain's first/last byte >= 0x80 rule", below)
}
