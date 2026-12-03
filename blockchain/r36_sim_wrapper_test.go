package blockchain_test

// R36 B384 (DVM35-08 follow-up): the simulator-input fix as a TEST-HARNESS WRAPPER, not a dvm/ commit.
//
// dvm.Simulator (DERO.GetGasEstimate and every gametheory DVM test) calls Execute_sc_function with TXID() = SCID,
// balance_at_start 0 and BLOCK_TIMESTAMP() = now (dvm/simulator.go, RunSC and common), so a contract that reads those
// inputs runs a different path (and costs different gas) than on the chain (TestR35SimVsChainTXIDBranch). r36SimChainInputs
// builds the inputs exactly as the chain does in process_transaction_sc (blockchain/transaction_execute.go): the real txid,
// the SC balance read by dvm.ReadSC, the block's height / topoheight / Timestamp/1000 / BLID, hard fork argument 1 (the
// constant the chain passes), the signer from the expanded ring, the per-payload burn as incoming value and tx.Fees() as
// the storage-gas budget, and calls the exported dvm.Execute_sc_function on the PARENT block's committed state.
//
// The differential (TestR36SimWrapperMatchesChain): a contract whose path and stored values depend on every one of
// those inputs is called on a throw-away simulator chain; the chain's own gascompute/gasstorage are captured from the
// r31 "dvm outcome" V(9) log line (the named results of process_transaction_sc), and its committed data tree is read
// back. The wrapper must give the same gas (compute and storage), the same error verdict and the same stored values; the
// legacy dvm.Simulator must not (it is the defect the wrapper exists for). No consensus code is changed.
//
// Finding (planted mutation "balance 0" survives, so it is recorded rather than asserted): balance_at_start is dead in
// Execute_sc_function: it is stored in TX_Storage.BalanceAtStart (dvm/sc.go:198) and that field is never read
// (dvm/dvm_store.go:46,57); the SC balance the DVM sees comes from the data tree through the balance loader. The
// simulator's balance 0 therefore changes nothing; its TXID/timestamp/BLID/signer inputs do.

import (
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/deroproject/derohe/blockchain"
	"github.com/deroproject/derohe/config"
	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/dvm"
	"github.com/deroproject/derohe/globals"
	"github.com/deroproject/derohe/rpc"
	"github.com/deroproject/derohe/transaction"
	"github.com/deroproject/derohe/walletapi"
	"github.com/deroproject/graviton"
	"github.com/go-logr/logr"
)

// every chain input the DVM can read, each stored, plus branches on TXID, height parity and the SC balance
const r36_inputs_sc = `
Function Initialize() Uint64
10 RETURN 0
End Function

Function Probe() Uint64
10 STORE("txid", TXID())
20 STORE("blid", BLID())
30 STORE("ts", BLOCK_TIMESTAMP())
40 STORE("height", BLOCK_HEIGHT())
50 STORE("signer", SIGNER())
60 STORE("rnd", RANDOM(1000000007))
70 IF TXID() == SCID() THEN GOTO 200
80 IF BLOCK_HEIGHT() % 2 == 0 THEN GOTO 110
90 STORE("path", "chain-odd-chain-odd-chain-odd-chain-odd-chain-odd-chain-odd-chain-odd")
100 GOTO 120
110 STORE("path", "chain-even")
120 SEND_DERO_TO_ADDRESS(SIGNER(), 1000)
130 RETURN 0
200 STORE("path", "sim")
210 RETURN 0
End Function
`

// the inputs process_transaction_sc hands to dvm.Execute_sc_function for tx in block bl (topo), on the parent state
type r36_sim_inputs struct {
	meta, data     *dvm.Tree_Wrapper
	scid, txid     crypto.Hash
	blid           crypto.Hash
	height, topo   uint64
	timestamp      uint64
	hard_fork      int64
	balance        uint64
	sc             dvm.SmartContract
	entrypoint     string
	signer         [33]byte
	incoming_value map[crypto.Hash]uint64
	scdata         rpc.Arguments
	fees           uint64
}

func r36SimChainInputs(t *testing.T, e *r28_env, parent r28_tip, tx *transaction.Transaction, bl_blid crypto.Hash) r36_sim_inputs {
	t.Helper()
	bl, err := e.chain.Load_BL_FROM_ID(bl_blid)
	if err != nil {
		t.Fatal(err)
	}
	in := r36_sim_inputs{blid: bl_blid, height: bl.Height, topo: uint64(e.chain.Load_Block_Topological_order(bl_blid)),
		timestamp: bl.Timestamp / 1000, hard_fork: 1, scdata: tx.SCDATA, fees: tx.Fees()}
	in.txid = tx.GetHash()
	in.scid = tx.SCDATA.Value(rpc.SCID, rpc.DataHash).(crypto.Hash)
	in.entrypoint = tx.SCDATA.Value("entrypoint", rpc.DataString).(string)
	in.incoming_value = map[crypto.Hash]uint64{}
	for _, p := range tx.Payloads {
		in.incoming_value[p.SCID] = p.BurnValue
	}
	etx := *tx // Expand fills the ring keys in place; work on a copy so the caller's tx keeps its wire form
	etx.Payloads = append([]transaction.AssetPayload{}, tx.Payloads...)
	e.chain.Expand_Transaction_NonCoinbase(&etx)
	if in.signer, err = blockchain.Extract_signer(&etx); err != nil {
		t.Fatalf("signer: %v", err) // the chain then runs with a zero signer; this harness exercises the ring-2 case
	}
	mt, err := parent.ss.GetTree(config.SC_META)
	if err != nil {
		t.Fatal(err)
	}
	in.meta = &dvm.Tree_Wrapper{Tree: mt, Entries: map[string][]byte{}}
	in.data = dvm.Wrapped_tree(map[crypto.Hash]*graviton.Tree{}, parent.ss, in.scid)
	var found bool
	if in.balance, in.sc, found = dvm.ReadSC(in.meta, in.data, in.scid); !found {
		t.Fatal("wrapper: SC not found in the parent state")
	}
	return in
}

func r36SimRun(in r36_sim_inputs) (uint64, uint64, error) {
	return dvm.Execute_sc_function(in.meta, in.data, in.scid, in.height, in.topo, in.timestamp, in.blid, in.txid, in.sc,
		in.entrypoint, in.hard_fork, in.balance, in.signer, in.incoming_value, in.scdata, in.fees, false)
}

// ---- capture of the chain's "dvm outcome" line (blockchain's logger is globals.Logger.WithName("CORE") at start)

type r36_outcome struct {
	gascompute, gasstorage uint64
	err                    string
}

type r36OutcomeSink struct {
	mu  *sync.Mutex
	got map[crypto.Hash]r36_outcome
}

func (s r36OutcomeSink) Init(logr.RuntimeInfo)  {}
func (s r36OutcomeSink) Enabled(level int) bool { return true }
func (s r36OutcomeSink) Info(level int, msg string, kv ...interface{}) {
	if msg != "dvm outcome" {
		return
	}
	var o r36_outcome
	var txid crypto.Hash
	for i := 0; i+1 < len(kv); i += 2 {
		switch fmt.Sprint(kv[i]) {
		case "txid":
			txid, _ = kv[i+1].(crypto.Hash)
		case "gascompute":
			o.gascompute, _ = kv[i+1].(uint64)
		case "gasstorage":
			o.gasstorage, _ = kv[i+1].(uint64)
		case "error":
			if kv[i+1] != nil {
				o.err = fmt.Sprint(kv[i+1])
			}
		}
	}
	s.mu.Lock()
	s.got[txid] = o
	s.mu.Unlock()
}
func (s r36OutcomeSink) Error(err error, msg string, kv ...interface{}) {}
func (s r36OutcomeSink) WithValues(kv ...interface{}) logr.LogSink      { return s }
func (s r36OutcomeSink) WithName(name string) logr.LogSink              { return s }

// r28_start_at with the chain's logger pointed at an outcome sink
func r36_start_capturing(t *testing.T) (*r28_env, r36OutcomeSink) {
	old_args, old_cfg, old_logger := globals.Arguments, globals.Config, globals.Logger
	globals.InitializeLog(io.Discard, io.Discard)
	globals.Arguments = map[string]interface{}{"--data-dir": t.TempDir(), "--testnet": true, "--simulator": true}
	globals.Initialize()
	sink := r36OutcomeSink{mu: &sync.Mutex{}, got: map[crypto.Hash]r36_outcome{}}
	globals.Logger = logr.New(sink)
	chain, err := blockchain.Blockchain_Start(map[string]interface{}{"--simulator": true})
	if err != nil {
		globals.Arguments, globals.Config, globals.Logger = old_args, old_cfg, old_logger
		t.Fatalf("simulator chain start: %s", err)
	}
	e := &r28_env{t: t, chain: chain}
	t.Cleanup(func() {
		e.shutdown()
		globals.Arguments, globals.Config, globals.Logger = old_args, old_cfg, old_logger
	})
	e.miner = r28_start_miner_addr(t)
	return e, sink
}

func r28_start_miner_addr(t *testing.T) rpc.Address {
	gbl := blockchain.Generate_Genesis_Block()
	var p crypto.Point
	if err := p.DecodeCompressed(gbl.Miner_TX.MinerAddress[:]); err != nil {
		t.Fatal(err)
	}
	return *rpc.NewAddressFromKeys(&p)
}

func TestR36SimWrapperMatchesChain(t *testing.T) {
	e, sink := r36_start_capturing(t)
	alice, bob := r28_wallet(t), r28_wallet(t)
	for _, w := range []*walletapi.Wallet_Memory{alice, bob} {
		if err := e.chain.Add_TX_To_Pool(w.GetRegistrationTX()); err != nil {
			t.Fatalf("registration refused: %s", err)
		}
	}
	e.mine()
	e.mine()
	pair := []*walletapi.Wallet_Memory{alice, bob}
	scid := e.sc_tx(pair, 50_000, r28_install(r36_inputs_sc)).GetHash() // the deposit is the SC balance the call spends

	keys := []string{"txid", "blid", "ts", "height", "signer", "rnd", "path"}
	calls := 0
	for i := 0; i < 2; i++ { // two consecutive blocks: both height parities
		parent := e.tip()
		tx := e.sc_tx(pair, 0, r28_call(scid, "Probe"))
		calls++
		blid := e.tip().blid
		chain_out, ok := sink.got[tx.GetHash()]
		if !ok {
			t.Fatal(`no "dvm outcome" line captured for the call: the r31 B288 log moved? update the capture`)
		}
		d, ok := e.sc_data(scid)
		if !ok {
			t.Fatal("chain: SC not installed")
		}

		in := r36SimChainInputs(t, e, parent, tx, blid)
		gc, gs, err := r36SimRun(in)
		werr := ""
		if err != nil {
			werr = err.Error()
		}
		if gc != chain_out.gascompute || gs != chain_out.gasstorage || werr != chain_out.err {
			t.Fatalf("call %d: wrapper gas (%d, %d) err %q, chain (%d, %d) err %q", i, gc, gs, werr, chain_out.gascompute, chain_out.gasstorage, chain_out.err)
		}
		if chain_out.err != "" {
			t.Fatalf("call %d: the chain call failed (%s): the differential needs the success path", i, chain_out.err)
		}
		for _, k := range keys {
			cv, wv := r28_sc_value(t, d, scid, k), dvm.ReadSCValue(in.data, scid, k)
			if fmt.Sprint(cv) != fmt.Sprint(wv) || cv == nil {
				t.Fatalf("call %d key %q: chain %v, wrapper %v", i, k, cv, wv)
			}
		}
		path, _ := r28_sc_value(t, d, scid, "path").(string)
		if !strings.HasPrefix(path, "chain") {
			t.Fatalf("call %d: chain ran path %q", i, path)
		}

		// the legacy simulator on the same contract and call takes another path (TXID() == SCID(), balance 0): its
		// gas differs. This is the defect the wrapper replaces, so its persistence is pinned too.
		s := dvm.SimulatorInitialize(nil, 10)
		addr := alice.GetAddress()
		sim_scid, _, _, err := s.SCInstall(r36_inputs_sc, map[crypto.Hash]uint64{}, rpc.Arguments{}, &addr, 0)
		if err != nil {
			t.Fatal(err)
		}
		sgc, sgs, _ := s.RunSC(map[crypto.Hash]uint64{}, r28_call(sim_scid, "Probe"), &addr, 0)
		if sgc == chain_out.gascompute && sgs == chain_out.gasstorage {
			t.Fatalf("call %d: the legacy simulator now matches the chain gas: dvm/simulator.go fixed? update B384/DVM35-08", i)
		}
		t.Logf("B384 call %d (height %d): chain gas (%d, %d) == wrapper; legacy simulator (%d, %d), path %q",
			i, in.height, chain_out.gascompute, chain_out.gasstorage, sgc, sgs, path)
	}
	if calls != 2 {
		t.Fatal("premise: two calls")
	}
}
