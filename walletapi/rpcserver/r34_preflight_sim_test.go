//go:build !race

package rpcserver

// r34 rpc-wallet (W34-6) end to end on a throw-away simulator chain, the r29 harness (r29_scinvoke_fees_sim_test.go):
// a real online wallet synced with a local simulator daemon installs a contract through "transfer" and calls it
// through "scinvoke".
//   - DVM-I11: a call that reverts in the simulator is refused before anything is built (the pool does not grow) and
//     the refusal names the daemon's line and gas (DVM-I13); "preflight": false sends it anyway; a call whose
//     automatic fee is below its storage gas is refused and passes with an explicit fee.
//   - INF-G5: the same idempotency_key answers the first txid without a second tx; another request under it is refused.
//   - DVM-I9: GetSC keysprefix + limit pages over the installed contract give exactly its "pr" keys.
// Not run under -race, for the reason given in the r29 test (upstream wallet sync race).

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deroproject/derohe/blockchain"
	derodrpc "github.com/deroproject/derohe/cmd/derod/rpc"
	"github.com/deroproject/derohe/config"
	"github.com/deroproject/derohe/globals"
	"github.com/deroproject/derohe/rpc"
	"github.com/deroproject/derohe/transaction"
	"github.com/deroproject/derohe/walletapi"
	"github.com/docopt/docopt-go"
	"github.com/go-logr/logr"
)

const r34_sim_rpc = "127.0.0.1:26341"

var r34_big = strings.Repeat("0123456789", 12)

var r34_contract = `Function Initialize() Uint64
10 STORE("pr0", 0)
20 STORE("pr1", 1)
30 STORE("pr2", 2)
40 STORE("pr3", 3)
50 STORE("pr4", 4)
60 STORE("t0", 0)
70 RETURN 0
End Function

Function Ok() Uint64
10 STORE("ok", 1)
20 RETURN 0
End Function

Function Refuse() Uint64
10 IF 1 == 1 THEN GOTO 30
20 RETURN 0
30 RETURN 1
End Function

Function Heavy() Uint64
10 STORE("h1", "` + r34_big + `")
20 STORE("h2", "` + r34_big + `")
30 STORE("h3", "` + r34_big + `")
40 STORE("h4", "` + r34_big + `")
50 RETURN 0
End Function
`

func TestR34WalletPreflightIdempotencyOnASimulatorChain(t *testing.T) {
	globals.InitializeLog(io.Discard, io.Discard)
	walletapi.Initialize_LookupTable(1, 1<<17)
	dir := t.TempDir()

	wsrc, err := walletapi.Create_Encrypted_Wallet_From_Recovery_Words(filepath.Join(dir, "src.db"), "QWER", "sequence atlas unveil summon pebbles tuesday beer rudely snake rockets different fuselage woven tagged bested dented vegan hover rapid fawns obvious muppet randomly seasons randomly")
	if err != nil {
		t.Fatal(err)
	}
	wdst, err := walletapi.Create_Encrypted_Wallet_From_Recovery_Words(filepath.Join(dir, "dst.db"), "QWER", "Dekade Spagat Bereich Radclub Yeti Dialekt Unimog Nomade Anlage Hirte Besitz Märzluft Krabbe Nabel Halsader Chefarzt Hering tauchen Neuerung Reifen Umgang Hürde Alchimie Amnesie Reifen")
	if err != nil {
		t.Fatal(err)
	}
	wgen, err := walletapi.Create_Encrypted_Wallet_From_Recovery_Words(filepath.Join(dir, "gen.db"), "QWER", "perfil lujo faja puma favor pedir detalle doble carbón neón paella cuarto ánimo cuento conga correr dental moneda león donar entero logro realidad acceso doble")
	if err != nil {
		t.Fatal(err)
	}

	old_tn_tx, old_tn_hash, old_mn_tx, old_mn_hash := config.Testnet.Genesis_Tx, config.Testnet.Genesis_Block_Hash, config.Mainnet.Genesis_Tx, config.Mainnet.Genesis_Block_Hash
	old_args := globals.Arguments
	defer func() {
		config.Testnet.Genesis_Tx, config.Testnet.Genesis_Block_Hash, config.Mainnet.Genesis_Tx, config.Mainnet.Genesis_Block_Hash = old_tn_tx, old_tn_hash, old_mn_tx, old_mn_hash
		globals.Arguments = old_args
	}()

	genesis_tx := transaction.Transaction{Transaction_Prefix: transaction.Transaction_Prefix{Version: 1, Value: 2012345}}
	copy(genesis_tx.MinerAddress[:], wgen.GetAddress().PublicKey.EncodeCompressed())
	config.Testnet.Genesis_Tx = fmt.Sprintf("%x", genesis_tx.Serialize())
	config.Mainnet.Genesis_Tx = config.Testnet.Genesis_Tx
	gb := blockchain.Generate_Genesis_Block()
	config.Testnet.Genesis_Block_Hash = gb.GetHash()
	config.Mainnet.Genesis_Block_Hash = gb.GetHash()

	parser := &docopt.Parser{HelpHandler: docopt.PrintHelpOnly, OptionsFirst: true}
	globals.Arguments, err = parser.ParseArgs(r29_cmdline, []string{"--data-dir", filepath.Join(dir, "chain"), "--rpc-bind", r34_sim_rpc, "--testnet"}, config.Version.String())
	if err != nil {
		t.Fatal(err)
	}
	globals.Arguments["--daemon-address"] = r34_sim_rpc
	os.MkdirAll(filepath.Join(dir, "chain"), 0700)
	globals.Initialize()
	params := map[string]interface{}{"--simulator": true}
	chain, err := blockchain.Blockchain_Start(params)
	if err != nil {
		t.Fatal(err)
	}
	params["chain"] = chain
	rpcs, _ := derodrpc.RPCServer_Start(params)
	defer func() { rpcs.RPCServer_Stop(); chain.Shutdown() }()

	go walletapi.Keep_Connectivity()

	for _, w := range []*walletapi.Wallet_Disk{wsrc, wdst} {
		if err := chain.Add_TX_To_Pool(w.GetRegistrationTX()); err != nil {
			t.Fatalf("registration: %s", err)
		}
	}
	r29_mine(t, chain, wgen.GetAddress())
	for _, w := range []*walletapi.Wallet_Disk{wsrc, wdst, wgen} {
		w.SetDaemonAddress(r34_sim_rpc)
		w.SetOnlineMode()
	}
	time.Sleep(time.Second)
	sync := func() {
		r29_mine(t, chain, wgen.GetAddress())
		time.Sleep(time.Second)
		if err := wsrc.Sync_Wallet_Memory_With_Daemon(); err != nil {
			t.Fatalf("sync: %s", err)
		}
	}
	if err := wsrc.Sync_Wallet_Memory_With_Daemon(); err != nil {
		t.Fatalf("sync: %s", err)
	}
	ctx := context.WithValue(context.Background(), "wallet_context", NewWalletContext(logr.Discard(), wsrc))
	pool := func() int { return len(chain.Mempool.Mempool_List_TX()) }
	sync()
	no := false

	// install through "transfer" (preflight on: Initialize passes in the simulator)
	inst, err := Transfer(ctx, Transfer_R34_Params{Transfer_Params: rpc.Transfer_Params{SC_Code: r34_contract, Ringsize: 2}})
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	scid := inst.TXID
	// a mined tx stays listed in this harness's pool (no purge loop runs), so mining is judged by the state
	installed := func() bool {
		r, err := derodrpc.GetSC(context.Background(), rpc.GetSC_Params{SCID: scid})
		return err == nil && r.Installed
	}
	for i := 0; !installed(); i++ {
		if i == 6 {
			t.Fatalf("install %s not installed after %d blocks", scid, i)
		}
		sync()
	}

	invoke := func(entry string, fees uint64, opt R34_Options) (rpc.Transfer_Result, error) {
		var p SC_Invoke_Fees_Params
		p.SC_ID = scid
		p.Ringsize = 2
		p.SC_RPC = rpc.Arguments{{Name: "entrypoint", DataType: rpc.DataString, Value: entry}}
		p.Fees = fees
		p.R34_Options = opt
		return ScInvoke(ctx, p)
	}

	// DVM-I9 over the installed contract's real state
	seen := map[string]bool{}
	pp := derodrpc.GetSC_Paged_Params{GetSC_Params: rpc.GetSC_Params{SCID: scid, Variables: true}, KeysPrefix: "pr", Limit: 2}
	for pages := 1; ; pages++ {
		r, err := derodrpc.GetSC_Paged(context.Background(), pp)
		if err != nil || !r.Installed || len(r.VariableStringKeys) > 2 || pages > 5 {
			t.Fatalf("page %d: %+v err %v", pages, r, err)
		}
		for k := range r.VariableStringKeys {
			seen[k] = true
		}
		if r.NextCursor == "" {
			if pages != 3 {
				t.Fatalf("5 pr keys at limit 2 took %d pages", pages)
			}
			break
		}
		pp.Cursor = r.NextCursor
	}
	if len(seen) != 5 || seen["t0"] {
		t.Fatalf("paged keys %v, want pr0..pr4 only", seen)
	}

	// DVM-I11 + I13: a sure revert is refused before anything is built; the error carries the daemon's line and gas
	before := pool()
	_, err = invoke("Refuse", 0, R34_Options{})
	if err == nil || !strings.Contains(err.Error(), "preflight") || !strings.Contains(err.Error(), "Discarded knowingly") || !strings.Contains(err.Error(), "line 30") {
		t.Fatalf("Refuse with preflight: %v", err)
	}
	if pool() != before {
		t.Fatalf("a refused call reached the pool")
	}
	t.Logf("refused: %v", err)
	res, err := invoke("Refuse", 0, R34_Options{Preflight: &no})
	if err != nil || r29_pool_tx_for(chain, res.TXID) == nil {
		t.Fatalf("Refuse with preflight false: %v (tx in pool: %v)", err, err == nil && r29_pool_tx_for(chain, res.TXID) != nil)
	}
	sync()

	// DVM-I11 storage gas: the automatic size-based fee is below Heavy's storage gas
	_, err = invoke("Heavy", 0, R34_Options{})
	if err == nil || !strings.Contains(err.Error(), "storage gas") {
		t.Fatalf("Heavy with the automatic fee: %v", err)
	}
	t.Logf("heavy refused: %v", err)
	has_h1 := func() bool {
		r, err := derodrpc.GetSC(context.Background(), rpc.GetSC_Params{SCID: scid, KeysString: []string{"h1"}})
		return err == nil && len(r.ValuesString) == 1 && !strings.HasPrefix(r.ValuesString[0], "NOT AVAILABLE")
	}
	// the refusal is what the chain does: the same call sent anyway is mined and reverts (h1 never stored) ...
	if res, err = invoke("Heavy", 0, R34_Options{Preflight: &no}); err != nil || r29_pool_tx_for(chain, res.TXID) == nil {
		t.Fatalf("Heavy auto fee, preflight false: %v", err)
	}
	mined := func(txid string) bool {
		r, err := derodrpc.GetTransaction(context.Background(), rpc.GetTransaction_Params{Tx_Hashes: []string{txid}})
		return err == nil && len(r.Txs) == 1 && r.Txs[0].ValidBlock != "" && !r.Txs[0].In_pool
	}
	for i := 0; !mined(res.TXID); i++ {
		if i == 6 {
			t.Fatalf("Heavy auto fee tx %s never mined", res.TXID)
		}
		sync()
	}
	if has_h1() {
		t.Fatalf("Heavy with the automatic fee did not revert on chain: the preflight refusal was wrong")
	}
	t.Logf("Heavy with the automatic fee mined in %s and reverted (h1 absent), as the preflight said", res.TXID)
	// ... and with a fee above its storage gas it is mined and stores
	if res, err = invoke("Heavy", 5000, R34_Options{}); err != nil || r29_pool_tx_for(chain, res.TXID) == nil {
		t.Fatalf("Heavy with fees 5000: %v", err)
	}
	for i := 0; !has_h1(); i++ {
		if i == 6 {
			t.Fatalf("Heavy with fees 5000 never stored h1")
		}
		sync()
	}

	// INF-G5: a retried request under one key answers the first txid and builds nothing. The store is process-wide, so
	// the test starts from an empty one: under -count=N an earlier run's "r34-ok-1" names a request on ANOTHER simulator
	// chain (another digest), which the store rightly refuses (S3a flaky_20261119T015745: 1 pass, 2 fails).
	saved := idempotent
	idempotent = &idem_store{m: map[string]idem_entry{}, now: time.Now}
	t.Cleanup(func() { idempotent = saved })
	key := R34_Options{IdempotencyKey: "r34-ok-1"}
	first, err := invoke("Ok", 0, key)
	if err != nil {
		t.Fatalf("Ok: %v", err)
	}
	n := pool()
	again, err := invoke("Ok", 0, key)
	if err != nil || again.TXID != first.TXID || pool() != n {
		t.Fatalf("retry: txid %s vs %s, pool %d -> %d, err %v", again.TXID, first.TXID, n, pool(), err)
	}
	if _, err := invoke("Ok", 777, key); err == nil || !strings.Contains(err.Error(), "different request") || pool() != n {
		t.Fatalf("same key, other params: %v", err)
	}
	t.Logf("idempotent txid %s", first.TXID)
}
