//go:build !race

package rpcserver

// r35 B361 (CPT35-04) end to end on a throw-away simulator chain (the r29/r34 harness): a real transfer between two
// wallets, the sender's payment proof authenticated by the receiver through the wallet RPC method VerifyPaymentProof,
// and the same proof restated to another amount: accepted by proof.Prove (the explorer's check: the R23 C4 gap) and
// refused by the receiver's wallet. Not run under -race, for the reason given in the r29 test.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/deroproject/derohe/blockchain"
	derodrpc "github.com/deroproject/derohe/cmd/derod/rpc"
	"github.com/deroproject/derohe/config"
	"github.com/deroproject/derohe/cryptography/bn256"
	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/globals"
	"github.com/deroproject/derohe/proof"
	"github.com/deroproject/derohe/rpc"
	"github.com/deroproject/derohe/transaction"
	"github.com/deroproject/derohe/walletapi"
	"github.com/docopt/docopt-go"
	"github.com/go-logr/logr"
)

const r35_sim_rpc = "127.0.0.1:26355"

func TestR35PaymentProofRPCOnASimulatorChain(t *testing.T) {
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
	globals.Arguments, err = parser.ParseArgs(r29_cmdline, []string{"--data-dir", filepath.Join(dir, "chain"), "--rpc-bind", r35_sim_rpc, "--testnet"}, config.Version.String())
	if err != nil {
		t.Fatal(err)
	}
	globals.Arguments["--daemon-address"] = r35_sim_rpc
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
		w.SetDaemonAddress(r35_sim_rpc)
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
	ctx_src := context.WithValue(context.Background(), "wallet_context", NewWalletContext(logr.Discard(), wsrc))
	ctx_dst := context.WithValue(context.Background(), "wallet_context", NewWalletContext(logr.Discard(), wdst))
	sync()

	const value = 12345
	res, err := Transfer(ctx_src, Transfer_R34_Params{Transfer_Params: rpc.Transfer_Params{Ringsize: 2,
		Transfers: []rpc.Transfer{{Destination: wdst.GetAddress().String(), Amount: value}}}})
	if err != nil {
		t.Fatalf("transfer: %v", err)
	}
	var zero crypto.Hash
	var entry rpc.Entry
	for i := 0; ; i++ {
		sync()
		if _, entry = wsrc.Get_Payments_TXID(zero, res.TXID); entry.Proof != "" {
			break
		}
		if i == 6 {
			t.Fatalf("no proof for %s after %d blocks", res.TXID, i)
		}
	}

	// honest: the receiver authenticates exactly the amount sent
	got, err := VerifyPaymentProof(ctx_dst, VerifyPaymentProof_Params{Proof: entry.Proof, TXID: res.TXID})
	if err != nil || got.Amount != value || !got.Authenticated {
		t.Fatalf("honest proof: %+v err %v (want %d)", got, err, value)
	}

	// restated: B' = B - delta*G, amount + delta. proof.Prove (the explorer's check) accepts it; the wallet does not.
	restated := r35_restate(t, entry.Proof, 1000000)
	r, err := derodrpc.GetTransaction(context.Background(), rpc.GetTransaction_Params{Tx_Hashes: []string{res.TXID}})
	if err != nil || len(r.Txs) != 1 {
		t.Fatalf("GetTransaction: %v", err)
	}
	if _, amounts, _, _, perr := proof.Prove(restated, r.Txs_as_hex[0], r.Txs[0].Ring, false); perr != nil || len(amounts) != 1 || amounts[0] != value+1000000 {
		t.Fatalf("proof.Prove on the restated proof: amounts %v err %v (expected to accept the restated amount: the C4 gap)", amounts, perr)
	}
	if _, err := VerifyPaymentProof(ctx_dst, VerifyPaymentProof_Params{Proof: restated, TXID: res.TXID}); !errors.Is(err, walletapi.ErrProofNotBound) {
		t.Fatalf("restated proof via RPC: %v, want ErrProofNotBound", err)
	}
	// the same with the tx and ring given inline
	if _, err := VerifyPaymentProof(ctx_dst, VerifyPaymentProof_Params{Proof: restated, TX_Hex: r.Txs_as_hex[0], Ring: r.Txs[0].Ring}); !errors.Is(err, walletapi.ErrProofNotBound) {
		t.Fatalf("restated proof via RPC (inline): %v", err)
	}
	// a wallet that is not the receiver cannot authenticate it
	if _, err := VerifyPaymentProof(ctx_src, VerifyPaymentProof_Params{Proof: entry.Proof, TXID: res.TXID}); err == nil {
		t.Fatal("the sender's wallet authenticated a proof addressed to the receiver")
	}
	t.Logf("tx %s: honest proof authenticated %d; restated (+1000000) accepted by proof.Prove, refused by the wallet", res.TXID, value)
}

// r35_restate shifts a deroproof to claim delta more: the blinder becomes B - delta*G.
func r35_restate(t *testing.T, proofstr string, delta uint64) string {
	t.Helper()
	addr, err := rpc.NewAddress(proofstr)
	if err != nil {
		t.Fatal(err)
	}
	b := addr.PublicKey.G1()
	nb := new(bn256.G1).Add(b, new(bn256.G1).Neg(new(bn256.G1).ScalarMult(crypto.G, new(big.Int).SetUint64(delta))))
	addr.PublicKey = (*crypto.Point)(nb)
	for i := range addr.Arguments {
		if addr.Arguments[i].Name == rpc.RPC_VALUE_TRANSFER && addr.Arguments[i].DataType == rpc.DataUint64 {
			addr.Arguments[i].Value = addr.Arguments[i].Value.(uint64) + delta
		}
	}
	return addr.String()
}
