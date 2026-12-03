package walletapi

// r36 B418 (code review WX-5; NON-CONSENSUS, offline): an undecodable balance point (above MAX_DECODABLE_BALANCE: a
// faulty or hostile daemon, or value the supply formula does not show) must not be booked as a balance of 0. A fake
// daemon (jrpc2 over an in-process channel, no network) serves the balances, the block and the transaction; the
// history sync of one block (synchistory_block) and the balance sync (Sync_Wallet_Memory_With_Daemon_internal) are
// the real code. Each subtest is a named check that fails by assertion on the pre-r36 behaviour:
//
//	prev_undecodable     previous balance undecodable: was booked as 0, so the current balance became a Coinbase entry
//	cur_undecodable      current balance undecodable: was 0, so 0 - previous wrapped into a ~2^64 Coinbase entry
//	changed_undecodable  the balance after a received payload is undecodable: was 0, a phantom spend of the whole
//	                     previous balance (and a wrapped Coinbase residual)
//	changed_skips_block  the same, but every entry of the block is withheld (skipping only the payload still books the
//	                     wrapped Coinbase residual)
//	control_decodable    the same block with decodable balances books the Incoming entry (the fake daemon is sound)
//	balance_undecodable  the live balance stays at its last decoded value, no NewBalance event with 0
//
//	go test ./walletapi -run '^TestR36HistoryUndecodable$' -count=1 -v

import (
	"context"
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/creachadair/jrpc2"
	"github.com/creachadair/jrpc2/channel"
	"github.com/creachadair/jrpc2/handler"
	"github.com/gorilla/websocket"

	"github.com/deroproject/derohe/block"
	"github.com/deroproject/derohe/cryptography/bn256"
	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
	"github.com/deroproject/derohe/transaction"
)

const r36Topo = 5

type r36Daemon struct {
	bal   map[int64]*crypto.ElGamal // own balance per topo (-1: the live balance); missing: an RPC error
	blob  string                    // the block at r36Topo
	txhex string
	ring  []string
}

func (d *r36Daemon) handlers() handler.Map {
	return handler.Map{
		"DERO.GetEncryptedBalance": handler.New(func(_ context.Context, p rpc.GetEncryptedBalance_Params) (rpc.GetEncryptedBalance_Result, error) {
			e, ok := d.bal[p.TopoHeight]
			if !ok {
				return rpc.GetEncryptedBalance_Result{}, fmt.Errorf("r36 fake daemon: no balance at topo %d", p.TopoHeight)
			}
			nb := crypto.NonceBalance{NonceHeight: 0, Balance: e}
			return rpc.GetEncryptedBalance_Result{SCID: p.SCID, Data: hex.EncodeToString(nb.Marshal()), Topoheight: r36Topo,
				DTopoheight: r36Topo, DHeight: r36Topo, Status: "OK"}, nil
		}),
		"DERO.GetBlock": handler.New(func(_ context.Context, p rpc.GetBlock_Params) (rpc.GetBlock_Result, error) {
			return rpc.GetBlock_Result{Blob: d.blob, Status: "OK"}, nil
		}),
		"DERO.GetTransaction": handler.New(func(_ context.Context, p rpc.GetTransaction_Params) (rpc.GetTransaction_Result, error) {
			return rpc.GetTransaction_Result{Txs_as_hex: []string{d.txhex}, Txs: []rpc.Tx_Related_Info{{Ring: [][]string{d.ring}}}, Status: "OK"}, nil
		}),
	}
}

// install points the package rpc client at the fake daemon for the duration of the test (restored on cleanup).
func (d *r36Daemon) install(t *testing.T) {
	cch, sch := channel.Direct()
	srv := jrpc2.NewServer(d.handlers(), nil).Start(sch)
	cli := jrpc2.NewClient(cch, nil)
	rpc_client_mu.Lock()
	oldRPC, oldWS := rpc_client.RPC, rpc_client.WS
	rpc_client.RPC, rpc_client.WS = cli, &websocket.Conn{} // IsDaemonOnline wants both; the WS is never used here
	rpc_client_mu.Unlock()
	t.Cleanup(func() {
		rpc_client_mu.Lock()
		rpc_client.RPC, rpc_client.WS = oldRPC, oldWS
		rpc_client_mu.Unlock()
		cli.Close()
		srv.Stop()
	})
}

func r36Wallet(t *testing.T, seed string) *Wallet_Memory {
	t.Helper()
	var w *Wallet_Memory
	var err error
	if seed == "" {
		w, err = Create_Encrypted_Wallet_Random_Memory("QWER")
	} else {
		w, err = Create_Encrypted_Wallet_From_Recovery_Words_Memory("QWER", seed)
	}
	if err != nil {
		t.Fatal(err)
	}
	w.wallet_online_mode = true // online without the sync loop goroutine (SetOnlineMode starts it)
	return w
}

func r36Addr(p *bn256.G1) string { return rpc.NewAddressFromKeys((*crypto.Point)(p)).String() }

// r36Block: a block at r36Topo mined by `miner` that carries txids.
func r36Block(t *testing.T, miner *bn256.G1, txids ...crypto.Hash) string {
	t.Helper()
	bl := block.Block{Major_Version: 1, Minor_Version: 1, Timestamp: 1_700_000_000_000, Height: r36Topo, Tx_hashes: txids}
	bl.Miner_TX = transaction.Transaction{Transaction_Prefix: transaction.Transaction_Prefix{Version: 1, TransactionType: transaction.COINBASE}}
	copy(bl.Miner_TX.MinerAddress[:], miner.EncodeCompressed())
	var back block.Block
	if err := back.Deserialize(bl.Serialize()); err != nil {
		t.Fatalf("fake block does not round-trip: %v", err)
	}
	return hex.EncodeToString(bl.Serialize())
}

// r36Transfer: a real (BuildTransaction) ring-2 transfer of `amount` from sender to w, and its ring in statement order.
func r36Transfer(t *testing.T, sender, w *Wallet_Memory, sender_balance, w_balance, amount uint64) (*transaction.Transaction, []string) {
	t.Helper()
	sp, wp := sender.account.Keys.Public.G1(), w.account.Keys.Public.G1()
	emap := [][][]byte{{elgamalOf(sp, sender_balance).Serialize(), elgamalOf(wp, w_balance).Serialize()}}
	rings := [][]*bn256.G1{{sp, wp}}
	roothash := make([]byte, 32)
	tx := sender.BuildTransaction([]rpc.Transfer{{Destination: w.GetAddress().String(), Amount: amount}}, emap, rings, crypto.Hash{}, 1, nil, roothash, 0, 0)
	if tx == nil {
		t.Fatal("BuildTransaction returned nil")
	}
	var ring []string
	for _, k := range tx.Payloads[0].Statement.Publickeylist {
		ring = append(ring, r36Addr(k))
	}
	return tx, ring
}

func r36Entries(w *Wallet_Memory) []rpc.Entry {
	w.RLock()
	defer w.RUnlock()
	var zero crypto.Hash
	return append([]rpc.Entry(nil), w.account.EntriesNative[zero]...)
}

func TestR36HistoryUndecodable(t *testing.T) {
	old_table, saved := Balance_lookup_table, MAX_DECODABLE_BALANCE
	defer func() { Balance_lookup_table, MAX_DECODABLE_BALANCE = old_table, saved }()
	Initialize_LookupTable(1, 1<<12)
	MAX_DECODABLE_BALANCE = uint64(1<<12) * 1500 // 6,144,000 atomic units: decodes stay fast
	M := MAX_DECODABLE_BALANCE
	var zero crypto.Hash

	// the bounded search really refuses these points, and decodes these (the premise of every subtest)
	probe := r36Wallet(t, r19_seed)
	pp := probe.account.Keys.Public.G1()
	for _, v := range []uint64{4 * M, 2*M - 3000} {
		if _, err := probe.DecodeEncryptedBalance_Checked(zero, elgamalOf(pp, v), 0); err == nil {
			t.Fatalf("premise: %d must be undecodable under the lowered bound %d", v, M)
		}
	}
	for _, v := range []uint64{M - 1000, 500, 1000} {
		if got, err := probe.DecodeEncryptedBalance_Checked(zero, elgamalOf(pp, v), 0); err != nil || got != v {
			t.Fatalf("premise: %d must decode (got %d, %v)", v, got, err)
		}
	}

	// one block at r36Topo; the history sync of just that block
	history := func(t *testing.T, d *r36Daemon) (*Wallet_Memory, []rpc.Entry, error) {
		w := r36Wallet(t, r19_seed)
		d.install(t)
		err := w.synchistory_block(zero, r36Topo)
		return w, r36Entries(w), err
	}

	t.Run("prev_undecodable", func(t *testing.T) {
		w0 := r36Wallet(t, r19_seed)
		other := r36Wallet(t, "")
		wp := w0.account.Keys.Public.G1()
		d := &r36Daemon{bal: map[int64]*crypto.ElGamal{r36Topo - 1: elgamalOf(wp, 4*M), r36Topo: elgamalOf(wp, 1000)},
			blob: r36Block(t, other.account.Keys.Public.G1())}
		_, es, err := history(t, d)
		if err != nil {
			t.Fatalf("history sync error %v (an undecodable block is skipped, not an aborted sync)", err)
		}
		if len(es) != 0 {
			t.Fatalf("undecodable previous balance booked %d entr(ies): %+v (want none; was a Coinbase entry of the whole balance)", len(es), es[0])
		}
	})

	t.Run("cur_undecodable", func(t *testing.T) {
		w0 := r36Wallet(t, r19_seed)
		other := r36Wallet(t, "")
		wp := w0.account.Keys.Public.G1()
		d := &r36Daemon{bal: map[int64]*crypto.ElGamal{r36Topo - 1: elgamalOf(wp, 500), r36Topo: elgamalOf(wp, 4*M)},
			blob: r36Block(t, other.account.Keys.Public.G1())}
		_, es, err := history(t, d)
		if err != nil {
			t.Fatalf("history sync error %v", err)
		}
		if len(es) != 0 {
			t.Fatalf("undecodable current balance booked %d entr(ies), first Amount %d Coinbase %v (want none; was 0-500 wrapped)", len(es), es[0].Amount, es[0].Coinbase)
		}
	})

	// a received transfer that takes the balance from M-1000 (decodable) past the bound (undecodable)
	transferCase := func(t *testing.T, prev, amount, cur uint64) []rpc.Entry {
		w0 := r36Wallet(t, r19_seed)
		sender := r36Wallet(t, "")
		wp := w0.account.Keys.Public.G1()
		tx, ring := r36Transfer(t, sender, w0, M-10, prev, amount)
		d := &r36Daemon{bal: map[int64]*crypto.ElGamal{r36Topo - 1: elgamalOf(wp, prev), r36Topo: elgamalOf(wp, cur)},
			blob: r36Block(t, sender.account.Keys.Public.G1(), tx.GetHash()), txhex: hex.EncodeToString(tx.Serialize()), ring: ring}
		_, es, err := history(t, d)
		if err != nil {
			t.Fatalf("history sync error %v", err)
		}
		return es
	}

	t.Run("changed_undecodable", func(t *testing.T) {
		es := transferCase(t, M-1000, M-2000, 1000)
		for _, e := range es {
			if e.TransactionPos >= 0 {
				t.Fatalf("undecodable balance after a payload booked a tx entry: Amount %d Incoming %v Status %d (want none; was a phantom spend)", e.Amount, e.Incoming, e.Status)
			}
		}
	})

	t.Run("changed_skips_block", func(t *testing.T) {
		es := transferCase(t, M-1000, M-2000, 1000)
		if len(es) != 0 {
			t.Fatalf("block with an undecodable payload balance booked %d entr(ies), first Amount %d Coinbase %v (want none)", len(es), es[0].Amount, es[0].Coinbase)
		}
	})

	t.Run("control_decodable", func(t *testing.T) {
		es := transferCase(t, 500, 1000, 1500)
		if len(es) != 1 || !es[0].Incoming || es[0].Amount != 1000 || es[0].Coinbase {
			t.Fatalf("decodable control: want one Incoming entry of 1000, got %+v", es)
		}
	})

	t.Run("balance_undecodable", func(t *testing.T) {
		w := r36Wallet(t, r19_seed)
		wp := w.account.Keys.Public.G1()
		w.account.Balance[zero] = 777
		w.account.Balance_Mature = 777
		var events []uint64
		w.account.EventListeners = map[rpc.EventType][]func(interface{}){
			rpc.NewBalance: {func(x interface{}) { events = append(events, x.(rpc.BalanceChange).Balance) }}}
		d := &r36Daemon{bal: map[int64]*crypto.ElGamal{-1: elgamalOf(wp, 4*M)}} // history topos: RPC errors
		d.install(t)
		err := w.Sync_Wallet_Memory_With_Daemon_internal(zero)
		if w.account.Balance[zero] != 777 || w.account.Balance_Mature != 777 {
			t.Fatalf("undecodable live balance overwrote the balance: Balance %d Mature %d (want 777; was 0)", w.account.Balance[zero], w.account.Balance_Mature)
		}
		if len(events) != 0 {
			t.Fatalf("undecodable live balance fired NewBalance %v (want none)", events)
		}
		if err == nil {
			t.Fatalf("undecodable live balance: the sync reported no error")
		}
	})
}
