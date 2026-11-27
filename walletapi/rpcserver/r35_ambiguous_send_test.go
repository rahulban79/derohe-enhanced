package rpcserver

// r35 B360 (WA-04, WA-06): an ambiguous send (the daemon accepted the tx, the call failed) is answered as ambiguous
// with the txid, a keyed retry never builds a second transaction, and scinvoke's idempotency lookup runs before its
// ring-member fetch. The real transfer path runs against an accept-and-drop fake daemon (transfer_build /
// transfer_send / tx_known stand-ins).

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/creachadair/jrpc2"
	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
	"github.com/deroproject/derohe/transaction"
	"github.com/deroproject/derohe/walletapi"
	"github.com/go-logr/logr"
)

// r35_fake_daemon accepts every tx into its pool and then drops the reply (the call fails after the send).
type r35_fake_daemon struct {
	pool      map[string]bool
	builds    int
	reachable bool // whether the GetTransaction probe answers
}

func r35_setup(t *testing.T) (*r35_fake_daemon, context.Context) {
	t.Helper()
	w, err := walletapi.Create_Encrypted_Wallet_Random(filepath.Join(t.TempDir(), "r35.db"), "x")
	if err != nil {
		t.Fatal(err)
	}
	d := &r35_fake_daemon{pool: map[string]bool{}}
	so, sb, ss, sk, si := wallet_online, transfer_build, transfer_send, tx_known, idempotent
	t.Cleanup(func() { wallet_online, transfer_build, transfer_send, tx_known, idempotent = so, sb, ss, sk, si })
	idempotent = &idem_store{m: map[string]idem_entry{}, now: time.Now}
	wallet_online = func(*WalletContext) bool { return true }
	transfer_build = func(*WalletContext, rpc.Transfer_Params) (*transaction.Transaction, error) {
		d.builds++
		return r34_tx(byte(d.builds)), nil // a new tx (new hash) per build, as a real rebuild
	}
	transfer_send = func(_ *WalletContext, tx *transaction.Transaction) error {
		d.pool[tx.GetHash().String()] = true                                                                                     // accepted ...
		return &walletapi.SendAmbiguousError{TXID: tx.GetHash().String(), Err: errors.New("[-32001] context deadline exceeded")} // ... reply dropped
	}
	tx_known = func(_ *WalletContext, txid string) (bool, error) {
		if !d.reachable {
			return false, errors.New("daemon unreachable")
		}
		return d.pool[txid], nil
	}
	return d, context.WithValue(context.Background(), "wallet_context", NewWalletContext(logr.Discard(), w))
}

func r35_ambiguous_txid(t *testing.T, err error) string {
	t.Helper()
	var je *jrpc2.Error
	if !errors.As(err, &je) || je.Code != SEND_AMBIGUOUS {
		t.Fatalf("want a SEND_AMBIGUOUS answer, got %v", err)
	}
	var d ambiguous_data
	if json.Unmarshal(je.Data, &d) != nil || d.TXID == "" || d.Status != "submitted_unconfirmed" {
		t.Fatalf("ambiguous answer data %s", je.Data)
	}
	return d.TXID
}

func TestR35AmbiguousSendKeyedRetryOneTx(t *testing.T) {
	d, ctx := r35_setup(t)
	key := R34_Options{IdempotencyKey: "r35-amb-1"}
	_, err := Transfer(ctx, Transfer_R34_Params{Transfer_Params: rpc.Transfer_Params{Ringsize: 2}, R34_Options: key})
	txid := r35_ambiguous_txid(t, err)
	if d.builds != 1 || len(d.pool) != 1 || !d.pool[txid] {
		t.Fatalf("first call: builds %d pool %d (want 1 tx, no rebuild after an ambiguous send)", d.builds, len(d.pool))
	}
	// retry while the daemon still cannot be asked: the same txid, still ambiguous, nothing built
	_, err = Transfer(ctx, Transfer_R34_Params{Transfer_Params: rpc.Transfer_Params{Ringsize: 2}, R34_Options: key})
	if again := r35_ambiguous_txid(t, err); again != txid || d.builds != 1 {
		t.Fatalf("retry 1: txid %s vs %s, builds %d", again, txid, d.builds)
	}
	// retry once the daemon answers: the first txid as a success, still one tx
	d.reachable = true
	res, err := Transfer(ctx, Transfer_R34_Params{Transfer_Params: rpc.Transfer_Params{Ringsize: 2}, R34_Options: key})
	if err != nil || res.TXID != txid || d.builds != 1 || len(d.pool) != 1 {
		t.Fatalf("retry 2: txid %q err %v builds %d pool %d (want %s, 1, 1)", res.TXID, err, d.builds, len(d.pool), txid)
	}
}

func TestR35AmbiguousSendResolvedAtOnce(t *testing.T) {
	d, ctx := r35_setup(t)
	d.reachable = true // the probe right after the failed call finds the tx
	res, err := Transfer(ctx, Transfer_R34_Params{Transfer_Params: rpc.Transfer_Params{Ringsize: 2}})
	if err != nil || !d.pool[res.TXID] || d.builds != 1 {
		t.Fatalf("txid %q err %v builds %d", res.TXID, err, d.builds)
	}
}

func TestR35AmbiguousSendUnkeyedNoRebuild(t *testing.T) {
	d, ctx := r35_setup(t)
	_, err := Transfer(ctx, Transfer_R34_Params{Transfer_Params: rpc.Transfer_Params{Ringsize: 2}})
	if txid := r35_ambiguous_txid(t, err); !d.pool[txid] || d.builds != 1 || !strings.Contains(err.Error(), txid) {
		t.Fatalf("unkeyed ambiguous: builds %d (want 1), message %v", d.builds, err)
	}
}

func TestR35BuildAndSendStopsOnAmbiguous(t *testing.T) {
	built := 0
	build := func() (*transaction.Transaction, error) { built++; return r34_tx(byte(built)), nil }
	send := func(tx *transaction.Transaction) error {
		return &walletapi.SendAmbiguousError{TXID: tx.GetHash().String(), Err: errors.New("timeout")}
	}
	txid, err := build_and_send(build, send, TRANSFER_SEND_TRIES)
	var amb *walletapi.SendAmbiguousError
	if !errors.As(err, &amb) || built != 1 || txid != amb.TXID {
		t.Fatalf("built %d txid %q err %v (an ambiguous send must not be rebuilt)", built, txid, err)
	}
}

// WA-06: a keyed scinvoke retry answers its recorded txid without asking for ring members.
func TestR35ScInvokeLookupBeforeRing(t *testing.T) {
	_, ctx := r35_setup(t)
	saved := scinvoke_ring
	t.Cleanup(func() { scinvoke_ring = saved })
	calls := 0
	scinvoke_ring = func(*WalletContext) func(crypto.Hash) []string {
		return func(crypto.Hash) []string { calls++; return nil } // the daemon cannot give ring members now
	}
	var p SC_Invoke_Fees_Params
	p.SC_ID = strings.Repeat("ab", 32)
	p.SC_DERO_Deposit = 5
	p.Ringsize = 2
	p.IdempotencyKey = "r35-sc-1"
	opt := p.options("scinvoke", struct {
		P    rpc.SC_Invoke_Params
		Fees uint64
	}{p.SC_Invoke_Params, p.Fees})
	idempotent.record(opt, "first-txid")
	res, err := ScInvoke(ctx, p)
	if err != nil || res.TXID != "first-txid" || calls != 0 {
		t.Fatalf("keyed retry: txid %q err %v ring calls %d (want the recorded txid, 0 ring calls)", res.TXID, err, calls)
	}
	// without a record the ring is asked (and its failure answered), as before
	p.IdempotencyKey = "r35-sc-2"
	if _, err := ScInvoke(ctx, p); err == nil || !strings.Contains(err.Error(), "ring members") || calls != 1 {
		t.Fatalf("unrecorded: err %v ring calls %d", err, calls)
	}
}

// r35 B361: the receiver-side payment-proof check is reachable as a wallet RPC method (both spellings), and a bad
// proof is refused before any daemon call.
func TestR35VerifyPaymentProofRegistered(t *testing.T) {
	for _, m := range []string{"VerifyPaymentProof", "verify_payment_proof"} {
		if WalletHandler[m] == nil {
			t.Fatalf("wallet RPC has no %s method", m)
		}
	}
	if err := verify_bounds(VerifyPaymentProof_Params{Proof: strings.Repeat("a", walletapi.MAX_PAYMENT_PROOF_LEN+1)}); err == nil {
		t.Fatal("an oversize proof passed the bounds")
	}
	if err := verify_bounds(VerifyPaymentProof_Params{Proof: "deroproof1x", Ring: [][]string{make([]string, 129)}}); err == nil {
		t.Fatal("an oversize ring passed the bounds")
	}
}
