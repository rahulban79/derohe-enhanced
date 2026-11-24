package rpcserver

// r34 INF-G1: Transfer answers a txid only for a transaction the daemon accepted (build_and_send, rpc_transfer.go).

import (
	"errors"
	"strings"
	"testing"

	"github.com/deroproject/derohe/transaction"
)

func r34_tx(n byte) *transaction.Transaction {
	return &transaction.Transaction{Transaction_Prefix: transaction.Transaction_Prefix{Version: 1, TransactionType: transaction.REGISTRATION, Height: uint64(n)}}
}

func TestR34BuildAndSendBothSendsFailReturnsError(t *testing.T) {
	built, sent := 0, 0
	build := func() (*transaction.Transaction, error) { built++; return r34_tx(byte(built)), nil }
	send := func(*transaction.Transaction) error { sent++; return errors.New("Err TX rejected") }
	txid, err := build_and_send(build, send, TRANSFER_SEND_TRIES)
	if err == nil || txid != "" {
		t.Fatalf("both sends failed but txid %q err %v (upstream answered the unsent txid with a nil error)", txid, err)
	}
	if !strings.Contains(err.Error(), "TX rejected") || built != 2 || sent != 2 {
		t.Fatalf("err %v built %d sent %d", err, built, sent)
	}
}

func TestR34BuildAndSendSecondTryAcceptedReturnsItsTxid(t *testing.T) {
	var txs []*transaction.Transaction
	build := func() (*transaction.Transaction, error) {
		tx := r34_tx(byte(len(txs) + 1))
		txs = append(txs, tx)
		return tx, nil
	}
	n, accepted := 0, (*transaction.Transaction)(nil)
	send := func(tx *transaction.Transaction) error {
		n++
		if n == 1 {
			return errors.New("timeout")
		}
		accepted = tx
		return nil
	}
	txid, err := build_and_send(build, send, 2)
	if err != nil || len(txs) != 2 || accepted != txs[1] || txid != accepted.GetHash().String() {
		t.Fatalf("txid %q err %v (want the accepted second tx)", txid, err)
	}
}

func TestR34BuildAndSendBuildErrorAtOnce(t *testing.T) {
	sent := 0
	build := func() (*transaction.Transaction, error) { return nil, errors.New("Insufficent funds") }
	send := func(*transaction.Transaction) error { sent++; return nil }
	if txid, err := build_and_send(build, send, 2); err == nil || txid != "" || sent != 0 {
		t.Fatalf("txid %q err %v sent %d", txid, err, sent)
	}
}
