package walletapi

// r35 B359 (WA-02): the daemon-connection flag and the raw call of XSWD's proxy. r35 B360 (WA-04): a send whose
// outcome is unknown is reported as such, with the txid.
//
// SendTransaction returned the raw transport error of DERO.SendRawTransaction. A call that timed out
// (DAEMON_CALL_TIMEOUT) or lost its connection after the daemon had already taken the tx into its pool looked exactly
// like a rejection, so the wallet RPC rebuilt and resent (a second transaction, with fresh ring and nonce) or answered
// an error while the first tx was live. A send error is now either definite (nothing reached the pool: no client, or
// the daemon answered "rejected" / a non-OK status) or ambiguous (*SendAmbiguousError, carrying the txid), and
// DaemonHasTransaction lets the caller resolve an ambiguous one. Wallet side only: what is built and sent is unchanged.

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"

	"github.com/creachadair/jrpc2"
	"github.com/creachadair/jrpc2/code"
	"github.com/deroproject/derohe/rpc"
)

// SendAmbiguousError: the daemon may have accepted the transaction TXID (the call failed after it was sent).
type SendAmbiguousError struct {
	TXID string
	Err  error
}

func (e *SendAmbiguousError) Error() string {
	return fmt.Sprintf("send of tx %s is ambiguous (the daemon may have accepted it; do not rebuild, check the txid): %v", e.TXID, e.Err)
}

func (e *SendAmbiguousError) Unwrap() error { return e.Err }

// send_definite reports whether a DERO.SendRawTransaction call error means the tx did not reach the daemon's pool:
// no client was installed, or the daemon's handler answered with an error (jrpc2 encodes a handler's plain error as
// code.SystemError; the daemon's refusals are "Transaction ... rejected by daemon"). Timeouts, cancellations, a lost
// connection and anything else are ambiguous.
func send_definite(err error) bool {
	if errors.Is(err, errDaemonOffline) {
		return true
	}
	var je *jrpc2.Error
	if errors.As(err, &je) && je != nil {
		return je.Code == code.SystemError
	}
	return false
}

// classify_send_error wraps an ambiguous send error with the txid; a definite one is returned as it was.
func classify_send_error(txid string, err error) error {
	if err == nil || send_definite(err) {
		return err
	}
	return &SendAmbiguousError{TXID: txid, Err: err}
}

// DaemonHasTransaction asks the daemon whether it knows txid (in its pool or in a block). It answers false only on a
// definite "not found" answer; a failed call is an error.
func (w *Wallet_Memory) DaemonHasTransaction(txid string) (bool, error) {
	var r rpc.GetTransaction_Result
	if err := rpc_client.Call("DERO.GetTransaction", rpc.GetTransaction_Params{Tx_Hashes: []string{txid}}, &r); err != nil {
		return false, err
	}
	return len(r.Txs_as_hex) > 0 && r.Txs_as_hex[0] != "", nil
}

// connected is whether the wallet holds a working daemon connection (1) or not (0). r35 B359 (WA-02): it was the plain
// exported bool Connected, written by the connectivity loop and read by every caller (XSWD's DERO.* proxy among them)
// without synchronisation, a data race under go test -race. Read it with IsConnected.
var connected uint32

// IsConnected reports whether the wallet holds a working daemon connection (was the variable Connected).
func IsConnected() bool { return atomic.LoadUint32(&connected) == 1 }

func setConnected(v bool) {
	var n uint32
	if v {
		n = 1
	}
	atomic.StoreUint32(&connected, n)
}

// CallRaw issues one daemon call and returns the raw response (r35 B359 WA-02, for XSWD's DERO.* proxy). It reads the
// client under rpc_client_mu (errDaemonOffline while a reconnect has cleared it, where the proxy used to dereference a
// nil client) and bounds the call by DAEMON_CALL_TIMEOUT (the proxy used context.Background()).
func CallRaw(method string, params interface{}) (*jrpc2.Response, error) {
	atomic.AddUint64(&rpc_call_count, 1)
	r := rpc_client.rpc()
	if r == nil {
		return nil, errDaemonOffline
	}
	ctx, cancel := context.WithTimeout(context.Background(), daemon_call_timeout)
	defer cancel()
	return r.Call(ctx, method, params)
}
