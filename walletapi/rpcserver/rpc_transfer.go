// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.
// GPG: 0F39 E425 8C65 3947 702A  8234 08B2 0360 A03A 9DE8
//
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
// THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
// THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

package rpcserver

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
	"github.com/deroproject/derohe/transaction"
	"github.com/deroproject/derohe/walletapi"

	"github.com/creachadair/jrpc2"
	"github.com/creachadair/jrpc2/code"
)

var lock sync.Mutex

// Transfer is the wallet's "transfer" method: the rpc package's params plus the r34 options (r34_preflight.go).
func Transfer(ctx context.Context, p Transfer_R34_Params) (result rpc.Transfer_Result, err error) {
	return transfer(ctx, p.Transfer_Params, p.options("transfer", p.Transfer_Params))
}

func transfer(ctx context.Context, p rpc.Transfer_Params, opt transfer_options) (result rpc.Transfer_Result, err error) {
	return transfer_lazy(ctx, func() (rpc.Transfer_Params, error) { return p, nil }, opt)
}

// transfer_lazy is transfer with the params made by params() only after the idempotency lookup (r35 B360 WA-06:
// scinvoke fetched its random ring members, a network call that can fail, before the lookup, so a keyed retry of a
// scinvoke that had succeeded got "SCID could not obtain ring members" during a daemon flap instead of its txid).
func transfer_lazy(ctx context.Context, params func() (rpc.Transfer_Params, error), opt transfer_options) (result rpc.Transfer_Result, err error) {

	lock.Lock()
	defer lock.Unlock()

	defer func() { // safety so if anything wrong happens, we return error
		if r := recover(); r != nil {
			err = handler_panic("Transfer", r) // r34 INF-G7: no goroutine stack in the answer
		}
	}()

	if opt.err != nil {
		return result, opt.err
	}
	w := FromContext(ctx)

	if txid, ok, pending, ierr := idempotent.lookup_state(opt); ierr != nil || ok { // r34 INF-G5: a retried request answers its first txid
		if ierr == nil && pending { // r35 B360: an ambiguous first send is resolved, never rebuilt
			if rerr := resolve_pending(w, opt, txid); rerr != nil {
				return result, rerr
			}
		}
		result.TXID = txid
		return result, ierr
	}

	p, err := params()
	if err != nil {
		return result, err
	}

	for _, t := range p.Transfers {
		_, err = t.Payload_RPC.CheckPack(transaction.PAYLOAD0_LIMIT)
		if err != nil {
			return
		}
	}

	if !wallet_online(w) { // if wallet is in online mode, use the fees, provided by the daemon, else we need to use what is provided by the user
		return result, fmt.Errorf("Wallet is in offline mode")
	}

	// translate rpc to arguments

	//fmt.Printf("incoming transfer params %+v\n", p)

	if len(p.SC_Code) >= 1 { // decode SC from base64 if possible, since json has limitations
		if sc, err := base64.StdEncoding.DecodeString(p.SC_Code); err == nil {
			p.SC_Code = string(sc)
		}
	}

	if p.SC_Code != "" && p.SC_ID == "" {
		p.SC_RPC = append(p.SC_RPC, rpc.Argument{Name: rpc.SCACTION, DataType: rpc.DataUint64, Value: uint64(rpc.SC_INSTALL)})
		p.SC_RPC = append(p.SC_RPC, rpc.Argument{Name: rpc.SCCODE, DataType: rpc.DataString, Value: p.SC_Code})
	}

	if p.SC_ID != "" {
		p.SC_RPC = append(p.SC_RPC, rpc.Argument{Name: rpc.SCACTION, DataType: rpc.DataUint64, Value: uint64(rpc.SC_CALL)})
		p.SC_RPC = append(p.SC_RPC, rpc.Argument{Name: rpc.SCID, DataType: rpc.DataHash, Value: crypto.HashHexToHash(p.SC_ID)})
		if p.SC_Code != "" {
			p.SC_RPC = append(p.SC_RPC, rpc.Argument{Name: rpc.SCCODE, DataType: rpc.DataString, Value: p.SC_Code})
		}
	}

	// r34 DVM-I11: an SC install or call is first run in the daemon's simulator; a sure revert (which on chain keeps the
	// fee) is refused before any ring or proof work, and a built tx whose fee is below the call's storage gas is not sent
	var gas *preflight_result
	if opt.preflight {
		if gas, err = preflight(w, p); err != nil {
			w.logger.V(1).Error(err, "transfer refused by preflight")
			return result, err
		}
	}

	build := func() (*transaction.Transaction, error) {
		tx, berr := transfer_build(w, p)
		if berr == nil && gas != nil {
			berr = gas.check_fee(tx.Fees())
		}
		return tx, berr
	}
	var txid string
	if txid, err = build_and_send(build, func(tx *transaction.Transaction) error { return transfer_send(w, tx) }, TRANSFER_SEND_TRIES); err != nil {
		var amb *walletapi.SendAmbiguousError
		if errors.As(err, &amb) { // r35 B360: the daemon may hold the tx: answer its txid as ambiguous, keep it pending
			if known, kerr := tx_known(w, amb.TXID); kerr == nil && known {
				idempotent.record(opt, amb.TXID)
				result.TXID = amb.TXID
				return result, nil
			}
			idempotent.record_pending(opt, amb.TXID)
			w.logger.V(1).Error(err, "transfer send ambiguous", "txid", amb.TXID)
			return result, ambiguous_answer(amb.TXID, amb.Err)
		}
		w.logger.V(1).Error(err, "transfer not sent")
		return result, err
	}
	idempotent.record(opt, txid)
	result.TXID = txid
	return result, nil
}

// TRANSFER_SEND_TRIES is how many times Transfer builds and sends a transaction (upstream: 2).
const TRANSFER_SEND_TRIES = 2

// build_and_send (r34 INF-G1, dero-game-theory-rft R34 infra-go). Upstream's loop built and sent up to twice and then
// answered the txid of the LAST built transaction with a nil error even when both sends failed, so a caller (wallet
// RPC "transfer" and "scinvoke", the game playbooks) recorded a txid no daemon had accepted. Now a txid is returned
// only for a transaction whose SendTransaction answered nil; otherwise the last send error is returned (naming the
// attempts), and a build error is returned at once, as before. Wallet-side only: what is built and sent is unchanged.
func build_and_send(build func() (*transaction.Transaction, error), send func(*transaction.Transaction) error, tries int) (txid string, err error) {
	if tries < 1 {
		tries = 1
	}
	for i := 0; i < tries; i++ {
		var tx *transaction.Transaction
		if tx, err = build(); err != nil {
			return "", err
		}
		if err = send(tx); err == nil {
			return tx.GetHash().String(), nil
		}
		var amb *walletapi.SendAmbiguousError
		if errors.As(err, &amb) { // r35 B360: the daemon may hold this tx; a rebuild would be a second payment
			return amb.TXID, err
		}
	}
	return "", fmt.Errorf("transaction not accepted by the daemon after %d attempts: %w", tries, err)
}

// SEND_AMBIGUOUS is the error code of a transfer/scinvoke whose send is ambiguous (r35 B360): the daemon may have
// accepted the transaction. The error's data carries {"txid", "status": "submitted_unconfirmed"}. Check the txid
// (DERO.GetTransaction) before sending again; a retry with the same idempotency_key answers this txid and never
// builds a second transaction.
const SEND_AMBIGUOUS code.Code = -32090

// wallet_online, transfer_build and transfer_send are the wallet calls of transfer (variables so a test can stand in for
// the wallet and the daemon: r35 B360's accept-and-drop test runs the real transfer path on them).
var wallet_online = func(w *WalletContext) bool { return w.wallet.GetMode() }
var transfer_build = func(w *WalletContext, p rpc.Transfer_Params) (*transaction.Transaction, error) {
	return w.wallet.TransferPayload0(p.Transfers, p.Ringsize, false, p.SC_RPC, p.Fees, false)
}
var transfer_send = func(w *WalletContext, tx *transaction.Transaction) error { return w.wallet.SendTransaction(tx) }

// tx_known asks the daemon whether it holds txid (a variable so a test can stand in for the daemon).
var tx_known = func(w *WalletContext, txid string) (bool, error) { return w.wallet.DaemonHasTransaction(txid) }

type ambiguous_data struct {
	TXID   string `json:"txid"`
	Status string `json:"status"`
}

func ambiguous_answer(txid string, cause error) error {
	data, _ := json.Marshal(ambiguous_data{TXID: txid, Status: "submitted_unconfirmed"})
	return &jrpc2.Error{Code: SEND_AMBIGUOUS, Message: fmt.Sprintf("send ambiguous: the daemon may have accepted tx %s (%v); check it before sending again, a retry with the same idempotency_key answers this txid", txid, cause), Data: data}
}

// resolve_pending answers a keyed retry of an ambiguous send: the txid once the daemon knows it, otherwise the
// ambiguous answer again. Nothing is built.
func resolve_pending(w *WalletContext, opt transfer_options, txid string) error {
	known, err := tx_known(w, txid)
	if err == nil && known {
		idempotent.record(opt, txid)
		return nil
	}
	if err == nil {
		err = fmt.Errorf("the daemon does not hold it now")
	}
	return ambiguous_answer(txid, err)
}
