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
	"fmt"

	"github.com/deroproject/derohe/config"
	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
)

// SCINVOKE_MAX_SCDATA (r31, dero-rft §7 B287 finding DF-dvm-builtins-5503b8f444, wallet RPC only): the SC arguments of
// one scinvoke may not encode to more than a whole transaction may (config.STARGATE_HE_MAX_TX_SIZE; the chain refuses a
// larger tx, blockchain.go "TX rejected Size"). Before r31 such a request was refused only after the ring members were
// fetched and the proofs built. Arguments that do not encode are left to the transfer path, as before.
const SCINVOKE_MAX_SCDATA = config.STARGATE_HE_MAX_TX_SIZE

func scinvoke_scdata_budget(args rpc.Arguments) error {
	if b, err := args.MarshalBinary(); err == nil && uint64(len(b)) > SCINVOKE_MAX_SCDATA {
		return fmt.Errorf("sc_rpc encodes to %d bytes, more than a transaction may carry (%d)", len(b), SCINVOKE_MAX_SCDATA)
	}
	return nil
}

// SC_Invoke_Fees_Params is scinvoke's request: the rpc package's params plus the optional "fees" (atomic units; 0 keeps
// the automatic fee). Kept in this package so the rpc package (consensus-guarded) is unchanged.
type SC_Invoke_Fees_Params struct {
	rpc.SC_Invoke_Params
	Fees uint64 `json:"fees"`
	R34_Options
}

func ScInvoke(ctx context.Context, p SC_Invoke_Fees_Params) (result rpc.Transfer_Result, err error) {
	defer func() { // safety so if anything wrong happens, we return error
		if r := recover(); r != nil {
			err = handler_panic("ScInvoke", r) // r34 INF-G7: no goroutine stack in the answer
		}
	}()

	if err = scinvoke_scdata_budget(p.SC_RPC); err != nil { // r31: SCINVOKE_MAX_SCDATA, before any ring or proof work
		return result, err
	}

	w := FromContext(ctx)
	if !wallet_online(w) { // if wallet is in online mode, use the fees, provided by the daemon, else we need to use what is provided by the user
		return result, fmt.Errorf("Wallet is in offline mode")
	}

	// translate rpc to arguments

	//fmt.Printf("incoming transfer params %+v\n", p)

	if p.SC_ID == "" {
		return result, fmt.Errorf("SCID cannot be empty")
	}

	// r35 B360 (WA-06): the ring members (a daemon call) are fetched only after the idempotency lookup, so a keyed retry
	// of a scinvoke that was sent answers its txid even while the daemon cannot give ring members
	tp := func() (rpc.Transfer_Params, error) { return scinvoke_transfer_params(p, scinvoke_ring(w)) }

	return transfer_lazy(ctx, tp, p.options("scinvoke", struct {
		P    rpc.SC_Invoke_Params
		Fees uint64
	}{p.SC_Invoke_Params, p.Fees})) // r34: the request as given is the idempotency digest (the ring pick is random)

}

// scinvoke_ring is the ring-member source of scinvoke (a variable so a test can stand in for the daemon).
var scinvoke_ring = func(w *WalletContext) func(crypto.Hash) []string { return w.wallet.Random_ring_members }

// scinvoke_transfer_params translates scinvoke arguments into the transfer that carries the SC call (refactor of the
// inline code of ScInvoke; ring supplies random ring members for the DERO deposit)
func scinvoke_transfer_params(p SC_Invoke_Fees_Params, ring func(crypto.Hash) []string) (tp rpc.Transfer_Params, err error) {
	// if destination is "", we will choose a random address automatically

	// we must burn this much native currency
	if p.SC_DERO_Deposit >= 1 {

		var mainscid crypto.Hash
		random := ring(mainscid)

		if len(random) < 3 {
			return tp, fmt.Errorf("SCID could not obtain ring members")
		}
		tp.Transfers = append(tp.Transfers, rpc.Transfer{Destination: random[0], Amount: 0, Burn: p.SC_DERO_Deposit})
	}
	if p.SC_TOKEN_Deposit >= 1 {
		scid := crypto.HashHexToHash(p.SC_ID)
		tp.Transfers = append(tp.Transfers, rpc.Transfer{SCID: scid, Amount: 0, Burn: p.SC_TOKEN_Deposit})
	}
	tp.SC_RPC = p.SC_RPC
	tp.SC_ID = p.SC_ID
	tp.Ringsize = p.Ringsize
	tp.Fees = p.Fees // optional; 0 keeps the automatic fee (first seen upstream, commit 9d7a4c70)

	return tp, nil
}
