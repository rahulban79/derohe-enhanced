package walletapi

// r34 rpc-wallet workstream (dero-game-theory-rft R34): wallet-side guards. Client side only; what the chain
// verifies is unchanged (rule D-21).

import (
	"fmt"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
)

// amounts_required (r34 INF-G8) sums Amount+Burn per SCID with an overflow check. Before r34 the sum was an unchecked
// uint64 add, so a request whose amounts wrap compared a small total against the balance. Such a request is refused
// here, before any ring member is fetched or any proof is built.
func amounts_required(transfers []rpc.Transfer) (map[crypto.Hash]uint64, error) {
	total := map[crypto.Hash]uint64{}
	for i := range transfers {
		sum := transfers[i].Amount + transfers[i].Burn
		if sum < transfers[i].Amount {
			return nil, fmt.Errorf("transfer %d: amount + burn overflows", i)
		}
		next := total[transfers[i].SCID] + sum
		if next < sum {
			return nil, fmt.Errorf("transfers to scid %s: total amount + burn overflows", transfers[i].SCID)
		}
		total[transfers[i].SCID] = next
	}
	return total, nil
}

// burns_distinct (r34c GT-B55, proposal I12, wallet side): a burning transfer must be the LAST transfer of its SCID
// in the list. The chain credits an SC with the BurnValue of the last payload of each SCID in a tx
// (blockchain/transaction_execute.go:307, incoming_value[payload.SCID] = payload.BurnValue, one payload per transfer
// in list order, walletapi/transaction_build.go), while every burn leaves the sender's balance. So a burn that is
// followed by ANY later transfer of the same SCID is lost to the contract: a second burn overwrites it, and a plain
// payment (BurnValue 0) overwrites it with 0 (also on revert: dvm.ErrorRevert refunds incoming_value). A plain payment
// BEFORE the burn is fine. The daemon's estimate refuses the same lists (DVM-I12, cmd/derod/rpc/r34_gas_revert.go
// check_burns_distinct); the wallet refuses them before any ring or proof work. The chain rule is unchanged.
func burns_distinct(transfers []rpc.Transfer) error {
	burn_at := map[crypto.Hash]int{} // SCID -> index of a burn not yet followed by another transfer of that SCID
	for i := range transfers {
		if j, pending := burn_at[transfers[i].SCID]; pending {
			return fmt.Errorf("transfer %d burns to scid %s and transfer %d moves the same scid after it; the chain credits only the last burn per scid (a later payment credits 0)", j, transfers[i].SCID, i)
		}
		if transfers[i].Burn != 0 {
			burn_at[transfers[i].SCID] = i
		}
	}
	return nil
}

// GasEstimate (r34 DVM-I11) asks the connected daemon to run an SC call or install in its simulator
// (DERO.GetGasEstimate). Read-only on the daemon; nothing is built, signed or sent.
func (w *Wallet_Memory) GasEstimate(p rpc.GasEstimate_Params) (r rpc.GasEstimate_Result, err error) {
	if !w.GetMode() {
		return r, fmt.Errorf("wallet is in offline mode")
	}
	if !IsDaemonOnline() {
		return r, fmt.Errorf("offline or not connected")
	}
	err = rpc_client.Call("DERO.GetGasEstimate", p, &r)
	return
}
