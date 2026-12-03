// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.

package rpc

// r36 (rft B397, CL-SC-STATE items 2 and 3; NON-CONSENSUS, estimate side only): GetGasEstimate refuses a simulated
// SC call (or install) whose external transfer list holds a destination that is not registered, or whose transfers of
// the contract's own asset add up past 2^64.
//
// Why: dvm/simulator.go SanityCheckExternalTransfers treats a not-found destination as fine (`err == nil ||
// xerrors.Is(err, graviton.ErrNotFound)`) and keeps the not-found result only when the LAST destination is the
// unregistered one; ProcessExternal then commits the contract's writes (the debit included) and panics at the first
// unregistered destination, which the chain recovers: the transfers before it are credited, it and every later one
// are lost (TestR23ExternalTransferToUnregisteredBurns pins it). The own asset skips the overflow check ("an SCID
// can generate its token infinitely"), so one call can mint transfers whose sum wraps uint64
// (TestR34RobustGTB7OwnAssetSanityPinned). Both are consensus behaviour and stay as they are (dvm/ unchanged, D-21);
// the estimate is where a wallet asks before it pays, so the estimate names the hazard instead of answering a
// recovered panic or a store error.
//
// How: before the regular simulation, inside the same deadline and reservation (estimate_bounded), the call runs
// once through the exported dvm.Execute_sc_function on its own snapshot with caller-owned Tree_Wrappers, and the
// transfer list it produced (Tree_Wrapper.Transfere, which RunSC hides) is read. Nothing is committed: the snapshot
// is a read-only view of the tip state and the wrappers are dropped. A call that fails in this probe is left to the
// regular simulation, which answers its error exactly as before. Blocks and the mempool are unchanged: on chain the
// same transaction still burns (the class's fork rule is in gametheory/research/r36/sc-state-disclosure.md).

import (
	"crypto/rand"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/deroproject/derohe/config"
	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/dvm"
	"github.com/deroproject/derohe/glue/dvmscreen"
	dmetrics "github.com/deroproject/derohe/metrics"
	"github.com/deroproject/derohe/rpc"
	"github.com/deroproject/graviton"
)

var (
	estimate_unregistered_dest = dmetrics.Set.GetOrCreateCounter(`rpc_estimate_unregistered_dest_total`)
	estimate_own_asset_wrap    = dmetrics.Set.GetOrCreateCounter(`rpc_estimate_own_asset_overflow_total`)
	// estimate_transfer_probe_off turns the probe off (tests that need the upstream answer); 0 = on
	estimate_transfer_probe_off int32
)

// check_external_transfers judges the transfer list of one simulated call against the balance tree: an error for the
// first destination that is not registered (a non-zero amount; the chain skips zero amounts), or for transfers of
// the contract's own asset whose sum wraps uint64. nil otherwise. Pure apart from the tree reads and the counters.
func check_external_transfers(transfers []dvm.TransferExternal, balance_tree *graviton.Tree, scid crypto.Hash) error {
	var own uint64
	nonzero := 0
	for _, t := range transfers {
		if t.Amount != 0 {
			nonzero++
		}
	}
	k := 0
	for _, t := range transfers {
		if t.Amount == 0 {
			continue
		}
		k++
		if _, err := balance_tree.Get([]byte(t.Address)); err != nil {
			estimate_unregistered_dest.Inc()
			why := "a store error"
			if errors.Is(err, graviton.ErrNotFound) {
				why = "not registered"
			}
			return refuse_input("GetGasEstimate", "transfer", fmt.Sprintf("external transfer %d of %d sends %d to a destination that is %s; the chain would debit the contract and burn this transfer and every later one (CL-SC-STATE)", k, nonzero, t.Amount, why))
		}
		if t.Asset == scid {
			if own+t.Amount < own {
				estimate_own_asset_wrap.Inc()
				return refuse_input("GetGasEstimate", "transfer", "the contract's transfers of its own asset add up past 2^64 in one call; the chain skips the overflow check for the own asset (CL-SC-STATE)")
			}
			own += t.Amount
		}
	}
	return nil
}

// probe_external_transfers runs the call (or the install's Initialize) once on its own snapshot and judges the
// transfers it produced (check_external_transfers). nil when the probe cannot run or the call fails: the regular
// simulation answers those cases as before.
func probe_external_transfers(state_version uint64, height uint64, scid crypto.Hash, entrypoint string, signer [33]byte, incoming map[crypto.Hash]uint64, scdata rpc.Arguments, fees uint64, install_code string) (err error) {
	if atomic.LoadInt32(&estimate_transfer_probe_off) == 1 {
		return nil
	}
	defer func() {
		if r := recover(); r != nil {
			err = nil
		}
	}()
	ss, err := chain.Store.Balance_store.LoadSnapshot(state_version)
	if err != nil {
		return nil
	}
	meta, err := ss.GetTree(config.SC_META)
	if err != nil {
		return nil
	}
	balance_tree, err := ss.GetTree(config.BALANCE_TREE)
	if err != nil {
		return nil
	}
	var sc dvm.SmartContract
	if install_code != "" {
		if sc, _, err = dvm.ParseSmartContract(install_code); err != nil {
			return nil
		}
		entrypoint = "Initialize"
		if _, private := sc.Functions["InitializePrivate"]; private {
			entrypoint = "InitializePrivate"
		}
		rand.Read(scid[:]) // as Simulator.SCInstall: a fresh id that does not start with ':' (0x3a)
		if scid[0] == 0x3a {
			scid[0] = 0x01
		}
	} else {
		var found bool
		if _, sc, found = dvm.ReadSC(&dvm.Tree_Wrapper{Tree: meta, Entries: map[string][]byte{}}, dvm.Wrapped_tree(map[crypto.Hash]*graviton.Tree{}, ss, scid), scid); !found {
			return nil
		}
	}
	w_sc_tree := &dvm.Tree_Wrapper{Tree: meta, Entries: map[string][]byte{}}
	w_sc_data_tree := dvm.Wrapped_tree(map[crypto.Hash]*graviton.Tree{}, ss, scid)
	if install_code != "" {
		w_sc_data_tree.Put(dvm.SC_Code_Key(scid), dvm.Variable{Type: dvm.String, ValueString: install_code}.MarshalBinaryPanic())
	}
	in := map[crypto.Hash]uint64{}
	for k, v := range incoming {
		in[k] = v
	}
	var blid crypto.Hash
	if _, _, err = dvm.Execute_sc_function(w_sc_tree, w_sc_data_tree, scid, height, height, uint64(time.Now().Unix()), blid, scid, sc, entrypoint, 1, 0, signer, in, scdata, fees, true); err != nil {
		return nil
	}
	return check_external_transfers(w_sc_data_tree.Transfere, balance_tree, scid)
}

// r36 (rft B10 / B306 / B292, CL-DVM-GAS): the estimate refuses the two r36 dvmscreen classes as it refuses DVM-S1
// and the HEX chain: hashwork (a flat-gas linear builtin on a String the contract grows, on a repeated line) and
// minmaxarg (MIN / MAX with a String second argument, a certain panic). glue/dvmscreen/r36_gas_screen.go.
var estimate_gas_refused = dmetrics.Set.GetOrCreateCounter(`rpc_estimate_gas_class_refused_total`)

func screen_gas(kind string, sc dvm.SmartContract) error {
	work, _, minmax := dvmscreen.GasHazards(sc)
	h, why := work, "the work of this builtin grows with its input while its gas is flat in this DVM (CL-DVM-GAS)"
	if len(h) == 0 {
		h, why = minmax, "the DVM never type-checks the second MIN / MAX argument, so the call panics (CL-DVM-GAS)"
	}
	if len(h) == 0 {
		return nil
	}
	estimate_gas_refused.Inc()
	more := ""
	if len(h) > 1 {
		more = fmt.Sprintf(" (and %d more)", len(h)-1)
	}
	return refuse_input("GetGasEstimate", kind, fmt.Sprintf("contract not simulated: %s%s; %s", h[0], more, why))
}
