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

package rpc

import "context"
import "fmt"
import "strings"

//import "encoding/binary"
import "encoding/base64"

import "github.com/deroproject/derohe/cryptography/crypto"

import "github.com/deroproject/derohe/config"
import "github.com/deroproject/derohe/rpc"

import "github.com/deroproject/derohe/dvm"

//import "github.com/deroproject/derohe/transaction"
//import "github.com/deroproject/derohe/blockchain"

import "github.com/deroproject/graviton"

func GetGasEstimate(ctx context.Context, p rpc.GasEstimate_Params) (result rpc.GasEstimate_Result, err error) {
	defer func() { // safety so if anything wrong happens, we return error
		if r := recover(); r != nil {
			err = rpc_internal_error(r)
		}
	}()

	// r35 (GT-B149): an install tx cannot carry more code than STARGATE_HE_MAX_TX_SIZE, so neither can its estimate;
	// bounded before the code is decoded, lowered or parsed (up to the RPC body limit was parsed outside the deadline)
	if len(p.SC_Code) > base64.StdEncoding.EncodedLen(config.STARGATE_HE_MAX_TX_SIZE) {
		return result, refuse_input("GetGasEstimate", "sc_code", fmt.Sprintf("%d bytes, at most %d (STARGATE_HE_MAX_TX_SIZE, base64)", len(p.SC_Code), base64.StdEncoding.EncodedLen(config.STARGATE_HE_MAX_TX_SIZE)))
	}
	// r35 (GT-B149): sc_code with scid took the install path without SC_ACTION; a caller means one or the other
	if len(p.SC_Code) >= 1 && p.SC_ID != "" {
		return result, refuse_input("GetGasEstimate", "sc_code", "sc_code and scid are exclusive: sc_code estimates an install, scid a call")
	}
	if len(p.SC_Code) >= 1 && !strings.Contains(strings.ToLower(p.SC_Code), "initialize") { // decode SC from base64 if possible, since json hash limitations
		if sc, err := base64.StdEncoding.DecodeString(p.SC_Code); err == nil {
			p.SC_Code = string(sc)
		}
	}
	if len(p.SC_Code) > config.STARGATE_HE_MAX_TX_SIZE { // r35 (GT-B149): the decoded or plain code
		return result, refuse_input("GetGasEstimate", "sc_code", fmt.Sprintf("%d bytes, at most %d (STARGATE_HE_MAX_TX_SIZE)", len(p.SC_Code), config.STARGATE_HE_MAX_TX_SIZE))
	}

	var signer *rpc.Address

	if len(p.Signer) > 0 {
		if signer, err = rpc.NewAddress(p.Signer); err != nil {
			return
		}
	}

	// r34 DVM-I5..I7 (non-consensus: the simulator answer only; no chain state is written, the tx path is untouched):
	//  - a ringsize above 2 makes the chain run the call with an all-zero signer (blockchain/transaction_execute.go
	//    Extract_signer: a signer exists only for a ring of 2), so the estimate does too;
	//  - fees > 0 is the storage-gas limit the chain applies (transaction_execute.go passes tx.Fees()), so an
	//    estimate with the fee the caller will pay meets the same "Insufficient Storage Gas" revert;
	//  - scid set and no SC_ACTION in sc_rpc: the arguments the wallet's transfer adds (walletapi/rpcserver
	//    rpc_transfer.go) are added here too, so the SCDATA bytes charged as storage gas are the ones the tx carries.
	if p.Ringsize > 2 {
		signer = nil
	}
	if p.SC_ID != "" && len(p.SC_Code) == 0 && !p.SC_RPC.Has(rpc.SCACTION, rpc.DataUint64) {
		if err = check_scid_hex("GetGasEstimate", p.SC_ID); err != nil {
			return
		}
		p.SC_RPC = append(p.SC_RPC, rpc.Argument{Name: rpc.SCACTION, DataType: rpc.DataUint64, Value: uint64(rpc.SC_CALL)})
		p.SC_RPC = append(p.SC_RPC, rpc.Argument{Name: rpc.SCID, DataType: rpc.DataHash, Value: crypto.HashHexToHash(p.SC_ID)})
	}

	// r34 DVM-I8: an install tx carries SC_ACTION and SC_CODE in its SCDATA (rpc_transfer.go:67-70) and the chain
	// charges those bytes as storage gas (dvm/sc.go ConsumeStorageGas(len(SCDATA))); the estimate charged only the
	// caller's sc_rpc (measured: 42 storage gas for a 186-byte contract)
	if len(p.SC_Code) >= 1 && p.SC_ID == "" && !p.SC_RPC.Has(rpc.SCACTION, rpc.DataUint64) {
		p.SC_RPC = append(p.SC_RPC, rpc.Argument{Name: rpc.SCACTION, DataType: rpc.DataUint64, Value: uint64(rpc.SC_INSTALL)})
		p.SC_RPC = append(p.SC_RPC, rpc.Argument{Name: rpc.SCCODE, DataType: rpc.DataString, Value: p.SC_Code})
	}

	if err = check_burns_distinct("GetGasEstimate", p.Transfers); err != nil { // r34 DVM-I12 (estimate side only)
		return
	}
	incoming_values := map[crypto.Hash]uint64{}
	for _, t := range p.Transfers {
		if t.Burn > 0 {
			incoming_values[t.SCID] += t.Burn
		}
	}

	// r34 GT-B46 (DVM-S1): a contract with a jump to an empty line is refused before it is simulated, and the
	// simulation runs under a wall-clock deadline (r34_estimate_guard.go). r35 (GT-B149): the screen (DVM-S1 and the
	// HEX chain) runs inside the deadline and inside the reserved simulation slot.
	o := estimate_bounded(ctx, func() gas_estimate_out {
		if len(p.SC_Code) >= 1 {
			if err := screen_install(p.SC_Code); err != nil {
				return gas_estimate_out{err: err}
			}
		}
		return gas_estimate_simulate(p, signer, incoming_values)
	})
	if o.err != nil {
		return o.result, o.err
	}
	result = o.result

	//fmt.Printf("p %+v\n", p)

	result.Status = "OK"
	err = nil

	//logger.Debugf("result %+v\n", result);
	return
}

// gas_estimate_out is one simulation's answer (r34 GT-B46: the simulation runs on its own goroutine).
type gas_estimate_out struct {
	result rpc.GasEstimate_Result
	err    error
}

// gas_estimate_simulate is GetGasEstimate's simulation (moved out of GetGasEstimate unchanged apart from the r34
// GT-B46 marks, so that estimate_bounded can run it under a deadline).
func gas_estimate_simulate(p rpc.GasEstimate_Params, signer *rpc.Address, incoming_values map[crypto.Hash]uint64) (o gas_estimate_out) {
	var result rpc.GasEstimate_Result
	var err error
	topoHeight := chain.Load_TOPO_HEIGHT()
	toporecord, err := chain.Store.Topo_store.Read(topoHeight)
	if err != nil { // r34 DVM-I1: this answered status OK with gascompute 0, gasstorage 0
		return gas_estimate_out{result, fmt.Errorf("state not available at topoheight %d: %w", topoHeight, err)}
	}
	{
		var ss *graviton.Snapshot
		if ss, err = chain.Store.Balance_store.LoadSnapshot(toporecord.State_Version); err != nil {
			return gas_estimate_out{result, fmt.Errorf("state snapshot not available at topoheight %d: %w", topoHeight, err)} // r34 DVM-I1
		}
		{
			// r34 DVM-I3: the simulator's one height is what BLOCK_HEIGHT() answers (BLOCK_TOPOHEIGHT is not a builtin,
			// dvm/dvm_functions.go:294-300). The chain runs the call in the block that includes it, at the earliest the
			// next one (blockchain/transaction_execute.go passes bl_height); before r34 the estimate used the tip's
			// topoheight, so a height-gated entrypoint at a window edge answered for a block that can no longer hold it.
			height := uint64(chain.Get_Height() + 1)
			s := dvm.SimulatorInitialize(ss, height)
			// r34 DVM-I13 / INF-G7: a failed call answers its gas used, the entrypoint and (for a non-zero RETURN) the
			// line, with any recovered stack cut (r34_gas_revert.go). The replay that finds the line runs only on a
			// refusal, on its own fresh snapshot.
			var signer_raw [33]byte
			if signer != nil {
				copy(signer_raw[:], signer.Compressed())
			}
			if len(p.SC_Code) >= 1 { // we need to install the SC
				if err = probe_external_transfers(toporecord.State_Version, height, crypto.Hash{}, "", signer_raw, incoming_values, p.SC_RPC, p.Fees, p.SC_Code); err != nil { // r36 B397
					return gas_estimate_out{result, err}
				}
				if _, result.GasCompute, result.GasStorage, err = s.SCInstall(p.SC_Code, incoming_values, p.SC_RPC, signer, p.Fees); err != nil {
					entrypoint := "Initialize"
					if sc, _, perr := dvm.ParseSmartContract(p.SC_Code); perr == nil {
						if _, private := sc.Functions["InitializePrivate"]; private {
							entrypoint = "InitializePrivate"
						}
					}
					err = estimate_failure(err, result.GasCompute, result.GasStorage, entrypoint, bounded_locate(func() uint64 {
						return locate_revert_line(toporecord.State_Version, height, crypto.Hash{}, entrypoint, signer_raw, incoming_values, p.SC_RPC, p.Fees, p.SC_Code)
					}))
					return gas_estimate_out{result, err}
				}
			} else { // we need to estimate gas for already installed contract
				if err = screen_installed_scid(ss, p.SC_RPC); err != nil { // r34 GT-B46 (DVM-S1)
					return gas_estimate_out{result, err}
				}
				if scid, ok := p.SC_RPC.Value(rpc.SCID, rpc.DataHash).(crypto.Hash); ok { // r36 B397
					entrypoint, _ := p.SC_RPC.Value("entrypoint", rpc.DataString).(string)
					if err = probe_external_transfers(toporecord.State_Version, height, scid, entrypoint, signer_raw, incoming_values, p.SC_RPC, p.Fees, ""); err != nil {
						return gas_estimate_out{result, err}
					}
				}
				if result.GasCompute, result.GasStorage, err = s.RunSC(incoming_values, p.SC_RPC, signer, p.Fees); err != nil {
					entrypoint, _ := p.SC_RPC.Value("entrypoint", rpc.DataString).(string)
					err = estimate_failure(err, result.GasCompute, result.GasStorage, entrypoint, bounded_locate(func() uint64 {
						scid, ok := p.SC_RPC.Value(rpc.SCID, rpc.DataHash).(crypto.Hash)
						if !ok {
							return 0
						}
						return locate_revert_line(toporecord.State_Version, height, scid, entrypoint, signer_raw, incoming_values, p.SC_RPC, p.Fees, "")
					}))
					return gas_estimate_out{result, err}
				}
			}
		}
	}

	result.Status = "OK"
	return gas_estimate_out{result: result}
}
