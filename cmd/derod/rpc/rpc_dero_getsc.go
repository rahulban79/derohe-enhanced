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

import "fmt"
import "context"

import "encoding/binary"

//import "github.com/romana/rlog"
import "github.com/deroproject/derohe/cryptography/crypto"

//import "github.com/deroproject/derohe/config"
import "github.com/deroproject/derohe/rpc"
import "github.com/deroproject/derohe/dvm"

//import "github.com/deroproject/derohe/transaction"

import "github.com/deroproject/graviton"

// GetSC_Installed_Result (r34 INF-G2) is GetSC's answer plus "installed": whether the SC tree at the served
// topoheight holds a code key (dvm.SC_Code_Key), i.e. whether an SC with this id was installed by then. Before, an
// unknown or mistyped SCID answered status "OK", balance 0 and code "" (live 2026-11-18, r34 infra-go getsc_unknown.json),
// exactly what an installed but empty contract answers, so an audit could read a typo as "drained". The rpc package
// (consensus-guarded) is unchanged; clients that decode into rpc.GetSC_Result ignore the extra field.
type GetSC_Installed_Result struct {
	rpc.GetSC_Result
	Installed  bool   `json:"installed"`
	NextCursor string `json:"nextcursor,omitempty"` // r34 DVM-I9: set when a "limit" page is full; pass it as "cursor"
}

// GetSC answers the upstream parameters (in-process callers and tests); the method table serves GetSC_Paged.
func GetSC(ctx context.Context, p rpc.GetSC_Params) (iresult GetSC_Installed_Result, err error) {
	return GetSC_Paged(ctx, GetSC_Paged_Params{GetSC_Params: p})
}

// GetSC_Paged is DERO.GetSC with the r34 opt-in variable filter and paging (DVM-I9, r34_getsc_paging.go). With
// keysprefix, limit and cursor all absent it answers exactly what GetSC answered before r34.
func GetSC_Paged(ctx context.Context, pp GetSC_Paged_Params) (iresult GetSC_Installed_Result, err error) {
	p := pp.GetSC_Params
	result := &iresult.GetSC_Result

	defer func() { // safety so if anything wrong happens, we return error
		if r := recover(); r != nil {
			err = rpc_internal_error(r)
		}
	}()

	page, err := pp.page() // r34 DVM-I9: refuses a malformed cursor or limit, or paging without variables:true
	if err != nil {
		return
	}
	release, err := check_sc_keys(ctx, p) // r23c: remote/cross-site callers (param_bounds.go); r24: items paid
	if err != nil {
		return
	}
	defer release()

	result.VariableStringKeys = map[string]interface{}{}
	result.VariableUint64Keys = map[uint64]interface{}{}
	result.Balances = map[string]uint64{}

	// r34 DVM-I2: crypto.HashHexToHash answers the zero hash for anything that is not 64 hex digits, so a typo SCID
	// answered status OK with an empty contract (measured on mainnet 2026-11-18, scid "zz"). Refused now; an
	// ordinary unknown 64-hex SCID still answers OK as before (graviton gives an empty tree).
	if err = check_scid_hex("GetSC", p.SCID); err != nil {
		return
	}
	scid := crypto.HashHexToHash(p.SCID)

	topoheight := chain.Load_TOPO_HEIGHT()

	if p.TopoHeight >= 1 {
		topoheight = p.TopoHeight
	}
	if page.cursor_topo != 0 { // r34 DVM-I9: every page of one listing reads the same state
		if p.TopoHeight >= 1 && p.TopoHeight != page.cursor_topo {
			err = refuse_input("GetSC", "cursor", fmt.Sprintf("cursor is for topoheight %d, request names %d", page.cursor_topo, p.TopoHeight))
			return
		}
		topoheight = page.cursor_topo
	}

	// r25 B85: a pruned topoheight read the bootstrap snapshot and answered it under the requested topoheight
	if err = check_state_topo("GetSC", topoheight); err != nil {
		return
	}

	toporecord, err := chain.Store.Topo_store.Read(topoheight)
	if err != nil { // r34 INF-G6: this answered status OK with an empty contract
		return iresult, state_read_error("GetSC", "topo record", topoheight, err)
	}
	if crypto.Hash(toporecord.BLOCK_ID).IsZero() { // r25 B85: a record that names no block
		err = check_state_record("GetSC", topoheight, crypto.Hash(toporecord.BLOCK_ID))
		return
	}
	// we must now fill in compressed ring members
	if err == nil {
		var ss *graviton.Snapshot
		ss, err = chain.Store.Balance_store.LoadSnapshot(toporecord.State_Version)
		if err != nil { // r34 INF-G6
			return iresult, state_read_error("GetSC", "snapshot", topoheight, err)
		}
		if err == nil {
			/*
				var sc_meta_tree *graviton.Tree
				if sc_meta_tree, err = ss.GetTree(config.SC_META); err == nil {
					var meta_bytes []byte
					if meta_bytes, err = sc_meta_tree.Get(blockchain.SC_Meta_Key(scid)); err == nil {
						var meta blockchain.SC_META_DATA
						if err = meta.UnmarshalBinary(meta_bytes); err == nil {
							result.Balance = meta.Balance
						}
					}
				} else {
					return
				}
			*/

			var sc_data_tree *graviton.Tree
			sc_data_tree, err = ss.GetTree(string(scid[:]))
			if err != nil { // r34 INF-G6
				return iresult, state_read_error("GetSC", "sc tree", topoheight, err)
			}
			if err == nil {
				if _, cerr := sc_data_tree.Get(dvm.SC_Code_Key(scid)); cerr == nil {
					iresult.Installed = true
				}
				var zerohash crypto.Hash
				if balance_bytes, err := sc_data_tree.Get(zerohash[:]); err == nil {
					if len(balance_bytes) == 8 {
						result.Balance = binary.BigEndian.Uint64(balance_bytes[:])
					}
				}
				if p.Code { // give SC code
					var code_bytes []byte
					var v dvm.Variable
					if code_bytes, err = sc_data_tree.Get(dvm.SC_Code_Key(scid)); err == nil {
						if err = v.UnmarshalBinary(code_bytes); err != nil {
							result.Code = "Unmarshal error"
						} else {
							result.Code = v.ValueString
						}
					}
				}
				if p.Variables { // user requested all variables (r34: the listing is getsc_list_variables, r34_getsc_paging.go)
					page.cache_tag = fmt.Sprintf("%x|%d", scid[:], toporecord.State_Version) // r35 RPC35-07 cursor cache
					iresult.NextCursor, err = getsc_list_variables(sc_data_tree, &page, result, topoheight)
					if took := charge_caller_debt(ctx, getsc_scan_cost(page.scanned)); took > 0 { // r35: the scan is paid
						getsc_scan_tokens.Add(took)
					}
					if err != nil {
						return
					}
				}

				// give any uint64 keys data if any
				for _, value := range p.KeysUint64 {
					var v dvm.Variable
					key, _ := dvm.Variable{Type: dvm.Uint64, ValueUint64: value}.MarshalBinary()

					var value_bytes []byte
					if value_bytes, err = sc_data_tree.Get(key); err != nil {
						result.ValuesUint64 = append(result.ValuesUint64, fmt.Sprintf("NOT AVAILABLE err: %s", remote_text(ctx, err.Error()))) // r35 RPC35-10
						continue
					}
					if err = v.UnmarshalBinary(value_bytes); err != nil {
						result.ValuesUint64 = append(result.ValuesUint64, "Unmarshal error")
						continue
					}
					switch v.Type {
					case dvm.Uint64:
						result.ValuesUint64 = append(result.ValuesUint64, fmt.Sprintf("%d", v.ValueUint64))
					case dvm.String:
						result.ValuesUint64 = append(result.ValuesUint64, fmt.Sprintf("%x", []byte(v.ValueString)))
					default:
						result.ValuesUint64 = append(result.ValuesUint64, "UNKNOWN Data type")
					}
				}
				for _, value := range p.KeysString {
					var v dvm.Variable
					key, _ := dvm.Variable{Type: dvm.String, ValueString: value}.MarshalBinary()

					var value_bytes []byte
					if value_bytes, err = sc_data_tree.Get(key); err != nil {
						//fmt.Printf("Getting key %x\n", key)
						result.ValuesString = append(result.ValuesString, fmt.Sprintf("NOT AVAILABLE err: %s", remote_text(ctx, err.Error()))) // r35 RPC35-10
						continue
					}
					if err = v.UnmarshalBinary(value_bytes); err != nil {
						result.ValuesString = append(result.ValuesString, "Unmarshal error")
						continue
					}
					switch v.Type {
					case dvm.Uint64:
						result.ValuesString = append(result.ValuesString, fmt.Sprintf("%d", v.ValueUint64))
					case dvm.String:
						result.ValuesString = append(result.ValuesString, fmt.Sprintf("%x", []byte(v.ValueString)))
					default:
						result.ValuesString = append(result.ValuesString, "UNKNOWN Data type")
					}
				}

				for _, value := range p.KeysBytes {
					var v dvm.Variable
					key, _ := dvm.Variable{Type: dvm.String, ValueString: string(value)}.MarshalBinary()

					var value_bytes []byte
					if value_bytes, err = sc_data_tree.Get(key); err != nil {
						result.ValuesBytes = append(result.ValuesBytes, "NOT AVAILABLE")
						continue
					}
					if err = v.UnmarshalBinary(value_bytes); err != nil {
						result.ValuesBytes = append(result.ValuesBytes, "Unmarshal error")
						continue
					}
					switch v.Type {
					case dvm.Uint64:
						result.ValuesBytes = append(result.ValuesBytes, fmt.Sprintf("%d", v.ValueUint64))
					case dvm.String:
						result.ValuesBytes = append(result.ValuesBytes, fmt.Sprintf("%s", v.ValueString))
					default:
						result.ValuesBytes = append(result.ValuesBytes, "UNKNOWN Data type")
					}
				}

			}

		}

	}

	result.Status = "OK"
	err = nil

	//logger.Debugf("result %+v\n", result);
	return
}
