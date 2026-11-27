// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.
// GPG: 0F39 E425 8C65 3947 702A  8234 08B2 0360 A03A 9DE8

package main

// r35 B347 / GT-B149 (D-21 non-consensus): the mempool screen of the DVM resource-bound class (glue/dvmscreen) reads
// the installed code of an SC_CALL's target from this node's tip state. Read-only: a snapshot is loaded and read,
// nothing is written. Refusals: mempool_sc_hazard_refused_total{class}.

import (
	"github.com/deroproject/derohe/blockchain"
	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/dvm"
	"github.com/deroproject/derohe/glue/dvmscreen"
	"github.com/deroproject/graviton"
)

// sc_code_from_snapshot returns the code a contract has installed in ss (dvm.SC_Code_Key of its own data tree).
func sc_code_from_snapshot(ss *graviton.Snapshot, scid crypto.Hash) (code string, ok bool) {
	defer func() {
		if r := recover(); r != nil {
			code, ok = "", false
		}
	}()
	tree, err := ss.GetTree(string(scid[:]))
	if err != nil {
		return "", false
	}
	b, err := tree.Get(dvm.SC_Code_Key(scid))
	if err != nil {
		return "", false
	}
	var v dvm.Variable
	if err = v.UnmarshalBinary(b); err != nil || v.Type != dvm.String {
		return "", false
	}
	return v.ValueString, true
}

// sc_code_lookup reads installed code at the chain's current topoheight.
func sc_code_lookup(chain *blockchain.Blockchain) dvmscreen.Lookup {
	return func(scid crypto.Hash) (string, bool) {
		rec, err := chain.Store.Topo_store.Read(chain.Load_TOPO_HEIGHT())
		if err != nil {
			return "", false
		}
		ss, err := chain.Store.Balance_store.LoadSnapshot(rec.State_Version)
		if err != nil {
			return "", false
		}
		return sc_code_from_snapshot(ss, scid)
	}
}
