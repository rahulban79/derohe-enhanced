// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.

package main

// R36 GT-B139 (child rft R35-GT14): the chain-reading Readmitter of glue/txpolicy's side-block re-admission
// (glue/txpolicy/readmit_r36.go). Add_TX_To_Pool refuses every tx the block store holds ("rejected Already mined in
// some block") even when only a side block or a block a reorg dropped holds it; txpolicy then asks this Readmitter
// whether a block the main chain EXECUTES holds the txid, and only when none does lets the node's own mempool take
// the tx again after the checks Add_TX_To_Pool makes past its store check.
//
// Node-local mempool policy only: it READS the chain (Find_Blocks_Height_Range, Load_BL_FROM_ID, the topo store) and
// calls the exported verification functions Add_TX_To_Pool calls; it writes nothing to the chain and blockchain/ is
// unchanged, so which blocks and transactions are valid is unchanged. It lives in cmd/ because
// harness/consensus_guard.py's reach check allows Find_Blocks_Height_Range callers under cmd/ only.

import (
	"fmt"

	"github.com/deroproject/derohe/blockchain"
	"github.com/deroproject/derohe/config"
	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/glue/txpolicy"
	"github.com/deroproject/derohe/rpc"
	"github.com/deroproject/derohe/transaction"
)

// readmit_view is the part of the chain MainChainHolds reads (a fake in the tests).
type readmit_view interface {
	tx_height(txid crypto.Hash) (uint64, error)                          // the stored tx's reference height
	blocks_in_range(lo, hi int64) []crypto.Hash                          // topo-ordered blocks of heights lo..hi
	block(blid crypto.Hash) (height int64, txs []crypto.Hash, err error) // a block's height and tx hashes
	topo_of(blid crypto.Hash) int64                                      // the block's topoheight, -1 when not in the order
	height_at_topo(topo int64) (int64, error)                            // the height of the block at topoheight topo
}

// main_chain_holds: some block of the tx's mining range (heights tx.Height+1 .. +2*TX_VALIDITY_HEIGHT, IS_TX_Valid's
// range) holds txid, is in the topological order (topo >= 0) and is not a side block (the block at the previous
// topoheight has the same height: isblock_SideBlock_internal's rule; the main chain does not execute a side block's
// txs). Any read error answers true: never re-admit on a failed read.
func main_chain_holds(v readmit_view, txid crypto.Hash) bool {
	th, err := v.tx_height(txid)
	if err != nil {
		return true
	}
	lo := int64(th + 1)
	for _, blid := range v.blocks_in_range(lo, lo+2*blockchain.TX_VALIDITY_HEIGHT) {
		height, txs, err := v.block(blid)
		if err != nil {
			return true
		}
		holds := false
		for _, h := range txs {
			if h == txid {
				holds = true
				break
			}
		}
		if !holds {
			continue
		}
		topo := v.topo_of(blid)
		if topo < 0 {
			continue // not in the order: the dropped side of a reorg
		}
		if topo > 0 { // genesis is never a side block
			prev, err := v.height_at_topo(topo - 1)
			if err != nil {
				return true
			}
			if prev == height {
				continue // a side block: its txs are not executed
			}
		}
		return true
	}
	return false
}

// chain_view reads a running node's chain.
type chain_view struct{ chain *blockchain.Blockchain }

func (c chain_view) tx_height(txid crypto.Hash) (uint64, error) {
	raw, err := c.chain.Store.Block_tx_store.ReadTX(txid)
	if err != nil {
		return 0, err
	}
	var tx transaction.Transaction
	if err = tx.Deserialize(raw); err != nil {
		return 0, err
	}
	return tx.Height, nil
}

func (c chain_view) blocks_in_range(lo, hi int64) []crypto.Hash {
	return c.chain.Find_Blocks_Height_Range(lo, hi)
}

func (c chain_view) block(blid crypto.Hash) (int64, []crypto.Hash, error) {
	bl, err := c.chain.Load_BL_FROM_ID(blid)
	if err != nil {
		return 0, nil, err
	}
	return int64(bl.Height), bl.Tx_hashes, nil
}

func (c chain_view) topo_of(blid crypto.Hash) int64 {
	return c.chain.Load_Block_Topological_order(blid)
}

func (c chain_view) height_at_topo(topo int64) (int64, error) {
	r, err := c.chain.Store.Topo_store.Read(topo)
	if err != nil {
		return 0, err
	}
	return r.Height, nil
}

// chain_readmitter is the txpolicy.Readmitter of a running node.
type chain_readmitter struct{ chain *blockchain.Blockchain }

func (c chain_readmitter) MainChainHolds(txid crypto.Hash) bool {
	return main_chain_holds(chain_view{c.chain}, txid)
}

// Readmit runs the checks Add_TX_To_Pool makes after its store check (blockchain.go Add_TX_To_Pool: reference
// height and block, size, fee, the SCID install byte rule, nonce against the tips, the proofs), then the mempool add.
// One check more: a tx HouseKeeping would purge at once (stable height >= its reference height) is refused.
func (c chain_readmitter) Readmit(tx *transaction.Transaction) error {
	if err := readmit_type_ok(tx); err != nil {
		return err
	}
	chain := c.chain
	if sh := chain.Get_Stable_Height(); sh >= 0 && uint64(sh) >= tx.Height {
		return fmt.Errorf("reference height %d at or below the stable height %d", tx.Height, sh)
	}
	toporecord, err := chain.Store.Topo_store.Read(int64(tx.Height))
	if err != nil || toporecord.BLOCK_ID != tx.BLID {
		return fmt.Errorf("reference block not found")
	}
	hf := chain.Get_Current_Version_at_Height(chain.Get_Height())
	size := uint64(len(tx.Serialize()))
	if size > config.STARGATE_HE_MAX_TX_SIZE {
		return fmt.Errorf("size %d above %d", size, config.STARGATE_HE_MAX_TX_SIZE)
	}
	if fee := chain.Calculate_TX_fee(hf, size); fee > tx.Fees() {
		return fmt.Errorf("low fees: provided %d calculated %d", tx.Fees(), fee)
	}
	if tx.TransactionType == transaction.SC_TX && tx.SCDATA.Has(rpc.SCACTION, rpc.DataUint64) &&
		rpc.SC_INSTALL == rpc.SC_ACTION(tx.SCDATA.Value(rpc.SCACTION, rpc.DataUint64).(uint64)) {
		if id := tx.GetHash(); id[0] < 0x80 || id[31] < 0x80 {
			return fmt.Errorf("invalid SCID")
		}
	}
	if err := chain.Verify_Transaction_NonCoinbase_CheckNonce_Tips(hf, tx, chain.Get_TIPS()); err != nil {
		return fmt.Errorf("nonce verification failed, err %s", err)
	}
	if err := chain.Verify_Transaction_NonCoinbase(tx); err != nil {
		return fmt.Errorf("could not be verified, err %s", err)
	}
	if !chain.Mempool.Mempool_Add_TX(tx, 0) {
		return fmt.Errorf("rejected by mempool")
	}
	return nil
}

// readmit_type_ok: only the types Add_TX_To_Pool pools (no premine, registration or coinbase).
func readmit_type_ok(tx *transaction.Transaction) error {
	switch tx.TransactionType {
	case transaction.BURN_TX, transaction.NORMAL, transaction.SC_TX:
		return nil
	}
	return fmt.Errorf("type %s cannot be re-admitted", tx.TransactionType)
}

// attach_readmitter turns the side-block re-admission on for chain (main.go).
func attach_readmitter(chain *blockchain.Blockchain) {
	txpolicy.SetReadmitter(chain_readmitter{chain})
}

var _ txpolicy.Readmitter = chain_readmitter{}
