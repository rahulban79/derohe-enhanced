// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.

package main

// R36 GT-B139: main_chain_holds over a fake chain view (readmit_r36.go). Topo layout of the fakes: genesis at topo 0
// (height 0), then one block per height, except where a test places a second block at the same height (a side block:
// the previous topoheight has its height) or a block outside the order (topo -1: the dropped side of a reorg).

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/transaction"
)

type fake_block struct {
	height int64
	topo   int64
	txs    []crypto.Hash
}

type fake_view struct {
	txh     uint64
	txerr   error
	blocks  map[crypto.Hash]fake_block
	order   []crypto.Hash // the topological order (index = topo)
	listed  []crypto.Hash // blocks the range read listed and a reorg dropped before topo_of (topo -1)
	blkerr  error
	topoerr error
}

func (f *fake_view) tx_height(crypto.Hash) (uint64, error) { return f.txh, f.txerr }
func (f *fake_view) blocks_in_range(lo, hi int64) (r []crypto.Hash) {
	for _, id := range f.order { // like Find_Blocks_Height_Range: only topo-ordered blocks
		if b := f.blocks[id]; b.height >= lo && b.height <= hi {
			r = append(r, id)
		}
	}
	return append(r, f.listed...)
}
func (f *fake_view) block(id crypto.Hash) (int64, []crypto.Hash, error) {
	if f.blkerr != nil {
		return 0, nil, f.blkerr
	}
	b := f.blocks[id]
	return b.height, b.txs, nil
}
func (f *fake_view) topo_of(id crypto.Hash) int64 {
	if b, ok := f.blocks[id]; ok {
		return b.topo
	}
	return -1
}
func (f *fake_view) height_at_topo(t int64) (int64, error) {
	if f.topoerr != nil {
		return 0, f.topoerr
	}
	return f.blocks[f.order[t]].height, nil
}

func hid(b byte) (h crypto.Hash) { h[0] = b; return }

var r36_txid = hid(0xee)

// chain of heights 0..n, one block per height, txid in none; extra blocks appended by the caller with add().
func r36_chain(n int) *fake_view {
	f := &fake_view{txh: 10, blocks: map[crypto.Hash]fake_block{}}
	for h := 0; h <= n; h++ {
		id := hid(byte(h + 1))
		f.blocks[id] = fake_block{height: int64(h), topo: int64(len(f.order))}
		f.order = append(f.order, id)
	}
	return f
}

// put_tx places txid in the block at height h of the main order.
func (f *fake_view) put_tx(h int) {
	id := f.order[h]
	b := f.blocks[id]
	b.txs = append(b.txs, hid(0x01), r36_txid)
	f.blocks[id] = b
}

// side inserts a side block at height h (right after the main block of height h) holding txid.
func (f *fake_view) side(h int) {
	id := hid(0xa0)
	pos := h + 1
	f.order = append(f.order[:pos], append([]crypto.Hash{id}, f.order[pos:]...)...)
	f.blocks[id] = fake_block{height: int64(h), txs: []crypto.Hash{r36_txid}}
	for i, x := range f.order {
		b := f.blocks[x]
		b.topo = int64(i)
		f.blocks[x] = b
	}
}

// dropped adds a block outside the order (topo -1) holding txid.
func (f *fake_view) dropped(h int) {
	f.blocks[hid(0xb0)] = fake_block{height: int64(h), topo: -1, txs: []crypto.Hash{r36_txid}}
}

func TestR36MainChainHoldsMainBlockRefuses(t *testing.T) {
	f := r36_chain(30)
	f.put_tx(12)
	if !main_chain_holds(f, r36_txid) {
		t.Fatalf("a main-chain block at height 12 holds the tx: the refusal must stay")
	}
	g := r36_chain(30) // a side copy AND a main copy: still held
	g.side(11)
	g.put_tx(13)
	if !main_chain_holds(g, r36_txid) {
		t.Fatalf("side copy plus main copy: the main copy holds it")
	}
}

func TestR36MainChainHoldsSideOnlyReadmits(t *testing.T) {
	f := r36_chain(30)
	f.side(12)
	if b := f.blocks[hid(0xa0)]; b.topo != 13 || f.blocks[f.order[12]].height != 12 {
		t.Fatalf("fixture: side block at topo %d", b.topo)
	}
	if main_chain_holds(f, r36_txid) {
		t.Fatalf("only a side block holds the tx: it must be re-admittable")
	}
	g := r36_chain(30)
	g.dropped(12)
	if main_chain_holds(g, r36_txid) {
		t.Fatalf("only a block outside the order (reorg-dropped) holds the tx: it must be re-admittable")
	}
	l := r36_chain(30) // listed by the range read, then dropped by a reorg before its topo was read
	l.dropped(12)
	l.listed = []crypto.Hash{hid(0xb0)}
	if main_chain_holds(l, r36_txid) {
		t.Fatalf("a listed block that left the order (topo -1) must not count as main chain")
	}
	h := r36_chain(30) // in no block at all (the store holds it from a block no longer in range)
	if main_chain_holds(h, r36_txid) {
		t.Fatalf("no block holds the tx: re-admittable")
	}
}

func TestR36MainChainHoldsReadErrorRefuses(t *testing.T) {
	for name, f := range map[string]*fake_view{
		"tx":    func() *fake_view { f := r36_chain(30); f.txerr = errors.New("x"); return f }(),
		"block": func() *fake_view { f := r36_chain(30); f.side(12); f.blkerr = errors.New("x"); return f }(),
		"topo":  func() *fake_view { f := r36_chain(30); f.side(12); f.topoerr = errors.New("x"); return f }(),
	} {
		if !main_chain_holds(f, r36_txid) {
			t.Fatalf("%s read error: must answer held (never re-admit on a failed read)", name)
		}
	}
}

func TestR36MainChainHoldsRange(t *testing.T) {
	f := r36_chain(60) // tx reference height 10: range 11..33; a main block at 40 is outside it
	f.put_tx(40)
	if main_chain_holds(f, r36_txid) {
		t.Fatalf("a block past the mining range cannot be the tx's block")
	}
	g := r36_chain(60)
	g.put_tx(33)
	if !main_chain_holds(g, r36_txid) {
		t.Fatalf("height 33 = tx.Height+1+2*TX_VALIDITY_HEIGHT is in range")
	}
}

func TestR36ReadmitTypeRefused(t *testing.T) {
	for _, ty := range []transaction.TransactionType{transaction.PREMINE, transaction.REGISTRATION, transaction.COINBASE} {
		tx := &transaction.Transaction{}
		tx.TransactionType = ty
		if err := readmit_type_ok(tx); err == nil { // Readmit's first check, before any chain read
			t.Fatalf("type %v must not be re-admitted", ty)
		}
	}
	for _, ty := range []transaction.TransactionType{transaction.NORMAL, transaction.BURN_TX, transaction.SC_TX} {
		tx := &transaction.Transaction{}
		tx.TransactionType = ty
		if err := readmit_type_ok(tx); err != nil {
			t.Fatalf("type %v is pooled by Add_TX_To_Pool: %v", ty, err)
		}
	}
}

func TestR36ReadmitterAttachedInMain(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "\tattach_readmitter(chain)\n") {
		t.Fatalf("main.go does not attach the R36 side-block Readmitter")
	}
}
