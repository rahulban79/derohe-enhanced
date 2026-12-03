package blockchain_test

// R35 B344/B345/B380 (findings BC-01, BC-03, BC-05, BC-09; child GT-B160): test-only PINS of today's consensus and
// node-start behaviour on a throw-away simulator chain (t.TempDir(), never a real datadir). No validation code is
// changed; each test records what the code does now so a change to it is seen (go_mutate entries gm-r35w2-*).
//
//   torn tx re-include (BC-01): from MAJOR_HF3_HEIGHT on, Add_Complete_Block compares a block's tx with the bytes
//     already in bltx_store and rejects the block on any difference. A torn stored copy therefore rejects every
//     later block that carries the txid, for good; an intact or absent copy does not (the block goes on to the
//     next rule). The storecheck --full gate (tools/storecheck) finds such files on a store copy.
//   rewind at the floor (BC-03): Rewind_Chain returns false and changes nothing when the rewind would reach the
//     prune floor. Blockchain_Start's try_again loop ignores that result and retries, so a missing top snapshot at
//     the floor spins forever; this pins the no-op that makes it spin.
//   registration lag (BC-05, GT-B160): whether a miniblock key counts as registered is read from this node's
//     state at its top topo minus 25 (once the top is above 25), plus an LRU of earlier positive answers. The
//     parameter named skip_cache USES the cache when true; false always reads the state. A newly registered
//     miner key is refused until the node's top is 25 topo past the registration block.

import (
	"errors"
	"testing"

	"github.com/deroproject/derohe/block"
	"github.com/deroproject/derohe/blockchain"
	"github.com/deroproject/derohe/config"
	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/errormsg"
	"github.com/deroproject/derohe/transaction"
	"github.com/deroproject/graviton"
)

// a block template at the tip that also carries txs, sealed with one miniblock (as e.mine does)
func r35_block_with(e *r28_env, txs ...*transaction.Transaction) *block.Complete_Block {
	e.t.Helper()
	cbl, _, err := e.chain.Create_new_miner_block(e.miner)
	if err != nil {
		e.t.Fatalf("create block: %s", err)
	}
	for _, tx := range txs {
		cbl.Bl.Tx_hashes = append(cbl.Bl.Tx_hashes, tx.GetHash())
		cbl.Txs = append(cbl.Txs, tx)
	}
	mbl := blockchain.ConvertBlockToMiniblock(*cbl.Bl, e.miner)
	cbl.Bl.MiniBlocks = append(cbl.Bl.MiniBlocks, mbl)
	return cbl
}

func r35_wire(t *testing.T, tx *transaction.Transaction) *transaction.Transaction {
	var d transaction.Transaction
	if err := d.Deserialize(tx.Serialize()); err != nil {
		t.Fatal(err)
	}
	return &d
}

func TestR35TornTxReincludeRejected(t *testing.T) {
	e := r28_start(t)
	w := r28_wallet(t)
	reg := r35_wire(t, w.GetRegistrationTX())
	if err := e.chain.Add_TX_To_Pool(reg); err != nil {
		t.Fatalf("registration refused: %s", err)
	}
	e.mine()
	e.mine()
	txid := reg.GetHash()
	stored, err := e.chain.Store.Block_tx_store.ReadTX(txid)
	if err != nil {
		t.Fatalf("premise: the mined registration is stored: %s", err)
	}

	// intact copy: the HF3 byte comparison passes and the block reaches the registration rule (already exists)
	if err, ok := e.chain.Add_Complete_Block(r35_block_with(e, reg)); ok || !errors.Is(err, errormsg.ErrAlreadyExists) {
		t.Fatalf("intact stored copy: got (%v, %v), want ErrAlreadyExists", err, ok)
	}

	// torn copy: the same block is now rejected by the byte comparison (ErrInvalidBlock), every time
	torn := stored[:len(stored)/2]
	if err := e.chain.Store.Block_tx_store.WriteTX(txid, torn); err != nil {
		t.Fatal(err)
	}
	for try := 0; try < 2; try++ {
		if err, ok := e.chain.Add_Complete_Block(r35_block_with(e, reg)); ok || !errors.Is(err, errormsg.ErrInvalidBlock) {
			t.Fatalf("torn stored copy (try %d): got (%v, %v), want ErrInvalidBlock (TX data mismatch)", try, err, ok)
		}
	}
	if now, _ := e.chain.Store.Block_tx_store.ReadTX(txid); len(now) != len(torn) {
		t.Fatalf("a rejected block must not rewrite the stored tx (%d bytes, want %d)", len(now), len(torn))
	}

	// absent copy: no comparison, the block again reaches the registration rule
	if err := e.chain.Store.Block_tx_store.DeleteTX(txid); err != nil {
		t.Fatal(err)
	}
	if err, ok := e.chain.Add_Complete_Block(r35_block_with(e, reg)); ok || !errors.Is(err, errormsg.ErrAlreadyExists) {
		t.Fatalf("absent stored copy: got (%v, %v), want ErrAlreadyExists", err, ok)
	}
	e.chain.Store.Block_tx_store.WriteTX(txid, stored) // leave the store as it was
	e.mine()                                           // the chain still extends
}

func TestR35RewindAtFloorIsNoop(t *testing.T) {
	defer blockchain.R35UnprunedFloor()()
	e := r28_start(t)
	for i := 0; i < 4; i++ {
		e.mine()
	}
	topo, top := e.chain.Load_TOPO_HEIGHT(), e.chain.Get_Top_ID()
	if topo < 4 {
		t.Fatalf("premise: topo %d", topo)
	}
	// below the floor (an unpruned chain's floor is pruned_till -1): refused, nothing changes
	if e.chain.Rewind_Chain(int(topo) + 5) {
		t.Fatalf("Rewind_Chain(%d) at topo %d returned true", topo+5, topo)
	}
	if e.chain.Load_TOPO_HEIGHT() != topo || e.chain.Get_Top_ID() != top {
		t.Fatal("a refused rewind changed the chain")
	}
	// zero is a no-op that returns false
	if e.chain.Rewind_Chain(0) || e.chain.Load_TOPO_HEIGHT() != topo {
		t.Fatal("Rewind_Chain(0) changed something or returned true")
	}
	// one block works and removes exactly one topo record
	if !e.chain.Rewind_Chain(1) || e.chain.Load_TOPO_HEIGHT() != topo-1 {
		t.Fatalf("Rewind_Chain(1) at topo %d: now %d", topo, e.chain.Load_TOPO_HEIGHT())
	}
	// a rewind to topo 0 stops at the height-1 block: true, the chain keeps topo 1
	if !e.chain.Rewind_Chain(int(e.chain.Load_TOPO_HEIGHT())) || e.chain.Load_TOPO_HEIGHT() != 1 {
		t.Fatalf("rewind to 0: now topo %d, want 1", e.chain.Load_TOPO_HEIGHT())
	}
	// at topo 1 a rewind of 1 reports success and removes nothing: Blockchain_Start's try_again would retry it
	// forever (BC-03), the result is ignored there
	top1 := e.chain.Get_Top_ID()
	if !e.chain.Rewind_Chain(1) {
		t.Fatal("Rewind_Chain(1) at topo 1: today it returns true")
	}
	if e.chain.Load_TOPO_HEIGHT() != 1 || e.chain.Get_Top_ID() != top1 {
		t.Fatalf("Rewind_Chain(1) at topo 1 changed the chain (topo %d)", e.chain.Load_TOPO_HEIGHT())
	}
}

func TestR35RegistrationLagPin(t *testing.T) {
	defer blockchain.R35UnprunedFloor()()
	e := r28_start(t)
	for e.chain.Load_TOPO_HEIGHT() < 30 { // above 25, where the lag applies
		e.mine()
	}
	w := r28_wallet(t)
	if err := e.chain.Add_TX_To_Pool(r35_wire(t, w.GetRegistrationTX())); err != nil {
		t.Fatalf("registration refused: %s", err)
	}
	e.mine()
	reg_topo := e.chain.Load_TOPO_HEIGHT() // the registration block
	var keyhash crypto.Hash
	kh := graviton.Sum(w.GetAddress().PublicKey.EncodeCompressed())
	copy(keyhash[:], kh[:16])

	first_valid := int64(-1)
	for e.chain.Load_TOPO_HEIGHT() < reg_topo+30 {
		top := e.chain.Load_TOPO_HEIGHT()
		state := e.chain.IsAddressHashValid(false, keyhash) // false: always the state at top-25
		if state && first_valid < 0 {
			first_valid = top
		}
		if !state && first_valid >= 0 {
			t.Fatalf("valid at top %d, then invalid at %d", first_valid, top)
		}
		e.mine()
	}
	if first_valid != reg_topo+25 {
		t.Fatalf("key first valid at top %d, registration at %d: lag %d, want 25", first_valid, reg_topo, first_valid-reg_topo)
	}

	// the cache: a positive answer is remembered. After a rewind below the registration the state says no, the
	// cached path (skip_cache=true) still says yes.
	if !e.chain.IsAddressHashValid(true, keyhash) {
		t.Fatal("cached path: want valid")
	}
	back := int(e.chain.Load_TOPO_HEIGHT() - reg_topo + 1)
	if !e.chain.Rewind_Chain(back) {
		t.Fatalf("rewind %d failed", back)
	}
	if e.chain.IsAddressHashValid(false, keyhash) {
		t.Fatal("state path after the rewind below the registration: want invalid")
	}
	if !e.chain.IsAddressHashValid(true, keyhash) {
		t.Fatal("cached path after the rewind: today it still answers valid (positive-answer cache)")
	}
	var unknown crypto.Hash
	unknown[0] = 0x5a
	if e.chain.IsAddressHashValid(true, unknown) || e.chain.IsAddressHashValid(false, unknown) {
		t.Fatal("an unregistered key hash is valid")
	}
}

// R35 B382 (finding BC-11): the block template took EVERY pending registration, although the comment says "add upto
// 100", and their size was not added to sizeoftxs. R36 B382 (guard class template-registration-cap, user decision
// D-58): a TEMPLATE takes at most 100 and counts their bytes toward the size limit. Policy only: a block carrying
// more than 100 registrations (another miner's) is still accepted, which this test also checks. (Was
// TestR35TemplateRegistrationsUncapped.)
func TestR35TemplateRegistrationsCapped(t *testing.T) {
	e := r28_start(t)
	const n = 150
	var regs_all []*transaction.Transaction
	for i := 0; i < n; i++ {
		tx := r35_wire(t, r28_wallet(t).GetRegistrationTX())
		regs_all = append(regs_all, tx)
		if err := e.chain.Add_TX_To_Pool(r35_wire(t, tx)); err != nil {
			t.Fatalf("registration %d refused: %s", i, err)
		}
	}
	cbl, _, err := e.chain.Create_new_miner_block(e.miner)
	if err != nil {
		t.Fatal(err)
	}
	regs, size := 0, 0
	in := map[crypto.Hash]bool{}
	for _, tx := range cbl.Txs {
		if tx.TransactionType == transaction.REGISTRATION {
			regs++
			size += len(tx.Serialize())
			in[tx.GetHash()] = true
		}
	}
	if regs != blockchain.TEMPLATE_MAX_REGISTRATIONS {
		t.Fatalf("template carries %d of %d pending registrations, want the cap %d", regs, n, blockchain.TEMPLATE_MAX_REGISTRATIONS)
	}
	t.Logf("BC-11: %d of %d registrations (%d bytes) in one template", regs, n, size)

	// validity is unchanged: the same template plus the other 50 registrations (a block another node could build) is
	// accepted, and all 150 keys are registered after it
	for _, tx := range regs_all {
		if !in[tx.GetHash()] {
			cbl.Bl.Tx_hashes = append(cbl.Bl.Tx_hashes, tx.GetHash())
			cbl.Txs = append(cbl.Txs, tx)
		}
	}
	cbl.Bl.MiniBlocks = append(cbl.Bl.MiniBlocks[:0], blockchain.ConvertBlockToMiniblock(*cbl.Bl, e.miner))
	if e2, ok := e.chain.Add_Complete_Block(cbl); e2 != nil || !ok {
		t.Fatalf("a block with %d registrations must still be accepted: %v", len(cbl.Txs), e2)
	}
	ss, err := e.chain.Store.Balance_store.LoadSnapshot(0)
	if err != nil {
		t.Fatal(err)
	}
	bt, err := ss.GetTree(config.BALANCE_TREE)
	if err != nil {
		t.Fatal(err)
	}
	for i, tx := range regs_all {
		if _, err := bt.Get(tx.MinerAddress[:]); err != nil {
			t.Fatalf("registration %d not applied: %v", i, err)
		}
	}
}
