// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.

package blockchain

import "testing"

// Round 36 (rft BD4, disclosure track FX-F4, B187 note 1): TEST-ONLY height-gate arithmetic of a proof-rule fork.
// There is no proof-version field (transaction/transaction.go: Version must be 1), so a new proof rule is keyed by the
// transaction's reference height, as the HF3 cache key is (transaction_verify.go: tx.Height >= MAJOR_HF3_HEIGHT).
// A transaction is includable in block B only when tx.Height < B (blockchain.go "TX height cannot be more than
// block") and B - tx.Height < TX_VALIDITY_HEIGHT (blockchain.go "long distance tx not supported"; miner_block.go). So
// an old-rule transaction (tx.Height <= F-1) can be mined up to block F-1+TX_VALIDITY_HEIGHT-1 = F+9: blocks from F+10
// carry new-rule proofs only. The old-rule window closes from F+10, not F+11 (B187 note 1). Nothing is changed.

// r36_includable mirrors the two consensus checks above (heights only).
func r36_includable(txHeight, blockHeight int64) bool {
	return txHeight < blockHeight && blockHeight-txHeight < TX_VALIDITY_HEIGHT
}

func TestR36ForkGateOldRuleWindow(t *testing.T) {
	const F = int64(8000000) // any fork height
	lastOld := int64(-1)
	for B := F - 20; B <= F+20; B++ {
		for h := B - 2*TX_VALIDITY_HEIGHT; h < F; h++ { // old-rule reference heights
			if r36_includable(h, B) && B > lastOld {
				lastOld = B
			}
		}
	}
	if lastOld != F+9 {
		t.Fatalf("the last block that can carry an old-rule proof is F%+d, want F+9 (TX_VALIDITY_HEIGHT %d)", lastOld-F, TX_VALIDITY_HEIGHT)
	}
	// the first block that carries new-rule proofs only is F+10; the newest old-rule tx (F-1) is in range up to F+9
	if r36_includable(F-1, F+10) || !r36_includable(F-1, F+9) {
		t.Fatal("old-rule window does not close exactly at F+10")
	}
	// a new-rule tx (reference height F) is includable from F+1
	if r36_includable(F, F) || !r36_includable(F, F+1) {
		t.Fatal("a new-rule tx must be includable from F+1 only")
	}
}
