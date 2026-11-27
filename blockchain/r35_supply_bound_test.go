package blockchain_test

// R35 B383 / R35-P25 (finding CPT35-06): proof/proof_validation.go bounds a payment-proof amount by a hand-written
// 22,000,000 DERO constant whose comment says "21M hard cap (like Bitcoin)"; nothing tied it to the emission formula.
// This KAT derives the limit of blockchain.CalcSupply (premine + the 271,739,600 claim grant + every epoch of
// CalcBlockReward until it reaches 0) and requires the proof bound to admit every reachable supply. Test only:
// proof/ and blockchain/ are guarded, nothing is changed.

import (
	"testing"

	"github.com/deroproject/derohe/blockchain"
	"github.com/deroproject/derohe/proof"
)

func TestR35ProofBoundCoversCalcSupplyLimit(t *testing.T) {
	iv := uint64(blockchain.RewardReductionInterval)
	epochs := uint64(0)
	for blockchain.CalcBlockReward(epochs*iv) > 0 {
		epochs++
		if epochs > 128 {
			t.Fatal("the block reward never reaches 0")
		}
	}
	limit := blockchain.CalcSupply(epochs * iv)
	if blockchain.CalcSupply(epochs*iv+10*iv) != limit {
		t.Fatal("CalcSupply grows after the reward reached 0")
	}
	if err := proof.ValidatePayloadProofAmount(limit); err != nil {
		t.Fatalf("the proof bound refuses the final supply %d: %v", limit, err)
	}
	// the bound is not tight: it admits amounts above every supply the chain can ever have
	if err := proof.ValidatePayloadProofAmount(limit + 1); err != nil {
		t.Fatalf("today the bound sits above the supply limit; %d refused: %v", limit+1, err)
	}
	const bound = uint64(22_000_000 * 100_000) // proof_validation.go maxReasonableAmountAtomic
	if proof.ValidatePayloadProofAmount(bound) != nil || proof.ValidatePayloadProofAmount(bound+1) == nil {
		t.Fatal("the proof bound is no longer 22,000,000 DERO; update this KAT")
	}
	t.Logf("CPT35-06: reward 0 after %d epochs of %d blocks; final supply %d atomic (%.5f DERO); proof bound %d (headroom %.5f DERO)",
		epochs, iv, limit, float64(limit)/1e5, bound, float64(bound-limit)/1e5)
}
