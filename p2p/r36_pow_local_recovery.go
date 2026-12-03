package p2p

// r36 B363 (R35-B28): astrobwtv3.AstroBWTv3 recovers its own panics (RAM pressure, a bad page) and returns a RANDOM
// hash (astrobwt/astrobwtv3/pow.go), so a valid block or miniblock that this node happened to hash during a local
// recovery fails PoW here, and the honest peer that sent it was penalised (invalid_pow / invalid_pow_miniblock) and,
// for a block, disconnected. astrobwt/ and blockchain/ are consensus paths and stay unchanged; this guard is p2p-side
// only. Around each PoW verdict the node reads astrobwtv3.RecoveredPanics: when the verdict is "invalid PoW" and the
// counter moved during it, the refusal may be ours, so the same verdict is computed ONCE more locally (no wire message,
// no re-request: the block is already in hand). If the retry accepts, the object is accepted as usual. If the retry
// refuses again under another recovery, the object is still refused (the verdict is the chain's, unchanged) but the
// peer is neither penalised nor disconnected. A retry that refuses with no recovery is an ordinary invalid PoW and the
// peer is scored exactly as before. p2p_pow_local_recovery_total counts the refusals that coincided with a recovery;
// p2p_pow_local_recovery_unpenalised_total the ones that left the peer unscored.
//
// Residual: the counter is process-wide, so an unrelated recovery (the getwork verifier, another peer's object) during
// a truly invalid object's verdict can excuse that peer once per coinciding recovery. Fail-soft and accepted (plan
// B363): a recovery is rare and the object is refused either way.

import (
	"sync/atomic"

	"github.com/deroproject/derohe/astrobwt/astrobwtv3"
	"github.com/deroproject/derohe/block"
	"github.com/deroproject/derohe/metrics"
)

// the two verdicts the guard wraps (variables so a test can plant a recovery; a simulator chain skips block PoW)
var block_add_hf3 = Add_Complete_Block_HF3
var verify_miniblock_pow = func(bl *block.Block, mbl block.MiniBlock) bool { return chain.VerifyMiniblockPoW(bl, mbl) }

// pow_recovered_panics reads the PoW hasher's recovery counter (a variable so a test can drive it).
var pow_recovered_panics = func() uint64 { return atomic.LoadUint64(&astrobwtv3.RecoveredPanics) }

var p2p_pow_local_recovery = metrics.Set.NewCounter("p2p_pow_local_recovery_total")
var p2p_pow_local_recovery_unpenalised = metrics.Set.NewCounter("p2p_pow_local_recovery_unpenalised_total")

// pow_guarded runs verdict, which computes a PoW-dependent verdict and reports whether it refused for invalid PoW.
// It returns local = true when the refusal stands and both runs coincided with a local recovered panic.
func pow_guarded(verdict func() (pow_refused bool)) (local bool) {
	before := pow_recovered_panics()
	return pow_recheck(before, verdict(), verdict)
}

// pow_recheck is pow_guarded for a caller that already ran the first verdict: before is the counter read just before
// it, refused its outcome. verdict is run once more only when the first refusal coincided with a recovery.
func pow_recheck(before uint64, refused bool, verdict func() (pow_refused bool)) (local bool) {
	if !refused || pow_recovered_panics() == before {
		return false
	}
	p2p_pow_local_recovery.Inc()
	before = pow_recovered_panics()
	if verdict() && pow_recovered_panics() != before {
		p2p_pow_local_recovery_unpenalised.Inc()
		return true
	}
	return false
}
