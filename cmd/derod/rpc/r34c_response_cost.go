package rpc

// r34c INF-G4 (dero-game-theory-rft GT-B55, proposal in gametheory/research/r34/infra-go.md): a remote caller's cost
// was the flat method weight, whatever the answer held. One ~200-byte GetSC variables:true request answered 1.8 MB of
// the name service's state for weight 2 (measured, infra-go.md INF-G4). A remote answer now pays for its bytes past
// RESPONSE_FREE_BYTES: one bucket token per RESPONSE_BYTES_PER_TOKEN, charged after the answer through the existing
// rpc_abuse.charge (r24_rpcws.go), so the caller's NEXT calls wait for the bucket. The charge is on the remote paths
// only (serve_remote_json_rpc and observe_ws); loopback and the cross-site key never reach it, the answer itself is
// unchanged, and nothing a block computes depends on it.

import (
	"time"

	dmetrics "github.com/deroproject/derohe/metrics"
)

const (
	RESPONSE_FREE_BYTES      = 64 << 10 // a wallet refresh, an explorer page or a game contract's GetSC fits
	RESPONSE_BYTES_PER_TOKEN = 1 << 10  // 1.8 MB = ~1,700 tokens = ~8.5 s of the default 200 tokens/s
)

var response_tokens_charged = dmetrics.Set.GetOrCreateCounter(`rpc_response_bytes_tokens_total`)

// response_cost is the extra tokens an answer of n bytes costs a remote caller (0 up to RESPONSE_FREE_BYTES). Pure.
func response_cost(n int) int {
	if n <= RESPONSE_FREE_BYTES {
		return 0
	}
	return (n - RESPONSE_FREE_BYTES + RESPONSE_BYTES_PER_TOKEN - 1) / RESPONSE_BYTES_PER_TOKEN
}

// charge_response charges key for an answer of n bytes (abuse_ok when nothing is due or the guard is off).
// r35 RPC35-01: the cost is a DEBIT (abuse_table.debit, r35_rpc_cost.go). Through charge, a cost above the tokens held
// was refused and nothing deducted, so a 1.8 MB answer (~1,700 tokens) was free for any key holding fewer; and the
// counter counted the tokens due, charged or not. It now counts the tokens taken, once.
func charge_response(key string, n int, now time.Time) (abuse_verdict, time.Duration) {
	c := response_cost(n)
	if c == 0 || key == "" {
		return abuse_ok, 0
	}
	v, took := rpc_abuse.debit(key, c, now)
	if took > 0 {
		response_tokens_charged.Add(took)
	}
	return v, 0
}
