package rpc

// r35 (dero-rft B355 / B357, R35-P9; findings RPC35-01, RPC35-03, RPC35-05, RPC35-07): the RPC cost model collects
// every cost it names. Non-consensus: nothing here runs on the chain path or changes an answer's content.
//
//   - RPC35-01 over-bucket debit. charge_response (r34c INF-G4) went through abuse_table.charge, which refuses
//     (scores one point and deducts NOTHING) when the cost is more than the tokens held. A 1.8 MB GetSC answer costs
//     ~1,700 tokens and a fresh key holds at most 500, so the answer was free. The answer is already sent when its
//     bytes are known, so its cost is now a DEBIT: always subtracted, the bucket may go below zero down to
//     -ABUSE_DEBT_FLOOR_BURSTS bursts, and the key's next calls wait for the refill. rpc_response_bytes_tokens_total
//     counts the tokens actually debited (before, it counted every token due, charged or not).
//   - RPC35-03 one weight table. A cross-site page on this machine (FOREIGN_LIMIT_KEY sockets) paid foreign_cost,
//     which had no entry for GetGasEstimate, GetRandomAddress, GetSupplyAudit, SendRawTransaction or SubmitBlock (1
//     token each, a remote key pays 16/8/8/4/4), and nothing for response bytes. method_cost is now the single
//     weight (the larger of the two tables), so foreign >= remote for every method, and a foreign socket's answer
//     bytes are debited from its socket and node buckets.
//   - caller class. The handler of a remote /json_rpc call could not tell it from a local one (vendor jhttp attaches
//     the HTTP request to the bridge CLIENT context only). Remote /json_rpc bodies now go through remote_bridge,
//     whose client puts the caller's key into an envelope around the params and whose server takes it out again into
//     the handler context (caller_of). The remote bridge is also a separate jrpc2 server, so remote calls no longer
//     hold the NumCPU handler slots that local wallets, miners and explorers use (RPC35-05 capacity isolation).

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"time"

	"github.com/creachadair/jrpc2"
	"github.com/creachadair/jrpc2/jhttp"
	"golang.org/x/time/rate"

	dmetrics "github.com/deroproject/derohe/metrics"
)

// ABUSE_DEBT_FLOOR_BURSTS: a debit can take a key's bucket at most this many of its bursts below zero (a fresh key:
// -2,000 tokens = 10 s of the default rate; a trusted key: -8,000 = 40 s). Bounded so one huge answer cannot lock an
// honest key out for minutes.
const ABUSE_DEBT_FLOOR_BURSTS = 4.0

// FOREIGN_DEBT_FLOOR_BURSTS: the same bound for a foreign socket's rate.Limiter buckets.
const FOREIGN_DEBT_FLOOR_BURSTS = 4

var response_tokens_foreign = dmetrics.Set.GetOrCreateCounter(`rpc_response_bytes_tokens_foreign_total`)

// bucket_locked is the rate and burst key e refills to: the r25 (B48) fresh-key fraction for an untrusted key, the
// overflow scale for the shared overflow record. admit_items, charge and debit use the same figures. Caller holds t.mu.
func (t *abuse_table) bucket_locked(e *abuse_entry, trusted bool) (rate, burst float64) {
	rate, burst = t.rate, t.burst
	if e.overflow {
		return rate * ABUSE_OVERFLOW_SCALE, burst * ABUSE_OVERFLOW_SCALE
	}
	if !trusted {
		burst *= ABUSE_FRESH_BURST_FRAC
	}
	return rate, burst
}

// debit subtracts tokens from key's bucket (and its aggregate's, for an untrusted key) WHATEVER it holds: the work is
// done and the answer sent, so the cost is collected and the key's next admissions wait for the refill. It never
// scores (a large answer is not misbehaviour) and never refuses; it answers abuse_banned for a key that is banned now
// (the caller closes its socket) and the whole tokens actually taken from the key's own bucket.
func (t *abuse_table) debit(key string, tokens int, now time.Time) (abuse_verdict, int) {
	if tokens <= 0 || key == "" {
		return abuse_ok, 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.enabled {
		return abuse_ok, 0
	}
	e := t.entry(key, now)
	e.last_seen = now
	if now.Before(e.banned_until) {
		return abuse_banned, 0
	}
	trusted := trusted_locked(e, now)
	rate, burst := t.bucket_locked(e, trusted)
	refill(e, rate, burst, now)
	took := debt_take(e, float64(tokens), -burst*ABUSE_DEBT_FLOOR_BURSTS)
	if !trusted {
		if g := t.agg_locked(e, now); g != nil {
			gburst := t.burst * ABUSE_AGG_SCALE
			refill(g, t.rate*ABUSE_AGG_SCALE, gburst, now)
			debt_take(g, float64(tokens), -gburst*ABUSE_DEBT_FLOOR_BURSTS)
		}
	}
	return abuse_ok, int(math.Ceil(took))
}

// debt_take subtracts cost from e.tokens down to floor at most; answers what it took.
func debt_take(e *abuse_entry, cost, floor float64) float64 {
	room := e.tokens - floor
	if room <= 0 {
		return 0
	}
	if cost > room {
		cost = room
	}
	e.tokens -= cost
	return cost
}

// limiter_debit takes n tokens from a rate.Limiter whatever it holds (reservations are never cancelled, so its tokens
// go negative and the next AllowN waits), down to FOREIGN_DEBT_FLOOR_BURSTS of its burst below zero. ReserveN refuses
// any n above the burst without taking anything (vendor golang.org/x/time/rate reserveN: ok = n <= burst), which is
// the RPC35-01 defect again, so the debit is taken in burst-sized pieces. Answers the tokens taken.
func limiter_debit(l *rate.Limiter, n int, now time.Time) int {
	if l == nil || n <= 0 {
		return 0
	}
	burst := l.Burst()
	if burst <= 0 {
		return 0
	}
	floor := -float64(burst * FOREIGN_DEBT_FLOOR_BURSTS)
	took := 0
	for took < n {
		if limiter_tokens(l, now) <= floor {
			break
		}
		piece := n - took
		if piece > burst {
			piece = burst
		}
		if r := l.ReserveN(now, piece); !r.OK() {
			break
		}
		took += piece
	}
	return took
}

// limiter_tokens: the tokens l holds at now, read only when they are negative (0 otherwise). The vendored rate package
// has no TokensAt: a zero-token reservation takes nothing and its delay is -tokens/limit (reserveN).
func limiter_tokens(l *rate.Limiter, now time.Time) float64 {
	r := l.ReserveN(now, 0)
	d := r.DelayFrom(now)
	if d <= 0 {
		return 0
	}
	return -d.Seconds() * float64(l.Limit())
}

// ---- one weight table (RPC35-03) ---------------------------------------------------------------------------------

// method_cost is THE weight of one call of method, for remote keys and foreign sockets alike: the larger of
// foreign_method_cost and remote_method_cost, at least 1 (an unknown name costs 1 too).
func method_cost(method string) int {
	n := 1
	if f, ok := foreign_method_cost[method]; ok && f > n {
		n = f
	}
	if r, ok := remote_method_cost[method]; ok && r > n {
		n = r
	}
	return n
}

// charge_foreign_response debits a foreign socket's buckets (its own and, over loopback, the node-wide one) for an
// answer of n bytes, at the remote byte price (response_cost). A foreign socket with a remote key is charged on that
// key instead (observe_ws), so this is the loopback-foreign case. Answers the tokens taken from the socket's bucket.
func charge_foreign_response(c *ws_client, n int, now time.Time) int {
	if c == nil || !c.foreign || c.limiter == nil {
		return 0
	}
	cost := response_cost(n)
	if cost == 0 {
		return 0
	}
	took := limiter_debit(c.limiter, cost, now)
	limiter_debit(c.node_limiter, cost, now)
	if took > 0 {
		response_tokens_foreign.Add(took)
	}
	return took
}

// ---- caller class ------------------------------------------------------------------------------------------------

type caller_class int

const (
	caller_local   caller_class = iota // a program on this machine (loopback, no foreign Origin)
	caller_remote                      // a non-loopback client (HTTP or websocket)
	caller_foreign                     // a websocket a cross-site page opened (foreign Origin), loopback or remote
)

func (c caller_class) String() string {
	switch c {
	case caller_remote:
		return "remote"
	case caller_foreign:
		return "foreign"
	}
	return "local"
}

// caller is who a handler runs for: its class and, for a remote or remote-foreign caller, its rpc_abuse key.
type caller struct {
	class caller_class
	key   string
	ws    *ws_client // nil on the HTTP bridge
}

type caller_ctx_key struct{}
type remote_http_key struct{}

// caller_of classifies the caller of a handler. A websocket is classed by its client record; a /json_rpc call by the
// bridge it came through (remote_bridge puts a caller into the handler context); anything else (the local bridge,
// direct Go calls, tests) is local.
func caller_of(ctx context.Context) caller {
	if c := ws_client_of(ctx); c != nil {
		switch {
		case c.foreign:
			return caller{class: caller_foreign, key: c.abuse_key, ws: c}
		case c.abuse_key != "":
			return caller{class: caller_remote, key: c.abuse_key, ws: c}
		}
		return caller{class: caller_local, ws: c}
	}
	if c, ok := ctx.Value(caller_ctx_key{}).(caller); ok {
		return c
	}
	return caller{class: caller_local}
}

// charge_caller_debt debits tokens of work a handler did for its caller (r35 RPC35-07: the GetSC entries a page
// scanned without answering them). Local callers pay nothing; remote keys pay on rpc_abuse, loopback-foreign
// sockets on their limiters.
func charge_caller_debt(ctx context.Context, tokens int) int {
	if tokens <= 0 {
		return 0
	}
	c := caller_of(ctx)
	now := time.Now()
	switch {
	case c.class == caller_local:
		return 0
	case c.key != "":
		_, took := rpc_abuse.debit(c.key, tokens, now)
		return took
	case c.ws != nil && c.ws.limiter != nil:
		took := limiter_debit(c.ws.limiter, tokens, now)
		limiter_debit(c.ws.node_limiter, tokens, now)
		return took
	}
	return 0
}

// remote_envelope carries the caller's key from remote_bridge's client to its server, around the caller's params.
// Only remote_bridge's own client writes it (every request of a remote body passes encode_remote_caller), so a
// caller cannot forge it: its params are inside P.
type remote_envelope struct {
	K string          `json:"k"`
	P json.RawMessage `json:"p,omitempty"`
}

func encode_remote_caller(ctx context.Context, method string, params json.RawMessage) (json.RawMessage, error) {
	key, _ := ctx.Value(remote_http_key{}).(string)
	return json.Marshal(remote_envelope{K: key, P: params})
}

func decode_remote_caller(ctx context.Context, method string, params json.RawMessage) (context.Context, json.RawMessage, error) {
	var env remote_envelope
	if err := json.Unmarshal(params, &env); err != nil {
		return ctx, nil, err
	}
	t := time.Now()
	ctx = context.WithValue(ctx, "start_time", &t) // as options.DecodeContext (LogResponse timing)
	ctx = context.WithValue(ctx, caller_ctx_key{}, caller{class: caller_remote, key: env.K})
	return ctx, env.P, nil
}

// remote_bridge_options: the shared server options (metrics, push) without the jrpc2 built-ins (r23b), with the
// caller decoder.
func remote_bridge_options() *jrpc2.ServerOptions {
	c := *options
	c.DisableBuiltin = true
	c.DecodeContext = decode_remote_caller
	return &c
}

var remote_bridge = jhttp.NewBridge(sanitizing_assigner{d}, &jhttp.BridgeOptions{Server: remote_bridge_options(),
	Client: &jrpc2.ClientOptions{EncodeContext: encode_remote_caller}})

// serve_remote_bridge answers a non-loopback /json_rpc request through remote_bridge, its caller key attached.
func serve_remote_bridge(w http.ResponseWriter, req *http.Request, key string) {
	req = req.WithContext(context.WithValue(req.Context(), remote_http_key{}, key))
	bw := &bridge_writer{ResponseWriter: w}
	remote_bridge.ServeHTTP(bw, req)
	bw.finish()
}
