package rpc

// r34 GT-B46 / GT-B55 (dero-game-theory-rft R34): bounds on the work one DERO.GetGasEstimate can make the node do.
// Estimate side only: nothing here runs on the chain path, writes chain state or changes what any block computes
// (rule D-21; dvm/ is untouched). The DVM is reached only through its exported API, as before.
//
//   - DVM-S1 (CONSENSUS class, disclosure gametheory/research/r34/dvm-s1-disclosure.md): a jump (GOTO, IF .. THEN
//     GOTO, ELSE GOTO) to a line that holds only its number makes the interpreter's incrementIP re-enter the same
//     empty line for ever (dvm/dvm.go incrementIP `goto try_again`, dvm/r34_perf.go r34IncrementIP: no gas and no
//     line limit is checked inside that loop). Through GetGasEstimate SC_Code (or SC_ID of a contract that carries
//     such a jump) one request pinned one node core for ever. The estimate now (1) refuses, before simulating, any
//     contract whose parsed lines hold such a jump (dvms1_jump_hazards: the same tokens and the same
//     strconv.ParseUint(.., 0, 64) the interpreter uses), and (2) runs the simulation under a wall-clock deadline
//     (estimate_deadline) as a backstop for any other non-terminating path. A goroutine cannot be killed in Go: a
//     simulation that passes its deadline keeps running, so at most estimate_runaway_max may be abandoned before the
//     method refuses every further estimate. r35 (B346, DVM35-10): an abandoned simulation is NOT harmless to the
//     node: it keeps one core and every byte it allocates until it returns, and a Go out-of-memory is fatal to the
//     whole process (not a recoverable panic), so the deadline bounds the caller's wait, not the node's cost. The
//     r35 bounds below are what limit that cost.
//   - r35 (B346 / GT-B149, the DVM resource-bound class): (1) a contract with a HEX chain (a HEX() of a value derived
//     from a HEX() result: HEX doubles a string with no size check, past the 1 MiB cap that only string ADD enforces)
//     is refused before it is simulated, like DVM-S1 (glue/dvmscreen, the same screen the mempool policy runs);
//     (2) sc_code is bounded by STARGATE_HE_MAX_TX_SIZE before it is decoded or parsed (an install tx cannot carry
//     more), and sc_code with scid is refused (it took the install path without SC_ACTION); (3) the screen runs
//     inside the deadline; (4) at most estimate_runaway_max simulations run at once, counting abandoned ones,
//     each holding a reservation taken atomically (compare-and-swap) before the simulation starts, so concurrent
//     callers can no longer all pass the runaway check together (check-then-act); see estimate_reserve (RPC35-05,
//     B357: remote callers get at most estimate_nonlocal_slots and never the last one). A full table answers -32029.
//   - GT-B55: a refused estimate re-ran the call once more to locate the refusing RETURN (locate_revert_line, up to
//     the 10M compute limit again). The replay now draws on one node-wide budget (estimate_replay_rate/s, burst
//     estimate_replay_burst, one at a time); when it is spent the answer carries line 0 ("line not located"), the
//     gas figures are unchanged. The budget is node-wide because the /json_rpc bridge does not carry the caller's
//     address into the handler's context (vendor jhttp bridge.go:115 attaches the request to the CLIENT context
//     only), so the handler cannot tell a remote caller from a local one; remote callers already pay
//     remote_method_cost 16 per call (rpc_abuse.go).

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/creachadair/jrpc2"
	"github.com/creachadair/jrpc2/code"
	"golang.org/x/time/rate"

	"github.com/deroproject/derohe/config"
	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/dvm"
	"github.com/deroproject/derohe/glue/dvmscreen"
	dmetrics "github.com/deroproject/derohe/metrics"
	"github.com/deroproject/derohe/rpc"
	"github.com/deroproject/graviton"
)

const (
	ESTIMATE_DEADLINE_DEFAULT = 5 * time.Second // the slowest honest estimate measured is far below (r34 sim: < 0.2 s)
	ESTIMATE_DEADLINE_MIN     = 100 * time.Millisecond
	ESTIMATE_DEADLINE_MAX     = 60 * time.Second
	ENV_ESTIMATE_DEADLINE_MS  = "DERO_ESTIMATE_DEADLINE_MS"
	ESTIMATE_RUNAWAY_MAX      = 4 // abandoned simulations before GetGasEstimate refuses every call
	ESTIMATE_REPLAY_RATE      = 4 // locate_revert_line replays per second, node-wide
	ESTIMATE_REPLAY_BURST     = 8
)

// variables (not constants) so a test can lower them; read under estimate_guard_mu
var (
	estimate_guard_mu    sync.Mutex
	estimate_deadline    = estimate_deadline_from_env(os.Getenv)
	estimate_runaway_max = int64(ESTIMATE_RUNAWAY_MAX)
	estimate_replay      = rate.NewLimiter(ESTIMATE_REPLAY_RATE, ESTIMATE_REPLAY_BURST)
	estimate_replay_busy int32     // one replay at a time
	estimate_screen_off  int32     // test only (atomic, 1 = off): lets the real DVM-S1 hang reach the deadline backstop
	estimate_runaway     int64     // simulations still running after their deadline (atomic)
	estimate_runaway_log sync.Once // one WARNING line per process
)

var (
	estimate_s1_refused       = dmetrics.Set.GetOrCreateCounter(`rpc_estimate_dvms1_refused_total`)
	estimate_deadline_total   = dmetrics.Set.GetOrCreateCounter(`rpc_estimate_deadline_total`)
	estimate_capacity_refused = dmetrics.Set.GetOrCreateCounter(`rpc_estimate_capacity_refused_total`)
	estimate_replay_skipped   = dmetrics.Set.GetOrCreateCounter(`rpc_estimate_replay_skipped_total`)
	estimate_hex_refused      = dmetrics.Set.GetOrCreateCounter(`rpc_estimate_hexchain_refused_total`)
	_                         = dmetrics.Set.NewGauge(`rpc_estimate_runaway`, func() float64 { return float64(atomic.LoadInt64(&estimate_runaway)) })
)

// estimate_deadline_from_env reads DERO_ESTIMATE_DEADLINE_MS (clamped to 100 ms .. 60 s; default 5 s). Pure on getenv.
func estimate_deadline_from_env(getenv func(string) string) time.Duration {
	v := strings.TrimSpace(getenv(ENV_ESTIMATE_DEADLINE_MS))
	if v == "" {
		return ESTIMATE_DEADLINE_DEFAULT
	}
	ms, err := strconv.ParseInt(v, 10, 64)
	if err != nil || ms <= 0 {
		return ESTIMATE_DEADLINE_DEFAULT
	}
	d := time.Duration(ms) * time.Millisecond
	if d < ESTIMATE_DEADLINE_MIN {
		return ESTIMATE_DEADLINE_MIN
	}
	if d > ESTIMATE_DEADLINE_MAX {
		return ESTIMATE_DEADLINE_MAX
	}
	return d
}

// jump_targets returns the line numbers a parsed line can jump to, exactly as dvm/dvm.go interpret_GOTO and
// interpret_IF read them. r35: the shared non-consensus screen (glue/dvmscreen) holds the one copy.
func jump_targets(line []string) []uint64 { return dvmscreen.JumpTargets(line) }

// dvms1_jump_hazards lists every jump of a parsed contract whose target line exists and is empty (DVM-S1).
// r35: glue/dvmscreen.JumpHazards, shared with the mempool policy.
func dvms1_jump_hazards(sc dvm.SmartContract) []string { return dvmscreen.JumpHazards(sc) }

// hex_chain_hazards lists every HEX() of a HEX-derived value (r35 B346, glue/dvmscreen.HexChains).
func hex_chain_hazards(sc dvm.SmartContract) []string { h, _ := dvmscreen.HexChains(sc); return h }

// refuse_hexchain is the -32602 answer for a contract with a HEX chain (r35 B346).
func refuse_hexchain(kind string, hazards []string) error {
	estimate_hex_refused.Inc()
	more := ""
	if len(hazards) > 1 {
		more = fmt.Sprintf(" (and %d more)", len(hazards)-1)
	}
	return refuse_input("GetGasEstimate", kind, fmt.Sprintf("contract not simulated: %s%s; HEX doubles a string with no size bound in this DVM (DVM resource-bound class)", hazards[0], more))
}

// refuse_dvms1 is the -32602 answer for a contract with a DVM-S1 jump (kind "sc_code" for an install, "scid" for a
// call of an installed contract).
func refuse_dvms1(kind string, hazards []string) error {
	estimate_s1_refused.Inc()
	more := ""
	if len(hazards) > 1 {
		more = fmt.Sprintf(" (and %d more)", len(hazards)-1)
	}
	return refuse_input("GetGasEstimate", kind, fmt.Sprintf("contract not simulated: %s%s; a jump to an empty line never returns in this DVM (DVM-S1)", hazards[0], more))
}

// screen_install refuses an install estimate whose code holds a DVM-S1 jump. A source that does not parse is left to
// the simulator, which answers its parse error as before.
func screen_install(code string) error {
	if atomic.LoadInt32(&estimate_screen_off) == 1 {
		return nil
	}
	sc, _, err := dvm.ParseSmartContract(code)
	if err != nil {
		return nil
	}
	if h := dvms1_jump_hazards(sc); len(h) > 0 {
		return refuse_dvms1("sc_code", h)
	}
	if h := hex_chain_hazards(sc); len(h) > 0 { // r35 B346
		return refuse_hexchain("sc_code", h)
	}
	return screen_gas("sc_code", sc) // r36 B10/B306/B292
}

// screen_installed refuses a call estimate of an installed contract that holds a DVM-S1 jump.
func screen_installed(sc dvm.SmartContract) error {
	if atomic.LoadInt32(&estimate_screen_off) == 1 {
		return nil
	}
	if h := dvms1_jump_hazards(sc); len(h) > 0 {
		return refuse_dvms1("scid", h)
	}
	if h := hex_chain_hazards(sc); len(h) > 0 { // r35 B346
		return refuse_hexchain("scid", h)
	}
	return screen_gas("scid", sc) // r36 B10/B306/B292
}

// screen_installed_scid reads the contract a call estimate names (SC_RPC SCID) from the estimate's own snapshot and
// screens it. A contract that is not found or does not parse is left to the simulator, which answers as before.
func screen_installed_scid(ss *graviton.Snapshot, args rpc.Arguments) (err error) {
	defer func() { // dvm.Wrapped_tree panics on a store error; the simulator then answers that error as before
		if r := recover(); r != nil {
			err = nil
		}
	}()
	scid, ok := args.Value(rpc.SCID, rpc.DataHash).(crypto.Hash)
	if !ok || scid.IsZero() || scid[0] == ':' {
		return nil
	}
	meta, err := ss.GetTree(config.SC_META)
	if err != nil {
		return nil
	}
	_, sc, found := dvm.ReadSC(&dvm.Tree_Wrapper{Tree: meta, Entries: map[string][]byte{}}, dvm.Wrapped_tree(map[crypto.Hash]*graviton.Tree{}, ss, scid), scid)
	if !found {
		return nil
	}
	return screen_installed(sc)
}

func estimate_limits() (time.Duration, int64) {
	estimate_guard_mu.Lock()
	defer estimate_guard_mu.Unlock()
	return estimate_deadline, estimate_runaway_max
}

// estimate_bounded runs sim on its own goroutine and answers its result, or an error once the deadline (or ctx)
// ends first. An abandoned simulation is counted in estimate_runaway until it returns.
//
// r35 RPC35-05 (dero-rft B357): admission is a reservation taken atomically BEFORE the simulation starts. Before, the
// cap was check-then-act (a plain load of estimate_runaway at entry, the increment only after a deadline fired), so
// any number of concurrent callers passed the check and more than estimate_runaway_max simulations could be
// abandoned. Now every running or abandoned simulation holds one of estimate_runaway_max reservations (CAS), so at
// most that many can ever be abandoned; and remote and cross-site callers may hold at most estimate_nonlocal_slots of
// them and never the last one, so local wallets always keep one. A caller refused only because the slots are held by RUNNING simulations
// gets -32029 (RPC_CODE_RATE_LIMITED, retry_after_ms: back off and retry); a node whose abandoned simulations fill the
// cap answers code.SystemError as before.
func estimate_bounded(ctx context.Context, sim func() (r gas_estimate_out)) gas_estimate_out {
	deadline, max := estimate_limits()
	if n := atomic.LoadInt64(&estimate_runaway); n >= max {
		estimate_capacity_refused.Inc()
		return gas_estimate_out{err: &jrpc2.Error{Code: code.SystemError,
			Message: fmt.Sprintf("estimate refused: %d simulated calls are still running past the %v deadline on this node", n, deadline)}}
	}
	nonlocal := caller_of(ctx).class != caller_local
	release, err := estimate_reserve(max, nonlocal, deadline)
	if err != nil {
		return gas_estimate_out{err: err}
	}
	ch := make(chan gas_estimate_out, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				ch <- gas_estimate_out{err: rpc_internal_error(r)}
			}
		}()
		ch <- sim()
	}()
	timer := time.NewTimer(deadline)
	defer timer.Stop()
	var why string
	select {
	case o := <-ch:
		release()
		return o
	case <-timer.C:
		why = fmt.Sprintf("simulated call exceeded the %v estimate deadline", deadline)
		estimate_deadline_total.Inc()
	case <-ctx.Done():
		why = "estimate cancelled: " + ctx.Err().Error()
	}
	atomic.AddInt64(&estimate_runaway, 1)
	go func() { <-ch; atomic.AddInt64(&estimate_runaway, -1); release() }() // the reservation is held until it returns
	estimate_runaway_log.Do(func() {
		logger.Info("WARNING: GetGasEstimate abandoned a simulation that did not end in time; it keeps one core busy until it returns", "deadline", deadline.String(), "runaway_max", max)
	})
	return gas_estimate_out{err: &jrpc2.Error{Code: code.SystemError, Message: why}}
}

// estimate_reserved: simulations running or abandoned (each holds a reservation until its goroutine returns);
// estimate_reserved_nonlocal: the part of them run for remote or cross-site callers. Both atomic.
var estimate_reserved, estimate_reserved_nonlocal int64

var estimate_busy_refused = dmetrics.Set.GetOrCreateCounter(`rpc_estimate_busy_refused_total`)

var _ = dmetrics.Set.NewGauge(`rpc_estimate_reserved`, func() float64 { return float64(atomic.LoadInt64(&estimate_reserved)) })

// estimate_nonlocal_slots: the reservations remote and cross-site callers may hold together: a quarter of the cores
// (the RPC35-05 proposal), at least 1. They also never take the last of the max reservations (estimate_reserve), so a
// local caller always finds one while remote estimates run.
func estimate_nonlocal_slots() int64 {
	n := int64(runtime.NumCPU() / 4)
	if n < 1 {
		n = 1
	}
	return n
}

// cas_reserve adds one to *p if it stays <= limit (atomic: no check-then-act window).
func cas_reserve(p *int64, limit int64) bool {
	for {
		n := atomic.LoadInt64(p)
		if n >= limit {
			return false
		}
		if atomic.CompareAndSwapInt64(p, n, n+1) {
			return true
		}
	}
}

// estimate_reserve takes one simulation reservation (and a non-local one for a remote/foreign caller). The answer's
// release must run exactly once, when the simulation's goroutine has returned.
func estimate_reserve(max int64, nonlocal bool, deadline time.Duration) (release func(), err error) {
	busy := func(what string, held int64) error {
		estimate_busy_refused.Inc()
		return (&jrpc2.Error{Code: RPC_CODE_RATE_LIMITED, Message: fmt.Sprintf("estimate busy: %d simulated calls %s are running on this node; retry later", held, what)}).
			WithData(retry_data{retry_ms(deadline / 10)})
	}
	limit := max
	if nonlocal {
		lim := estimate_nonlocal_slots()
		if !cas_reserve(&estimate_reserved_nonlocal, lim) {
			return nil, busy("for remote or cross-site callers", lim)
		}
		limit = max - 1 // the last reservation is a local caller's
	}
	if !cas_reserve(&estimate_reserved, limit) {
		if nonlocal {
			atomic.AddInt64(&estimate_reserved_nonlocal, -1)
		}
		return nil, busy("in all", limit)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			atomic.AddInt64(&estimate_reserved, -1)
			if nonlocal {
				atomic.AddInt64(&estimate_reserved_nonlocal, -1)
			}
		})
	}, nil
}

// estimate_replay_admit takes one replay from the node-wide budget (false: skip the replay, answer line 0).
func estimate_replay_admit() (release func(), ok bool) {
	if !atomic.CompareAndSwapInt32(&estimate_replay_busy, 0, 1) {
		estimate_replay_skipped.Inc()
		return nil, false
	}
	estimate_guard_mu.Lock()
	l := estimate_replay
	estimate_guard_mu.Unlock()
	if !l.Allow() {
		atomic.StoreInt32(&estimate_replay_busy, 0)
		estimate_replay_skipped.Inc()
		return nil, false
	}
	return func() { atomic.StoreInt32(&estimate_replay_busy, 0) }, true
}

// bounded_locate wraps a locate_revert_line closure with the replay budget.
func bounded_locate(locate func() uint64) func() uint64 {
	return func() uint64 {
		release, ok := estimate_replay_admit()
		if !ok {
			return 0
		}
		defer release()
		return locate()
	}
}
