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
//     method refuses every further estimate (the node itself, its chain and its other methods are unaffected).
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
	"sort"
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
// interpret_IF read them (same token positions, the same case-insensitive keywords, strconv.ParseUint base 0).
// A token that does not parse is no target (the interpreter refuses that line with an error, it does not loop).
func jump_targets(line []string) (out []uint64) {
	if len(line) == 0 {
		return nil
	}
	parse := func(s string) {
		if n, err := strconv.ParseUint(s, 0, 64); err == nil && n != 0 {
			out = append(out, n)
		}
	}
	switch {
	case strings.EqualFold(line[0], "GOTO"):
		if len(line) == 2 {
			parse(line[1])
		}
	case strings.EqualFold(line[0], "IF"):
		l := line[1:]
		if len(l) >= 4 && strings.EqualFold(l[len(l)-3], "THEN") && strings.EqualFold(l[len(l)-2], "GOTO") {
			parse(l[len(l)-1])
		} else if len(l) >= 7 && strings.EqualFold(l[len(l)-6], "THEN") && strings.EqualFold(l[len(l)-5], "GOTO") &&
			strings.EqualFold(l[len(l)-3], "ELSE") && strings.EqualFold(l[len(l)-2], "GOTO") {
			parse(l[len(l)-4])
			parse(l[len(l)-1])
		}
	}
	return
}

// dvms1_jump_hazards lists every jump of a parsed contract whose target line exists and is empty (DVM-S1): reaching
// any of them never returns. Sorted, one "Function: line A jumps to empty line B" per jump. Pure.
func dvms1_jump_hazards(sc dvm.SmartContract) (out []string) {
	for name, f := range sc.Functions {
		for _, n := range f.LineNumbers {
			for _, t := range jump_targets(f.Lines[n]) {
				if tl, ok := f.Lines[t]; ok && len(tl) == 0 {
					out = append(out, fmt.Sprintf("%s: line %d jumps to empty line %d", name, n, t))
				}
			}
		}
	}
	sort.Strings(out)
	return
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
	return nil
}

// screen_installed refuses a call estimate of an installed contract that holds a DVM-S1 jump.
func screen_installed(sc dvm.SmartContract) error {
	if atomic.LoadInt32(&estimate_screen_off) == 1 {
		return nil
	}
	if h := dvms1_jump_hazards(sc); len(h) > 0 {
		return refuse_dvms1("scid", h)
	}
	return nil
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
func estimate_bounded(ctx context.Context, sim func() (r gas_estimate_out)) gas_estimate_out {
	deadline, max := estimate_limits()
	if n := atomic.LoadInt64(&estimate_runaway); n >= max {
		estimate_capacity_refused.Inc()
		return gas_estimate_out{err: &jrpc2.Error{Code: code.SystemError,
			Message: fmt.Sprintf("estimate refused: %d simulated calls are still running past the %v deadline on this node", n, deadline)}}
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
		return o
	case <-timer.C:
		why = fmt.Sprintf("simulated call exceeded the %v estimate deadline", deadline)
		estimate_deadline_total.Inc()
	case <-ctx.Done():
		why = "estimate cancelled: " + ctx.Err().Error()
	}
	atomic.AddInt64(&estimate_runaway, 1)
	go func() { <-ch; atomic.AddInt64(&estimate_runaway, -1) }()
	estimate_runaway_log.Do(func() {
		logger.Info("WARNING: GetGasEstimate abandoned a simulation that did not end in time; it keeps one core busy until it returns", "deadline", deadline.String(), "runaway_max", max)
	})
	return gas_estimate_out{err: &jrpc2.Error{Code: code.SystemError, Message: why}}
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
