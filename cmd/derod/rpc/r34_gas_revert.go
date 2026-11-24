package rpc

// r34 DVM-I13 / INF-G7 / DVM-I12 (dero-game-theory-rft R34, rpc-wallet workstream). Estimate side only: nothing here
// runs on the chain path, writes chain state or changes what any block computes (rule D-21). The DVM is called through
// its exported API on in-memory wrappers of a freshly loaded snapshot, exactly as dvm/simulator.go does.
//
//   - A reverting GetGasEstimate answered only "Discarded knowingly" (measured on mainnet 2026-11-18, r34
//     dvm-integration §1), with no gas figure and no line. It now answers the same message followed by the
//     entrypoint, the line of the entrypoint's RETURN that refused, and the compute and storage gas used up to the
//     refusal; the same fields travel as JSON in the error's "data".
//   - DVM errors that came from a recovered panic carried a goroutine stack (dvm/dvm.go RunSmartContract "stack %s",
//     dvm/sc.go "Stack trace"); the stack is logged at V(1) and cut from the answer.
//   - Two transfers burning to one SCID: the chain credits only the LAST burn (blockchain/transaction_execute.go,
//     incoming_value[payload.SCID] = payload.BurnValue) while the estimate summed them. The estimate refuses such a
//     list (-32602) instead of answering for a tx that would not do what it says. The chain rule is not changed.

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/creachadair/jrpc2"
	"github.com/creachadair/jrpc2/code"

	"github.com/deroproject/derohe/config"
	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/dvm"
	"github.com/deroproject/derohe/rpc"
	"github.com/deroproject/graviton"
)

// GasRevert is the "data" of a GetGasEstimate error raised by the simulated call itself (after the contract parsed).
type GasRevert struct {
	Reason     string `json:"reason"`     // the DVM's error, stack removed ("Discarded knowingly" for a non-zero RETURN)
	Entrypoint string `json:"entrypoint"` // Initialize / InitializePrivate for an install
	Line       uint64 `json:"line"`       // the entrypoint's RETURN line that refused; 0 = not located
	GasCompute uint64 `json:"gascompute"` // compute gas used up to the revert
	GasStorage uint64 `json:"gasstorage"` // storage gas used up to the revert (SCDATA bytes included)
}

const r34_discarded = "Discarded knowingly"

// sanitize_dvm_error cuts a recovered goroutine stack out of a DVM error text. Pure.
func sanitize_dvm_error(msg string) string {
	cut := len(msg)
	for _, marker := range []string{" stack ", "Stack trace", "\ngoroutine ", "goroutine "} {
		if i := strings.Index(msg, marker); i >= 0 && i < cut {
			cut = i
		}
	}
	out := strings.TrimSpace(msg[:cut])
	// r34c GT-B55: dvm/dvm.go RunSmartContract wraps every recovered panic as "Recovered in function <panic>"; the
	// caller needs the panic's own text (e.g. "Insufficient Storage Gas"), not the wrapper's words
	out = strings.TrimSpace(strings.TrimPrefix(out, "Recovered in function"))
	if out == "" {
		// dvm/sc.go Execute_sc_function recovers a panic outside the interpreter (the SCDATA storage-gas charge) as
		// "Stack trace" + stack only; the gas panics are named by the frame that raised them
		switch {
		case strings.Contains(msg, "ConsumeStorageGas"):
			out = "Insufficient Storage Gas"
		case strings.Contains(msg, "ConsumeGas"):
			out = "Insufficient Gas"
		default:
			out = "internal error in the simulated call (stack logged on the node)"
		}
	}
	return out
}

func gas_revert_error(g GasRevert) error {
	data, err := json.Marshal(g)
	if err != nil { // R34 close (error-paths DF-44472cb216): the message still carries every field; Data is omitted
		data = nil
	}
	line := "line not located"
	if g.Line != 0 {
		line = fmt.Sprintf("line %d", g.Line)
	}
	return &jrpc2.Error{Code: code.SystemError, Data: data,
		Message: fmt.Sprintf("%s (entrypoint %s, %s, gascompute %d, gasstorage %d)", g.Reason, g.Entrypoint, line, g.GasCompute, g.GasStorage)}
}

// check_burns_distinct (DVM-I12, estimate side): a burning transfer must be the last transfer of its SCID. The chain
// credits the BurnValue of the LAST payload per SCID (blockchain/transaction_execute.go:307 `=`), so a second burn, or
// a later plain payment of the same SCID (BurnValue 0), leaves the earlier burn uncredited. r34c GT-B55: the later
// plain payment was not refused (the estimate then credited a burn the chain would not).
func check_burns_distinct(method string, transfers []rpc.Transfer) error {
	burned := map[crypto.Hash]bool{}
	for _, t := range transfers {
		if burned[t.SCID] {
			return refuse_input(method, "transfers", fmt.Sprintf("a burn to scid %s is followed by another transfer of that scid; the chain credits only the last one (a later payment credits 0)", t.SCID))
		}
		if t.Burn != 0 {
			burned[t.SCID] = true
		}
	}
	return nil
}

var r34_return_marker = regexp.MustCompile(`R34RETURNAT([0-9]+)`)

// return_marked_copy is sc with every RETURN line of entrypoint replaced by a marker line that the interpreter refuses
// with an error naming the line number. The copy shares nothing it changes with sc (a parsed contract may be cached by
// the node, so sc itself must never be written).
func return_marked_copy(sc dvm.SmartContract, entrypoint string) (dvm.SmartContract, bool) {
	f, ok := sc.Functions[entrypoint]
	if !ok {
		return sc, false
	}
	lines := make(map[uint64][]string, len(f.Lines))
	marked := false
	for n, l := range f.Lines {
		if len(l) > 0 && strings.EqualFold(l[0], "RETURN") {
			lines[n] = []string{"R34RETURNAT" + strconv.FormatUint(n, 10)}
			marked = true
			continue
		}
		lines[n] = l
	}
	// A fresh Function literal, not a copy of f: a parsed Function carries an unexported per-line side table
	// (dvm/r34_perf.go, DVM-P6/P8) memoised from the ORIGINAL lines, which would keep running the unmarked RETURN.
	// The literal has no side table, so the interpreter steps the marked lines on the legacy path.
	mf := dvm.Function{Name: f.Name, Params: f.Params, ReturnValue: f.ReturnValue, Lines: lines,
		LinesNumberIndex: f.LinesNumberIndex, LineNumbers: f.LineNumbers}
	fns := make(map[string]dvm.Function, len(sc.Functions))
	for k, v := range sc.Functions {
		fns[k] = v
	}
	fns[entrypoint] = mf
	out := sc
	out.Functions = fns
	return out, marked
}

// locate_revert_line replays a refused call on a fresh snapshot with the entrypoint's RETURN lines marked, and answers
// the line the replay reached. The replay runs the same code, state, SCDATA, signer, burns, height and storage limit,
// so it reaches the same RETURN; only RANDOM() (a fresh block id per simulated call, as in dvm/simulator.go) can
// make it diverge, in which case no line or a wrong one is reported (best effort, documented in RPC_METHODS.md).
func locate_revert_line(state_version uint64, height uint64, scid crypto.Hash, entrypoint string, signer [33]byte, incoming map[crypto.Hash]uint64, scdata rpc.Arguments, fees uint64, install_code string) (line uint64) {
	defer func() {
		if r := recover(); r != nil {
			line = 0
		}
	}()
	ss, err := chain.Store.Balance_store.LoadSnapshot(state_version)
	if err != nil {
		return 0
	}
	meta, err := ss.GetTree(config.SC_META)
	if err != nil {
		return 0
	}
	var sc dvm.SmartContract
	if install_code != "" {
		if sc, _, err = dvm.ParseSmartContract(install_code); err != nil {
			return 0
		}
		rand.Read(scid[:]) // as Simulator.SCInstall: a fresh id, never starting with ':' (0x3a)
		for scid[0] == 0x3a {
			scid[0] = byte(time.Now().UnixNano())
		}
	} else {
		var found bool
		if _, sc, found = dvm.ReadSC(&dvm.Tree_Wrapper{Tree: meta, Entries: map[string][]byte{}}, dvm.Wrapped_tree(map[crypto.Hash]*graviton.Tree{}, ss, scid), scid); !found {
			return 0
		}
	}
	marked, ok := return_marked_copy(sc, entrypoint)
	if !ok {
		return 0
	}
	cache := map[crypto.Hash]*graviton.Tree{}
	w_sc_tree := &dvm.Tree_Wrapper{Tree: meta, Entries: map[string][]byte{}}
	w_sc_data_tree := dvm.Wrapped_tree(cache, ss, scid)
	if install_code != "" { // as Simulator.SCInstall: the code key is written before Initialize runs
		w_sc_data_tree.Put(dvm.SC_Code_Key(scid), dvm.Variable{Type: dvm.String, ValueString: install_code}.MarshalBinaryPanic())
	}
	var blid crypto.Hash
	in := map[crypto.Hash]uint64{}
	for k, v := range incoming {
		in[k] = v
	}
	_, _, err = dvm.Execute_sc_function(w_sc_tree, w_sc_data_tree, scid, height, height, uint64(time.Now().Unix()), blid, scid, marked, entrypoint, 1, 0, signer, in, scdata, fees, true)
	if err == nil {
		return 0
	}
	if m := r34_return_marker.FindStringSubmatch(err.Error()); m != nil {
		if n, perr := strconv.ParseUint(m[1], 10, 64); perr == nil { // R34 close (DF-b13715b9e5): an overflow is "not located"
			line = n
		}
	}
	return line
}

// estimate_failure turns the simulator's error into GetGasEstimate's answer: a GasRevert error for a failure of the
// call itself, the sanitized error otherwise (no contract, no entrypoint, parse error).
func estimate_failure(err error, gascompute, gasstorage uint64, entrypoint string, locate func() uint64) error {
	if err == nil {
		return nil
	}
	reason := sanitize_dvm_error(err.Error())
	if reason != err.Error() {
		logger.V(1).Info("GetGasEstimate: simulated call failed with a recovered panic", "err", err.Error())
	}
	if gascompute == 0 && gasstorage == 0 && !strings.HasPrefix(reason, r34_discarded) { // failed before running
		return fmt.Errorf("%s", reason)
	}
	g := GasRevert{Reason: reason, Entrypoint: entrypoint, GasCompute: gascompute, GasStorage: gasstorage}
	if strings.HasPrefix(reason, r34_discarded) && locate != nil {
		g.Line = locate()
	}
	return gas_revert_error(g)
}
