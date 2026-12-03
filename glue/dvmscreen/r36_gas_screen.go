// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.

package dvmscreen

// r36 (rft B10 / B306 / B292, class CL-DVM-GAS; NON-CONSENSUS): two more hazard classes of the mempool policy and of
// GetGasEstimate, read from the DVM's own parse like the R35 classes.
//
//   - hashwork: a builtin whose work is linear in its input but whose gas is flat (SHA256, SHA3256, KECCAK256 25,000;
//     HEX, HEXDECODE 10,000; dvm/dvm_functions.go func_table) called on a line that can run more than once (a GOTO
//     cycle, or a function that recurses or is called from such a line) with an argument derived from a String the
//     contract grows itself (a String variable assigned an expression that appends to it, `LET s = s + ...`, or any
//     value derived from one). That is the R27 amplification shape: one call within the 10,000,000 compute limit
//     hashes a 1 MiB in-contract string about 400 times. The same site with an argument derived from an entrypoint
//     String parameter is a hazard only when the transaction's argument is longer than HASH_ARG_BOUND bytes
//     (Report.ParamHazards: the size is known from SCDATA at mempool entry and in the estimate).
//   - minmaxarg: MIN / MAX whose SECOND argument is statically a String (a string literal, a String variable or
//     parameter, or a builtin that returns a String). The DVM type-checks the first argument twice and never the
//     second (dvm/dvm_functions.go dvm_min / dvm_max), so the comparison panics; RunSmartContract recovers it and the
//     transaction is mined as a failed SC call whose fee is kept. Refusing it before it is pooled saves that fee.
//
// What a static screen cannot see is stated, not guessed: a String grown through STORE/LOAD (the storage gas prices
// each byte), through the in-memory map, through a user function's parameter that is not the entrypoint's, or by
// UPDATE_SC_CODE at run time; a size reached only at run time from a short argument. Blocks never pass here.

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/deroproject/derohe/dvm"
	"github.com/deroproject/derohe/rpc"
)

// HASH_ARG_BOUND is the length (bytes) above which an entrypoint String argument that reaches a flat-gas linear
// builtin on a repeated line makes the call a hazard: 400 calls (the compute limit over SHA256's 25,000 gas) of 4 KiB
// are 1.6 MB of hashing, the order of the fee's own bytes; above it the work grows with no gas.
const HASH_ARG_BOUND = 4096

// linear-work builtins priced flat (lower case, as the DVM's func_table keys)
var gasLinear = map[string]bool{"sha256": true, "sha3256": true, "keccak256": true, "hex": true, "hexdecode": true}

// builtins whose result is a String (minmaxarg: a second argument that is one of these is statically a String)
var gasStringBuiltins = map[string]bool{"sha256": true, "sha3256": true, "keccak256": true, "hex": true, "hexdecode": true,
	"itoa": true, "signer": true, "address_raw": true, "address_string": true, "substr": true, "txid": true, "scid": true,
	"blid": true, "update_sc_code": false}

// ParamSite is a linear builtin on a repeated line whose argument derives from parameter Param of entrypoint Fn.
type ParamSite struct {
	Fn, Param, Site string
}

type gasFlow struct {
	sc     *hexFlow                   // the control-flow facts (cycles, repeated functions) of the HEX analysis
	strv   map[string]map[string]bool // function -> String-typed names (parameters and DIM .. as String)
	params map[string]map[string]bool // function -> String parameter names
	grown  map[string]map[string]bool // function -> String variable grown by the contract
	pgrown map[string]map[string]bool // function -> parameter that receives a grown value
	rgrown map[string]bool            // function -> returns a grown value
	final  bool
	work   []string
	psites []ParamSite
	minmax []string
}

func (g *gasFlow) set(m map[string]map[string]bool, fn, v string) bool {
	if m[fn] == nil {
		m[fn] = map[string]bool{}
	}
	if m[fn][v] {
		return false
	}
	m[fn][v] = true
	return true
}

// carries is what toks[lo:hi] carries: a grown value, and the entrypoint String parameters it derives from. Builtins
// other than HEX, HEXDECODE and SUBSTR (first argument) answer a value whose size does not follow their input.
func (g *gasFlow) carries(fn string, n uint64, rep bool, toks []string, match []int, lo, hi int) (grown bool, ps map[string]bool) {
	ps = map[string]bool{}
	for i := lo; i < hi; {
		t := toks[i]
		if !(i+1 < hi && toks[i+1] == "(") {
			if g.grown[fn][t] || g.pgrown[fn][t] {
				grown = true
			}
			if g.params[fn][t] {
				ps[t] = true
			}
			i++
			continue
		}
		args, end := callArgs(toks, match, i, hi)
		ag := make([]bool, len(args))
		ap := make([]map[string]bool, len(args))
		for k, a := range args {
			ag[k], ap[k] = g.carries(fn, n, rep, toks, match, a[0], a[1])
		}
		name := strings.ToLower(t)
		if g.final {
			if gasLinear[name] && rep {
				anyg, anyp := false, map[string]bool{}
				for k := range args {
					anyg = anyg || ag[k]
					for p := range ap[k] {
						anyp[p] = true
					}
				}
				if anyg {
					g.work = append(g.work, fmt.Sprintf("%s: line %d %s of a String the contract grows, on a line that runs more than once", fn, n, strings.ToUpper(name)))
				} else {
					for p := range anyp {
						g.psites = append(g.psites, ParamSite{Fn: fn, Param: p, Site: fmt.Sprintf("%s: line %d %s of parameter %s, on a line that runs more than once", fn, n, strings.ToUpper(name), p)})
					}
				}
			}
			if (name == "min" || name == "max") && len(args) == 2 && g.isString(fn, toks, match, args[1][0], args[1][1]) {
				g.minmax = append(g.minmax, fmt.Sprintf("%s: line %d %s with a String second argument (the DVM never type-checks it; the call panics)", fn, n, strings.ToUpper(name)))
			}
		}
		switch {
		case name == "hex" || name == "hexdecode":
			for k := range args {
				grown = grown || ag[k]
				for p := range ap[k] {
					ps[p] = true
				}
			}
		case name == "substr": // a literal length up to HASH_ARG_BOUND bounds the result, whatever the input
			if len(args) > 0 && !(len(args) == 3 && boundedLiteral(toks[args[2][0]:args[2][1]])) {
				grown = grown || ag[0]
				for p := range ap[0] {
					ps[p] = true
				}
			}
		default:
			if callee, ok := g.sc.sc.Functions[t]; ok {
				for k := range args {
					if k < len(callee.Params) && ag[k] {
						g.set(g.pgrown, t, callee.Params[k].Name)
					}
				}
				grown = grown || g.rgrown[t]
			}
		}
		i = end
	}
	return
}

// boundedLiteral: a single decimal literal of at most HASH_ARG_BOUND.
func boundedLiteral(a []string) bool {
	if len(a) != 1 {
		return false
	}
	n, err := strconv.ParseUint(a[0], 10, 64)
	return err == nil && n <= HASH_ARG_BOUND
}

// isString: toks[lo:hi] is statically a String (a literal, a String name, or a String builtin spanning the range).
func (g *gasFlow) isString(fn string, toks []string, match []int, lo, hi int) bool {
	if hi-lo == 1 {
		t := toks[lo]
		return (len(t) >= 2 && t[0] == '"') || g.strv[fn][t]
	}
	if hi-lo >= 3 && toks[lo+1] == "(" && match[lo+1] == hi-1 {
		return gasStringBuiltins[strings.ToLower(toks[lo])]
	}
	return false
}

func (g *gasFlow) walk(fn string) (changed bool) {
	f := g.sc.sc.Functions[fn]
	for _, n := range f.LineNumbers {
		line := f.Lines[n]
		if len(line) > 1 && strings.EqualFold(line[0], "DIM") {
			if strings.EqualFold(line[len(line)-1], "String") {
				for _, v := range line[1 : len(line)-2] {
					if v != "," {
						g.set(g.strv, fn, v)
					}
				}
			}
			continue
		}
		e := exprOf(line)
		if len(e) == 0 {
			continue
		}
		rep := g.sc.cyc[fn][n] || g.sc.rep[fn]
		gr, _ := g.carries(fn, n, rep, e, matchParens(e), 0, len(e))
		switch {
		case strings.EqualFold(line[0], "LET") && len(line) >= 3:
			v := line[1]
			self := false
			if g.strv[fn][v] {
				plus, ref := false, false
				for _, t := range e {
					plus = plus || t == "+"
					ref = ref || t == v
				}
				self = plus && ref
			}
			if (gr || self) && g.strv[fn][v] && g.set(g.grown, fn, v) {
				changed = true
			}
		case strings.EqualFold(line[0], "RETURN"):
			if gr && !g.rgrown[fn] {
				g.rgrown[fn] = true
				changed = true
			}
		}
	}
	return
}

// GasHazards is the r36 analysis of a parsed contract (see the file comment): the hashwork sites, the
// parameter-fed sites and the minmaxarg sites. Pure.
func GasHazards(sc dvm.SmartContract) (work []string, psites []ParamSite, minmax []string) {
	h := &hexFlow{sc: sc, cyc: map[string]map[uint64]bool{}, rep: map[string]bool{}}
	for fn, f := range sc.Functions {
		h.cyc[fn] = cycles(f)
	}
	h.repeated()
	return gasHazards(h)
}

// initEntry is the entrypoint an install runs (dvm/simulator.go SCInstall, blockchain process_transaction_sc).
func initEntry(r Report) string {
	if r.Private {
		return "InitializePrivate"
	}
	return "Initialize"
}

// gasHazards lists the hashwork sites (always hazards), the parameter-fed sites (hazards above HASH_ARG_BOUND, see
// Report.ParamHazards) and the minmaxarg sites of a parsed contract. Sorted. Pure.
func gasHazards(h *hexFlow) (work []string, psites []ParamSite, minmax []string) {
	g := &gasFlow{sc: h, strv: map[string]map[string]bool{}, params: map[string]map[string]bool{},
		grown: map[string]map[string]bool{}, pgrown: map[string]map[string]bool{}, rgrown: map[string]bool{}}
	names := make([]string, 0, len(h.sc.Functions))
	for fn, f := range h.sc.Functions {
		names = append(names, fn)
		for _, p := range f.Params {
			if p.Type == dvm.String {
				g.set(g.strv, fn, p.Name)
				g.set(g.params, fn, p.Name)
			}
		}
	}
	sort.Strings(names)
	for i := 0; i < 64; i++ { // grown/pgrown/rgrown only grow: a fixpoint is reached
		before := fmt.Sprint(g.grown, g.pgrown, g.rgrown)
		for _, fn := range names {
			g.walk(fn)
		}
		if fmt.Sprint(g.grown, g.pgrown, g.rgrown) == before {
			break
		}
	}
	g.final = true
	for _, fn := range names {
		g.walk(fn)
	}
	dedup := func(s []string) []string {
		sort.Strings(s)
		j := 0
		for i := range s {
			if i == 0 || s[i] != s[i-1] {
				s[j] = s[i]
				j++
			}
		}
		return s[:j]
	}
	sort.Slice(g.psites, func(i, j int) bool { return g.psites[i].Site < g.psites[j].Site })
	return dedup(g.work), g.psites, dedup(g.minmax)
}

// ParamHazards lists the parameter-fed hashwork sites of entry whose argument in args is longer than HASH_ARG_BOUND.
func (r Report) ParamHazards(entry string, args rpc.Arguments) (out []string) {
	seen := map[string]bool{}
	for _, p := range r.HashParams {
		if p.Fn != entry || seen[p.Site] || !args.Has(p.Param, rpc.DataString) {
			continue
		}
		v, _ := args.Value(p.Param, rpc.DataString).(string)
		if len(v) > HASH_ARG_BOUND {
			seen[p.Site] = true
			out = append(out, fmt.Sprintf("%s (the argument is %d bytes, above %d)", p.Site, len(v), HASH_ARG_BOUND))
		}
	}
	return
}

// WithArgs is r with the parameter-fed hashwork sites of entry that args make hazards added to HashWork.
func (r Report) WithArgs(entry string, args rpc.Arguments) Report {
	if extra := r.ParamHazards(entry, args); len(extra) > 0 {
		r.HashWork = append(append([]string{}, r.HashWork...), extra...)
	}
	return r
}
