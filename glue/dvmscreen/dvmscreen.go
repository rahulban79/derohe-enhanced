// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.
// GPG: 0F39 E425 8C65 3947 702A  8234 08B2 0360 A03A 9DE8
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.

// Package dvmscreen is the node-local, NON-CONSENSUS screen of the DVM resource-bound class (R35 O-DVM-RB, rft rows
// B346-B349, child GT-B149). It reads a contract the way the DVM parses it (dvm.ParseSmartContract, exported API
// only; dvm/ is unchanged, D-21) and reports two hazard classes plus census-only facts:
//
//   - DVM-S1 (hazard): a jump (GOTO, IF .. THEN GOTO, ELSE GOTO) to a line that the parser leaves empty. The
//     interpreter's incrementIP re-enters that empty line for ever without checking the line or gas limit
//     (dvm/dvm.go incrementIP `goto try_again`; dvm/r34_perf.go r34IncrementIP keeps the behaviour).
//   - HEX chain (hazard): a HEX() whose argument is derived from a HEX() result, either along a straight-line chain
//     of HEX_CHAIN_MIN or more applications or on a line that can run more than once (see HEX_CHAIN_MIN). The data
//     path runs directly, through a variable, a user function's return value or argument, or MAPGET of a key a MAPSTORE of the contract wrote from such a
//     value; a string-literal key taints only MAPGETs of that literal). A chain through STORE/LOAD is not counted:
//     STORE charges storage gas per value byte and LOAD per ten (dvm/dvm_store.go), so the fee bounds it, while
//     variables and the in-memory map (MAPSTORE, compute cost only) are free. HEX doubles a string with no size check (dvm/dvm_functions.go dvm_hex), and the only
//     string-size cap of the interpreter is the 1 MiB check of string ADD (dvm/dvm.go evalBinaryExpr), so a chain of
//     HEX applications grows a value geometrically past that cap. A chain is flagged whether or not it sits in a
//     loop: 30 straight-line applications are enough to leave the 1 MiB cap far behind.
//   - census only: parsed empty lines, and those the parser made empty although the source line holds text after
//     its number (a comment, or a first token that starts with REM, which the parser treats as a remark and whose
//     line it truncates: dvm/dvm.go ParseSmartContract `strings.HasPrefix(txt, "REM")`).
//
// Screen (the mempool policy) refuses an SC_INSTALL whose code carries a hazard, or an SC_CALL whose entrypoint (or a
// user function it calls, transitively) in the installed code holds a hazard site (Report.ForEntry).
// It is called from glue/txcanon.Admit, the one wrapper of every Add_TX_To_Pool call that RPC SendRawTransaction and
// p2p relay make (glue/txcanon r23 entry census test), so a refused tx is neither pooled, nor relayed by this node
// (p2p relays only after its own admission succeeded), nor put in this node's block templates (templates take only
// pooled txs). Blocks never pass here: a block that carries such a tx is validated by the unchanged consensus code,
// so this node accepts exactly the blocks it accepted before. It is risk reduction for this node's pool, relay and
// templates, not a fix: a block mined elsewhere that carries a hazard tx still executes it (disclosure only, D-21).
// It also refuses an SC_INSTALL whose SCID starts with 0x3a (ColonSCID, r36 B396): such an install is mined but its
// contract tree is never committed (TestR31ValueSiteColonSCIDInstallNeverCommits pins the chain's behaviour).
// Residuals: an SC_CALL whose target is installed in the same, not yet mined block (no installed code to read), and
// a contract that rewrites itself at run time (UPDATE_SC_CODE takes a run-time string) are not seen here.
//
// Off until Attach (derod attaches at start); tests and the simulator see upstream behaviour.
package dvmscreen

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/dvm"
	"github.com/deroproject/derohe/metrics"
	"github.com/deroproject/derohe/rpc"
	"github.com/deroproject/derohe/transaction"
)

// Report is the analysis of one contract source.
type Report struct {
	ParseOK           bool                `json:"parse_ok"`
	ParseErr          string              `json:"parse_err,omitempty"`
	Functions         int                 `json:"functions"`
	Lines             int                 `json:"lines"`
	S1                []string            `json:"s1,omitempty"`        // "Function: line A jumps to empty line B"
	EmptyLines        int                 `json:"empty_lines"`         // parsed lines with no tokens
	EmptyByTruncation int                 `json:"empty_by_truncation"` // of those, source lines with text after the number
	HexCalls          int                 `json:"hex_calls"`
	HexChains         []string            `json:"hex_chains,omitempty"` // "Function: line N HEX of a HEX-derived value"
	HashWork          []string            `json:"hash_work,omitempty"`  // r36 B10/B306: flat-gas linear builtin on a grown String, repeated line
	HashParams        []ParamSite         `json:"-"`                    // r36: the same fed by an entrypoint parameter (ParamHazards)
	MinMax            []string            `json:"min_max,omitempty"`    // r36 B292: MIN / MAX with a String second argument
	Private           bool                `json:"private,omitempty"`    // r36: the contract has InitializePrivate (the install's entrypoint)
	Calls             map[string][]string `json:"-"`                    // function -> user functions it calls (ForEntry)
}

// ForEntry is r restricted to the hazard sites an SC_CALL of entrypoint can reach: those in entrypoint and in the
// user functions it calls, transitively (the DVM runs only the named entrypoint, dvm/sc.go Execute_sc_function).
// r35 verifier: the call screen refused every call of a contract with one hazardous function; on mainnet the one
// S1 contract has its S1 jumps in 2 of its 16 functions, and calls of the other 14 never reach them.
func (r Report) ForEntry(entry string) Report {
	reach := map[string]bool{entry: true}
	for stack := []string{entry}; len(stack) > 0; {
		fn := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, c := range r.Calls[fn] {
			if !reach[c] {
				reach[c] = true
				stack = append(stack, c)
			}
		}
	}
	keep := func(sites []string) (out []string) {
		for _, x := range sites {
			if i := strings.Index(x, ": "); i >= 0 && reach[x[:i]] {
				out = append(out, x)
			}
		}
		return
	}
	r.S1, r.HexChains = keep(r.S1), keep(r.HexChains)
	r.HashWork, r.MinMax = keep(r.HashWork), keep(r.MinMax) // r36
	return r
}

// Hazards lists the refusal classes of r: "dvms1" and/or "hexchain".
func (r Report) Hazards() (out []string) {
	if len(r.S1) > 0 {
		out = append(out, "dvms1")
	}
	if len(r.HexChains) > 0 {
		out = append(out, "hexchain")
	}
	if len(r.HashWork) > 0 { // r36 B10/B306
		out = append(out, "hashwork")
	}
	if len(r.MinMax) > 0 { // r36 B292
		out = append(out, "minmaxarg")
	}
	return
}

// JumpTargets returns the line numbers a parsed line can jump to, exactly as dvm/dvm.go interpret_GOTO and
// interpret_IF read them (same token positions, the same case-insensitive keywords, strconv.ParseUint base 0).
// A token that does not parse is no target (the interpreter refuses that line with an error, it does not loop).
func JumpTargets(line []string) (out []uint64) {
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

// JumpHazards lists every jump of a parsed contract whose target line exists and is empty (DVM-S1): reaching any of
// them never returns. Sorted, one "Function: line A jumps to empty line B" per jump. Pure.
func JumpHazards(sc dvm.SmartContract) (out []string) {
	for name, f := range sc.Functions {
		for _, n := range f.LineNumbers {
			for _, t := range JumpTargets(f.Lines[n]) {
				if tl, ok := f.Lines[t]; ok && len(tl) == 0 {
					out = append(out, fmt.Sprintf("%s: line %d jumps to empty line %d", name, n, t))
				}
			}
		}
	}
	sort.Strings(out)
	return
}

func isCall(toks []string, i int) bool { return i+1 < len(toks) && toks[i+1] == "(" }

// matchParens returns, for every "(" of toks, the index of its closing ")" (len(toks) when it has none). r35 verifier:
// computed once per line, so the analysis of a line is linear in its tokens (it was quadratic in the nesting depth:
// a 256 KB install of nested calls took 77 s to screen, and the screen runs before any proof is verified).
func matchParens(toks []string) []int {
	m := make([]int, len(toks))
	var open []int
	for i, t := range toks {
		switch t {
		case "(":
			open = append(open, i)
			m[i] = len(toks)
		case ")":
			if len(open) > 0 {
				m[open[len(open)-1]] = i
				open = open[:len(open)-1]
			}
		}
	}
	return m
}

// callArgs returns the argument token ranges [lo, hi) of the call whose name is toks[i] (toks[i+1] == "("), split
// at the top-level commas, and the index just past its closing parenthesis. Nested parentheses are skipped through
// match (matchParens of toks), so every token is visited at its own nesting level only.
func callArgs(toks []string, match []int, i, hi int) (args [][2]int, end int) {
	cl := match[i+1]
	if cl > hi {
		cl = hi
	}
	start := i + 2
	for j := start; j < cl; j++ {
		switch toks[j] {
		case "(":
			j = match[j]
		case ",":
			args = append(args, [2]int{start, j})
			start = j + 1
		}
	}
	if start < cl || len(args) > 0 {
		args = append(args, [2]int{start, cl})
	}
	if cl >= hi {
		return args, hi
	}
	return args, cl + 1
}

// exprOf is the expression part of a parsed line (what the interpreter evaluates).
func exprOf(line []string) []string {
	if len(line) == 0 {
		return nil
	}
	switch {
	case strings.EqualFold(line[0], "LET") && len(line) >= 3:
		return line[3:]
	case strings.EqualFold(line[0], "RETURN"), strings.EqualFold(line[0], "IF"), strings.EqualFold(line[0], "PRINT"):
		return line[1:]
	case strings.EqualFold(line[0], "DIM"), strings.EqualFold(line[0], "GOTO"):
		return nil
	}
	return line
}

// HEX_CHAIN_MIN is the chain depth (HEX applications along one data path) the screen flags: the largest string a
// contract can build is 1 MiB (the string ADD cap) and a tx argument is at most STARGATE_HE_MAX_TX_SIZE, so a chain
// of 3 is at most an 8 MiB value. On a line that can run more than once (a GOTO cycle, or a function that recurses
// or is called from such a line) the depth of a value fed back into HEX grows with every pass of the fixpoint and
// saturates at depthCap, so a growing loop is flagged, while a loop that re-derives its value from a fixed-size
// source each pass (a hash, SIGNER(), a stored value) keeps its depth and is not.
const HEX_CHAIN_MIN = 4

const depthCap = 16 // depths are clamped here, so the fixpoint is finite

type hexFlow struct {
	sc     dvm.SmartContract
	cyc    map[string]map[uint64]bool // function -> line on a GOTO cycle
	rep    map[string]bool            // function that can run more than once per call of its caller
	param  map[string]map[string]int  // function -> parameter -> HEX depth of the values passed to it
	ret    map[string]int             // function -> HEX depth of its RETURN values
	loopv  map[string]map[string]int  // function -> local assigned on a repeated line -> HEX depth
	mapKey map[string]int             // MAPSTORE string-literal key -> HEX depth of its value
	mapAny int                        // HEX depth of a value stored under a computed key
	sites  []string                   // final pass: flagged HEX sites
	final  bool
	calls  int
}

// literal returns the string literal a single-token argument holds.
func literal(a []string) (string, bool) {
	if len(a) == 1 && len(a[0]) >= 2 && a[0][0] == '"' && a[0][len(a[0])-1] == '"' {
		return a[0], true
	}
	return "", false
}

func maxi(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func depthText(d int) string {
	if d >= depthCap {
		return "unbounded (loop or recursion)"
	}
	return strconv.Itoa(d)
}

func clamp(d int) int {
	if d > depthCap {
		return depthCap
	}
	return d
}

// successors of line n of f in the interpreter's control flow (fall-through, GOTO, IF .. THEN GOTO [.. ELSE GOTO]).
func successors(f dvm.Function, idx int) (out []uint64) {
	line := f.Lines[f.LineNumbers[idx]]
	next := func() {
		if idx+1 < len(f.LineNumbers) {
			out = append(out, f.LineNumbers[idx+1])
		}
	}
	switch {
	case len(line) > 0 && strings.EqualFold(line[0], "RETURN"):
	case len(line) > 0 && strings.EqualFold(line[0], "GOTO"):
		out = append(out, JumpTargets(line)...)
	case len(line) > 0 && strings.EqualFold(line[0], "IF"):
		t := JumpTargets(line)
		out = append(out, t...)
		if len(t) < 2 {
			next()
		}
	default:
		next()
	}
	return
}

// onCycle marks every node of the graph succ that lies on a cycle (its strongly connected component has more than
// one node, or it has an edge to itself). Iterative Tarjan, linear in nodes plus edges (r35 verifier: the per-node
// search it replaces was quadratic, 3.7 s for a 20,000-line function).
func onCycle(succ [][]int) []bool {
	n := len(succ)
	out := make([]bool, n)
	idx, low, on := make([]int, n), make([]int, n), make([]bool, n)
	for i := range idx {
		idx[i] = -1
	}
	var st []int
	type frame struct{ v, e int }
	counter := 0
	for s0 := 0; s0 < n; s0++ {
		if idx[s0] >= 0 {
			continue
		}
		idx[s0], low[s0] = counter, counter
		counter++
		st, on[s0] = append(st, s0), true
		call := []frame{{s0, 0}}
		for len(call) > 0 {
			v := call[len(call)-1].v
			if e := call[len(call)-1].e; e < len(succ[v]) {
				call[len(call)-1].e++
				w := succ[v][e]
				if w == v {
					out[v] = true
				}
				if idx[w] < 0 {
					idx[w], low[w] = counter, counter
					counter++
					st, on[w] = append(st, w), true
					call = append(call, frame{w, 0})
				} else if on[w] && idx[w] < low[v] {
					low[v] = idx[w]
				}
				continue
			}
			call = call[:len(call)-1]
			if len(call) > 0 {
				if u := call[len(call)-1].v; low[v] < low[u] {
					low[u] = low[v]
				}
			}
			if low[v] == idx[v] {
				k := len(st) - 1
				for st[k] != v {
					k--
				}
				if len(st)-k > 1 {
					for _, x := range st[k:] {
						out[x] = true
					}
				}
				for _, x := range st[k:] {
					on[x] = false
				}
				st = st[:k]
			}
		}
	}
	return out
}

// cycles marks every line of f that lies on a control-flow cycle.
func cycles(f dvm.Function) map[uint64]bool {
	index := map[uint64]int{}
	for i, n := range f.LineNumbers {
		index[n] = i
	}
	succ := make([][]int, len(f.LineNumbers))
	for i := range f.LineNumbers {
		for _, t := range successors(f, i) {
			if j, ok := index[t]; ok {
				succ[i] = append(succ[i], j)
			}
		}
	}
	out := map[uint64]bool{}
	for i, c := range onCycle(succ) {
		if c {
			out[f.LineNumbers[i]] = true
		}
	}
	return out
}

// callees lists the user functions an expression calls.
func (h *hexFlow) callees(toks []string) (out []string) {
	for i, t := range toks {
		if isCall(toks, i) {
			if _, ok := h.sc.Functions[t]; ok {
				out = append(out, t)
			}
		}
	}
	return
}

// repeated marks the functions that can run more than once per call of their caller: on a call-graph cycle, or
// called from a cyclic line or from a repeated function.
func (h *hexFlow) repeated() {
	graph := map[string]map[string]bool{}
	for fn, f := range h.sc.Functions {
		graph[fn] = map[string]bool{}
		for _, n := range f.LineNumbers {
			for _, c := range h.callees(exprOf(f.Lines[n])) {
				graph[fn][c] = true
				if h.cyc[fn][n] {
					h.rep[c] = true
				}
			}
		}
	}
	names := make([]string, 0, len(graph)) // on a call-graph cycle (SCC, linear)
	for fn := range graph {
		names = append(names, fn)
	}
	sort.Strings(names)
	id := map[string]int{}
	for i, fn := range names {
		id[fn] = i
	}
	succ := make([][]int, len(names))
	for i, fn := range names {
		for c := range graph[fn] {
			succ[i] = append(succ[i], id[c])
		}
	}
	for i, c := range onCycle(succ) {
		if c {
			h.rep[names[i]] = true
		}
	}
	var stack []string // what a repeated function calls is repeated too (each function expanded once)
	for _, fn := range names {
		if h.rep[fn] {
			stack = append(stack, fn)
		}
	}
	for len(stack) > 0 {
		fn := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for c := range graph[fn] {
			if !h.rep[c] {
				h.rep[c] = true
				stack = append(stack, c)
			}
		}
	}
}

type walkEnv struct {
	fn  string
	cyc bool
	env map[string]int
}

func (h *hexFlow) read(w *walkEnv, v string) int {
	d := w.env[v]
	if w.cyc {
		d = maxi(d, h.loopv[w.fn][v])
	}
	return d
}

// depth evaluates the HEX depth of an expression's value and records what it passes to user functions and the
// in-memory map. Builtins other than HEX, HEXDECODE, SUBSTR and MAPGET return values whose size does not follow
// their input (hashes, numbers, addresses, a stored value whose bytes the storage gas pays for): depth 0.
func (h *hexFlow) depth(w *walkEnv, toks []string, n uint64) int {
	return h.depthRange(w, toks, matchParens(toks), 0, len(toks), n)
}

// depthRange is depth of toks[lo:hi], whose parentheses match maps (matchParens of the whole line).
func (h *hexFlow) depthRange(w *walkEnv, toks []string, match []int, lo, hi int, n uint64) (res int) {
	for i := lo; i < hi; {
		t := toks[i]
		if !(i+1 < hi && toks[i+1] == "(") {
			if _, ok := w.env[t]; ok || h.loopv[w.fn][t] > 0 {
				res = maxi(res, h.read(w, t))
			}
			i++
			continue
		}
		args, end := callArgs(toks, match, i, hi)
		ds := make([]int, len(args))
		for k, a := range args {
			ds[k] = h.depthRange(w, toks, match, a[0], a[1], n)
		}
		d := 0
		switch {
		case strings.EqualFold(t, "HEX"):
			a := 0
			for _, x := range ds {
				a = maxi(a, x)
			}
			if h.final {
				h.calls++
				if 1+a >= HEX_CHAIN_MIN { // a loop or recursion that feeds HEX back into HEX saturates at depthCap
					h.sites = append(h.sites, fmt.Sprintf("%s: line %d HEX chain of depth %s", w.fn, n, depthText(1+a)))
				}
			}
			d = clamp(1 + a)
		case strings.EqualFold(t, "HEXDECODE"), strings.EqualFold(t, "SUBSTR"):
			if len(ds) > 0 {
				d = ds[0]
			}
		case strings.EqualFold(t, "MAPGET"):
			d = h.mapAny
			if len(args) == 1 {
				if lit, ok := literal(toks[args[0][0]:args[0][1]]); ok {
					d = maxi(d, h.mapKey[lit])
				} else {
					for _, x := range h.mapKey {
						d = maxi(d, x)
					}
				}
			}
		case strings.EqualFold(t, "MAPSTORE"):
			if len(args) == 2 && ds[1] > 0 {
				if lit, ok := literal(toks[args[0][0]:args[0][1]]); ok {
					h.mapKey[lit] = maxi(h.mapKey[lit], ds[1])
				} else {
					h.mapAny = maxi(h.mapAny, ds[1])
				}
			}
		default:
			if callee, ok := h.sc.Functions[t]; ok {
				if h.param[t] == nil {
					h.param[t] = map[string]int{}
				}
				for k := range args {
					if k < len(callee.Params) {
						p := callee.Params[k].Name
						h.param[t][p] = maxi(h.param[t][p], ds[k])
					}
				}
				d = h.ret[t]
			}
		}
		res = maxi(res, d)
		i = end
	}
	return clamp(res)
}

// walk runs f's lines in order once.
func (h *hexFlow) walk(fn string, f dvm.Function) {
	w := &walkEnv{fn: fn, env: map[string]int{}}
	for _, p := range f.Params {
		w.env[p.Name] = h.param[fn][p.Name]
	}
	for _, n := range f.LineNumbers {
		line := f.Lines[n]
		w.cyc = h.cyc[fn][n] || h.rep[fn]
		if len(line) > 1 && strings.EqualFold(line[0], "DIM") {
			for _, v := range line[1:] {
				if v != "," && !strings.EqualFold(v, "as") {
					if _, ok := w.env[v]; !ok {
						w.env[v] = 0
					}
				}
			}
			continue
		}
		e := exprOf(line)
		if len(e) == 0 {
			continue
		}
		d := h.depth(w, e, n)
		switch {
		case strings.EqualFold(line[0], "LET"):
			w.env[line[1]] = maxi(w.env[line[1]], d)
			if w.cyc {
				if h.loopv[fn] == nil {
					h.loopv[fn] = map[string]int{}
				}
				h.loopv[fn][line[1]] = clamp(maxi(h.loopv[fn][line[1]], d))
			}
		case strings.EqualFold(line[0], "RETURN"):
			h.ret[fn] = maxi(h.ret[fn], d)
		}
	}
}

func (h *hexFlow) snapshot() string { return fmt.Sprint(h.param, h.ret, h.loopv, h.mapKey, h.mapAny) }

// HexChains lists every HEX() site that can grow a value past the HEX_CHAIN_MIN bound (see HEX_CHAIN_MIN and the
// package comment), and the number of HEX() call sites. Sorted. Pure.
func HexChains(sc dvm.SmartContract) (out []string, calls int) {
	h := &hexFlow{sc: sc, cyc: map[string]map[uint64]bool{}, rep: map[string]bool{}, param: map[string]map[string]int{},
		ret: map[string]int{}, loopv: map[string]map[string]int{}, mapKey: map[string]int{}}
	names := make([]string, 0, len(sc.Functions))
	for fn, f := range sc.Functions {
		names = append(names, fn)
		h.cyc[fn] = cycles(f)
	}
	sort.Strings(names)
	h.repeated()
	for i := 0; i < 4*depthCap+8; i++ { // monotone in clamped integers: a fixpoint is reached
		before := h.snapshot()
		for _, fn := range names {
			h.walk(fn, sc.Functions[fn])
		}
		if h.snapshot() == before {
			break
		}
	}
	h.final = true
	for _, fn := range names {
		h.walk(fn, sc.Functions[fn])
	}
	out = h.sites
	sort.Strings(out)
	j := 0 // one entry per site text
	for i := range out {
		if i == 0 || out[i] != out[i-1] {
			out[j] = out[i]
			j++
		}
	}
	return out[:j], h.calls
}

// emptyByTruncation counts parsed empty lines whose source line holds text after its number.
func emptyByTruncation(code string, sc dvm.SmartContract) (n int) {
	fn := ""
	for _, raw := range strings.Split(code, "\n") {
		f := strings.Fields(raw)
		if len(f) == 0 {
			continue
		}
		if strings.EqualFold(f[0], "Function") && len(f) >= 2 {
			name := f[1]
			if k := strings.Index(name, "("); k >= 0 {
				name = name[:k]
			}
			fn = name
			continue
		}
		if strings.EqualFold(f[0], "End") {
			fn = ""
			continue
		}
		num, err := strconv.ParseUint(f[0], 10, 64)
		if err != nil || fn == "" || len(f) < 2 {
			continue
		}
		if fun, ok := sc.Functions[fn]; ok {
			if l, ok := fun.Lines[num]; ok && len(l) == 0 {
				n++
			}
		}
	}
	return
}

// Analyze parses code with the DVM's own parser and reports every class. A panic of the parser is reported as a
// parse failure (it never escapes).
func Analyze(code string) (r Report) {
	var sc dvm.SmartContract
	var err error
	func() {
		defer func() {
			if p := recover(); p != nil {
				err = fmt.Errorf("parser panic: %v", p)
			}
		}()
		sc, _, err = dvm.ParseSmartContract(code)
	}()
	if err != nil {
		r.ParseErr = err.Error()
		return
	}
	r.ParseOK = true
	r.Functions = len(sc.Functions)
	for _, f := range sc.Functions {
		r.Lines += len(f.LineNumbers)
		for _, n := range f.LineNumbers {
			if len(f.Lines[n]) == 0 {
				r.EmptyLines++
			}
		}
	}
	r.S1 = JumpHazards(sc)
	r.HexChains, r.HexCalls = HexChains(sc)
	r.HashWork, r.HashParams, r.MinMax = GasHazards(sc) // r36 B10/B306/B292
	_, r.Private = sc.Functions["InitializePrivate"]
	r.Calls = map[string][]string{}
	for fn, f := range sc.Functions {
		for _, n := range f.LineNumbers {
			toks := exprOf(f.Lines[n])
			for i, t := range toks {
				if _, ok := sc.Functions[t]; ok && isCall(toks, i) {
					r.Calls[fn] = append(r.Calls[fn], t)
				}
			}
		}
	}
	r.EmptyByTruncation = emptyByTruncation(code, sc)
	return
}

// ---- the mempool policy

// ErrHazard is the error of a refused SC transaction (wrapped with the class and the first site).
var ErrHazard = errors.New("SC transaction refused by this node's mempool policy (DVM resource-bound class)")

// Lookup returns the installed code of scid at this node's tip (ok false: not installed or unreadable).
type Lookup func(scid crypto.Hash) (code string, ok bool)

var (
	mu          sync.Mutex
	lookup      Lookup
	cache       = map[crypto.Hash]Report{} // by Keccak256(code); dropped wholesale when full
	cacheMax    = 4096
	m_screened  = metrics.Set.GetOrCreateCounter(`mempool_sc_screened_total`)
	m_refused_1 = metrics.Set.GetOrCreateCounter(`mempool_sc_hazard_refused_total{class="dvms1"}`)
	m_refused_h = metrics.Set.GetOrCreateCounter(`mempool_sc_hazard_refused_total{class="hexchain"}`)
	// r36 (rft B396, child GT-B165): an SC_INSTALL whose SCID (= its txid, blockchain/transaction_execute.go
	// `scid := txhash`) starts with 0x3a (':') can never commit its data tree (graviton check_tree_name refuses a tree
	// name that starts with ':'); consensus still mines it and the sender loses the fee for a contract that is absent.
	m_refused_c = metrics.Set.GetOrCreateCounter(`mempool_sc_hazard_refused_total{class="colonscid"}`)
	// r36 (rft B10/B306, B292; CL-DVM-GAS): r36_gas_screen.go
	m_refused_w = metrics.Set.GetOrCreateCounter(`mempool_sc_hazard_refused_total{class="hashwork"}`)
	m_refused_m = metrics.Set.GetOrCreateCounter(`mempool_sc_hazard_refused_total{class="minmaxarg"}`)
)

// Attach turns the screen on; l reads installed code for SC_CALL screening (nil: calls are not screened, installs
// are). Detach turns it off.
func Attach(l Lookup) {
	mu.Lock()
	defer mu.Unlock()
	lookup = l
	attached = true
}

// Detach turns the screen off (tests).
func Detach() {
	mu.Lock()
	defer mu.Unlock()
	lookup, attached = nil, false
}

var attached bool

func state() (bool, Lookup) {
	mu.Lock()
	defer mu.Unlock()
	return attached, lookup
}

func analyzeCached(code string) Report {
	key := crypto.Keccak256([]byte(code))
	mu.Lock()
	r, ok := cache[key]
	mu.Unlock()
	if ok {
		return r
	}
	r = Analyze(code)
	mu.Lock()
	if len(cache) >= cacheMax {
		cache = map[crypto.Hash]Report{}
	}
	cache[key] = r
	mu.Unlock()
	return r
}

// Refusal is the error for a report with hazards (nil when it has none); counts the refusal.
func Refusal(kind string, r Report) error {
	h := r.Hazards()
	if len(h) == 0 {
		return nil
	}
	site := ""
	switch h[0] {
	case "dvms1":
		m_refused_1.Inc()
		site = r.S1[0]
	case "hexchain":
		m_refused_h.Inc()
		site = r.HexChains[0]
	case "hashwork":
		m_refused_w.Inc()
		site = r.HashWork[0]
	case "minmaxarg":
		m_refused_m.Inc()
		site = r.MinMax[0]
	}
	return fmt.Errorf("%w: %s %s: %s", ErrHazard, kind, h[0], site)
}

// ColonSCID is the refusal of an install whose SCID would start with 0x3a (r36 B396): graviton cannot create a tree
// whose name starts with ':' (vendor/github.com/deroproject/graviton/snapshot.go check_tree_name), and the upstream
// simulator re-draws such an SCID (dvm/simulator.go SCInstall), but a mined install keeps it. Refusing it here costs
// the sender nothing: the wallet rebuilds the transaction, which gives a new txid (1 in 256 txids hit this).
func ColonSCID(scid crypto.Hash) error {
	if scid[0] != 0x3a {
		return nil
	}
	m_refused_c.Inc()
	return fmt.Errorf("%w: install colonscid: the SCID (this txid) starts with 0x3a, a contract tree that cannot be committed; rebuild the transaction for a new txid", ErrHazard)
}

// Screen is the mempool policy (see the package comment): nil for every tx that is not an SC install or call, and
// for every SC tx while the screen is off.
func Screen(tx *transaction.Transaction) (err error) {
	on, l := state()
	if !on || tx == nil || tx.TransactionType != transaction.SC_TX || !tx.SCDATA.Has(rpc.SCACTION, rpc.DataUint64) {
		return nil
	}
	defer func() { // SCDATA type assertions are guarded by Has; anything else that panics leaves the tx to consensus
		if p := recover(); p != nil {
			err = nil
		}
	}()
	switch rpc.SC_ACTION(tx.SCDATA.Value(rpc.SCACTION, rpc.DataUint64).(uint64)) {
	case rpc.SC_INSTALL:
		if !tx.SCDATA.Has(rpc.SCCODE, rpc.DataString) {
			return nil
		}
		m_screened.Inc()
		r := analyzeCached(tx.SCDATA.Value(rpc.SCCODE, rpc.DataString).(string))
		r = r.WithArgs(initEntry(r), tx.SCDATA) // r36: Initialize's parameters come from the install's SCDATA
		if err := Refusal("install", r); err != nil {
			return err
		}
		return ColonSCID(tx.GetHash()) // r36 B396: after the hazard classes, so their counters keep their meaning
	case rpc.SC_CALL:
		if l == nil || !tx.SCDATA.Has(rpc.SCID, rpc.DataHash) {
			return nil
		}
		if !tx.SCDATA.Has("entrypoint", rpc.DataString) { // nothing runs (transaction_execute.go "no entrypoint provided")
			return nil
		}
		entry := tx.SCDATA.Value("entrypoint", rpc.DataString).(string)
		code, ok := l(tx.SCDATA.Value(rpc.SCID, rpc.DataHash).(crypto.Hash))
		if !ok {
			return nil
		}
		m_screened.Inc()
		if extra := analyzeCached(code).ParamHazards(entry, tx.SCDATA); len(extra) > 0 { // r36 B10/B306: argument sizes
			return Refusal("call", Report{HashWork: extra})
		}
		return Refusal("call", analyzeCached(code).ForEntry(entry))
	}
	return nil
}
