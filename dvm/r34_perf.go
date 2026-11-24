package dvm

// R34 dvm-perf (D-21 NON-CONSENSUS): memoisation of two pure functions the interpreter recomputed on every call.
//
//   DVM-P2 parseSCCached: ReadSC re-parsed the stored source on every SC_CALL (blockchain/transaction_execute.go:393).
//          ParseSmartContract is a pure function of the source string, so a successful parse is cached by source.
//   DVM-P3 parseExprCached: every LET/IF/RETURN/call line was re-parsed with go/parser.ParseExpr on every execution.
//          ParseExpr is a pure function of its input string (a fresh token.FileSet per call, so positions are the
//          same), so a successful parse is cached by the exact string it was given.
//
// Why the results are bit-identical (gas included): the cached value is what the uncached call returns for the same
// input; no consumer writes to a parsed SmartContract (only parse_function_line writes Functions/Lines, dvm.go:249,
// 262-273) or to an ast.Expr (eval and every builtin only read the nodes, dvm.go:851-1108, dvm_functions.go); gas and
// the line/eval counters are charged by the interpreter, not by the parser, so the same ConsumeGas calls happen in the
// same order. Errors are not cached (an erroring call takes the uncached path every time).
// Bounded: entries over the size caps are not cached, and a full cache is dropped wholesale (a miss only costs the
// old uncached work). Safe for concurrent use (block execution and the GetGasEstimate simulator).
//   DVM-P6 per-line expression memo: the string a LET/IF/RETURN/call line hands to the parser is a pure function of
//          that line (strings.Join of a fixed sub-slice, with or without `replacer`, the sub-slice fixed by the line's
//          own tokens), and each line has exactly one class and so exactly one parse site. The parsed tree is kept in
//          the line's slot of its Function, so a warm line skips strings.Join + replacer.Replace + the map lookup.
//   DVM-P8 line index + class: the interpreter keeps the index of the current line, so a fall-through reads
//          lines[index+1] (== Lines[LineNumbers[index+1]], built side by side by parse_function_line) instead of
//          the LinesNumberIndex + Lines map lookups; a GOTO does one LinesNumberIndex lookup (the same key set as
//          Lines). The line's class (DIM/LET/GOTO/IF/RETURN/PRINT/call, the EqualFold chain of interpret_SmartContract,
//          in the same order) is computed once per line. Same lines in the same order, same error texts, the same
//          Monitor_lines_interpreted increments, the same `goto try_again` on an empty line.
//   DVM-P9 uint64 arguments of an internal call are passed as uint64, not as fmt.Sprintf("%d") text re-read with
//          strconv.ParseUint(s, 0, 64) (the decimal text of a uint64 parses back to itself under base 0, "0"
//          included). A duplicate parameter name lets a uint64 reach a String parameter; it gets
//          strconv.FormatUint(u, 10), the text fmt.Sprintf("%d") produced. Execute_sc_function does the same for
//          SCDATA uint64 values and "value".
//   DVM-P7 memoised strings.ToLower of a builtin name (func_table lookup key): the same key, so the same entry, the
//          same Range check and the same ComputeCost charge. Bounded (r34LowerMax names).
// The side table (Function.r34) exists only for a Function built by ParseSmartContract on the R34 paths; a Function
// built any other way (a literal, a decoder) has r34 == nil and runs the legacy line stepping.
// r34Legacy restores the uncached paths everywhere; the differential tests (r34_diff_test.go) run both.

import (
	"fmt"
	"go/ast"
	"go/parser"
	"strings"
	"sync"
	"sync/atomic"
)

var r34Legacy = false // tests only: true selects the pre-R34 code paths

const (
	r34SCCacheMax     = 128     // parsed contracts
	r34SCSourceMax    = 1 << 20 // bytes of source per cached contract (a tx is at most 300 KiB, config.STARGATE_HE_MAX_TX_SIZE)
	r34SCCacheBytes   = 4 << 20 // source bytes kept before the cache is dropped (a parse allocates ~7x its source)
	r34ExprCacheMax   = 8192    // parsed expressions
	r34ExprKeyMax     = 4096    // bytes per cached expression string
	r34ExprCacheBytes = 8 << 20 // key bytes kept before the cache is dropped
	r34LowerMax       = 1024    // builtin/function names whose lower-case form is memoised
)

var r34SC = struct {
	sync.Mutex
	m     map[string]SmartContract
	bytes int
}{m: map[string]SmartContract{}}

var r34Expr = struct {
	sync.Mutex
	m     map[string]ast.Expr
	bytes int
}{m: map[string]ast.Expr{}}

func parseSCCached(src string) (SmartContract, string, error) {
	if r34Legacy || len(src) > r34SCSourceMax {
		return ParseSmartContract(src)
	}
	r34SC.Lock()
	sc, ok := r34SC.m[src]
	r34SC.Unlock()
	if ok {
		return sc, "", nil
	}
	sc, pos, err := ParseSmartContract(src)
	if err != nil {
		return sc, pos, err
	}
	r34SC.Lock()
	if len(r34SC.m) >= r34SCCacheMax || r34SC.bytes+len(src) > r34SCCacheBytes {
		r34SC.m = map[string]SmartContract{}
		r34SC.bytes = 0
	}
	r34SC.m[src] = sc
	r34SC.bytes += len(src)
	r34SC.Unlock()
	return sc, pos, nil
}

func parseExprCached(s string) (ast.Expr, error) {
	if r34Legacy || len(s) > r34ExprKeyMax {
		return parser.ParseExpr(s)
	}
	r34Expr.Lock()
	e, ok := r34Expr.m[s]
	r34Expr.Unlock()
	if ok {
		return e, nil
	}
	e, err := parser.ParseExpr(s)
	if err != nil {
		return e, err
	}
	r34Expr.Lock()
	if len(r34Expr.m) >= r34ExprCacheMax || r34Expr.bytes+len(s) > r34ExprCacheBytes {
		r34Expr.m = map[string]ast.Expr{}
		r34Expr.bytes = 0
	}
	r34Expr.m[s] = e
	r34Expr.bytes += len(s)
	r34Expr.Unlock()
	return e, nil
}

// r34ResetCaches empties the caches (tests). The per-Function slots live and die with their SmartContract.
func r34ResetCaches() {
	r34Lower.Range(func(k, _ interface{}) bool { r34Lower.Delete(k); return true })
	atomic.StoreInt64(&r34LowerN, 0)
	r34SC.Lock()
	r34SC.m = map[string]SmartContract{}
	r34SC.bytes = 0
	r34SC.Unlock()
	r34Expr.Lock()
	r34Expr.m = map[string]ast.Expr{}
	r34Expr.bytes = 0
	r34Expr.Unlock()
}

// ---- DVM-P6 / DVM-P8: the per-Function side table

type r34Func struct {
	lines [][]string     // lines[k] is Lines[LineNumbers[k]] (the same slice), appended by parse_function_line
	slots []atomic.Value // one *r34Line memo per line, allocated by seal() at End Function; shared by every copy of the Function
}

// r34Line is immutable once published; a slot only ever moves from nil to a class, then to the class plus its tree.
type r34Line struct {
	kind uint8
	expr ast.Expr
}

const (
	r34KUnset uint8 = iota
	r34KDim
	r34KLet
	r34KGoto
	r34KIf
	r34KReturn
	r34KPrint
	r34KCall
)

func (f *r34Func) seal() { f.slots = make([]atomic.Value, len(f.lines)) }

// r34Classify is the EqualFold chain of interpret_SmartContract, in its order (PRINT falls through to PRINTF's handler).
func r34Classify(w string) uint8 {
	switch {
	case strings.EqualFold(w, "DIM"):
		return r34KDim
	case strings.EqualFold(w, "LET"):
		return r34KLet
	case strings.EqualFold(w, "GOTO"):
		return r34KGoto
	case strings.EqualFold(w, "IF"):
		return r34KIf
	case strings.EqualFold(w, "RETURN"):
		return r34KReturn
	case strings.EqualFold(w, "PRINT"), strings.EqualFold(w, "PRINTF"):
		return r34KPrint
	}
	return r34KCall
}

func (i *DVM_Interpreter) r34Slot() *atomic.Value {
	if i.r34f == nil || i.IP == 0 || i.r34idx >= uint64(len(i.r34f.slots)) {
		return nil
	}
	return &i.r34f.slots[i.r34idx]
}

func (i *DVM_Interpreter) r34Kind(line []string) uint8 {
	slot := i.r34Slot()
	if slot == nil {
		return r34Classify(line[0])
	}
	if l, _ := slot.Load().(*r34Line); l != nil {
		return l.kind
	}
	k := r34Classify(line[0])
	slot.CompareAndSwap(nil, &r34Line{kind: k})
	return k
}

// r34Expr returns the memoised parse of the current line, or nil.
func (i *DVM_Interpreter) r34Expr() ast.Expr {
	if slot := i.r34Slot(); slot != nil {
		if l, _ := slot.Load().(*r34Line); l != nil {
			return l.expr
		}
	}
	return nil
}

// r34Remember memoises a successful parse of the current line (the parse is a pure function of the line).
func (i *DVM_Interpreter) r34Remember(e ast.Expr) {
	slot := i.r34Slot()
	if slot == nil {
		return
	}
	l, _ := slot.Load().(*r34Line)
	if l == nil {
		return // the class is always published first (r34Kind); without it there is nothing to attach to
	}
	if l.expr == nil {
		slot.CompareAndSwap(l, &r34Line{kind: l.kind, expr: e})
	}
}

// r34IncrementIP is incrementIP over the side table (DVM-P8). Invariant: when IP != 0, r34idx == LinesNumberIndex[IP]
// (IP is set either to LineNumbers[index] with r34idx = index, or to a GOTO target found in LinesNumberIndex; line
// numbers are never 0, and an error ends the interpreter).
func (i *DVM_Interpreter) r34IncrementIP(newip uint64) (line []string, err error) {
try_again:
	if newip == 0 { // we are simply falling through
		index := i.r34idx + 1
		if i.IP == 0 {
			index = 0 // start from first line
		}
		if uint64(len(i.f.LineNumbers)) <= index {
			err = fmt.Errorf("No lines after line number (%d) in SC %s in function %s", i.IP, i.SCID, i.f.Name)
			return
		}
		i.IP = i.f.LineNumbers[index]
		i.r34idx = index
		line = i.r34f.lines[index]
	} else { // we have a GOTO and must jump to the line numbr mentioned
		i.IP = newip
		index, ok := i.f.LinesNumberIndex[i.IP]
		if !ok {
			err = fmt.Errorf("No such line number (%d) in SC %s in function %s", i.IP, i.SCID, i.f.Name)
			return
		}
		i.r34idx = index
		line = i.r34f.lines[index]
	}
	i.State.Monitor_lines_interpreted++ // increment line interpreted

	if len(line) == 0 { // increment to next line
		goto try_again
	}
	return
}

// ---- DVM-P7: memoised lower-case builtin names

var r34Lower sync.Map // name -> strings.ToLower(name)
var r34LowerN int64   // atomic

func r34ToLower(name string) string {
	if r34Legacy {
		return strings.ToLower(name)
	}
	if v, ok := r34Lower.Load(name); ok {
		return v.(string)
	}
	l := strings.ToLower(name)
	if atomic.LoadInt64(&r34LowerN) < r34LowerMax {
		if _, loaded := r34Lower.LoadOrStore(name, l); !loaded {
			atomic.AddInt64(&r34LowerN, 1)
		}
	}
	return l
}

// r34UintArg is a uint64 entrypoint argument (DVM-P9): the value itself on the R34 paths, its fmt.Sprintf("%d") text on
// the legacy paths; runSmartContract_internal turns either into the same Variable.
func r34UintArg(u uint64) interface{} {
	if r34Legacy {
		return fmt.Sprintf("%d", u)
	}
	return u
}

// ---- test hooks (r34_diff_test.go)

// r34StripSC is sc without the side tables, for comparing a parse on the R34 paths with one on the legacy paths.
func r34StripSC(sc SmartContract) SmartContract {
	if sc.Functions == nil {
		return sc
	}
	out := SmartContract{Functions: make(map[string]Function, len(sc.Functions))}
	for k, f := range sc.Functions {
		f.r34 = nil
		out.Functions[k] = f
	}
	return out
}

// r34CheckSideTable verifies the DVM-P8 invariant of every function of a parse on the R34 paths.
func r34CheckSideTable(sc SmartContract) error {
	for name, f := range sc.Functions {
		if r34Legacy {
			if f.r34 != nil {
				return fmt.Errorf("%s: side table on the legacy paths", name)
			}
			continue
		}
		if f.r34 == nil || len(f.r34.lines) != len(f.LineNumbers) || len(f.r34.slots) != len(f.LineNumbers) {
			return fmt.Errorf("%s: side table missing or of the wrong length", name)
		}
		for k, ln := range f.LineNumbers {
			l, ok := f.Lines[ln]
			if !ok || f.LinesNumberIndex[ln] != uint64(k) || len(l) != len(f.r34.lines[k]) ||
				(len(l) > 0 && &l[0] != &f.r34.lines[k][0]) {
				return fmt.Errorf("%s: line %d (index %d) differs from the side table", name, ln, k)
			}
		}
	}
	return nil
}
