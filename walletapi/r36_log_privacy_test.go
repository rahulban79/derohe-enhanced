package walletapi

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
	"testing"
)

// r36 (B375): the wallet's debug logs carry no account address. wallet_transfer.go logged the random ring member it
// sends a 0 transfer to ("random_address", k) at V(3); a shared debug log then named an account of the ring. Every
// logger call in the wallet's transfer and transaction-building files may give an address-like key only as a length
// (a len(...) value under a key ending in "_len").
func TestR36WalletLogsAddressLengthOnly(t *testing.T) {
	for _, f := range []string{"wallet_transfer.go", "transaction_build.go"} {
		fs := token.NewFileSet()
		file, err := parser.ParseFile(fs, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || (sel.Sel.Name != "Info" && sel.Sel.Name != "Error") {
				return true
			}
			first := 1 // logr: Info(msg, k, v, ...), Error(err, msg, k, v, ...): keys start after the message
			if sel.Sel.Name == "Error" {
				first = 2
			}
			for i := first; i+1 < len(call.Args); i += 2 {
				lit, ok := call.Args[i].(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					continue
				}
				key, _ := strconv.Unquote(lit.Value)
				k := strings.ToLower(key)
				if !(strings.Contains(k, "address") || strings.Contains(k, "destination") || k == "addr") {
					continue
				}
				v, isCall := call.Args[i+1].(*ast.CallExpr)
				isLen := isCall && func() bool { id, ok := v.Fun.(*ast.Ident); return ok && id.Name == "len" }()
				if !strings.HasSuffix(k, "_len") || !isLen {
					t.Errorf("%s: logger key %q is not a len(...) under a *_len key", fs.Position(lit.Pos()), key)
				}
			}
			return true
		})
	}
}
