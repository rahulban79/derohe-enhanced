package rpcserver

// r34 INF-G7 (dero-game-theory-rft R34, rpc-wallet): every wallet RPC handler answered a recovered panic with
// fmt.Errorf("panic occured. stack trace %s", debug.Stack()), handing any authenticated or loopback caller the full
// goroutine stack (build paths, internal state). The stack now goes to the wallet log at ERROR with a short random id,
// and the caller gets only the method and that id.

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"runtime/debug"

	"github.com/deroproject/derohe/globals"
)

// handler_panic_log is the log sink (a variable so a test can capture it).
var handler_panic_log = func(r interface{}, method, id string, stack []byte) {
	globals.Logger.WithName("wallet-rpc").Error(fmt.Errorf("%v", r), "wallet RPC handler recovered a panic", "method", method, "id", id, "stack", string(stack))
}

// HandlerPanic is handler_panic for the XSWD dispatcher (r35 B359 WA-02): the stack goes to the log, the caller gets
// the method and an id.
func HandlerPanic(method string, r interface{}) error { return handler_panic(method, r) }

func handler_panic(method string, r interface{}) error {
	var b [6]byte
	id := "000000000000" // a failed random read still answers without the stack (the id is only a log key)
	if _, err := rand.Read(b[:]); err == nil {
		id = hex.EncodeToString(b[:])
	}
	handler_panic_log(r, method, id, debug.Stack())
	return fmt.Errorf("internal error in %s (id %s); the details are in the wallet log", method, id)
}
