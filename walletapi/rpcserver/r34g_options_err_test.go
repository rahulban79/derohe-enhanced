package rpcserver

import (
	"context"
	"strings"
	"testing"

	"github.com/deroproject/derohe/rpc"
)

// R34 close (2026-11-22, error-paths DF-af9cd2999d): an idempotency key over a request that cannot be encoded is
// refused before anything is built; the digest is never taken over empty bytes (two such requests would share a key).
func TestR34gOptionsUnencodableRequestRefused(t *testing.T) {
	opt := R34_Options{IdempotencyKey: "k1"}.options("transfer", map[string]interface{}{"bad": make(chan int)})
	if opt.err == nil || !strings.Contains(opt.err.Error(), "idempotency_key") {
		t.Fatalf("an unencodable request got options without an error: %+v", opt)
	}
	if opt.key != "" || opt.digest != [32]byte{} {
		t.Fatalf("a refused request still carries a key / digest: %q %x", opt.key, opt.digest)
	}
	if _, err := transfer(context.Background(), rpc.Transfer_Params{}, opt); err == nil || err != opt.err {
		t.Fatalf("transfer did not refuse with the options error: %v", err)
	}
	ok := R34_Options{IdempotencyKey: "k1"}.options("transfer", rpc.Transfer_Params{})
	if ok.err != nil || ok.key != "k1" || ok.digest == [32]byte{} {
		t.Fatalf("an encodable request lost its key / digest: %+v", ok)
	}
}
