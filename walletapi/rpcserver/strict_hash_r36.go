package rpcserver

// r36 B298 / B154: every WalletHandler entry runs glue/strictparams on the request's params before jrpc2 decodes them.
// A crypto.Hash param (scid of getbalance, transfer[].scid, get_transfer_by_txid, scinvoke sc_rpc values of type H ...)
// that is not exactly 64 hex digits was decoded as its 32-byte prefix (cryptography/crypto/hash.go UnmarshalText drops
// the hex error), and an unknown sc_rpc datatype letter answered "unknown data type unknown data type" (rpc/rpc.go).
// Both are refused with -32602 naming the field. A well-formed request is decoded and served exactly as before; the
// XSWD server copies WalletHandler, so it gets the same check.

import (
	"context"
	"reflect"

	"github.com/creachadair/jrpc2"
	"github.com/creachadair/jrpc2/code"
	"github.com/creachadair/jrpc2/handler"

	"github.com/deroproject/derohe/glue/strictparams"
)

// strict_new is handler.New with the strict param check in front.
func strict_new(fn interface{}) handler.Func {
	h := handler.New(fn)
	pt := strict_params_type(fn)
	if pt == nil {
		return h
	}
	return func(ctx context.Context, req *jrpc2.Request) (interface{}, error) {
		if e := strictparams.Check(pt, []byte(req.ParamString()), nil); e != nil {
			je := &jrpc2.Error{Code: code.InvalidParams, Message: "invalid parameters: " + e.Error()}
			return nil, je.WithData(map[string]interface{}{"field": e.Field})
		}
		return h(ctx, req)
	}
}

func strict_params_type(fn interface{}) reflect.Type {
	t := reflect.TypeOf(fn)
	if t == nil || t.Kind() != reflect.Func || t.NumIn() < 2 {
		return nil
	}
	a := t.In(1)
	for a.Kind() == reflect.Ptr {
		a = a.Elem()
	}
	return a
}
