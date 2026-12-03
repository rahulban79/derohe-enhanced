// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.
// GPG: 0F39 E425 8C65 3947 702A  8234 08B2 0360 A03A 9DE8
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.

package rpc

// r36 B298 / B154: typed_new runs glue/strictparams on the request's params before the jrpc2 decode. A crypto.Hash
// value that is not exactly 64 hex digits (cryptography/crypto/hash.go UnmarshalText keeps the decoded prefix of
// "<64 hex>zz"), a malformed string hash of GetBlock / GetBlockHeaderByHash / GetTransaction (crypto.HashHexToHash
// maps it to the zero hash; GetBlock then served the block at `height`), or an unknown rpc.Argument datatype letter
// (rpc/rpc.go answers "unknown data type unknown data type") is refused with -32602 naming the field. Nothing here is
// consensus-visible; a well-formed request is decoded and served exactly as before.

import (
	"reflect"

	"github.com/creachadair/jrpc2"
	"github.com/creachadair/jrpc2/code"

	"github.com/deroproject/derohe/glue/strictparams"
	"github.com/deroproject/derohe/metrics"
	"github.com/deroproject/derohe/rpc"
)

// strict_hash_strings are the string-typed hash params (crypto.Hash-typed ones are found from the type itself).
var strict_hash_strings = strictparams.Extra{
	reflect.TypeOf(rpc.GetBlock_Params{}):             {"hash"},
	reflect.TypeOf(rpc.GetBlockHeaderByHash_Params{}): {"hash"},
	reflect.TypeOf(rpc.GetTransaction_Params{}):       {"txs_hashes"},
}

var rpc_strict_hash_refused = metrics.Set.GetOrCreateCounter(`rpc_strict_param_refused_total`)

// strict_params_error is the -32602 for params that fail the strict check, nil when they pass.
func strict_params_error(pt reflect.Type, params []byte) error {
	if pt == nil {
		return nil
	}
	if e := strictparams.Check(pt, params, strict_hash_strings); e != nil {
		rpc_strict_hash_refused.Inc()
		je := &jrpc2.Error{Code: code.InvalidParams, Message: "invalid parameters: " + e.Error()}
		return je.WithData(map[string]interface{}{"field": e.Field})
	}
	return nil
}
