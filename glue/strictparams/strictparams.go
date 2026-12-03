// Package strictparams is a strict pre-check of JSON-RPC parameters, run by the daemon (cmd/derod/rpc) and the wallet
// (walletapi/rpcserver) handler wrappers before jrpc2 decodes the params into the handler's typed struct.
//
// r36 B298: crypto.Hash.UnmarshalText (cryptography/, consensus-listed, unchanged) drops the hex decoder's error, and
// hex.DecodeString returns the bytes it decoded before the error, so "<64 hex digits>zz" (or 65 hex digits) decodes as
// its 32-byte prefix: every crypto.Hash-typed parameter (scid of GetEncryptedBalance, GetRandomAddress, wallet
// transfer / scinvoke / getbalance ...) accepted a value the caller did not send. The check walks the handler's param
// TYPE (so no field list can miss a crypto.Hash field: nested structs, slices, pointers and embedded structs are all
// followed) and refuses any crypto.Hash value that is not exactly 64 hex digits. String-typed hash parameters that a
// handler parses with crypto.HashHexToHash (which maps a bad value to the zero hash) are named per param type by the
// caller in Extra and get the same check when non-empty.
//
// r36 B154: rpc.Argument.UnmarshalJSON (rpc/, consensus-listed, unchanged: the guard has no error-text class) answers
// an unknown datatype letter as "unknown data type unknown data type". The walk refuses it first, naming the letter.
//
// Nothing here is consensus-visible: it only refuses a request earlier, with -32602, that the handler would otherwise
// have run on a value the caller did not send.
package strictparams

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
)

var hash_type = reflect.TypeOf(crypto.Hash{})
var argument_type = reflect.TypeOf(rpc.Argument{})

// known_datatypes are the letters rpc.Argument.UnmarshalJSON decodes (rpc/rpc.go, its switch on raw.DataType).
var known_datatypes = map[rpc.DataType]bool{rpc.DataString: true, rpc.DataInt64: true, rpc.DataUint64: true,
	rpc.DataFloat64: true, rpc.DataHash: true, rpc.DataAddress: true, rpc.DataTime: true}

// Error names the parameter path and why it was refused.
type Error struct {
	Field  string
	Reason string
}

func (e *Error) Error() string { return fmt.Sprintf("field %s: %s", e.Field, e.Reason) }

// Extra lists, per param struct type, the json names of string (or []string) fields holding a hex hash.
type Extra map[reflect.Type][]string

const max_echo = 16

func bounded(s string) string {
	if len(s) > max_echo {
		return s[:max_echo] + "..."
	}
	return s
}

// IsHex64 reports whether s is exactly 64 hex digits.
func IsHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

func hash_reason(s string) string {
	if len(s) != 64 {
		return fmt.Sprintf("%d characters, want 64 hex digits", len(s))
	}
	return "not hex, want 64 hex digits"
}

// Check returns nil when params (the raw JSON of a request) hold no malformed hash and no unknown Argument datatype
// for the param type t. Params that are not JSON, or whose shape does not match t, return nil: jrpc2's own decode
// answers those exactly as before.
func Check(t reflect.Type, params []byte, extra Extra) *Error {
	if t == nil || len(bytes.TrimSpace(params)) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(params))
	dec.UseNumber()
	var v interface{}
	if dec.Decode(&v) != nil {
		return nil
	}
	return walk(t, v, "", extra, 0)
}

const max_depth = 32

func join(path, name string) string {
	if path == "" {
		return name
	}
	return path + "." + name
}

func walk(t reflect.Type, v interface{}, path string, extra Extra, depth int) *Error {
	if depth > max_depth || v == nil {
		return nil
	}
	for t.Kind() == reflect.Ptr {
		t = t.Elem()
	}
	switch {
	case t == hash_type:
		s, ok := v.(string)
		if !ok {
			return nil // not a JSON string: UnmarshalText is not reached; jrpc2 answers the type error
		}
		if !IsHex64(s) {
			return &Error{Field: path, Reason: hash_reason(s)}
		}
		return nil
	case t == argument_type:
		m, ok := v.(map[string]interface{})
		if !ok {
			return nil
		}
		for k, dv := range m {
			if !strings.EqualFold(k, "datatype") {
				continue
			}
			if s, ok := dv.(string); ok && !known_datatypes[rpc.DataType(s)] {
				return &Error{Field: join(path, "datatype"), Reason: fmt.Sprintf("unknown data type %q", bounded(s))}
			}
		}
		if dv, ok := m["value"]; ok && m["datatype"] == string(rpc.DataHash) {
			if s, ok := dv.(string); ok && !IsHex64(s) {
				return &Error{Field: join(path, "value"), Reason: hash_reason(s)}
			}
		}
		return nil
	}
	switch t.Kind() {
	case reflect.Struct:
		m, ok := v.(map[string]interface{})
		if !ok {
			return nil
		}
		fields := json_fields(t)
		hexnames := extra[t]
		for k, fv := range m {
			f, ok := lookup(fields, k)
			if !ok {
				continue
			}
			p := join(path, f.name)
			if contains(hexnames, f.name) {
				if e := check_hex_strings(fv, p); e != nil {
					return e
				}
				continue
			}
			if e := walk(f.typ, fv, p, extra, depth+1); e != nil {
				return e
			}
		}
	case reflect.Slice, reflect.Array:
		a, ok := v.([]interface{})
		if !ok {
			return nil
		}
		for i, ev := range a {
			if e := walk(t.Elem(), ev, fmt.Sprintf("%s[%d]", path, i), extra, depth+1); e != nil {
				return e
			}
		}
	case reflect.Map:
		m, ok := v.(map[string]interface{})
		if !ok {
			return nil
		}
		for k, ev := range m {
			if e := walk(t.Elem(), ev, join(path, bounded(k)), extra, depth+1); e != nil {
				return e
			}
		}
	}
	return nil
}

// check_hex_strings checks a string or a list of strings named in Extra; the empty string is left to the handler
// (GetBlock takes either hash or height).
func check_hex_strings(v interface{}, path string) *Error {
	switch x := v.(type) {
	case string:
		if x != "" && !IsHex64(x) {
			return &Error{Field: path, Reason: hash_reason(x)}
		}
	case []interface{}:
		for i, ev := range x {
			if s, ok := ev.(string); ok && !IsHex64(s) {
				return &Error{Field: fmt.Sprintf("%s[%d]", path, i), Reason: hash_reason(s)}
			}
		}
	}
	return nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

type field struct {
	name string
	typ  reflect.Type
}

// json_fields is the struct's json field set as encoding/json sees it: tag names, exported fields, and the fields of
// untagged embedded structs promoted.
func json_fields(t reflect.Type) []field {
	var out []field
	for i := 0; i < t.NumField(); i++ {
		sf := t.Field(i)
		tag := sf.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name := strings.Split(tag, ",")[0]
		if sf.Anonymous && name == "" {
			et := sf.Type
			for et.Kind() == reflect.Ptr {
				et = et.Elem()
			}
			if et.Kind() == reflect.Struct {
				out = append(out, json_fields(et)...)
				continue
			}
		}
		if !sf.IsExported() {
			continue
		}
		if name == "" {
			name = sf.Name
		}
		out = append(out, field{name: name, typ: sf.Type})
	}
	return out
}

// lookup matches a JSON key to a field as encoding/json does: an exact name first, then a case-insensitive one.
func lookup(fields []field, k string) (field, bool) {
	for _, f := range fields {
		if f.name == k {
			return f, true
		}
	}
	for _, f := range fields {
		if strings.EqualFold(f.name, k) {
			return f, true
		}
	}
	return field{}, false
}
