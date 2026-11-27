package rpc

// r35 (dero-rft B356, R35-P9; findings RPC35-02, RPC35-10, BC-07): no host-local detail in an answer to a caller that
// is not this machine's own program. Non-consensus: answers are filtered on the RPC side only; blockchain/ is not
// touched (its verification recovers still put "Stack Trace" + debug.Stack() into the error they return; the cut is
// done here, where that error becomes a reply).
//
//   - RPC35-02: DERO.GetSyncInfo served p2p_nat.gateway (the LAN router), external_ip/external_port (the operator's
//     public address) and the probe answers to every caller, and a cross-site page could read them over
//     ws://127.0.0.1/ws. GetPeerInfo already refuses such callers (peer IPs). Those fields are now left out for
//     remote and foreign callers (caller_of, r35_rpc_cost.go); mode, active, protocol, renewals, failures and the
//     verdict stay (the "is my node reachable" answer), and error/warning texts lose any address or path.
//   - RPC35-10: rpc_internal_error answers the panic value, GetSC "NOT AVAILABLE err: <store error>", estimate and
//     state-read errors wrap the store's error. An os.PathError names the datadir (the home path). Every error a
//     remote or foreign caller receives now passes sanitize_remote_text: absolute paths become "<path>", addresses
//     "<addr>", and a recovered stack is cut. The full text is logged on the node.
//   - BC-07: blockchain/transaction_verify.go recovers a verifier panic as "Stack Trace <debug.Stack()>" and
//     SendRawTransaction wrapped it into its reply. The reply now ends where the stack begins, for every caller (the
//     stack is logged here once, and counted in rpc_reply_stack_cut_total).

import (
	"context"
	"errors"
	"net"
	"regexp"
	"strings"

	"github.com/creachadair/jrpc2"
	"github.com/creachadair/jrpc2/code"
	"github.com/creachadair/jrpc2/handler"

	dmetrics "github.com/deroproject/derohe/metrics"
	"github.com/deroproject/derohe/p2p/nat"
)

var (
	remote_error_sanitized = dmetrics.Set.GetOrCreateCounter(`rpc_remote_error_sanitized_total`)
	reply_stack_cut        = dmetrics.Set.GetOrCreateCounter(`rpc_reply_stack_cut_total`)
	syncinfo_nat_redacted  = dmetrics.Set.GetOrCreateCounter(`rpc_syncinfo_nat_redacted_total`)
)

// stack_markers: where a recovered goroutine stack starts in an error text (transaction_verify.go "Stack Trace %s",
// dvm "Stack trace", a raw debug.Stack() "goroutine N [running]:").
var stack_markers = []string{"Stack Trace", "Stack trace", "stack trace", "goroutine "}

// cut_stack answers msg up to the first stack marker (trimmed) and whether it cut anything. Pure.
func cut_stack(msg string) (string, bool) {
	cut := len(msg)
	for _, m := range stack_markers {
		if i := strings.Index(msg, m); i >= 0 && i < cut {
			cut = i
		}
	}
	if cut == len(msg) {
		return msg, false
	}
	out := strings.TrimRight(strings.TrimSpace(msg[:cut]), " :'")
	if out == "" {
		out = "internal error"
	}
	return out + " (stack logged on the node)", true
}

// abs_path_re: a Unix absolute path of at least two segments, a ~/ path, or a Windows drive path. A JSON-RPC method
// name ("/json_rpc"), hex, and "a/b" inside a word do not match (a path starts the text or follows a delimiter).
var abs_path_re = regexp.MustCompile(`(?:~|[A-Za-z]:\\|(?:^|[\s'"(=:])/)[^\s'"():]*[/\\][^\s'"():]*`)

// addr_candidate_re: a token that may be an IP address (optionally bracketed, optionally :port); each candidate is
// confirmed with net.ParseIP, so a time "12:30:45" or a cursor "5:ab" is left alone.
var addr_candidate_re = regexp.MustCompile(`\[?[0-9A-Fa-f]*[.:][0-9A-Fa-f.:%]*[0-9A-Fa-f]\]?(?::\d{1,5})?`)

// is_ip_token reports whether a candidate is an IP address, with or without brackets and a port.
func is_ip_token(m string) bool {
	h := m
	if host, _, err := net.SplitHostPort(m); err == nil {
		h = host
	}
	h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	if i := strings.IndexByte(h, '%'); i >= 0 { // zone
		h = h[:i]
	}
	return net.ParseIP(h) != nil
}

// sanitize_remote_text cuts a stack and replaces absolute paths and IP addresses. Pure.
func sanitize_remote_text(msg string) string {
	out, _ := cut_stack(msg)
	out = abs_path_re.ReplaceAllStringFunc(out, func(m string) string {
		// keep the delimiter the match started with (the regexp consumes one before "/")
		if len(m) > 0 && strings.ContainsRune(" \t\n'\"(=:", rune(m[0])) {
			return m[:1] + "<path>"
		}
		return "<path>"
	})
	return addr_candidate_re.ReplaceAllStringFunc(out, func(m string) string {
		if is_ip_token(m) {
			return "<addr>"
		}
		return m
	})
}

// sanitize_error is err as a remote or foreign caller may see it: the same JSON-RPC code and data, the message
// through sanitize_remote_text. An unchanged text answers err itself.
func sanitize_error(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	var je *jrpc2.Error
	if errors.As(err, &je) {
		msg = je.Message
	}
	clean := sanitize_remote_text(msg)
	if clean == msg {
		return err
	}
	remote_error_sanitized.Inc()
	logger.V(1).Info("RPC error text sanitized for a remote/cross-site caller", "err", err.Error())
	if je != nil {
		return &jrpc2.Error{Code: je.Code, Message: clean, Data: je.Data}
	}
	return &jrpc2.Error{Code: code.FromError(err), Message: clean}
}

// sanitizing wraps a handler so its error reaches a remote or foreign caller sanitized. nil stays nil.
func sanitizing(h jrpc2.Handler) jrpc2.Handler {
	if h == nil {
		return nil
	}
	return handler.Func(func(ctx context.Context, req *jrpc2.Request) (interface{}, error) {
		v, err := h.Handle(ctx, req)
		if err != nil {
			return v, sanitize_error(err)
		}
		return v, nil
	})
}

// sanitizing_assigner is the method table of remote_bridge and of remote/foreign websockets: next's handlers, their
// errors sanitized.
type sanitizing_assigner struct{ next dummyassigner }

func (s sanitizing_assigner) Assign(ctx context.Context, method string) jrpc2.Handler {
	return sanitizing(s.next.Assign(ctx, method))
}

func (s sanitizing_assigner) Names() []string { return s.next.Names() }

// remote_text is msg for ctx's caller: unchanged for a local caller, sanitized otherwise (GetSC's per-key
// "NOT AVAILABLE err: ..." values are answers, not errors, so the handler filters them itself).
func remote_text(ctx context.Context, msg string) string {
	if caller_of(ctx).class == caller_local {
		return msg
	}
	return sanitize_remote_text(msg)
}

// redact_nat leaves out what locates the operator (gateway, external address and port, probe answers) and cleans the
// error and warning texts. Mode, active, protocol, internal port, lifetime, renewals, failures and verdict stay. Pure.
func redact_nat(st nat.Status) nat.Status {
	st.Gateway, st.ExternalIP, st.ExternalPort, st.Probe = "", "", 0, nil
	st.Error, st.Warning = sanitize_remote_text(st.Error), sanitize_remote_text(st.Warning)
	return st
}

// syncinfo_for_caller applies the caller-class filter to a GetSyncInfo answer (in place).
func syncinfo_for_caller(ctx context.Context, r *GetSyncInfo_Result) {
	if caller_of(ctx).class == caller_local {
		return
	}
	syncinfo_nat_redacted.Inc()
	r.NAT = redact_nat(r.NAT)
}

// reply_without_stack is SendRawTransaction's refusal text with a recovered verifier stack cut (BC-07); the stack is
// logged here, at V(1), once per reply.
func reply_without_stack(msg string) string {
	out, cut := cut_stack(msg)
	if cut {
		reply_stack_cut.Inc()
		logger.V(1).Info("SendRawTransaction: verifier stack cut from the reply", "err", msg)
	}
	return out
}
