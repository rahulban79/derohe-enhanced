package rpcserver

// r34 rpc-wallet workstream (dero-game-theory-rft R34): options of the wallet's "transfer" and "scinvoke".
//
// DVM-I11 preflight (default on; "preflight": false skips it). On chain a reverting SC call keeps its fee. The playbooks
// recorded such reverts (gt_audit Settle: the size-based automatic fee was below the call's storage gas). Before any
// ring or proof work, an SC install or call is now run once in the connected daemon's simulator
// (DERO.GetGasEstimate). A failure there is refused, and so is a built tx whose fee is below the call's storage gas
// (the chain uses the fee as the storage-gas limit: dvm/sc.go, capped at config.MAX_STORAGE_GAS_ATOMIC_UNITS).
// Privacy: the estimate carries only the burns (scid + amount), never a destination, and the signer only for a
// ring of 2, where the chain reveals the signer anyway. Wallet side only: nothing the chain computes changes (D-21).
//
// INF-G5 idempotency (opt-in "idempotency_key"). A caller that retries a write after a client timeout used to get a
// second transaction. With a key, a repeat of the same request answers the first txid without building anything, and
// the same key with different params is refused. Successful sends are recorded, so a request that failed can be
// retried with the same key; r35 B360: so is an AMBIGUOUS send (the call failed after the tx was sent), as pending, and
// a retry of it answers that txid (resolved through the daemon) and never builds a second transaction. Kept in memory
// for IDEMPOTENCY_TTL and only for this wallet process.

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/deroproject/derohe/config"
	"github.com/deroproject/derohe/rpc"
)

// R34_Options are the r34 fields of transfer / scinvoke. Both are optional: absent = preflight on, no idempotency.
type R34_Options struct {
	Preflight      *bool  `json:"preflight,omitempty"`
	IdempotencyKey string `json:"idempotency_key,omitempty"`
}

// Transfer_R34_Params is the "transfer" request: the rpc package's params (unchanged, consensus-guarded) plus options.
type Transfer_R34_Params struct {
	rpc.Transfer_Params
	R34_Options
}

type transfer_options struct {
	preflight bool
	key       string
	digest    [32]byte
	err       error // R34 close: set when the options cannot be derived; transfer refuses before anything is built
}

func default_transfer_options() transfer_options { return transfer_options{preflight: true} }

// options derives the per-call options; request is what the idempotency digest covers (the request as the caller sent it).
func (o R34_Options) options(method string, request interface{}) transfer_options {
	opt := default_transfer_options()
	if o.Preflight != nil {
		opt.preflight = *o.Preflight
	}
	if o.IdempotencyKey != "" {
		b, err := json.Marshal(request)
		if err != nil { // R34 close (error-paths DF-af9cd2999d): never digest an unencoded request (two would share a key)
			opt.err = fmt.Errorf("idempotency_key: the request cannot be encoded for its digest: %w", err)
			return opt
		}
		opt.key = o.IdempotencyKey
		opt.digest = sha256.Sum256(append([]byte(method+"\x00"), b...))
	}
	return opt
}

// ---- DVM-I11 preflight ----

type preflight_result struct {
	gascompute, gasstorage uint64
}

// gas_estimator runs the estimate (a variable so a test can stand in for the daemon).
var gas_estimator = func(w *WalletContext, p rpc.GasEstimate_Params) (rpc.GasEstimate_Result, error) {
	return w.wallet.GasEstimate(p)
}

// preflight_params is the estimate request for the SC part of p (after Transfer added SC_ACTION / SC_ID / SC_CODE).
// ok is false when p carries no SC action (a plain transfer runs no contract). Pure.
func preflight_params(p rpc.Transfer_Params, ringsize uint64, self string) (est rpc.GasEstimate_Params, ok bool) {
	if !p.SC_RPC.Has(rpc.SCACTION, rpc.DataUint64) {
		return est, false
	}
	est.SC_RPC = p.SC_RPC
	est.Ringsize = ringsize
	if rpc.SC_ACTION(p.SC_RPC.Value(rpc.SCACTION, rpc.DataUint64).(uint64)) == rpc.SC_INSTALL {
		est.SC_Code = p.SC_Code
	} else {
		est.SC_ID = p.SC_ID
	}
	for _, t := range p.Transfers { // burns only: a destination never leaves the wallet
		if t.Burn > 0 {
			est.Transfers = append(est.Transfers, rpc.Transfer{SCID: t.SCID, Burn: t.Burn})
		}
	}
	if ringsize == 2 { // the chain names the signer only for a ring of 2 (blockchain/transaction_execute.go Extract_signer)
		est.Signer = self
	}
	return est, true
}

func preflight(w *WalletContext, p rpc.Transfer_Params) (*preflight_result, error) {
	ringsize := p.Ringsize
	if ringsize == 0 {
		ringsize = uint64(w.wallet.GetRingSize())
	}
	est, ok := preflight_params(p, ringsize, w.wallet.GetAddress().String())
	if !ok {
		return nil, nil
	}
	r, err := gas_estimator(w, est)
	if err != nil {
		return nil, fmt.Errorf("preflight: the SC call fails in the daemon's simulator at the tip, so on chain it would revert and keep the fee; nothing was built or sent (send \"preflight\": false to skip this check): %w", err)
	}
	return &preflight_result{gascompute: r.GasCompute, gasstorage: r.GasStorage}, nil
}

// check_fee refuses a built tx whose fee, used by the chain as the storage-gas limit, is below the storage gas the
// simulated call used. fees 0 means no limit on chain (dvm/sc.go: only gasstorage_incoming > 0 sets one).
func (g *preflight_result) check_fee(fees uint64) error {
	if g == nil || fees == 0 {
		return nil
	}
	limit := fees
	if limit > config.MAX_STORAGE_GAS_ATOMIC_UNITS {
		limit = config.MAX_STORAGE_GAS_ATOMIC_UNITS
	}
	if g.gasstorage <= limit {
		return nil
	}
	if g.gasstorage > config.MAX_STORAGE_GAS_ATOMIC_UNITS {
		return fmt.Errorf("preflight: the call needs %d storage gas, more than any tx may provide (%d); on chain it would revert with Insufficient Storage Gas and keep the fee; nothing was sent", g.gasstorage, config.MAX_STORAGE_GAS_ATOMIC_UNITS)
	}
	return fmt.Errorf("preflight: the call needs %d storage gas but the tx pays a fee of %d, which is its storage-gas limit; on chain it would revert with Insufficient Storage Gas and keep the fee; nothing was sent (pass \"fees\" of at least %d, or \"preflight\": false)", g.gasstorage, fees, g.gasstorage)
}

// ---- INF-G5 idempotency ----

const IDEMPOTENCY_TTL = time.Hour
const IDEMPOTENCY_MAX_KEYS = 4096
const IDEMPOTENCY_MAX_KEY_LEN = 128

type idem_entry struct {
	digest  [32]byte
	txid    string
	at      time.Time
	pending bool // r35 B360: the send of txid was ambiguous; a retry resolves it and never rebuilds
}

type idem_store struct {
	mu  sync.Mutex
	m   map[string]idem_entry
	now func() time.Time
}

var idempotent = &idem_store{m: map[string]idem_entry{}, now: time.Now}

// lookup answers (txid, true, nil) for a repeat of a request already sent under opt.key, and an error for a key that is
// too long or reused with other params. Callers hold the transfer lock, so a retry that arrives while the first
// request runs waits and then finds its record.
func (s *idem_store) lookup(opt transfer_options) (string, bool, error) {
	txid, ok, _, err := s.lookup_state(opt)
	return txid, ok, err
}

// lookup_state is lookup plus whether the record is pending (r35 B360: its send was ambiguous).
func (s *idem_store) lookup_state(opt transfer_options) (txid string, ok bool, pending bool, err error) {
	if opt.key == "" {
		return "", false, false, nil
	}
	if len(opt.key) > IDEMPOTENCY_MAX_KEY_LEN {
		return "", false, false, fmt.Errorf("idempotency_key longer than %d characters", IDEMPOTENCY_MAX_KEY_LEN)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e, found := s.m[opt.key]
	if !found || s.now().Sub(e.at) > IDEMPOTENCY_TTL {
		return "", false, false, nil
	}
	if e.digest != opt.digest {
		return "", false, false, fmt.Errorf("idempotency_key %q was already used for a different request (txid %s); nothing was sent", opt.key, e.txid)
	}
	return e.txid, true, e.pending, nil
}

func (s *idem_store) record(opt transfer_options, txid string) { s.put(opt, txid, false) }

// record_pending keeps the txid of an ambiguous send under the key (r35 B360), so a keyed retry answers that txid
// instead of building a second transaction.
func (s *idem_store) record_pending(opt transfer_options, txid string) { s.put(opt, txid, true) }

func (s *idem_store) put(opt transfer_options, txid string, pending bool) {
	if opt.key == "" || len(opt.key) > IDEMPOTENCY_MAX_KEY_LEN || txid == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if len(s.m) >= IDEMPOTENCY_MAX_KEYS { // drop expired records, then the oldest
		var oldest string
		for k, e := range s.m {
			if now.Sub(e.at) > IDEMPOTENCY_TTL {
				delete(s.m, k)
			} else if oldest == "" || e.at.Before(s.m[oldest].at) {
				oldest = k
			}
		}
		if len(s.m) >= IDEMPOTENCY_MAX_KEYS && oldest != "" {
			delete(s.m, oldest)
		}
	}
	s.m[opt.key] = idem_entry{digest: opt.digest, txid: txid, at: now, pending: pending}
}
