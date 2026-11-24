// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.
// GPG: 0F39 E425 8C65 3947 702A  8234 08B2 0360 A03A 9DE8

package dvmobs

// R34 W34-11 (CRIT-11, D-21 non-consensus): per-SCID SC execution metrics. The r31 sc_* families count executions
// node-wide; a game operator could not see on /metrics how many calls, reverts and how much gas ONE contract took.
// The "dvm outcome" line already carries the tx's SCDATA (SC_ID for a call) and txid (the SCID of an install), so the
// per-contract view needs no chain change.
//
// Cardinality is bounded, because SC_ID is chosen by whoever sends a tx:
//   - an SCID gets its own label only when it is on the operator's watch list (DERO_SC_METRICS_SCIDS) or when one of
//     its executions SUCCEEDED (a success proves the contract is installed) while fewer than MaxAuto SCIDs were
//     auto-admitted (DERO_SC_METRICS_MAX_SCIDS, default 32, 0..1024); everything else is counted under scid="other";
//   - an entrypoint gets its own label only after a successful call of a tracked SCID, when it is a plain identifier
//     of at most 64 bytes, and while the SCID has fewer than MaxEntrypoints (32); otherwise entrypoint="other".
// Worst case series count: (MaxAuto + len(watch) + 1) x (4 + len(Reasons) + 2 + 2 x (MaxEntrypoints + 1)).
// Counters are looked up once per (scid, label) and cached; one outcome costs one mutex and a few map lookups.
//
// r34c GT-B55, auto-admit slots are first come, first served, and anyone can take them: one successful install
// (any contract whose Initialize returns 0) or one successful call of any installed contract takes a slot, so
// MaxAuto cheap junk installs fill every slot for the life of the process, and later contracts are counted under
// scid="other". This is a visibility loss, not a cost:
//   - the series count stays within the bound above (TestR34cSCIDAutoSlotsJunkFill);
//   - WATCHED SCIDs are never displaced (a watched SCID does not use an auto slot);
//   - node-wide sc_* counts (r31) are unchanged.
// An operator who needs a contract on /metrics lists it in DERO_SC_METRICS_SCIDS; the slots reset only on a derod
// restart. Also r34c: sc_scid_tracked is exported only while Default's tracker is enabled (SetTracker).

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/VictoriaMetrics/metrics"

	dmetrics "github.com/deroproject/derohe/metrics"
	"github.com/deroproject/derohe/rpc"
)

const (
	DefaultMaxAutoSCIDs = 32
	MaxAutoSCIDsLimit   = 1024
	MaxWatchSCIDs       = 64
	MaxEntrypoints      = 32
	maxEntrypointLen    = 64
	OtherLabel          = "other"
	InstallEntrypoint   = "_install" // installs run Initialize or InitializePrivate; the line does not say which
	EnvMaxSCIDs         = "DERO_SC_METRICS_MAX_SCIDS"
	EnvWatchSCIDs       = "DERO_SC_METRICS_SCIDS"
)

// TrackerConfig bounds the per-SCID families.
type TrackerConfig struct {
	MaxAuto int      // SCIDs admitted on their first successful execution (0: none)
	Watch   []string // SCIDs always tracked (64 lowercase hex each)
}

// Enabled: false means the per-SCID families export nothing at all.
func (c TrackerConfig) Enabled() bool { return c.MaxAuto > 0 || len(c.Watch) > 0 }

// ConfigFromEnv reads DERO_SC_METRICS_MAX_SCIDS and DERO_SC_METRICS_SCIDS (comma separated). Invalid values are
// skipped and reported in problems; the result is always within the limits. Pure on getenv.
func ConfigFromEnv(getenv func(string) string) (c TrackerConfig, problems []string) {
	c.MaxAuto = DefaultMaxAutoSCIDs
	if v := strings.TrimSpace(getenv(EnvMaxSCIDs)); v != "" {
		n, err := strconv.Atoi(v)
		switch {
		case err != nil || n < 0:
			problems = append(problems, fmt.Sprintf("%s=%q is not a count 0..%d, using %d", EnvMaxSCIDs, v, MaxAutoSCIDsLimit, DefaultMaxAutoSCIDs))
		case n > MaxAutoSCIDsLimit:
			problems = append(problems, fmt.Sprintf("%s=%d above the limit, using %d", EnvMaxSCIDs, n, MaxAutoSCIDsLimit))
			c.MaxAuto = MaxAutoSCIDsLimit
		default:
			c.MaxAuto = n
		}
	}
	seen := map[string]bool{}
	for _, s := range strings.Split(getenv(EnvWatchSCIDs), ",") {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" || seen[s] {
			continue
		}
		if !validSCID(s) {
			problems = append(problems, fmt.Sprintf("%s: %q is not a 64-hex SCID, skipped", EnvWatchSCIDs, s))
			continue
		}
		if len(c.Watch) >= MaxWatchSCIDs {
			problems = append(problems, fmt.Sprintf("%s: more than %d SCIDs, the rest skipped", EnvWatchSCIDs, MaxWatchSCIDs))
			break
		}
		seen[s] = true
		c.Watch = append(c.Watch, s)
	}
	return
}

func validSCID(s string) bool {
	if len(s) != 64 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func validEntrypoint(s string) bool {
	if len(s) == 0 || len(s) > maxEntrypointLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (i > 0 && c >= '0' && c <= '9') {
			continue
		}
		return false
	}
	return true
}

type epStats struct{ ok, err *metrics.Counter }

type scidStats struct {
	label               string
	callOK, callErr     [2]*metrics.Counter // [0] invoke, [1] install
	gasC, gasS          *metrics.Counter
	revert              map[string]*metrics.Counter
	eps                 map[string]*epStats
	epOther             *epStats
	admittedEntrypoints int
}

// Tracker attributes SC outcomes to bounded per-SCID label sets. Safe for concurrent use.
type Tracker struct {
	mu    sync.Mutex
	cfg   TrackerConfig
	watch map[string]bool
	stats map[string]*scidStats // tracked SCIDs (watched and auto-admitted)
	auto  int                   // auto-admitted so far
	other *scidStats
}

// NewTracker returns a tracker for cfg (the limits of ConfigFromEnv are applied again here).
func NewTracker(cfg TrackerConfig) *Tracker {
	if cfg.MaxAuto < 0 {
		cfg.MaxAuto = 0
	}
	if cfg.MaxAuto > MaxAutoSCIDsLimit {
		cfg.MaxAuto = MaxAutoSCIDsLimit
	}
	t := &Tracker{cfg: cfg, watch: map[string]bool{}, stats: map[string]*scidStats{}}
	for _, s := range cfg.Watch {
		s = strings.ToLower(s)
		if validSCID(s) && len(t.watch) < MaxWatchSCIDs {
			t.watch[s] = true
		}
	}
	return t
}

// Tracked returns how many SCIDs carry their own label right now (watched ones count once they executed).
func (t *Tracker) Tracked() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.stats)
}

func newStats(label string) *scidStats {
	s := &scidStats{label: label, revert: map[string]*metrics.Counter{}, eps: map[string]*epStats{}}
	for i, kind := range []string{"invoke", "install"} {
		s.callOK[i] = dmetrics.Set.GetOrCreateCounter(fmt.Sprintf(`sc_scid_calls_total{scid=%q,kind=%q,result="ok"}`, label, kind))
		s.callErr[i] = dmetrics.Set.GetOrCreateCounter(fmt.Sprintf(`sc_scid_calls_total{scid=%q,kind=%q,result="error"}`, label, kind))
	}
	s.gasC = dmetrics.Set.GetOrCreateCounter(fmt.Sprintf(`sc_scid_gas_compute_total{scid=%q}`, label))
	s.gasS = dmetrics.Set.GetOrCreateCounter(fmt.Sprintf(`sc_scid_gas_storage_total{scid=%q}`, label))
	s.epOther = newEP(label, OtherLabel)
	return s
}

func newEP(scid, ep string) *epStats {
	return &epStats{
		ok:  dmetrics.Set.GetOrCreateCounter(fmt.Sprintf(`sc_scid_entrypoint_calls_total{scid=%q,entrypoint=%q,result="ok"}`, scid, ep)),
		err: dmetrics.Set.GetOrCreateCounter(fmt.Sprintf(`sc_scid_entrypoint_calls_total{scid=%q,entrypoint=%q,result="error"}`, scid, ep)),
	}
}

func (s *scidStats) revertCounter(reason string) *metrics.Counter {
	c := s.revert[reason]
	if c == nil {
		c = dmetrics.Set.GetOrCreateCounter(fmt.Sprintf(`sc_scid_reverts_total{scid=%q,reason=%q}`, s.label, reason))
		s.revert[reason] = c
	}
	return c
}

// Observe records one SC outcome. scid "" (unknown) counts under "other"; reason is used only when failed.
func (t *Tracker) Observe(scid, entrypoint string, install, failed bool, reason string, gasCompute, gasStorage uint64) {
	if t == nil || !t.cfg.Enabled() {
		return
	}
	scid = strings.ToLower(scid)
	if !validSCID(scid) {
		scid = ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.stats[scid]
	if s == nil && scid != "" {
		switch {
		case t.watch[scid]:
			s = newStats(scid)
		case !failed && t.auto < t.cfg.MaxAuto:
			s = newStats(scid)
			t.auto++
		}
		if s != nil {
			t.stats[scid] = s
		}
	}
	if s == nil {
		if t.other == nil {
			t.other = newStats(OtherLabel)
		}
		s = t.other
	}
	kind := 0
	if install {
		kind = 1
		entrypoint = InstallEntrypoint
	}
	if failed {
		s.callErr[kind].Inc()
		s.revertCounter(reason).Inc()
	} else {
		s.callOK[kind].Inc()
	}
	s.gasC.Add(int(clampGas(gasCompute)))
	s.gasS.Add(int(clampGas(gasStorage)))

	ep := s.epOther
	if s != t.other {
		if e := s.eps[entrypoint]; e != nil {
			ep = e
		} else if !failed && validEntrypoint(entrypoint) && s.admittedEntrypoints < MaxEntrypoints {
			ep = newEP(s.label, entrypoint)
			s.eps[entrypoint] = ep
			s.admittedEntrypoints++
		}
	}
	if failed {
		ep.err.Inc()
	} else {
		ep.ok.Inc()
	}
}

// the VM reports gas as uint64; a counter adds int. The DVM caps one call far below this, so clamping never loses a
// real value; it only keeps a corrupt line from wrapping a counter negative.
func clampGas(g uint64) uint64 {
	const max = 1 << 40
	if g > max {
		return max
	}
	return g
}

// scidOf names the SCID of an SC outcome: an install's SCID is its txid; a call's is SCDATA SC_ID. "" when unknown.
func scidOf(install bool, txid string, args rpc.Arguments) string {
	if install {
		return txid
	}
	if args.Has(rpc.SCID, rpc.DataHash) {
		if h, ok := args.Value(rpc.SCID, rpc.DataHash).(fmt.Stringer); ok {
			return h.String()
		}
	}
	return ""
}

func entrypointOf(args rpc.Arguments) string {
	if args.Has("entrypoint", rpc.DataString) {
		if s, ok := args.Value("entrypoint", rpc.DataString).(string); ok {
			return s
		}
	}
	return ""
}

// SetTracker replaces the observer's per-SCID tracker (nil: per-SCID families off). derod calls it once at start
// with the configuration of ConfigFromEnv, before the chain runs.
func (o *Observer) SetTracker(t *Tracker) {
	o.mu.Lock()
	o.tracker = t
	o.mu.Unlock()
	if o == Default {
		syncTrackedGauge(t != nil && t.cfg.Enabled())
	}
}

var trackedGaugeMu sync.Mutex

// syncTrackedGauge registers sc_scid_tracked while Default's per-SCID families are on and unregisters it when they
// are off (r34c GT-B55: it was exported, as 0, even with MAX_SCIDS=0 and an empty watch list).
func syncTrackedGauge(on bool) {
	trackedGaugeMu.Lock()
	defer trackedGaugeMu.Unlock()
	if !on {
		dmetrics.Set.UnregisterMetric(`sc_scid_tracked`)
		return
	}
	// SC SCIDs that carry their own label in the sc_scid_* families of the observer derod installs (r34 W34-11)
	dmetrics.Set.GetOrCreateGauge(`sc_scid_tracked`, func() float64 {
		Default.mu.Lock()
		t := Default.tracker
		Default.mu.Unlock()
		if t == nil {
			return 0
		}
		return float64(t.Tracked())
	})
}

// Default starts with the default (enabled) tracker, so the gauge is there from start until derod's SetTracker says
// otherwise
var _ = func() bool { syncTrackedGauge(true); return true }()
