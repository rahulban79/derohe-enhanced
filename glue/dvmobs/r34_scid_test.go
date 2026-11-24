package dvmobs

// R34 W34-11 (CRIT-11): the per-SCID sc_scid_* families. Counters are package-global (the metrics Set), so every
// test uses SCIDs no other test uses and judges deltas.

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	dmetrics "github.com/deroproject/derohe/metrics"
	"github.com/deroproject/derohe/rpc"
)

var r34seq uint32 // counters are process-global: every call names a fresh SCID, so -count=N re-runs judge new series

func r34scid(b byte) (crypto.Hash, string) {
	var h crypto.Hash
	for i := range h {
		h[i] = b
	}
	h[0] = 0x34
	n := atomic.AddUint32(&r34seq, 1)
	h[28], h[29], h[30], h[31] = byte(n>>24), byte(n>>16), byte(n>>8), byte(n)
	return h, h.String()
}

func r34fresh(tag byte, i int) crypto.Hash { h, _ := r34scid(tag); h[27] = byte(i); return h }

func r34call(h crypto.Hash, ep string) rpc.Arguments {
	return rpc.Arguments{
		{Name: rpc.SCACTION, DataType: rpc.DataUint64, Value: uint64(rpc.SC_CALL)},
		{Name: rpc.SCID, DataType: rpc.DataHash, Value: h},
		{Name: "entrypoint", DataType: rpc.DataString, Value: ep},
	}
}

func cv(name string) uint64 { return dmetrics.Set.GetOrCreateCounter(name).Get() }

func r34outcome(o *Observer, txid string, sc rpc.Arguments, err interface{}, gc, gs uint64) {
	o.Handle(MsgStart, []interface{}{"txid", txid})
	o.Handle(MsgOutcome, []interface{}{"txid", txid, "scdata", sc, "error", err, "gascompute", gc, "gasstorage", gs})
}

func TestR34SCIDCallsGasReverts(t *testing.T) {
	o := New()
	h, id := r34scid(0xa1)
	calls := func(kind, res string) uint64 {
		return cv(fmt.Sprintf(`sc_scid_calls_total{scid=%q,kind=%q,result=%q}`, id, kind, res))
	}
	ep := func(e, res string) uint64 {
		return cv(fmt.Sprintf(`sc_scid_entrypoint_calls_total{scid=%q,entrypoint=%q,result=%q}`, id, e, res))
	}
	r34outcome(o, "t1", r34call(h, "Deposit"), nil, 1000, 30)
	r34outcome(o, "t2", r34call(h, "Deposit"), nil, 500, 0)
	r34outcome(o, "t3", r34call(h, "Deposit"), errors.New("Discarded knowingly"), 70, 0)
	r34outcome(o, "t4", r34call(h, "Withdraw"), errors.New("Recovered in function Insufficient Gas"), 9, 0)
	if got := [2]uint64{calls("invoke", "ok"), calls("invoke", "error")}; got != [2]uint64{2, 2} {
		t.Fatalf("calls ok/error %v, want [2 2]", got)
	}
	if g := cv(fmt.Sprintf(`sc_scid_gas_compute_total{scid=%q}`, id)); g != 1579 {
		t.Fatalf("gas compute %d, want 1579", g)
	}
	if g := cv(fmt.Sprintf(`sc_scid_gas_storage_total{scid=%q}`, id)); g != 30 {
		t.Fatalf("gas storage %d, want 30", g)
	}
	for reason, want := range map[string]uint64{"discarded": 1, "out_of_gas": 1} {
		if g := cv(fmt.Sprintf(`sc_scid_reverts_total{scid=%q,reason=%q}`, id, reason)); g != want {
			t.Fatalf("reverts %s = %d, want %d", reason, g, want)
		}
	}
	// Deposit was admitted by its first success; Withdraw never succeeded, so its failure counts under "other"
	if a, b, c := ep("Deposit", "ok"), ep("Deposit", "error"), ep(OtherLabel, "error"); a != 2 || b != 1 || c != 1 {
		t.Fatalf("entrypoints Deposit ok %d err %d, other err %d; want 2 1 1", a, b, c)
	}
	// an install's SCID is its txid
	_, iid := r34scid(0xa2)
	r34outcome(o, iid, rpc.Arguments{{Name: rpc.SCACTION, DataType: rpc.DataUint64, Value: uint64(rpc.SC_INSTALL)},
		{Name: rpc.SCCODE, DataType: rpc.DataString, Value: "x"}}, nil, 5, 5)
	if g := cv(fmt.Sprintf(`sc_scid_calls_total{scid=%q,kind="install",result="ok"}`, iid)); g != 1 {
		t.Fatalf("install counted %d, want 1", g)
	}
	if g := cv(fmt.Sprintf(`sc_scid_entrypoint_calls_total{scid=%q,entrypoint=%q,result="ok"}`, iid, InstallEntrypoint)); g != 1 {
		t.Fatalf("install entrypoint %d, want 1", g)
	}
}

// a sender picks SC_ID and entrypoint freely: neither may grow the label set past the bounds
func TestR34SCIDCardinalityBounded(t *testing.T) {
	o := New()
	o.SetTracker(NewTracker(TrackerConfig{MaxAuto: 2}))
	// failures never admit an SCID: 50 not-found calls to random SCIDs all go to "other"
	beforeOther := cv(`sc_scid_calls_total{scid="other",kind="invoke",result="error"}`)
	for i := 0; i < 50; i++ {
		h := r34fresh(0xb0, i)
		r34outcome(o, fmt.Sprint("f", i), r34call(h, "X"), errors.New("SC not found"), 0, 0)
	}
	if d := cv(`sc_scid_calls_total{scid="other",kind="invoke",result="error"}`) - beforeOther; d != 50 {
		t.Fatalf("other errors moved %d, want 50", d)
	}
	if o.tracker.Tracked() != 0 {
		t.Fatalf("a failing SCID was admitted: tracked %d", o.tracker.Tracked())
	}
	// successes admit up to MaxAuto, then "other"
	for i := 0; i < 5; i++ {
		h := r34fresh(0xb1, i)
		r34outcome(o, fmt.Sprint("s", i), r34call(h, "Ok"), nil, 1, 0)
	}
	if o.tracker.Tracked() != 2 {
		t.Fatalf("tracked %d, want MaxAuto 2", o.tracker.Tracked())
	}
	// entrypoints: at most MaxEntrypoints per SCID, only identifiers
	h, id := r34scid(0xb2)
	o.SetTracker(NewTracker(TrackerConfig{Watch: []string{id}}))
	for _, bad := range []string{"", "with space", "x\"}evil", strings.Repeat("A", 65), "9lead"} {
		r34outcome(o, "bad", r34call(h, bad), nil, 1, 0)
	}
	if s := o.tracker.stats[id]; s == nil || s.admittedEntrypoints != 0 {
		t.Fatalf("a non-identifier entrypoint was admitted: %+v", s)
	}
	for i := 0; i < MaxEntrypoints+10; i++ {
		r34outcome(o, fmt.Sprint("e", i), r34call(h, fmt.Sprintf("Ep%d", i)), nil, 1, 0)
	}
	s := o.tracker.stats[id]
	if s == nil || s.admittedEntrypoints != MaxEntrypoints || len(s.eps) != MaxEntrypoints {
		t.Fatalf("entrypoints admitted %+v, want %d", s, MaxEntrypoints)
	}
	if g := cv(fmt.Sprintf(`sc_scid_entrypoint_calls_total{scid=%q,entrypoint="other",result="ok"}`, id)); g != 15 {
		t.Fatalf("other entrypoint %d, want 10 over the cap + 5 invalid = 15", g)
	}
	// a watched SCID is tracked even when its first execution fails
	h2, id2 := r34scid(0xb3)
	o.SetTracker(NewTracker(TrackerConfig{Watch: []string{id2}}))
	r34outcome(o, "w", r34call(h2, "Y"), errors.New("Discarded knowingly"), 0, 0)
	if g := cv(fmt.Sprintf(`sc_scid_calls_total{scid=%q,kind="invoke",result="error"}`, id2)); g != 1 {
		t.Fatalf("watched failing SCID counted %d, want 1", g)
	}
	// off: no tracker, or MaxAuto 0 with no watch list, exports nothing per SCID
	h3, id3 := r34scid(0xb4)
	o.SetTracker(NewTracker(TrackerConfig{}))
	r34outcome(o, "off", r34call(h3, "Z"), nil, 1, 0)
	o.SetTracker(nil)
	r34outcome(o, "off2", r34call(h3, "Z"), nil, 1, 0)
	var buf bytes.Buffer
	dmetrics.Set.WritePrometheus(&buf)
	if strings.Contains(buf.String(), id3) {
		t.Fatal("a disabled tracker exported a per-SCID series")
	}
}

func TestR34SCIDConfigFromEnv(t *testing.T) {
	_, a := r34scid(0xc1)
	_, b := r34scid(0xc2)
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	c, p := ConfigFromEnv(env(nil))
	if c.MaxAuto != DefaultMaxAutoSCIDs || len(c.Watch) != 0 || len(p) != 0 {
		t.Fatalf("defaults %+v %v", c, p)
	}
	c, p = ConfigFromEnv(env(map[string]string{EnvMaxSCIDs: "0", EnvWatchSCIDs: " " + strings.ToUpper(a) + ",," + b + "," + a + ",zz"}))
	if c.MaxAuto != 0 || fmt.Sprint(c.Watch) != fmt.Sprint([]string{a, b}) || len(p) != 1 {
		t.Fatalf("parsed %+v problems %v", c, p)
	}
	for v, want := range map[string]int{"-1": DefaultMaxAutoSCIDs, "x": DefaultMaxAutoSCIDs, "99999": MaxAutoSCIDsLimit, "7": 7} {
		if c, _ := ConfigFromEnv(env(map[string]string{EnvMaxSCIDs: v})); c.MaxAuto != want {
			t.Fatalf("%s=%s -> %d, want %d", EnvMaxSCIDs, v, c.MaxAuto, want)
		}
	}
	var many []string
	for i := 0; i < MaxWatchSCIDs+5; i++ {
		var h crypto.Hash
		h[0], h[1] = 0xc3, byte(i)
		many = append(many, h.String())
	}
	if c, p := ConfigFromEnv(env(map[string]string{EnvWatchSCIDs: strings.Join(many, ",")})); len(c.Watch) != MaxWatchSCIDs || len(p) != 1 {
		t.Fatalf("watch cap: %d entries, problems %v", len(c.Watch), p)
	}
}

// the per-SCID families are on /metrics in the exposition format with their registry HELP/TYPE
func TestR34SCIDExposition(t *testing.T) {
	o := New()
	h, id := r34scid(0xd1)
	r34outcome(o, "x1", r34call(h, "Play"), nil, 11, 2)
	var raw, buf bytes.Buffer
	dmetrics.WritePrometheusRaw(&raw)
	if un := dmetrics.WriteAnnotated(&buf, raw.Bytes()); len(un) != 0 {
		for _, u := range un {
			if strings.HasPrefix(u, "sc_scid") {
				t.Fatalf("unregistered per-SCID family %s", u)
			}
		}
	}
	out := buf.String()
	for _, want := range []string{
		fmt.Sprintf(`sc_scid_calls_total{scid=%q,kind="invoke",result="ok"} 1`, id),
		fmt.Sprintf(`sc_scid_gas_compute_total{scid=%q} 11`, id),
		fmt.Sprintf(`sc_scid_entrypoint_calls_total{scid=%q,entrypoint="Play",result="ok"} 1`, id),
		"# TYPE sc_scid_calls_total counter",
		"# HELP sc_scid_gas_compute_total ",
		"# TYPE sc_scid_tracked gauge",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("/metrics misses %q", want)
		}
	}
}
