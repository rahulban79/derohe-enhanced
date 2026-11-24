package dvmobs

// r34c GT-B55: the per-SCID tracker's off switch, the sc_scid_tracked gauge, and the auto-admit junk-fill bound.

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	dmetrics "github.com/deroproject/derohe/metrics"
)

// MAX_SCIDS=0 with an empty watch list: Observe returns before touching any series, the "other" bucket included.
// (Without the !t.cfg.Enabled() check every outcome would create and count scid="other" series.)
func TestR34cSCIDDisabledCountsNothing(t *testing.T) {
	tr := NewTracker(TrackerConfig{})
	if tr.cfg.Enabled() {
		t.Fatal("an empty config must be disabled")
	}
	o := New()
	o.SetTracker(tr)
	before := cv(`sc_scid_calls_total{scid="other",kind="invoke",result="ok"}`)
	beforeErr := cv(`sc_scid_calls_total{scid="other",kind="invoke",result="error"}`)
	for i := 0; i < 5; i++ {
		h := r34fresh(0xe1, i)
		r34outcome(o, fmt.Sprint("off", i), r34call(h, "Z"), nil, 3, 1)
		r34outcome(o, fmt.Sprint("offe", i), r34call(h, "Z"), fmt.Errorf("SC not found"), 0, 0)
	}
	tr.mu.Lock()
	other, n := tr.other, len(tr.stats)
	tr.mu.Unlock()
	if other != nil || n != 0 || tr.auto != 0 {
		t.Fatalf("a disabled tracker kept state: other %v, stats %d, auto %d", other != nil, n, tr.auto)
	}
	if d := cv(`sc_scid_calls_total{scid="other",kind="invoke",result="ok"}`) - before; d != 0 {
		t.Fatalf("a disabled tracker counted %d ok outcomes under other", d)
	}
	if d := cv(`sc_scid_calls_total{scid="other",kind="invoke",result="error"}`) - beforeErr; d != 0 {
		t.Fatalf("a disabled tracker counted %d errors under other", d)
	}
	// a nil tracker is off too
	var nilT *Tracker
	nilT.Observe("", "", false, false, "", 1, 1)
}

func scrape() string {
	var b bytes.Buffer
	dmetrics.Set.WritePrometheus(&b)
	return b.String()
}

// sc_scid_tracked is on /metrics only while Default's tracker is enabled; it follows SetTracker both ways and reads
// the tracker's size
func TestR34cSCIDTrackedGaugeFollowsConfig(t *testing.T) {
	Default.mu.Lock()
	orig := Default.tracker
	Default.mu.Unlock()
	defer Default.SetTracker(orig)

	Default.SetTracker(NewTracker(TrackerConfig{}))
	if strings.Contains(scrape(), "sc_scid_tracked") {
		t.Fatal("sc_scid_tracked exported with per-SCID metrics off (MAX_SCIDS=0, no watch list)")
	}
	Default.SetTracker(nil)
	if strings.Contains(scrape(), "sc_scid_tracked") {
		t.Fatal("sc_scid_tracked exported with no tracker")
	}
	tr := NewTracker(TrackerConfig{MaxAuto: 3})
	Default.SetTracker(tr)
	h := r34fresh(0xe2, 1)
	r34outcome(Default, "g1", r34call(h, "Ok"), nil, 1, 0)
	if !strings.Contains(scrape(), "sc_scid_tracked 1\n") {
		t.Fatalf("sc_scid_tracked missing or wrong with the tracker on:\n%s", grepLines(scrape(), "sc_scid_tracked"))
	}
	// a second observer's tracker does not move Default's gauge
	New().SetTracker(NewTracker(TrackerConfig{}))
	if !strings.Contains(scrape(), "sc_scid_tracked 1\n") {
		t.Fatal("another observer's SetTracker unregistered Default's gauge")
	}
	Default.SetTracker(NewTracker(TrackerConfig{}))
	if strings.Contains(scrape(), "sc_scid_tracked") {
		t.Fatal("sc_scid_tracked stayed after the tracker was turned off")
	}
}

func grepLines(s, sub string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, sub) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// junk fill: MaxAuto junk contracts that each succeed once take every auto slot; the next real contract is counted
// under "other", a watched SCID is still tracked on its own label, and the number of tracked SCIDs (hence of series)
// never exceeds MaxAuto + len(watch)
func TestR34cSCIDAutoSlotsJunkFill(t *testing.T) {
	const max = 4
	hw, watched := r34scid(0xe3)
	tr := NewTracker(TrackerConfig{MaxAuto: max, Watch: []string{watched}})
	o := New()
	o.SetTracker(tr)
	for i := 0; i < 3*max; i++ { // junk installs: an install's SCID is its txid
		h := r34fresh(0xe4, i)
		r34outcome(o, h.String(), installArgs, nil, 1, 1)
	}
	if tr.Tracked() != max || tr.auto != max {
		t.Fatalf("junk took %d slots (auto %d), want exactly MaxAuto %d", tr.Tracked(), tr.auto, max)
	}
	real, realID := r34scid(0xe5)
	beforeOther := cv(`sc_scid_calls_total{scid="other",kind="invoke",result="ok"}`)
	r34outcome(o, "real", r34call(real, "Play"), nil, 5, 0)
	if d := cv(`sc_scid_calls_total{scid="other",kind="invoke",result="ok"}`) - beforeOther; d != 1 {
		t.Fatalf("the real contract after the junk fill: other moved %d, want 1", d)
	}
	if strings.Contains(scrape(), realID) {
		t.Fatal("a contract beyond the full auto slots got its own label")
	}
	r34outcome(o, "w", r34call(hw, "Play"), nil, 1, 0)
	if g := cv(fmt.Sprintf(`sc_scid_calls_total{scid=%q,kind="invoke",result="ok"}`, watched)); g != 1 {
		t.Fatalf("watched SCID after the junk fill counted %d, want 1", g)
	}
	if tr.Tracked() > max+1 {
		t.Fatalf("tracked %d > MaxAuto + watch = %d", tr.Tracked(), max+1)
	}
}
