package p2p

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/deroproject/derohe/metrics"
)

// TestR35UnlabelledP2PFamiliesVisibleAtZero (B152): every unlabelled counter or float counter that p2p/*.go creates
// with a literal name (any prefix, not only p2p_) is on /metrics before its first event, and the three sync families
// node 1 lacked live are among them. Run it alone (-run): another test that fires a sync would create them anyway.
func TestR35UnlabelledP2PFamiliesVisibleAtZero(t *testing.T) {
	var buf bytes.Buffer
	metrics.Set.WritePrometheus(&buf)
	page := buf.String()
	present := func(name string) bool {
		return regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(name) + ` `).MatchString(page)
	}
	for _, name := range []string{"blockchain_sync_total", "p2p_sync_wait_seconds_total", "p2p_sync_process_seconds_total"} {
		if !present(name) {
			t.Errorf("%s missing from /metrics before the first resync (live_window B152 reads it absent)", name)
		}
	}
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatal("no sources", err)
	}
	lit := regexp.MustCompile(`GetOrCreate(?:Float)?Counter\("([a-zA-Z_][a-zA-Z0-9_]*)"\)`)
	found := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range lit.FindAllStringSubmatch(string(src), -1) {
			found++
			if !present(m[1]) {
				t.Errorf("%s (%s) is created lazily: absent from /metrics until its first event", m[1], f)
			}
		}
	}
	if found < 40 {
		t.Fatalf("only %d unlabelled counter literals found: the scan is blind", found)
	}
}
