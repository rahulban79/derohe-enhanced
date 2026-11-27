package globals

// r35 (dero-rft §7 B364, GL35-02; R35-P12): a panicking cron job is counted and logged through the logger of the
// moment of the panic (cron.Recover(Logger) captured logr.Discard at package init).

import (
	"os"
	"strings"
	"testing"

	"github.com/deroproject/derohe/metrics"
	"github.com/go-logr/logr/funcr"
	"github.com/robfig/cron/v3"
)

func TestR35CronRecoverCountsAndLogs(t *testing.T) {
	job := CronRecover(cron.FuncJob(func() { panic("r35 cron test") })) // wrapped BEFORE the logger is set
	saved := Logger
	defer func() { Logger = saved }()
	var lines []string
	Logger = funcr.New(func(prefix, args string) { lines = append(lines, args) }, funcr.Options{})
	c := metrics.Set.GetOrCreateCounter(CRON_PANIC_SERIES)
	before := c.Get()
	job.Run() // must not panic
	if c.Get() != before+1 {
		t.Fatalf("cron panic counter %d->%d", before, c.Get())
	}
	if len(lines) != 1 || !strings.Contains(lines[0], "r35 cron test") || !strings.Contains(lines[0], "stack") {
		t.Fatalf("log %q", lines)
	}
	src, err := os.ReadFile("globals.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "var Cron = cron.New(cron.WithChain(\n\tCronRecover,") || strings.Contains(string(src), "\tcron.Recover(Logger), //") {
		t.Fatal("globals.Cron is not built with CronRecover")
	}
}
