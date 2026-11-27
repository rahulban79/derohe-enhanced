package main

// r35 (dero-rft §7 B366, GT-B135 (e), TN-12): a template error backs off (no spin) and TEMPLATE_FAIL_LIMIT failures in
// a row stop the simulator (exit 1 after the ordered shutdown).

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestR35TemplateFailuresBackoff(t *testing.T) {
	var f template_failures
	var waits []time.Duration
	stopped := 0
	for i := 1; i <= TEMPLATE_FAIL_LIMIT; i++ {
		w, stop := f.fail()
		if stop {
			stopped = i
			break
		}
		if w < TEMPLATE_FAIL_BASE || w > TEMPLATE_FAIL_MAX {
			t.Fatalf("failure %d waits %s (a spin or an unbounded wait)", i, w)
		}
		waits = append(waits, w)
	}
	if stopped != TEMPLATE_FAIL_LIMIT {
		t.Fatalf("stopped after %d failures, want %d", stopped, TEMPLATE_FAIL_LIMIT)
	}
	if waits[0] != TEMPLATE_FAIL_BASE || waits[1] != 2*TEMPLATE_FAIL_BASE || waits[len(waits)-1] != TEMPLATE_FAIL_MAX {
		t.Fatalf("waits %v: want doubling from %s capped at %s", waits, TEMPLATE_FAIL_BASE, TEMPLATE_FAIL_MAX)
	}
	f.ok()
	if w, stop := f.fail(); stop || w != TEMPLATE_FAIL_BASE {
		t.Fatalf("after ok: %s %v (the run of failures was not reset)", w, stop)
	}
	b, err := os.ReadFile("simulator.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	i := strings.Index(src, "func mine_block_auto(")
	body := src[i : i+strings.Index(src[i+1:], "\nfunc ")]
	for _, want := range []string{"wait, stop := failures.fail()", "give_up(err)\n\t\t\t\treturn", "time.Sleep(wait)", "failures.ok()"} {
		if !strings.Contains(body, want) {
			t.Fatalf("mine_block_auto: %q missing", want)
		}
	}
	for _, want := range []string{"sim_exit_status = 1\n\t\trequest_exit()\n\t\tl.Close()", "os.Exit(sim_exit_status)",
		"signal.Notify(gracefulStop, os.Interrupt, syscall.SIGTERM)"} {
		if !strings.Contains(src, want) {
			t.Fatalf("simulator.go: %q missing", want)
		}
	}
	if strings.Contains(src, "close(Exit_In_Progress)\n\t\t\tgoto exit") || strings.Count(src, "close(Exit_In_Progress)") != 1 {
		t.Fatal("Exit_In_Progress is closed outside request_exit (a second signal panics)")
	}
}
