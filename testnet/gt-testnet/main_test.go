package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestR34GtTestnetPlanAndRefusals(t *testing.T) {
	dir := t.TempDir()
	var out, errb bytes.Buffer
	if rc := run([]string{"plan", "--dir", dir, "--nodes", "2", "--port", "47600"}, &out, &errb); rc != 0 {
		t.Fatalf("plan rc %d: %s", rc, errb.String())
	}
	var recs []record
	if err := json.Unmarshal(out.Bytes(), &recs); err != nil || len(recs) != 2 || recs[1].RPC != "127.0.0.1:47612" {
		t.Fatalf("plan output %v %s", err, out.String())
	}
	for name, args := range map[string][]string{
		"relative dir":  {"plan", "--dir", "rel"},
		"reserved port": {"plan", "--dir", dir, "--port", "10095", "--nodes", "1"},
		"up no derod":   {"up", "--dir", dir, "--port", "47600"},
		"status none":   {"status", "--dir", dir},
		"down none":     {"down", "--dir", dir},
		"unknown":       {"frobnicate"},
	} {
		out.Reset()
		errb.Reset()
		if rc := run(args, &out, &errb); rc == 0 {
			t.Errorf("%s: rc 0", name)
		}
	}
	// check: the plan's own argv passes only with the plan's env
	os.Unsetenv("SKIP_SEED_NODES")
	out.Reset()
	if rc := run(append([]string{"check", "--"}, recs[0].Argv...), &out, &errb); rc != 3 || !strings.Contains(out.String(), "SKIP_SEED_NODES") {
		t.Fatalf("check without env: rc %d %s", rc, out.String())
	}
	t.Setenv("SKIP_SEED_NODES", "1")
	os.Unsetenv("DERO_NTP_DISABLE")
	out.Reset()
	if rc := run(append([]string{"check", "--"}, recs[0].Argv...), &out, &errb); rc != 3 || !strings.Contains(out.String(), "DERO_NTP_DISABLE") { // r34c GT-B55
		t.Fatalf("check without the NTP switch: rc %d %s", rc, out.String())
	}
	t.Setenv("DERO_NTP_DISABLE", "1")
	out.Reset()
	if rc := run(append([]string{"check", "--"}, recs[0].Argv...), &out, &errb); rc != 0 {
		t.Fatalf("check with env: rc %d %s", rc, out.String())
	}
	// down signals nothing it does not own: a record whose pid is this test process is skipped
	b, _ := json.Marshal([]record{{Node: recs[0].Node, Pid: os.Getpid()}})
	os.WriteFile(filepath.Join(dir, "nodes.json"), b, 0o600)
	out.Reset()
	if rc := run([]string{"down", "--dir", dir, "--wait", "1"}, &out, &errb); rc != 0 || !strings.Contains(out.String(), "skipped") {
		t.Fatalf("down on a foreign pid: rc %d %s", rc, out.String())
	}
}
