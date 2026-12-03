package main

// R36 GT-B155: -preflight -label=<other> compares the plist installed under THAT label. The -installed default was
// computed from LABEL before flag parsing, so a node-2 preflight (io.dero.derod.node2) compared node 1's plist path.

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestR36PreflightInstalledFollowsLabel(t *testing.T) {
	f := new_fix(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	saved := probes_for_run
	defer func() { probes_for_run = saved }()
	probes_for_run = func() pf_probes { return f.p }
	la := filepath.Join(home, "Library", "LaunchAgents")
	if err := os.MkdirAll(la, 0o755); err != nil {
		t.Fatal(err)
	}
	// node 1's plist exists and differs; node 2's does not exist yet
	if err := os.WriteFile(filepath.Join(la, LABEL+".plist"), []byte("<plist>node 1</plist>"), 0o644); err != nil {
		t.Fatal(err)
	}
	args := []string{"-preflight", "-data-dir=" + f.data, "-binary=" + f.bin, "-dir=" + f.root, "-integrator-address=dero1qyx",
		"-label=io.dero.derod.node2"}
	var out, errb bytes.Buffer
	run(args, &out, &errb)
	want := filepath.Join(la, "io.dero.derod.node2.plist")
	if !strings.Contains(out.String(), want+" not present yet") || strings.Contains(out.String(), LABEL+".plist") {
		t.Fatalf("-label did not select the installed path %s:\n%s%s", want, out.String(), errb.String())
	}
	// an explicit -installed still wins
	out.Reset()
	run(append(args, "-installed="+filepath.Join(f.root, "x.plist")), &out, &errb)
	if !strings.Contains(out.String(), filepath.Join(f.root, "x.plist")) {
		t.Fatalf("-installed ignored:\n%s", out.String())
	}
}
