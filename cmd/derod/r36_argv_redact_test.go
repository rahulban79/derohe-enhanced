package main

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// r36 (B375): the startup line never carries a bind address, a peer, a directory, the proxy, the node tag or the
// integrator address; the other flags stay readable, and the parsed arguments themselves are not changed.
func TestR36RedactedArgumentsHidePlacesAndIdentities(t *testing.T) {
	secret := map[string]interface{}{
		"--rpc-bind": "127.0.0.9:10102", "--p2p-bind": "0.0.0.0:11011", "--getwork-bind": "0.0.0.0:10100",
		"--add-exclusive-node": []string{"192.0.2.7:11011"}, "--add-priority-node": []string{"198.51.100.1:11011", "x:1"},
		"--data-dir": "/srv/chain-secret", "--log-dir": "/srv/logs-secret", "--socks-proxy": "203.0.113.5:9050",
		"--node-tag": "my-secret-tag", "--integrator-address": "dero1qsecretaddressxyz",
	}
	args := map[string]interface{}{"--fastsync": true, "--max-peers": "101", "--prune-history": nil}
	for k, v := range secret {
		args[k] = v
	}
	got := redacted_arguments(args)
	line := fmt.Sprint(got)
	for _, needle := range []string{"127.0.0.9", "0.0.0.0", "192.0.2.7", "198.51.100.1", "chain-secret", "logs-secret",
		"203.0.113.5", "my-secret-tag", "dero1q", "11011", "10102"} {
		if strings.Contains(line, needle) {
			t.Fatalf("redacted arguments still carry %q: %s", needle, line)
		}
	}
	if got["--max-peers"] != "101" || got["--fastsync"] != true || got["--prune-history"] != nil {
		t.Fatalf("non-identifying flags changed: %v", got)
	}
	if got["--add-priority-node"] != "<redacted 2 values>" || got["--rpc-bind"] != "<redacted 15 chars>" {
		t.Fatalf("redaction shape: %v / %v", got["--add-priority-node"], got["--rpc-bind"])
	}
	if args["--rpc-bind"] != "127.0.0.9:10102" {
		t.Fatalf("the parsed arguments were changed in place")
	}
	for k := range secret {
		if !redacted_flags[k] {
			t.Fatalf("%s is not in redacted_flags", k)
		}
	}
}

// r36 (B375): main.go logs only the redacted copy at startup (a source check: the full map never reaches the logger).
func TestR36StartupLogsRedactedArguments(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	if strings.Contains(s, `"Arguments", globals.Arguments)`) {
		t.Fatalf("main.go still logs the full globals.Arguments")
	}
	if !strings.Contains(s, `"Arguments", redacted_arguments(globals.Arguments))`) {
		t.Fatalf("main.go does not log the redacted arguments")
	}
}
