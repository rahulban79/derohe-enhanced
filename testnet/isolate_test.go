package testnet

import (
	"strings"
	"testing"

	"github.com/deroproject/derohe/config"
)

// every planned argv passes Check, and every invariant Check names is load-bearing
func TestR34PlanIsIsolated(t *testing.T) {
	for _, n := range []int{1, 2, 3} {
		nodes, err := Plan("/tmp/gt-testnet-x", n, 47500)
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		for i := range nodes {
			a := Argv(nodes, i)
			if p := Check(a, Env()); len(p) != 0 {
				t.Fatalf("n=%d node %d not isolated: %v\n%v", n, i, p, a)
			}
			for _, addr := range []string{nodes[i].Getwork, nodes[i].P2P, nodes[i].RPC} {
				if seen[addr] {
					t.Fatalf("address %s used twice", addr)
				}
				seen[addr] = true
			}
			ex, _ := flagValues(a, "--add-exclusive-node")
			want := n - 1
			if n == 1 {
				want = 1
			}
			if len(ex) != want {
				t.Fatalf("n=%d node %d: %d exclusive peers, want %d", n, i, len(ex), want)
			}
		}
	}
}

func TestR34CheckRefuses(t *testing.T) {
	nodes, _ := Plan("/tmp/gt-testnet-y", 2, 47500)
	good := Argv(nodes, 0)
	drop := func(prefix string) []string {
		var out []string
		for _, a := range good {
			if !strings.HasPrefix(a, prefix) {
				out = append(out, a)
			}
		}
		return out
	}
	set := func(prefix, v string) []string { return append(drop(prefix), prefix+"="+v) }
	cases := map[string][]string{
		"testnet missing":       drop("--testnet"),
		"no exclusive":          drop("--add-exclusive-node"),
		"public exclusive":      append(good, "--add-exclusive-node=203.0.113.5:40401"),
		"rpc on all interfaces": set("--rpc-bind", "0.0.0.0:47502"),
		"getwork mainnet port":  set("--getwork-bind", "127.0.0.1:10100"),
		"p2p mainnet port":      set("--p2p-bind", "127.0.0.1:11011"),
		"p2p default":           drop("--p2p-bind"),
		"rpc testnet default":   set("--rpc-bind", "127.0.0.1:40402"),
		"datadir mainnet":       set("--data-dir", "/srv/dero-data/testnet"),
		"datadir relative":      set("--data-dir", "chain"),
		"no datadir":            drop("--data-dir"),
		"nat":                   set("--p2p-nat", "auto"),
		"sync node":             append(good, "--sync-node"),
		"priority":              append(good, "--add-priority-node=127.0.0.1:47511"),
		"socks":                 append(good, "--socks-proxy=127.0.0.1:9050"),
	}
	for name, argv := range cases {
		if p := Check(argv, Env()); len(p) == 0 {
			t.Errorf("%s: Check passed %v", name, argv)
		}
	}
	if p := Check(good, nil); len(p) != 2 || !strings.Contains(p[0], "SKIP_SEED_NODES") || !strings.Contains(p[1], "DERO_NTP_DISABLE") {
		t.Errorf("missing env: %v", p)
	}
	// r34c GT-B55: each variable is required on its own
	if p := Check(good, []string{"SKIP_SEED_NODES=1"}); len(p) != 1 || !strings.Contains(p[0], "NTP") {
		t.Errorf("NTP switch missing: %v", p)
	}
	if p := Check(good, []string{"SKIP_SEED_NODES=1", "DERO_NTP_DISABLE=0"}); len(p) != 1 {
		t.Errorf("DERO_NTP_DISABLE=0 accepted: %v", p)
	}
	if p := Check(good, []string{"DERO_NTP_DISABLE=1"}); len(p) != 1 || !strings.Contains(p[0], "SKIP_SEED_NODES") {
		t.Errorf("seed switch missing: %v", p)
	}
}

func TestR34PlanRefuses(t *testing.T) {
	for name, c := range map[string]struct {
		base     string
		n, first int
	}{
		"relative":       {"rel", 1, 47500},
		"mainnet dir":    {"/srv/dero-data", 1, 47500},
		"zero nodes":     {"/tmp/a", 0, 47500},
		"too many":       {"/tmp/a", MaxNodes + 1, 47500},
		"low port":       {"/tmp/a", 1, 80},
		"overflow":       {"/tmp/a", 2, 65530},
		"covers 10100":   {"/tmp/a", 1, 10095},
		"covers 11011":   {"/tmp/a", 2, 11000},
		"covers testnet": {"/tmp/a", 1, 40395},
	} {
		if _, err := Plan(c.base, c.n, c.first); err == nil {
			t.Errorf("%s: Plan accepted %+v", name, c)
		}
	}
}

// every DERO default port of both chain configs is reserved, so no plan can collide with a default node
func TestR34ReservedCoversConfigDefaults(t *testing.T) {
	for _, c := range []config.CHAIN_CONFIG{config.Mainnet, config.Testnet} {
		for _, p := range []int{c.GETWORK_Default_Port, c.RPC_Default_Port, c.Wallet_RPC_Default_Port} {
			if _, ok := ReservedPorts[p]; !ok {
				t.Errorf("%s default port %d not reserved", c.Name, p)
			}
		}
	}
	for _, s := range append(append([]string{}, config.Mainnet_seed_nodes...), config.Testnet_seed_nodes...) {
		if p := Check([]string{"--testnet", "--data-dir=/tmp/x", "--p2p-bind=127.0.0.1:47501", "--rpc-bind=127.0.0.1:47502",
			"--getwork-bind=127.0.0.1:47500", "--add-exclusive-node=" + s}, Env()); len(p) != 1 {
			t.Errorf("a seed node as exclusive peer: problems %v", p)
		}
	}
}
