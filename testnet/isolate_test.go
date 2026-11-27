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

// R35 GT-B135(c) (TN-08): node 2, the shadow derod, the playbook sim chain and every playbook wallet range are reserved,
// so no plan (nor any exclusive peer) can take one of them
func TestR35ReservedCoversHostServices(t *testing.T) {
	for _, p := range []int{20100, 20101, 20102, 21011, 40100, 40102, 41011, 47100, 47102, 47180,
		47200, 47209, 47250, 47299, 47600, 47650, 47699, 47800, 47899} {
		if _, ok := ReservedPorts[p]; !ok {
			t.Errorf("port %d not reserved", p)
		}
		if _, err := Plan("/tmp/a", 1, p); err == nil {
			t.Errorf("Plan accepted first port %d", p)
		}
	}
	for _, p := range []int{47500, 47529, 47300, 47599} { // the default plan stays legal
		if _, ok := ReservedPorts[p]; ok {
			t.Errorf("port %d reserved: the default gt-testnet plan would be refused", p)
		}
	}
	if _, err := Plan("/tmp/a", 3, 47500); err != nil {
		t.Errorf("the 3-node default plan is refused: %v", err)
	}
}

// R35 GT-B134 (measured: a 3-node loopback mesh peered one pair, derod keeps one connection per remote IP): the star
// plan makes node0 the only dialer, node1 on [::1], the leaves dial only their own sink, and every argv stays isolated
func TestR35PlanStarDistinctRemoteIPs(t *testing.T) {
	nodes, err := PlanStar("/tmp/gt-testnet-s", 3, 47500)
	if err != nil {
		t.Fatal(err)
	}
	if nodes[1].P2P != "[::1]:47511" || nodes[2].P2P != "127.0.0.1:47521" {
		t.Fatalf("star p2p binds %s %s", nodes[1].P2P, nodes[2].P2P)
	}
	hub := strings.Join(Argv(nodes, 0), " ")
	if !strings.Contains(hub, "--add-exclusive-node=[::1]:47511") || !strings.Contains(hub, "--add-exclusive-node=127.0.0.1:47521") {
		t.Fatalf("the hub does not dial both leaves: %s", hub)
	}
	for i := 1; i < 3; i++ {
		a := Argv(nodes, i)
		ex, _ := flagValues(a, "--add-exclusive-node")
		if len(ex) != 1 || ex[0] != nodes[i].Sink {
			t.Fatalf("leaf %d dials %v, want only its sink %s", i, ex, nodes[i].Sink)
		}
	}
	for i := range nodes {
		if p := Check(Argv(nodes, i), Env()); len(p) > 0 {
			t.Fatalf("star node %d not isolated: %v", i, p)
		}
	}
	for _, n := range []int{1, MaxStarNodes + 1} {
		if _, err := PlanStar("/tmp/gt-testnet-s", n, 47500); err == nil {
			t.Errorf("PlanStar accepted %d nodes", n)
		}
	}
}

// R35 GT-B135(c) (verifier): a plan, a check and the gt-testnet commands refuse node 2's live mainnet store, as they
// refuse dero-data; a sibling named data elsewhere stays allowed
func TestR35ForbiddenDirNode2Store(t *testing.T) {
	for _, d := range []string{"/srv/persist/node2/data", "/srv/persist/node2/data/node0"} {
		if ForbiddenDir(d) == "" {
			t.Fatalf("ForbiddenDir(%q) allowed node 2's store", d)
		}
		if _, err := Plan(d, 1, 47500); err == nil {
			t.Fatalf("Plan under %q accepted", d)
		}
	}
	for _, d := range []string{"/srv/persist/node2", "/srv/persist/node2/logs", "/srv/gt-testnet/data", "/srv/node2data"} {
		if why := ForbiddenDir(d); why != "" {
			t.Fatalf("ForbiddenDir(%q) refused: %s", d, why)
		}
	}
}
