package main

// r34 W34-11 (CRIT-11): the per-SCID SC metrics configuration, the testnet getwork warning, and the isolated-testnet
// plan (testnet/) against derod's real usage text.

import (
	"strings"
	"testing"

	"github.com/docopt/docopt-go"
	"github.com/go-logr/logr"

	"github.com/deroproject/derohe/glue/dvmobs"
	"github.com/deroproject/derohe/testnet"
)

func TestR34ConfigureSCMetrics(t *testing.T) {
	logger = logr.Discard()
	scid := strings.Repeat("ab", 32)
	cfg := configure_sc_metrics(func(k string) string {
		return map[string]string{dvmobs.EnvMaxSCIDs: "5", dvmobs.EnvWatchSCIDs: scid + ",bad"}[k]
	})
	if cfg.MaxAuto != 5 || len(cfg.Watch) != 1 || cfg.Watch[0] != scid {
		t.Fatalf("applied %+v", cfg)
	}
	if cfg := configure_sc_metrics(func(string) string { return "" }); cfg.MaxAuto != dvmobs.DefaultMaxAutoSCIDs || !cfg.Enabled() {
		t.Fatalf("default %+v", cfg)
	}
}

func TestR34TestnetGetworkWarning(t *testing.T) {
	for name, c := range map[string]struct {
		args    map[string]interface{}
		mainnet bool
		warn    bool
	}{
		"mainnet default":  {map[string]interface{}{"--getwork-bind": nil}, true, false},
		"testnet default":  {map[string]interface{}{"--getwork-bind": nil}, false, true},
		"testnet absent":   {map[string]interface{}{}, false, true},
		"testnet explicit": {map[string]interface{}{"--getwork-bind": "127.0.0.1:47500"}, false, false},
	} {
		if got := testnet_getwork_default_message(c.args, c.mainnet) != ""; got != c.warn {
			t.Errorf("%s: warn %v, want %v", name, got, c.warn)
		}
	}
	// the premise: the testnet getwork default is the mainnet one (if config changes, this warning can go)
	args, err := docopt.ParseArgs(command_line, []string{"--testnet"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if testnet_getwork_default_message(args, false) == "" {
		t.Fatal("a plain --testnet start no longer warns")
	}
}

// every argv testnet.Plan produces is accepted by derod's own docopt usage, with the values it planned
func TestR34TestnetPlanParsesWithDerodUsage(t *testing.T) {
	nodes, err := testnet.Plan("/tmp/gt-testnet-derod", 3, 47500)
	if err != nil {
		t.Fatal(err)
	}
	for i := range nodes {
		args, err := docopt.ParseArgs(command_line, testnet.Argv(nodes, i), "")
		if err != nil {
			t.Fatalf("node %d: derod refuses the planned argv: %v", i, err)
		}
		if args["--testnet"] != true || args["--rpc-bind"] != nodes[i].RPC || args["--getwork-bind"] != nodes[i].Getwork ||
			args["--p2p-bind"] != nodes[i].P2P || args["--data-dir"] != nodes[i].DataDir || len(args["--add-exclusive-node"].([]string)) != 2 {
			t.Fatalf("node %d parsed %v", i, args)
		}
		if testnet_getwork_default_message(args, false) != "" {
			t.Fatalf("node %d: a planned node warns about the default getwork port", i)
		}
	}
}
