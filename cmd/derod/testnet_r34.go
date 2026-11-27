// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.
// GPG: 0F39 E425 8C65 3947 702A  8234 08B2 0360 A03A 9DE8

package main

// r34 W34-11 (CRIT-11, GT-B2): a testnet derod with no --getwork-bind listens on 0.0.0.0:10100, because
// config.Testnet.GETWORK_Default_Port is 10100, the mainnet getwork port. On a mining host the bind then fails next
// to the mainnet node, or, while the mainnet node is down, a mainnet miner aimed at 127.0.0.1:10100 mines testnet
// jobs. The default itself is kept (dero-miner --testnet dials 127.0.0.1:10100, so changing it would break the
// upstream pairing, and config/ is consensus-guarded); derod now says so at start. testnet/ plans isolated nodes
// with explicit ports.

import "github.com/deroproject/derohe/config"

// R35 GT-B135(d): the default is now loopback (rpc.getwork_default_bind), still on port 10100
const testnet_getwork_warning = "WARNING: testnet getwork uses the default 127.0.0.1:10100, the MAINNET getwork port: a mainnet miner on this host aimed at 127.0.0.1:10100 would mine this testnet; pass --getwork-bind=127.0.0.1:<port> (testnet/gt-testnet plans isolated nodes)"

// testnet_getwork_default_message is the start-up warning for these arguments ("" when none is due). Pure on args and
// the chain configs.
func testnet_getwork_default_message(args map[string]interface{}, mainnet bool) string {
	if mainnet || config.Testnet.GETWORK_Default_Port != config.Mainnet.GETWORK_Default_Port {
		return ""
	}
	if v, ok := args["--getwork-bind"]; ok && v != nil {
		if s, ok := v.(string); ok && s != "" {
			return ""
		}
	}
	return testnet_getwork_warning
}

func warn_testnet_getwork_default(args map[string]interface{}, mainnet bool) {
	if msg := testnet_getwork_default_message(args, mainnet); msg != "" {
		logger.Info(msg)
	}
}
