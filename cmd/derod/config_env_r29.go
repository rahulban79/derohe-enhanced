// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.
// GPG: 0F39 E425 8C65 3947 702A  8234 08B2 0360 A03A 9DE8

package main

// r29 (decisions, dero-rft §7 B141, user decision 2026-11-08 (a)): derod refuses to start when the environment moves
// a consensus parameter (config.Settings, read by blockchain/difficulty.go) or when that check cannot run. R27 only
// reported it (config_env_r27.go); a node that computes a different difficulty floor forks itself off the network,
// so starting is now refused. config/ and blockchain/ are unchanged (guard S1).

import (
	"fmt"
	"os"
	"strings"

	"github.com/deroproject/derohe/config"
)

// refuse_on_consensus_env_overrides runs after report_consensus_env_overrides; it calls exit(1) and returns true when
// a consensus Settings field the network does not allow to move differs from its envDefault (the variables are
// named, their values are not echoed), or when the check itself failed.
//
// r35 (dero-rft §7 B367, GL35-03): the check ran BEFORE globals.Initialize (InitNetwork) and refused any override on
// any network, so the documented testnet recipe TESTNET_MINIMUM_DIFFICULTY=1 TESTNET_BOOTSTRAP_DIFFICULTY=1 could
// not start a testnet node. main now runs it after Initialize: on mainnet every override is still refused; on
// testnet the TESTNET_* fields (the only ones blockchain/difficulty.go reads there) are allowed and stay reported by
// report_consensus_env_overrides (one ERROR line each, gauge config_consensus_env_overrides); any other override is
// refused there too.
func refuse_on_consensus_env_overrides(exit func(int), mainnet bool) bool {
	if consensus_env_check_failed {
		logger.Error(nil, "refusing to start: the consensus settings could not be checked")
		fmt.Fprintln(os.Stderr, "derod: refusing to start: the consensus settings could not be checked")
		exit(1)
		return true
	}
	if consensus_env_overrides == 0 {
		return false
	}
	ov, _ := consensus_setting_overrides(config.Settings)
	names := make([]string, 0, len(ov))
	for _, o := range ov {
		if !mainnet && strings.HasPrefix(o.Env, TESTNET_SETTING_PREFIX) {
			continue // allowed on testnet (reported above)
		}
		names = append(names, o.Env)
	}
	if len(names) == 0 {
		logger.Info("testnet: TESTNET_* consensus overrides allowed (this node computes a different difficulty than the public testnet)",
			"overrides", consensus_env_overrides)
		return false
	}
	msg := fmt.Sprintf("refusing to start: the environment overrides consensus parameter(s) %s; unset them (this node would compute a different difficulty than the network)", strings.Join(names, ", "))
	logger.Error(nil, msg)
	fmt.Fprintln(os.Stderr, "derod: "+msg)
	exit(1)
	return true
}

// TESTNET_SETTING_PREFIX names the Settings fields only a testnet node reads.
const TESTNET_SETTING_PREFIX = "TESTNET_"
