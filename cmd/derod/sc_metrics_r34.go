// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.
// GPG: 0F39 E425 8C65 3947 702A  8234 08B2 0360 A03A 9DE8

package main

// r34 W34-11 (CRIT-11, D-21 non-consensus): per-contract SC metrics on /metrics (glue/dvmobs/scid_r34.go).
// DERO_SC_METRICS_SCIDS=<scid>,<scid>  contracts always tracked (at most 64)
// DERO_SC_METRICS_MAX_SCIDS=<n>        further contracts tracked on their first successful execution (default 32,
//                                      0..1024; 0 with an empty watch list turns the sc_scid_* families off)

import "github.com/deroproject/derohe/glue/dvmobs"

// configure_sc_metrics installs the per-SCID tracker on the observer derod wraps the chain logger with and returns
// the configuration it applied.
func configure_sc_metrics(getenv func(string) string) dvmobs.TrackerConfig {
	cfg, problems := dvmobs.ConfigFromEnv(getenv)
	for _, p := range problems {
		logger.Info("WARNING: per-SCID SC metrics: " + p)
	}
	dvmobs.Default.SetTracker(dvmobs.NewTracker(cfg))
	logger.V(1).Info("per-SCID SC metrics", "enabled", cfg.Enabled(), "max_auto_scids", cfg.MaxAuto, "watched_scids", len(cfg.Watch))
	return cfg
}
