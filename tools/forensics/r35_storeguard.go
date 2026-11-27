// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.
// GPG: 0F39 E425 8C65 3947 702A  8234 08B2 0360 A03A 9DE8
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.

package main

// R35 B377 (cr-tools-mirror FX-01): the shared store guard (tools/internal/storeguard) for this tool. extract.go openCopy opens a
// store only when FORENSICS_STORE_COPY_OK names the opened path exactly, and that file is pinned by the sealed forensics
// datasets (forensics/<version>/manifest.json "tools"; harness/forensics/verify_dataset.py L3), so it is not edited:
// this init hook refuses the confirmation itself when it names a live store (node 1's or node 2's datadir, a
// DERO_LIVE_STORES root, or the --data-dir of any running derod), which guards every open. Not a consensus path.

import (
	"fmt"
	"os"

	"github.com/deroproject/derohe/tools/internal/storeguard"
)

var storeGuardExit = os.Exit // a test replaces it

// confirmGuard is the check the init hook runs (nil when FORENSICS_STORE_COPY_OK is unset or names no live store).
func confirmGuard() error { return storeguard.GuardConfirmation("FORENSICS_STORE_COPY_OK") }

func init() {
	if err := confirmGuard(); err != nil {
		fmt.Fprintln(os.Stderr, "forensics:", err)
		storeGuardExit(2)
	}
}
