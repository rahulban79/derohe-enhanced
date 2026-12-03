// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.

package blockchain

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// r36 (B157): the two "SC not found" lines in process_transaction_sc (SC_INSTALL after ReadSC, SC_CALL into a bricked
// or uninstalled contract) logged through logr's Error, which ignores V(1) and prints an ERROR line on every node. They
// are V(1) Info lines now, the r29 B157 construct (TestR29SCRecoverLogIsVerbosityGated): logging only, consensus guard
// S1 strips logger statements that assign nothing, so err (and so the revert) is unchanged.
//
// "error executing sc" (logger.Error after the revert decision) is left as it is: it sits under `if chain.simulator`,
// so a mainnet/testnet node never prints it; the simulator is a developer tool where an ERROR per failed call is wanted.
func TestR36SCNotFoundLogIsVerbosityGated(t *testing.T) {
	src, err := os.ReadFile("transaction_execute.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	if strings.Contains(s, `Error(nil, "SC not found"`) {
		t.Fatal(`"SC not found" still logs through Error (prints at ERROR level whatever V says)`)
	}
	if n := strings.Count(s, `logger.V(1).Info("SC not found", "scid", scid, "path", "install")`) + strings.Count(s, `logger.V(1).Info("SC not found", "scid", scid, "path", "call")`); n != 2 {
		t.Fatalf(`want 2 V(1) Info "SC not found" lines (SC_INSTALL and SC_CALL), found %d`, n)
	}
	// the error the caller acts on is still set right after each log line
	if n := len(regexp.MustCompile(`logger\.V\(1\)\.Info\("SC not found"[^\n]*\n\s*err = fmt\.Errorf\("SC not found %s", scid\)`).FindAllString(s, -1)); n != 2 {
		t.Fatalf(`want each "SC not found" log followed by err = fmt.Errorf(...), found %d`, n)
	}
	// the simulator-only ERROR stays simulator-only
	if !regexp.MustCompile(`if chain\.simulator \{\s*logger\.Error\(err, "error executing sc", "txid", txhash\)`).MatchString(s) {
		t.Fatal(`"error executing sc" is no longer gated by chain.simulator`)
	}
}
