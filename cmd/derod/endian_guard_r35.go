package main

// R35 B383 (finding GL35-05, a disclosure-class consensus bug): on a big-endian build AstroBWTv3 serializes the
// suffix array with a 2-byte stride for 4-byte writes (astrobwt/astrobwtv3/pow.go and gpu_bridge.go, the
// `!LittleEndian` branch: `PutUint32(s[i<<1:], ...)`), so every PoW hash such a node computes differs from the
// network's and it rejects every block. The hash code is consensus code and is not changed here; this is the
// non-consensus guard: derod refuses to start on such a build, before it opens a store or a port.

import (
	"fmt"
	"os"
	"runtime"

	"github.com/deroproject/derohe/astrobwt/astrobwtv3"
)

// exit_big_endian is the exit code of the refusal (sysexits EX_CONFIG): a supervisor must not restart into it
const exit_big_endian = 78

// endian_refusal is the refusal for a build whose AstroBWTv3 runs the big-endian branch (nil on a little-endian one)
func endian_refusal(little bool, goarch string) error {
	if !little {
		return fmt.Errorf("derod refuses to start: this %s build computes AstroBWTv3 with the big-endian branch, whose "+
			"suffix-array serialization differs from the network's (R35 GL35-05), so it would reject every block; "+
			"run a little-endian build", goarch)
	}
	return nil
}

var endian_exit = os.Exit // a test replaces it

// refuse_big_endian is the first statement of main
func refuse_big_endian() {
	if err := endian_refusal(astrobwtv3.LittleEndian, runtime.GOARCH); err != nil {
		fmt.Fprintln(os.Stderr, err)
		endian_exit(exit_big_endian)
	}
}
