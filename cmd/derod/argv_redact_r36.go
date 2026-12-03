// Copyright 2017-2021 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.
// GPG: 0F39 E425 8C65 3947 702A  8234 08B2 0360 A03A 9DE8
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
// THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
// SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
// HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
// OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
// SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

package main

import "fmt"

// r36 (B375, HT-PRIV): derod logged its whole parsed command line at V(1) ("Arguments", globals.Arguments), so a log
// shared for a bug report carried the bind addresses, the peers it was pinned to, the data and log directories, the
// proxy, the node tag and the integrator address. The startup line now logs a copy in which every flag that names a
// place, a peer or an identity keeps only whether it was given and its length.

// redacted_flags are the flags whose VALUES are never logged.
var redacted_flags = map[string]bool{
	"--rpc-bind": true, "--p2p-bind": true, "--getwork-bind": true,
	"--add-exclusive-node": true, "--add-priority-node": true,
	"--data-dir": true, "--log-dir": true, "--socks-proxy": true,
	"--node-tag": true, "--integrator-address": true,
}

// redacted_arguments returns a copy of the parsed docopt arguments with the value of every redacted flag replaced by
// "<redacted N chars>" (a string) or "<redacted N values>" (a repeated flag); an absent flag (nil) stays nil, a bool
// stays as it is. The input map is not changed.
func redacted_arguments(args map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(args))
	for k, v := range args {
		if !redacted_flags[k] || v == nil {
			out[k] = v
			continue
		}
		switch x := v.(type) {
		case string:
			out[k] = fmt.Sprintf("<redacted %d chars>", len(x))
		case []string:
			out[k] = fmt.Sprintf("<redacted %d values>", len(x))
		case bool:
			out[k] = x
		default:
			out[k] = "<redacted>"
		}
	}
	return out
}
