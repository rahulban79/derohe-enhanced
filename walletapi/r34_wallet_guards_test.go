package walletapi

// r34 rpc-wallet (W34-6): INF-G8 checked Amount+Burn sum, INF-G9 no stdout writes on the transfer build path.

import (
	"math"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
)

func TestR34AmountsRequiredOverflow(t *testing.T) {
	other := crypto.HashHexToHash(strings.Repeat("cd", 32))
	for name, tr := range map[string][]rpc.Transfer{
		"amount+burn":       {{Amount: math.MaxUint64, Burn: 2}},
		"two transfers":     {{Amount: math.MaxUint64 - 1}, {Amount: 5}},
		"burns on one scid": {{SCID: other, Burn: math.MaxUint64}, {SCID: other, Burn: 1}},
	} {
		if _, err := amounts_required(tr); err == nil || !strings.Contains(err.Error(), "overflows") {
			t.Fatalf("%s: err %v", name, err)
		}
	}
	got, err := amounts_required([]rpc.Transfer{{Amount: 3, Burn: 4}, {Amount: 5}, {SCID: other, Burn: math.MaxUint64}})
	var zero crypto.Hash
	if err != nil || got[zero] != 12 || got[other] != math.MaxUint64 {
		t.Fatalf("sums %v err %v", got, err)
	}
}

// the overflow is refused by TransferPayload0 itself, before any balance, ring or proof work (an offline wallet
// would otherwise fail later with a balance error)
func TestR34TransferPayload0RefusesOverflow(t *testing.T) {
	w, err := Create_Encrypted_Wallet_Random_Memory("")
	if err != nil {
		t.Fatal(err)
	}
	dest := w.GetAddress().String()
	_, err = w.TransferPayload0([]rpc.Transfer{{Destination: dest, Amount: math.MaxUint64, Burn: 2}}, 0, false, rpc.Arguments{}, 0, true)
	if err == nil || !strings.Contains(err.Error(), "overflows") {
		t.Fatalf("err %v, want the overflow refusal", err)
	}
}

// INF-G9: gt-wallet serve's stdout carries the JSON line the playbooks parse; the transfer build path must not print
func TestR34NoStdoutOnTransferPath(t *testing.T) {
	print := regexp.MustCompile(`^\s*fmt\.Print`)
	for _, f := range []string{"wallet_transfer.go", "transaction_build.go", "daemon_communication.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			if print.MatchString(line) {
				t.Fatalf("%s:%d writes to stdout: %s", f, i+1, strings.TrimSpace(line))
			}
		}
	}
}

// r34c GT-B55 I12: a burn followed by any later transfer of its SCID (a second burn, or a plain payment that credits
// 0) is refused (the chain credits only the last payload per SCID); burns to different SCIDs,
// a plain amount BEFORE a burn, and zero burns pass; TransferPayload0 refuses before any balance, ring or proof work
func TestR34cBurnsDistinct(t *testing.T) {
	a := crypto.HashHexToHash(strings.Repeat("ab", 32))
	b := crypto.HashHexToHash(strings.Repeat("cd", 32))
	var zero crypto.Hash
	for name, tr := range map[string][]rpc.Transfer{
		"two burns one scid":  {{SCID: a, Burn: 1}, {SCID: a, Burn: 2}},
		"base scid twice":     {{SCID: zero, Burn: 5}, {Amount: 3}, {SCID: zero, Burn: 1}},
		"third repeats first": {{SCID: a, Burn: 1}, {SCID: b, Burn: 1}, {SCID: a, Burn: 9}},
		"burn then payment":   {{SCID: a, Burn: 1}, {SCID: a, Amount: 2}}, // chain credits 0 (last payload's BurnValue)
		"base burn then pay":  {{SCID: zero, Burn: 5}, {SCID: b, Burn: 1}, {Amount: 3}},
	} {
		if err := burns_distinct(tr); err == nil || !strings.Contains(err.Error(), "only the last burn") {
			t.Fatalf("%s: err %v", name, err)
		}
	}
	for name, tr := range map[string][]rpc.Transfer{
		"distinct scids":   {{SCID: a, Burn: 1}, {SCID: b, Burn: 2}, {SCID: zero, Burn: 3}},
		"amounts only":     {{SCID: a, Amount: 1}, {SCID: a, Amount: 2}},
		"amount then burn": {{SCID: a, Amount: 2}, {SCID: a, Burn: 1}}, // the burn is the last payload of a: credited
		"empty":            nil,
	} {
		if err := burns_distinct(tr); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	w, err := Create_Encrypted_Wallet_Random_Memory("")
	if err != nil {
		t.Fatal(err)
	}
	dest := w.GetAddress().String()
	_, err = w.TransferPayload0([]rpc.Transfer{{Destination: dest, SCID: a, Burn: 1}, {Destination: dest, SCID: a, Burn: 2}}, 0, false, rpc.Arguments{}, 0, true)
	if err == nil || !strings.Contains(err.Error(), "only the last burn") {
		t.Fatalf("TransferPayload0: err %v, want the duplicate-burn refusal", err)
	}
}
