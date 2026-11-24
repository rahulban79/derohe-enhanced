package dvm

// R34 D-GT-44 (D-21 non-consensus: tests only, no DVM semantics or gas change): every contract must install within
// the chain's per-tx storage-gas cap.
//
// gt_pool.bas v3 (21,852 bytes) needed 22,472 storage gas to install; the chain caps the storage-gas limit of any tx at
// config.MAX_STORAGE_GAS_ATOMIC_UNITS = 20,000 (dvm/sc.go Execute_sc_function: gasstorage_incoming = tx.Fees(),
// clamped), so on the simulator chain the install tx kept its 20,000 fee and installed nothing. The tests had not
// seen it because every install helper called SCInstall with fees 0 (no limit: dvm/sc.go sets GasStoreCheck only
// when gasstorage_incoming > 0) and an empty SCDATA, while on chain the SCDATA carries SC_ACTION and the whole
// source as SC_CODE (walletapi/rpcserver/rpc_transfer.go; cmd/derod/rpc/rpc_dero_estimategas.go) and its marshalled
// length is charged before Initialize runs; the gas-budget checks also exempted ":Initialize".
//
// gtInstallCapped installs exactly as blockchain/transaction_execute.go SC_INSTALL does: the chain's SCDATA and the
// cap as the storage-gas limit. The v3 install helpers (installV3, apInstall, atsvInstall) use it from R34 on, so a
// contract that outgrows the cap fails every test that installs it.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/deroproject/derohe/config"
	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
)

// gtInstallSCDATA is the SCDATA an install tx carries (rpc_transfer.go: SC_ACTION = SC_INSTALL, SC_CODE = the source).
func gtInstallSCDATA(code string) rpc.Arguments {
	return rpc.Arguments{
		{Name: rpc.SCACTION, DataType: rpc.DataUint64, Value: uint64(rpc.SC_INSTALL)},
		{Name: rpc.SCCODE, DataType: rpc.DataString, Value: code},
	}
}

// gtInstallCapped installs code with the chain's SCDATA and the largest storage-gas limit any tx can buy.
func gtInstallCapped(s *Simulator, code string, owner *rpc.Address) (scid crypto.Hash, gc, gs uint64, err error) {
	return s.SCInstall(code, map[crypto.Hash]uint64{}, gtInstallSCDATA(code), owner, config.MAX_STORAGE_GAS_ATOMIC_UNITS)
}

// R34 D-GT-44 targets, measured: gt_pool at most 18,500 (7.5 % headroom). gt_attest v3 is NOT shrunk: the unshrunk
// source is what was installed on mainnet (2026-11-19, a409fd99e526, 19,016 storage gas = 95 % of the cap); only the cap
// itself applies to it (GT-B59: a future gt_attest change must shrink it first).
// R34 WS5 (D-GT-53): gt_pool v4 (gametheory/contracts/r34/gt_pool_v4.bas, a NEW SCID) has the same 18,500 target; it
// takes S as an Initialize argument, which the install SCDATA carries (r34InstallArgs), so its argument bytes are charged
// as on chain. r34/gt_pool_v3.bas is the byte-identical archive of the v3 source (installed as such).
// R34c (GT-B59): gt_attest v4 (r34/gt_attest_v4.bas, a NEW SCID) keeps every comment in r34/gt_attest_v4.md; its target
// leaves 30 % of the cap free for later changes (v3: 19,016, 95.1 %).
// R34 closure GT-B59/B80: gt_audit v3.4 (r34/gt_audit_v34.bas, a NEW SCID, comments in the sidecar
// r34/gt_audit_v34.md) must stay at or under 15,000 (25 % headroom; v3.3 as installed takes 17,534).
// R34 GT-B47: gt_pool v4 revised in place (staged proofs, make-whole escrow, start anchor: 17,379 measured) keeps the
// 18,500 target; gt_beacon v3 (r34/gt_beacon_v3.bas, a NEW SCID) has the same target.
// R34 closure GT-B48/B49: gt_prize v3.2 and gt_service v3.1 (NEW contracts, comments in their sidecar .md) have the same
// 18,500 target (measured: 9,861 and 10,689 storage gas; after the audit round 1 fixes 10,003 and 11,168).
var r34InstallTarget = map[string]uint64{"gt_pool.bas": 18500, "r34/gt_pool_v4.bas": 18500, "r34/gt_pool_v3.bas": 18500,
	"r34/gt_attest_v4.bas": 15000, "r34/gt_audit_v34.bas": 15000, "r34/gt_beacon_v3.bas": 18500,
	"r34/gt_prize_v32.bas": 18500, "r34/gt_service_v31.bas": 18500}

// r34InstallArgs are the install-tx arguments of contracts whose Initialize takes parameters (the sim value of S for
// v4 is the v3 value; the mainnet S is chosen from the WS4 lock_leverage table, and its 8 bytes are the same size).
var r34InstallArgs = map[string]rpc.Arguments{"r34/gt_pool_v4.bas": {{Name: "S", DataType: rpc.DataUint64, Value: uint64(100000)}}}

func TestR34InstallCapEveryContract(t *testing.T) {
	cap := uint64(config.MAX_STORAGE_GAS_ATOMIC_UNITS)
	if cap != 20000 {
		t.Fatalf("config.MAX_STORAGE_GAS_ATOMIC_UNITS = %d, the R34 targets assume 20000", cap)
	}
	var files []string
	for _, g := range []string{"../gametheory/contracts/*.bas", "../gametheory/contracts/r33/*.bas", "../gametheory/contracts/r34/*.bas"} {
		m, _ := filepath.Glob(g)
		files = append(files, m...)
	}
	sort.Strings(files)
	if len(files) < 19 {
		t.Fatalf("found %d contracts, want the 6 v3, the 6 r33 and the 7 r34 (pool v3 archive, pool v4, beacon v3, attest v4, audit v3.4, prize v3.2, service v3.1) sources", len(files))
	}
	for _, k := range []string{"r34/gt_pool_v4.bas", "r34/gt_beacon_v3.bas", "r34/gt_attest_v4.bas", "r34/gt_audit_v34.bas", "r34/gt_prize_v32.bas", "r34/gt_service_v31.bas"} {
		if _, ok := r34InstallTarget[k]; !ok {
			t.Fatalf("no install target for %s", k)
		}
		found := false
		for _, f := range files {
			found = found || strings.HasSuffix(f, "/contracts/"+k)
		}
		if !found {
			t.Fatalf("%s is not among the installed sources", k)
		}
	}
	t.Logf("%-40s %7s %8s %8s %6s", "contract", "bytes", "storage", "headroom", "%cap")
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		rel := strings.TrimPrefix(f, "../gametheory/contracts/")
		w := gtNew(t, "owner")
		scid, _, gs, err := gtInstallCapped(w.s, string(b), w.addr["owner"])
		if args, ok := r34InstallArgs[rel]; ok { // the chain's SCDATA: the caller's arguments, then SC_ACTION and SC_CODE
			scid, _, gs, err = w.s.SCInstall(string(b), map[crypto.Hash]uint64{}, append(append(rpc.Arguments{}, args...), gtInstallSCDATA(string(b))...),
				w.addr["owner"], config.MAX_STORAGE_GAS_ATOMIC_UNITS)
		}
		if err != nil {
			t.Errorf("%s (%d bytes) does not install within the %d storage-gas cap: %v", rel, len(b), cap, err)
			continue
		}
		if strings.Contains(string(b), `STORE("ver"`) {
			if w.read(scid, "ver") == nil {
				t.Errorf("%s: installed but Initialize stored no \"ver\"", rel)
			}
		}
		t.Logf("%-40s %7d %8d %8d %5.1f%%", rel, len(b), gs, cap-gs, 100*float64(gs)/float64(cap))
		if gs <= uint64(len(b)) {
			t.Errorf("%s: storage gas %d does not cover the source bytes %d (the SCDATA is not charged)", rel, gs, len(b))
		}
		if lim, ok := r34InstallTarget[rel]; ok && gs > lim {
			t.Errorf("%s: install storage gas %d above the R34 target %d", rel, gs, lim)
		}
	}
}

// A planted oversized contract (gt_pool v3 with 7,000 bytes of comment) must fail the capped install, and the
// pre-R34 test path (empty SCDATA, fees 0) installs it: this is the gap the tests had.
func TestR34InstallCapPlantedOversized(t *testing.T) {
	big := gtCodeV3(t, "gt_pool.bas") + strings.Repeat("// padding: a comment costs storage gas at install\n", 140)
	w := gtNew(t, "owner")
	if _, _, gs, err := gtInstallCapped(w.s, big, w.addr["owner"]); err == nil {
		t.Fatalf("planted %d-byte contract installed under the cap (storage %d)", len(big), gs)
	} else if !strings.Contains(err.Error(), "ConsumeStorageGas") { // sc.go recovers the "Insufficient Storage Gas" panic into a stack trace
		t.Fatalf("planted contract failed for another reason: %v", err)
	} else {
		t.Logf("planted %d-byte contract refused: the storage-gas panic in Shared_State.ConsumeStorageGas", len(big))
	}
	w2 := gtNew(t, "owner")
	if _, _, gs, err := w2.s.SCInstall(big, map[crypto.Hash]uint64{}, rpc.Arguments{}, w2.addr["owner"], 0); err != nil {
		t.Fatalf("the uncapped legacy path refused it too (%v): the planted case no longer shows the gap", err)
	} else {
		t.Logf("legacy path (empty SCDATA, fees 0) installed it with storage %d: no limit, source not charged", gs)
	}
}

// The v3 helpers route through gtInstallCapped: their recorded Initialize storage gas includes the source bytes.
func TestR34InstallCapHelpersEnforce(t *testing.T) {
	w := gtNew(t, "owner")
	for _, f := range []string{"gt_pool.bas", "gt_beacon.bas"} {
		w.installV3(f, "owner")
		if gs := w.gas[f+":Initialize"][1]; gs <= uint64(len(gtCodeV3(t, f))) || gs > config.MAX_STORAGE_GAS_ATOMIC_UNITS {
			t.Errorf("installV3 %s recorded storage %d: not the capped chain path", f, gs)
		}
	}
	w.apInstall("gt_prize.bas", "owner")
	w.atsvInstall("gt_attest.bas", "owner")
	if gs := w.gas["gt_attest.bas(v3):Initialize"][1]; gs <= uint64(len(gtCodeV3(t, "gt_attest.bas"))) {
		t.Errorf("atsvInstall recorded storage %d: not the capped chain path", gs)
	}
	if gs := w.gas["gt_prize.bas:Initialize"][1]; gs <= uint64(len(gtCodeV3(t, "gt_prize.bas"))) {
		t.Errorf("apInstall recorded storage %d: not the capped chain path", gs)
	}
}

// ---------------------------------------------------------------- R34h GT-B59: the install HEADROOM rule
//
// RULE (D-GT-44, GT-B59): every installed-live contract source (gametheory/contracts/*.bas and r34/*.bas, the
// generations harness/runtime/gt_retired_mainnet.json lists as live; r33/ is the frozen, retired copy and is exempt)
// must install with at least gtHeadroomMinPct % of the 20,000 storage-gas cap left free, i.e. at most
// gtHeadroomCeiling() storage gas, so a later fix has room to land without first rewriting the contract. A source above
// that line passes ONLY with an explicit allowance below, which names the exact bytes (sha12 of the file), the measured
// install storage gas it may not exceed (pinned to the measurement: any growth fails) and the reason. An allowance is
// bound to the bytes: a changed source loses it and must meet the rule, so "shrink first" is enforced, not stated. An
// allowance whose source is back under the line, or that names no reason, also fails (no dead or silent allowances).
const gtHeadroomMinPct = 20

func gtHeadroomCeiling() uint64 {
	return uint64(config.MAX_STORAGE_GAS_ATOMIC_UNITS) * (100 - gtHeadroomMinPct) / 100
}

type gtHeadroomAllowance struct {
	sha12  string // the exact source bytes the allowance covers
	maxGas uint64 // the measured install storage gas; a source above it fails
	reason string
}

// Measured by TestR34InstallCapEveryContract (2026-11-22, this tree).
var gtHeadroomAllowances = map[string]gtHeadroomAllowance{
	"gt_attest.bas": {"29eef00696df", 19016, "gt_attest v3 as installed on mainnet (run r34-mainnet-v3), 95.1 % of the cap; " +
		"frozen: its successor r34/gt_attest_v4.bas (14,982, 74.9 %) carries every change, comments in a sidecar"},
	"gt_audit.bas": {"f214843a190e", 17534, "gt_audit v3.3 as installed on mainnet (run r34-mainnet-v3), 87.7 %, no comment-only " +
		"lines left; frozen: its successor r34/gt_audit_v34.bas (13,993, 70.0 %) carries every change"},
	"r34/gt_pool_v4.bas": {"be3d9900cb48", 18044, "gt_pool v4 as installed on mainnet (run r34e-pool-mainnet-v4), 90.2 %, " +
		"1,956 headroom; any pool v5 must first shrink below the line (sidecar its comments into gt_pool.md, then real code " +
		"reduction) before adding code"},
}

// gtHeadroomProblems applies the rule to measured install storage gas and source sha12 per live file. Pure.
func gtHeadroomProblems(gas map[string]uint64, sha map[string]string, allow map[string]gtHeadroomAllowance) []string {
	var out []string
	lim := gtHeadroomCeiling()
	keys := make([]string, 0, len(gas))
	for k := range gas {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, f := range keys {
		g := gas[f]
		a, ok := allow[f]
		switch {
		case ok && strings.TrimSpace(a.reason) == "":
			out = append(out, f+": allowance without a reason")
		case ok && g <= lim:
			out = append(out, fmt.Sprintf("%s: %d is under the %d line: drop its stale allowance", f, g, lim))
		case g <= lim:
		case !ok:
			out = append(out, fmt.Sprintf("%s: install storage gas %d above the %d line (%d %% headroom rule) and no allowance", f, g, lim, gtHeadroomMinPct))
		case a.sha12 != sha[f]:
			out = append(out, fmt.Sprintf("%s: the allowance covers %s, the source is now %s: a changed source must meet the line (shrink first)", f, a.sha12, sha[f]))
		case g > a.maxGas:
			out = append(out, fmt.Sprintf("%s: install storage gas %d above its allowance %d", f, g, a.maxGas))
		}
	}
	for f := range allow {
		if _, ok := gas[f]; !ok {
			out = append(out, f+": allowance for a file that is not a live source")
		}
	}
	sort.Strings(out)
	return out
}

// gtLiveInstallGas measures the capped install of every live source (the chain's SCDATA, r34InstallArgs included).
func gtLiveInstallGas(t *testing.T) (map[string]uint64, map[string]string) {
	t.Helper()
	// the live sources: the root generation and r34/ (r33/ is the frozen copy, exempt); globbed per directory
	files, _ := filepath.Glob("../gametheory/contracts/*.bas")
	r34files, _ := filepath.Glob(filepath.Join("../gametheory/contracts", "r34", "*.bas"))
	files = append(files, r34files...)
	gas, sha := map[string]uint64{}, map[string]string{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		rel := strings.TrimPrefix(f, "../gametheory/contracts/")
		w := gtNew(t, "owner")
		a := append(append(rpc.Arguments{}, r34InstallArgs[rel]...), gtInstallSCDATA(string(b))...)
		_, _, gs, err := w.s.SCInstall(string(b), map[crypto.Hash]uint64{}, a, w.addr["owner"], config.MAX_STORAGE_GAS_ATOMIC_UNITS)
		if err != nil {
			t.Fatalf("%s does not install under the cap: %v", rel, err)
		}
		h := sha256.Sum256(b)
		gas[rel], sha[rel] = gs, hex.EncodeToString(h[:])[:12]
	}
	if len(gas) < 12 {
		t.Fatalf("found %d live sources, want the 6 root and the 7 r34 files", len(gas))
	}
	return gas, sha
}

func TestR34hInstallHeadroomLive(t *testing.T) {
	gas, sha := gtLiveInstallGas(t)
	for _, p := range gtHeadroomProblems(gas, sha, gtHeadroomAllowances) {
		t.Error(p)
	}
	n := 0
	for f, g := range gas {
		if g > gtHeadroomCeiling() {
			n++
			t.Logf("%-24s %s %6d of %d (%.1f %%) ALLOWED: %s", f, sha[f], g, config.MAX_STORAGE_GAS_ATOMIC_UNITS,
				100*float64(g)/float64(config.MAX_STORAGE_GAS_ATOMIC_UNITS), gtHeadroomAllowances[f].reason)
		}
	}
	t.Logf("%d live sources, line %d (%d %% headroom), %d above it under an allowance", len(gas), gtHeadroomCeiling(), gtHeadroomMinPct, n)
}

// Planted defects: each must be reported by the rule (a rule that passes them is not the rule stated above).
func TestR34hInstallHeadroomRulePlanted(t *testing.T) {
	gas, sha := gtLiveInstallGas(t)
	cp := func() (map[string]uint64, map[string]string, map[string]gtHeadroomAllowance) {
		g, s, a := map[string]uint64{}, map[string]string{}, map[string]gtHeadroomAllowance{}
		for k, v := range gas {
			g[k] = v
		}
		for k, v := range sha {
			s[k] = v
		}
		for k, v := range gtHeadroomAllowances {
			a[k] = v
		}
		return g, s, a
	}
	cases := []struct {
		name, want string
		mut        func(map[string]uint64, map[string]string, map[string]gtHeadroomAllowance)
	}{
		{"pool v4 without an allowance", "no allowance", func(g map[string]uint64, s map[string]string, a map[string]gtHeadroomAllowance) {
			delete(a, "r34/gt_pool_v4.bas")
		}},
		{"pool v4 grows by 1", "above its allowance", func(g map[string]uint64, s map[string]string, a map[string]gtHeadroomAllowance) {
			g["r34/gt_pool_v4.bas"]++
		}},
		{"pool v4 source changed", "shrink first", func(g map[string]uint64, s map[string]string, a map[string]gtHeadroomAllowance) {
			s["r34/gt_pool_v4.bas"] = "000000000000"
		}},
		{"allowance without a reason", "without a reason", func(g map[string]uint64, s map[string]string, a map[string]gtHeadroomAllowance) {
			x := a["gt_audit.bas"]
			x.reason = " "
			a["gt_audit.bas"] = x
		}},
		{"stale allowance", "stale allowance", func(g map[string]uint64, s map[string]string, a map[string]gtHeadroomAllowance) {
			g["gt_audit.bas"] = gtHeadroomCeiling()
		}},
		{"a new live source at 16,001", "no allowance", func(g map[string]uint64, s map[string]string, a map[string]gtHeadroomAllowance) {
			g["r34/gt_new.bas"], s["r34/gt_new.bas"] = gtHeadroomCeiling()+1, "111111111111"
		}},
		{"allowance for a removed file", "not a live source", func(g map[string]uint64, s map[string]string, a map[string]gtHeadroomAllowance) {
			a["r34/gt_gone.bas"] = gtHeadroomAllowance{"222222222222", 19000, "gone"}
		}},
	}
	if p := gtHeadroomProblems(gas, sha, gtHeadroomAllowances); len(p) != 0 {
		t.Fatalf("the live tree must pass before the planted cases mean anything: %v", p)
	}
	for _, c := range cases {
		g, s, a := cp()
		c.mut(g, s, a)
		p := gtHeadroomProblems(g, s, a)
		if len(p) == 0 || !strings.Contains(strings.Join(p, " | "), c.want) {
			t.Errorf("planted %q not caught (want %q): %v", c.name, c.want, p)
		}
	}
	t.Logf("%d/%d planted headroom defects caught", len(cases), len(cases))
}
