package dvm

// R34 W34-7 (dero-game-theory-rft §8.4, D-GT-38): defensive regression tests for the DVM interpreter. Tests only;
// no DVM semantics, gas or storage change (D-21). Four parts:
//
//  1. determinism. TestR34RobustReplayScenarios runs every R32/R32a/R33 contract test twice under fixed seeds:
//     both runs must pass, and the gas tables the scenarios dump (GT_GAS_OUT) must be byte-identical.
//     TestR34RobustTranscriptDeterminism replays six contract scenarios (attest, service, prize, audit, pool,
//     beacon) three times each in fresh simulators, on the frozen R33 source and on the current source. Every
//     call's success, error text, compute gas and storage gas must match, and so must the full committed state:
//     every key/value and the merkle hash of the balance, SC-meta and every SC/asset tree. Go randomises every map
//     range, so three runs commit the same writes in different orders. TestR34RobustCommitOrderIndependent pins
//     the graviton property the commit loops rely on (simulator.go ProcessExternal, sc.go Execute_sc_function).
//  2. metering. TestR34RobustBuiltinComputeGasCharged: every builtin in func_table is called once by a real
//     contract. Raising its table cost by 7,919 must raise the call's compute gas by exactly 7,919, so the charge
//     comes from the table and happens once. A builtin added to dvm_functions.go without an entry here fails, and so
//     does one with cost 0. TestR34RobustStorageGasPerWrite measures what every storage write costs.
//     TestR34RobustStorageWriteSitesCharged scans the sources: every function that writes TX_Storage.RawKeys must
//     charge storage gas, except the pinned DELETE tombstone.
//  3. panic recovery. TestR34RobustRecoverSitesPinned lists the entry points that recover, with file:line.
//     TestR34RobustMalformedSourceNoCrash covers about 300 malformed and mutated sources, and
//     TestR34RobustMalformedArgsNoCrash covers malformed call arguments and entrypoints. Both check that the
//     recovering entry points return an error and never let a panic escape. They also pin the entry points that do
//     NOT recover (runSmartContract_internal, the Simulator's RunSC and its ErrorRevert).
//  4. GT-B7. TestR34RobustGTB7OwnAssetSanityPinned pins what SanityCheckExternalTransfers (dvm/simulator.go:203-248)
//     does for the SC's own asset, next to DERO and a foreign asset, as a disclosure-style unit test.

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"math/big"
	mrand "math/rand"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/deroproject/derohe/config"
	"github.com/deroproject/derohe/cryptography/bn256"
	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/globals"
	"github.com/deroproject/derohe/rpc"
	"github.com/deroproject/graviton"
)

// ---------------------------------------------------------------------------------------------------------------
// shared helpers

// r34rSeed fixes the two random sources the Simulator draws from: globals.Global_Random (SCInstall's scid and blid,
// simulator.go:93-99) and the math/rand top-level source (RunSC's blid and txid, simulator.go:129-130; go.mod says
// go 1.17, so rand.Seed is honoured). Both are restored when the test ends.
func r34rSeed(t *testing.T, seed int64) {
	t.Helper()
	old := globals.Global_Random
	globals.Global_Random = mrand.New(mrand.NewSource(seed))
	mrand.Seed(seed) //nolint:staticcheck // deliberate: the Simulator reads the top-level source
	t.Cleanup(func() {
		globals.Global_Random = old
		mrand.Seed(time.Now().UnixNano()) //nolint:staticcheck
	})
}

var r34rPtrRE = regexp.MustCompile(`0x[0-9a-fA-F]+`)

// r34rErr normalises an error for comparison: it cuts the text before a stack trace and blanks pointers. The text
// is not consensus state, and RunSmartContract appends debug.Stack() (dvm.go:349).
func r34rErr(err error) string {
	if err == nil {
		return "<nil>"
	}
	s := err.Error()
	for _, cut := range []string{"Stack trace", " stack "} {
		if i := strings.Index(s, cut); i >= 0 {
			s = s[:i]
		}
	}
	return r34rPtrRE.ReplaceAllString(s, "0x?")
}

// r34rNoEscape runs fn and returns any panic that escapes it.
func r34rNoEscape(fn func()) (p interface{}) {
	defer func() { p = recover() }()
	fn()
	return
}

// r34rTree lists every key/value of a tree in cursor order, then its merkle hash.
func r34rTree(t *testing.T, name string, tr *graviton.Tree) []string {
	t.Helper()
	out := []string{}
	c := tr.Cursor()
	for k, v, err := c.First(); err == nil; k, v, err = c.Next() {
		out = append(out, fmt.Sprintf("%s %x=%x", name, k, v))
	}
	h, err := tr.Hash()
	if err != nil {
		t.Fatalf("%s: hash: %v", name, err)
	}
	return append(out, fmt.Sprintf("%s HASH %x", name, h))
}

// r34rWorldState is the full committed simulator state: the balance tree, the SC meta tree, and every SC/asset tree
// the simulator holds, sorted by id.
func r34rWorldState(t *testing.T, s *Simulator) []string {
	t.Helper()
	out := r34rTree(t, "balance", s.balance_tree)
	out = append(out, r34rTree(t, "scmeta", s.sc_tree)...)
	ids := make([]string, 0, len(s.cache))
	for id := range s.cache {
		ids = append(ids, string(id[:]))
	}
	sort.Strings(ids)
	for _, id := range ids {
		var h crypto.Hash
		copy(h[:], id)
		out = append(out, r34rTree(t, "tree:"+hex.EncodeToString(h[:4]), s.cache[h])...)
	}
	return out
}

// the fixed inputs of the direct executor
var (
	r34rSCID   = crypto.Hash{0x34, 0x72, 0x6f, 0x62, 0x75, 0x73, 0x74, 0x31}
	r34rBLID   = crypto.Hash{0x34, 0xb1}
	r34rTXID   = crypto.Hash{0x34, 0x7d}
	r34rSigner = func() (s [33]byte) {
		copy(s[:], new(bn256.G1).ScalarMult(crypto.G, big.NewInt(34)).EncodeCompressed())
		return
	}()
)

type r34rRun struct {
	gc, gs uint64
	err    error
	data   *Tree_Wrapper
}

// r34rExec runs entry of code once through Execute_sc_function, the function the chain calls
// (blockchain/transaction_execute.go:359, :395), on a fresh in-memory store with fixed scid, blid, txid, height,
// timestamp and signer. gasStorage 0 disables the storage-gas limit (sc.go:247-255). It fails the test if code does
// not parse or if a panic escapes.
func r34rExec(t *testing.T, code, entry string, args rpc.Arguments, gasStorage uint64) r34rRun {
	t.Helper()
	sc, _, err := ParseSmartContract(code)
	if err != nil {
		t.Fatalf("parse: %v\n%s", err, code)
	}
	store, err := graviton.NewMemStore()
	if err != nil {
		t.Fatal(err)
	}
	ss, err := store.LoadSnapshot(0)
	if err != nil {
		t.Fatal(err)
	}
	sct, err := ss.GetTree(config.SC_META)
	if err != nil {
		t.Fatal(err)
	}
	data := Wrapped_tree(map[crypto.Hash]*graviton.Tree{}, ss, r34rSCID)
	data.Put(SC_Code_Key(r34rSCID), Variable{Type: String, ValueString: code}.MarshalBinaryPanic())
	var r r34rRun
	if p := r34rNoEscape(func() {
		r.gc, r.gs, r.err = Execute_sc_function(&Tree_Wrapper{Tree: sct, Entries: map[string][]byte{}}, data, r34rSCID,
			100, 100, 1700000000, r34rBLID, r34rTXID, sc, entry, 1, 0, r34rSigner, map[crypto.Hash]uint64{}, args, gasStorage, true)
	}); p != nil {
		t.Fatalf("a panic escaped Execute_sc_function (it recovers at sc.go:123): %v", p)
	}
	r.data = data
	return r
}

// ---------------------------------------------------------------------------------------------------------------
// 1. determinism

// r34rScenarioTests lists every R32/R32a/R33 contract test (dvm/r32*_test.go, dvm/r33*_test.go at 885a527b).
// TestR34RobustScenarioListComplete fails when a test is added to those files and not listed here.
var r34rScenarioTests = []struct {
	name string
	fn   func(*testing.T)
}{
	{"TestR32GTAttestHonestUnchallenged", TestR32GTAttestHonestUnchallenged},
	{"TestR32GTAttestFalseClaimRejected", TestR32GTAttestFalseClaimRejected},
	{"TestR32GTAttestHonestChallengedUpheld", TestR32GTAttestHonestChallengedUpheld},
	{"TestR32GTAttestNoJurorsUpholds", TestR32GTAttestNoJurorsUpholds},
	{"TestR32GTAttestGuards", TestR32GTAttestGuards},
	{"TestR32GTServiceRebate", TestR32GTServiceRebate},
	{"TestR32GTPrizeRound", TestR32GTPrizeRound},
	{"TestR32GTPrizeFairnessAndBoost", TestR32GTPrizeFairnessAndBoost},
	{"TestR32GTGasBound", TestR32GTGasBound},
	{"TestR32aSimulatorQuietWithoutDebug", TestR32aSimulatorQuietWithoutDebug},
	{"TestR33AuditA01ReinitByAnyone", TestR33AuditA01ReinitByAnyone},
	{"TestR33AuditA01PrizeReinitDrain", TestR33AuditA01PrizeReinitDrain},
	{"TestR33AuditA01ServiceReinitEpochDrain", TestR33AuditA01ServiceReinitEpochDrain},
	{"TestR33AuditA12AnonymousSigner", TestR33AuditA12AnonymousSigner},
	{"TestR33AuditA02StakeReuse", TestR33AuditA02StakeReuse},
	{"TestR33AuditA07SelfChallenge", TestR33AuditA07SelfChallenge},
	{"TestR33AuditA08CommitCopy", TestR33AuditA08CommitCopy},
	{"TestR33AuditA11ZeroWeightDivZero", TestR33AuditA11ZeroWeightDivZero},
	{"TestR33AuditA17ClaimsUnbound", TestR33AuditA17ClaimsUnbound},
	{"TestR33AuditA09UnchallengedWindow", TestR33AuditA09UnchallengedWindow},
	{"TestR33AuditA03SettleLineLimit", TestR33AuditA03SettleLineLimit},
	{"TestR33AuditA03SettleGriefSweep", TestR33AuditA03SettleGriefSweep},
	{"TestR33AuditA03SettleStorageGas", TestR33AuditA03SettleStorageGas},
	{"TestR33AuditA03Timeout", TestR33AuditA03Timeout},
	{"TestR33AuditA04SybilMajority", TestR33AuditA04SybilMajority},
	{"TestR33AuditA05PrizeWithhold", TestR33AuditA05PrizeWithhold},
	{"TestR33AuditA06PrizeSybilFill", TestR33AuditA06PrizeSybilFill},
	{"TestR33AuditA14RevealWindows", TestR33AuditA14RevealWindows},
	{"TestR33PrizeDraw64", TestR33PrizeDraw64},
	{"TestR33AuditA10ServiceSponsorStuck", TestR33AuditA10ServiceSponsorStuck},
	{"TestR33AuditA16Submitter", TestR33AuditA16Submitter},
	{"TestR33AuditA13Deposits", TestR33AuditA13Deposits},
	{"TestR33AuditA15Bounds", TestR33AuditA15Bounds},
	{"TestR33AuditConservationAttest", TestR33AuditConservationAttest},
	{"TestR33AuditConservationService", TestR33AuditConservationService},
	{"TestR33AuditConservationPrize", TestR33AuditConservationPrize},
	{"TestR33AuditConservationAudit", TestR33AuditConservationAudit},
	{"TestR32aAuditHonestRound", TestR32aAuditHonestRound},
	{"TestR32aAuditCopyAttack", TestR32aAuditCopyAttack},
	{"TestR32aAuditWrongAnswerCarry", TestR32aAuditWrongAnswerCarry},
	{"TestR32aAuditMajorityDispute", TestR32aAuditMajorityDispute},
	{"TestR32aAuditSponsorNoReveal", TestR32aAuditSponsorNoReveal},
	{"TestR32aAuditGuards", TestR32aAuditGuards},
	{"TestR33Beacon", TestR33Beacon},
	{"TestR33PoolHonestEpoch", TestR33PoolHonestEpoch},
	{"TestR33PoolProofGuards", TestR33PoolProofGuards},
	{"TestR33PoolStakeBoostAndLock", TestR33PoolStakeBoostAndLock},
	{"TestR33PoolSplitNeutral", TestR33PoolSplitNeutral},
	{"TestR33PoolChainBack", TestR33PoolChainBack},
	{"TestR33PoolLateClaimRefused", TestR33PoolLateClaimRefused},
	{"TestR33VerifyBeaconAccess", TestR33VerifyBeaconAccess},
	{"TestR33VerifyBeaconRandom", TestR33VerifyBeaconRandom},
	{"TestR33VerifyBeaconBounds", TestR33VerifyBeaconBounds},
	{"TestR33BlockProofVerifiesRealMainnetBlocks", TestR33BlockProofVerifiesRealMainnetBlocks},
	{"TestR33VerifyAttestAccess", TestR33VerifyAttestAccess},
	{"TestR33VerifyAttestOutcomes", TestR33VerifyAttestOutcomes},
	{"TestR33VerifyAttestRandom", TestR33VerifyAttestRandom},
	{"TestR33VerifyAttestLivenessSilentJuror", TestR33VerifyAttestLivenessSilentJuror},
	{"TestR33VerifyAttestBounds", TestR33VerifyAttestBounds},
	{"TestR33TagVector", TestR33TagVector},
	{"TestR33VerifyAuditAccess", TestR33VerifyAuditAccess},
	{"TestR33VerifyAuditRandom", TestR33VerifyAuditRandom},
	{"TestR33VerifyAuditLiveness", TestR33VerifyAuditLiveness},
	{"TestR33VerifyAuditBounds", TestR33VerifyAuditBounds},
	{"TestR33VerifyServiceAccess", TestR33VerifyServiceAccess},
	{"TestR33VerifyServiceRandom", TestR33VerifyServiceRandom},
	{"TestR33VerifyServiceRollLiveness", TestR33VerifyServiceRollLiveness},
	{"TestR33VerifyServiceLivenessSilentPayer", TestR33VerifyServiceLivenessSilentPayer},
	{"TestR33VerifyServiceSweepGuards", TestR33VerifyServiceSweepGuards},
	{"TestR33VerifyServiceBounds", TestR33VerifyServiceBounds},
	{"TestR33VerifyPoolRandom", TestR33VerifyPoolRandom},
	{"TestR33VerifyPoolBurn", TestR33VerifyPoolBurn},
	{"TestR33VerifyPoolInitializeDeposit", TestR33VerifyPoolInitializeDeposit},
	{"TestR33VerifyPoolBounds", TestR33VerifyPoolBounds},
	{"TestR33VerifyPoolWeightsAndCap", TestR33VerifyPoolWeightsAndCap},
	{"TestR33VerifyPoolAccess", TestR33VerifyPoolAccess},
	{"TestR33VerifyPrizeAccess", TestR33VerifyPrizeAccess},
	{"TestR33VerifyPrizeRandom", TestR33VerifyPrizeRandom},
	{"TestR33VerifyPrizeRefreeze", TestR33VerifyPrizeRefreeze},
	{"TestR33VerifyPrizeBounds", TestR33VerifyPrizeBounds},
	{"TestR33WBAuditBriberyW4", TestR33WBAuditBriberyW4},
	{"TestR33WBFrontRunProveBlockW6a", TestR33WBFrontRunProveBlockW6a},
	{"TestR33WBFrontRunProveParentW6a", TestR33WBFrontRunProveParentW6a},
	{"TestR33WBRegisterRaceW6b", TestR33WBRegisterRaceW6b},
	{"TestR33WBBeaconPublishW6c", TestR33WBBeaconPublishW6c},
	{"TestR33WBAuditCommitCopyW6d", TestR33WBAuditCommitCopyW6d},
	{"TestR33WBOwnAssetCounterW7", TestR33WBOwnAssetCounterW7},
}

// the list above must name every Test in dvm/r32*_test.go and dvm/r33*_test.go
func TestR34RobustScenarioListComplete(t *testing.T) {
	listed := map[string]bool{}
	for _, s := range r34rScenarioTests {
		listed[s.name] = true
	}
	files, _ := filepath.Glob("r32*_test.go")
	f33, _ := filepath.Glob("r33*_test.go")
	files = append(files, f33...)
	fset := token.NewFileSet()
	found := 0
	for _, f := range files {
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range af.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Recv != nil || !strings.HasPrefix(fd.Name.Name, "Test") {
				continue
			}
			found++
			if !listed[fd.Name.Name] {
				t.Errorf("%s (%s) is not in r34rScenarioTests: add it so its determinism is replayed", fd.Name.Name, f)
			}
		}
	}
	if found != len(r34rScenarioTests) {
		t.Errorf("%d tests in %d files, %d listed", found, len(files), len(r34rScenarioTests))
	}
	t.Logf("%d R32/R32a/R33 contract tests in %d files, all listed", found, len(files))
}

// every R32/R32a/R33 scenario twice in fresh simulators: both pass, identical dumped gas tables
func TestR34RobustReplayScenarios(t *testing.T) {
	if testing.Short() {
		t.Skip("replays the whole R32/R33 contract suite twice")
	}
	dir := t.TempDir()
	withGas := 0
	for _, sc := range r34rScenarioTests {
		var gas [2][]byte
		for run := 0; run < 2; run++ {
			out := filepath.Join(dir, fmt.Sprintf("%s_%d.json", sc.name, run))
			ok := t.Run(fmt.Sprintf("%s/run%d", sc.name, run+1), func(t *testing.T) {
				r34rSeed(t, 3407)
				t.Setenv("GT_GAS_OUT", out)
				sc.fn(t)
			})
			if !ok {
				t.Fatalf("%s run %d failed", sc.name, run+1)
			}
			gas[run], _ = os.ReadFile(out)
		}
		if !bytes.Equal(gas[0], gas[1]) {
			t.Errorf("%s: the gas tables of two identical runs differ:\n%s\n---\n%s", sc.name, gas[0], gas[1])
		}
		if len(gas[0]) > 0 {
			withGas++
			var m map[string][2]uint64
			if err := json.Unmarshal(gas[0], &m); err != nil || len(m) == 0 {
				t.Errorf("%s: gas table unreadable (%v)", sc.name, err)
			}
		}
	}
	t.Logf("%d scenarios replayed twice, all PASS; %d dump a gas table and both runs are byte-identical", len(r34rScenarioTests), withGas)
	if withGas == 0 {
		t.Fatal("no scenario dumped a gas table: GT_GAS_OUT is no longer honoured")
	}
}

// r34rRec drives a gtWorld through the real Simulator paths (SCInstall; ReadSC + Simulator.common, which is RunSC
// with a chosen block id, like r33_blockproof_test.go runAt) and records every call.
type r34rRec struct {
	t      *testing.T
	w      *gtWorld
	src    func(*testing.T, string) string
	strict bool // check the expected outcome of each call (frozen R33 source only; the current source may evolve)
	log    []string
	codes  []byte // r34c GT-B56: one outcome code per call (r34rOutcomeCode)
	n      int
	ok     int
}

// r34rOutcomeCode: T ok, D "Discarded knowingly" (a RETURN != 0), P a parameter the call did not supply, E no such
// entrypoint, X anything else
func r34rOutcomeCode(err error) byte {
	switch {
	case err == nil:
		return 'T'
	case strings.HasPrefix(err.Error(), "Discarded knowingly"):
		return 'D'
	case strings.Contains(err.Error(), "parameter type missing"):
		return 'P'
	case strings.Contains(err.Error(), "does not contain entrypoint"):
		return 'E'
	}
	return 'X'
}

func (r *r34rRec) install(file, owner string) crypto.Hash {
	r.t.Helper()
	scid, gc, gs, err := r.w.s.SCInstall(r.src(r.t, file), map[crypto.Hash]uint64{}, rpc.Arguments{}, r.w.addr[owner], 0)
	if err != nil {
		r.t.Fatalf("install %s: %v", file, err)
	}
	r.w.owners[scid] = file
	r.log = append(r.log, fmt.Sprintf("install %s scid %x gc %d gs %d", file, scid, gc, gs))
	return scid
}

func (r *r34rRec) at(h uint64) { r.w.at(h) }

func (r *r34rRec) doAt(want bool, blid crypto.Hash, sc crypto.Hash, entry, signer string, dero, fee uint64, assets map[crypto.Hash]uint64, args ...rpc.Argument) {
	r.t.Helper()
	r.n++
	if blid == (crypto.Hash{}) {
		blid = sha256.Sum256([]byte(fmt.Sprintf("r34r-blid-%d", r.n)))
	}
	txid := blid
	txid[0] ^= 0xff
	in := map[crypto.Hash]uint64{}
	if dero > 0 {
		in[crypto.ZEROHASH] = dero
	}
	for k, v := range assets {
		in[k] = v
	}
	a := append(rpc.Arguments{{Name: rpc.SCACTION, DataType: rpc.DataUint64, Value: uint64(rpc.SC_CALL)},
		{Name: rpc.SCID, DataType: rpc.DataHash, Value: sc}, {Name: "entrypoint", DataType: rpc.DataString, Value: entry}}, args...)
	wsc := &Tree_Wrapper{Tree: r.w.s.sc_tree, Entries: map[string][]byte{}}
	wdata := Wrapped_tree(r.w.s.cache, r.w.s.ss, sc)
	balance, code, _ := ReadSC(wsc, wdata, sc)
	h := r.w.s.height
	gc, gs, err := r.w.s.common(wsc, wdata, sc, h, h, 0, blid, txid, code, entry, 1, balance, r.w.addr[signer], in, a, fee, true)
	r.log = append(r.log, fmt.Sprintf("%03d h%d %s:%s by %s dero %d -> ok %v gc %d gs %d err %q", r.n, h, r.w.owners[sc], entry, signer, dero, err == nil, gc, gs, r34rErr(err)))
	r.codes = append(r.codes, r34rOutcomeCode(err))
	if err == nil {
		r.ok++
	}
	if r.strict && (err == nil) != want {
		r.t.Fatalf("step %d %s by %s: ok %v, want %v (%v)", r.n, entry, signer, err == nil, want, err)
	}
}

func (r *r34rRec) do(want bool, sc crypto.Hash, entry, signer string, dero uint64, args ...rpc.Argument) {
	r.t.Helper()
	r.doAt(want, crypto.Hash{}, sc, entry, signer, dero, 0, nil, args...)
}

// the six scenarios (call sequences of TestR32GTAttestHonestUnchallenged, TestR32GTServiceRebate, TestR32GTPrizeRound,
// TestR32aAuditHonestRound, TestR33PoolHonestEpoch and TestR33Beacon)
var r34rScenarios = []struct {
	name  string
	names []string
	run   func(r *r34rRec)
}{
	{"attest", []string{"owner", "miner", "other"}, func(r *r34rRec) {
		r.at(100)
		sc := r.install("gt_attest.bas", "owner")
		r.do(true, sc, "Freeze", "owner", 0)
		r.at(200)
		r.do(true, sc, "Claim", "miner", 5*gtBond, gtU("from", 150), gtU("upto", 160), gtU("k", 5))
		r.at(220)
		r.do(false, sc, "Finalize", "other", 0, gtU("i", 0))
		r.at(221)
		r.do(true, sc, "Finalize", "other", 0, gtU("i", 0))
		r.do(false, sc, "Finalize", "other", 0, gtU("i", 0))
		r.do(false, sc, "Initialize", "other", 0)
	}},
	{"service", []string{"owner", "miner", "u1", "u2", "sponsor"}, func(r *r34rRec) {
		r.at(100)
		mat := r.install("gt_attest.bas", "owner")
		r.do(true, mat, "Freeze", "owner", 0)
		svc := r.install("gt_service.bas", "owner")
		r.do(true, svc, "SetMAT", "owner", 0, gtS("scidhex", hex.EncodeToString(mat[:])))
		r.do(false, svc, "SetParams", "owner", 0, gtU("fee", 1000), gtU("rho", 60), gtU("boost", 100), gtU("epoch", 100), gtU("minmat", 100))
		r.do(true, svc, "SetParams", "owner", 0, gtU("fee", 1000), gtU("rho", 50), gtU("boost", 100), gtU("epoch", 100), gtU("minmat", 100))
		r.do(true, svc, "Freeze", "owner", 0)
		r.do(true, mat, "Claim", "miner", gtBond, gtU("from", 90), gtU("upto", 99), gtU("k", 1))
		r.at(121)
		r.do(true, mat, "Finalize", "u1", 0, gtU("i", 0))
		r.at(200)
		r.doAt(true, crypto.Hash{}, svc, "StakeMAT", "miner", 0, 0, map[crypto.Hash]uint64{mat: 100})
		r.do(true, svc, "Notarize", "miner", 1000, gtS("doc", "doc-miner-1"))
		r.do(true, svc, "Notarize", "u1", 1000, gtS("doc", "doc-u1-1"))
		r.do(false, svc, "Notarize", "u2", 1000, gtS("doc", "doc-u1-1"))
		r.do(true, svc, "Sponsor", "sponsor", 3000)
		r.at(300)
		r.do(true, svc, "ClaimRebate", "miner", 0, gtU("e", 2))
		r.do(true, svc, "ClaimRebate", "u1", 0, gtU("e", 2))
		r.do(false, svc, "ClaimRebate", "u1", 0, gtU("e", 2))
		r.do(true, svc, "UnstakeMAT", "miner", 0, gtU("amount", 100))
	}},
	{"prize", []string{"owner", "miner", "sponsor", "a", "b", "c", "d"}, func(r *r34rRec) {
		r.at(100)
		mat := r.install("gt_attest.bas", "owner")
		r.do(true, mat, "Freeze", "owner", 0)
		pz := r.install("gt_prize.bas", "owner")
		r.do(true, pz, "SetMAT", "owner", 0, gtS("scidhex", hex.EncodeToString(mat[:])))
		r.do(true, pz, "Freeze", "owner", 0)
		rb := uint64(10000)
		dep := map[string]uint64{"a": 50000, "b": 30000, "c": 20000, "d": 40000}
		order := []string{"a", "b", "c", "d"}
		r.do(true, pz, "Fund", "sponsor", 7000)
		for i, n := range order {
			r.do(true, pz, "Enter", n, dep[n]+rb+gtPrizeFee, gtS("commit", gtCommitNum(uint64(1000+i), "salt"+n)))
		}
		r.at(111)
		for i, n := range order[:3] {
			r.do(true, pz, "Reveal", n, 0, gtU("j", uint64(i)), gtU("num", uint64(1000+i)), gtS("salt", "salt"+n))
		}
		r.at(121)
		r.do(true, pz, "Draw", "sponsor", 0)
		for i, n := range order {
			r.do(true, pz, "Withdraw", n, 0, gtU("r", 0), gtU("j", uint64(i)))
		}
		r.do(false, pz, "Withdraw", "a", 0, gtU("r", 0), gtU("j", 0))
		r.do(true, pz, "WithdrawTreasury", "owner", 0, gtU("amount", rb+4*gtPrizeFee))
	}},
	{"audit", []string{"owner", "A", "B", "C", "other"}, func(r *r34rRec) {
		r.at(100)
		sc := r.install("gt_audit.bas", "owner")
		r.do(true, sc, "Freeze", "owner", 0)
		r.at(200)
		r.do(true, sc, "Post", "owner", 90001, gtU("task", 1), gtU("from", 150), gtU("upto", 199), gtS("commit", gtAuditSponsorCommit("d1g3st", "pepper")))
		r.at(205)
		for _, n := range []string{"A", "B", "C"} {
			r.do(true, sc, "Enter", n, gtAuditBond, gtU("a", 0), gtS("commit", gtAuditCommit("d1g3st", "s-"+n, r.w.gtAuditAddr(n))))
		}
		r.at(221)
		r.do(true, sc, "RevealSponsor", "owner", 0, gtU("a", 0), gtS("answer", "d1g3st"), gtS("salt", "pepper"))
		for j, n := range []string{"A", "B", "C"} {
			r.do(true, sc, "Reveal", n, 0, gtU("a", 0), gtU("j", uint64(j)), gtS("answer", "d1g3st"), gtS("salt", "s-"+n))
		}
		r.at(240)
		r.do(false, sc, "Settle", "other", 0, gtU("a", 0))
		r.at(241)
		r.do(true, sc, "Settle", "other", 0, gtU("a", 0))
		r.do(false, sc, "Settle", "other", 0, gtU("a", 0))
		r.do(false, sc, "Withdraw", "B", 0, gtU("a", 0), gtU("j", 0))
		r.do(true, sc, "Withdraw", "A", 0, gtU("a", 0), gtU("j", 0))
	}},
	{"pool", []string{"owner", "alice", "bob", "carol", "prover", "sponsor"}, func(r *r34rRec) {
		blk := r33LoadBlocks(r.t)
		r.at(7911000)
		sc := r.install("gt_pool.bas", "owner")
		ta, tb := r.w.poolTag("alice"), r.w.poolTag("bob")
		r.at(r33E1*r33Len + 10)
		r.do(true, sc, "Register", "alice", 1000)
		r.do(true, sc, "Register", "bob", 1000)
		r.do(false, sc, "Register", "alice", 1000)
		r.do(true, sc, "Fund", "sponsor", 1000000, gtU("e", r33E1))
		for k, tags := range [][]string{{ta, ta, ta, ta, ta, ta, tb, tb, tb}, {ta, tb, tb, "deadbeefdeadbeef"}} {
			h := blk[k].Height
			hx, blid, _ := r33Tagged(r.t, blk[k], tags)
			r.at(h)
			r.doAt(true, blid, sc, "Anchor", "prover", 0, 0, nil)
			var later crypto.Hash
			later[0], later[1] = byte(h), 0x77
			r.at(h + 1)
			r.doAt(true, later, sc, "ProveBlock", "prover", 0, 20000, nil, gtU("h", h), gtS("hx", hx), gtU("ntx", blk[k].Txcount))
		}
		r.at(r33ClaimOpen(r33E1))
		r.do(true, sc, "Claim", "alice", 0, gtU("e", r33E1))
		r.do(true, sc, "Claim", "bob", 0, gtU("e", r33E1))
		r.do(false, sc, "Claim", "alice", 0, gtU("e", r33E1))
	}},
	{"beacon", []string{"owner", "alice", "eve"}, func(r *r34rRec) {
		r.at(1000)
		sc := r.install("gt_beacon.bas", "owner")
		r.do(true, sc, "Publish", "owner", 0, gtS("k", "pool_scid"), gtS("v", strings.Repeat("ab", 32)), gtU("from", 900), gtU("upto", 1000))
		r.do(true, sc, "Publish", "owner", 0, gtS("k", "pool_scid"), gtS("v", strings.Repeat("cd", 32)), gtU("from", 900), gtU("upto", 1000))
		r.do(false, sc, "Publish", "eve", 0, gtS("k", "x"), gtS("v", "y"), gtU("from", 1), gtU("upto", 2))
		r.do(false, sc, "Publish", "owner", 0, gtS("k", "x"), gtS("v", strings.Repeat("z", 513)), gtU("from", 1), gtU("upto", 2))
		r.do(true, sc, "Subscribe", "alice", 0)
		r.do(false, sc, "Subscribe", "alice", 0)
		r.do(true, sc, "Unsubscribe", "alice", 0)
		r.do(false, sc, "Initialize", "eve", 0)
	}},
}

func r34rScenarioRun(t *testing.T, sc int, src func(*testing.T, string) string, strict bool) ([]string, int, int, string) {
	r34rSeed(t, 3408)
	s := r34rScenarios[sc]
	r := &r34rRec{t: t, w: gtNew(t, s.names...), src: src, strict: strict}
	s.run(r)
	return append(r.log, r34rWorldState(t, r.w.s)...), r.n, r.ok, string(r.codes)
}

// r34c GT-B56: the outcomes of the six R33 call sequences run against the CURRENT (v3, deployed on mainnet, byte-
// identical: gametheory/contracts/*.bas) sources, pinned call by call. The determinism check alone could not see a
// behaviour change; this pin can. The sequences were written for the R33 API, so several v3 refusals are API
// drift, not bugs:
//   - attest Finalize D: v3 Initialize stores window 200 (gt_attest.bas:61; R33 used a shorter window), so h221 is
//     inside the challenge window of the claim;
//   - service Notarize P: v3 Notarize takes a salt parameter (commit-reveal, see the error text) the R33 call does
//     not send; the ClaimRebate D calls that follow have no notarized doc;
//   - prize WithdrawTreasury E: the entrypoint was removed in v3.1;
//   - prize Reveal D and audit Enter D (and the audit calls after it): refused by the v3.1 / v3.3 rules on the R33
//     parameters; not analysed further here, the pin records them as they are.
//
// v3 success paths are asserted on their own API by dvm/r34_v3_attest_service_test.go, r34_v3_audit_prize_test.go,
// r34r3_gt_*_test.go and r34_pool_v3_test.go. A change of any code below means the deployed contracts or the DVM
// behave differently on these sequences: review it, never just re-pin.
var r34rV3Outcomes = map[string]string{
	"attest":  "TTDDDD",
	"service": "TTDTTTDTPPPTDDDT",
	"prize":   "TTTTTTTTDDDTTTTTDE",
	"audit":   "TTDDDDDDDDDDDD",
	"pool":    "TTDTTTTTTTD",
	"beacon":  "TTDDTDTD",
}

func TestR34RobustTranscriptDeterminism(t *testing.T) {
	for _, v := range []struct {
		name   string
		src    func(*testing.T, string) string
		strict bool
	}{{"r33frozen", gtCode, true}, {"current", gtCodeV3, false}} {
		for i, s := range r34rScenarios {
			t.Run(v.name+"/"+s.name, func(t *testing.T) {
				var first []string
				var calls, oks int
				for run := 0; run < 3; run++ {
					tr, n, ok, codes := r34rScenarioRun(t, i, v.src, v.strict)
					if !v.strict { // r34c GT-B56: the current sources' outcomes are pinned, not only their determinism
						if want := r34rV3Outcomes[s.name]; codes != want {
							t.Fatalf("v3 outcomes %s, pinned %s (T ok, D RETURN != 0, P missing parameter, E no entrypoint, X other)", codes, want)
						}
					}
					if run == 0 {
						first, calls, oks = tr, n, ok
						continue
					}
					if len(tr) != len(first) {
						t.Fatalf("run %d: %d transcript lines, run 1 had %d", run+1, len(tr), len(first))
					}
					for k := range tr {
						if tr[k] != first[k] {
							t.Fatalf("run %d differs from run 1 at line %d:\n  run1: %s\n  run%d: %s", run+1, k, first[k], run+1, tr[k])
						}
					}
				}
				if v.strict && oks == 0 {
					t.Fatal("no call succeeded: the scenario proves nothing")
				}
				sum := sha256.Sum256([]byte(strings.Join(first, "\n")))
				t.Logf("3 runs identical: %d calls (%d ok), %d transcript lines (calls + every committed key/value + tree hashes), sha256 %x",
					calls, oks, len(first), sum[:8])
			})
		}
	}
}

// the commit loops range over Go maps (ProcessExternal simulator.go:314-334, Execute_sc_function sc.go:281-286);
// the state they produce must not depend on that order
func TestR34RobustCommitOrderIndependent(t *testing.T) {
	rng := mrand.New(mrand.NewSource(34))
	entries := map[string][]byte{}
	for i := 0; i < 300; i++ {
		k := make([]byte, 1+rng.Intn(40))
		v := make([]byte, rng.Intn(60)) // len 0 is a delete in ProcessExternal
		rng.Read(k)
		rng.Read(v)
		entries[string(k)] = v
	}
	keys := make([]string, 0, len(entries))
	for k := range entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var want [32]byte
	for run := 0; run < 16; run++ {
		store, _ := graviton.NewMemStore()
		ss, _ := store.LoadSnapshot(0)
		bt, _ := ss.GetTree(config.BALANCE_TREE)
		cache := map[crypto.Hash]*graviton.Tree{}
		wd := Wrapped_tree(cache, ss, r34rSCID)
		// pre-existing keys, so the zero-length deletes delete something
		for _, k := range keys[:50] {
			wd.Tree.Put([]byte(k), []byte("old"))
		}
		switch run {
		case 0: // explicit ascending order
			for _, k := range keys {
				wd.Entries[k] = entries[k]
			}
		case 1: // explicit descending order (insertion order does not reach the map, the range below is random anyway)
			for i := len(keys) - 1; i >= 0; i-- {
				wd.Entries[keys[i]] = entries[keys[i]]
			}
		default:
			for k, v := range entries {
				wd.Entries[k] = v
			}
		}
		ws := &Tree_Wrapper{Tree: wd.Tree, Entries: map[string][]byte{}}
		ProcessExternal(ss, cache, bt, [33]byte{}, r34rSCID, wd, ws)
		h, err := cache[r34rSCID].Hash()
		if err != nil {
			t.Fatal(err)
		}
		if run == 0 {
			want = h
		} else if h != want {
			t.Fatalf("run %d: tree hash %x, run 1 %x: the committed state depends on map order", run, h, want)
		}
	}
	// and the same set put in two explicit orders straight into graviton
	var hs [2][32]byte
	for o := 0; o < 2; o++ {
		store, _ := graviton.NewMemStore()
		ss, _ := store.LoadSnapshot(0)
		tr, _ := ss.GetTree("r34")
		for i := range keys {
			k := keys[i]
			if o == 1 {
				k = keys[len(keys)-1-i]
			}
			tr.Put([]byte(k), append([]byte{1}, entries[k]...))
		}
		hs[o], _ = tr.Hash()
	}
	if hs[0] != hs[1] {
		t.Fatalf("graviton tree hash depends on insertion order: %x vs %x", hs[0], hs[1])
	}
	t.Logf("300 writes (50 deletes of existing keys among them) committed 16 times in different orders: one tree hash %x", want[:8])
}

// ---------------------------------------------------------------------------------------------------------------
// 2. metering

// r34rBuiltinCalls has one working call of every builtin in func_table (dvm_functions.go:57-95). setup runs first;
// panics marks the builtin whose call reverts by design.
var r34rBuiltinCalls = map[string]struct {
	setup, call string
	panics      bool
}{
	"version":               {"", `VERSION("1.0.0")`, false},
	"load":                  {`STORE("k", 1)`, `LOAD("k")`, false},
	"exists":                {"", `EXISTS("k")`, false},
	"store":                 {"", `STORE("k", 1)`, false},
	"delete":                {"", `DELETE("k")`, false},
	"mapexists":             {"", `MAPEXISTS("m")`, false},
	"mapget":                {`MAPSTORE("m", 1)`, `MAPGET("m")`, false},
	"mapstore":              {"", `MAPSTORE("m", 1)`, false},
	"mapdelete":             {"", `MAPDELETE("m")`, false},
	"random":                {"", `RANDOM(10)`, false},
	"scid":                  {"", `SCID()`, false},
	"blid":                  {"", `BLID()`, false},
	"txid":                  {"", `TXID()`, false},
	"dero":                  {"", `DERO()`, false},
	"block_height":          {"", `BLOCK_HEIGHT()`, false},
	"block_timestamp":       {"", `BLOCK_TIMESTAMP()`, false},
	"signer":                {"", `SIGNER()`, false},
	"update_sc_code":        {"", `UPDATE_SC_CODE("x")`, false},
	"is_address_valid":      {"", `IS_ADDRESS_VALID(SIGNER())`, false},
	"address_raw":           {"", `ADDRESS_RAW("` + r27_test_address + `")`, false},
	"address_string":        {"", `ADDRESS_STRING(SIGNER())`, false},
	"send_dero_to_address":  {"", `SEND_DERO_TO_ADDRESS(SIGNER(), 1)`, false},
	"send_asset_to_address": {"", `SEND_ASSET_TO_ADDRESS(SIGNER(), 1, SCID())`, false},
	"derovalue":             {"", `DEROVALUE()`, false},
	"assetvalue":            {"", `ASSETVALUE(SCID())`, false},
	"atoi":                  {"", `ATOI("12")`, false},
	"itoa":                  {"", `ITOA(12)`, false},
	"sha256":                {"", `SHA256("a")`, false},
	"sha3256":               {"", `SHA3256("a")`, false},
	"keccak256":             {"", `KECCAK256("a")`, false},
	"hex":                   {"", `HEX("a")`, false},
	"hexdecode":             {"", `HEXDECODE("61")`, false},
	"min":                   {"", `MIN(1, 2)`, false},
	"max":                   {"", `MAX(1, 2)`, false},
	"strlen":                {"", `STRLEN("a")`, false},
	"substr":                {"", `SUBSTR("abc", 0, 1)`, false},
	"panic":                 {"", `PANIC()`, true},
}

func r34rBuiltinCode(setup, call string) string {
	s := "Function Initialize() Uint64\n"
	if setup != "" {
		s += "10 " + setup + "\n"
	}
	return s + "20 " + call + "\n30 RETURN 0\nEnd Function\n"
}

func TestR34RobustBuiltinComputeGasCharged(t *testing.T) {
	names := make([]string, 0, len(func_table))
	for n := range func_table {
		names = append(names, n)
		if _, ok := r34rBuiltinCalls[n]; !ok {
			t.Errorf("builtin %q is in func_table but has no call in r34rBuiltinCalls: add one, so its gas charge is proven", n)
		}
	}
	for n := range r34rBuiltinCalls {
		if _, ok := func_table[n]; !ok {
			t.Errorf("r34rBuiltinCalls names %q, which func_table no longer has", n)
		}
	}
	sort.Strings(names)
	const bump = 7919
	for _, n := range names {
		c, ok := r34rBuiltinCalls[n]
		if !ok {
			continue
		}
		fs := func_table[n]
		if len(fs) != 1 {
			t.Errorf("%s: %d versions in func_table; the test assumes one (extend it for versioned builtins)", n, len(fs))
			continue
		}
		if fs[0].ComputeCost <= 0 {
			t.Errorf("%s: compute cost %d, every builtin must charge compute gas", n, fs[0].ComputeCost)
			continue
		}
		code := r34rBuiltinCode(c.setup, c.call)
		base := r34rExec(t, code, "Initialize", rpc.Arguments{}, 0)
		orig := fs[0].ComputeCost
		func_table[n][0].ComputeCost = orig + bump
		bumped := r34rExec(t, code, "Initialize", rpc.Arguments{}, 0)
		func_table[n][0].ComputeCost = orig
		if (base.err != nil) != c.panics || (bumped.err != nil) != c.panics {
			t.Errorf("%s: err %v / %v, want an error = %v", n, base.err, bumped.err, c.panics)
			continue
		}
		if d := int64(bumped.gc) - int64(base.gc); d != bump {
			t.Errorf("%s: raising the table cost by %d changed the compute gas by %d (base %d): the charge does not come once from func_table",
				n, bump, d, base.gc)
		}
	}
	if !t.Failed() {
		t.Logf("%d builtins: each has compute cost > 0, and +%d on its table cost moves the call's compute gas by exactly +%d", len(names), bump, bump)
	}
}

// what every storage write (and read) costs in storage gas. STORE charges the marshalled value length, never the
// key (dvm_store.go:128-135); DELETE writes a tombstone for free (:81-84); MAPSTORE and the SEND builtins write
// transient or transfer state that is not charged; UPDATE_SC_CODE goes through STORE; a LOAD/EXISTS read charges
// max(1, Length/10) (:100-106, :116-122).
func TestR34RobustStorageGasPerWrite(t *testing.T) {
	gsOf := func(setup, lines string) int64 {
		t.Helper()
		code := "Function Initialize() Uint64\n"
		if setup != "" {
			code += "5 " + setup + "\n"
		}
		for i, l := range strings.Split(lines, "\n") {
			if l != "" {
				code += fmt.Sprintf("%d %s\n", 10+i, l)
			}
		}
		code += "90 RETURN 0\nEnd Function\n"
		r := r34rExec(t, code, "Initialize", rpc.Arguments{}, 0)
		if r.err != nil {
			t.Fatalf("%v\n%s", r.err, code)
		}
		return int64(r.gs)
	}
	base := gsOf("", "")
	delta := func(setup, line string) int64 { return gsOf(setup, line) - gsOf(setup, "") }
	q := func(s string) string { return `"` + s + `"` }

	// STORE: the value's marshalled length, for strings and uint64 of every varint width
	for _, s := range []string{"", "a", strings.Repeat("v", 10), strings.Repeat("v", 127), strings.Repeat("v", 128), strings.Repeat("v", 1000)} {
		want := int64(len(Variable{Type: String, ValueString: s}.MarshalBinaryPanic()))
		if d := delta("", `STORE("k", `+q(s)+`)`); d != want {
			t.Errorf("STORE of a %d-byte string: storage gas %d, want %d", len(s), d, want)
		}
	}
	for _, u := range []uint64{0, 127, 128, 1 << 32, math.MaxUint64} {
		want := int64(len(Variable{Type: Uint64, ValueUint64: u}.MarshalBinaryPanic()))
		if d := delta("", fmt.Sprintf(`STORE("k", %d)`, u)); d != want {
			t.Errorf("STORE of uint64 %d: storage gas %d, want %d", u, d, want)
		}
	}
	// the key is not charged: a 1-byte and a 300-byte key cost the same (pinned; a change is a gas change, D-21)
	k1, k300 := delta("", `STORE("k", 1)`), delta("", `STORE(`+q(strings.Repeat("k", 300))+`, 1)`)
	if k1 != k300 {
		t.Errorf("premise changed: STORE charges the key (1-byte key %d, 300-byte key %d)", k1, k300)
	}
	// two STOREs to one key are both charged
	if d := delta("", "STORE(\"k\", 1)\nSTORE(\"k\", 1)"); d != 2*k1 {
		t.Errorf("two STOREs: %d, want %d", d, 2*k1)
	}
	// UPDATE_SC_CODE stores the code through TX_Storage.Store
	code := strings.Repeat("c", 200)
	if d, want := delta("", `UPDATE_SC_CODE(`+q(code)+`)`), int64(len(Variable{Type: String, ValueString: code}.MarshalBinaryPanic())); d != want {
		t.Errorf("UPDATE_SC_CODE of 200 bytes: %d, want %d", d, want)
	}
	// uncharged writes, pinned
	for _, line := range []string{`DELETE("k")`, `MAPSTORE("m", "` + strings.Repeat("x", 500) + `")`, `MAPDELETE("m")`,
		`SEND_DERO_TO_ADDRESS(SIGNER(), 5)`, `SEND_ASSET_TO_ADDRESS(SIGNER(), 5, SCID())`} {
		if d := delta(`STORE("k", 1)`, line); d != 0 {
			t.Errorf("premise changed: %s now costs %d storage gas", line, d)
		}
	}
	// reads: LOAD/EXISTS of a value written in this tx charge max(1, Length/10); EXISTS of a missing key charges 1
	for _, s := range []string{"a", strings.Repeat("v", 9), strings.Repeat("v", 10), strings.Repeat("v", 999)} {
		v := Variable{Type: String, ValueString: s}
		want := int64(1)
		if v.Length() > 10 {
			want = v.Length() / 10
		}
		if d := delta(`STORE("k", `+q(s)+`)`, `LOAD("k")`); d != want {
			t.Errorf("LOAD of a %d-byte string: %d, want %d", len(s), d, want)
		}
		if d := delta(`STORE("k", `+q(s)+`)`, `EXISTS("k")`); d != want {
			t.Errorf("EXISTS of a %d-byte string: %d, want %d", len(s), d, want)
		}
	}
	if d := delta("", `EXISTS("nokey")`); d != 1 {
		t.Errorf("EXISTS of a missing key: %d, want 1", d)
	}
	// SCDATA: every byte of the call arguments is charged once (sc.go:257-263)
	args := rpc.Arguments{{Name: "x", DataType: rpc.DataString, Value: strings.Repeat("a", 400)}}
	ab, _ := args.MarshalBinary()
	e, _ := rpc.Arguments{}.MarshalBinary()
	withArgs := r34rExec(t, "Function Initialize() Uint64\n90 RETURN 0\nEnd Function\n", "Initialize", args, 0)
	if int64(withArgs.gs)-base != int64(len(ab)-len(e)) {
		t.Errorf("SCDATA of %d bytes: storage gas %d over the empty call, want %d", len(ab), int64(withArgs.gs)-base, len(ab)-len(e))
	}
	t.Logf("storage gas pinned: empty call %d; STORE = len(marshal(value)) (key free: 1-byte key %d = 300-byte key %d); DELETE, MAPSTORE, MAPDELETE, SEND_* = 0; LOAD/EXISTS = max(1, Length/10); SCDATA = its marshalled length",
		base, k1, k300)
}

// every function in the interpreter sources that writes TX_Storage.RawKeys must charge storage gas; the only
// exception is the DELETE tombstone, pinned in TestR34RobustStorageGasPerWrite. No interpreter function may write a
// tree directly (Put / StoreSCValue), which would bypass TX_Storage and its metering.
func TestR34RobustStorageWriteSitesCharged(t *testing.T) {
	allowed := map[string]string{"TX_Storage.Delete": "DELETE tombstone: frees storage, charged compute only (3000)"}
	// r34c GT-B56: direct tree writes outside the interpreter's TX_Storage path, pinned one by one (with the scan over
	// every file they all became visible). None runs a contract line: each applies or reverts the result of a run, or
	// sets up the simulator. A NEW direct write anywhere in the package fails until it is reviewed and listed here; a
	// listed site that disappears fails too (stale pin).
	direct := map[string]string{
		"Execute_sc_function":          "sc.go: credits the tx's deposits (incoming_value) to the SC balance before the run, and commits tx_store.RawKeys (each charged by TX_Storage.Store) after a RETURN 0",
		"StoreSCValue":                 "sc.go: the write helper itself; its callers are pinned here",
		"Simulator.AccountAddBalance":  "simulator.go: test/simulator setup of an account balance",
		"Simulator.SCInstall":          "simulator.go: writes the code key and the SC meta entry of a simulated install",
		"SanityCheckExternalTransfers": "simulator.go (chain: transaction_execute.go:409): checks and debits the SC balance for the transfers the run produced",
		"ErrorRevert":                  "simulator.go (chain: transaction_execute.go:418-420): refunds or burns the deposit of a reverted call",
		"ErrorDeposit":                 "simulator.go: returns a deposit after a failed simulated call",
		"ProcessExternal":              "simulator.go (chain: transaction_execute.go:425): applies the run's SEND_*_TO_ADDRESS transfers and the SC meta entry; a transfer is charged compute gas at its call site, not storage gas",
	}
	directSeen := map[string]bool{}
	fset := token.NewFileSet()
	writers := map[string]bool{}
	// r34c GT-B56: every non-test file of the package (it scanned dvm.go, dvm_functions.go, dvm_store.go only)
	files, _ := filepath.Glob("*.go")
	scanned := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		scanned++
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range af.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			name := fd.Name.Name
			if fd.Recv != nil && len(fd.Recv.List) == 1 {
				rt := fd.Recv.List[0].Type
				if se, ok := rt.(*ast.StarExpr); ok {
					rt = se.X
				}
				if id, ok := rt.(*ast.Ident); ok {
					name = id.Name + "." + name
				}
			}
			writes, charges := false, false
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.AssignStmt:
					for _, l := range x.Lhs {
						if ix, ok := l.(*ast.IndexExpr); ok {
							if se, ok := ix.X.(*ast.SelectorExpr); ok && se.Sel.Name == "RawKeys" {
								writes = true
							}
						}
					}
				case *ast.CallExpr:
					switch fn := x.Fun.(type) {
					case *ast.SelectorExpr:
						if fn.Sel.Name == "ConsumeStorageGas" {
							charges = true
						}
						if fn.Sel.Name == "Put" {
							if why, ok := direct[name]; ok {
								directSeen[name] = true
								t.Logf("direct write %s (%s) pinned: %s", name, fset.Position(x.Pos()), why)
							} else {
								t.Errorf("%s (%s): calls %s.Put, a direct tree write that bypasses TX_Storage metering", name, fset.Position(x.Pos()), fmt.Sprint(fn.X))
							}
						}
					case *ast.Ident:
						if fn.Name == "StoreSCValue" {
							if why, ok := direct[name]; ok {
								directSeen[name] = true
								t.Logf("direct write %s (%s) pinned: %s", name, fset.Position(x.Pos()), why)
							} else {
								t.Errorf("%s (%s): calls StoreSCValue, a direct tree write that bypasses TX_Storage metering", name, fset.Position(x.Pos()))
							}
						}
					}
				}
				return true
			})
			if writes {
				writers[name] = true
				if !charges {
					if why, ok := allowed[name]; ok {
						t.Logf("RawKeys writer %s (%s) is uncharged by design: %s", name, fset.Position(fd.Pos()), why)
					} else {
						t.Errorf("%s (%s) writes TX_Storage.RawKeys without ConsumeStorageGas: an uncharged storage write", name, fset.Position(fd.Pos()))
					}
				} else {
					t.Logf("RawKeys writer %s (%s) charges storage gas", name, fset.Position(fd.Pos()))
				}
			}
		}
	}
	if !writers["TX_Storage.Store"] || !writers["TX_Storage.Delete"] {
		t.Fatalf("the scan lost the known writers (found %v): fix the scan", writers)
	}
	for n := range direct {
		if !directSeen[n] {
			t.Errorf("pinned direct write %s no longer found: a stale pin (update the list)", n)
		}
	}
	if scanned < 7 { // 7 non-test files at 2ca8e2a9
		t.Fatalf("scanned %d non-test files: the glob lost the package", scanned)
	}
	t.Logf("scanned %d non-test files", scanned)
}

// ---------------------------------------------------------------------------------------------------------------
// 3. panic recovery

// which functions of the dvm package recover a panic (a deferred closure calling recover()). The three below are
// required; the chain path adds blockchain/transaction_execute.go:283-284 (process_transaction_sc) around them.
func TestR34RobustRecoverSitesPinned(t *testing.T) {
	required := map[string]bool{"ParseSmartContract": false, "RunSmartContract": false, "Execute_sc_function": false}
	notRecovering := []string{"runSmartContract_internal", "ReadSC", "Wrapped_tree", "SCInstall", "RunSC", "common",
		"SanityCheckExternalTransfers", "ErrorRevert", "ErrorDeposit", "ProcessExternal"}
	files, _ := filepath.Glob("*.go")
	fset := token.NewFileSet()
	found := map[string]string{}
	declared := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range af.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			declared[fd.Name.Name] = true
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				ds, ok := n.(*ast.DeferStmt)
				if !ok {
					return true
				}
				lit, ok := ds.Call.Fun.(*ast.FuncLit)
				if !ok {
					return true
				}
				ast.Inspect(lit.Body, func(m ast.Node) bool {
					if c, ok := m.(*ast.CallExpr); ok {
						if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "recover" {
							found[fd.Name.Name] = fset.Position(ds.Pos()).String()
						}
					}
					return true
				})
				return true
			})
		}
	}
	for n := range required {
		if pos, ok := found[n]; !ok {
			t.Errorf("%s no longer recovers: a malformed contract or call could crash the node", n)
		} else {
			t.Logf("recovers: %s at %s", n, pos)
		}
	}
	// r34c GT-B56: the set is pinned EXACTLY (it only logged a new or changed site before). A new recover site, or one
	// of the pinned non-recovering functions starting to recover, changes which panics reach the chain path
	// (transaction_execute.go process_transaction_sc), so it must be reviewed and the lists updated.
	for n, pos := range found {
		if _, ok := required[n]; !ok {
			t.Errorf("recovers (new, not pinned): %s at %s; review it and add it to the pinned list", n, pos)
		}
	}
	for _, n := range notRecovering {
		if pos, ok := found[n]; ok {
			t.Errorf("%s now recovers (%s); it is pinned as non-recovering: review and update the list", n, pos)
		}
	}
	for _, n := range notRecovering {
		if !declared[n] {
			t.Errorf("pinned non-recovering function %s is no longer declared: a stale pin", n)
		}
	}
	if len(found) != len(required) {
		t.Errorf("recover sites %v, want exactly %v", found, required)
	}
}

var r34rMalformed = []string{
	"",
	"Function",
	"Function X(",
	"Function X() Uint64",
	"Function X() Uint64\n10 RETURN 0",
	"End Function",
	"Function X() Uint64\nFunction Y() Uint64\n10 RETURN 0\nEnd Function\nEnd Function",
	"Function X() Uint64\n10 RETURN 0\n10 RETURN 1\nEnd Function",
	"Function X() Uint64\n0 RETURN 0\nEnd Function",
	"Function X() Uint64\n99999999999999999999999 RETURN 0\nEnd Function",
	"Function X() Uint64\n20 RETURN 0\n10 RETURN 1\nEnd Function",
	"Function X(a Float) Uint64\n10 RETURN 0\nEnd Function",
	"Function X() Float\n10 RETURN 0\nEnd Function",
	"Function X(a Uint64, a Uint64) Uint64\n10 RETURN a\nEnd Function",
	"Function X() Uint64\n10 RETURN \"unterminated\nEnd Function",
	"Function X() Uint64\n10 RETURN 'c'\nEnd Function",
	"Function X() Uint64\n10 LET\nEnd Function",
	"Function X() Uint64\n10 DIM\nEnd Function",
	"Function X() Uint64\n10 DIM a as Banana\n20 RETURN 0\nEnd Function",
	"Function X() Uint64\n10 IF THEN GOTO\nEnd Function",
	"Function X() Uint64\n10 GOTO 20\nEnd Function",
	"Function X() Uint64\n10 GOTO\nEnd Function",
	"Function X() Uint64\n10 RETURN ((((((((((1\nEnd Function",
	"Function X() Uint64\n10 RETURN 1 +\nEnd Function",
	"Function X() Uint64\n10 RETURN 1/0\nEnd Function",
	"Function X() Uint64\n10 RETURN 1 + \"a\"\nEnd Function",
	"Function X() Uint64\n10 RETURN nosuchvar\nEnd Function",
	"Function X() Uint64\n10 RETURN NOSUCHFUNC()\nEnd Function",
	"Function X() Uint64\n10 RETURN LOAD(\"missing\")\nEnd Function",
	"Function X() Uint64\n10 RETURN STRLEN(HEXDECODE(\"zz\"))\nEnd Function",
	"Function X() Uint64\n10 RETURN ATOI(\"-1\")\nEnd Function",
	"Function X() Uint64\n10 RETURN STRLEN(SUBSTR(1, \"a\", 2))\nEnd Function",
	"Function X() Uint64\n10 RETURN X()\nEnd Function",
	"Function X() Uint64\n10 RETURN x()\nEnd Function\nFunction x() Uint64\n10 RETURN X()\nEnd Function",
	"Function X() Uint64\n10 DIM s as String\n20 LET s = s + \"0123456789012345678901234567890123456789\"\n30 GOTO 20\nEnd Function",
	"Function X() Uint64\n10 RETURN 18446744073709551616\nEnd Function",
	"Function X() Uint64\n10 RETURN 0x\nEnd Function",
	"Function X() Uint64\n10 RETURN 1.5\nEnd Function",
	"Function X() Uint64\n10 PRINT\n20 PRINTF \"%s %d\" a b\n30 RETURN 0\nEnd Function",
	"Function X() Uint64\n10 RETURN \"string\"\nEnd Function",
	"Function X() String\n10 RETURN 5\nEnd Function",
	"Function X()\n10 RETURN 0\nEnd Function",
	"Function X() Uint64\n10 STORE()\n20 RETURN 0\nEnd Function",
	"Function X() Uint64\n10 SEND_DERO_TO_ADDRESS(\"short\", 1)\n20 RETURN 0\nEnd Function",
	"Function X() Uint64\n10 SEND_DERO_TO_ADDRESS(5, 1)\n20 RETURN 0\nEnd Function",
	"Function X() Uint64\n10 MIN(1, \"a\")\n20 RETURN 0\nEnd Function",
	"Function X() Uint64\n10 MAPGET(\"none\")\n20 RETURN 0\nEnd Function",
	"Function X() Uint64\n10 RANDOM(1, 2)\n20 RETURN 0\nEnd Function",
	"Function X() Uint64\n10 VERSION(\"not-semver\")\n20 RETURN 0\nEnd Function",
	"Function X() Uint64\n10 VERSION(\"99.0.0\")\n20 RETURN STRLEN(\"a\")\nEnd Function",
	"Function X() Uint64\n10 1 + 2\n20 RETURN 0\nEnd Function",
	"Function X() Uint64\n10 RETURN 0\nEnd Function\n\x00\xff\xfe",
	"\xff\xfe\xfd Function X() Uint64",
	"Function \xc3\x28() Uint64\n10 RETURN 0\nEnd Function",
	"REM only a comment",
	"Function X() Uint64\n10 REM\nEnd Function",
	strings.Repeat("Function X() Uint64\n", 200),
	"Function X() Uint64\n" + strings.Repeat("10 ", 2000) + "\nEnd Function",
	strings.Repeat("(", 5000),
}

// r34rMutants are truncations, line drops and byte flips of every contract source (frozen R33 and current).
func r34rMutants(t *testing.T) []string {
	files, _ := filepath.Glob("../gametheory/contracts/*.bas")
	f33, _ := filepath.Glob("../gametheory/contracts/r33/*.bas")
	files = append(files, f33...)
	seen := map[string]bool{}
	out := []string{}
	rng := mrand.New(mrand.NewSource(3434))
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src := string(b)
		if seen[src] {
			continue
		}
		seen[src] = true
		for i := 1; i <= 20; i++ {
			out = append(out, src[:len(src)*i/21])
		}
		lines := strings.Split(src, "\n")
		for i := 0; i < 10; i++ {
			k := rng.Intn(len(lines))
			out = append(out, strings.Join(append(append([]string{}, lines[:k]...), lines[k+1:]...), "\n"))
		}
		flips := []byte("\"()=+-*/<>!&|\n 0aZ,%")
		for i := 0; i < 15; i++ {
			m := []byte(src)
			for j := 0; j < 1+rng.Intn(3); j++ {
				m[rng.Intn(len(m))] = flips[rng.Intn(len(flips))]
			}
			out = append(out, string(m))
		}
	}
	if len(seen) == 0 {
		t.Fatal("no contract sources found")
	}
	return out
}

// malformed and mutated sources: ParseSmartContract returns an error or a contract, never lets a panic escape; every
// function of a contract that parses is executed with no arguments and with junk arguments, and Execute_sc_function
// returns, never lets a panic escape
func TestR34RobustMalformedSourceNoCrash(t *testing.T) {
	corpus := append(append([]string{}, r34rMalformed...), r34rMutants(t)...)
	store, _ := graviton.NewMemStore()
	ss, _ := store.LoadSnapshot(0)
	sct, _ := ss.GetTree(config.SC_META)
	rejected, parsed, execs, execErr, execOK, inits, initOK, hazards := 0, 0, 0, 0, 0, 0, 0, 0
	okDeep := 0 // r34c GT-B56: successful executions of a non-Initialize entrypoint after Initialize ran
	classes := map[string]int{}
	for ci, src := range corpus {
		var sc SmartContract
		var err error
		if p := r34rNoEscape(func() { sc, _, err = ParseSmartContract(src) }); p != nil {
			t.Fatalf("source %d: a panic escaped ParseSmartContract: %v\n%.200q", ci, p, src)
		}
		if err != nil {
			rejected++
			continue
		}
		parsed++
		if r34rJumpToEmpty(sc) { // DVM-S1: such a source never returns (GT-B46); it must not be run here
			hazards++
			continue
		}
		fnames := make([]string, 0, len(sc.Functions))
		for n := range sc.Functions {
			fnames = append(fnames, n)
		}
		sort.Strings(fnames)
		// r34c GT-B56: one data tree per source, Initialize (or InitializePrivate) first, so later entrypoints run
		// against the state their contract set up (owner = the test signer) instead of failing at their first LOAD
		data := Wrapped_tree(map[crypto.Hash]*graviton.Tree{}, ss, r34rSCID)
		run := func(fn string, args rpc.Arguments, deposit uint64) error {
			var e error
			in := map[crypto.Hash]uint64{}
			if deposit > 0 {
				in[crypto.ZEROHASH] = deposit
			}
			if p := r34rNoEscape(func() {
				_, _, e = Execute_sc_function(&Tree_Wrapper{Tree: sct, Entries: map[string][]byte{}}, data, r34rSCID, 100, 100, 0,
					r34rBLID, r34rTXID, sc, fn, 1, 0, r34rSigner, in, args, 0, true)
			}); p != nil {
				t.Fatalf("source %d function %s: a panic escaped Execute_sc_function: %v", ci, fn, p)
			}
			execs++
			if e != nil {
				execErr++
				classes[r34rErrClass(e)]++
			} else {
				execOK++
			}
			return e
		}
		for _, init := range []string{"Initialize", "InitializePrivate"} {
			if _, ok := sc.Functions[init]; ok {
				inits++
				if run(init, rpc.Arguments{}, 0) == nil { // the gt contracts refuse a deposit to Initialize
					initOK++
				}
			}
		}
		for _, fn := range fnames {
			if fn == "Initialize" || fn == "InitializePrivate" {
				continue
			}
			junk, plain := rpc.Arguments{}, rpc.Arguments{}
			for _, p := range sc.Functions[fn].Params {
				if p.Type == Uint64 {
					junk = append(junk, rpc.Argument{Name: p.Name, DataType: rpc.DataUint64, Value: uint64(math.MaxUint64)})
					plain = append(plain, rpc.Argument{Name: p.Name, DataType: rpc.DataUint64, Value: uint64(1)})
				} else {
					junk = append(junk, rpc.Argument{Name: p.Name, DataType: rpc.DataString, Value: "\xff junk"})
					plain = append(plain, rpc.Argument{Name: p.Name, DataType: rpc.DataString, Value: "a"})
				}
			}
			for _, args := range []rpc.Arguments{{}, junk, plain} {
				for _, dep := range []uint64{5, 0} {
					if run(fn, args, dep) == nil {
						okDeep++
					}
				}
			}
		}
	}
	t.Logf("%d sources (%d hand-made, %d mutants): %d rejected by the parser, %d parsed (%d skipped: DVM-S1 jump to an empty line); %d executions: %d ok, %d returned an error; Initialize %d/%d ok; %d later-entrypoint successes; no panic escaped",
		len(corpus), len(r34rMalformed), len(corpus)-len(r34rMalformed), rejected, parsed, hazards, execs, execOK, execErr, initOK, inits, okDeep)
	keys := make([]string, 0, len(classes))
	for k := range classes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		t.Logf("  error class %-40s %d", k, classes[k])
	}
	if rejected == 0 || parsed == 0 || execErr == 0 {
		t.Fatal("the corpus no longer exercises both outcomes")
	}
	// r34c GT-B56: before, 7,256 of 7,260 executions returned an error (the entrypoints ran on an empty tree); the
	// corpus must now run real contract code to success too, past Initialize. Floors from the measured run (see the
	// log line), set well below it so a deterministic corpus change does not flake but a regression to "everything
	// errors" fails.
	if initOK < 120 || okDeep < 450 || len(classes) < 20 {
		t.Fatalf("coverage too low: Initialize ok %d (floor 120), later-entrypoint successes %d (floor 450), error classes %d (floor 20)", initOK, okDeep, len(classes))
	}
}

// r34rJumpToEmpty: a GOTO / THEN GOTO / ELSE GOTO whose target line exists and is empty (DVM-S1, GT-B46), read as
// dvm.go interpret_GOTO / interpret_IF read targets. A test-local copy of the RPC screen (cmd/derod/rpc
// r34_estimate_guard.go), so this package's tests need nothing outside dvm/.
func r34rJumpToEmpty(sc SmartContract) bool {
	for _, f := range sc.Functions {
		for _, n := range f.LineNumbers {
			l := f.Lines[n]
			var tg []string
			switch {
			case len(l) == 2 && strings.EqualFold(l[0], "GOTO"):
				tg = []string{l[1]}
			case len(l) > 0 && strings.EqualFold(l[0], "IF"):
				r := l[1:]
				if len(r) >= 4 && strings.EqualFold(r[len(r)-3], "THEN") && strings.EqualFold(r[len(r)-2], "GOTO") {
					tg = []string{r[len(r)-1]}
				} else if len(r) >= 7 && strings.EqualFold(r[len(r)-6], "THEN") && strings.EqualFold(r[len(r)-5], "GOTO") && strings.EqualFold(r[len(r)-3], "ELSE") && strings.EqualFold(r[len(r)-2], "GOTO") {
					tg = []string{r[len(r)-4], r[len(r)-1]}
				}
			}
			for _, s := range tg {
				if v, err := strconv.ParseUint(s, 0, 64); err == nil {
					if tl, ok := f.Lines[v]; ok && len(tl) == 0 {
						return true
					}
				}
			}
		}
	}
	return false
}

// r34rErrClass buckets an execution error by its first words (digits and quoted parts dropped), for the coverage log
func r34rErrClass(e error) string {
	s := r34rErr(e)
	if i := strings.IndexAny(s, "\"'(:0123456789"); i > 0 {
		s = s[:i]
	}
	s = strings.TrimSpace(s)
	if len(s) > 40 {
		s = s[:40]
	}
	return s
}

const r34rArgsSC = `
Function Initialize() Uint64
10 RETURN 0
End Function

Function F(a Uint64, s String) Uint64
10 STORE("a", a)
20 STORE("s", s)
30 RETURN 0
End Function

Function H() String
10 RETURN "not a uint64"
End Function

Function N() Uint64
10 RETURN 1
End Function

Function g() Uint64
10 RETURN 0
End Function
`

func TestR34RobustMalformedArgsNoCrash(t *testing.T) {
	u := func(n string, v uint64) rpc.Argument {
		return rpc.Argument{Name: n, DataType: rpc.DataUint64, Value: v}
	}
	s := func(n, v string) rpc.Argument { return rpc.Argument{Name: n, DataType: rpc.DataString, Value: v} }
	hsh := func(n string) rpc.Argument { return rpc.Argument{Name: n, DataType: rpc.DataHash, Value: r34rSCID} }
	cases := []struct {
		what, entry string
		args        rpc.Arguments
		ok          bool
		errHas      string
	}{
		{"well-formed", "F", rpc.Arguments{u("a", 1), s("s", "x")}, true, ""},
		{"max uint64 and a 1 MiB string", "F", rpc.Arguments{u("a", math.MaxUint64), s("s", strings.Repeat("z", 1<<20))}, true, ""},
		{"a hash for a String parameter is accepted (sc.go:230-233)", "F", rpc.Arguments{u("a", 1), hsh("s")}, true, ""},
		{"missing a", "F", rpc.Arguments{s("s", "x")}, false, "parameter type missing"},
		{"missing everything", "F", rpc.Arguments{}, false, "parameter type missing"},
		{"a as a string", "F", rpc.Arguments{s("a", "1"), s("s", "x")}, false, "parameter type missing"},
		{"a as a hash", "F", rpc.Arguments{hsh("a"), s("s", "x")}, false, "parameter type missing"},
		{"s as a uint64", "F", rpc.Arguments{u("a", 1), u("s", 1)}, false, "parameter type missing"},
		{"unknown entrypoint", "Nope", rpc.Arguments{}, false, "does not contain entrypoint"},
		{"empty entrypoint", "", rpc.Arguments{}, false, "does not contain entrypoint"},
		{"invalid UTF-8 entrypoint", "\xff\xfe", rpc.Arguments{}, false, "does not contain entrypoint"},
		{"lower-case (internal) function", "g", rpc.Arguments{}, false, "Capital"},
		{"a String return value is discarded", "H", rpc.Arguments{}, false, "Discarded knowingly"},
		{"a non-zero RETURN is a revert", "N", rpc.Arguments{}, false, "Discarded knowingly"},
	}
	for _, c := range cases {
		r := r34rExec(t, r34rArgsSC, c.entry, c.args, 0)
		if (r.err == nil) != c.ok || (c.errHas != "" && !strings.Contains(fmt.Sprint(r.err), c.errHas)) {
			t.Errorf("%s: err %.160v, want ok %v containing %q", c.what, r.err, c.ok, c.errHas)
		}
	}

	sc, _, err := ParseSmartContract(r34rArgsSC)
	if err != nil {
		t.Fatal(err)
	}
	state := func() *Shared_State {
		return &Shared_State{Store: Initialize_TX_store(), Assets: map[crypto.Hash]uint64{}, RamStore: map[Variable]Variable{},
			Chain_inputs: &Blockchain_Input{SCID: r34rSCID, BLID: r34rBLID, TXID: r34rTXID}}
	}
	// R34 DVM-P9 (dvm-r34-p9-uint-args) hands a uint64 argument to the interpreter as the value, so a uint64 Go value
	// for a Uint64 parameter is now accepted on the default path. The legacy path (r34Legacy, the pre-R34 code) keeps
	// the old behaviour: the value panics at the string assertion, RunSmartContract recovers it, and
	// runSmartContract_internal (which does NOT recover; it is reached only under RunSmartContract) lets it escape.
	args := map[string]interface{}{"a": uint64(1), "s": "x"}
	var rerr error
	if p := r34rNoEscape(func() { _, rerr = RunSmartContract(&sc, "F", state(), args) }); p != nil {
		t.Fatalf("a panic escaped RunSmartContract: %v", p)
	}
	if rerr != nil {
		t.Errorf("RunSmartContract with a uint64 Go value (R34 P9 path): err %.100v, want nil", rerr)
	}
	func() {
		r34Legacy = true
		defer func() { r34Legacy = false }()
		var lerr error
		if p := r34rNoEscape(func() { _, lerr = RunSmartContract(&sc, "F", state(), args) }); p != nil {
			t.Fatalf("legacy: a panic escaped RunSmartContract: %v", p)
		}
		if lerr == nil || !strings.Contains(lerr.Error(), "Recovered") {
			t.Errorf("legacy RunSmartContract with a uint64 Go value: err %.100v, want the recovered panic", lerr)
		}
		if p := r34rNoEscape(func() { _, _ = runSmartContract_internal(&sc, "F", state(), args) }); p == nil {
			t.Errorf("premise changed: legacy runSmartContract_internal now recovers or no longer panics on a non-string parameter")
		}
	}()

	// the Simulator (DERO.GetGasEstimate's path) does not recover in RunSC itself
	sim := r27_new_sim(t, r34rArgsSC)
	call := func(args rpc.Arguments, signer *rpc.Address, in map[crypto.Hash]uint64) (e error, p interface{}) {
		p = r34rNoEscape(func() { _, _, e = sim.s.RunSC(in, args, signer, 0) })
		return
	}
	base := rpc.Arguments{{Name: rpc.SCACTION, DataType: rpc.DataUint64, Value: uint64(rpc.SC_CALL)}, {Name: rpc.SCID, DataType: rpc.DataHash, Value: sim.scid}}
	for _, c := range []struct {
		what   string
		args   rpc.Arguments
		errHas string
	}{
		{"no entrypoint", base, "no entrypoint"},
		{"no scid", rpc.Arguments{base[0], s("entrypoint", "F")}, "no scid"},
		{"scid not installed", rpc.Arguments{base[0], {Name: rpc.SCID, DataType: rpc.DataHash, Value: r34rSCID}, s("entrypoint", "F")}, "not installed"},
		{"install through RunSC", rpc.Arguments{u(rpc.SCACTION, uint64(rpc.SC_INSTALL))}, "cannot install"},
		{"unknown action", rpc.Arguments{u(rpc.SCACTION, 99)}, "unknown action"},
		{"reverting call by a registered signer", append(base, s("entrypoint", "N")), "Discarded"},
	} {
		e, p := call(c.args, sim.addr, map[crypto.Hash]uint64{crypto.ZEROHASH: 5})
		if p != nil || e == nil || !strings.Contains(e.Error(), c.errHas) {
			t.Errorf("RunSC %s: err %.100v panic %v, want an error containing %q", c.what, e, p, c.errHas)
		}
	}
	// pinned: RunSC panics (no recover) when SCACTION is missing (simulator.go:132 type assertion), and when a call
	// with a deposit reverts for an anonymous (nil) signer: ErrorRevert finds no balance for the zero key and panics
	// (simulator.go:277-278). On chain the second case is the zero-signer revert that
	// blockchain/transaction_execute.go:283-285 recovers (fee kept, burn destroyed).
	if _, p := call(rpc.Arguments{s("entrypoint", "F")}, sim.addr, nil); p == nil {
		t.Errorf("premise changed: RunSC without SCACTION no longer panics")
	}
	if _, p := call(append(base, s("entrypoint", "N")), nil, map[crypto.Hash]uint64{crypto.ZEROHASH: 5}); p == nil {
		t.Errorf("premise changed: an anonymous reverting call with a deposit no longer panics in the Simulator's ErrorRevert")
	}
	t.Logf("%d malformed Execute_sc_function calls returned errors; RunSmartContract recovered a bad parameter type; pinned panics: runSmartContract_internal, RunSC without SCACTION, Simulator ErrorRevert for a zero signer", len(cases))
}

// ---------------------------------------------------------------------------------------------------------------
// 4. GT-B7: SanityCheckExternalTransfers and the SC's own asset

// Pinned behaviour (dvm/simulator.go at 885a527b; the chain calls the same function, blockchain/transaction_execute.go:409):
//   - the per-asset sum skips its overflow check for the SC's own asset (:211), so two 2^63 transfers sum to 0;
//   - the underflow check is skipped for the own asset (:223) and stored - value wraps (:229), but StoreSCValue
//     drops every write keyed by the SC's own id (dvm/sc.go:395-398), so nothing is written and the counter reads 0;
//   - DERO and any foreign asset keep both checks: a send beyond the stored balance is an underflow error, and a
//     sum that wraps is an overflow error;
//   - zero-amount transfers are skipped (:206).
//
// The own token is unlimited by design (the comments at :210 and :222 say so) and no builtin reads that counter. The
// end-to-end version through a contract is TestR33WBOwnAssetCounterW7.
func TestR34RobustGTB7OwnAssetSanityPinned(t *testing.T) {
	store, _ := graviton.NewMemStore()
	ss, _ := store.LoadSnapshot(0)
	bt, _ := ss.GetTree(config.BALANCE_TREE)
	dest := new(bn256.G1).ScalarMult(crypto.G, big.NewInt(77)).EncodeCompressed()
	nb := crypto.NonceBalance{Balance: crypto.ConstructElGamal(new(bn256.G1).ScalarMult(crypto.G, big.NewInt(77)), crypto.ElGamal_BASE_G)}
	if err := bt.Put(dest, nb.Serialize()); err != nil {
		t.Fatal(err)
	}
	scid := r34rSCID
	foreign := crypto.Hash{0xf0, 0x12}
	be := func(v uint64) []byte { var b [8]byte; binary.BigEndian.PutUint64(b[:], v); return b[:] }
	half := uint64(1) << 63
	type xfer struct {
		asset crypto.Hash
		amt   uint64
	}
	cases := []struct {
		what    string
		stored  map[crypto.Hash]uint64 // put in the wrapper's Entries before the check
		raw     map[crypto.Hash]uint64 // put straight into the tree (an own-asset key cannot be written otherwise)
		xs      []xfer
		errHas  string
		after   map[crypto.Hash]uint64 // LoadSCAssetValue after the check
		noWrite bool                   // no own-asset key may appear in Entries
	}{
		{"own asset 100 while holding 0: no error, nothing stored", nil, nil, []xfer{{scid, 100}}, "", map[crypto.Hash]uint64{scid: 0}, true},
		{"own asset MaxUint64", nil, nil, []xfer{{scid, math.MaxUint64}}, "", map[crypto.Hash]uint64{scid: 0}, true},
		{"own asset 2^63 + 2^63: the sum wraps to 0 unchecked", nil, nil, []xfer{{scid, half}, {scid, half}}, "", map[crypto.Hash]uint64{scid: 0}, true},
		{"own asset with a counter planted in the tree: 5 - 100 wraps, the write is dropped", nil, map[crypto.Hash]uint64{scid: 5}, []xfer{{scid, 100}}, "", map[crypto.Hash]uint64{scid: 5}, true},
		{"DERO 1 while holding 0: underflow", nil, nil, []xfer{{crypto.ZEROHASH, 1}}, "underflow", nil, true},
		{"foreign asset 1 while holding 0: underflow", nil, nil, []xfer{{foreign, 1}}, "underflow", nil, true},
		{"DERO 2^63 + 2^63: overflow", map[crypto.Hash]uint64{crypto.ZEROHASH: math.MaxUint64}, nil, []xfer{{crypto.ZEROHASH, half}, {crypto.ZEROHASH, half}}, "overflow", nil, true},
		{"foreign 2^63 + 2^63: overflow", map[crypto.Hash]uint64{foreign: math.MaxUint64}, nil, []xfer{{foreign, half}, {foreign, half}}, "overflow", nil, true},
		{"DERO 10 of 100 plus own 1000: DERO debited, own dropped", map[crypto.Hash]uint64{crypto.ZEROHASH: 100}, nil,
			[]xfer{{crypto.ZEROHASH, 10}, {scid, 1000}}, "", map[crypto.Hash]uint64{crypto.ZEROHASH: 90, scid: 0}, true},
		{"zero amounts are skipped, even DERO while holding 0", nil, nil, []xfer{{crypto.ZEROHASH, 0}, {foreign, 0}, {scid, 0}}, "",
			map[crypto.Hash]uint64{crypto.ZEROHASH: 0, foreign: 0}, true},
	}
	for _, c := range cases {
		cache := map[crypto.Hash]*graviton.Tree{}
		w := Wrapped_tree(cache, ss, scid)
		for a, v := range c.raw {
			if err := w.Tree.Put(a[:], be(v)); err != nil {
				t.Fatal(err)
			}
		}
		for a, v := range c.stored {
			StoreSCValue(w, scid, a[:], be(v))
		}
		for _, x := range c.xs {
			w.Transfere = append(w.Transfere, TransferExternal{Address: string(dest), Asset: x.asset, Amount: x.amt})
		}
		var err error
		if p := r34rNoEscape(func() { err = SanityCheckExternalTransfers(w, bt, scid) }); p != nil {
			t.Fatalf("%s: SanityCheckExternalTransfers panicked: %v", c.what, p)
		}
		if (c.errHas == "") != (err == nil) || (c.errHas != "" && !strings.Contains(err.Error(), c.errHas)) {
			t.Errorf("%s: err %v, want %q", c.what, err, c.errHas)
			continue
		}
		if _, ok := w.Entries[string(scid[:])]; c.noWrite && ok {
			t.Errorf("%s: an own-asset key was written to the SC's entries", c.what)
		}
		for a, want := range c.after {
			if got, _ := LoadSCAssetValue(w, scid, a); got != want {
				t.Errorf("%s: asset %x reads %d after the check, want %d", c.what, a[:2], got, want)
			}
		}
		if c.raw != nil {
			if raw, _ := w.Tree.Get(scid[:]); !bytes.Equal(raw, be(c.raw[scid])) {
				t.Errorf("%s: the planted counter moved to %x", c.what, raw)
			}
		}
	}
	t.Logf("GT-B7 pinned over %d cases: own asset is never checked and never stored; DERO and foreign assets keep the overflow and underflow errors", len(cases))
}
