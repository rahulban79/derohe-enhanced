package dvm

// R36 GT-B136 (R35-GT11): simulator fidelity through a TEST-HARNESS WRAPPER (dvm/simulator.go is a consensus-path file
// and is not changed). The dvm Simulator (DERO.GetGasEstimate, cmd/derod/rpc/rpc_dero_estimategas.go:159-184, and every
// "DVM world" pre-flight of the game-theory playbooks) feeds Execute_sc_function other inputs than the block path does
// (blockchain/transaction_execute.go:359 install, :395 call):
//
//	input            Simulator (simulator.go common:177)        chain (transaction_execute.go:359/395)
//	TXID()           the SCID                                    the tx hash
//	BLOCK_TIMESTAMP  time.Now() (its bl_timestamp arg ignored)   the block's Timestamp/1000 (blockchain.go:1021)
//	BLID()           random                                      the block hash
//	SCID (install)   random, only 0x3a avoided                   the install txid, txid[0] and txid[31] >= 0x80
//	                                                             (blockchain.go:802, :1342)
//	balance_at_start 0                                           ReadSC balance
//	hf version       literal 1                                   literal 1 (the same)
//
// r36ChainExec mirrors the block path's call: the same Execute_sc_function arguments the chain passes, with the
// chain's TXID, BLID, timestamp and install byte rule, then the Simulator's own commit (SanityCheckExternalTransfers,
// ProcessExternal), so a pre-flight can run a call the way a block runs it. The tests pin which differences change
// what a contract computes (TXID, BLID, timestamp, SCID rule: they do) and which are inert (balance_at_start: never
// read in dvm/; hf version: never read, and the chain passes 1 too), and compare gas on a TXID-branching contract.

import (
	"testing"
	"time"

	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/rpc"
)

// r36ChainExec runs `entry` of scid on the Simulator's trees with the block path's inputs. install=true installs
// `code` as the chain does (SCID = txid, refused unless txid[0] and txid[31] are >= 0x80).
func r36ChainExec(s *Simulator, install bool, code string, txid, blid crypto.Hash, ts uint64, entry string, balanceIn uint64,
	hf int64, signer *rpc.Address, incoming map[crypto.Hash]uint64, SCDATA rpc.Arguments, fees uint64) (scid crypto.Hash, gc, gs uint64, err error) {
	w_sc_tree := &Tree_Wrapper{Tree: s.sc_tree, Entries: map[string][]byte{}}
	if install {
		if txid[0] < 0x80 || txid[31] < 0x80 { // blockchain.go:1342
			err = errR36SCIDRule
			return
		}
		scid = txid
		var sc SmartContract
		if sc, _, err = ParseSmartContract(code); err != nil {
			return
		}
		var meta SC_META_DATA
		entry = "Initialize"
		if _, ok := sc.Functions["InitializePrivate"]; ok {
			meta.Type, entry = 1, "InitializePrivate"
		}
		w := Wrapped_tree(s.cache, s.ss, scid)
		w.Put(SC_Code_Key(scid), Variable{Type: String, ValueString: code}.MarshalBinaryPanic())
		w_sc_tree.Put(SC_Meta_Key(scid), meta.MarshalBinary())
		return scid, 0, 0, r36ChainRun(s, w_sc_tree, w, scid, txid, blid, ts, entry, balanceIn, hf, signer, incoming, SCDATA, fees, &gc, &gs)
	}
	scid = SCDATA.Value(rpc.SCID, rpc.DataHash).(crypto.Hash)
	w := Wrapped_tree(s.cache, s.ss, scid)
	err = r36ChainRun(s, w_sc_tree, w, scid, txid, blid, ts, entry, balanceIn, hf, signer, incoming, SCDATA, fees, &gc, &gs)
	return
}

type r36Err string

func (e r36Err) Error() string { return string(e) }

const errR36SCIDRule = r36Err("Invalid SCID ID,it must not start with 0x80") // the chain's refusal text

func r36ChainRun(s *Simulator, w_sc_tree, w *Tree_Wrapper, scid, txid, blid crypto.Hash, ts uint64, entry string, balanceIn uint64,
	hf int64, signer *rpc.Address, incoming map[crypto.Hash]uint64, SCDATA rpc.Arguments, fees uint64, gc, gs *uint64) (err error) {
	balance, sc, found := ReadSC(w_sc_tree, w, scid)
	if !found {
		return r36Err("SC not found")
	}
	if balanceIn != ^uint64(0) { // the inert-input probe overrides it; the chain path passes ReadSC's balance
		balance = balanceIn
	}
	var sg [33]byte
	if signer != nil {
		copy(sg[:], signer.Compressed())
	}
	*gc, *gs, err = Execute_sc_function(w_sc_tree, w, scid, s.height, s.height, ts, blid, txid, sc, entry, hf, balance, sg, incoming, SCDATA, fees, false)
	if err == nil {
		err = SanityCheckExternalTransfers(w, s.balance_tree, scid)
	}
	if err != nil {
		ErrorRevert(s.ss, s.cache, s.balance_tree, sg, scid, incoming)
		return
	}
	ProcessExternal(s.ss, s.cache, s.balance_tree, sg, scid, w, w_sc_tree)
	return
}

const r36ProbeSC = `Function Initialize() Uint64
10 STORE("txid", HEX(TXID()))
20 STORE("blid", HEX(BLID()))
30 STORE("ts", BLOCK_TIMESTAMP())
40 STORE("scid", HEX(SCID()))
50 RETURN 0
End Function

Function Probe() Uint64
10 STORE("txid", HEX(TXID()))
20 STORE("blid", HEX(BLID()))
30 STORE("ts", BLOCK_TIMESTAMP())
40 RETURN 0
End Function

Function Pay(value Uint64) Uint64
10 SEND_DERO_TO_ADDRESS(SIGNER(), value / 2)
20 STORE("paid", value / 2)
30 RETURN 0
End Function
`

// a contract whose work depends on TXID(): the first hex digit "f" takes the long path (two extra STOREs)
const r36TxidBranchSC = `Function Initialize() Uint64
10 RETURN 0
End Function

Function Branch() Uint64
10 IF SUBSTR(HEX(TXID()), 0, 1) == "f" THEN GOTO 40
20 STORE("x", 1)
30 RETURN 0
40 STORE("y1", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
50 STORE("y2", HEX(SHA256(HEX(TXID()))))
60 STORE("x", 2)
70 RETURN 0
End Function
`

func r36Hash(first, fill, last byte) (h crypto.Hash) {
	for i := range h {
		h[i] = fill
	}
	h[0], h[31] = first, last
	return
}

func r36World(t *testing.T) (*Simulator, *rpc.Address) {
	t.Helper()
	addr, err := rpc.NewAddress(r27_test_address)
	if err != nil {
		t.Fatal(err)
	}
	s := SimulatorInitialize(nil, 100)
	s.AccountAddBalance(*addr, crypto.ZEROHASH, 0)
	return s, addr
}

func r36Call(scid crypto.Hash, entry string) rpc.Arguments {
	return rpc.Arguments{{Name: rpc.SCACTION, DataType: rpc.DataUint64, Value: uint64(rpc.SC_CALL)},
		{Name: rpc.SCID, DataType: rpc.DataHash, Value: scid}, {Name: "entrypoint", DataType: rpc.DataString, Value: entry}}
}

func r36Read(s *Simulator, scid crypto.Hash, k string) interface{} {
	return ReadSCValue(Wrapped_tree(s.cache, s.ss, scid), scid, k)
}

// TestR36SimFidelityInputs pins each simulator/chain input difference and the wrapper's chain-faithful inputs.
func TestR36SimFidelityInputs(t *testing.T) {
	// the Simulator: TXID() == SCID, BLOCK_TIMESTAMP == wall clock, a random BLID, SCIDs outside the chain's byte rule
	s, addr := r36World(t)
	t0 := uint64(time.Now().Unix())
	scid, _, _, err := s.SCInstall(r36ProbeSC, map[crypto.Hash]uint64{}, rpc.Arguments{}, addr, 0)
	if err != nil {
		t.Fatal(err)
	}
	if r36Read(s, scid, "txid") != r36Read(s, scid, "scid") {
		t.Fatalf("simulator: TXID() %v != SCID %v (the divergence this row pins changed)", r36Read(s, scid, "txid"), r36Read(s, scid, "scid"))
	}
	if ts, _ := r36Read(s, scid, "ts").(uint64); ts+5 < t0 || ts > t0+5 {
		t.Fatalf("simulator: BLOCK_TIMESTAMP %d is not the wall clock %d", ts, t0)
	}
	if _, _, err = s.RunSC(map[crypto.Hash]uint64{}, r36Call(scid, "Probe"), addr, 0); err != nil {
		t.Fatal(err)
	}
	b1 := r36Read(s, scid, "blid")
	if _, _, err = s.RunSC(map[crypto.Hash]uint64{}, r36Call(scid, "Probe"), addr, 0); err != nil {
		t.Fatal(err)
	}
	if b1 == r36Read(s, scid, "blid") {
		t.Fatal("simulator: BLID() repeated across two calls (expected random)")
	}
	off := 0
	for i := 0; i < 64; i++ {
		sc, _, _, err := s.SCInstall("Function Initialize() Uint64\n10 RETURN 0\nEnd Function\n", map[crypto.Hash]uint64{}, rpc.Arguments{}, addr, 0)
		if err != nil {
			t.Fatal(err)
		}
		if sc[0] < 0x80 || sc[31] < 0x80 {
			off++
		}
	}
	if off == 0 {
		t.Fatal("simulator: 64 SCIDs all inside the chain's >= 0x80 rule (expected random SCIDs)")
	}
	t.Logf("simulator: %d/64 SCIDs a chain install could never have", off)

	// the wrapper: the chain's inputs reach the contract exactly
	w, waddr := r36World(t)
	txid, blid := r36Hash(0x9a, 0x11, 0xc3), r36Hash(0x01, 0x22, 0x02)
	wscid, _, _, err := r36ChainExec(w, true, r36ProbeSC, txid, blid, 1764300000, "", ^uint64(0), 1, waddr, map[crypto.Hash]uint64{}, rpc.Arguments{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if wscid != txid {
		t.Fatal("wrapper: SCID != install txid")
	}
	if got := r36Read(w, wscid, "txid"); got != txid.String() {
		t.Fatalf("wrapper install: TXID() %v != %s", got, txid)
	}
	if got := r36Read(w, wscid, "blid"); got != blid.String() {
		t.Fatalf("wrapper install: BLID() %v != %s", got, blid)
	}
	if got := r36Read(w, wscid, "ts"); got != uint64(1764300000) {
		t.Fatalf("wrapper install: BLOCK_TIMESTAMP %v != the block's 1764300000", got)
	}
	ctx, cbl := r36Hash(0x44, 0x55, 0x66), r36Hash(0x77, 0x88, 0x99)
	if _, _, _, err = r36ChainExec(w, false, "", ctx, cbl, 1764300018, "Probe", ^uint64(0), 1, waddr, map[crypto.Hash]uint64{}, r36Call(wscid, "Probe"), 0); err != nil {
		t.Fatal(err)
	}
	if r36Read(w, wscid, "txid") != ctx.String() || r36Read(w, wscid, "blid") != cbl.String() || r36Read(w, wscid, "ts") != uint64(1764300018) {
		t.Fatalf("wrapper call: inputs not passed through: %v %v %v", r36Read(w, wscid, "txid"), r36Read(w, wscid, "blid"), r36Read(w, wscid, "ts"))
	}
	// the chain's SCID byte rule: a txid with a low first or last byte is refused, nothing installed
	for _, bad := range []crypto.Hash{r36Hash(0x7f, 0x11, 0xc3), r36Hash(0x9a, 0x11, 0x7f)} {
		if _, _, _, err := r36ChainExec(w, true, r36ProbeSC, bad, blid, 1, "", ^uint64(0), 1, waddr, map[crypto.Hash]uint64{}, rpc.Arguments{}, 0); err != errR36SCIDRule {
			t.Fatalf("wrapper: install txid %x..%x accepted (%v); the chain refuses it", bad[0], bad[31], err)
		}
		if r36Read(w, bad, "txid") != nil {
			t.Fatal("wrapper: a refused install left code/state")
		}
	}
}

// TestR36SimFidelityInertInputs: balance_at_start and the hf version are not read by dvm/, so the Simulator's 0 / 1 give
// the chain's result and gas (the chain passes hf 1 too, transaction_execute.go:359/395).
func TestR36SimFidelityInertInputs(t *testing.T) {
	run := func(bal uint64, hf int64) (uint64, uint64, interface{}, uint64) {
		w, a := r36World(t)
		scid, _, _, err := r36ChainExec(w, true, r36ProbeSC, r36Hash(0x9a, 0x11, 0xc3), r36Hash(1, 2, 3), 1, "", ^uint64(0), 1, a, map[crypto.Hash]uint64{}, rpc.Arguments{}, 0)
		if err != nil {
			t.Fatal(err)
		}
		_, gc, gs, err := r36ChainExec(w, false, "", r36Hash(0x44, 0x55, 0x66), r36Hash(1, 2, 4), 2, "Pay", bal, hf, a,
			map[crypto.Hash]uint64{crypto.ZEROHASH: 1000}, r36Call(scid, "Pay"), 0)
		if err != nil {
			t.Fatal(err)
		}
		v, _ := LoadSCAssetValue(Wrapped_tree(w.cache, w.ss, scid), scid, crypto.ZEROHASH)
		return gc, gs, r36Read(w, scid, "paid"), v
	}
	gc0, gs0, p0, h0 := run(0, 1)
	for _, c := range []struct {
		bal uint64
		hf  int64
	}{{1000, 1}, {123456789, 1}, {0, 4}, {1000, 4}} {
		gc, gs, p, h := run(c.bal, c.hf)
		if gc != gc0 || gs != gs0 || p != p0 || h != h0 {
			t.Fatalf("balance_at_start %d / hf %d changed the call: gas %d/%d paid %v held %d vs %d/%d %v %d", c.bal, c.hf, gc, gs, p, h, gc0, gs0, p0, h0)
		}
	}
	if p0 != uint64(500) || h0 != 500 {
		t.Fatalf("Pay: paid %v held %d, want 500 / 500", p0, h0)
	}
}

// TestR36SimGasTxidBranch (the gas KAT): on a TXID-branching contract the Simulator's gas (TXID = SCID) differs from the
// chain's whenever the tx hash takes the other branch; fed TXID = SCID the wrapper reproduces the Simulator's gas, so
// the TXID input is the whole difference. No recorded MAINNET gas exists for such a contract (no live contract calls
// TXID(); the records' gas_est fields are Simulator figures), so the chain side is the block-path-equivalent wrapper.
func TestR36SimGasTxidBranch(t *testing.T) {
	scidTx := r36Hash(0x81, 0x00, 0x81) // HEX(TXID()) starts "8": the short path when TXID() == SCID
	world := func() (*Simulator, *rpc.Address, crypto.Hash) {
		w, a := r36World(t)
		scid, _, _, err := r36ChainExec(w, true, r36TxidBranchSC, scidTx, r36Hash(1, 2, 3), 1, "", ^uint64(0), 1, a, map[crypto.Hash]uint64{}, rpc.Arguments{}, 0)
		if err != nil {
			t.Fatal(err)
		}
		return w, a, scid
	}
	w1, a1, scid := world()
	sgc, sgs, err := w1.RunSC(map[crypto.Hash]uint64{}, r36Call(scid, "Branch"), a1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if r36Read(w1, scid, "x") != uint64(1) {
		t.Fatalf("simulator took the long path (x %v): TXID() is no longer the SCID", r36Read(w1, scid, "x"))
	}
	w2, a2, _ := world()
	_, cgc, cgs, err := r36ChainExec(w2, false, "", r36Hash(0xf3, 0x10, 0x20), r36Hash(4, 5, 6), 2, "Branch", ^uint64(0), 1, a2, map[crypto.Hash]uint64{}, r36Call(scid, "Branch"), 0)
	if err != nil {
		t.Fatal(err)
	}
	if r36Read(w2, scid, "x") != uint64(2) {
		t.Fatalf("chain path with tx hash f3.. took the short path (x %v)", r36Read(w2, scid, "x"))
	}
	if cgc <= sgc || cgs <= sgs {
		t.Fatalf("gas: chain %d/%d not above the simulator's %d/%d on the long path", cgc, cgs, sgc, sgs)
	}
	w3, a3, _ := world()
	_, egc, egs, err := r36ChainExec(w3, false, "", scid, r36Hash(7, 8, 9), 3, "Branch", ^uint64(0), 1, a3, map[crypto.Hash]uint64{}, r36Call(scid, "Branch"), 0)
	if err != nil {
		t.Fatal(err)
	}
	if egc != sgc || egs != sgs {
		t.Fatalf("wrapper fed TXID = SCID: gas %d/%d != simulator %d/%d (a difference other than TXID)", egc, egs, sgc, sgs)
	}
	t.Logf("TXID-branching gas: simulator (estimate) %d compute / %d storage; chain path %d / %d (+%d / +%d)", sgc, sgs, cgc, cgs, cgc-sgc, cgs-sgs)
}
