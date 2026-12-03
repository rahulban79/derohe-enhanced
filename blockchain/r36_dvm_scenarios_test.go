package blockchain_test

// Round 36 (B378): the 10 upstream DVM integration scenarios of tests/{normal,specific}/*/ (run_test.sh + test.bas),
// ported from the Linux-only shell harness (a simulator derod with --noautomine and /dev/shm/mineblocknow, wallets on
// RPC ports 30000+, curl + jq) to an in-process Go test that runs on macOS.
//
// Each scenario starts a throw-away simulator chain in t.TempDir() (the r28 helpers, r28_sc_flow_test.go), registers
// real wallets, reads the scenario's own test.bas from ../tests/ (no copy, so the upstream contract is what runs), and
// mines real, fully verified transactions built by the wallet's own builder (walletapi BuildTransaction). Where a
// script calls a wallet RPC (install_sc, scinvoke, transfer) the test builds the same transaction; where it calls a
// daemon RPC (getsc, nametoaddress, getgasestimate) the test reads the same committed state the handler reads (the SC
// data tree at the tip) or runs the same simulator the handler runs (dvm.SimulatorInitialize + SCInstall / RunSC).
//
// Balances: the upstream simulator granted 800,000 per wallet and computed fees itself; the scripts' thresholds
// (-gt 800000, -lt 300000, ...) are bounds around that grant. This port asserts the EXACT balances the bounds stand
// for, relative to this simulator's grant (r28_registration_grant) and an explicit fee per tx (r36_fee), which is
// strictly stronger than the scripts' checks. Each scenario cites the run_test.sh line(s) it ports.
//
// Test files only: no consensus or harness code is changed.

import (
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/deroproject/derohe/cryptography/bn256"
	"github.com/deroproject/derohe/cryptography/crypto"
	"github.com/deroproject/derohe/dvm"
	"github.com/deroproject/derohe/rpc"
	"github.com/deroproject/derohe/transaction"
	"github.com/deroproject/derohe/walletapi"
)

// explicit fee of every tx in these scenarios; it is also the storage-gas limit of an SC tx (the chain passes
// tx.Fees() to Execute_sc_function), sized for installing the ~3 KB upstream lottery contract
const r36_fee = uint64(50_000)

const r36_grant = uint64(r28_registration_grant)

// one payload of a tx: a ring of [from, to, decoys...] over the tree of scid (zero = DERO)
type r36_pay struct {
	scid   crypto.Hash
	to     *walletapi.Wallet_Memory
	decoys []*walletapi.Wallet_Memory
	amount uint64
	burn   uint64
}

// the scenario source, read from the upstream tests/ tree
func r36_bas(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "tests", rel))
	if err != nil {
		t.Fatalf("upstream scenario source %s: %s", rel, err)
	}
	return string(b)
}

// a fresh simulator chain with n registered wallets (each holds the registration grant)
func r36_env(t *testing.T, n int) (*r28_env, []*walletapi.Wallet_Memory) {
	e := r28_start(t)
	var ws []*walletapi.Wallet_Memory
	for i := 0; i < n; i++ {
		w := r28_wallet(t)
		if err := e.chain.Add_TX_To_Pool(w.GetRegistrationTX()); err != nil {
			t.Fatalf("registration refused: %s", err)
		}
		ws = append(ws, w)
	}
	e.mine()
	e.mine()
	for _, w := range ws {
		if !e.balance_is(w, r36_grant) {
			t.Fatal("premise: a registered simulator account holds the registration grant")
		}
	}
	return e, ws
}

// builds one tx from `from` with the given payloads (wallet builder, real proofs) at the tip, in its wire form. A
// ring member that has no entry in an asset tree has the zero balance the chain assumes for it
// (transaction_verify.go: "if the address is not found ... init zero balance").
func (e *r28_env) r36_build(from *walletapi.Wallet_Memory, pays []r36_pay, scdata rpc.Arguments) *transaction.Transaction {
	e.t.Helper()
	tip := e.tip()
	var emaps [][][]byte
	var rings [][]*bn256.G1
	var transfers []rpc.Transfer
	max_bits := 0
	for _, p := range pays {
		tree := tip.balance
		if !p.scid.IsZero() {
			var err error
			if tree, err = tip.ss.GetTree(string(p.scid[:])); err != nil {
				e.t.Fatal(err)
			}
		}
		var emap [][]byte
		var ring []*bn256.G1
		for _, w := range append([]*walletapi.Wallet_Memory{from, p.to}, p.decoys...) {
			key := w.GetAddress().PublicKey.EncodeCompressed()
			if bits, _, _, err := tip.balance.GetKeyValueFromKey(key); err != nil {
				e.t.Fatalf("ring member %s unregistered: %s", w.GetAddress(), err)
			} else if bits > max_bits {
				max_bits = bits
			}
			bits, _, raw, err := tree.GetKeyValueFromKey(key)
			if err != nil && !p.scid.IsZero() {
				emap = append(emap, crypto.ConstructElGamal(w.GetAddress().PublicKey.G1(), crypto.ElGamal_BASE_G).Serialize())
			} else if err != nil {
				e.t.Fatal(err)
			} else {
				if bits > max_bits {
					max_bits = bits
				}
				emap = append(emap, new(crypto.NonceBalance).Deserialize(raw).Balance.Serialize())
			}
			ring = append(ring, w.GetAddress().PublicKey.G1())
		}
		emaps = append(emaps, emap)
		rings = append(rings, ring)
		transfers = append(transfers, rpc.Transfer{SCID: p.scid, Destination: p.to.GetAddress().String(), Amount: p.amount, Burn: p.burn})
	}
	tx := r30_build_retry(5, func() *transaction.Transaction {
		return from.BuildTransaction(transfers, emaps, rings, tip.blid, tip.height, scdata, tip.roothash[:], max_bits+6, r36_fee)
	})
	if tx == nil {
		e.t.Fatal("BuildTransaction returned nil")
	}
	var dtx transaction.Transaction
	if err := dtx.Deserialize(tx.Serialize()); err != nil {
		e.t.Fatal(err)
	}
	return &dtx
}

// pools the txs, mines ONE block and checks that block carries exactly them (the scripts' `mineblock` after several
// sends, tests/specific/*/run_test.sh:57)
func (e *r28_env) r36_mine_with(txs ...*transaction.Transaction) {
	e.t.Helper()
	want := map[crypto.Hash]bool{}
	for _, tx := range txs {
		if err := e.chain.Add_TX_To_Pool(tx); err != nil {
			e.t.Fatalf("tx %s refused by the pool: %s", tx.GetHash(), err)
		}
		want[tx.GetHash()] = true
	}
	before := e.chain.Load_TOPO_HEIGHT()
	e.mine()
	if e.chain.Load_TOPO_HEIGHT() != before+1 {
		e.t.Fatal("the block did not extend the chain")
	}
	bl, err := e.chain.Load_BL_FROM_ID(e.tip().blid)
	if err != nil || len(bl.Tx_hashes) != len(want) {
		e.t.Fatalf("the tip block carries %d txs, want %d (err %v)", len(bl.Tx_hashes), len(want), err)
	}
	for _, h := range bl.Tx_hashes {
		if !want[h] {
			e.t.Fatalf("the tip block carries an unexpected tx %s", h)
		}
	}
}

// install `code` from `from` (ring [from, to]); fails the test unless the SC is in the meta tree afterwards
func (e *r28_env) r36_install(from, to *walletapi.Wallet_Memory, code string) crypto.Hash {
	e.t.Helper()
	tx := e.r36_build(from, []r36_pay{{to: to}}, r28_install(code))
	e.r36_mine_with(tx)
	scid := tx.GetHash()
	if _, ok := e.sc_data(scid); !ok {
		e.t.Fatalf("install: SC %s not in the meta tree", scid)
	}
	return scid
}

// the balance of w in the tree of scid (zero = DERO) at the tip equals want
func (e *r28_env) r36_balance_is(w *walletapi.Wallet_Memory, scid crypto.Hash, want uint64) bool {
	e.t.Helper()
	if scid.IsZero() {
		return e.balance_is(w, want)
	}
	tree, err := e.tip().ss.GetTree(string(scid[:]))
	if err != nil {
		e.t.Fatal(err)
	}
	raw, err := tree.Get(w.GetAddress().PublicKey.EncodeCompressed())
	if err != nil {
		return want == 0
	}
	nb := new(crypto.NonceBalance).Deserialize(raw)
	var point bn256.G1
	point.Add(nb.Balance.Left, new(bn256.G1).Neg(new(bn256.G1).ScalarMult(nb.Balance.Right, w.Get_Keys().Secret.BigInt())))
	return point.String() == new(bn256.G1).ScalarMult(crypto.G, new(big.Int).SetUint64(want)).String()
}

func (e *r28_env) r36_expect(who string, w *walletapi.Wallet_Memory, scid crypto.Hash, want uint64) {
	e.t.Helper()
	if !e.r36_balance_is(w, scid, want) {
		e.t.Fatalf("%s: balance (asset %s) is not the expected %d", who, scid, want)
	}
}

// the SC's balance of asset (getsc .result.balance / .result.balances.<asset>)
func (e *r28_env) r36_sc_balance(scid, asset crypto.Hash) uint64 {
	e.t.Helper()
	d, ok := e.sc_data(scid)
	if !ok {
		e.t.Fatalf("SC %s not installed", scid)
	}
	v, _ := dvm.LoadSCAssetValue(d, scid, asset)
	return v
}

func (e *r28_env) r36_sc_value(scid crypto.Hash, key string) interface{} {
	e.t.Helper()
	d, ok := e.sc_data(scid)
	if !ok {
		e.t.Fatalf("SC %s not installed", scid)
	}
	return dvm.ReadSCValue(d, scid, key)
}

func r36_lottery_call(scid crypto.Hash) rpc.Arguments { return r28_call(scid, "Lottery") }

// the two-player lottery outcome of the upstream contract (lotteryeveryXdeposit 2, lotterygiveback 9900): exactly one
// of the players is paid 99 % of both deposits, the SC keeps 1 %
func (e *r28_env) r36_lottery_paid(scid crypto.Hash, p1, p2 *walletapi.Wallet_Memory, deposit uint64) {
	e.t.Helper()
	prize := 9900 * (2 * deposit) / 10000
	lose := r36_grant - r36_fee - deposit
	win := lose + prize
	switch {
	case e.r36_balance_is(p1, crypto.Hash{}, win) && e.r36_balance_is(p2, crypto.Hash{}, lose):
	case e.r36_balance_is(p2, crypto.Hash{}, win) && e.r36_balance_is(p1, crypto.Hash{}, lose):
	default:
		e.t.Fatalf("no player holds the winning balance %d with the other at %d", win, lose)
	}
	if got := e.r36_sc_balance(scid, crypto.Hash{}); got != 2*deposit-prize {
		e.t.Fatalf("SC balance %d, want %d (1 %% of the deposits)", got, 2*deposit-prize)
	}
	if got := e.r36_sc_value(scid, "deposit_count"); got != uint64(0) {
		e.t.Fatalf("deposit_count %v after the payout, want 0 (round re-initialised)", got)
	}
}

// tests/normal/lottery_test/run_test.sh:42 install_sc test.bas; :50, :52 player1 and player2 scinvoke Lottery with
// sc_dero_deposit 3000, ringsize 2; :63 pass if either player's balance is above the grant (the winner was paid).
func r36_lottery(t *testing.T) {
	e, ws := r36_env(t, 3)
	owner, p1, p2 := ws[0], ws[1], ws[2]
	scid := e.r36_install(owner, p1, r36_bas(t, "normal/lottery_test/test.bas"))
	e.r36_mine_with(e.r36_build(p1, []r36_pay{{to: owner, burn: 3000}}, r36_lottery_call(scid)))
	e.r36_mine_with(e.r36_build(p2, []r36_pay{{to: owner, burn: 3000}}, r36_lottery_call(scid)))
	e.r36_lottery_paid(scid, p1, p2, 3000)
	e.r36_expect("owner", owner, crypto.Hash{}, r36_grant-r36_fee)
}

// tests/specific/lottery_within_block_test/run_test.sh:48-50 install_sc + mineblock; :55-57 player1 and player2
// scinvoke Lottery with 500000 each, ringsize 2, then ONE mineblock (both calls in the same block); :65 pass if either
// player's balance is above 1,200,000 (grant 800,000 - 500,000 + 990,000 = the winner).
func r36_lottery_within_block(t *testing.T) {
	e, ws := r36_env(t, 5)
	owner, p1, p2, d1, d2 := ws[0], ws[1], ws[2], ws[3], ws[4]
	scid := e.r36_install(owner, p1, r36_bas(t, "specific/lottery_within_block_test/test.bas"))
	// disjoint rings, so the two txs of one block share no ring member
	tx1 := e.r36_build(p1, []r36_pay{{to: d1, burn: 500_000}}, r36_lottery_call(scid))
	tx2 := e.r36_build(p2, []r36_pay{{to: d2, burn: 500_000}}, r36_lottery_call(scid))
	e.r36_mine_with(tx1, tx2)
	e.r36_lottery_paid(scid, p1, p2, 500_000)
}

// tests/specific/lottery_within_block_1panic_1success_test/run_test.sh:48-50 install + mineblock; :55-57 player1
// deposits 500000 and player2 400000 (the contract PANICs on exactly 400000, test.bas line 27/120) in ONE block; :65
// pass if player1 < 300,000 (paid its deposit, no payout: 1 of 2 players) and player2 > 790,000 (the panic refunded
// its deposit; only the fee is gone).
func r36_lottery_1panic_1success(t *testing.T) {
	e, ws := r36_env(t, 5)
	owner, p1, p2, d1, d2 := ws[0], ws[1], ws[2], ws[3], ws[4]
	scid := e.r36_install(owner, p1, r36_bas(t, "specific/lottery_within_block_1panic_1success_test/test.bas"))
	tx1 := e.r36_build(p1, []r36_pay{{to: d1, burn: 500_000}}, r36_lottery_call(scid))
	tx2 := e.r36_build(p2, []r36_pay{{to: d2, burn: 400_000}}, r36_lottery_call(scid))
	e.r36_mine_with(tx1, tx2)
	e.r36_expect("player1 (deposit kept by the SC)", p1, crypto.Hash{}, r36_grant-r36_fee-500_000)
	e.r36_expect("player2 (panic, deposit refunded)", p2, crypto.Hash{}, r36_grant-r36_fee)
	if got := e.r36_sc_balance(scid, crypto.Hash{}); got != 500_000 {
		t.Fatalf("SC balance %d, want 500000 (player1's deposit only)", got)
	}
	if got := e.r36_sc_value(scid, "deposit_count"); got != uint64(1) {
		t.Fatalf("deposit_count %v, want 1 (the panicking call stored nothing)", got)
	}
}

// tests/normal/panic_return_funds_test/run_test.sh:42 install (Lottery begins with `5 PANIC()`); :48 player1 scinvoke
// Lottery with 300000, ringsize 2 (the signer is known); :65-69 pass if player1's balance is above 700,000 (grant
// 800,000 minus the fee only: the deposit came back).
func r36_panic_return_funds(t *testing.T) {
	e, ws := r36_env(t, 2)
	owner, p1 := ws[0], ws[1]
	scid := e.r36_install(owner, p1, r36_bas(t, "normal/panic_return_funds_test/test.bas"))
	e.r36_mine_with(e.r36_build(p1, []r36_pay{{to: owner, burn: 300_000}}, r36_lottery_call(scid)))
	e.r36_expect("player1 (panic, deposit refunded)", p1, crypto.Hash{}, r36_grant-r36_fee)
	if got := e.r36_sc_balance(scid, crypto.Hash{}); got != 0 {
		t.Fatalf("SC balance %d, want 0 (the deposit went back to the signer)", got)
	}
}

// tests/normal/panic_no_return_funds_test/run_test.sh:44 install (Lottery begins with `5 PANIC()`); :50 player1
// scinvoke with 500000 and ringsize 4 (anonymous: no signer to refund); :59-63 pass if player1's balance is NOT above
// 700,000 (the deposit is gone). The burn is destroyed: neither refunded nor credited to the SC (r28 step 14).
func r36_panic_no_return_funds(t *testing.T) {
	e, ws := r36_env(t, 4)
	owner, p1, d1, d2 := ws[0], ws[1], ws[2], ws[3]
	scid := e.r36_install(owner, p1, r36_bas(t, "normal/panic_no_return_funds_test/test.bas"))
	tx := e.r36_build(p1, []r36_pay{{to: owner, decoys: []*walletapi.Wallet_Memory{d1, d2}, burn: 500_000}}, r36_lottery_call(scid))
	if tx.Payloads[0].Statement.RingSize != 4 {
		t.Fatalf("ring %d, want 4", tx.Payloads[0].Statement.RingSize)
	}
	e.r36_mine_with(tx)
	e.r36_expect("player1 (anonymous panic, deposit not returned)", p1, crypto.Hash{}, r36_grant-r36_fee-500_000)
	if got := e.r36_sc_balance(scid, crypto.Hash{}); got != 0 {
		t.Fatalf("SC balance %d, want 0 (the anonymous burn is destroyed, not kept by the SC)", got)
	}
}

// tests/normal/rammap_test/run_test.sh:42 install (Initialize keeps the owner and lotteryeveryXdeposit in the RAM map:
// MAPSTORE / MAPGET, test.bas Initialize lines 5-20 and function q); :50, :52 two players scinvoke Lottery with 3000;
// :63 pass if either player is above the grant. The RAM-map values must have reached storage for that to happen.
func r36_rammap(t *testing.T) {
	e, ws := r36_env(t, 3)
	owner, p1, p2 := ws[0], ws[1], ws[2]
	scid := e.r36_install(owner, p1, r36_bas(t, "normal/rammap_test/test.bas"))
	if got := e.r36_sc_value(scid, "lotteryeveryXdeposit"); got != uint64(2) {
		t.Fatalf("lotteryeveryXdeposit = %v, want 2 (MAPSTORE in q() read back by MAPGET(2))", got)
	}
	if got := e.r36_sc_value(scid, "owner"); got != string(owner.GetAddress().PublicKey.EncodeCompressed()) {
		t.Fatalf("owner = %x, want the installer's key (MAPSTORE/MAPGET of SIGNER())", got)
	}
	e.r36_mine_with(e.r36_build(p1, []r36_pay{{to: owner, burn: 3000}}, r36_lottery_call(scid)))
	e.r36_mine_with(e.r36_build(p2, []r36_pay{{to: owner, burn: 3000}}, r36_lottery_call(scid)))
	e.r36_lottery_paid(scid, p1, p2, 3000)
}

// tests/normal/gasestimate_installsc_test/run_test.sh:48 getgasestimate with "sc": test.bas (base64) and a transfer of
// 100000; :53 pass if gasstorage > 10. The daemon handler (cmd/derod/rpc/rpc_dero_estimategas.go) adds SC_ACTION
// install + SC_CODE to sc_rpc (r34 DVM-I8) and runs dvm.SimulatorInitialize(tip snapshot, height+1).SCInstall; this runs
// the same simulator on the same inputs.
func r36_gasestimate_installsc(t *testing.T) {
	e, _ := r36_env(t, 1)
	code := r36_bas(t, "normal/gasestimate_installsc_test/test.bas")
	s := dvm.SimulatorInitialize(e.tip().ss, uint64(e.chain.Get_Height()+1))
	args := r28_install(code)
	_, gascompute, gasstorage, err := s.SCInstall(code, map[crypto.Hash]uint64{}, args, nil, 0)
	if err != nil {
		t.Fatalf("simulated install: %s", err)
	}
	if gasstorage <= 10 {
		t.Fatalf("install gasstorage %d, want > 10", gasstorage)
	}
	// the storage gas covers at least the SCDATA bytes (dvm/sc.go ConsumeStorageGas(len(SCDATA)))
	if raw, _ := args.MarshalBinary(); gasstorage < uint64(len(raw)) {
		t.Fatalf("install gasstorage %d below the SCDATA size %d", gasstorage, len(raw))
	}
	t.Logf("gasestimate install: gascompute %d gasstorage %d", gascompute, gasstorage)
}

// tests/normal/gasestimate_runsc_test/run_test.sh:43 install_sc test.bas; :48 getgasestimate with sc_rpc [SC_ID,
// SC_ACTION 0 (SC_CALL), entrypoint Lottery] and a transfer of 100000 (no burn); :53 pass if gasstorage > 50. The
// handler runs dvm.SimulatorInitialize(tip snapshot, height+1).RunSC with that sc_rpc.
func r36_gasestimate_runsc(t *testing.T) {
	e, ws := r36_env(t, 2)
	scid := e.r36_install(ws[0], ws[1], r36_bas(t, "normal/gasestimate_runsc_test/test.bas"))
	s := dvm.SimulatorInitialize(e.tip().ss, uint64(e.chain.Get_Height()+1))
	args := r28_args(rpc.SCID, scid, rpc.SCACTION, uint64(rpc.SC_CALL), "entrypoint", "Lottery")
	gascompute, gasstorage, err := s.RunSC(map[crypto.Hash]uint64{}, args, nil, 0)
	if err != nil {
		t.Fatalf("simulated call: %s", err)
	}
	if gasstorage <= 50 {
		t.Fatalf("call gasstorage %d, want > 50", gasstorage)
	}
	t.Logf("gasestimate runsc: gascompute %d gasstorage %d", gascompute, gasstorage)
}

// tests/normal/name_test/run_test.sh:45 the name service is the hard-coded SCID ...0001; :55 wallet1 scinvoke Register
// name "user11"; :59 nametoaddress user11 (the handler reads the name key of that SC's data tree); :66 wallet2
// transfers 10000 to the NAME; :70 pass if wallet1's balance is above the grant.
func r36_name(t *testing.T) {
	e, ws := r36_env(t, 2)
	u1, u2 := ws[0], ws[1]
	ns := crypto.HashHexToHash("0000000000000000000000000000000000000000000000000000000000000001")
	if _, ok := e.sc_data(ns); !ok {
		t.Fatal("premise: the name service SC is installed at genesis")
	}
	e.r36_mine_with(e.r36_build(u1, []r36_pay{{to: u2}}, r28_call(ns, "Register", "name", "user11")))
	raw, ok := e.r36_sc_value(ns, "user11").(string)
	if !ok || raw != string(u1.GetAddress().PublicKey.EncodeCompressed()) {
		t.Fatalf("name user11 -> %x, want wallet1's key", raw)
	}
	addr, err := rpc.NewAddressFromCompressedKeys([]byte(raw)) // nametoaddress
	if err != nil {
		t.Fatal(err)
	}
	addr.Mainnet = u1.GetAddress().Mainnet
	if addr.String() != u1.GetAddress().String() {
		t.Fatalf("resolved %s, want %s", addr, u1.GetAddress())
	}
	resolved := u1 // the destination is the resolved address (BuildTransaction encrypts to its key)
	tx := e.r36_build(u2, []r36_pay{{to: resolved, amount: 10_000}}, nil)
	if tx.TransactionType != transaction.NORMAL {
		t.Fatalf("tx type %s, want NORMAL", tx.TransactionType)
	}
	e.r36_mine_with(tx)
	e.r36_expect("wallet1 (paid by name)", u1, crypto.Hash{}, r36_grant-r36_fee+10_000)
	e.r36_expect("wallet2", u2, crypto.Hash{}, r36_grant-r36_fee-10_000)
}

// tests/normal/multi_deposit_test/run_test.sh:52-61 install asset_exchange.bas and two asset.bas (private) SCs;
// :67, :70 owner IssueAsset with 1000 DERO on each asset; :75 owner calls exchange Deposit with three burns in ONE tx
// (DERO 1234, asset1 123, asset2 555); :84 fail unless the exchange holds exactly 1234 / 123 / 555; :91 user1
// IssueAsset with 2000 DERO on asset1; :97 user1 calls Interchange(incoming asset1, outgoing asset2) burning 122 asset1;
// :105 fail unless user1 holds exactly 1878 asset1 and 61 asset2.
func r36_multi_deposit(t *testing.T) {
	e, ws := r36_env(t, 5)
	owner, u1, u2, x1, x2 := ws[0], ws[1], ws[2], ws[3], ws[4]
	zero := crypto.Hash{}
	exch := e.r36_install(owner, u2, r36_bas(t, "normal/multi_deposit_test/asset_exchange.bas"))
	asset := r36_bas(t, "normal/multi_deposit_test/asset.bas")
	a1 := e.r36_install(owner, u2, asset)
	a2 := e.r36_install(owner, u2, asset)

	e.r36_mine_with(e.r36_build(owner, []r36_pay{{to: u2, burn: 1000}}, r28_call(a1, "IssueAsset")))
	e.r36_mine_with(e.r36_build(owner, []r36_pay{{to: u2, burn: 1000}}, r28_call(a2, "IssueAsset")))
	e.r36_expect("owner asset1", owner, a1, 1000)
	e.r36_expect("owner asset2", owner, a2, 1000)

	// one tx, three payloads (distinct ring partners, so no two payloads share a ring order)
	e.r36_mine_with(e.r36_build(owner, []r36_pay{{to: u2, burn: 1234}, {scid: a1, to: x1, burn: 123}, {scid: a2, to: x2, burn: 555}},
		r28_call(exch, "Deposit")))
	if d, a, b := e.r36_sc_balance(exch, zero), e.r36_sc_balance(exch, a1), e.r36_sc_balance(exch, a2); d != 1234 || a != 123 || b != 555 {
		t.Fatalf("exchange holds DERO %d asset1 %d asset2 %d, want 1234 123 555", d, a, b)
	}
	e.r36_expect("owner asset1 after deposit", owner, a1, 1000-123)
	e.r36_expect("owner asset2 after deposit", owner, a2, 1000-555)
	e.r36_expect("owner DERO", owner, zero, r36_grant-6*r36_fee-2000-1234)

	e.r36_mine_with(e.r36_build(u1, []r36_pay{{to: u2, burn: 2000}}, r28_call(a1, "IssueAsset")))
	e.r36_expect("user1 asset1 issued", u1, a1, 2000)

	e.r36_mine_with(e.r36_build(u1, []r36_pay{{to: u2}, {scid: a1, to: x1, burn: 122}},
		r28_call(exch, "Interchange", "incoming", a1, "outgoing", a2)))
	e.r36_expect("user1 asset1 after the interchange", u1, a1, 1878)
	e.r36_expect("user1 asset2 after the interchange", u1, a2, 61)
	if a, b := e.r36_sc_balance(exch, a1), e.r36_sc_balance(exch, a2); a != 123+122 || b != 555-61 {
		t.Fatalf("exchange holds asset1 %d asset2 %d, want %d %d", a, b, 123+122, 555-61)
	}
}

// the 10 scenarios, in the order of tests/normal then tests/specific
var r36_dvm_scenarios = []struct {
	name string
	run  func(*testing.T)
}{
	{"gasestimate_installsc", r36_gasestimate_installsc},
	{"gasestimate_runsc", r36_gasestimate_runsc},
	{"lottery", r36_lottery},
	{"multi_deposit", r36_multi_deposit},
	{"name", r36_name},
	{"panic_no_return_funds", r36_panic_no_return_funds},
	{"panic_return_funds", r36_panic_return_funds},
	{"rammap", r36_rammap},
	{"lottery_within_block_1panic_1success", r36_lottery_1panic_1success},
	{"lottery_within_block", r36_lottery_within_block},
}

// TestR36DVMScenarios runs every upstream scenario as a subtest and logs the KPI line dvm_integration_pass k/10.
// Run one with -run 'TestR36DVMScenarios/<name>'.
func TestR36DVMScenarios(t *testing.T) {
	pass := 0
	for _, sc := range r36_dvm_scenarios {
		if t.Run(sc.name, sc.run) {
			pass++
		}
	}
	t.Logf("dvm_integration_pass %d/%d", pass, len(r36_dvm_scenarios))
	if pass != len(r36_dvm_scenarios) {
		t.Fatalf("dvm_integration_pass %d/%d", pass, len(r36_dvm_scenarios))
	}
}
