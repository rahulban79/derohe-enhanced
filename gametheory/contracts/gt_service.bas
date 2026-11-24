/* gt_service.bas -- R32 mechanism M2 "useful service + bounded fee rebate + miner boost", DVM-BASIC. R33: audit fixes.
   R34 v3: audit fixes SV-01..SV-06 (frozen R33 source: gametheory/contracts/r33/gt_service.bas).
   A notary service. R34 SV-01 / GT-B6: notarization is commit-reveal and bound to the signer, so a copier who
   sees a document digest in the mempool cannot become its recorded author:
     Commit(h), fee attached: h = HEX(SHA256(doc + ":" + ADDRESS_STRING(SIGNER()) + ":" + salt)); stored per
       (h, SIGNER) with its height; the fee and the rebate weight are charged and credited here.
     Notarize(doc, salt), no deposit, in (commit height, commit height + rw] (rw = 200 blocks): recomputes h for
       SIGNER; records "d" + doc = the COMMIT height and "by" + doc = SIGNER when no record exists or when this
       commit is strictly earlier than the recorded one. A copier can only commit after it saw the doc (in the
       victim's Notarize), so its commit is later and loses. A record is final at its commit height + rw.
   rho percent of every fee goes to the epoch's rebate pool, the rest to the treasury. After the
   epoch ends each fee payer claims pool * weight / total weight. Weight = fee, or fee * (100 + boost)
   / 100 while the payer keeps >= minmat (>= 1, R34 SV-03) MAT (the M1 token, set by SetMAT) staked here.
   No-wash condition (enforced by SetParams): rho * (100 + boost) <= 10000, so a payer's rebate can never
   exceed the fee it paid unless other payers' fees or a sponsor subsidy fund it. A sponsor may add DERO to
   the current epoch's pool (Sponsor, after Freeze); that subsidy is competed for by fee payers (see the child rft).
   No payout is funded by a later participant's deposit: epoch e's pool is closed when e ends.
   R33 A10 + R34 SV-06: a pool whose epoch ended with no fee payer (W = 0) is reclaimable by each known
   (non-anonymous) sponsor for its own part (RefundSponsor); only the rest (anonymous sponsorship, earlier rolls)
   rolls forward into the next epoch with a Commit or Sponsor call ("R" + e records where it went).
   R34 SV-02: StakeMAT needs Freeze (mat cannot change under a stake). R34 SV-04: MAT is refused by every
   entrypoint except StakeMAT; another asset sent by mistake can be returned by the owner (SweepAsset).
   R34 SV-05: claims stay open max(10 epochs, 4800 blocks) after the epoch ends; then Sweep.
   R33 A13: the floor remainder of an epoch's rebates goes to the treasury with the epoch's last claim; an
   entrypoint that expects no DERO refuses a deposit. R33 A01/A12: Initialize runs once, never anonymously.
   R33 A15: fee <= 10^12, boost <= 1000, epoch <= 10^7; pool * weight is computed exactly when it fits in
   64 bits and with a 10^-5 scaled share otherwise (never wraps; R34 SV-07: pay <= the exact share).
   R34 SV-08 (client rule): a reverted call from an anonymous signer burns its deposit, so never Sponsor
   anonymously before Freeze.
*/
Function Initialize() Uint64
5 IF EXISTS("owner") == 1 THEN GOTO 900
6 IF IS_ADDRESS_VALID(SIGNER()) == 0 THEN GOTO 900
7 IF DEROVALUE() != 0 THEN GOTO 900
10 STORE("owner", SIGNER())
20 STORE("fee", 1000)
30 STORE("rho", 50)
40 STORE("boost", 100)
50 STORE("epoch", 100)
60 STORE("minmat", 100)
70 STORE("mat", "")
80 STORE("frozen", 0)
90 STORE("treasury", 0)
100 STORE("ndocs", 0)
105 STORE("rw", 200)
110 RETURN 0
900 RETURN 1
End Function

Function SetParams(fee Uint64, rho Uint64, boost Uint64, epoch Uint64, minmat Uint64) Uint64
10 IF LOAD("owner") != SIGNER() THEN GOTO 900
15 IF DEROVALUE() != 0 THEN GOTO 900
17 IF nomat() != 0 THEN GOTO 900
20 IF LOAD("frozen") != 0 THEN GOTO 900
30 IF fee == 0 || epoch == 0 || minmat == 0 THEN GOTO 900
35 IF fee > 1000000000000 || epoch > 10000000 || boost > 1000 THEN GOTO 900
40 IF rho > 100 THEN GOTO 900
50 IF rho * (100 + boost) > 10000 THEN GOTO 900
60 STORE("fee", fee)
70 STORE("rho", rho)
80 STORE("boost", boost)
90 STORE("epoch", epoch)
100 STORE("minmat", minmat)
110 RETURN 0
900 RETURN 1
End Function

Function SetMAT(scidhex String) Uint64
10 IF LOAD("owner") != SIGNER() THEN GOTO 900
20 IF LOAD("frozen") != 0 THEN GOTO 900
25 IF DEROVALUE() != 0 THEN GOTO 900
27 IF nomat() != 0 THEN GOTO 900
30 IF STRLEN(scidhex) != 64 THEN GOTO 900
40 STORE("mat", HEXDECODE(scidhex))
50 RETURN 0
900 RETURN 1
End Function

Function Freeze() Uint64
10 IF LOAD("owner") != SIGNER() THEN GOTO 900
15 IF DEROVALUE() != 0 THEN GOTO 900
16 IF nomat() != 0 THEN GOTO 900
17 IF LOAD("frozen") != 0 THEN GOTO 900
20 STORE("frozen", 1)
30 RETURN 0
900 RETURN 1
End Function

// r34 v3: 1 when MAT is set and this call carries any (MAT is accepted by StakeMAT only, SV-04)
Function nomat() Uint64
10 IF STRLEN(LOAD("mat")) != 32 THEN GOTO 30
20 IF ASSETVALUE(LOAD("mat")) != 0 THEN GOTO 40
30 RETURN 0
40 RETURN 1
End Function

// r34 v3 (SV-05): end of epoch e's claim window: max(10 epochs, 4800 blocks) after the epoch ends
Function cend(e Uint64) Uint64
10 DIM d as Uint64
20 LET d = 10 * LOAD("epoch")
30 IF d >= 4800 THEN GOTO 50
40 LET d = 4800
50 RETURN (e + 1) * LOAD("epoch") + d
End Function

Function boosted(a String) Uint64
10 IF EXISTS("ms" + a) == 0 THEN GOTO 40
15 IF LOAD("ms" + a) == 0 THEN GOTO 40
20 IF LOAD("ms" + a) < LOAD("minmat") THEN GOTO 40
30 RETURN 1
40 RETURN 0
End Function

Function epopen(e Uint64) Uint64
10 IF EXISTS("W" + ITOA(e)) == 1 THEN GOTO 80
20 STORE("W" + ITOA(e), 0)
30 STORE("P" + ITOA(e), 0)
40 STORE("C" + ITOA(e), 0)
50 STORE("Z" + ITOA(e), 0)
60 STORE("Q" + ITOA(e), 0)
70 STORE("S" + ITOA(e), 0)
80 RETURN 0
End Function

Function roll(e Uint64) Uint64
10 DIM l as Uint64
20 IF epopen(e) != 0 THEN GOTO 90
30 IF EXISTS("le") == 0 THEN GOTO 80
40 LET l = LOAD("le")
50 IF l >= e THEN GOTO 90
60 IF LOAD("W" + ITOA(l)) != 0 THEN GOTO 80
65 IF LOAD("P" + ITOA(l)) == LOAD("S" + ITOA(l)) THEN GOTO 80
70 STORE("P" + ITOA(e), LOAD("P" + ITOA(e)) + LOAD("P" + ITOA(l)) - LOAD("S" + ITOA(l)))
72 STORE("R" + ITOA(l), e)
75 STORE("P" + ITOA(l), LOAD("S" + ITOA(l)))
80 STORE("le", e)
90 RETURN 0
End Function

// R34 SV-01: commit to a document (fee and rebate weight here); see the header for h
Function Commit(h String) Uint64
10 DIM e, f, w, r as Uint64
20 DIM k as String
30 IF LOAD("frozen") == 0 THEN GOTO 900
40 IF IS_ADDRESS_VALID(SIGNER()) == 0 THEN GOTO 900
45 IF nomat() != 0 THEN GOTO 900
50 LET f = LOAD("fee")
60 IF DEROVALUE() != f THEN GOTO 900
70 IF STRLEN(h) != 64 THEN GOTO 900
80 IF EXISTS("k" + h + SIGNER()) == 1 THEN GOTO 900
90 STORE("k" + h + SIGNER(), BLOCK_HEIGHT())
110 LET e = BLOCK_HEIGHT() / LOAD("epoch")
115 IF roll(e) != 0 THEN GOTO 900
120 LET r = f * LOAD("rho") / 100
130 LET w = f
140 IF boosted(SIGNER()) == 0 THEN GOTO 160
150 LET w = f * (100 + LOAD("boost")) / 100
160 LET k = ITOA(e) + ":" + SIGNER()
170 IF EXISTS("w" + k) == 1 THEN GOTO 190
180 STORE("w" + k, 0)
185 STORE("C" + ITOA(e), LOAD("C" + ITOA(e)) + 1)
190 STORE("w" + k, LOAD("w" + k) + w)
230 STORE("W" + ITOA(e), LOAD("W" + ITOA(e)) + w)
240 STORE("P" + ITOA(e), LOAD("P" + ITOA(e)) + r)
250 STORE("treasury", LOAD("treasury") + f - r)
260 IF EXISTS("ml" + SIGNER()) == 0 THEN GOTO 290
270 IF LOAD("ml" + SIGNER()) > e THEN GOTO 290
280 STORE("ml" + SIGNER(), e)
290 RETURN 0
900 RETURN 1
End Function

// R34 SV-01: reveal a committed document; the earliest commit is its recorded author
Function Notarize(doc String, salt String) Uint64
10 DIM c as Uint64
20 DIM h as String
30 IF LOAD("frozen") == 0 THEN GOTO 900
35 IF DEROVALUE() != 0 THEN GOTO 900
37 IF nomat() != 0 THEN GOTO 900
40 IF IS_ADDRESS_VALID(SIGNER()) == 0 THEN GOTO 900
50 IF STRLEN(doc) == 0 || STRLEN(doc) > 64 || STRLEN(salt) > 64 THEN GOTO 900
60 LET h = HEX(SHA256(doc + ":" + ADDRESS_STRING(SIGNER()) + ":" + salt))
70 IF EXISTS("k" + h + SIGNER()) == 0 THEN GOTO 900
80 LET c = LOAD("k" + h + SIGNER())
90 IF c >= BLOCK_HEIGHT() THEN GOTO 900
100 IF BLOCK_HEIGHT() > c + LOAD("rw") THEN GOTO 900
110 IF EXISTS("d" + doc) == 0 THEN GOTO 140
120 IF LOAD("d" + doc) <= c THEN GOTO 900
130 GOTO 150
140 STORE("ndocs", LOAD("ndocs") + 1)
150 STORE("d" + doc, c)
160 STORE("by" + doc, SIGNER())
170 RETURN 0
900 RETURN 1
End Function

Function Sponsor() Uint64
10 DIM e as Uint64
12 DIM k as String
15 IF LOAD("frozen") == 0 THEN GOTO 900
17 IF nomat() != 0 THEN GOTO 900
20 IF DEROVALUE() == 0 THEN GOTO 900
30 LET e = BLOCK_HEIGHT() / LOAD("epoch")
40 IF roll(e) != 0 THEN GOTO 900
70 STORE("P" + ITOA(e), LOAD("P" + ITOA(e)) + DEROVALUE())
72 IF IS_ADDRESS_VALID(SIGNER()) == 0 THEN GOTO 80
74 LET k = "s" + ITOA(e) + ":" + SIGNER()
75 IF EXISTS(k) == 1 THEN GOTO 77
76 STORE(k, 0)
77 STORE(k, LOAD(k) + DEROVALUE())
78 STORE("S" + ITOA(e), LOAD("S" + ITOA(e)) + DEROVALUE())
80 RETURN 0
900 RETURN 1
End Function

// R34 SV-06: a known sponsor of an epoch that ended with no fee payer takes its own part back
Function RefundSponsor(e Uint64) Uint64
10 DIM k as String
20 DIM a as Uint64
30 IF DEROVALUE() != 0 THEN GOTO 900
35 IF nomat() != 0 THEN GOTO 900
40 IF (e + 1) * LOAD("epoch") > BLOCK_HEIGHT() THEN GOTO 900
50 IF EXISTS("W" + ITOA(e)) == 0 THEN GOTO 900
60 IF LOAD("W" + ITOA(e)) != 0 THEN GOTO 900
70 LET k = "s" + ITOA(e) + ":" + SIGNER()
80 IF EXISTS(k) == 0 THEN GOTO 900
90 LET a = LOAD(k)
100 IF a == 0 THEN GOTO 900
110 STORE(k, 0)
120 STORE("S" + ITOA(e), LOAD("S" + ITOA(e)) - a)
130 STORE("P" + ITOA(e), LOAD("P" + ITOA(e)) - a)
140 SEND_DERO_TO_ADDRESS(SIGNER(), a)
150 RETURN 0
900 RETURN 1
End Function

Function StakeMAT() Uint64
10 DIM v, s as Uint64
15 IF DEROVALUE() != 0 THEN GOTO 900
17 IF LOAD("frozen") == 0 THEN GOTO 900
20 IF STRLEN(LOAD("mat")) != 32 THEN GOTO 900
30 IF IS_ADDRESS_VALID(SIGNER()) == 0 THEN GOTO 900
40 LET v = ASSETVALUE(LOAD("mat"))
50 IF v == 0 THEN GOTO 900
60 LET s = 0
70 IF EXISTS("ms" + SIGNER()) == 0 THEN GOTO 90
80 LET s = LOAD("ms" + SIGNER())
90 STORE("ms" + SIGNER(), s + v)
100 STORE("ml" + SIGNER(), BLOCK_HEIGHT() / LOAD("epoch"))
110 RETURN 0
900 RETURN 1
End Function

Function UnstakeMAT(amount Uint64) Uint64
5 IF DEROVALUE() != 0 THEN GOTO 900
7 IF nomat() != 0 THEN GOTO 900
10 IF EXISTS("ms" + SIGNER()) == 0 THEN GOTO 900
20 IF BLOCK_HEIGHT() / LOAD("epoch") <= LOAD("ml" + SIGNER()) THEN GOTO 900
30 IF amount == 0 || amount > LOAD("ms" + SIGNER()) THEN GOTO 900
40 STORE("ms" + SIGNER(), LOAD("ms" + SIGNER()) - amount)
50 SEND_ASSET_TO_ADDRESS(SIGNER(), amount, LOAD("mat"))
60 RETURN 0
900 RETURN 1
End Function

Function ClaimRebate(e Uint64) Uint64
10 DIM k as String
20 DIM pay, pp, wt, ww, sh as Uint64
25 IF DEROVALUE() != 0 THEN GOTO 900
27 IF nomat() != 0 THEN GOTO 900
30 IF (e + 1) * LOAD("epoch") > BLOCK_HEIGHT() THEN GOTO 900
35 IF BLOCK_HEIGHT() >= cend(e) THEN GOTO 900
40 LET k = ITOA(e) + ":" + SIGNER()
50 IF EXISTS("w" + k) == 0 THEN GOTO 900
60 IF EXISTS("z" + k) == 1 THEN GOTO 900
70 LET ww = LOAD("W" + ITOA(e))
75 IF ww == 0 THEN GOTO 900
80 LET pp = LOAD("P" + ITOA(e))
82 LET wt = LOAD("w" + k)
84 IF pp > 18446744073709551615 / wt THEN GOTO 90
86 LET pay = pp * wt / ww
88 GOTO 94
90 LET sh = wt * 100000 / ww
91 IF wt <= 184467440737095 THEN GOTO 93
92 LET sh = wt / (ww / 100000 + 1)
93 LET pay = pp / 100000 * sh + pp % 100000 * sh / 100000
94 STORE("z" + k, 1)
95 STORE("Q" + ITOA(e), LOAD("Q" + ITOA(e)) + pay)
96 STORE("Z" + ITOA(e), LOAD("Z" + ITOA(e)) + 1)
98 IF LOAD("Z" + ITOA(e)) != LOAD("C" + ITOA(e)) THEN GOTO 100
99 STORE("treasury", LOAD("treasury") + pp - LOAD("Q" + ITOA(e)))
100 SEND_DERO_TO_ADDRESS(SIGNER(), pay)
110 RETURN 0
900 RETURN 1
End Function

Function WithdrawTreasury(amount Uint64) Uint64
10 IF LOAD("owner") != SIGNER() THEN GOTO 900
15 IF DEROVALUE() != 0 THEN GOTO 900
17 IF nomat() != 0 THEN GOTO 900
20 IF amount == 0 || amount > LOAD("treasury") THEN GOTO 900
30 STORE("treasury", LOAD("treasury") - amount)
40 SEND_DERO_TO_ADDRESS(SIGNER(), amount)
50 RETURN 0
900 RETURN 1
End Function

// r33 verify (liveness), r34 SV-05: claims close at cend(e); then anyone may move what is left of e (P - Q,
// the shares of payers who never claimed and the rounding remainder) to the treasury, once
Function Sweep(e Uint64) Uint64
10 IF DEROVALUE() != 0 THEN GOTO 900
15 IF nomat() != 0 THEN GOTO 900
20 IF BLOCK_HEIGHT() < cend(e) THEN GOTO 900
30 IF EXISTS("C" + ITOA(e)) == 0 THEN GOTO 900
40 IF EXISTS("sw" + ITOA(e)) == 1 THEN GOTO 900
50 IF EXISTS("Z" + ITOA(e)) == 0 THEN GOTO 70
60 IF LOAD("Z" + ITOA(e)) == LOAD("C" + ITOA(e)) THEN GOTO 900
70 STORE("sw" + ITOA(e), 1)
80 IF EXISTS("Q" + ITOA(e)) == 1 THEN GOTO 100
90 STORE("Q" + ITOA(e), 0)
100 STORE("treasury", LOAD("treasury") + LOAD("P" + ITOA(e)) - LOAD("Q" + ITOA(e)))
110 STORE("Q" + ITOA(e), LOAD("P" + ITOA(e)))
120 RETURN 0
900 RETURN 1
End Function

// R34 SV-04: the owner may return a foreign asset sent by mistake; never DERO, never the staked MAT. An over-send
// fails the run (SanityCheckExternalTransfers underflow), so only what the SC holds can leave.
Function SweepAsset(scidhex String, amount Uint64) Uint64
10 DIM a as String
20 IF LOAD("owner") != SIGNER() THEN GOTO 900
30 IF DEROVALUE() != 0 THEN GOTO 900
40 IF STRLEN(scidhex) != 64 THEN GOTO 900
50 LET a = HEXDECODE(scidhex)
60 IF a == LOAD("mat") THEN GOTO 900
70 IF a == HEXDECODE("0000000000000000000000000000000000000000000000000000000000000000") THEN GOTO 900
80 IF amount == 0 THEN GOTO 900
90 SEND_ASSET_TO_ADDRESS(SIGNER(), amount, a)
100 RETURN 0
900 RETURN 1
End Function
