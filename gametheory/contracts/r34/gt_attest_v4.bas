// gt_attest v4: notes in ./gt_attest_v4.md
Function Initialize() Uint64
5 IF EXISTS("owner") == 1 THEN GOTO 900
6 IF IS_ADDRESS_VALID(SIGNER()) == 0 THEN GOTO 900
7 IF DEROVALUE() != 0 THEN GOTO 900
10 STORE("owner", SIGNER())
20 STORE("bond", 100000)
30 STORE("reward", 100)
40 STORE("window", 200)
50 STORE("commitw", 100)
60 STORE("revealw", 100)
70 STORE("maxmb", 9)
80 STORE("maxspan", 1000)
90 STORE("slash", 10)
100 STORE("minstake", 100000)
110 STORE("maxstake", 1000000000)
117 STORE("maxrc", 7)
120 STORE("frozen", 0)
130 STORE("nc", 0)
140 STORE("minted", 0)
145 STORE("treasury", 0)
146 STORE("m1rule", "k = normal miniblocks of the key; the final (integrator) slot does not count")
147 STORE("burned", 0)
148 STORE("owed", 0)
149 STORE("ver", 4)
150 STORE("minfrom", 0)
151 STORE("maxage", 50000)
152 STORE("maxcb", 3000000)
160 RETURN 0
900 RETURN 1
End Function

Function SetParams(bond Uint64, reward Uint64, window Uint64, commitw Uint64, revealw Uint64, maxmb Uint64, slash Uint64, minstake Uint64) Uint64
10 IF LOAD("owner") != SIGNER() THEN GOTO 900
20 IF LOAD("frozen") != 0 THEN GOTO 900
25 IF DEROVALUE() != 0 THEN GOTO 900
27 IF ASSETVALUE(SCID()) != 0 THEN GOTO 900
30 IF bond == 0 || bond > 1000000000000 THEN GOTO 900
35 IF reward > 1000000 THEN GOTO 900
40 IF slash == 0 || slash > 100 THEN GOTO 900
50 IF window < 200 || commitw < 50 || revealw < 50 || maxmb == 0 THEN GOTO 900
55 IF window > 1000000 || commitw > 1000000 || revealw > 1000000 || maxmb > 9 THEN GOTO 900
57 IF minstake == 0 || minstake > LOAD("maxstake") THEN GOTO 900
60 STORE("bond", bond)
70 STORE("reward", reward)
80 STORE("window", window)
90 STORE("commitw", commitw)
100 STORE("revealw", revealw)
110 STORE("maxmb", maxmb)
120 STORE("slash", slash)
130 STORE("minstake", minstake)
140 RETURN 0
900 RETURN 1
End Function

Function SetMinFrom(h Uint64) Uint64
10 IF LOAD("owner") != SIGNER() THEN GOTO 900
20 IF LOAD("frozen") != 0 THEN GOTO 900
30 IF DEROVALUE() != 0 THEN GOTO 900
35 IF ASSETVALUE(SCID()) != 0 THEN GOTO 900
37 IF h > BLOCK_HEIGHT() THEN GOTO 900
40 STORE("minfrom", h)
50 RETURN 0
900 RETURN 1
End Function

Function Freeze() Uint64
10 IF LOAD("owner") != SIGNER() THEN GOTO 900
15 IF DEROVALUE() != 0 THEN GOTO 900
16 IF ASSETVALUE(SCID()) != 0 THEN GOTO 900
17 IF LOAD("frozen") != 0 THEN GOTO 900
18 IF LOAD("bond") > LOAD("maxcb") THEN GOTO 900
19 IF LOAD("minfrom") == 0 THEN GOTO 900
20 STORE("frozen", 1)
30 RETURN 0
900 RETURN 1
End Function

Function Claim(from Uint64, upto Uint64, k Uint64) Uint64
30 IF LOAD("frozen") == 0 THEN GOTO 900
35 IF ASSETVALUE(SCID()) != 0 THEN GOTO 900
40 IF IS_ADDRESS_VALID(SIGNER()) == 0 THEN GOTO 900
45 IF from < LOAD("minfrom") THEN GOTO 900
50 IF upto < from THEN GOTO 900
60 IF upto - from >= LOAD("maxspan") THEN GOTO 900
70 IF upto >= BLOCK_HEIGHT() THEN GOTO 900
75 IF BLOCK_HEIGHT() - upto > LOAD("maxage") THEN GOTO 900
80 IF k == 0 THEN GOTO 900
90 IF k > (upto - from + 1) * LOAD("maxmb") THEN GOTO 900
100 IF EXISTS("lc" + SIGNER()) == 0 THEN GOTO 130
110 IF from <= LOAD("lc" + SIGNER()) THEN GOTO 900
130 IF DEROVALUE() != k * LOAD("bond") || DEROVALUE() > LOAD("maxcb") THEN GOTO 900
140 IF mk(from, upto, k, DEROVALUE(), DEROVALUE(), 0) != 0 THEN GOTO 900
230 STORE("lc" + SIGNER(), upto)
250 RETURN 0
900 RETURN 1
End Function

Function mk(from Uint64, upto Uint64, k Uint64, b Uint64, cb Uint64, g Uint64) Uint64
10 DIM i as Uint64
20 DIM p as String
140 LET i = LOAD("nc")
150 LET p = "c" + ITOA(i)
160 STORE(p + "m", SIGNER())
170 STORE(p + "f", from)
180 STORE(p + "u", upto)
190 STORE(p + "k", k)
200 STORE(p + "b", b)
205 STORE(p + "cb", cb)
207 STORE(p + "g", g)
210 STORE(p + "h", BLOCK_HEIGHT())
220 STORE(p + "s", 0)
225 STORE(p + "nx", 0)
240 STORE("nc", i + 1)
250 RETURN 0
End Function

Function ReClaim(i Uint64) Uint64
10 DIM p as String
30 IF LOAD("frozen") == 0 THEN GOTO 900
35 IF ASSETVALUE(SCID()) != 0 THEN GOTO 900
40 IF i >= LOAD("nc") THEN GOTO 900
50 LET p = "c" + ITOA(i)
60 IF LOAD(p + "s") != 4 THEN GOTO 900
65 IF BLOCK_HEIGHT() > LOAD(p + "h") + LOAD("window") + LOAD("commitw") + 11 * LOAD("revealw") THEN GOTO 900
70 IF LOAD(p + "m") != SIGNER() THEN GOTO 900
80 IF EXISTS(p + "rc") == 1 THEN GOTO 900
85 IF LOAD(p + "g") >= LOAD("maxrc") THEN GOTO 200
90 IF DEROVALUE() != LOAD(p + "b") + LOAD(p + "cb") THEN GOTO 900
100 STORE(p + "rc", LOAD("nc"))
110 IF mk(LOAD(p + "f"), LOAD(p + "u"), LOAD(p + "k"), LOAD(p + "b") + LOAD(p + "cb"), LOAD(p + "cb"), LOAD(p + "g") + 1) != 0 THEN GOTO 900
120 RETURN 0
200 IF DEROVALUE() != LOAD(p + "cb") THEN GOTO 900
210 STORE(p + "rc", LOAD("nc"))
230 IF mk(LOAD(p + "f"), LOAD(p + "u"), LOAD(p + "k"), LOAD(p + "cb"), LOAD(p + "cb"), 0) != 0 THEN GOTO 900
240 RETURN 0
900 RETURN 1
End Function

Function Challenge(i Uint64) Uint64
10 DIM p as String
15 DIM n as Uint64
20 IF IS_ADDRESS_VALID(SIGNER()) == 0 THEN GOTO 900
25 IF ASSETVALUE(SCID()) != 0 THEN GOTO 900
30 IF i >= LOAD("nc") THEN GOTO 900
40 LET p = "c" + ITOA(i)
50 IF LOAD(p + "s") > 1 THEN GOTO 900
60 IF BLOCK_HEIGHT() > LOAD(p + "h") + LOAD("window") THEN GOTO 900
70 IF DEROVALUE() != LOAD(p + "cb") THEN GOTO 900
80 IF SIGNER() == LOAD(p + "m") THEN GOTO 900
82 IF EXISTS(p + "xi" + SIGNER()) == 1 THEN GOTO 900
84 IF EXISTS(p + "v" + SIGNER()) == 1 THEN GOTO 900
86 LET n = LOAD(p + "nx")
89 IF n > 0 THEN GOTO 150
90 STORE(p + "s", 1)
120 STORE(p + "yes", 0)
130 STORE(p + "no", 0)
140 STORE(p + "cw", 0)
145 STORE(p + "nj", 0)
147 STORE(p + "h0", BLOCK_HEIGHT())
150 IF BLOCK_HEIGHT() != LOAD(p + "h0") THEN GOTO 160
155 STORE(p + "n0", n + 1)
160 STORE(p + "x" + ITOA(n), SIGNER())
170 STORE(p + "xi" + SIGNER(), n)
180 STORE(p + "nx", n + 1)
190 RETURN 0
900 RETURN 1
End Function

Function cclaim(i Uint64, who String) Uint64
10 DIM p as String
20 DIM d as Uint64
30 IF i >= LOAD("nc") THEN GOTO 900
40 LET p = "c" + ITOA(i)
50 IF LOAD(p + "s") < 2 THEN GOTO 900
60 IF EXISTS(p + "xi" + who) == 0 THEN GOTO 900
70 IF EXISTS(p + "xp" + who) == 1 THEN GOTO 900
80 STORE(p + "xp" + who, 1)
85 LET d = LOAD(p + "xr")
90 IF LOAD(p + "xi" + who) >= LOAD(p + "n0") THEN GOTO 100
92 IF EXISTS(p + "xf") == 0 THEN GOTO 100
94 LET d = d + LOAD(p + "xf")
100 STORE("owed", LOAD("owed") - d)
110 IF d == 0 THEN GOTO 130
120 SEND_DERO_TO_ADDRESS(who, d)
130 RETURN 0
900 RETURN 1
End Function

Function ClaimChallenger(i Uint64) Uint64
10 IF DEROVALUE() != 0 THEN GOTO 900
15 IF ASSETVALUE(SCID()) != 0 THEN GOTO 900
20 IF cclaim(i, SIGNER()) != 0 THEN GOTO 900
30 RETURN 0
900 RETURN 1
End Function

Function ClaimChallengerFor(i Uint64, n Uint64) Uint64
10 DIM p as String
20 IF DEROVALUE() != 0 THEN GOTO 900
25 IF ASSETVALUE(SCID()) != 0 THEN GOTO 900
30 IF i >= LOAD("nc") THEN GOTO 900
40 LET p = "c" + ITOA(i)
50 IF n >= LOAD(p + "nx") THEN GOTO 900
60 IF BLOCK_HEIGHT() <= LOAD(p + "h") + LOAD("window") + LOAD("commitw") + 11 * LOAD("revealw") THEN GOTO 900
70 IF cclaim(i, LOAD(p + "x" + ITOA(n))) != 0 THEN GOTO 900
80 RETURN 0
900 RETURN 1
End Function

Function Stake() Uint64
10 DIM s as Uint64
20 IF IS_ADDRESS_VALID(SIGNER()) == 0 THEN GOTO 900
25 IF ASSETVALUE(SCID()) != 0 THEN GOTO 900
30 IF DEROVALUE() == 0 THEN GOTO 900
40 LET s = 0
50 IF EXISTS("st" + SIGNER()) == 0 THEN GOTO 70
60 LET s = LOAD("st" + SIGNER())
70 IF s + DEROVALUE() > LOAD("maxstake") THEN GOTO 900
80 STORE("st" + SIGNER(), s + DEROVALUE())
110 RETURN 0
900 RETURN 1
End Function

Function Unstake(amount Uint64) Uint64
5 IF DEROVALUE() != 0 THEN GOTO 900
7 IF ASSETVALUE(SCID()) != 0 THEN GOTO 900
10 IF EXISTS("st" + SIGNER()) == 0 THEN GOTO 900
30 IF amount == 0 || amount > LOAD("st" + SIGNER()) THEN GOTO 900
40 STORE("st" + SIGNER(), LOAD("st" + SIGNER()) - amount)
50 SEND_DERO_TO_ADDRESS(SIGNER(), amount)
60 RETURN 0
900 RETURN 1
End Function

Function CommitVote(i Uint64, h String) Uint64
10 DIM p as String
20 DIM w as Uint64
25 IF DEROVALUE() != 0 THEN GOTO 900
27 IF ASSETVALUE(SCID()) != 0 THEN GOTO 900
30 IF i >= LOAD("nc") THEN GOTO 900
40 LET p = "c" + ITOA(i)
50 IF LOAD(p + "s") != 1 THEN GOTO 900
60 IF BLOCK_HEIGHT() > LOAD(p + "h") + LOAD("window") + LOAD("commitw") THEN GOTO 900
70 IF EXISTS("st" + SIGNER()) == 0 THEN GOTO 900
80 LET w = LOAD("st" + SIGNER())
85 IF w <= LOAD("maxstake") THEN GOTO 90
87 LET w = LOAD("maxstake")
90 IF w == 0 || w < LOAD("minstake") THEN GOTO 900
100 IF SIGNER() == LOAD(p + "m") THEN GOTO 900
105 IF EXISTS(p + "xi" + SIGNER()) == 1 THEN GOTO 900
110 IF EXISTS(p + "v" + SIGNER()) == 1 THEN GOTO 900
120 IF STRLEN(h) != 64 THEN GOTO 900
130 STORE(p + "v" + SIGNER(), h)
140 STORE(p + "w" + SIGNER(), w)
145 STORE("st" + SIGNER(), LOAD("st" + SIGNER()) - w)
150 STORE(p + "cw", LOAD(p + "cw") + w)
155 STORE(p + "j" + ITOA(LOAD(p + "nj")), SIGNER())
160 STORE(p + "nj", LOAD(p + "nj") + 1)
170 RETURN 0
900 RETURN 1
End Function

Function RevealVote(i Uint64, vote Uint64, salt String) Uint64
10 DIM p as String
20 DIM t as Uint64
25 IF DEROVALUE() != 0 THEN GOTO 900
27 IF ASSETVALUE(SCID()) != 0 THEN GOTO 900
30 IF i >= LOAD("nc") THEN GOTO 900
40 LET p = "c" + ITOA(i)
50 IF LOAD(p + "s") != 1 THEN GOTO 900
60 LET t = LOAD(p + "h") + LOAD("window") + LOAD("commitw")
70 IF BLOCK_HEIGHT() <= t THEN GOTO 900
80 IF BLOCK_HEIGHT() > t + LOAD("revealw") THEN GOTO 900
90 IF EXISTS(p + "v" + SIGNER()) == 0 THEN GOTO 900
100 IF EXISTS(p + "r" + SIGNER()) == 1 THEN GOTO 900
110 IF vote > 1 THEN GOTO 900
120 IF HEX(SHA256(HEX(SCID()) + ":" + ITOA(i) + ":" + ITOA(vote) + ":" + salt + ":" + ADDRESS_STRING(SIGNER()))) != LOAD(p + "v" + SIGNER()) THEN GOTO 900
130 STORE(p + "r" + SIGNER(), vote)
140 IF vote == 1 THEN GOTO 170
150 STORE(p + "no", LOAD(p + "no") + LOAD(p + "w" + SIGNER()))
160 RETURN 0
170 STORE(p + "yes", LOAD(p + "yes") + LOAD(p + "w" + SIGNER()))
180 RETURN 0
900 RETURN 1
End Function

Function Finalize(i Uint64) Uint64
10 DIM p as String
20 DIM b, cb, n, yes, no, half, each, lb, tx, fb, f as Uint64
25 IF DEROVALUE() != 0 THEN GOTO 900
27 IF ASSETVALUE(SCID()) != 0 THEN GOTO 900
30 IF i >= LOAD("nc") THEN GOTO 900
40 LET p = "c" + ITOA(i)
50 LET b = LOAD(p + "b")
55 LET cb = LOAD(p + "cb")
60 IF LOAD(p + "s") == 1 THEN GOTO 200
70 IF LOAD(p + "s") != 0 THEN GOTO 900
80 IF BLOCK_HEIGHT() <= LOAD(p + "h") + LOAD("window") THEN GOTO 900
90 GOTO 500
200 IF BLOCK_HEIGHT() <= LOAD(p + "h") + LOAD("window") + LOAD("commitw") + LOAD("revealw") THEN GOTO 900
205 LET n = LOAD(p + "nx")
210 LET yes = LOAD(p + "yes")
215 LET no = LOAD(p + "no")
220 STORE(p + "paid", 0)
225 STORE(p + "cuts", 0)
230 STORE(p + "nz", 0)
235 IF yes > no THEN GOTO 300
240 IF no > yes THEN GOTO 400
245 STORE(p + "win", 2)
250 STORE(p + "cwin", 0)
257 LET tx = cb / 100 * LOAD("slash") + (cb % 100 * LOAD("slash") + 99) / 100
264 SEND_DERO_TO_ADDRESS(LOAD(p + "m"), b - tx)
275 STORE(p + "xr", cb - tx)
280 STORE("owed", LOAD("owed") + n * (cb - tx))
287 STORE(p + "tf", tx)
288 STORE(p + "tx", tx)
289 STORE("burned", LOAD("burned") + tx + n * tx)
290 STORE(p + "s", 4)
295 RETURN 0
300 LET lb = n * cb
305 LET half = lb / 2
310 STORE(p + "win", 1)
312 STORE(p + "xr", 0)
315 STORE(p + "cwin", yes)
320 STORE("burned", LOAD("burned") + lb - half)
322 STORE(p + "pot", (LOAD(p + "cw") - yes) * LOAD("slash") / 100)
325 SEND_DERO_TO_ADDRESS(LOAD(p + "m"), half)
330 GOTO 500
400 LET half = b / 2
402 LET f = LOAD(p + "n0")
403 LET fb = half / 2 / f
405 LET each = (half - half / 2) / n
410 STORE(p + "win", 0)
415 STORE(p + "cwin", no)
420 STORE("burned", LOAD("burned") + b - fb * f - each * n)
422 STORE(p + "pot", (LOAD(p + "cw") - no) * LOAD("slash") / 100)
430 STORE(p + "xr", cb + each)
432 STORE(p + "xf", fb)
435 STORE("owed", LOAD("owed") + n * (cb + each) + f * fb)
455 STORE(p + "s", 3)
460 RETURN 0
500 SEND_DERO_TO_ADDRESS(LOAD(p + "m"), b)
510 SEND_ASSET_TO_ADDRESS(LOAD(p + "m"), LOAD(p + "k") * LOAD("reward"), SCID())
520 STORE("minted", LOAD("minted") + LOAD(p + "k") * LOAD("reward"))
530 STORE(p + "s", 2)
540 RETURN 0
900 RETURN 1
End Function

Function jclaim(i Uint64, who String) Uint64
10 DIM p as String
20 DIM w, pay, cut, x, cwin, st, e, m as Uint64
30 IF i >= LOAD("nc") THEN GOTO 900
40 LET p = "c" + ITOA(i)
50 IF LOAD(p + "s") < 2 THEN GOTO 900
60 IF EXISTS(p + "cwin") == 0 THEN GOTO 900
70 IF EXISTS(p + "v" + who) == 0 THEN GOTO 900
80 IF EXISTS(p + "z" + who) == 1 THEN GOTO 900
90 LET w = LOAD(p + "w" + who)
100 STORE(p + "z" + who, 1)
110 LET st = LOAD("st" + who)
120 IF EXISTS(p + "r" + who) == 0 THEN GOTO 300
125 IF LOAD(p + "win") == 2 THEN GOTO 250
130 IF LOAD(p + "r" + who) != LOAD(p + "win") THEN GOTO 300
140 LET x = LOAD(p + "pot")
145 LET cwin = LOAD(p + "cwin")
150 LET m = 1073741824
155 LET e = e % cwin * 2 + w / m % 2 * (x % cwin)
160 LET pay = pay * 2 + e / cwin
170 LET m = m / 2
175 IF m > 0 THEN GOTO 155
177 LET pay = x / cwin * w + pay
180 STORE(p + "paid", LOAD(p + "paid") + pay)
190 SEND_DERO_TO_ADDRESS(who, pay)
250 STORE("st" + who, st + w)
260 GOTO 400
300 LET cut = (w * LOAD("slash") + 99) / 100
310 STORE("st" + who, st + w - cut)
320 STORE(p + "cuts", LOAD(p + "cuts") + cut)
400 STORE(p + "nz", LOAD(p + "nz") + 1)
410 IF LOAD(p + "nz") != LOAD(p + "nj") THEN GOTO 430
420 STORE("treasury", LOAD("treasury") + LOAD(p + "cuts") - LOAD(p + "paid"))
430 RETURN 0
900 RETURN 1
End Function

Function ClaimJuror(i Uint64) Uint64
10 IF DEROVALUE() != 0 THEN GOTO 900
15 IF ASSETVALUE(SCID()) != 0 THEN GOTO 900
20 IF jclaim(i, SIGNER()) != 0 THEN GOTO 900
30 RETURN 0
900 RETURN 1
End Function

Function ClaimJurorFor(i Uint64, k Uint64) Uint64
10 DIM p as String
20 IF DEROVALUE() != 0 THEN GOTO 900
25 IF ASSETVALUE(SCID()) != 0 THEN GOTO 900
30 IF i >= LOAD("nc") THEN GOTO 900
40 LET p = "c" + ITOA(i)
50 IF k >= LOAD(p + "nj") THEN GOTO 900
60 IF BLOCK_HEIGHT() <= LOAD(p + "h") + LOAD("window") + LOAD("commitw") + 11 * LOAD("revealw") THEN GOTO 900
70 IF jclaim(i, LOAD(p + "j" + ITOA(k))) != 0 THEN GOTO 900
80 RETURN 0
900 RETURN 1
End Function

Function WithdrawTreasury(amount Uint64) Uint64
10 IF LOAD("owner") != SIGNER() THEN GOTO 900
15 IF DEROVALUE() != 0 THEN GOTO 900
17 IF ASSETVALUE(SCID()) != 0 THEN GOTO 900
20 IF amount == 0 || amount > LOAD("treasury") THEN GOTO 900
30 STORE("treasury", LOAD("treasury") - amount)
40 SEND_DERO_TO_ADDRESS(SIGNER(), amount)
50 RETURN 0
900 RETURN 1
End Function

Function SweepAsset(scidhex String, amount Uint64) Uint64
10 DIM a as String
20 IF LOAD("owner") != SIGNER() THEN GOTO 900
30 IF DEROVALUE() != 0 THEN GOTO 900
35 IF ASSETVALUE(SCID()) != 0 THEN GOTO 900
40 IF STRLEN(scidhex) != 64 THEN GOTO 900
50 LET a = HEXDECODE(scidhex)
60 IF a == SCID() THEN GOTO 900
70 IF a == HEXDECODE("0000000000000000000000000000000000000000000000000000000000000000") THEN GOTO 900
80 IF amount == 0 THEN GOTO 900
90 SEND_ASSET_TO_ADDRESS(SIGNER(), amount, a)
100 RETURN 0
900 RETURN 1
End Function
