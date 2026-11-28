// gt_audit v3.5 CANDIDATE (R35 GT-B152, NOT installed): v3.4 + the RA1-01 start anchor in wproc; notes in gametheory/contracts/r35/gt_audit_v35.md
Function Initialize() Uint64
5 IF EXISTS("owner") == 1 THEN GOTO 900
6 IF IS_ADDRESS_VALID(SIGNER()) == 0 THEN GOTO 900
7 IF DEROVALUE() != 0 THEN GOTO 900
10 STORE("owner", SIGNER())
20 STORE("bond", 10000)
25 STORE("efee", 1000)
30 STORE("commitw", 20)
40 STORE("revealw", 20)
50 STORE("maxn", 16)
60 STORE("frozen", 0)
70 STORE("na", 0)
80 STORE("burned", 0)
82 STORE("pw", 0)
83 STORE("pwin", 400)
84 STORE("mcount", 10)
85 STORE("maxtx", 280)
86 STORE("np", 0)
87 STORE("ow" + SIGNER(), 1)
88 STORE("ver", 35)
89 STORE("o0", SIGNER())
90 STORE("no", 1)
95 RETURN 0
900 RETURN 1
End Function

Function SetParams(bond Uint64, commitw Uint64, revealw Uint64, maxn Uint64) Uint64
10 IF LOAD("owner") != SIGNER() THEN GOTO 900
20 IF LOAD("frozen") != 0 THEN GOTO 900
25 IF DEROVALUE() != 0 THEN GOTO 900
30 IF bond == 0 || commitw < 10 || revealw < 10 THEN GOTO 900
35 IF bond > 1000000000000 || commitw > 100000 || revealw > 100000 THEN GOTO 900
36 IF commitw + revealw + revealw > 100000 THEN GOTO 900
40 IF maxn == 0 || maxn > 32 THEN GOTO 900
50 STORE("bond", bond)
60 STORE("commitw", commitw)
70 STORE("revealw", revealw)
80 STORE("maxn", maxn)
90 RETURN 0
900 RETURN 1
End Function

Function SetFees(efee Uint64) Uint64
10 IF LOAD("owner") != SIGNER() THEN GOTO 900
20 IF LOAD("frozen") != 0 THEN GOTO 900
25 IF DEROVALUE() != 0 THEN GOTO 900
30 IF efee == 0 || efee > 1000000000000 THEN GOTO 900
40 STORE("efee", efee)
50 RETURN 0
900 RETURN 1
End Function

Function Freeze() Uint64
10 IF LOAD("owner") != SIGNER() THEN GOTO 900
15 IF DEROVALUE() != 0 THEN GOTO 900
17 IF LOAD("frozen") != 0 THEN GOTO 900
20 STORE("frozen", 1)
30 RETURN 0
900 RETURN 1
End Function

Function Post(task Uint64, from Uint64, upto Uint64, commit String) Uint64
10 DIM a, e as Uint64
20 DIM p as String
30 IF LOAD("owner") != SIGNER() THEN GOTO 900
40 IF LOAD("frozen") == 0 THEN GOTO 900
50 IF DEROVALUE() == 0 THEN GOTO 900
60 IF upto < from THEN GOTO 900
70 IF upto >= BLOCK_HEIGHT() THEN GOTO 900
80 IF STRLEN(commit) != 64 THEN GOTO 900
85 IF HEX(HEXDECODE(commit)) != commit THEN GOTO 900
90 LET a = LOAD("na")
100 LET p = "a" + ITOA(a) + "_"
110 STORE(p + "task", task)
120 STORE(p + "from", from)
130 STORE(p + "upto", upto)
140 STORE(p + "fund", DEROVALUE())
160 STORE(p + "bounty", DEROVALUE())
165 LET e = DEROVALUE() / LOAD("maxn")
177 STORE(p + "efee", e + LOAD("efee"))
178 STORE(p + "gs", e)
179 STORE(p + "pw", LOAD("pw"))
180 STORE(p + "sc", commit)
190 STORE(p + "start", BLOCK_HEIGHT())
200 STORE(p + "n", 0)
205 STORE(p + "nr", 0)
210 STORE(p + "st", 0)
214 STORE(p + "sb", 0)
216 STORE(p + "sbx", 0)
218 STORE(p + "own", SIGNER())
220 STORE("na", a + 1)
230 RETURN 0
900 RETURN 1
End Function

Function Enter(a Uint64, commit String) Uint64
10 DIM n, c as Uint64
20 DIM p, q, f as String
30 IF a >= LOAD("na") THEN GOTO 900
40 IF IS_ADDRESS_VALID(SIGNER()) == 0 THEN GOTO 900
50 IF EXISTS("ow" + SIGNER()) == 1 THEN GOTO 900
60 LET p = "a" + ITOA(a) + "_"
70 IF BLOCK_HEIGHT() > LOAD(p + "start") + LOAD("commitw") THEN GOTO 900
80 IF DEROVALUE() != LOAD("bond") + LOAD(p + "efee") THEN GOTO 900
90 LET n = LOAD(p + "n")
100 IF n >= LOAD("maxn") THEN GOTO 900
110 IF EXISTS(p + "in" + SIGNER()) == 1 THEN GOTO 900
120 IF STRLEN(commit) != 64 THEN GOTO 900
125 IF HEX(HEXDECODE(commit)) != commit THEN GOTO 900
126 IF LOAD(p + "pw") == 0 THEN GOTO 140
127 LET f = HEX(SUBSTR(SHA3256(SIGNER()), 0, 8))
128 LET c = wcred(LOAD(p + "start"), f)
129 IF c < LOAD(p + "pw") THEN GOTO 900
131 IF EXISTS("t" + f) == 0 THEN GOTO 135
133 IF LOAD("t" + f) != SIGNER() THEN GOTO 900
135 STORE("t" + f, SIGNER())
140 LET q = p + ITOA(n) + "_"
145 STORE(q + "who", SIGNER())
150 STORE(q + "c", commit)
160 STORE(q + "v", 0)
170 STORE(q + "cr", 0)
180 STORE(q + "x", 0)
185 STORE(q + "wc", c)
190 STORE(p + "in" + SIGNER(), n)
200 STORE(p + "n", n + 1)
205 STORE("burned", LOAD("burned") + LOAD(p + "efee"))
210 RETURN 0
900 RETURN 1
End Function

Function RevealSponsor(a Uint64, answer String, salt String) Uint64
10 DIM t as Uint64
20 DIM p as String
25 IF DEROVALUE() != 0 THEN GOTO 900
30 IF LOAD("owner") != SIGNER() THEN GOTO 900
40 IF a >= LOAD("na") THEN GOTO 900
50 LET p = "a" + ITOA(a) + "_"
60 IF EXISTS(p + "sa") == 1 THEN GOTO 900
70 LET t = LOAD(p + "start") + LOAD("commitw")
80 IF BLOCK_HEIGHT() <= t THEN GOTO 900
90 IF BLOCK_HEIGHT() > t + LOAD("revealw") THEN GOTO 900
95 IF STRLEN(answer) != 64 THEN GOTO 900
97 IF HEX(HEXDECODE(answer)) != answer THEN GOTO 900
100 IF HEX(SHA256(answer + ":" + ITOA(a) + ":" + salt)) != LOAD(p + "sc") THEN GOTO 900
110 STORE(p + "sa", answer)
120 RETURN 0
900 RETURN 1
End Function

Function Reveal(a Uint64, j Uint64, answer String, salt String) Uint64
10 DIM t as Uint64
20 DIM p, q as String
25 IF DEROVALUE() != 0 THEN GOTO 900
30 IF a >= LOAD("na") THEN GOTO 900
40 LET p = "a" + ITOA(a) + "_"
50 IF j >= LOAD(p + "n") THEN GOTO 900
60 LET q = p + ITOA(j) + "_"
70 IF LOAD(q + "who") != SIGNER() THEN GOTO 900
80 IF LOAD(q + "v") != 0 THEN GOTO 900
90 LET t = LOAD(p + "start") + LOAD("commitw") + LOAD("revealw")
100 IF BLOCK_HEIGHT() <= t THEN GOTO 900
110 IF BLOCK_HEIGHT() > t + LOAD("revealw") THEN GOTO 900
115 IF STRLEN(answer) != 64 THEN GOTO 900
117 IF HEX(HEXDECODE(answer)) != answer THEN GOTO 900
120 IF HEX(SHA256(answer + ":" + ITOA(a) + ":" + salt + ":" + ADDRESS_STRING(SIGNER()))) != LOAD(q + "c") THEN GOTO 900
130 STORE(q + "v", 1)
140 STORE(q + "ans", answer)
155 IF EXISTS(p + "k" + answer) == 1 THEN GOTO 165
160 STORE(p + "k" + answer, 0)
165 STORE(p + "k" + answer, LOAD(p + "k" + answer) + 1)
170 STORE(p + "nr", LOAD(p + "nr") + 1)
180 RETURN 0
900 RETURN 1
End Function

Function Settle(a Uint64) Uint64
10 DIM n, j, nr, m, nd, b, bond, share, pool, rem, forf, cr, mode, disp as Uint64
20 DIM p, q, sa, w as String
25 IF DEROVALUE() != 0 THEN GOTO 900
30 IF a >= LOAD("na") THEN GOTO 900
40 LET p = "a" + ITOA(a) + "_"
50 IF LOAD(p + "st") != 0 THEN GOTO 900
60 IF BLOCK_HEIGHT() <= LOAD(p + "start") + LOAD("commitw") + LOAD("revealw") + LOAD("revealw") THEN GOTO 900
70 LET n = LOAD(p + "n")
80 LET bond = LOAD("bond")
90 LET b = LOAD(p + "bounty")
100 LET nr = LOAD(p + "nr")
110 LET m = 0
112 LET nd = 0
114 LET mode = 0
116 LET disp = 0
118 LET share = 0
120 LET pool = 0
122 LET rem = 0
124 LET sa = ""
126 LET w = ""
140 IF nr == 0 THEN GOTO 200
145 IF EXISTS(p + "sa") == 0 THEN GOTO 180
150 LET mode = 1
155 LET sa = LOAD(p + "sa")
160 IF EXISTS(p + "k" + sa) == 0 THEN GOTO 170
165 LET m = LOAD(p + "k" + sa)
170 LET nd = nr - m
171 IF nd == 0 THEN GOTO 173
172 LET disp = 1
173 IF m == 0 THEN GOTO 200
174 LET pool = b * m / nr
176 LET share = pool / m
177 LET w = sa
178 GOTO 200
180 LET mode = 2
185 LET m = nr
190 LET pool = b
195 LET share = b / nr
200 LET forf = 0
205 LET j = 0
210 IF j >= n THEN GOTO 300
215 LET q = p + ITOA(j) + "_"
220 LET cr = 0
225 IF LOAD(q + "v") == 0 THEN GOTO 270
230 LET cr = bond
235 IF mode == 2 THEN GOTO 260
245 IF m == 0 THEN GOTO 280
250 IF LOAD(q + "ans") != sa THEN GOTO 280
260 LET cr = bond + share
265 GOTO 280
270 LET forf = forf + bond
280 STORE(q + "cr", cr)
285 LET j = j + 1
290 GOTO 210
300 IF mode != 0 THEN GOTO 320
305 STORE(p + "sb", LOAD(p + "fund"))
310 STORE("burned", LOAD("burned") + forf)
315 GOTO 330
320 LET rem = b - share * m
325 STORE("burned", LOAD("burned") + forf + rem)
330 STORE(p + "st", 1)
335 STORE(p + "mode", mode)
340 STORE(p + "win", w)
350 STORE(p + "nw", m)
355 STORE(p + "nd", nd)
360 STORE(p + "disp", disp)
370 STORE(p + "pool", pool)
380 STORE(p + "share", share)
390 STORE(p + "rem", rem)
400 STORE(p + "forf", forf)
410 RETURN 0
900 RETURN 1
End Function

Function Withdraw(a Uint64, j Uint64) Uint64
10 DIM amt as Uint64
20 DIM p, q as String
25 IF DEROVALUE() != 0 THEN GOTO 900
30 IF a >= LOAD("na") THEN GOTO 900
40 LET p = "a" + ITOA(a) + "_"
50 IF LOAD(p + "st") != 1 THEN GOTO 900
60 IF j >= LOAD(p + "n") THEN GOTO 900
70 LET q = p + ITOA(j) + "_"
80 IF LOAD(q + "who") != SIGNER() THEN GOTO 900
90 IF LOAD(q + "x") != 0 THEN GOTO 900
100 LET amt = LOAD(q + "cr")
110 IF amt == 0 THEN GOTO 900
120 STORE(q + "x", 1)
130 SEND_DERO_TO_ADDRESS(SIGNER(), amt)
140 RETURN 0
900 RETURN 1
End Function

Function Reclaim(a Uint64) Uint64
10 DIM amt as Uint64
20 DIM p as String
25 IF DEROVALUE() != 0 THEN GOTO 900
30 IF LOAD("owner") != SIGNER() THEN GOTO 900
40 IF a >= LOAD("na") THEN GOTO 900
50 LET p = "a" + ITOA(a) + "_"
60 IF LOAD(p + "st") != 1 THEN GOTO 900
70 IF LOAD(p + "sbx") != 0 THEN GOTO 900
80 LET amt = LOAD(p + "sb")
90 IF amt == 0 THEN GOTO 900
100 STORE(p + "sbx", 1)
110 SEND_DERO_TO_ADDRESS(SIGNER(), amt)
120 RETURN 0
900 RETURN 1
End Function

Function SweepAsset(scidhex String, amount Uint64) Uint64
10 DIM s as String
20 IF LOAD("owner") != SIGNER() THEN GOTO 900
30 IF DEROVALUE() != 0 THEN GOTO 900
40 IF STRLEN(scidhex) != 64 THEN GOTO 900
50 LET s = HEXDECODE(scidhex)
60 IF s == HEXDECODE("0000000000000000000000000000000000000000000000000000000000000000") THEN GOTO 900
70 IF amount == 0 THEN GOTO 900
80 SEND_ASSET_TO_ADDRESS(SIGNER(), amount, s)
90 RETURN 0
900 RETURN 1
End Function

Function SetWork(pw Uint64) Uint64
10 IF LOAD("owner") != SIGNER() THEN GOTO 900
20 IF DEROVALUE() != 0 THEN GOTO 900
30 IF pw > LOAD("pwin") * (LOAD("mcount") - 1) THEN GOTO 900
40 STORE("pw", pw)
50 RETURN 0
900 RETURN 1
End Function

Function SetMcount(n Uint64) Uint64
10 IF LOAD("owner") != SIGNER() THEN GOTO 900
20 IF DEROVALUE() != 0 THEN GOTO 900
30 IF BLOCK_HEIGHT() >= 1000000 THEN GOTO 900
40 IF LOAD("np") != 0 THEN GOTO 900
45 IF LOAD("pw") != 0 THEN GOTO 900
50 IF n == 0 || n > 10 THEN GOTO 900
60 STORE("mcount", n)
70 RETURN 0
900 RETURN 1
End Function

Function wget(e Uint64, f String) Uint64
10 IF EXISTS("w" + ITOA(e) + "_" + f) == 1 THEN GOTO 30
20 RETURN 0
30 RETURN LOAD("w" + ITOA(e) + "_" + f)
End Function

Function wcred(h Uint64, f String) Uint64
10 DIM e, c as Uint64
40 LET e = h / LOAD("pwin")
50 LET c = wget(e, f)
60 IF e == 0 THEN GOTO 80
70 LET c = c + wget(e - 1, f)
80 RETURN c
End Function

Function Anchor() Uint64
10 IF DEROVALUE() != 0 THEN GOTO 900
20 STORE("b" + ITOA(BLOCK_HEIGHT()), BLID())
30 RETURN 0
900 RETURN 1
End Function

Function isfinal(v String) Uint64
10 IF v == "21" THEN GOTO 100
20 IF v == "31" THEN GOTO 100
30 IF v == "61" THEN GOTO 100
40 IF v == "71" THEN GOTO 100
50 IF v == "a1" THEN GOTO 100
60 IF v == "b1" THEN GOTO 100
70 IF v == "e1" THEN GOTO 100
80 IF v == "f1" THEN GOTO 100
90 RETURN 0
100 RETURN 1
End Function

Function hexh(h Uint64) String
10 DIM r as String
20 DIM k, x as Uint64
30 LET r = ""
40 LET x = h
50 LET k = 0
60 IF k >= 10 THEN GOTO 100
70 LET r = SUBSTR("0123456789abcdef", x % 16, 1) + r
80 LET x = x / 16
90 LET k = k + 1
95 GOTO 60
100 RETURN r
End Function

Function hx2(x Uint64) String
10 RETURN SUBSTR("0123456789abcdef", x / 16, 1) + SUBSTR("0123456789abcdef", x % 16, 1)
End Function

Function hvl(h Uint64) Uint64
10 IF h < 128 THEN GOTO 60
20 IF h < 16384 THEN GOTO 70
30 IF h < 2097152 THEN GOTO 80
40 IF h < 268435456 THEN GOTO 90
50 RETURN 5
60 RETURN 1
70 RETURN 2
80 RETURN 3
90 RETURN 4
End Function

Function wproc(h Uint64, b String, ntx Uint64, id String) Uint64
10 DIM v, H, f, k as String
20 DIM L, p, q, i, off, e, m as Uint64
30 IF ntx > LOAD("maxtx") THEN GOTO 900
40 IF SHA3256(b) != id THEN GOTO 900
50 LET m = LOAD("mcount")
60 LET L = STRLEN(b)
70 IF L <= 32 * ntx + 48 * m + 47 THEN GOTO 900
90 LET p = L - 32 * ntx - 1
100 IF ntx > 127 THEN GOTO 104
102 IF HEX(SUBSTR(b, p, 1)) != hx2(ntx) THEN GOTO 900
103 GOTO 110
104 IF HEX(SUBSTR(b, p, 1)) != hx2(ntx / 128) THEN GOTO 900
105 LET p = p - 1
106 IF HEX(SUBSTR(b, p, 1)) != hx2(128 + ntx % 128) THEN GOTO 900
110 LET q = p - 48 * m - 1
115 IF q != 112 + hvl(h) THEN GOTO 900
120 IF HEX(SUBSTR(b, q, 1)) != hx2(m) THEN GOTO 900
130 IF HEX(SUBSTR(b, q - 33, 1)) != "01" THEN GOTO 900
140 LET e = h / LOAD("pwin")
160 STORE("pr" + ITOA(h), 1)
170 STORE("tip" + ITOA(h), SUBSTR(b, q - 32, 32))
185 LET H = hexh(h)
200 LET i = 0
210 IF i >= m THEN GOTO 290
220 LET off = q + 1 + 48 * i
225 IF HEX(SUBSTR(b, off + 3, 5)) != H THEN GOTO 900
230 LET v = HEX(SUBSTR(b, off, 1))
235 IF SUBSTR(v, 1, 1) != "1" THEN GOTO 900
240 IF isfinal(v) == 1 THEN GOTO 270
250 LET f = HEX(SUBSTR(b, off + 32, 8))
255 IF f == "0000000000000000" THEN GOTO 270
260 LET k = "w" + ITOA(e) + "_" + f
262 IF EXISTS(k) == 1 THEN GOTO 266
264 STORE(k, 0)
266 STORE(k, LOAD(k) + 1)
270 LET i = i + 1
280 GOTO 210
290 STORE("np", LOAD("np") + 1)
300 RETURN 0
900 RETURN 1
End Function

Function Work(h Uint64, hx String, ntx Uint64) Uint64
10 IF DEROVALUE() != 0 THEN GOTO 900
20 IF h >= BLOCK_HEIGHT() THEN GOTO 900
30 IF EXISTS("b" + ITOA(h)) == 0 THEN GOTO 900
40 IF EXISTS("pr" + ITOA(h)) == 1 THEN GOTO 900
50 IF wproc(h, HEXDECODE(hx), ntx, LOAD("b" + ITOA(h))) != 0 THEN GOTO 900
60 RETURN 0
900 RETURN 1
End Function

Function WorkParent(h Uint64, hx String, ntx Uint64) Uint64
10 IF DEROVALUE() != 0 THEN GOTO 900
20 IF EXISTS("tip" + ITOA(h + 1)) == 0 THEN GOTO 900
30 IF EXISTS("pr" + ITOA(h)) == 1 THEN GOTO 900
40 IF wproc(h, HEXDECODE(hx), ntx, LOAD("tip" + ITOA(h + 1))) != 0 THEN GOTO 900
50 RETURN 0
900 RETURN 1
End Function

Function Transfer(a String) Uint64
10 DIM r as String
20 IF DEROVALUE() != 0 THEN GOTO 900
30 IF LOAD("owner") != SIGNER() THEN GOTO 900
40 LET r = ADDRESS_RAW(a)
50 IF IS_ADDRESS_VALID(r) == 0 THEN GOTO 900
60 STORE("pend", r)
70 RETURN 0
900 RETURN 1
End Function

Function Accept() Uint64
10 IF DEROVALUE() != 0 THEN GOTO 900
20 IF EXISTS("pend") == 0 THEN GOTO 900
30 IF LOAD("pend") != SIGNER() THEN GOTO 900
32 IF LOAD("na") == 0 THEN GOTO 40
34 IF BLOCK_HEIGHT() <= LOAD("a" + ITOA(LOAD("na") - 1) + "_start") + LOAD("commitw") + LOAD("revealw") + LOAD("revealw") THEN GOTO 900
40 STORE("owner", SIGNER())
41 IF EXISTS("ow" + SIGNER()) == 1 THEN GOTO 50
42 STORE("ow" + SIGNER(), 1)
44 STORE("o" + ITOA(LOAD("no")), SIGNER())
46 STORE("no", LOAD("no") + 1)
50 DELETE("pend")
60 RETURN 0
900 RETURN 1
End Function
