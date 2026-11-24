// gt_pool.bas: the design notes and all comments are in gt_pool.md (moved, R34 D-GT-44: install storage-gas cap)
Function Initialize() Uint64
10 IF EXISTS("owner") == 1 THEN GOTO 900
20 IF IS_ADDRESS_VALID(SIGNER()) == 0 THEN GOTO 900
25 IF DEROVALUE() != 0 THEN GOTO 900
30 STORE("owner", SIGNER())
40 STORE("fee", 1000)
50 STORE("beta", 20)
60 STORE("epochlen", 400)
70 STORE("grace", 100)
80 STORE("S", 100000)
90 STORE("cap", 30)
100 STORE("pfee", 2000)
110 STORE("lockh", 2000)
120 STORE("burned", 0)
130 STORE("nm", 0)
135 STORE("mcount", 10)
140 STORE("T", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
150 STORE("M", 8)
155 STORE("K", 8)
160 STORE("pcap", 50)
165 STORE("maxtx", 280)
170 STORE("inF", 0)
175 STORE("inS", 0)
180 STORE("outP", 0)
185 STORE("outC", 0)
190 STORE("ver", 3)
200 RETURN 0
900 RETURN 1
End Function

Function SetMcount(n Uint64) Uint64
10 IF DEROVALUE() != 0 THEN GOTO 900
15 IF BLOCK_HEIGHT() >= 1000000 THEN GOTO 900
20 IF LOAD("owner") != SIGNER() THEN GOTO 900
30 IF LOAD("nm") != 0 THEN GOTO 900
40 IF n == 0 THEN GOTO 900
50 IF n > 10 THEN GOTO 900
60 STORE("mcount", n)
70 RETURN 0
900 RETURN 1
End Function

Function SweepAsset(asset String, amt Uint64) Uint64
10 DIM a as String
20 IF DEROVALUE() != 0 THEN GOTO 900
30 IF LOAD("owner") != SIGNER() THEN GOTO 900
40 LET a = HEXDECODE(asset)
50 IF STRLEN(a) != 32 THEN GOTO 900
60 IF a == HEXDECODE("0000000000000000000000000000000000000000000000000000000000000000") THEN GOTO 900
70 SEND_ASSET_TO_ADDRESS(SIGNER(), amt, a)
80 RETURN 0
900 RETURN 1
End Function

Function pget(e Uint64) Uint64
10 IF EXISTS("P" + ITOA(e)) == 1 THEN GOTO 30
20 RETURN 0
30 RETURN LOAD("P" + ITOA(e))
End Function

Function fget(k String, e Uint64) Uint64
10 IF EXISTS(k + ITOA(e)) == 1 THEN GOTO 30
20 RETURN 0
30 RETURN LOAD(k + ITOA(e))
End Function

Function fadd(k String, e Uint64, v Uint64) Uint64
10 STORE(k + ITOA(e), fget(k, e) + v)
20 RETURN 0
End Function

Function spread(s Uint64, net Uint64, src String) Uint64
10 DIM M, part, i, a as Uint64
20 LET M = LOAD("M")
30 LET part = net / M
40 LET i = 0
50 IF i >= M THEN GOTO 120
60 LET a = part
70 IF i != 0 THEN GOTO 80
75 LET a = part + net % M
80 IF a == 0 THEN GOTO 110
90 IF pget(s + i) + a > 10000000000000 THEN GOTO 900
100 STORE("P" + ITOA(s + i), pget(s + i) + a)
105 fadd(src, s + i, a)
110 LET i = i + 1
115 GOTO 50
120 RETURN 0
900 RETURN 1
End Function

Function inflow(e Uint64, v Uint64, src String) Uint64
10 DIM burn as Uint64
20 LET burn = v * LOAD("beta") / 100
30 STORE("burned", LOAD("burned") + burn)
40 RETURN spread(e, v - burn, src)
End Function

Function mytag() String
10 RETURN HEX(SUBSTR(SHA3256(SIGNER()), 0, 8))
End Function

Function Register() Uint64
10 DIM t as String
20 IF IS_ADDRESS_VALID(SIGNER()) == 0 THEN GOTO 900
30 IF DEROVALUE() != LOAD("fee") THEN GOTO 900
40 LET t = mytag()
50 IF EXISTS("tag_" + t) == 1 THEN GOTO 900
52 IF t == "0000000000000000" THEN GOTO 900
54 IF t == "ffffffffffffffff" THEN GOTO 900
60 STORE("tag_" + t, SIGNER())
70 STORE("s_" + t, 0)
80 STORE("since_" + t, 0)
90 STORE("nm", LOAD("nm") + 1)
95 STORE("inF", LOAD("inF") + DEROVALUE())
100 IF inflow(BLOCK_HEIGHT() / LOAD("epochlen"), DEROVALUE(), "Ff") != 0 THEN GOTO 900
110 RETURN 0
900 RETURN 1
End Function

Function Fund(e Uint64) Uint64
10 IF DEROVALUE() == 0 THEN GOTO 900
20 IF e < BLOCK_HEIGHT() / LOAD("epochlen") THEN GOTO 900
25 IF e > BLOCK_HEIGHT() / LOAD("epochlen") + LOAD("K") THEN GOTO 900
30 STORE("inS", LOAD("inS") + DEROVALUE())
40 IF inflow(e, DEROVALUE(), "Fs") != 0 THEN GOTO 900
50 RETURN 0
900 RETURN 1
End Function

Function Anchor() Uint64
10 IF DEROVALUE() != 0 THEN GOTO 900
20 STORE("b" + ITOA(BLOCK_HEIGHT()), BLID())
30 RETURN 0
900 RETURN 1
End Function

Function Lock() Uint64
10 DIM t as String
20 IF DEROVALUE() == 0 THEN GOTO 900
30 LET t = mytag()
40 IF EXISTS("tag_" + t) == 0 THEN GOTO 900
50 IF LOAD("tag_" + t) != SIGNER() THEN GOTO 900
60 IF LOAD("s_" + t) + DEROVALUE() > 10000000000000 THEN GOTO 900
70 STORE("s_" + t, LOAD("s_" + t) + DEROVALUE())
80 STORE("since_" + t, BLOCK_HEIGHT())
90 RETURN 0
900 RETURN 1
End Function

Function Unlock() Uint64
10 DIM t as String
20 DIM s as Uint64
30 IF DEROVALUE() != 0 THEN GOTO 900
40 LET t = mytag()
50 IF EXISTS("tag_" + t) == 0 THEN GOTO 900
60 IF LOAD("tag_" + t) != SIGNER() THEN GOTO 900
70 LET s = LOAD("s_" + t)
80 IF s == 0 THEN GOTO 900
90 IF BLOCK_HEIGHT() < LOAD("since_" + t) + LOAD("lockh") THEN GOTO 900
100 STORE("s_" + t, 0)
110 SEND_DERO_TO_ADDRESS(SIGNER(), s)
120 RETURN 0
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

Function credit(f String, h Uint64) Uint64
10 DIM e, wt, s as Uint64
20 DIM k as String
30 IF EXISTS("tag_" + f) == 0 THEN GOTO 200
40 LET e = h / LOAD("epochlen")
50 LET wt = 100
60 LET s = LOAD("s_" + f)
70 IF s == 0 THEN GOTO 120
80 IF LOAD("since_" + f) + LOAD("epochlen") > h THEN GOTO 120
90 LET s = 100 * s / LOAD("S")
100 IF s <= 100 THEN GOTO 110
105 LET s = 100
110 LET wt = wt + s
120 LET k = ITOA(e) + "_" + f
130 IF EXISTS("W" + k) == 1 THEN GOTO 160
140 STORE("W" + k, 0)
150 STORE("w" + k, 0)
160 STORE("W" + k, LOAD("W" + k) + wt)
170 STORE("w" + k, LOAD("w" + k) + 1)
180 IF EXISTS("TW" + ITOA(e)) == 1 THEN GOTO 190
185 STORE("TW" + ITOA(e), 0)
190 STORE("TW" + ITOA(e), LOAD("TW" + ITOA(e)) + wt)
195 RETURN 1
200 RETURN 0
End Function

Function census(kh String, e Uint64) Uint64
10 DIM c as Uint64
20 DIM k as String
30 LET k = "k" + ITOA(e) + "_" + kh
40 LET c = 1
50 IF EXISTS(k) == 0 THEN GOTO 60
55 LET c = LOAD(k) + 1
60 STORE(k, c)
70 IF EXISTS("kn" + ITOA(e)) == 1 THEN GOTO 80
75 STORE("kn" + ITOA(e), 0)
76 STORE("km" + ITOA(e), 0)
80 STORE("kn" + ITOA(e), LOAD("kn" + ITOA(e)) + 1)
90 IF c <= LOAD("km" + ITOA(e)) THEN GOTO 110
100 STORE("km" + ITOA(e), c)
110 RETURN 0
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

Function pproc(h Uint64, b String, ntx Uint64, id String) Uint64
10 DIM T, v, H, f, U as String
20 DIM L, p, q, i, off, e, n, c, pay, m as Uint64
30 IF ntx > LOAD("maxtx") THEN GOTO 900
40 IF SHA3256(b) != id THEN GOTO 900
50 LET m = LOAD("mcount")
60 LET L = STRLEN(b)
70 IF L <= 32 * ntx + 48 * m + 47 THEN GOTO 900
80 LET T = LOAD("T")
90 LET p = L - 32 * ntx - 1
100 IF ntx > 127 THEN GOTO 104
102 IF HEX(SUBSTR(b, p, 1)) != SUBSTR(T, 2 * ntx, 2) THEN GOTO 900
103 GOTO 110
104 IF HEX(SUBSTR(b, p, 1)) != SUBSTR(T, 2 * (ntx / 128), 2) THEN GOTO 900
105 LET p = p - 1
106 IF HEX(SUBSTR(b, p, 1)) != SUBSTR(T, 2 * (128 + ntx % 128), 2) THEN GOTO 900
110 LET q = p - 48 * m - 1
120 IF HEX(SUBSTR(b, q, 1)) != SUBSTR(T, 2 * m, 2) THEN GOTO 900
130 IF HEX(SUBSTR(b, q - 33, 1)) != "01" THEN GOTO 900
140 LET e = h / LOAD("epochlen")
150 IF BLOCK_HEIGHT() >= (e + 1) * LOAD("epochlen") + LOAD("grace") THEN GOTO 900
160 STORE("pr" + ITOA(h), 1)
170 STORE("tip" + ITOA(h), SUBSTR(b, q - 32, 32))
180 STORE("t" + ITOA(h), HEX(SUBSTR(b, 2, 8)))
185 LET H = hexh(h)
190 LET n = 0
195 LET U = ""
200 LET i = 0
210 IF i >= m THEN GOTO 285
220 LET off = q + 1 + 48 * i
225 IF HEX(SUBSTR(b, off + 3, 5)) != H THEN GOTO 900
230 LET v = HEX(SUBSTR(b, off, 1))
240 IF isfinal(v) == 1 THEN GOTO 270
250 census(HEX(SUBSTR(b, off + 16, 16)), e)
255 LET f = SUBSTR(b, off + 32, 8)
260 LET c = credit(HEX(f), h)
262 LET n = n + c
264 IF c == 1 THEN GOTO 270
266 LET U = U + f
270 LET i = i + 1
280 GOTO 210
285 IF U == "" THEN GOTO 290
287 STORE("u" + ITOA(h), U)
290 IF n == 0 THEN GOTO 400
292 IF IS_ADDRESS_VALID(SIGNER()) == 0 THEN GOTO 400
294 IF EXISTS("tag_" + mytag()) == 0 THEN GOTO 400
296 IF LOAD("tag_" + mytag()) != SIGNER() THEN GOTO 400
300 LET pay = LOAD("pfee")
310 IF pget(e) < pay THEN GOTO 400
315 IF fget("Fp", e) + pay > (fget("Ff", e) + fget("Fs", e) + fget("Fr", e)) * LOAD("pcap") / 100 THEN GOTO 400
320 STORE("P" + ITOA(e), pget(e) - pay)
322 fadd("Fp", e, pay)
324 STORE("outP", LOAD("outP") + pay)
330 SEND_DERO_TO_ADDRESS(SIGNER(), pay)
400 RETURN 0
900 RETURN 1
End Function

Function ProveBlock(h Uint64, hx String, ntx Uint64) Uint64
10 IF DEROVALUE() != 0 THEN GOTO 900
20 IF h >= BLOCK_HEIGHT() THEN GOTO 900
30 IF EXISTS("b" + ITOA(h)) == 0 THEN GOTO 900
40 IF EXISTS("pr" + ITOA(h)) == 1 THEN GOTO 900
50 IF pproc(h, HEXDECODE(hx), ntx, LOAD("b" + ITOA(h))) != 0 THEN GOTO 900
60 RETURN 0
900 RETURN 1
End Function

Function ProveParent(h Uint64, hx String, ntx Uint64) Uint64
10 IF DEROVALUE() != 0 THEN GOTO 900
20 IF EXISTS("tip" + ITOA(h + 1)) == 0 THEN GOTO 900
30 IF EXISTS("pr" + ITOA(h)) == 1 THEN GOTO 900
40 IF pproc(h, HEXDECODE(hx), ntx, LOAD("tip" + ITOA(h + 1))) != 0 THEN GOTO 900
50 RETURN 0
900 RETURN 1
End Function

Function ProveBlockC(h Uint64, ntx Uint64, L Uint64, ca String, cb String, cc String, cd String, ce String, cf String, cg String, ch String, ci String, cj String, ck String, cl String, cm String, cn String, co String, cp String, cq String, cr String, cs String, ct String, cu String, cv String) Uint64
10 IF DEROVALUE() != 0 THEN GOTO 900
20 IF h >= BLOCK_HEIGHT() THEN GOTO 900
30 IF EXISTS("b" + ITOA(h)) == 0 THEN GOTO 900
40 IF EXISTS("pr" + ITOA(h)) == 1 THEN GOTO 900
45 IF L > 704 THEN GOTO 900
50 IF pproc(h, SUBSTR(ca + cb + cc + cd + ce + cf + cg + ch + ci + cj + ck + cl + cm + cn + co + cp + cq + cr + cs + ct + cu + cv, 0, L), ntx, LOAD("b" + ITOA(h))) != 0 THEN GOTO 900
60 RETURN 0
900 RETURN 1
End Function

Function ProveParentC(h Uint64, ntx Uint64, L Uint64, ca String, cb String, cc String, cd String, ce String, cf String, cg String, ch String, ci String, cj String, ck String, cl String, cm String, cn String, co String, cp String, cq String, cr String, cs String, ct String, cu String, cv String) Uint64
10 IF DEROVALUE() != 0 THEN GOTO 900
20 IF EXISTS("tip" + ITOA(h + 1)) == 0 THEN GOTO 900
30 IF EXISTS("pr" + ITOA(h)) == 1 THEN GOTO 900
45 IF L > 704 THEN GOTO 900
50 IF pproc(h, SUBSTR(ca + cb + cc + cd + ce + cf + cg + ch + ci + cj + ck + cl + cm + cn + co + cp + cq + cr + cs + ct + cu + cv, 0, L), ntx, LOAD("tip" + ITOA(h + 1))) != 0 THEN GOTO 900
60 RETURN 0
900 RETURN 1
End Function

Function Late(h Uint64) Uint64
10 DIM t, u as String
20 DIM i, n, L as Uint64
30 IF DEROVALUE() != 0 THEN GOTO 900
40 LET t = mytag()
50 IF EXISTS("tag_" + t) == 0 THEN GOTO 900
60 IF LOAD("tag_" + t) != SIGNER() THEN GOTO 900
70 IF EXISTS("u" + ITOA(h)) == 0 THEN GOTO 900
80 IF EXISTS("l" + ITOA(h) + "_" + t) == 1 THEN GOTO 900
90 IF BLOCK_HEIGHT() >= (h / LOAD("epochlen") + 1) * LOAD("epochlen") + LOAD("grace") THEN GOTO 900
100 LET u = LOAD("u" + ITOA(h))
110 LET L = STRLEN(u)
120 LET n = 0
130 LET i = 0
140 IF i >= L THEN GOTO 200
150 IF HEX(SUBSTR(u, i, 8)) != t THEN GOTO 170
160 LET n = n + credit(t, h)
170 LET i = i + 8
180 GOTO 140
200 IF n == 0 THEN GOTO 900
210 STORE("l" + ITOA(h) + "_" + t, n)
220 RETURN 0
900 RETURN 1
End Function

Function Claim(e Uint64) Uint64
10 DIM t, k as String
20 DIM P, W, TW, amt, mx as Uint64
30 IF DEROVALUE() != 0 THEN GOTO 900
40 IF BLOCK_HEIGHT() < (e + 1) * LOAD("epochlen") + LOAD("grace") THEN GOTO 900
45 IF BLOCK_HEIGHT() >= (e + 5) * LOAD("epochlen") + LOAD("grace") THEN GOTO 900
50 LET t = mytag()
60 IF EXISTS("tag_" + t) == 0 THEN GOTO 900
70 IF LOAD("tag_" + t) != SIGNER() THEN GOTO 900
80 LET k = ITOA(e) + "_" + t
90 IF EXISTS("W" + k) == 0 THEN GOTO 900
100 IF EXISTS("c" + k) == 1 THEN GOTO 900
110 IF EXISTS("P0_" + ITOA(e)) == 1 THEN GOTO 120
115 STORE("P0_" + ITOA(e), pget(e))
120 LET P = LOAD("P0_" + ITOA(e))
130 LET W = LOAD("W" + k)
140 LET TW = LOAD("TW" + ITOA(e))
150 LET amt = P * W / TW
160 LET mx = P * LOAD("cap") / 100
170 IF amt <= mx THEN GOTO 180
175 LET amt = mx
180 STORE("c" + k, amt)
190 STORE("P" + ITOA(e), pget(e) - amt)
195 STORE("outC", LOAD("outC") + amt)
200 IF amt == 0 THEN GOTO 220
210 SEND_DERO_TO_ADDRESS(SIGNER(), amt)
220 RETURN 0
900 RETURN 1
End Function

Function Rollover(e Uint64) Uint64
10 DIM cur, left, s as Uint64
20 IF DEROVALUE() != 0 THEN GOTO 900
30 LET cur = BLOCK_HEIGHT() / LOAD("epochlen")
40 IF BLOCK_HEIGHT() < (e + 5) * LOAD("epochlen") + LOAD("grace") THEN GOTO 900
50 LET left = pget(e)
60 IF left == 0 THEN GOTO 900
70 LET s = e + 6
75 IF BLOCK_HEIGHT() < s * LOAD("epochlen") THEN GOTO 80
77 LET s = cur + 1
80 STORE("P" + ITOA(e), 0)
85 fadd("Fo", e, left)
90 IF spread(s, left, "Fr") != 0 THEN GOTO 900
95 RETURN 0
900 RETURN 1
End Function
