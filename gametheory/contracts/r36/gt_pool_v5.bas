// gt_pool v5 (R36 GT-B141 install candidate: r35 design + re-audit fixes R36-P5-01/04); spec gametheory/gt_pool_v5.md
Function Initialize(S Uint64, PF Uint64) Uint64
10 IF EXISTS("owner") == 1 THEN GOTO 900
15 IF S < 25000 || S > 10000000000000 THEN GOTO 900
17 IF PF < 500 || PF > 2000 THEN GOTO 900
20 IF IS_ADDRESS_VALID(SIGNER()) == 0 THEN GOTO 900
25 IF DEROVALUE() != 0 THEN GOTO 900
30 STORE("owner", SIGNER())
40 STORE("fee", 1000)
50 STORE("beta", 20)
60 STORE("epochlen", 400)
70 STORE("grace", 100)
80 STORE("S", S)
90 STORE("cap", 30)
100 STORE("pfee", PF)
105 STORE("wmax", 8)
110 STORE("dorm", 32)
115 STORE("lastc", BLOCK_HEIGHT() / 400)
120 STORE("burned", 0)
130 STORE("nm", 0)
135 STORE("mcount", 10)
140 STORE("T", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
150 STORE("M", 8)
155 STORE("K", 8)
160 STORE("pcap", 50)
165 STORE("maxtx", 16383)
170 STORE("inF", 0)
175 STORE("inS", 0)
180 STORE("outP", 0)
185 STORE("outC", 0)
186 STORE("stk", 0)
188 STORE("lkb", 0)
189 STORE("inM", 0)
190 STORE("ver", 5)
195 STORE("outM", 0)
197 STORE("outZ", 0)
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

Function SweepAsset(asset String, amt Uint64, to String) Uint64
10 DIM a, r as String
20 IF DEROVALUE() != 0 THEN GOTO 900
30 IF LOAD("owner") != SIGNER() THEN GOTO 900
40 LET a = HEXDECODE(asset)
50 IF STRLEN(a) != 32 THEN GOTO 900
60 IF a == HEXDECODE("0000000000000000000000000000000000000000000000000000000000000000") THEN GOTO 900
62 LET r = ADDRESS_RAW(to)
64 IF IS_ADDRESS_VALID(r) == 0 THEN GOTO 900
70 SEND_ASSET_TO_ADDRESS(r, amt, a)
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
85 STORE("ul_" + t, 0)
87 STORE("rh_" + t, BLOCK_HEIGHT())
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

Function Lock(T Uint64) Uint64
10 DIM t as String
15 DIM s, u, o, h as Uint64
20 IF DEROVALUE() == 0 THEN GOTO 900
25 IF T != 2000 && T != 8000 && T != 32000 && T != 128000 THEN GOTO 900
30 LET t = mytag()
40 IF EXISTS("tag_" + t) == 0 THEN GOTO 900
50 IF LOAD("tag_" + t) != SIGNER() THEN GOTO 900
55 LET h = BLOCK_HEIGHT()
60 LET s = LOAD("s_" + t)
62 IF DEROVALUE() > 10000000000000 - s THEN GOTO 900
64 LET u = LOAD("ul_" + t)
68 IF u > h THEN GOTO 70
69 LET u = h
70 LET o = s * (u - h)
72 IF u >= h + T THEN GOTO 76
74 LET u = h + T
76 LET o = (s + DEROVALUE()) * (u - h) - o
78 IF LOAD("lkb") + o < o THEN GOTO 900
79 snap(t, h)
80 STORE("s_" + t, s + DEROVALUE())
82 STORE("ul_" + t, u)
86 STORE("stk", LOAD("stk") + DEROVALUE())
88 STORE("lkb", LOAD("lkb") + o)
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
90 IF BLOCK_HEIGHT() < LOAD("ul_" + t) THEN GOTO 900
95 snap(t, BLOCK_HEIGHT())
100 STORE("s_" + t, 0)
105 STORE("stk", LOAD("stk") - s)
110 SEND_DERO_TO_ADDRESS(SIGNER(), s)
120 RETURN 0
900 RETURN 1
End Function

Function snap(t String, h Uint64) Uint64
10 IF LOAD("since_" + t) >= h THEN GOTO 50
20 STORE("ps_" + t, LOAD("s_" + t))
30 STORE("pul_" + t, LOAD("ul_" + t))
40 STORE("psince_" + t, LOAD("since_" + t))
50 STORE("since_" + t, h)
60 RETURN 0
End Function

Function tierf(u Uint64, h Uint64) Uint64
10 IF u <= h THEN GOTO 90
20 IF u - h > 32000 THEN GOTO 60
30 IF u - h > 8000 THEN GOTO 70
40 IF u - h > 2000 THEN GOTO 80
50 RETURN 25
60 RETURN 100
70 RETURN 75
80 RETURN 50
90 RETURN 0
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
10 DIM e, wt, s, c as Uint64
20 DIM k, p as String
30 IF EXISTS("tag_" + f) == 0 THEN GOTO 200
35 IF LOAD("rh_" + f) > h + LOAD("grace") THEN GOTO 200
40 LET e = h / LOAD("epochlen")
50 LET wt = 10000
52 LET c = LOAD("since_" + f)
54 LET p = ""
56 IF c < h THEN GOTO 60
57 LET p = "p"
58 LET c = LOAD("psince_" + f)
60 LET s = LOAD(p + "s_" + f)
70 IF s == 0 THEN GOTO 120
80 IF c + LOAD("epochlen") > h THEN GOTO 120
90 LET s = 10000 * s / LOAD("S")
100 IF s <= 10000 THEN GOTO 110
105 LET s = 10000
110 LET wt = wt + s * tierf(LOAD(p + "ul_" + f), h) / 100
120 LET k = ITOA(e) + "_" + f
130 IF EXISTS("W" + k) == 1 THEN GOTO 160
140 STORE("W" + k, 0)
150 STORE("w" + k, 0)
155 fadd("nc", e, 1)
160 STORE("W" + k, LOAD("W" + k) + wt)
170 STORE("w" + k, LOAD("w" + k) + 1)
180 IF EXISTS("TW" + ITOA(e)) == 1 THEN GOTO 190
185 STORE("TW" + ITOA(e), 0)
190 STORE("TW" + ITOA(e), LOAD("TW" + ITOA(e)) + wt)
192 IF LOAD("lastc") >= e THEN GOTO 195
194 STORE("lastc", e)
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

Function pproc(h Uint64, b String, ntx Uint64, id String) Uint64
10 DIM T, v, H, f, U, wk as String
20 DIM L, p, q, i, off, e, n, c, pay, m, ws, lim as Uint64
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
115 IF q != 112 + hvl(h) THEN GOTO 900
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
290 IF IS_ADDRESS_VALID(SIGNER()) == 0 THEN GOTO 400
292 IF EXISTS("tag_" + mytag()) == 0 THEN GOTO 400
294 IF LOAD("tag_" + mytag()) != SIGNER() THEN GOTO 400
295 LET wk = "ws_" + mytag()
296 LET ws = 1
297 IF EXISTS(wk) == 0 THEN GOTO 299
298 LET ws = LOAD(wk) + 1
299 IF ws <= LOAD("wmax") THEN GOTO 301
300 LET ws = LOAD("wmax")
301 IF n != 0 THEN GOTO 304
302 STORE(wk, ws)
303 GOTO 400
304 STORE(wk, 0)
305 LET lim = (fget("Ff", e) + fget("Fs", e) + fget("Fr", e)) * LOAD("pcap") / 100
306 IF fget("Fp", e) >= lim THEN GOTO 400
307 IF ws * LOAD("pfee") <= lim - fget("Fp", e) THEN GOTO 309
308 LET ws = (lim - fget("Fp", e)) / LOAD("pfee")
309 IF ws * LOAD("pfee") <= pget(e) THEN GOTO 311
310 LET ws = pget(e) / LOAD("pfee")
311 LET pay = ws * LOAD("pfee")
312 IF pay == 0 THEN GOTO 400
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
85 IF LOAD("rh_" + t) > h + LOAD("grace") THEN GOTO 900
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
20 DIM P, W, TW, amt, mx, cp as Uint64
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
150 LET amt = P / TW * W + P % TW * W / TW
155 LET cp = LOAD("cap")
157 IF 100 / LOAD("nc" + ITOA(e)) <= cp THEN GOTO 160
158 LET cp = 100 / LOAD("nc" + ITOA(e))
160 LET mx = P * cp / 100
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
75 IF BLOCK_HEIGHT() < (e + 7) * LOAD("epochlen") + LOAD("grace") THEN GOTO 80
77 LET s = cur + 1
80 STORE("P" + ITOA(e), 0)
85 fadd("Fo", e, left)
90 IF spread(s, left, "Fr") != 0 THEN GOTO 900
95 RETURN 0
900 RETURN 1
End Function

Function Sunset(e Uint64) Uint64
10 DIM left as Uint64
20 IF DEROVALUE() != 0 THEN GOTO 900
30 IF LOAD("owner") != SIGNER() THEN GOTO 900
40 IF BLOCK_HEIGHT() < (e + 5) * LOAD("epochlen") + LOAD("grace") THEN GOTO 900
50 IF LOAD("lastc") + LOAD("dorm") > BLOCK_HEIGHT() / LOAD("epochlen") THEN GOTO 900
60 LET left = pget(e)
70 IF left == 0 THEN GOTO 900
80 STORE("P" + ITOA(e), 0)
90 fadd("Fz", e, left)
100 STORE("outZ", LOAD("outZ") + left)
110 SEND_DERO_TO_ADDRESS(SIGNER(), left)
120 RETURN 0
900 RETURN 1
End Function

Function Stage(h Uint64, i Uint64, hx String) Uint64
10 IF DEROVALUE() != 0 THEN GOTO 900
20 IF IS_ADDRESS_VALID(SIGNER()) == 0 THEN GOTO 900
30 IF i >= 64 THEN GOTO 900
40 IF EXISTS("pr" + ITOA(h)) == 1 THEN GOTO 900
50 STORE("x" + ITOA(h) + "_" + mytag() + "_" + ITOA(i), HEXDECODE(hx))
60 RETURN 0
900 RETURN 1
End Function

Function DropStage(h Uint64, i Uint64) Uint64
10 DIM k as String
20 IF DEROVALUE() != 0 THEN GOTO 900
30 IF IS_ADDRESS_VALID(SIGNER()) == 0 THEN GOTO 900
40 LET k = "x" + ITOA(h) + "_" + mytag() + "_" + ITOA(i)
50 IF EXISTS(k) == 0 THEN GOTO 900
60 DELETE(k)
70 RETURN 0
900 RETURN 1
End Function

Function ProveS(h Uint64, ntx Uint64, n Uint64, par Uint64) Uint64
10 DIM k, b, id as String
20 DIM i as Uint64
30 IF DEROVALUE() != 0 THEN GOTO 900
40 IF EXISTS("pr" + ITOA(h)) == 1 THEN GOTO 900
50 IF n == 0 || n > 64 || par > 1 THEN GOTO 900
60 IF par == 1 THEN GOTO 90
70 IF h >= BLOCK_HEIGHT() THEN GOTO 900
75 IF EXISTS("b" + ITOA(h)) == 0 THEN GOTO 900
80 LET id = LOAD("b" + ITOA(h))
85 GOTO 100
90 IF EXISTS("tip" + ITOA(h + 1)) == 0 THEN GOTO 900
95 LET id = LOAD("tip" + ITOA(h + 1))
100 LET k = "x" + ITOA(h) + "_" + mytag() + "_"
110 LET b = ""
120 LET i = 0
130 IF i >= n THEN GOTO 170
140 LET b = b + LOAD(k + ITOA(i))
145 DELETE(k + ITOA(i))
150 LET i = i + 1
160 GOTO 130
170 IF pproc(h, b, ntx, id) != 0 THEN GOTO 900
220 RETURN 0
900 RETURN 1
End Function

Function MakeWhole(e Uint64, x String) Uint64
10 DIM k as String
20 IF DEROVALUE() == 0 THEN GOTO 900
30 LET k = ITOA(e) + "_" + x
40 IF EXISTS("W" + k) == 0 THEN GOTO 900
50 IF EXISTS("mw" + k) == 1 THEN GOTO 70
60 STORE("mw" + k, 0)
65 STORE("mp" + k, 0)
70 IF DEROVALUE() > 10000000000000 - LOAD("mw" + k) THEN GOTO 900
80 STORE("mw" + k, LOAD("mw" + k) + DEROVALUE())
90 STORE("inM", LOAD("inM") + DEROVALUE())
100 RETURN 0
900 RETURN 1
End Function

Function ClaimMW(e Uint64) Uint64
10 DIM t, k as String
20 DIM a as Uint64
30 IF DEROVALUE() != 0 THEN GOTO 900
40 LET t = mytag()
50 IF EXISTS("tag_" + t) == 0 THEN GOTO 900
60 IF LOAD("tag_" + t) != SIGNER() THEN GOTO 900
70 LET k = ITOA(e) + "_" + t
80 IF EXISTS("mw" + k) == 0 THEN GOTO 900
90 LET a = LOAD("mw" + k) - LOAD("mp" + k)
100 IF a == 0 THEN GOTO 900
110 STORE("mp" + k, LOAD("mw" + k))
120 STORE("outM", LOAD("outM") + a)
130 SEND_DERO_TO_ADDRESS(SIGNER(), a)
140 RETURN 0
900 RETURN 1
End Function
