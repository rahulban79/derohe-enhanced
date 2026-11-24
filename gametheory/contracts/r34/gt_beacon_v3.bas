// gt_beacon v3 (R34 GT-B47): every design note and comment is in gametheory/contracts/gt_beacon.md
Function Initialize() Uint64
10 IF EXISTS("owner") == 1 THEN GOTO 900
20 IF IS_ADDRESS_VALID(SIGNER()) == 0 THEN GOTO 900
30 IF DEROVALUE() != 0 THEN GOTO 900
40 STORE("owner", SIGNER())
50 STORE("nameHdr", "DERO game-theory suite beacon")
60 STORE("descrHdr", "Verified-mining pool and game contracts: SCIDs, rules, measured figures with height ranges, how to join. Measured past figures only; no promised returns.")
70 STORE("iconURLHdr", "")
80 STORE("nent", 0)
90 STORE("nsub", 0)
95 STORE("ver", 3)
100 RETURN 0
900 RETURN 1
End Function

Function Publish(k String, v String, from Uint64, upto Uint64) Uint64
10 DIM r as String
15 IF DEROVALUE() != 0 THEN GOTO 900
20 IF LOAD("owner") != SIGNER() THEN GOTO 900
30 IF STRLEN(k) == 0 THEN GOTO 900
40 IF STRLEN(k) > 32 THEN GOTO 900
45 IF STRLEN(v) == 0 THEN GOTO 900
50 IF STRLEN(v) > 512 THEN GOTO 900
60 IF from > upto THEN GOTO 900
70 IF upto > BLOCK_HEIGHT() THEN GOTO 900
75 LET r = ITOA(from) + "-" + ITOA(upto)
80 IF EXISTS("v_" + k) == 1 THEN GOTO 94
90 STORE("nent", LOAD("nent") + 1)
92 STORE("n_" + k, 0)
93 GOTO 100
94 IF upto < LOAD("u_" + k) THEN GOTO 900
95 IF LOAD("v_" + k) == v && LOAD("r_" + k) == r THEN GOTO 900
96 STORE("n_" + k, LOAD("n_" + k) + 1)
98 STORE("o" + ITOA(LOAD("n_" + k)) + "_" + k, LOAD("r_" + k) + " | " + ITOA(LOAD("h_" + k)) + " | " + LOAD("v_" + k))
100 STORE("v_" + k, v)
110 STORE("r_" + k, r)
115 STORE("u_" + k, upto)
120 STORE("h_" + k, BLOCK_HEIGHT())
130 RETURN 0
900 RETURN 1
End Function

Function Subscribe() Uint64
10 DIM s as String
20 IF DEROVALUE() != 0 THEN GOTO 900
30 IF IS_ADDRESS_VALID(SIGNER()) == 0 THEN GOTO 900
40 LET s = "sub_" + HEX(SHA3256(SCID() + SIGNER()))
50 IF EXISTS(s) == 1 THEN GOTO 900
60 STORE(s, BLOCK_HEIGHT())
70 STORE("nsub", LOAD("nsub") + 1)
80 RETURN 0
900 RETURN 1
End Function

Function Unsubscribe() Uint64
10 DIM s as String
20 IF DEROVALUE() != 0 THEN GOTO 900
30 LET s = "sub_" + HEX(SHA3256(SCID() + SIGNER()))
40 IF EXISTS(s) == 0 THEN GOTO 900
50 DELETE(s)
60 STORE("nsub", LOAD("nsub") - 1)
70 RETURN 0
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

Function Cancel() Uint64
10 IF DEROVALUE() != 0 THEN GOTO 900
20 IF LOAD("owner") != SIGNER() THEN GOTO 900
30 IF EXISTS("pend") == 0 THEN GOTO 900
40 DELETE("pend")
50 RETURN 0
900 RETURN 1
End Function

Function Accept() Uint64
10 IF DEROVALUE() != 0 THEN GOTO 900
20 IF EXISTS("pend") == 0 THEN GOTO 900
30 IF LOAD("pend") != SIGNER() THEN GOTO 900
40 STORE("owner", SIGNER())
50 DELETE("pend")
60 RETURN 0
900 RETURN 1
End Function

Function SetHdr(d String, i String) Uint64
10 IF DEROVALUE() != 0 THEN GOTO 900
20 IF LOAD("owner") != SIGNER() THEN GOTO 900
30 IF STRLEN(d) == 0 THEN GOTO 900
40 IF STRLEN(d) > 256 THEN GOTO 900
50 IF STRLEN(i) > 256 THEN GOTO 900
60 STORE("descrHdr", d)
70 STORE("iconURLHdr", i)
80 RETURN 0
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
