/* gt_beacon.bas v2 — R34 W34-2: discovery beacon for the game suite (dero-game-theory-rft §8.1 M6, §8.4; D-GT-22,
   GT-B26/GT-B28). v2 is a NEW contract (new SCID); the v1 source the R33 mainnet round installed is frozen in
   gametheory/contracts/r33/gt_beacon.bas.
   Pull-only outreach: the beacon is a public contract that interested users look up (explorers, DERO.GetSC, Gnomon,
   TELA/ART-NFA hosts read nameHdr/descrHdr/iconURLHdr); it never sends DERO to anyone.
   - The owner publishes entries: Publish(k, v, from, upto) stores v under k with the height range the figure was
     measured over (from, upto are the owner's statement; the contract checks only from <= upto <= the current
     height) and the publish height; only MEASURED figures belong here (each reproducible from block headers and
     DERO.GetSC over [from, upto]); no promised returns. Keys are 1..32 bytes, values 1..512 bytes (storage gas).
   - Append-only history (R34 BC-03): a key published again keeps its previous value, range and height as
     o<n>_<k> = "<v> | <from>-<upto> | <h>" (n_<k> = how many earlier versions exist), and its new range may not end
     before the previous one (u_<k>); an empty value is refused. v_<k>, r_<k>, h_<k> always hold the latest version.
   - Anyone may Subscribe() (an opt-in list) and Unsubscribe(). The list stores sub_<SHA3256 of the key>, not the key
     itself (R34 BC-04): a pseudonym, not anonymity (anyone can test a known key), and nsub counts identities, which
     cost one tx fee each, so it is not a measure of interest.
   - Ownership moves in two steps (R34 BC-05): the owner names a new owner with Transfer(address), which must then
     call Accept(); SetHdr updates descrHdr and iconURLHdr. nameHdr is fixed.
   - No DERO is ever held: every entrypoint refuses a DERO deposit (audit GT-A13). A non-DERO asset sent by mistake
     can only be returned by the owner with SweepAsset, which can never send DERO (R34 BC-01).
   Initialize runs once (GT-A01) and refuses an anonymous owner (GT-A12).
*/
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
95 STORE("ver", 2)
100 RETURN 0
900 RETURN 1
End Function

Function Publish(k String, v String, from Uint64, upto Uint64) Uint64
10 IF DEROVALUE() != 0 THEN GOTO 900
20 IF LOAD("owner") != SIGNER() THEN GOTO 900
30 IF STRLEN(k) == 0 THEN GOTO 900
40 IF STRLEN(k) > 32 THEN GOTO 900
45 IF STRLEN(v) == 0 THEN GOTO 900
50 IF STRLEN(v) > 512 THEN GOTO 900
60 IF from > upto THEN GOTO 900
70 IF upto > BLOCK_HEIGHT() THEN GOTO 900
80 IF EXISTS("v_" + k) == 1 THEN GOTO 94
90 STORE("nent", LOAD("nent") + 1)
92 STORE("n_" + k, 0)
93 GOTO 100
94 IF upto < LOAD("u_" + k) THEN GOTO 900
96 STORE("n_" + k, LOAD("n_" + k) + 1)
98 STORE("o" + ITOA(LOAD("n_" + k)) + "_" + k, LOAD("v_" + k) + " | " + LOAD("r_" + k) + " | " + ITOA(LOAD("h_" + k)))
100 STORE("v_" + k, v)
110 STORE("r_" + k, ITOA(from) + "-" + ITOA(upto))
115 STORE("u_" + k, upto)
120 STORE("h_" + k, BLOCK_HEIGHT())
130 RETURN 0
900 RETURN 1
End Function

Function Subscribe() Uint64
10 DIM s as String
20 IF DEROVALUE() != 0 THEN GOTO 900
30 IF IS_ADDRESS_VALID(SIGNER()) == 0 THEN GOTO 900
40 LET s = "sub_" + HEX(SHA3256(SIGNER()))
50 IF EXISTS(s) == 1 THEN GOTO 900
60 STORE(s, BLOCK_HEIGHT())
70 STORE("nsub", LOAD("nsub") + 1)
80 RETURN 0
900 RETURN 1
End Function

Function Unsubscribe() Uint64
10 DIM s as String
20 IF DEROVALUE() != 0 THEN GOTO 900
30 LET s = "sub_" + HEX(SHA3256(SIGNER()))
40 IF EXISTS(s) == 0 THEN GOTO 900
50 DELETE(s)
60 STORE("nsub", LOAD("nsub") - 1)
70 RETURN 0
900 RETURN 1
End Function

// step 1 of an ownership move: the owner names the next owner (a DERO address string)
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

// step 2: the named key accepts and becomes the owner
Function Accept() Uint64
10 IF DEROVALUE() != 0 THEN GOTO 900
20 IF EXISTS("pend") == 0 THEN GOTO 900
30 IF LOAD("pend") != SIGNER() THEN GOTO 900
40 STORE("owner", SIGNER())
50 DELETE("pend")
60 RETURN 0
900 RETURN 1
End Function

// the owner updates the description (1..256 bytes) and the icon URL (0..256 bytes) headers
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

// the owner returns a non-DERO asset sent by mistake (asset: 64 hex digits); DERO can never be swept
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
