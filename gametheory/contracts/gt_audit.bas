/* gt_audit.bas -- R32a "audit bounty": pay for independent detection, DVM-BASIC. R33: audit fixes GT-A01..A17. v3.3 (R34).
   v3 (R34 W34-3): fixes GA34-01..07 of the R34 audit (the R33 source is frozen in gametheory/contracts/r33/).
   v3.1 (R34 re-audit loop 1): fixes GA34R-01 (carry was owner-capturable) and GA34R-02 (efee 0 made squats free).
   v3.2 (R34 re-audit loop 2, D-GT-41): fixes RR2-01 for the full fill: each round has its own entry fee
     efee_r = max(efee, ceil(bounty / maxn)), stored at Post as p+efee; Enter charges and burns efee_r.
   v3.3 (R34 r3 re-audit 1, RA1-01, decision option b): the partial-fill residual R1 is accepted, bounded and made
     explicit on chain: Post stores the guaranteed share p+gs = floor(bounty / maxn). The quoted share of a round is
     p+gs, never floor(bounty / n) at the time of entry. Payouts, fees and windows are unchanged from v3.2.
   GAME. The sponsor (owner) posts round a asking auditors for a deterministic digest over public chain data:
   (task, from, upto). The contract never interprets the task. An answer is exactly 64 lower-case hex characters
   (a 32-byte digest; v3 GA34-04: a fixed length makes every commit open to exactly one answer).
   COMMITS (gametheory/contracts/gt_audit_commit.md; v3 binds the round a):
     sponsor (Post):  HEX(SHA256(answer + ":" + ITOA(a) + ":" + salt))
     auditor (Enter): HEX(SHA256(answer + ":" + ITOA(a) + ":" + salt + ":" + ADDRESS_STRING(SIGNER())))
   Commits and answers must be lower-case hex (HEX(HEXDECODE(x)) == x), else the call reverts.
   WINDOWS (v3 GA34-01: the sponsor reveals BEFORE any auditor answer is public). t = start + commitw.
     Enter          start <= h <= t           deposit = bond + efee_r (efee_r >= 1 is non-refundable, burned)
     RevealSponsor  t < h <= t + revealw
     Reveal         t + revealw < h <= t + 2 * revealw
     Settle         h > t + 2 * revealw, by anyone, once.
   SETTLE (nr = auditors who revealed, m = revealers whose answer equals the sponsor's, nd = nr - m):
   (0) nr == 0 (nobody revealed, or nobody entered): the sponsor learned nothing, so the round's bounty goes back
       to the sponsor (sb, Reclaim at once).
   (1) the sponsor revealed: the m matching auditors split pool = bounty * m / nr equally and get their bond back;
       the nd dissenters get their bond back (R33 A04: a minority is never slashed) and disp = 1 (the public
       detection signal, with nd and m stored); the dissent portion bounty - pool and the rounding are burned.
       m == 0: the whole bounty is burned. A dispute never returns the bounty to the sponsor (GA34-01 b).
   (2) the sponsor did not reveal (withheld): every auditor who revealed splits the whole bounty and gets its bond
       back (GA34-01 a: withholding never saves the sponsor the bounty).
   Every non-revealer forfeits its bond, and it is burned (GA34-02: silent entrants are never refunded).
   BURN (v3.1 GA34R-01). Every unpaid amount (efees, forfeited bonds, the dissent portion, an unmatched bounty,
   rounding) is added to "burned": a counter of DERO the SC keeps for ever. No entrypoint spends it: Post takes
   its bounty only from its own deposit (DEROVALUE() >= 1; there is no carry), Withdraw pays only q+cr and Reclaim
   only p+sb. v3 sent these amounts to a carry that the owner's next Post could spend; the owner's own entrants,
   filling a carry-only round with an answer only the owner knew, took it all back (re-audit GA34R-01).
   INCENTIVES: exactly what dvm/r34r3_gt_audit_test.go proves (b = bounty, M = maxn, nr = revealers, e = efee_r).
   Every paid share is floor(b / nr) (path 1: floor(floor(b * m / nr) / m); path 2: b / nr).
   (I1) Cash: the sponsor never takes the bounty back as cash once anyone revealed: withholding (2), a Sybil dispute
        (1) and a wrong answer matched by its own entrants (1) all leave the unpaid part burned (GA34-01, GA34R-01).
   (I2) Full fill (RR2-01): if k own entrants complete the round (nr = M revealers), each takes floor(b / M) <= e, so the
        sponsor's net cost is >= b (measured: maxn 16, b 100,000, 4 honest + 12 own: cost 100,000, v3.1 37,000).
   (I3) Honest net: an auditor that matches nets floor(b / nr) - e, which is >= 0 iff nr * e <= b. With efee <= b/M
        and M dividing b this holds for every nr <= M (0 at nr = M); otherwise a full round can net -1 (rounding)
        or less (an owner efee above b/M).
   (I4) Guaranteed share (v3.3): every paid share is >= gs = floor(b / M) whatever the sponsor adds (nr <= n <= M),
        so an auditor that matches nets >= gs - e; that is the figure to quote, and a sponsor fill cannot push a
        paid auditor below it.
   NOT closed by v3.2 (measured residuals, stated, not claimed away):
   (R1) Partial fill: k own entrants with h other revealers and h + k < M take floor(b/(h+k)) > e each, so the
        sponsor saves k * (floor(b/(h+k)) - e) <= b * (1 - sqrt(h/M))^2 (analytic bound, checked for every k at h 4
        and h 1). Measured at M 16, b 100,000: h 4 -> at most 25,000 (k 4; v3.1 63,000 at k 12, loop-2 PoC);
        h 1 -> at most 56,250 (k 3; v3.1 model 81,000 at k 9). It is paid by the honest
        auditors' smaller shares (never below gs, I4). Any rule that pays an honest auditor more than its fee pays a
        sponsor entrant the same (the slots are indistinguishable): the saving is exactly k * v(h + k), where v(n) is
        the net of one paid revealer at nr = n, so it cannot be zero while honest entry is profitable, and a rule
        that lowers the saving for some h must lower v(n) for some n (v3.2's v(n) = floor(b/n) - e is not dominated).
        RA1-01 asked for option (a) (fee escrowed and charged by the final nr) or (b) (accept R1, quote floor(b/M));
        v3.3 takes (b): (a) only moves along the same saving-versus-honest-net trade-off. Proved for every h and k at
        M 16 by TestR34R3RA1PartialFillBounded (dvm/r34r3_ra1_fix_test.go).
   (R2) Wrong answer: the same k * (floor(b/nr) - e) gain, and each honest auditor then gets only its bond (it loses
        e; v3.2 raises that loss from efee to efee_r). The round is public: disp = 1, nd = the honest count.
   (R3) Dispute signal (RR2-02): one junk revealer sets disp = 1 on an agreed round for e (v3.2: ceil(b/M), v3.1:
        efee) and burns floor(b/nr) of the matchers' pool. disp alone carries no information against an adversary:
        read nd against nr (p+nd, p+nw) and re-derive the answer off-chain before acting on a dispute.
   (R4) Censorship: a sponsor that produces EVERY block of the auditor window can censor all reveals, read the
        answers in the mempool and take path (0) (its own bounty back; forfeited bonds are burned, not paid to it).
        RR2-03 (code-read, not testable in the simulator): an entrant that produces every block of the sponsor
        window can censor RevealSponsor and force path (2) (every revealer paid, lazy ones included). Size commitw
        and revealw over many block producers; both reveal windows depend on it.
   (R5) Collusion where every auditor repeats a wrong sponsor answer; a squatter can exclude honest auditors from
        one round (no profit). A junk or silent squat costs maxn * e + fees, burned (GA34R-02); a squat that reveals
        the CORRECT answer is paid back its share, so it costs only maxn * (e_r - gs) <= maxn atomic units (0 when
        maxn divides the bounty; RA2-01, stated residual, low). A lazy entrant is paid when the sponsor withholds.
   NO TIMEOUT (v3 GA34-03): a round is resolved only by Settle (permissionless, O(n), n <= 32: gas measured in
   dvm/r34_v3_audit_prize_test.go and, for v3.2, dvm/r34r3_gt_audit_test.go), so no timeout action can pre-empt or change the settled outcome.
   SweepAsset (GA34-05): the owner may send itself any non-DERO asset sent to the SC by mistake (the contract
   holds no asset of its own); DERO can never be swept.
   SIGNER() is known only at ring size 2. Initialize runs once and never for an anonymous signer (R33 A01/A12);
   an entrypoint that expects no DERO refuses one (A13).
   STORED KEYS. Global: owner, bond, efee (>= 1, the floor of every efee_r), commitw, revealw, maxn (<= 32), frozen,
   na (rounds posted), burned (never spent).
   Round p = "a" + ITOA(a) + "_": p+task, p+from, p+upto, p+fund, p+bounty (= fund), p+efee (efee_r), p+gs
   (guaranteed share, v3.3), p+sc, p+start,
   p+n, p+in<signer>, p+nr, p+k<answer> (revealed count per answer), p+sa (sponsor answer, only if revealed),
   p+st (settled), p+mode (0/1/2 as above), p+win (sponsor answer if m > 0 on path 1, else ""), p+nw (paid
   auditors: m on path 1, nr on path 2), p+nd, p+disp, p+pool, p+share, p+rem, p+forf, p+sb, p+sbx.
   Entrant q = p + ITOA(j) + "_": q+who, q+c, q+v, q+ans (only if revealed), q+cr (credit), q+x (withdrawn).
   Return 0 = success; any other value reverts.
*/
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
90 RETURN 0
900 RETURN 1
End Function

Function SetParams(bond Uint64, commitw Uint64, revealw Uint64, maxn Uint64) Uint64
10 IF LOAD("owner") != SIGNER() THEN GOTO 900
20 IF LOAD("frozen") != 0 THEN GOTO 900
25 IF DEROVALUE() != 0 THEN GOTO 900
30 IF bond == 0 || commitw == 0 || revealw == 0 THEN GOTO 900
35 IF bond > 1000000000000 || commitw > 1000000 || revealw > 1000000 THEN GOTO 900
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
165 LET e = (DEROVALUE() + LOAD("maxn") - 1) / LOAD("maxn")
170 IF e >= LOAD("efee") THEN GOTO 177
175 LET e = LOAD("efee")
177 STORE(p + "efee", e)
178 STORE(p + "gs", DEROVALUE() / LOAD("maxn"))
180 STORE(p + "sc", commit)
190 STORE(p + "start", BLOCK_HEIGHT())
200 STORE(p + "n", 0)
205 STORE(p + "nr", 0)
210 STORE(p + "st", 0)
214 STORE(p + "sb", 0)
216 STORE(p + "sbx", 0)
220 STORE("na", a + 1)
230 RETURN 0
900 RETURN 1
End Function

Function Enter(a Uint64, commit String) Uint64
10 DIM n as Uint64
20 DIM p, q as String
30 IF a >= LOAD("na") THEN GOTO 900
40 IF IS_ADDRESS_VALID(SIGNER()) == 0 THEN GOTO 900
50 IF SIGNER() == LOAD("owner") THEN GOTO 900
60 LET p = "a" + ITOA(a) + "_"
70 IF BLOCK_HEIGHT() > LOAD(p + "start") + LOAD("commitw") THEN GOTO 900
80 IF DEROVALUE() != LOAD("bond") + LOAD(p + "efee") THEN GOTO 900
90 LET n = LOAD(p + "n")
100 IF n >= LOAD("maxn") THEN GOTO 900
110 IF EXISTS(p + "in" + SIGNER()) == 1 THEN GOTO 900
120 IF STRLEN(commit) != 64 THEN GOTO 900
125 IF HEX(HEXDECODE(commit)) != commit THEN GOTO 900
130 LET q = p + ITOA(n) + "_"
140 STORE(q + "who", SIGNER())
150 STORE(q + "c", commit)
160 STORE(q + "v", 0)
170 STORE(q + "cr", 0)
180 STORE(q + "x", 0)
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
