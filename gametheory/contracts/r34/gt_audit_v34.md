# gt_audit_v34.bas: design notes and comments (gt_audit v3.4)

R34 closure (child rft GT-B41, GT-B50, GT-B59, GT-B80, GT-B83; closure round 2: audit round 3, AUD3-01..05). gt_audit v3.4 is a NEW source and a NEW SCID:
`gametheory/contracts/gt_audit.bas` (v3.3) is the code installed on mainnet and stays byte-identical. v3.4 carries no
comment at all (GT-B80, D-GT-44): one `//` pointer line, every note is here. A DVM comment costs nothing at run time
but its bytes are part of the install SCDATA and are charged as storage gas. Measured by
`dvm/r34_install_cap_test.go` TestR34InstallCapEveryContract: v3.4 13,993 of 20,000 install storage gas (70.0 %,
6,007 headroom, 13,863 bytes, target <= 15,000) against v3.3's 17,534 (87.7 %), although v3.4 adds the PoW gate (11
functions) and the owner transfer (2 functions, audit round 1 AUD1-08). Before audit round 1: 12,749; before audit
round 2: 13,356; before audit round 3: 13,890 (13,760 bytes; the AUD3-02 and AUD3-05 lines add 103 bytes).

Statements: every v3.3 function except Initialize, Post, Enter and SetParams is byte-identical in v3.4
(`dvm/r34_gt_audit_v34_test.go` TestR34V34UnchangedPaths; `harness/kat/test_gt_audit_v34_r34.py` A1), so the v3.3
regression suite (TestR34R3Port*, TestR34R3RA*) still describes RevealSponsor, Reveal, Settle, Withdraw, Reclaim,
SweepAsset, SetFees and Freeze. SetParams differs from v3.3 only in the window minimums (AUD2-05) and the bond-lock
bound (AUD3-05); the same test compares it with v3.3's lines 30 and 35 rewritten.

## What changed from v3.3

| line | v3.3 | v3.4 | row |
|---|---|---|---|
| Post 165-178 | `e_r = max(efee, ceil(b / maxn))`, `gs = floor(b / maxn)` | `gs = floor(b / maxn)`, `e_r = gs + efee` | GT-B41 (RA2-01), GT-B50 (RA1-03) |
| Post 179 | - | `p+pw = pw` (the PoW gate, snapshot per round) | GT-B83 |
| Enter 126-128, 185 | - | when `p+pw > 0`: the signer's proven-work credits must be `>= p+pw`; stored as `q+wc` | GT-B83 |
| Initialize 82-88 | - | `pw 0` (off), `pwin 400`, `mcount 10`, `maxtx 280`, `np 0`, `ver 34` | GT-B83 |
| new | - | SetWork, SetMcount, Anchor, Work, WorkParent, wproc, wcred, wget, isfinal, hexh, hx2 | GT-B83 |
| header | 8,895-byte `/* */` block | this file | GT-B80, GT-B59 |
| SetWork 30 | - | `pw <= pwin * (mcount - 1)` (3,600 at pwin 400, mcount 10; was 1,000,000) | AUD1-01 |
| SetMcount 45 | - | refused while `pw != 0` (the SetWork bound cannot move under a set gate) | AUD1-01 |
| wproc 235 | - | a miniblock whose version nibble is not 1 refuses the proof | AUD1-07 |
| new | - | Transfer, Accept (gt_beacon.bas two-step owner transfer, byte for byte) | AUD1-08 |
| Enter 50 | `SIGNER() == LOAD("owner")` refused | `EXISTS("ow" + SIGNER())` refused: the owner AND every former owner | AUD2-01 |
| Accept 32-46 | gt_beacon's | refused while the newest round's windows are open; records `ow<key>`, `o<k>`, `no` | AUD2-01 |
| Initialize 87-90, Post 218 | - | `ow<owner>`, `o0`, `no 1`; each round's sponsor `p+own` | AUD2-01, AUD2-04 |
| Enter 127-135, wcred | tag computed in wcred | tag computed once in Enter, passed to `wcred(h, f)`; `t<tag>` binds a tag to its first gated key, another key refused | AUD2-02 |
| SetParams 30 | `commitw == 0 \|\| revealw == 0` | `commitw < 10 \|\| revealw < 10` (gt_attest v3's minimum) | AUD2-05 |
| SetParams 35-36 | `commitw, revealw <= 1,000,000` | each <= 100,000 and `commitw + 2 * revealw <= 100,000` (the bond lock) | AUD3-05 |
| Accept 41 | - | a key already in `ow<key>` becomes owner again without a new `o<k>` and without `no + 1` | AUD3-02 |

## GAME

The sponsor (owner) posts round a asking auditors for a deterministic digest over public chain data: (task, from,
upto). The contract never interprets the task. An answer is exactly 64 lower-case hex characters (a 32-byte digest;
v3 GA34-04: a fixed length makes every commit open to exactly one answer).

COMMITS (unchanged from v3.3, `gametheory/contracts/gt_audit_commit.md`; bound to the round a):

    sponsor (Post):  HEX(SHA256(answer + ":" + ITOA(a) + ":" + salt))
    auditor (Enter): HEX(SHA256(answer + ":" + ITOA(a) + ":" + salt + ":" + ADDRESS_STRING(SIGNER())))

Commits and answers must be lower-case hex (`HEX(HEXDECODE(x)) == x`), else the call reverts.

ANSWER BINDING (v3.4, audit round 1 AUD1-04). On v3.4 the `answer` committed and revealed by the sponsor and by every
auditor is NOT the task digest itself but the digest bound to the deployment and the round:

    answer = HEX(SHA256(digest + ":" + scid + ":" + ITOA(a)))      scid = the 64 lower-case hex SCID of this gt_audit

(`playbooks/gtlib.py audit_answer_v34`, used by `gt_cycle.audit_binder` for the sponsor, the auditors and the C1
check, and by `harness/gametheory/audit_verify.py bind_truth`). The contract only compares strings, so the rule is
enforced by the parties' tooling, not on chain; an auditor that does not apply it is a dissenter. Effect: a revealed
v3.4 answer is a one-way function of the digest, so it tells nothing about another deployment's or another round's
answer; a copier needs the digest itself, which v3.4 tooling never publishes. Two deployments with the same task and
the same salt hold different sponsor commits (TestR34CAuditR1AnswerBoundToDeployment: the copier of deployment 1's
reveal is a dissenter on deployment 2, bond only; the computing auditor is paid).

V3.3 RAW DIGESTS (AUD3-01: contract part ACCEPTED as a DVM limit, tooling FIXED; R4D-01..05 FIXED). Every gt_audit
before v3.4 (no stored "ver"; the live v3.3 is byte-identical, unchanged) publishes raw digests and keeps them on
chain for good, so a v3.4 round over a (task, from, upto) such a round has used is answered by a copier who binds the
public digest and never computes it. The v3.4 contract cannot refuse such a Post: the DVM reads only the executing
SC's storage (dvm/dvm_functions.go Load / EXISTS read DataKey{SCID: Chain_inputs.SCID}). Bound
(TestR34CAuditR3V33DigestUnlocksV34, v3.3 settled at 261, v3.4 posted at 5,000): the copier is paid exactly one
matcher's share plus its bond (60,000 = the computing auditor's 60,000), never more, disp 0, and conservation holds;
the loss is the sponsor's (it pays a key that did no work), never an honest auditor's; with several keys a copier can
take every slot for M * efee (the RA2-01 price).

Rule: never post on v3.4 a triple that ANY raw-digest gt_audit round has POSTED, revealed or not. A posted round can
make its digest public in four ways and only the first is the sponsor's a<k>_sa: an auditor's a<k>_<j>_ans when the
sponsor withholds (mode 2, R4D-01, TestR34DAuditR1V33AuditorAnsUnlocksV34), a reveal that lands later inside the v3.4
commit window (R4D-02, TestR34DAuditR1V33InFlightUnlocksV34: v3.4 posted at 206, v3.3 RevealSponsor at 221, the
copier enters at 222 and gets 60,000 = the computing auditor), and the argument of a late Reveal / RevealSponsor that
reverts and writes no storage (R4D-04, TestR34DAuditR1V33LateRevealNoStorage). Every case leaves a<k>_task / from /
upto, so the guard keys on those (`gtlib.audit_revealed_triples`: every posted round). The dumps those three tests
produce are `harness/runtime/r34d_audit_raw_digest_dumps.json` (each test checks it), and KAT A14 feeds them to the
guard.

Deployments (R4D-03). playbooks/gt_cycle.py `v33_revealed` reads, read-only, the runs named by `--audit-v33-run` and,
on mainnet, EVERY mainnet run under GT_HOME/runs with an audit SCID, skips a deployment whose stored ver is >= 34,
and refuses the Post unless all of `gtlib.RAW_DIGEST_AUDITS_MAINNET` were read: afca64cdafff (r32a-mainnet-ladder),
dea5d6bea280 (r33-audit-3c), 83414abe8c38 (r34-mainnet-v3, the live v3.3). The audit round checks the triple before
its Post (KAT IG4 in harness/kat/test_gt_integrate_r34c.py, A13, A14).

ACCEPTED R4D-04 residual (the collusion bound): a party that has COMPUTED a digest can publish it anywhere, off chain,
in a reverted tx to any SC, or in a raw-digest round it posts AFTER our v3.4 Post. No commit-reveal can stop a
computing party from sharing its answer (R5 below); a copier it feeds is paid at most one matcher's share plus its
bond (the bound tests above, 60,000 = the computing auditor), never more than an honest matcher, and conservation
holds.

Posted raw-digest triples, a dated snapshot, NOT exhaustive (the guard reads storage live at every Post): read-only
DERO.GetSC on the local node at height 7,930,647 (2026-11-20). afca64cdafff na 6: (1, 7909764, 7909793), (2, 7909819,
7909848), (1, 7910493, 7910522), (2, 7910554, 7910583), (1, 7911278, 7911307), (2, 7911335, 7911364).
dea5d6bea280 na 1: (3, 7919879, 7919879). 83414abe8c38 na 6: (1, 7927073, 7927102), (2, 7927150, 7927179), (3,
7928555, 7928555), (1, 7928604, 7928633), (3, 7930393, 7930393), (1, 7930443, 7930472). None may be posted on v3.4.

WINDOWS (unchanged order; the sponsor reveals BEFORE any auditor answer is public). t = start + commitw.
commitw and revealw are each >= 10 blocks (SetParams 30, AUD2-05; v3.3 accepts 1), each <= 100,000 and
commitw + 2 * revealw <= 100,000 (SetParams 35-36, AUD3-05).

MAXIMUM BOND LOCK (AUD3-05, FIXED). An entrant's bond is locked from Enter until Settle, which opens at
h > start + commitw + 2 * revealw; Withdraw needs st == 1. v3.3 accepts 1,000,000 per window, a lock of up to
3,000,000 blocks (about 640 days at 18.5 s per block). v3.4 bounds the lock to commitw + 2 * revealw <= 100,000
blocks (about 21 days at 18.5 s), and each window to 100,000 first, so the sum cannot wrap in Uint64
(TestR34CAuditR3WindowLockBound: v3.3 stores 1,000,000 / 1,000,000; v3.4 refuses 1,000,000 / 1,000,000, 100,001 / 10,
10 / 100,001, 99,980 / 11, 60,000 / 20,001, 33,334 / 33,334 and 10 / 2^63, stores 60,000 / 20,000, 99,980 / 10 and
10 / 49,995; at 10 / 49,995 Settle is refused at start + 100,000 and allowed at start + 100,001, then Withdraw pays;
the old line 35 and a missing line 36 each re-open the long lock). The same bound caps how long Accept waits for the
newest round (Accept 34). Windows are public and fixed before Freeze, so an auditor sees its lock before it pays.
Tooling: `gt_cycle.audit_windows_ok` also refuses to Enter when commitw + 2 * revealw > `AUDIT_MAX_LOCK` (100,000),
and setup refuses to send such a SetParams.

    Enter          start <= h <= t           deposit = bond + e_r (e_r is non-refundable, burned)
    RevealSponsor  t < h <= t + revealw
    Reveal         t + revealw < h <= t + 2 * revealw
    Settle         h > t + 2 * revealw, by anyone, once.

SETTLE (unchanged; nr = auditors who revealed, m = revealers whose answer equals the sponsor's, nd = nr - m):

0. nr == 0: the round's bounty goes back to the sponsor (sb, Reclaim).
1. the sponsor revealed: the m matching auditors split pool = b * m / nr equally and get their bond back; the nd
   dissenters get their bond back (never slashed) and disp = 1 with nd and m stored; the dissent portion and the
   rounding are burned. m == 0: the whole bounty is burned.
2. the sponsor did not reveal: every revealer splits the whole bounty and gets its bond back.

Every non-revealer forfeits its bond, burned.

BURN and FUNDING (wording corrected for GT-B50, the verifier's "carry-funded rounds" note). There is NO carry in v3.1
and later (v3.4 included): every unpaid amount is added to "burned", which no entrypoint spends. A round is funded
only by its own Post deposit (`DEROVALUE() >= 1`, `p+bounty = p+fund = DEROVALUE()`); nothing else can fund a round
(TestR34V34NoCarryKeysCounted: no carry key; a zero-deposit Post refused). The counts nr, nw, nd are counts of KEYS:
the sponsor's own keys (Sybil auditors) are counted exactly like independent auditors (same test: 2 honest + 2 own keys
give nr = nw = 4). Read a round by weight (harness/gametheory/auditor_identity.py), never by these counts.

## ENTRY FEE AND THE SLOT PRICE (GT-B41 RA2-01, GT-B50 RA1-03)

    gs  = floor(b / maxn)        (p+gs, unchanged meaning: every paid share is >= gs)
    e_r = gs + efee              (p+efee; efee >= 1 is the owner's slot price, SetFees before Freeze)

Invariants (b = bounty, M = maxn, nr = revealers, k = own keys), each measured in `dvm/r34_gt_audit_v34_test.go`:

- I1 (unchanged code) the sponsor never takes the bounty back as cash once anyone revealed.
- I2 full fill: k own keys completing the round (nr = M) cost the sponsor b + k * efee >= b
  (TestR34V34EfeeFloor: 4 honest + 12 own keys at b 100,001, efee 1,000: 112,001; v3.3: 100,013).
- I3 honest net at nr matching revealers: floor(b / nr) - gs - efee. It is >= -efee always, and exactly -efee in a
  full round, for every b (TestR34V34EfeeFloor: b 100,000 / 100,001 / 100,015 all -1,000; v3.3 gave 0 / -1 / -1, a
  rounding term unrelated to the owner's parameter: RA1-03 CONFIRMED on v3.3 and removed).
- I4 every paid share >= gs (unchanged; TestR34V34Random, 50 random rounds).
- RA2-01 squat: a squatter that knows the answer and takes all M slots pays exactly M * efee, burned
  (TestR34V34SquatPriced: 16,000 at M 16, efee 1,000 for b 100,000 and 100,001; v3.3: 0 and 16 atomic).

THE TRADE-OFF (stated, not claimed away). Slots are indistinguishable, so a squat that reveals the correct answer is
paid exactly like M honest auditors: its price IS the honest worst-case loss. v3.4 makes that one number explicit and
owner-set: efee is both the cost of each squatted slot and the most an honest auditor whose answer MATCHES the
sponsor's can lose in a round (in a full round). Under a wrong or lying sponsor an honest auditor dissents and loses
its whole entry fee e_r = gs + efee (R6 below, AUD1-03). The partial-fill residual R1 of v3.3 remains, slightly smaller: k own keys next to h honest
revealers save k * (floor(b / (h + k)) - gs - efee) (TestR34V34EfeeFloor: 21,000 at h 4, k 4, b 100,001; v3.3 24,996).
Sizing: pick efee so that M * efee is the exclusion price wanted and efee is an acceptable worst-case honest loss
(efee = 1 reproduces v3.3's 16-atomic squat price at M 16 and an honest worst case of -1).

## STATED LIMITS (DECIDED, GT-B50)

R3 / RR2-02 dispute signal. One junk revealer sets disp = 1 on an agreed round; the matchers' pool shrinks by
ceil(b / nr) and Settle burns floor(b / nr) + (b mod nr), up to nr - 2 atomic units above ceil(b / nr) (R3D-01,
E2-01: m = nr - 1 matchers, Settle 174 pool = floor(b * m / nr), 176 share = floor(pool / m) = floor(b / nr), 320
rem = b - share * m = floor(b / nr) + (b mod nr); the burn equals ceil(b / nr) only when b mod nr <= 1); it pays e_r
(v3.4: gs + efee) and gains nothing; nothing goes to the sponsor (TestR34V34DisputeSpoofBounded, both versions:
b 100,000 nr 4: share 25,000 instead of 33,333, 25,000 burned; b 100,001 nr 4: share 25,000, 25,001 burned;
b 100,002 nr 4: pool 75,001 (shrinks by 25,001 = ceil), 25,002 burned; b 100,003 nr 4: pool 75,002, 25,003 burned,
ceil(b / nr) 25,001). NOT fixed: the contract
cannot tell a junk dissent from an honest one, and the only rule that stops the burn (pay the matchers the whole
bounty) re-opens GA34-01 c: a sponsor with a WRONG answer matched by its own keys then takes the bounty back (same
test, a planted `pool = b` on v3.4: the sponsor's cost falls from 81,168 to 14,500). Readers use nd against nr and
re-derive the answer (harness/gametheory/audit_verify.py VERIFIED with junk_dissent).

R4 / RR2-03 censorship (PLAUSIBLE, not testable in the simulator: no block production). An entrant that produces
every block of the sponsor window can censor RevealSponsor and force path 2. Bound (TestR34V34SponsorCensorBounded):
the sponsor pays exactly b and nothing comes back; every revealer, lazy and censor included, gets floor(b / nr) +
bond, so the censor earns no more than any revealer; a late RevealSponsor is refused (the window is not reopened).
Mitigation is sizing: commitw and revealw over many block producers. A sponsor that produces every block of the
auditor window can likewise censor reveals and take path 0 (forfeited bonds are burned, not paid to it).

R5 collusion where every auditor repeats a wrong sponsor answer settles with disp 0: detected off chain by one honest
verifier (audit_verify COLLUDED-WRONG), not prevented.

R6 / AUD1-03 wrong sponsor (ACCEPTED). The real worst case for an honest auditor is -(floor(b / maxn) + efee) =
-(gs + efee), not -efee: a sponsor that reveals a wrong answer makes every honest revealer a dissenter, credited
exactly its bond (never slashed); the sponsor's own keys that committed the same wrong answer split
pool = b * m / nr (TestR34CAuditR1WrongSponsorHonestLoss, b 100,000 / 100,001 / 100,015 at maxn 16, efee 1,000: each
honest revealer nets exactly -7,250, the sponsor's key is paid 20,000 to 20,003, the sponsor's net cost 87,250 to
87,262). NOT fixed: refunding gs to dissenters when disp = 1 lowers the junk-dissent price of R3 from gs + efee to
efee, and the contract cannot tell an honest dissent from a junk one. Readers: audit_verify SPONSOR-WRONG /
DISPUTE-CORRECT; an auditor sizes its risk at gs + efee per round.

## PoW-GATED ENTER (GT-B83, D-GT-51/52)

Off by default (`pw = 0`). Ready for the first outside auditor: `SetWork(pw)` (owner, no DERO,
pw <= pwin * (mcount - 1) = 3,600, AUD1-01) may be called before or after Freeze; it applies to rounds posted afterwards, because Post stores `p+pw` and Enter reads the
round's own value (an auditor sees the gate before it pays; a round's gate never moves).

Identity = the gt_pool identity of D-GT-51/52 (harness/gametheory/auditor_identity.py): the tag of a key is the first
8 bytes of SHA3-256(SIGNER()) (`gt_pool.bas mytag`, the miner's `--game-tag`), and its credits are miniblocks the
chain proves carry that tag. The proof is the gt_pool v3 proof, ported apart from storage and the omissions the wproc
bullet lists:

- `Anchor()` stores `b<h> = BLID()`, the id of the block the call executes in (only main-chain blocks).
- `Work(h, hx, ntx)` accepts block h's bytes only if SHA3-256(bytes) equals the anchored id; `WorkParent(h, hx, ntx)`
  accepts the parent of a proven block h + 1 against its single tip. Each block once (`pr<h>`).
- `wproc` = `gt_pool.pproc` layout checks (varint tx count, `maxtx` 280, miniblock count `mcount`, one tip, every
  miniblock carries height h in its 5-byte height field), without the census, the pool weights, the prover fee or
  pproc 150 (the epoch grace, ACCEPTED R2D-03): an old block stays provable for ever, harmless because wcred reads
  only epochs e and e - 1 of a round's start, so a late proof of an old epoch never admits anyone to a later round
  (TestR34DAuditR2LateProofBounded: block 150 proven at height 1,000,000 credits w0_ with 9 and does not admit the
  key to a round posted at 1,000,001; a block of that round's epoch does); and WITHOUT the RA1-01 start anchor of
  gt_pool v4 pproc 115 (`IF q != 112 + hvl(h)`). R35 GT-B152 verdict (dvm/r35_contract_assurance_test.go
  TestR35AuditV34RA101ShiftedParse): RA1-01 CONFIRMED on v3.4 Work AND WorkParent: a miner of a whole 1-tx block
  gets the parse with claimed ntx 0 accepted, stores a fake tip (the walk-back to the true parent is refused for good,
  the true parse is refused because `pr<h>` is set) and gets 10 credits instead of the 9 a true block can give (the
  shifted window has no final miniblock). Impact while `pw = 0` (the installed default; SetWork has never been
  called on mainnet): none, credits are read only by a gated Enter. Before any GT-B83 round with `pw > 0` the fix is
  the v3.5 CANDIDATE gametheory/contracts/r35/gt_audit_v35.bas (wproc 115, the same test proves it refuses both
  shifted parses and keeps the true parses and the walk-back); it is NOT installed (a new generation is a user
  decision with the D-GT-37 re-audit);
  every NON-FINAL miniblock with a non-zero tag adds 1 to `w<e>_<tag>`, e = h / pwin (pwin = 400, the gt_pool epoch).
  Final (integrator) miniblocks never count. The varint and count bytes are compared with `hx2(x)` (two hex digits)
  instead of gt_pool's 512-character table T.
- Enter with `p+pw > 0`: `wcred(start)` = `w<e>_<tag> + w<e-1>_<tag>` with e = start / pwin, the round's epoch and
  the one before; it must be >= p+pw. Older credits are stale. Stored per entrant as `q+wc`.
- `SetMcount(n)` (owner, 1..10, before the first proof, never at heights >= 1,000,000) exists only for simulator chains
  with fewer miniblocks per block, as in gt_pool v3.

What it prices: an operator with C credits in a window can field at most floor(C / pw) identities in one round
(credits are per tag; splitting work over keys divides them). The bound is per TAG, so v3.4 binds each tag to ONE key
(AUD2-02): the first Enter that passes the gate with a tag stores `t<tag> = SIGNER()`, and a later gated Enter by a
different key with the same tag is refused (the gt_pool v3 Register rule `tag_<t>`). Without it two keys whose
SHA3-256 share the 8-byte tag (a birthday pair, about 2^32 key generations) shared one balance and both passed
(TestR34CAuditR2TagCollisionSharesCredits: on a 1-byte-tag mutation the colliding key is refused, the registered key
passes again in a later round; removing line 133 re-admits it). Squatting a tag someone else mines first needs a key
for that exact tag (a second preimage, about 2^64 work). An Enter with the gate off (pw 0) registers nothing.

SIZING pw (AUD1-01, AUD1-02, R2D-02). The window is epoch-ALIGNED, not sliding, and it is read AT THE ENTER, not at
the Post: a round posted at height s reads epochs e = s / pwin and e - 1 as they are PROVEN at the Enter height
(Enter 128, wcred). It covers the pwin blocks of epoch e - 1, the (s mod pwin) blocks of epoch e before the Post AND
the blocks of epoch e mined and proven after the Post, up to the last Enter height s + commitw (Enter 70). ACCEPTED
R2D-02: credits of epoch e keep growing during the commit window, so an operator who sees a round and its bounty can
mine or rent hashrate then to pass the gate; a per-tag snapshot at Post is impossible on chain (Post cannot enumerate
tags), and reading only completed epochs (e - 1, e - 2) would change the D-GT-51/52 window that gtlib.audit_v34_gate and
auditor_identity.py reproduce. Bound: work after s + commitw admits nobody, and floor(C / pw) per round still holds
(TestR34DAuditR2GateCountsCommitWindowWork: a round posted at 810 with A at 0 credits; A's block 815, proven at 816,
admits A at 820 with wc 9; B's block 832, proven at 833 with 9 credits, is refused at 833). Window skew
(TestR34CAuditR1GateWindowSkew: one block at 400 admits rounds posted at 800..1199, none
at 1200). Credits are NOT consumed: the same credits admit the tag to every round whose window holds them, so
floor(C / pw) is a per-round cap, not a cap across concurrent rounds (same test: 9 credits entered 8 rounds and stayed
9). The most ONE tag can hold in the complete previous epoch is pwin * (mcount - 1) = 400 * 9 = 3,600 (consensus:
10 miniblocks per block, one final); SetWork refuses more, so every allowed pw is attainable even for a round posted
at the first block of an epoch (TestR34CAuditR1SetWorkBound: 3,600 credits of epoch 2 enter a round posted at 1,200 at
pw 3,600; 3,601 / 7,200 / 7,201 / 1,000,000 refused; SetMcount refused while pw != 0). Size pw as a fraction of the
expected hashrate share of one honest auditor: a tag with share f of the network's non-final miniblocks holds about
f * 3,600 credits per epoch; set pw well under that (e.g. half), for the planned Post height, and knowing that
work can be bought after the round is public (R2D-02): the gate prices hashrate held in epochs e - 1 and e up to the
end of the commit window, not a history before the Post.

PROOF COST AND THE CHAIN REQUIREMENT (AUD2-03, ACCEPTED, DVM limit). Credits exist only for PROVEN blocks. A block h
is provable by `Work` only if an `Anchor` executed IN block h (`BLID()` is the executing block's id; the DVM has no
read of a past block id), or by `WorkParent` only if h + 1 is proven (it needs `tip<h+1>`, written by wproc 170). A
block k behind the newest anchor therefore costs k + 1 proofs, sequential txs (TestR34CAuditR2ProofChainCost: a block
5 behind the anchor costs 6 proofs, 8,608 storage; each proof 1,300..1,500 storage at small ntx, the first 1,431;
Work(150) refused without an anchor in 150, WorkParent(152) refused until 153 is proven). One 400-block epoch by chain
is about 575,000 storage units (about 5.75 DERO at 1 atomic unit per unit, plus 400 txs); the SetWork bound 3,600 is
reachable only with 400 proven blocks (9 credits each) inside epochs e - 1 and e of the round's start, e.g. one
whole epoch or any split between the two (R3D-02: 200 blocks of epoch 2 plus 200 of epoch 3 admit at pw 3,600 a
round posted at 1,500, 399 blocks are refused, TestR34DAuditR3PwMaxWithoutWholeEpoch); the cost is the same 400
proofs. The work is a public good: every tag in a proven block is credited, so the
first prover pays for the others. Keeper (REQUIRED whenever pw > 0, E2-02): a keeper that sends `Anchor()` in every
block (106 storage each, same test) makes each block directly provable by Work, with no chain; without it one block
above maxtx strands every unanchored block before it (BLOCK ABOVE maxtx CUTS THE CHAIN). Tooling: `gt_cycle.py --audit-work-depth` goes up to
800 (two epochs) and `--audit-pw` above `audit_work_reach(depth)` = 9 x (depth + 1) is refused before anything runs.

WHAT A CREDIT IS (AUD1-06, ACCEPTED, D-GT-51). A credit is a non-final miniblock that carries the key's tag
(Flags + Nonce[0], cmd/dero-miner game tag offset 32); the miniblock KeyHash (who mined it) is ignored, so credits
price HASHRATE, not a person: rented or third-party hashrate can mine any tag (TestR34CAuditR1CreditsFollowTag: 9
miniblocks under other KeyHashes credit the tag's key and nobody else). Taking over another key's credits needs a key
whose SHA3-256 starts with that 8-byte tag (about 2^64 work).

MINIBLOCK VERSION (AUD1-07, FIXED). Consensus accepts only miniblock version 1 (block/miniblock.go Deserialize). wproc
235 refuses a block whose miniblock version nibble is not 1, so a future miniblock version can never make final
miniblocks count; with the nibble fixed at 1 the isfinal list (21, 31, 61, 71, a1, b1, e1, f1, byte-identical to
gt_pool.bas) is exactly the bytes with the final bit 0x20 (TestR34CAuditR1MiniblockVersion: all 16 high nibbles,
versions 2, 0, 15 refused). The deployed gt_pool v3 keeps the unguarded list (its code is immutable). Measured: TestR34V34PowGateOn (pw 5: 5 credits in, 4
refused until WorkParent adds 1, 0 refused, epoch-0 credits stale at epoch 2), TestR34V34WorkGuards (unanchored,
tampered, h >= height, wrong ntx, ntx > maxtx, other height, DERO deposit, double proof, orphan parent: all refused),
TestR34V34GasBudget (Work with 9 distinct tags: compute 3,715,600 = 37.2 %, storage 1,447; gated Enter 627,000 /
317; Settle at maxn 32 3,507,400 / 514). AUD3-03 (FIXED): the gated-Enter figure had been 598,800 / 284, written
before the AUD2-02 tag registry (Enter 131-135), and the Work storage 1,451; both are now the measurement, and
TestR34V34GasBudget fails when this sentence differs from what it measures (v34SidecarGasCheck, which also refuses the
old sentence).

WORK AT maxtx (AUD1-05, ACCEPTED, measured). The block is passed as a hex String, charged as SCDATA at about one
storage unit per hex character. TestR34CAuditR1WorkMaxTxGas (mainnet base header, 9 distinct tags, blocks 150..153
proven in that order): ntx 127 storage 9,512, ntx 128 9,560, ntx 280 (maxtx) 19,289 of 20,000 (711 headroom,
compute 3,667,000 = 36.7 %); with the header grown by 63 bytes (every variable-width field before the tip at its
10-byte varint maximum: block major / minor / height, coinbase version / source / dest / type) 19,415 (585 headroom).
Storage also depends on state (R2D-01, FIXED): in that sequence the 9 w0_<tag> keys already exist when ntx 280 is
proven. WORST CASE (R2D-01) (fresh state: all 9 w<e>_<tag> keys new, mainnet height 7,930,647, ntx 280, header +63):
19,440 of 20,000 (560 headroom, 97.2 %); fresh at h 152 19,307 / 19,433 (header +0 / +63), at h 7,930,647 header +0
19,314, and at an 8-digit height (12,345,678) 19,440 (560 headroom). The rest of the parsed layout is fixed width
(one tip, 10 miniblocks of 48 bytes, 32-byte tx hashes), so the 20,000 cap admits every block of <= 280 txs. Every figure of
this paragraph, of PROOF COST and of the AUD1-05 row is re-measured by TestR34DAuditR2SidecarWorkFigures, which fails
when the sidecar differs from the run (r2dSidecarWork; the audited stale figures planted back are refused).
The prover pays the storage gas, about 0.19 DERO for a 280-tx proof at 1 atomic unit per storage unit.

BLOCK ABOVE maxtx CUTS THE CHAIN (E2-02, ACCEPTED, DVM limit). A block h with more than 280 txs is refused (wproc 30),
so tip<h> is never written (wproc 170 writes it only for a proven block) and WorkParent(h - 1) is refused (WorkParent 20).
Work(h - 1) needs b<h-1> (Work 30), and Anchor stores only b<BLOCK_HEIGHT()> (Anchor 20): no later Anchor can create it. So a block with
more than 280 txs is unprovable, and so is every block before it back to the newest block that executed its own
Anchor; no later Anchor reaches them, and their credits (9 per block) are lost to the gate. Consensus allows such a
block (config.STARGATE_HE_MAX_BLOCK_SIZE about 10.25 MiB, no tx-count cap), so anyone who gets more than 280 txs into
one block of epochs e - 1 / e can strand the unanchored blocks before it (PLAUSIBLE griefing, not run on a live chain).
NOT fixable in the contract: maxtx bounds the 20,000 storage gas (19,440 at 280, WORK AT maxtx). REQUIREMENT whenever
pw > 0: a keeper sends `Anchor()` in every block of epochs e - 1 and e (106 storage each), so every block of <= 280
txs is directly provable by Work and a big block strands nothing. `gt_cycle.py` (audit_work) stops the WorkParent
chain at a block above maxtx before any tx is built (event audit_work_cut, audit_work_cut_ok) and the Enter
path then warns with audit_gate_cut next to audit_gate_refused. Measured by TestR34EAuditE2OverMaxTxCutsChain
(blocks 158 (1 tx) <- 159 (281 txs) <- 160 (1 tx): 160 proven, 9 credits; WorkParent(159) and WorkParent(158)
refused; after an Anchor at 300, Work(158) refused; credits stay 9, 158's 9 lost; controls: with 159 at 280 txs all
three are proven, 27 credits, so the cut is exactly maxtx; with a keeper Anchor in 158, Work(158) passes next to the
cut, 18 credits, only 159's own 9 lost).

LOCK FACTOR (DECIDED). The identity weight of D-GT-51 is credits x (1 + min(1, s/S)) with the stake s held by gt_pool.
The DVM cannot read another SC's storage (dvm/dvm_functions.go:120-122: Load reads DataKey{SCID: Chain_inputs.SCID}, the
executing SC; EXISTS and STORE likewise), so the
on-chain gate uses credits with lock factor 1: the lower bound of the identity weight. A key the gate admits has
weight >= pw by the off-chain rule as well; a key with fewer credits whose stake would lift its weight to pw is refused
(conservative). auditor_identity.py reads v3.4's own credits as the source `audit-work` (lock factor 1) for a signer
that is not a gt_pool member. A stake held in gt_audit itself (lock-bonded gt_audit) stays deferred (D-GT-55).

## OWNER (AUD1-08 FIXED, AUD1-09 ACCEPTED)

`Transfer(a)` (owner, no DERO, a valid address) names the next owner as "pend"; `Accept()` by exactly that key makes
it the owner and deletes "pend" (Transfer is gt_beacon.bas's byte for byte; Accept is gt_beacon's plus the AUD2-01
lines 32, 34, 42, 44, 46 and the AUD3-02 line 41). The new owner holds every owner path (Post, SetWork, SetParams / SetFees before Freeze, RevealSponsor, Reclaim
of rounds the old owner posted, SweepAsset); the old owner holds none (TestR34CAuditR1OwnerTransfer).

Sponsor-side keys cannot audit (AUD2-01, FIXED). Before audit round 2 the Enter guard read the CURRENT owner, so a key
that entered a round and then Accepted was sponsor and paid entrant of the same round, and a former owner could Enter
(TestR34CAuditR2OwnerEntrantSameRound reproduces it on v3.4 with the two lines reverted). Now:
- every key that is or ever was the owner is refused by Enter (`ow<key>`, set by Initialize and by Accept);
- Accept is refused while the newest round's windows are open (h <= start + commitw + 2 * revealw of round na - 1;
  windows are frozen and rounds start in order, so no older round is open either): a round has ONE owner from Post to
  the end of its reveal window, and that owner is its sponsor `p+own` (stored by Post);
- the owner history is on chain: `o0` .. `o<no-1>`, each key ONCE, in the order it FIRST became owner; `no` counts
  distinct owners, not Accepts (AUD3-02, FIXED: Accept 41 skips the append for a key already in `ow<key>`; before it,
  Transfer(owner) + Accept(owner) gave o0 = o1 = owner, no 2, and owner -> next -> owner gave no 4, now 1 and 2;
  TestR34CAuditR3TransferToSelf, with line 41 removed the duplicates come back).
Residual (stated): a key that holds an entry of an EARLIER round when it Accepts keeps that entry, which it made as a
non-owner while another key was sponsor; and a pending owner may Enter while it is pending (Accept then waits for that
round's windows to end). Both are the same as a sponsor Sybil key (I2 / R1: own keys are counted like auditors), and
auditor_identity.py counts every owner ever (o<k>), the pending owner and every round's sponsor as sponsor-side (AUD2-04). Residual: a key lost BEFORE a
Transfer still strands the path-0 sponsor balances (sb) and stray assets; auditor funds never depend on the owner
(Settle and Withdraw are permissionless or entrant-keyed).

Stray assets (ACCEPTED, DVM limit). The DVM reads a deposited asset only by naming its 32-byte id (ASSETVALUE(asset),
dvm/dvm_functions.go dvm_assetvalue), so an entrypoint cannot refuse or refund an asset it does not know. Assets sent
with any call are kept and only the owner can sweep them (SweepAsset); DERO can never be swept (the zero id is
refused), so bonds and bounties are safe (TestR34CAuditR1StrayAsset). Do not send tokens to gt_audit.

## AUDIT ROUND 1 (AUD1-01..09)

| id | status | where | test |
|---|---|---|---|
| AUD1-01 SetWork above attainable | FIXED | SetWork 30, SetMcount 45 | TestR34CAuditR1SetWorkBound |
| AUD1-02 epoch-aligned window, credits not consumed | ACCEPTED (stated, SIZING pw) | wcred | TestR34CAuditR1GateWindowSkew |
| AUD1-03 wrong sponsor: honest loss gs + efee | ACCEPTED (R6) | Settle | TestR34CAuditR1WrongSponsorHonestLoss |
| AUD1-04 answers carry across deployments | FIXED (ANSWER BINDING, tooling) | gtlib / gt_cycle / audit_verify | TestR34CAuditR1AnswerBoundToDeployment |
| AUD1-05 Work at maxtx uses 96.4 % storage (97.2 % worst case, R2D-01) | ACCEPTED (measured, WORK AT maxtx) | Work, wproc | TestR34CAuditR1WorkMaxTxGas |
| AUD1-06 credits follow the tag | ACCEPTED (D-GT-51, WHAT A CREDIT IS) | wproc, wcred | TestR34CAuditR1CreditsFollowTag |
| AUD1-07 isfinal hard-codes version 1 | FIXED | wproc 235 | TestR34CAuditR1MiniblockVersion |
| AUD1-08 no owner rotation | FIXED | Transfer, Accept | TestR34CAuditR1OwnerTransfer |
| AUD1-09 stray assets go to the owner | ACCEPTED (DVM limit) | SweepAsset | TestR34CAuditR1StrayAsset |

Tests: `dvm/r34_gt_audit_v34_aud1_test.go` (registered in NEW_TESTS); static checks and planted defects:
`harness/kat/test_gt_audit_v34_r34.py` A11.

## AUDIT ROUND 2 (AUD2-01..05)

| id | status | where | test |
|---|---|---|---|
| AUD2-01 owner rotation makes the sponsor a paid entrant | FIXED | Enter 50, Accept 32-46, Initialize 87-90, Post 218 | TestR34CAuditR2OwnerEntrantSameRound |
| AUD2-02 colliding tags share one credit balance | FIXED | Enter 127-135 (t<tag>) | TestR34CAuditR2TagCollisionSharesCredits |
| AUD2-03 proof chain cost not stated | ACCEPTED (DVM limit, PROOF COST) | WorkParent, Anchor | TestR34CAuditR2ProofChainCost |
| AUD2-04 a former owner counted as external | FIXED (tooling, on-chain history) | auditor_identity.py | KAT A12 |
| AUD2-05 one-block windows | FIXED | SetParams 30 | TestR34CAuditR2WindowMinimums |

Tests: `dvm/r34_gt_audit_v34_aud2_test.go` (registered in NEW_TESTS); static checks and planted defects:
`harness/kat/test_gt_audit_v34_r34.py` A12.

## AUDIT ROUND 3 (AUD3-01..05)

| id | status | where | test |
|---|---|---|---|
| AUD3-01 a v3.3 raw digest answers a later v3.4 round | ACCEPTED (contract, DVM limit) / FIXED (tooling) | gt_cycle Post guard, gtlib.audit_revealed_triples (every posted triple, R4D) | TestR34CAuditR3V33DigestUnlocksV34, KAT IG4, A13 |
| AUD3-02 Transfer to self duplicates the owner history | FIXED | Accept 41 | TestR34CAuditR3TransferToSelf |
| AUD3-03 sidecar gas figure out of date | FIXED (measured, checked by the test) | this file, PoW-GATED ENTER | TestR34V34GasBudget (v34SidecarGasCheck) |
| AUD3-04 anonymous value-carrying calls that revert lose the value | ACCEPTED (DVM limit, CALLER VALUE) | every entrypoint but Post / Enter | TestR34CAuditR3AnonValueRefused, A13 |
| AUD3-05 windows lock a bond for up to 3,000,000 blocks | FIXED | SetParams 35-36 | TestR34CAuditR3WindowLockBound |

CALLER VALUE (AUD3-04, ACCEPTED, DVM limit). Send every call with DEROVALUE 0 unless it is Post or Enter; an anonymous
(ring > 2, zero signer) call that reverts loses any value sent. On chain a failed SC tx refunds through
dvm.ErrorRevert to the signer; for the all-zero signer that lookup fails and process_transaction_sc recovers it as
`is_zero_signer_revert` (blockchain/transaction_execute.go, sc_revert_log.go): the fee is kept and the value is
destroyed. The contract cannot refund: it never runs past its guard. Bound (TestR34CAuditR3AnonValueRefused): all 19
exported functions (Initialize included, the test checks the list is complete) refuse an anonymous call carrying 777 (Post and Enter with their full deposit) and each takes exactly
that zero-signer path (graviton not-found for the zero key's hash), with the SC balance, na, burned, np and the
round's n and st unchanged, so the contract never keeps any of it; with value 0 anonymous Anchor and Settle work.
Tooling: `gt_cycle.audit_value_refused` stops any gt_audit call other than Post / Enter that carries DERO before it
is built, and the playbook signs every call (ringsize 2), where a revert refunds.

Tests: `dvm/r34_gt_audit_v34_aud3_test.go` (registered in NEW_TESTS); static checks and planted defects:
`harness/kat/test_gt_audit_v34_r34.py` A13.

## INDEPENDENT AUDIT R4D (R4D-01..05)

| id | status | where | test |
|---|---|---|---|
| R4D-01 guard misses a v3.3 digest revealed only by an auditor (sponsor withheld) | FIXED (tooling: every posted triple) | gtlib.audit_revealed_triples | TestR34DAuditR1V33AuditorAnsUnlocksV34, KAT A14 |
| R4D-02 guard misses a v3.3 round posted but not yet revealed | FIXED (tooling: every posted triple) | gtlib.audit_revealed_triples, gt_cycle Post guard | TestR34DAuditR1V33InFlightUnlocksV34, KAT A14 |
| R4D-03 older raw-digest deployments not read | FIXED (every mainnet run read, RAW_DIGEST_AUDITS_MAINNET required) | gt_cycle.v33_revealed, gtlib.audit_runs | KAT A14, IG4 |
| R4D-04 digests in reverted reveal arguments | FIXED (posted rounds) / ACCEPTED residual (the collusion bound) | gtlib.audit_revealed_triples | TestR34DAuditR1V33LateRevealNoStorage, KAT A14 |
| R4D-05 triple list behind the chain | FIXED (dated, non-exhaustive snapshot at 7,930,647, all three deployments) | this file, V3.3 RAW DIGESTS | KAT A14 |

Tests: `dvm/r34_gt_audit_v34_aud4_test.go` (registered in NEW_TESTS); static checks and planted defects:
`harness/kat/test_gt_audit_v34_r34.py` A14.

## STORED KEYS

Global: owner, bond, efee (the slot price, >= 1), commitw, revealw, maxn (<= 32), frozen, na, burned, pw, pwin, mcount,
maxtx, np (proofs), ver (34), pend (a named next owner, between Transfer and Accept), ow<key> (1 for every key that is
or was owner), o<k> / no (the owner history, each key once), t<tag> (the key a tag is bound to); b<h> (anchors), pr<h>, tip<h>
(proofs), w<e>_<tag> (credits).
Round p = "a" + ITOA(a) + "_": as v3.3 (task, from, upto, fund, bounty, efee = e_r, gs, sc, start, n, in<signer>, nr,
k<answer>, sa, st, mode, win, nw, nd, disp, pool, share, rem, forf, sb, sbx) plus pw and own (the sponsor).
Entrant q = p + ITOA(j) + "_": who, c, v, ans, cr, x as v3.3, plus wc (credits at Enter; 0 when the gate is off).
Return 0 = success; any other value reverts.

## TOOLING (behind the version: default v3.3 everywhere)

- `playbooks/gtlib.py`: `AUDIT_SRC`, `audit_version(stringkeys)`, `audit_efee_r(b, maxn, efee, ver)`,
  `audit_v34_credits(blob, ntx, h, m)` (the wproc parse, version nibble included), `audit_v34_gate(stringkeys, a,
  tag)` (the wcred rule), `audit_pw_max(pwin, mcount)` (the SetWork bound), `audit_answer_v34(digest, scid, a)` (the
  answer binding).
- `playbooks/gt_cycle.py --audit-version 3.4 [--audit-pw N --audit-work-depth D]`: installs this source, refuses a run
  whose installed version differs, SetWork, proves work before Enter when the round's pw > 0 and skips a wallet the
  gate would refuse (an Enter that reverts only burns its fee); the Post postcondition checks e_r by the stored ver;
  `--audit-pw` is refused above `audit_pw_max()` (3,600) before anything runs and above the stored bound at setup;
  `audit_binder(ver, scid, a)` binds every committed / revealed / verified answer on v3.4.
- `harness/gametheory/audit_verify.py`: `bind_truth(truth, ver, scid, a)`; `verify(..., scid=)` (main passes the
  SCID); a v3.4 round without the SCID is UNVERIFIABLE, never compared unbound.
- `harness/gametheory/sizing.py`, `econsim.py`, `audit_verify.py`: the entry fee and the bounty floor by ver.
- `harness/gametheory/auditor_identity.py`: the `audit-work` credit source; `sponsor_keys` (owner, pend, o<k>,
  a<n>_own, `--owner-history FILE`) are ours, never external (AUD2-04); a v3.4 without the history ("no") and no
  `--owner-history` reads UNVERIFIABLE (independently_audited false); an audit-work row whose key is not `t<tag>` (or,
  without a registry, shares its tag with another signer) gets weight 0, source `tag-collision` (AUD2-02).
- `playbooks/gt_cycle.py`: `audit_windows_ok` refuses to Enter a gt_audit whose stored windows are below
  max(10, margin + 2) (AUD2-05) or whose bond lock commitw + 2 * revealw is above 100,000 (AUD3-05); `audit_work_reach(depth)`
  bounds `--audit-pw` (AUD2-03); `audit_value_refused` keeps DERO off every gt_audit call but Post / Enter (AUD3-04);
  `v33_revealed` refuses a v3.4 Post over a triple any raw-digest gt_audit posted, reading every mainnet one
  (AUD3-01, R4D-01..04, R4D-03).
- Sim pre-flight: `dvm/r34_gt_audit_v34_test.go` TestR34V34SimPreflight (the in-process DVM chain, the
  TestR34PoolV4SimPreflight precedent) writes `harness/runtime/gt_audit_v34_sim_preflight_20261120.json`, checked by
  `harness/kat/test_gt_audit_v34_r34.py` A7.

## INDEPENDENT AUDIT R2D (R2D-01..03)

| id | status | where | test |
|---|---|---|---|
| R2D-01 Work storage figures stale, maxtx worst case not the worst | FIXED (re-measured, checked by the test) | this file: WORK AT maxtx, PROOF COST, AUD1-05 row | TestR34DAuditR2SidecarWorkFigures, KAT A15 |
| R2D-02 the PoW gate counts work mined after the Post, inside the commit window | ACCEPTED (stated, SIZING pw) | Enter 70 / 128, wcred | TestR34DAuditR2GateCountsCommitWindowWork, KAT A15 |
| R2D-03 wproc drops pproc 150 (epoch grace) | ACCEPTED (stated, proof bullet) | wproc | TestR34DAuditR2LateProofBounded, KAT A15 |

Tests: `dvm/r34_gt_audit_v34_aud5_test.go` (registered in NEW_TESTS); static checks and planted defects:
`harness/kat/test_gt_audit_v34_r34.py` A15. No contract line changed in this round.

## INDEPENDENT AUDIT R3D (R3D-01..02)

| id | status | where | test |
|---|---|---|---|
| R3D-01 junk-dissent burn stated as floor(b / nr); the code burns floor(b / nr) + (b mod nr) (restated by E2-01) | FIXED (stated from measurement, checked by the test) | this file: R3 / RR2-02; Settle 174 / 320 | TestR34DAuditR3JunkBurnIsCeil, TestR34V34DisputeSpoofBounded (b 100,001), KAT A16 |
| R3D-02 pw 3,600 stated as reachable only by a whole proven epoch | FIXED (stated from measurement, checked by the test) | this file: PROOF COST; wcred 50 / 70, Enter 128-129 | TestR34DAuditR3PwMaxWithoutWholeEpoch, KAT A16 |

Tests: `dvm/r34_gt_audit_v34_aud6_test.go` (registered in NEW_TESTS); static checks and planted defects:
`harness/kat/test_gt_audit_v34_r34.py` A16. No contract line changed in this round.

## INDEPENDENT AUDIT R5D (R5D-01)

| id | status | where | test |
|---|---|---|---|
| R5D-01 gt_cycle.py --audit-work-depth help gave the pre-R2D-01 per-proof storage | FIXED (stated from measurement, checked by the test) | playbooks/gt_cycle.py --audit-work-depth help (cited by PROOF COST) | TestR34EAuditR5CycleHelpWorkFigures, KAT A17 |

The help now reads: each step is one tx of ~1,300-1,500 storage gas at small ntx (measured: first WorkParent 1,431, a
9-tag Work 1,447), up to 19,440 at ntx 280 (fresh-state worst). The three figures are the ones this file states
(PROOF COST, TestR34V34GasBudget sentence, WORK AT maxtx WORST CASE) and the test re-measures them.
Tests: `dvm/r34_gt_audit_v34_aud7_test.go` (registered in NEW_TESTS; it also keeps the auditor's overlap PoC
TestR34EAuditOverlapTransferConserve); static checks and planted defects: `harness/kat/test_gt_audit_v34_r34.py` A17.
No contract line changed in this round.

## INDEPENDENT AUDIT E2 (E2-01..02)

| id | status | where | test |
|---|---|---|---|
| E2-01 junk-dissent burn stated as ceil(b / nr); Settle burns floor(b / nr) + (b mod nr), the pool shrinks by ceil(b / nr) | FIXED (stated from measurement, checked by the test) | this file: R3 / RR2-02, R3D-01 row; Settle 174 / 176 / 320 | TestR34EAuditE2JunkBurnFloorPlusMod, TestR34DAuditR3JunkBurnIsCeil and TestR34V34DisputeSpoofBounded (b 100,002 / 100,003), KAT A18 |
| E2-02 a block above maxtx was said to leave its parent reachable by a later Anchor | ACCEPTED (stated, DVM limit; keeper REQUIRED when pw > 0; gt_cycle stops the chain) | this file: WORK AT maxtx, BLOCK ABOVE maxtx CUTS THE CHAIN, PROOF COST; wproc 30 / 170, Anchor 20, Work 30, WorkParent 20 (BASIC labels); playbooks/gt_cycle.py audit_work | TestR34EAuditE2OverMaxTxCutsChain, KAT A18 |

ACCEPTED E2-02: the cut cannot be removed in the contract, because maxtx = 280 bounds the 20,000 storage-gas cap (19,440
at 280); the bound is the keeper requirement, and the bounding test shows both the cut and its cure.
Tests: `dvm/r34_gt_audit_v34_aud8_test.go` (registered in NEW_TESTS); static checks and planted defects:
`harness/kat/test_gt_audit_v34_r34.py` A18. No contract line changed in this round.
