# gt_audit.bas commit formulas (R32a; v3 since R34)

The commits are hashed over the exact bytes of the strings below. There is no padding and no encoding other than
UTF-8. `:` is the single byte 0x3a. The result is the lowercase hex of the 32-byte SHA-256 digest, so it is 64
characters long. In the contract, `HEX(SHA256(s))` is `hex.EncodeToString(sha256.Sum256([]byte(s)))`
(dvm/dvm_functions.go `dvm_sha256`, `dvm_hex`).

- Sponsor (`Post` commit, checked by `RevealSponsor`): `sha256(answer + ":" + salt)`
- Auditor (`Enter` commit, checked by `Reveal`): `sha256(answer + ":" + salt + ":" + address_string)`

R33 (GT-A03): `answer` must be 1 to 256 bytes long, or `Reveal` and `RevealSponsor` refuse it. The playbook
answers are 64-hex digests, so this changes nothing for them. The commit formulas themselves are unchanged in R33.

`address_string` is what `ADDRESS_STRING(SIGNER())` returns: the auditor's address in its **mainnet** encoding
(`dero1...`). `dvm_address_string` builds it with `rpc.NewAddressFromKeys`, which sets `Mainnet: true`
(rpc/address.go `NewAddressFromKeys`). On a testnet or simulator chain it is therefore still `dero1...`, not
`deto1...`. It is the plain address, not an integrated one with a payment id.

```python
import hashlib

def sponsor_commit(answer: str, salt: str) -> str:
    return hashlib.sha256((answer + ":" + salt).encode()).hexdigest()

def auditor_commit(answer: str, salt: str, address_string: str) -> str:
    return hashlib.sha256((answer + ":" + salt + ":" + address_string).encode()).hexdigest()
```

## Worked example (printed by `TestR32aAuditHonestRound`, dvm/r32a_audit_test.go)

The auditor key is test key "A" from `gtNew`. This is a test-only key, not a funded wallet.

| input | value |
|---|---|
| sponsor answer, salt | `d1g3st`, `pepper` |
| sponsor commit | `aea6b74b942b1ff10ca57a7e19746ec646a5052fb09e8b6682315fb3a8723d0c` |
| auditor address_string | `dero1qytvxapwej9x08rsk7eclpaxxw4l9uwnmuhl6l7axqxvhrgt6g8lgqqtjgzva` |
| auditor answer, salt | `d1g3st`, `s-A` |
| auditor commit | `4aa77e10e03cd9cff6ac6eeb9e6aef400f2709dc0211e97aa5590a4528df4ae3` |

```python
A = "dero1qytvxapwej9x08rsk7eclpaxxw4l9uwnmuhl6l7axqxvhrgt6g8lgqqtjgzva"
assert sponsor_commit("d1g3st", "pepper") == "aea6b74b942b1ff10ca57a7e19746ec646a5052fb09e8b6682315fb3a8723d0c"
assert auditor_commit("d1g3st", "s-A", A) == "4aa77e10e03cd9cff6ac6eeb9e6aef400f2709dc0211e97aa5590a4528df4ae3"
```

Both asserts were run with `python3 -I` and passed.

## v3 (R34 W34-3): the formulas of the current `gt_audit.bas` and `gt_prize.bas`

The sections above describe the R32a/R33 (v2) contract, whose frozen source is `gametheory/contracts/r33/`. The
current v3 sources change the preimages as follows. A v2 commit does not open on a v3 instance.

- The answer is exactly 64 lower-case hex characters (a 32-byte digest in hex). `RevealSponsor` and `Reveal` refuse
  any other length and any upper-case or non-hex character (`HEX(HEXDECODE(answer)) == answer`). Because the answer
  has a fixed length and comes first, every commit opens to exactly one answer (GA34-04: the v2 `':'` join let one
  commit open as `good` with salt `x:pepper` or as `good:x` with salt `pepper`).
- The round number `a` (decimal, `ITOA(a)`) is in both preimages, so a commit made for one round never opens in
  another.
- Commits themselves must be 64 lower-case hex characters, or `Post` / `Enter` revert.
- gt_audit sponsor (`Post`, checked by `RevealSponsor`): `sha256(answer + ":" + a + ":" + salt)`
- gt_audit auditor (`Enter`, checked by `Reveal`): `sha256(answer + ":" + a + ":" + salt + ":" + address_string)`
- gt_prize entrant (`Enter`, checked by `Reveal`, P3): `sha256(n + ":" + salt + ":" + address_string)`, where `n` is
  the decimal number (`ITOA(num)`). v2 had no address, so a copied commit could be revealed by the copier.

`address_string` is the same mainnet-form `ADDRESS_STRING(SIGNER())` as above.

```python
import hashlib

def sponsor_commit_v3(answer: str, a: int, salt: str) -> str:
    assert len(answer) == 64 and answer == answer.lower() and bytes.fromhex(answer)
    return hashlib.sha256(f"{answer}:{a}:{salt}".encode()).hexdigest()

def auditor_commit_v3(answer: str, a: int, salt: str, address_string: str) -> str:
    assert len(answer) == 64 and answer == answer.lower() and bytes.fromhex(answer)
    return hashlib.sha256(f"{answer}:{a}:{salt}:{address_string}".encode()).hexdigest()

def prize_commit_v3(n: int, salt: str, address_string: str) -> str:
    return hashlib.sha256(f"{n}:{salt}:{address_string}".encode()).hexdigest()
```

### v3 worked example (proved through the DVM by `TestR34V3CommitVector`, dvm/r34_v3_audit_prize_test.go)

The address is test key "A" of `gtNew` again (test-only, not a funded wallet).

| input | value |
|---|---|
| answer = sha256("d1g3st") | `829e58c1aec4ad7a4f8d57cf50b2455151d0188551f3efec357f78e6a2574d0c` |
| sponsor commit, round 0, salt `pepper` | `6656009a92c7c156889aa98f9574a8ff1b137873b78ce75bd6e8871f6584a5e2` |
| auditor commit, round 0, salt `s-A` | `b5b3f461ecc1f3e891dd3fd7a0e36657a4a82f5e21c1af08195b7bf2414450d2` |
| gt_prize commit, n 12345, salt `s-A` | `e8238af58c2781f4b60122ca32da7b40322bf9241a40fbff66536f8fa875d792` |

```python
A = "dero1qytvxapwej9x08rsk7eclpaxxw4l9uwnmuhl6l7axqxvhrgt6g8lgqqtjgzva"
ans = hashlib.sha256(b"d1g3st").hexdigest()
assert sponsor_commit_v3(ans, 0, "pepper") == "6656009a92c7c156889aa98f9574a8ff1b137873b78ce75bd6e8871f6584a5e2"
assert auditor_commit_v3(ans, 0, "s-A", A) == "b5b3f461ecc1f3e891dd3fd7a0e36657a4a82f5e21c1af08195b7bf2414450d2"
assert prize_commit_v3(12345, "s-A", A) == "e8238af58c2781f4b60122ca32da7b40322bf9241a40fbff66536f8fa875d792"
```

The dispute drill (GT-B16) must plant a wrong answer that is itself 64 hex characters (for example
`sha256(answer + ":planted-wrong")` in hex); the v2 drill appended `:planted-wrong` to the answer, which v3 refuses.

## v3.1 (R34 re-audit loop 1): commits unchanged, funding changed

The v3.1 sources use the same commit formulas and the same worked example (`TestR34V3CommitVector` passes on v3.1).
What changes is where unpaid DERO goes, and a client must follow it:

- `gt_audit.bas` (GA34R-01): there is no carry. `Post` needs a deposit of at least 1, and the round's bounty is
  exactly that deposit (`p+bounty == p+fund`; the key `p+cin` is gone). Every efee, every forfeited bond, the
  dissent portion, an unmatched bounty and the rounding are added to the global key `burned`, which no entrypoint
  spends. A drill that reads `carry` must read `burned` instead.
- `gt_audit.bas` (GA34R-02): `SetFees` refuses `efee == 0`, so the Enter deposit is always `bond + efee` with
  `efee >= 1`.
- `gt_prize.bas` (RA-1, RA-2): there is no treasury and no `WithdrawTreasury`. Entry fees and forfeited reveal
  bonds are added to `burned`, which no entrypoint spends. `SetMAT` refuses the zero SCID (RA-3).

Proved by `TestR34R3PortV31AuditCarryDrainClosed`, `TestR34R3PortV31AuditSquatNeverFree` (dvm/r34r3_gt_audit_test.go, the
v3.2 ports of the v3.1 tests, which the r34r3 port removed), `TestR34V31PrizeOwnerWithholdNotFree`,
`TestR34V31PrizeOwnerSybilFillNotFree` and `TestR34V31PrizeSetMATZeroRefused` (dvm/r34_v3_audit_prize_test.go).

## v3.2 (R34 re-audit loop 2, D-GT-41): commits unchanged, entry fee per round

The commit formulas and the v3 worked example are unchanged (`TestR34R3PortCommitVector`, dvm/r34r3_gt_audit_test.go,
replays the example on v3.2). What changes is the Enter deposit, and a client must follow it:

- `Post` stores the round's entry fee `efee_r = max(efee, ceil(bounty / maxn))` under the key `a<n>_efee` (for example
  `a0_efee`). `ceil(b / m)` is `(b + m - 1) // m`. `maxn` and `efee` cannot change after `Freeze`, so `efee_r` is
  fixed when the round is posted.
- `Enter` requires exactly `bond + efee_r` (read `a<n>_efee` from the SC before entering) and adds `efee_r` to
  `burned`. The v3.1 deposit `bond + efee` is refused whenever `efee_r > efee`.
- At the defaults (bond 10,000, efee 1,000, maxn 16) a bounty of 100,000 gives `efee_r` 6,250 and a deposit of 16,250.

```python
def efee_r(bounty: int, maxn: int, efee: int) -> int:
    return max(efee, (bounty + maxn - 1) // maxn)

assert efee_r(100000, 16, 1000) == 6250
assert efee_r(100001, 16, 1000) == 6251
assert efee_r(5, 16, 1000) == 1000
```

An auditor that matches nets `floor(bounty / nr) - efee_r`, which is at least 0 only if `nr * efee_r <= bounty`. A
sponsor that wants every honest entry to break even must post a bounty that is a multiple of `maxn` and at least
`efee * maxn`.

`disp = 1` alone is not evidence (RR2-02): one junk revealer sets it for `efee_r`. Read `a<n>_nd` against `a<n>_nr`
and re-derive the answer off-chain before acting on a dispute.

## v3.3 (R34 r3 re-audit 1, RA1-01): commits and deposit unchanged, guaranteed share stored

The commit formulas, the `bond + efee_r` deposit and every payout are unchanged from v3.2. `Post` also stores the
round's guaranteed share `gs = floor(bounty / maxn)` under the key `a<n>_gs`.

- Quote `a<n>_gs`, not `floor(bounty / n)` for the entrant count `n` seen at entry: the sponsor can add its own
  entrants at the last commit block and dilute the share down to `gs` (RA1-01). Every paid share is at least `gs`,
  so an auditor that matches nets at least `gs - efee_r` (0 at a bounty that is a multiple of `maxn`, else -1).
- The sponsor's saving from k own entrants with h other revealers is exactly `k * (share - efee_r)` and at most
  `bounty * (1 - sqrt(h / maxn))^2` (accepted residual R1 in the source header).

```python
def gs(bounty: int, maxn: int) -> int:
    return bounty // maxn

assert gs(100000, 16) == 6250
assert gs(100001, 16) == 6250
```

Proved for maxn 16, bounties 100,000 and 100,001, every h = 1..15 and k = 0..16-h by
`TestR34R3RA1PartialFillBounded` (dvm/r34r3_ra1_fix_test.go).

## Clients (r34r3 port)

`playbooks/gtlib.py` implements the v3 formulas as `audit_sponsor_commit_v3(answer, a, salt)`,
`audit_commit_v3(answer, a, salt, address)` and `commit_num_v3(n, salt, address)`, and the fee figures as
`audit_efee_r(bounty, maxn, efee)` and `audit_gs(bounty, maxn)`. `harness/kat/test_gt_r34r3.py` (KAT RV3) reads the
v3 table above and checks every vector. `playbooks/gt_cycle.py` `audit_round` sends `bond + a<n>_efee` with Enter, waits
for the three windows, reclaims only when `a<n>_sb > 0` and plants the drill answer as
`sha256(answer + ":planted-wrong")` in hex. The cycle sets `efee` to 1, so `efee_r = ceil(bounty / maxn)`.
