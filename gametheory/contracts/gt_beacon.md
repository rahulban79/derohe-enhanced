# gt_beacon: design notes (v3)

`gametheory/contracts/gt_beacon.bas` is v2, the source installed on mainnet in R34 (its comments are in the source and
it stays byte-identical: on-chain code = repo file). `gametheory/contracts/r34/gt_beacon_v3.bas` is v3 (R34 GT-B47), a
NEW contract (new SCID; a beacon has no code update) selected by `playbooks/gt_pool_cycle.py --beacon-version 3`. As for
gt_pool v4 (D-GT-44 precedent), v3 carries no comment lines: every note is here.

## What v3 keeps from v2

Pull-only outreach: the beacon is a public contract that interested users look up (explorers, DERO.GetSC, Gnomon,
TELA/ART-NFA hosts read nameHdr/descrHdr/iconURLHdr); it never sends DERO to anyone. Publish(k, v, from, upto) stores v
under k with the height range the figure was measured over (the owner's statement; the contract checks from <= upto <=
the current height) and the publish height; only MEASURED figures belong here; no promised returns. Keys 1..32 bytes,
values 1..512 bytes. Subscribe / Unsubscribe keep a subscriber key (v2: sub_<SHA3256 of the key>; v3: see AB1-01 below;
a pseudonym, not anonymity). Ownership moves
in two steps (Transfer, then Accept by the named key). SetHdr updates descrHdr and iconURLHdr; nameHdr is fixed.
Initialize runs once and refuses an anonymous owner. Every entrypoint refuses a DERO deposit.

## What v3 changes (each with a PoC on v2 and a regression on v3: `dvm/r34_beacon_v3_test.go`)

| finding | v2 behaviour (CONFIRMED by the PoC) | v3 | test |
|---|---|---|---|
| RA-BC-I1 (info) | o<n>_<k> = "<v> \| <from>-<upto> \| <h>": a value holding " \| " (the playbooks' audit-round entries do) makes a left-to-right split read part of the value as the range | o<n>_<k> = "<from>-<upto> \| <h> \| <v>" (Publish line 98): split at the FIRST TWO separators (range and height never hold a bar) and the rest is the value byte for byte | TestR34BeaconV3RABCI1History |
| RA-BC-L1 (low) | an identical re-Publish (same value, same range) adds an identical history entry each call (gt_pool_cycle republished pool_scid every epoch) | Publish line 95 refuses it (nothing is stored; the caller's fee is spent), and the cycle skips it (publish_needed) and records the install height from the tx's inclusion height | TestR34BeaconV3RABCL1Duplicate; KAT test_gt_beacon_v3_r34 |
| RA-BC-I3 (info) | no explicit cancel of a pending Transfer (only Transfer(self) + Accept) | Cancel(): the owner deletes "pend"; the named key can then no longer Accept | TestR34BeaconV3RABCI3Cancel |
| AB1-01 (info, R34c audit) | sub_<SHA3256(key)>: its first 16 hex are the subscriber's gt_pool tag (SHA3256(key)[0:8], whose tag_ key stores the full key), so beacon subscribers link to pool members | Subscribe line 40 and Unsubscribe line 30 key sub_<SHA3256(SCID() + key)>: bound to this beacon's SCID, different per deployment, no prefix in common with the pool tag. This does NOT unlink a subscriber (R34c AB2-01, below): the key is a pseudonym, not anonymity | TestR34BeaconV3AB101SubKeyScidBound |
| RA-BC-I2 (info) | SweepAsset pays a mistaken asset to the owner | SweepAsset(asset, amt, to) pays the address the owner names; DERO and an invalid address are refused | TestR34BeaconV3RABCI2Sweep |

Line notes: Publish `10 DIM r as String`, `75 LET r = ITOA(from) + "-" + ITOA(upto)` (the range string, stored as r_<k>
and compared by line 95); `95 IF LOAD("v_" + k) == v && LOAD("r_" + k) == r THEN GOTO 900`; `98` the history entry with
the value last; Initialize `95 STORE("ver", 3)`.

Entrypoints: Initialize, Publish, Subscribe, Unsubscribe, Transfer, Cancel, Accept, SetHdr, SweepAsset (each called by a
v3 test and refusing a deposit: TestR34BeaconV3EveryEntrypointTested).

## Invariants

| id | invariant | test |
|---|---|---|
| B1 | the beacon never holds or sends DERO: every entrypoint refuses a deposit, no SEND_DERO_TO_ADDRESS | TestR34BeaconV3EveryEntrypointTested, TestR34BeaconV3Random (balance 0 after every call) |
| B2 | only the owner publishes; v_/r_/h_ hold the latest version; a range never ends before the previous one (upto is monotone; from is NOT, see the stated limits, AB1-02); an empty or > 512-byte value is refused | TestR34BeaconV3Random, TestR34BeaconV3AB102FromRegressBound |
| B3 | history is append-only: n_<k> earlier versions, each o<n>_<k> exactly "<from>-<upto> \| <h> \| <v>" of the version it replaced; no two consecutive versions are identical | TestR34BeaconV3Random, TestR34BeaconV3RABCI1History |
| B4 | nent = the number of distinct keys; nsub = the number of subscribers | TestR34BeaconV3Random |
| B5 | ownership: only the owner Transfers or Cancels; only the named key Accepts; after Cancel nobody can Accept | TestR34BeaconV3RABCI3Cancel, TestR34BeaconV3Random |
| B6 | a mistaken non-DERO asset leaves only by the owner's SweepAsset, to the named valid address; DERO never | TestR34BeaconV3RABCI2Sweep |

## Stated limits

- The owner names the sweep recipient (the DVM cannot list a call's deposited assets nor recall a past caller), as
  for gt_pool v4 L5.
- The range and the figures stay the owner's statement: the contract checks only from <= upto <= the current height and
  the append-only rule; readers recompute every figure over [from, upto] (the gt_pool_cycle record and pool_audit).
- AB1-02 (R34c audit, ACCEPTED): Publish lets `from` move backwards; only `upto` is monotone. A figure re-measured over
  a WIDER range is a legitimate republish: gt_pool_cycle computes pool_e<e> and pool_census from the pool's proven
  heights (beacon_ranges over pr<h>), and a ProveParent of h - 1 after h widens that range backwards, so a refused
  smaller `from` would make the cycle's own corrected figure revert. Bound: owner only, `upto` never falls, and the
  replaced range stays in the append-only history (o<n>_<k>), so a reader sees both ranges
  (TestR34BeaconV3AB102FromRegressBound; KAT test_gt_beacon_v3_r34 checks the widening case of beacon_ranges).
- AB2-01 (R34c audit round 2, info, ACCEPTED; corrects the AB1-01 row, which said "unlinked"): the v3 sub key is a
  public function of a public key and the public SCID, so an observer who knows a key links it from a known key to its
  subscription: every gt_pool member's full 33-byte key is in the pool's tag_<t>, and the ring-2 signer of the Subscribe
  tx is in the tx itself (blockchain/transaction_execute.go Extract_signer). No key derivation fixes this while
  Subscribe needs a ring-2 signer (Unsubscribe must find the same key). Bound: a subscriber whose key the observer does
  not hold stays unlinked from storage (TestR34BeaconV3AB201SubKeyPseudonym: 2 of 3 subscribers linked from the pool's
  keys, the third not). B4's nsub counts pseudonyms, not anonymous subscribers.
- An identical re-Publish reverts on v3: a caller that does not skip it (publish_needed) loses its fee, never state.
