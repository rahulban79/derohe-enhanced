# gametheory/contracts/r33 — the frozen R33 sources

Byte-for-byte copies of `gametheory/contracts/*.bas` as of the R33 close (commit c6074e5d): the code the R32, R32a and
R33 DVM tests proved and the R33 mainnet rounds installed (gt_pool v2, gt_beacon, gt_audit v2). The DVM tests of those
rounds read this directory (`dvm/r32_gametheory_test.go` gtCode), so the R34 upgrades in `gametheory/contracts/` (v3,
D-GT-37) cannot change what that evidence attests. Never edit these files; R34 tests read the current sources (gtCodeV3).
