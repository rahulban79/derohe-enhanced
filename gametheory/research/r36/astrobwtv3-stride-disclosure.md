# AstroBWTv3 big-endian stride: a portability defect in consensus code (defensive disclosure note, R36)

Status: no node of the network is affected today; a non-consensus guard is in this tree. The hash code is consensus
code and is not changed (rule D-21). Found by code trace (rft B383, finding GL35-05). This note gives the class, the
impact, the guard and the fix.

## Class

Incorrect serialization on a non-default platform (CWE-1105, platform-dependent behaviour; CWE-682, incorrect
calculation).

- AstroBWTv3 hashes the suffix array as bytes. On a little-endian host it hashes the in-memory `[]int32` directly
  (`astrobwt/astrobwtv3/pow.go:2459-2461`, the `LittleEndian` branch).
- The `!LittleEndian` branch writes each 4-byte value at a 2-byte stride:
  `binary.LittleEndian.PutUint32(s[i<<1:], uint32(c))` (`astrobwt/astrobwtv3/pow.go:2465`, and the same line in
  `astrobwt/astrobwtv3/gpu_bridge.go:79`). Each write overlaps the previous one, so the buffer it hashes is not the
  byte view the little-endian branch hashes. A 4-byte stride (`i<<2`) would give the same bytes.

## Impact

A node built for a big-endian platform would compute a different PoW hash for every block and would reject every
block of the network (a self-inflicted fork of that node only; no other node is affected). Today the big-endian
build does not compile (`astrobwt/astrobwtv3/endian_big.go` uses `unsafe` without importing it), so the branch cannot
run.

## Guard in this tree (non-consensus, R35)

- `cmd/derod/endian_guard_r35.go`: the first statement of derod's `main` refuses to start on a build whose
  `astrobwtv3.LittleEndian` is false, with exit code 78 (EX_CONFIG, so a supervisor does not restart into it), before
  any store or port is opened. Tests: `TestR35EndianRefusal`, `TestR35EndianRefusalFirstInMain` (`./cmd/derod`).
- `TestR35AstroBWTv3BigEndianStride` (`./astrobwt/astrobwtv3`) pins the 2-byte-stride line once in each copy, shows
  that it does not reproduce the little-endian view while a 4-byte stride does, and that this host takes the
  little-endian branch.

## Fix needed (consensus code, not done here)

Change the stride to `i<<2` in both copies, fix the `endian_big.go` import, and run the AstroBWTv3 known-answer
vectors on a big-endian target (or under emulation) before any big-endian build is published. The fix changes no
hash on any little-endian node.

## Disclosure handling

Report through the DERO maintainers' private channel with this note. It is a portability defect with no trigger by
a third party, so this public note carries the class, the anchors, the guard and the fix.
