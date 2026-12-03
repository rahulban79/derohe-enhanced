# Fastsync trusts one peer's state: the state-hash check is an empty ToDo (defensive disclosure note, R36, CL-STATEROOT)

Status: node-local detection in derod (R36: a K-of-N peer state-hash agreement check, observe only) and an
operator-level check (a second, independently synced node compared by tree hash). Source: child rft GT-B131, parent
rft B368 (R35). Class-only.

## Class

Missing verification of downloaded state (CWE-345).

- After a fastsync, the bootstrap code has the place for the check and no body:
  `p2p/chain_bootstrap.go:269-271`, `if i == 0 { // whatever datastore we have written, its state hash must match` /
  `// ToDo` / `}`.
- Blocks carry a field meant for the balance root (`block/block.go:42`, `Proof [32]byte // proof is being used to
  record balance root hash`), but it is only serialized and deserialized; no consensus code compares it with the
  state.
- So a node that bootstraps by fastsync trusts the state snapshot of the peer that served it. Every later block is
  executed on top of that snapshot.

## Impact

A node bootstrapped from a dishonest or broken peer can hold balances and contract state that no honest node holds,
with no local error, until a transaction that touches the wrong state fails or diverges. Nothing here was observed on
mainnet: our two nodes agreed (below).

## Mitigation in this tree (operator-level, non-consensus)

- Two independently synced nodes on the same chain, compared by balance-tree hash at a common topoheight:
  `harness/gametheory/twonode_round.py` (`tree_agree`) and the gate `harness/kit/twonode_gate.py`
  (`bootstrap_tree_agree`, `peer_overlap_zero`). Measured in R35: tree hashes agree on both nodes at 7,930,065
  (max of the two pruned floors + 8); every two-node audit round records both nodes' tree hashes (R36 gt_audit v3.5
  round 0: `chain_agree` true on 2 distinct nodes).
- R36, in derod (`p2p/r36_state_agreement.go`): every peer already advertises the state hash at its top with its
  topoheight. Once a minute the node compares its own state hash with every peer at exactly its own topoheight and
  exports the counts (`p2p_state_hash_agree_peers`, `p2p_state_hash_disagree_peers`); when at least 2 peers disagree
  and they outnumber the agreeing ones, `p2p_state_hash_minority` is 1 and a warning is logged. A node bootstrapped
  from a dishonest snapshot differs from every honest peer at every later height, so this detects it. Observe only:
  nothing is refused. Test: `TestR36StateAgreement` (`./p2p`), three planted mutations caught.
- The serving peer of a bootstrap is recorded: "Bootstrap Initiated" is logged by the connection's logger, which is
  named by the peer address.
- Not possible node-locally: refusing a snapshot before it is accepted (peers advertise only the hash at their own top;
  a per-topoheight request is a protocol change, a committed root is a fork), and replaying a pruned window (a pruned
  node no longer holds those blocks).

## Upstream fix needed

- Fill the ToDo: after fastsync, compare the written state's hash with a hash the chain commits to.
- That needs a committed state root: put the balance-tree root in the block (`Proof` exists for it) and verify it on
  execution. This one is a consensus change and needs a fork.
- Without a fork: an opt-in rule that accepts a fastsync snapshot only when K of N distinct peers serve the same
  tree hash for the same topoheight.

## Disclosure handling

This is a known upstream ToDo, not a secret. Report it with the other notes; this public note carries the class, the
anchors, the mitigation and the fix.
