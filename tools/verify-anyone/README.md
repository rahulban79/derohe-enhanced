# verify-anyone: check the game-theory contracts yourself

The game-theory contracts are gt_pool (a verified mining pool) and gt_audit (a paid audit round). Their outcomes are
public. This kit lets anyone re-derive those outcomes without trusting the operator.

The kit is read-only:

- It needs no wallet, no funds and no key.
- It sends no transaction.
- It never asks for an address.

It is a fixed set of the repository's own verifiers, listed in `MANIFEST.json` with their sha256. The code is copied
unchanged. A home-relative path in a comment is written as `<home>/`, and the manifest counts each such rewrite.
The one exception is `playbooks/gt_pool_cycle.py`. The kit carries only the two block-parser functions of that file,
extracted unchanged from the repository source.

## What it checks

| Command | Input | What it re-derives |
|---|---|---|
| `pool-state FILE` | a gt_pool state file: `{storage, balance, epoch, blocks {h: {blob, txcount}}, history}` | It checks every proven block against the contract's own parse: the start anchor, the census and the credits per tag. It then recomputes the weights, the pot, the claims, the burned part and the boost transfer bound. Exit 0 means the stored outcome equals the re-derived one. |
| `audit-record FILE` | a published gt_audit verification record | It checks the schema, the verdict vocabulary, the alarm and drill rules and the privacy rule. This is the check the operator's pipeline runs. |

A state file holds only public chain data: contract storage and block blobs. You can build one from your own node with
`DERO.GetSC` and `DERO.GetBlock`. For a live read against your own node, run the full repository's
`harness/gametheory/pool_audit.py --scid <pool SCID> --epoch <e> --rpc <your node>`. It is read-only too.

## Use

    python3 -I verify_anyone.py pool-state my_state.json
    python3 -I verify_anyone.py audit-record gt_audit_verify_mainnet.json

To build a fresh bundle from a checkout of the repository:

    python3 -I tools/verify-anyone/verify_anyone.py bundle /path/to/new-empty-dir

`bundle` scans what it wrote and refuses (exit 6) if it finds any of these:

- a home path
- a wallet address
- a full 64-hex id
- an IP address other than loopback

## Limits

- The kit detects a wrong outcome. It cannot reverse one: the contracts are immutable.
- A pool epoch whose blocks lie below a pruned node's floor cannot be re-derived from that node.
- Python 3.9 or later, standard library only.
