<!-- R34 discovery report, scrubbed copy for the repo (W34-1 coherence, 2026-11-18): local paths, the scratch directory, IPs, addresses, full ids and the author handle are replaced by placeholders; the text is otherwise verbatim. It is a discovery-phase record: statuses in it are as found, the child rft §7/§8.4 carry the current ones. -->

# R34 infra-harness review: pipeline, loop, KAT/KIT, intel, guard, memory control

Scope: the harness (`harness/pipeline/fix_build_verify.py`, `harness/loop/`, `harness/kat/`, `harness/kit/`, `harness/intel/`), the memory mirror and the job bounds. The repo was only read. All code changes are in the clone
`<scratch>/r34/clones/infra-harness`, branch `r34-infra-harness`, commits efa51203, b0ae1bb9, 4fb26ef0 and 7c1c9974 on top of 758b9097.
Every change here is harness or tooling only. None touches dvm/, blockchain/ or any consensus package, so all are **NON-CONSENSUS**: no node binary changes.

## 0. Measurements

### 0.1 The two runs the task named (from their jsonl)

`pipeline_20261118T025648` was a full run. It took 11,774 s and ended `ok: false` at S7 step 75 of about 182 (`test_gt_page_r33.py` exit 3, GP9).

| stage | wall s |
|---|---|
| mutate (go_mutate, 1,763/1,763 caught, preflight planned=1 so serial) | 3,304 |
| kats (S3k, 132 KAT files, sum of step secs 3,055.0) | 3,061 |
| project (S7; stopped at step 75; steps summed to 1,751.9) | 1,757 |
| shadow (`seconds: 1200` plus teardown) | 1,497 |
| test | 1,386 |
| flaky | 376 |
| race (27 packages, 0 races) | 266 |
| minerbench | 76 |

`pipeline_20261118T103001` was project-only. It took 4,097 s and ended `ok: true` with KATs 35/35, mutations 34/34 and gates 33/36 (+3 PAUSED). It ran 182 S7 steps. Their secs sum to 4,083.1 against a 4,088 s span, so **S7 is fully serial**. The 133 KAT steps took 3,543.0 s, which is 87 % of the stage.

The slowest steps of run 103001:

| step | s |
|---|---|
| test_gt_mechanisms_r32.py | 463.1 |
| verify_deroarch.py --mutations | 407.2 |
| test_forensics_frontend2_r26.py | 244.3 |
| test_ledger_pages_r30.py | 201.2 |
| test_forensics_r25.py | 175.9 |
| test_tools_kats_r27.py | 162.6 |
| test_tools_kats_r28.py | 160.8 |
| test_src_arch_page_r33.py | 158.6 |
| test_harness_tooling_r26.py | 153.7 |
| test_liveness_kits_r29.py | 151.6 |
| test_miners_r28.py | 137.5 |
| test_resource_hygiene_r27.py | 115.9 |
| run_gates.py | 95.3 |

The one over-budget step was `area_intel.py --live`, at 51.1 s against a 50 s row. At stage start the census gave contention_factor 1.83 (ncpu 20, foreign_cores 8.97, load1 12.67).

### 0.2 Every pipeline run since 2026-11-15

42 records cover 43.8 h of wall time. **33.9 h of that (77 %) was spent in runs that failed.** 9 runs passed: 8 project-only and 1 full. The failures fall into five classes:

- **A. Page or record staleness.** `gen_gametheory --check`, `gen_gametheory`, `test_gt_page_r33` ×3 (S3k 003316, S7 025648, S7 071831), `test_src_arch_page_r33`, `verify_deroarch` ×2, `test_soundpage_r31`, `test_ledger_pages_r30`, and pages preflight ×2.
- **B. Registration.** `coherence_audit` ×3 (exit 4 at the last step), `test_new_tests_registered`, `test_stepbudget`, `test_harness_measure` ×2, `test_artifacts_memory` ×2, `test_disclosure_track`, `test_detectors`.
- **C. Anchors moved.** `test_gt_reward` GR1 MOVED, and `test_gomut_anchors` GA1 with a find text occurring 0 times.
- **D. Real gates.** G36 failed ×4 and G3 corpus failed ×1.
- **E. Operator flag.** One run had no bench lock.

Every KAT-file failure above exited 3, meaning a KAT failed on the pristine tree before any mutation ran. These failures are cheap to detect.

## 1. The recurring failure classes (lessons 14, 25, 31, 34-40) and structural fixes

**Class A, a record lands and the page goes stale.** Lessons 14 and 40 each fixed one instance by reordering. The instance that hit run 025648 came from a live job:

- `playbooks/gt_pool_cycle.py:396` writes `ROOT/harness/runtime/gt_pool_<net>_<ts>.json` directly into the repo tree.
- That record (03:50:43) and `gt_pool_reaudit_mainnet_e19798.json` (04:38:40) both landed while the run was going (02:56-06:13). They were committed later, in d7e94e5d at 06:22.
- GP9 reads the newest epoch (`test_gt_page_r33.py:73-80`, `epochs(root)[-1][1]['burned']`), so it compared a page rendered at 02:49 (a933118c) with an epoch that had not existed then.

The lesson-40 fix (re-render before the S7 KATs) still leaves two gaps:

1. **S3k does not re-render** (`fix_build_verify.py:2003-2033`). Full run 20261118T003316 failed in S3k on the same KAT: the ch-pool chart had 3 values against the 4 in the records.
2. A record that lands between the S7 re-render and the KAT still fails. The KAT is about 50 KAT files later, roughly 1,500 s in run 103001. The pool record mtimes are 11:18, 13:21, 17:25, 23:45 and 03:50, about 4 h apart, so this window is about a 10 % chance per run. That figure is an estimate and is UNVERIFIED.

**Class B, a new file is not registered.** `coherence_audit` is static and took 1.9-3.1 s in the S7 records (4.9 s in my clone). It ran only as the LAST S7 step, and it failed there 3 times:

| run | seconds before the failure |
|---|---|
| 20261115T234536 | 3,612 |
| 20261116T121035 | 12,777 |
| 20261118T090148 | 4,058 |

That is 20,447 s (5.7 h) spent on defects the tree already had at BEGIN.

**Class C, a consensus edit moves anchors (lesson 31).** The cheap checks (`reward_intel --check`, gomut anchors) run inside S3k KATs, about 30 min into a full run. They belong in the preflight too.

**Class lesson 38, a directory used as a work file.** `harness/kit/stallwatch.py:42-60` `work_sig` stats any path. A directory's mtime changes only when entries are added, and nothing refused a directory as `--work`.

**Regen cycle.** 37 of the 111 commits since 2026-11-15 are "regen" commits (`git log --since=2026-11-15 --format=%s | grep -ci regen`). Each S7 run rewrites captures (area_intel --live, consensus/peer intel, gt_pipeline records) that the committed pages derive from. So the tree is stale again after every run, and the next run's pages preflight or KATs fail until `regen_round --apply` and a commit. Two runs failed in the pages preflight this way: 20261115T181154 and 20261118T075301. `regen_round.py` exit 5 is the "area feed stale" form of the same class.

## 2. Items

- **INF-H1, IMPLEMENTED in clone 7c1c9974. Run the registry audit before S1.**
  - `fix_build_verify.py` gains `REGISTRY_CHECKS = (['harness/intel/coherence_audit.py'],)`, run inside `pages_preflight`. A FAIL now stops the run in about 5 s with the FAIL lines and the fix. The final S7 step stays, because the run's own records are added files too.
  - Verified: `test_pages_preflight_r30` 3/3 with mutations 6/6; `test_stage_cache_r31` 5/5 with 16/16; `test_pipeline_contention_r30` 3/3 with 7/7; `test_new_tests_registered_r24` 2/2 with 5/5.
  - Proof it catches the class: in the clone, coherence_audit flagged my own new KAT as unregistered and iotrace as an orphan tool (FAIL 2). After registration it reported FAIL 0.
  - Next: add the other cheap pristine checks (`reward_intel --check`, gomut anchors, `soundness.py`) to the same tuple.
- **INF-H2, IMPLEMENTED prototype in clone efa51203/b0ae1bb9. `harness/kit/iotrace.py`, measured read and write sets per step plus an order check.**
  - How it works: a CPython audit hook records `open` and `os.rename` events, a tree-stat diff before and after the step catches writes made by subprocesses (0.06 s for 11,131 files), and `--order` exits 4 when a step reads a file that a LATER step writes.
  - Evidence that it finds the lesson-40 defect: traced in the clone, `gt_pipeline.py` writes `gt_sizing_last.json`, `gt_earn_mainnet.json`, `gt_mainnet_cycle.json`, `gt_gas_census.json` and `gt_cycle_audit_mainnet_20261118T050346.json`, all through subprocesses, plus `gt_pipeline_last.json` and `playbooks/params_r32.json`.
  - With the pre-lesson-40 order (gen_gametheory → gt_pipeline → test_gt_page) `--order` reports 4 violations, including the `gt_sizing_last.json` that lesson 40 found by hand. The fixed order reports 0.
  - `test_gt_page_r33` writes nothing (reads 151 files). That makes it a parallel-safe KAT.
  - Next: a project-only run with `--trace` writes `loop/runs/trace_<TS>/<step>.json`; a gate runs `iotrace --order`, turning lesson 40's rule into a check.
  - KAT `test_infra_harness_r34.py` IH2/IH3, with mutations proved.
- **INF-H3, IMPLEMENTED in clone efa51203. GT11 waits on events instead of fixed sleeps.**
  - The 1.0 s post-SIGTERM sleep becomes a poll of up to 5 s, and FAKE_SLEEP goes from 2.5 to 1.3 s, which still produces one pow_tick.
  - Before the change, GT11 (4.23 s) and GT12 (2.50 s) were 6.7 of the 7.4 s of one pristine KAT pass. The file re-runs all 28 KATs for each of its 62 mutations.
  - A/B on the same box, back to back, nice 15:

    | version | wall s | user s | result |
    |---|---|---|---|
    | original | 458.7 | 190.14 | 62/62 proved, coupled 2 |
    | fixed | 340.1 | 190.34 | 62/62 proved, coupled 2 |

    That is −118.6 s (−26 %) of pure idle time.
- **INF-H4, PROPOSED. Live jobs never write into the tracked tree.**
  - `gt_pool_cycle.py:396` (and any trigger or loop) writes its record to an outbox, `<GT_HOME>/outbox/`.
  - One `ingest_records.py` step moves outbox files into `harness/runtime/` at exactly two points: the pipeline's BEGIN, before the pages preflight, and `regen_round --apply`.
  - Defence in depth: the pipeline takes `iotrace.tree_stat()` of `harness/runtime` and `artifacts` at each S7 step boundary. A change that no step wrote is booked as an `external_write` event and fails fast with the file name, instead of failing a KAT 20 min later.
  - This is lesson 14's rule ("a live job must not write tracked records the pipeline hashes") enforced for every job.
- **INF-H5, PROPOSED. Pages carry the digests of their inputs, and the KATs judge the page against those inputs.**
  - Today, a page KAT such as GP9 or GP0 (game-theory page) or SA1/SA8 (src-arch page) is correct only if no record has moved since the render. So correctness and freshness are one check.
  - The fix: the generator embeds `<meta name="inputs" content="path:sha256,...">`. The KATs load exactly those inputs (time-independent, so S3k and S7 give the same verdict). Freshness becomes one gate, the final render plus `--check`, placed last.
  - This removes the S3k gap of class A (run 003316) and the record-lands-mid-stage window.
- **INF-H6, PROPOSED. S7 `--keep-going` for project-only runs.**
  - Every S7 failure calls `finish(10)` at once (`fix_build_verify.py` s7_project). Lesson 25 recorded four project-only runs in a row, each finding one defect.
  - With keep-going, the run executes every step, collects all failures, and exits 10 at the end. Install still requires a clean full run.
  - Measured cost of the current behaviour: 33.9 h of failed wall time since 11-15.
- **INF-H7, PROPOSED. Do not run every KAT twice in a full run.**
  - S3k ran 132 KAT files in 3,055 s, and S7 runs all 133 again (3,543 s in run 103001).
  - The fix: S7 re-runs only the KATs whose iotrace read set changed since S3k (content hash), plus the page KATs after their renders.
  - Expected saving: most of the ~3,000 s. This is an estimate and is UNVERIFIED until a traced run.
- **INF-H8, IMPLEMENTED in clone b0ae1bb9. stallwatch refuses a directory as `--work`** (argparse error, exit 2; lesson 38).
  - `test_stallwatch_r29` 9/9 with 7/7.
  - New IH1 with mutation proved. I bounded the probe at 10 s, because a mutant that accepts the directory starts watching.
  - The live stallwatch (pid 55937) watches files (`--work …/events.jsonl`), so it is not affected. I did not touch it.
- **INF-H9, PROPOSED. Use `katmut.scope` in the slow KAT files.**
  - Only 5 of 132 files use scope or Workspace: forensics_frontend2, katmut_scope, miners_r28, round_pause_r30, tools_kats_r28.
  - The unscoped heavy files, with their run-103001 seconds and mutation counts:

    | file | s | mutations |
    |---|---|---|
    | gt_mechanisms_r32 | 463 | 62 |
    | ledger_pages_r30 | 201 | 61 |
    | harness_tooling_r26 | 154 | 42 |
    | resource_hygiene_r27 | 116 | 38 |
    | tools_kats_r27 | 163 | 23 |
    | src_arch_page_r33 | 159 | 14 |
    | verify_deroarch | 407 | 34 |

  - The r31 KAT measured the same pattern: round_pause_r30 spent 481 s on 31 × 13 KAT runs (katmut.py:55-56).
- **INF-H10, PROPOSED (NON-CONSENSUS, harness only). Run go_mutate through `go test -overlay`, in parallel.**
  - Today 1,763 mutations take 3,304 s serially (about 1.9 s each).
  - Each mutation edits the work tree in place, guarded by a journal (go_mutate.py header, R22). For about 55 min, any concurrent reader sees weakened source: the autosync hook, a build, or another agent.
  - Go 1.26.6 supports `-overlay` (`go version`). A per-mutation overlay JSON leaves the tree untouched, so N workers can run under the preflight's recommendation, and the journal and restore risk go away.
  - go_mutate also records no per-mutation seconds (the gomut record keys are id, file, pkg, test, find, replace, result, why). It should add `secs`.
- **INF-H11, PROPOSED. The consensus_guard scope misses `globals/`.**
  - `CONSENSUS` (`consensus_guard.py:23-24`) omits `globals/`, yet blockchain reads `globals.Time()` in the future-block check (`blockchain/blockchain.go:529`) and in miner_block.go:304/310/356/397.
  - `globals/globals.go` changed by 124 lines since bf274e5 (`git diff --stat`), including `Time()` and `ntp_offset`. The change is documented as semantics-preserving (globals.go:62-65, r20), but the guard never checked it.
  - Proposal: add `globals/` to CONSENSUS and give the r20 atomics change and the money-parse change their own ALLOWED entries with reasons.
  - Whether ClockOffset's new form (`if TimeIsInSync {return 0}; off,_ := ntp_offset()`) equals the old `time.Now().Sub(Time())` in every state is UNVERIFIED. It needs a review.
  - Changing the guard itself is NON-CONSENSUS (tooling).
- **INF-H12, PROPOSED. Memory-mirror drift is report-only and has been stale for 4 days.**
  - `memory-mirror/` holds the scrubbed copy of the session memory (61 files plus MANIFEST.sha256, synced by `tools/memory-mirror/sync_mirror.py`). Its last commit was e47661a9 on 2026-11-14.
  - `tooling_intel.mirror_drift` today gives **8**: MEMORY.md and dero-dvm-area.md changed, and 6 files are new (game-theory rft, r32, r32a, r33, parallel-waiting, real-not-simulation). The newest tooling record `tooling_20261118T103427.json` already shows `mirror_drift 8`, and the pipeline passed anyway.
  - Proposal: run `sync_mirror.py` as a regen_round step, and make drift 0 a round-close gate.
- **INF-H13, PROPOSED. Memory control has no RSS bound.**
  - A grep for `RLIMIT|setrlimit|ru_maxrss` over the harness Python found none.
  - `hangkit.run_bounded` bounds time only (process group TERM then KILL). `resource_intel` only probes (fseventsd/mds RSS, swap) and lowers concurrency in `heavy_preflight`.
  - Proposal: `run_bounded` samples the process group's RSS (`ps -o rss= -g`) on its poll and stops the group past a per-step `rss_mb` row in STEP_BUDGETS (default derived like the seconds rows). The event would record `why=RSS`.
  - Whether macOS enforces RLIMIT_AS or RLIMIT_DATA is UNVERIFIED, hence sampling rather than setrlimit.
- **INF-H14, PROPOSED. Run tree-pure KATs in parallel.** S7 is serial on a 20-core box. With INF-H2 traces, the KATs that write nothing in the tree can run in a pool of about 4 (nice 15, contention-scaled). test_gt_page_r33 is one: it writes nothing (measured). The saving is UNVERIFIED until the traces are taken.
- **INF-H15, PROPOSED. STEP_BUDGETS currency.**
  - area_intel --live measured 42.1 / 45.9 / 51.1 / 51.1 s against a 50 s row.
  - gt_mechanisms has a 630 s row against 463 s measured, and 340 s after INF-H3.
  - Re-derive with `stepbudget --derive` after INF-H3 and H9 land. The rule says to re-derive "when a step is cut".
- **INF-H16, PROPOSED. Close the regen cycle.** A project-only run ends with `regen_round --apply` (no captures), then a "tree clean except outputs" check. Its commit is then the round's single regen commit. Today 37 of 111 commits are regen commits.

## 3. Files

- New: `harness/kit/iotrace.py` and `harness/kat/test_infra_harness_r34.py`. The KAT runs in 10.6 s with 3/3 KATs and mutations 3/3. It is registered in `harness/areas.json` kat_files and has a STEP_BUDGETS row of 30 s.
- Changed: `harness/kat/test_gt_mechanisms_r32.py` (GT11), `harness/kit/stallwatch.py` (parse) and `harness/pipeline/fix_build_verify.py` (REGISTRY_CHECKS and pages_preflight).
- Re-verified in the clone: `test_tools_kats_r27` 6/6 with 23/23 (iotrace `--help` is clean), and coherence_audit FAIL 0.
- Traces: `<scratch>/r34/traces/`.
