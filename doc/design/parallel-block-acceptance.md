# Analysis: sedited's Parallel Block Acceptance / windowed block connection

Status: analysis notes (as of 2026-12-05). Sources: the blog post "Validation II"
(https://thecharlatan.ch/Validation-II/) and benchcoin PR #201 "Utxo partial order"
(https://github.com/bitcoin-dev-tools/benchcoin/pull/201), especially its commit
messages and review comments. The code itself was not reviewed. Companion to
`pipelined-block-connection.md`.

## Summary

Bitcoin Core connects one block at a time, mostly under `cs_main`. sedited's
proposal validates **several consecutive blocks concurrently** while **changing the
UTXO set strictly in chain order**:

1. **Parallel acceptance:** `Check*` and `Accept*` work, including block disk
   writes, moves out from under `cs_main`.
2. **Indexing:** for each block in a window, a worker publishes the block's
   *outputs* in a shared window-outputs table.
3. **Validation:** a block is validated as soon as **all lower blocks in the window
   are indexed**, not validated. Its input coins come from the window-outputs
   table, the in-memory coin store or the database. `ConnectBlock` runs essentially
   unchanged and read-only.
4. **Ordered commit:** validated blocks are applied to a sharded coin store in
   height order. Conflicts the window cannot see (two window blocks spending the
   same coin, BIP30 cases) show up here. They are handled optimistically: the
   affected blocks are taken back, and the failing block is retried *alone*.
5. **Lagged write-out:** the coins database is written in background runs that
   trail the tip by a height bound. Coins created and spent above the bound never
   reach disk.

Reported: `-reindex-chainstate` to height 975,000 in about **9 min, vs about 130 min
on master** (32 vcores, 64 GB). The benchcoin CI shows about **10–20% faster** than
nightly master.

## 1. Motivation (from the blog)

- Validation is serialized per block, and `cs_main` covers most of it, including
  filesystem I/O.
- Reading coins from the multi-GB UTXO set, and updating it, dominate the time
  spent connecting blocks.
- Constraints kept: low-end hardware must still work, and full pruning must still
  be supported. Hence the bounded memory and no change to the LevelDB schema.

## 2. Architecture

### 2.1 Parallel block acceptance

- The cached validity flags on a block become atomics. The context a block needs
  is passed by value or immutable reference. `cs_main` is taken only briefly, to
  raise a block's validity level.
- Disk writes are split into three steps:
  1. reserve the on-disk position under the lock;
  2. write without the lock;
  3. mark the block as stored under the lock.

  Preallocating file space moves out of the reservation step and into the write.
- A block-I/O thread pool, of which pruned-file removal runs on one thread. A
  block cache (`-blockcache`) bounded by a byte budget holds blocks between
  receipt and connection.
- Transactions are hashed directly from the serialized bytes.

### 2.2 The connect window

The default width is twice the worker pool, and the window's memory is bounded by
a byte budget (`m_window_bytes`). `-connectwindow` is a debug option. Each block
passes through a state machine: Running → (Unreadable) → Indexed → Validating →
Finished, after which it is published.

- **Indexing:** a worker parses the block and enters its transactions' outputs into
  **WindowOutputs**. This is one table for all window blocks, split into shards by
  txid, and each item records its block's height. It records *what blocks create,
  not what they spend*. Finding an output there does not prove it is unspent.
- **Validation gate:** a block may be validated once every lower block in flight is
  indexed (`OnWindowBlockIndexed()`). It does not wait for those blocks to be
  validated. Indexing is mostly parsing and hashing, so validation starts early.
- **Input resolution:** before the checks run, the block's input coins are resolved
  into a list ordered by input position (`BlockValidationContext::input_coins`).
  Each coin comes from WindowOutputs, from earlier transactions of the same block,
  from the store (`CoinsStore::FetchInto`) or from the database. The view serves
  `AccessCoin`/`HaveCoin` for each input from this list. Undo data comes from the
  list, and the block's own outputs are not added to the view.
- **Double spends within a block:** each block keeps its own table of the outpoints
  it has spent. The table is keyed by a SipHash of the txid, so a miner cannot
  craft ids that collide in it.
- **BIP30:** the view answers `HaveAnyOutput()` from the store plus WindowOutputs.
  A failure is only provisional (see 2.4).
- **Scripts:** in the window, scripts run inline on the worker. With a window of one
  block they use the check queue.

### 2.3 CoinsStore: sharded tip cache

- It replaces `CCoinsViewCache` at the tip, but is still a `CCoinsViewCache` to
  callers (some methods become virtual).
- **Sharding:** each shard covers a range of the leading bytes of the outpoint key
  (per the blog) and has its own mutex. Shards follow LevelDB's key order, so
  flush batches are already sorted.
- **Entry states:** governed by a constexpr transition table (clean, dirty, fresh,
  spent, collected by a write-out, owed erase). Every flag change goes through it,
  and the node stops if the table refuses a change.
- **Memory:** a custom allocator (`CellPool`, in 32 MiB regions). Entries are 84
  bytes, with the script stored inline up to 32 bytes; P2WSH, P2TR and compressed
  P2PK outputs store only their 32-byte key or hash. Links are 32-bit cell
  numbers. The memory is hinted for huge pages.
- **Committed state only:** the store never holds state belonging to a block that is
  still being validated. A block's changes enter through `ApplyConfirmed()` once it
  is valid, applied shard by shard.

### 2.4 Ordered commit and conflict handling

- The connector commits validated blocks in height order under `cs_main`, up to 32
  per batch. Fewer are committed when the cache is near its limit or a write is
  due. Workers help apply the changes, even between two transactions of a block
  they are validating. Blocks are published (`BlockConnected`, tip update) in the
  same hold, so whenever `cs_main` is free, the store is at a published tip.
- **Spends that only fail at commit:** because WindowOutputs ignores spends, a block
  that spends a coin a lower window block already spent passes validation. At
  commit, its spend finds no coin. That block and every block committed above it
  are then **taken back** using their undo data (`TakeBackCommit()`). Lower blocks
  stay committed.
- **Verdicts are provisional:** a failure inside the window decides nothing. The
  failing block is connected again **alone**, against its correct parent state, and
  that verdict is master's. Example: block 102 re-creates an outpoint that block 101
  spent. In the window this looks like a BIP30 violation; alone, it passes.
- **Window of one:** outside IBD, in reorgs, and when reconnecting blocks, the same
  path runs with width 1, on the activating thread.

### 2.5 Undo data and write-out

- Undo data is written by a separate effects thread (`EffectsExecutor`).
- **Lagged write-out:** every store entry is filed under the height of its last
  change. A write-out *run* writes only the changes at or below a height bound,
  streamed concurrently with block connection.
  - Coins created and spent above the bound are never written.
  - The database records that it is between two heads (`WriteRun()`), so a crash is
    repaired by `ReplayBlocks()`.
  - When memory exceeds the budget, a run writes the oldest changes until half the
    budget is freed.
  - There are special rules for reorgs below the written head (owed erases,
    `KeepWritten()`).
- LevelDB tuning: level 1 is sized to absorb a level-0 compaction, and more level-0
  files are allowed before writes are slowed.

### 2.6 Networking (IBD)

- Received blocks are handed to a receive pool, and peers are asked for blocks in a
  way adapted to the window.
- Results: the blog reports a local IBD of about 35 min, similar in scale to the
  reindex speedup.

## 3. Results

| Source | Scenario | Result |
|---|---|---|
| Blog, 32 vcore / 64 GB | `-reindex-chainstate` to 975k | ~9 min (master ~130 min) |
| Blog | the same with allocator and batched-crypto optimizations | < 6 min |
| Blog | non-assumevalid `-reindex-chainstate` | ~30 min |
| Blog | local IBD | ~35 min |
| Benchcoin CI (PR #201) | `dbcache=450` / `32000` | ~27–28 min vs ~34–35 min nightly master (≈ 10–20% faster) |

The two setups clearly differ, in hardware and probably also in workload and
height range. This was not investigated.

## 4. Comparison with the pipelined-block-connection design

| Aspect | `pipelined-block-connection.md` | sedited's PR #201 |
|---|---|---|
| What runs out of order | UTXO **changes** (spends and creates), using spent-but-not-yet-created markers | only output **indexing**; UTXO changes are strictly in order |
| Shared UTXO state | sharded set holding speculative state (markers, tombstones) | sharded store with **committed state only**, plus a separate WindowOutputs table |
| Validation gate | all lower blocks *applied* (`L ≥ h`) | all lower blocks *indexed* (earlier) |
| Where inputs come from | slots filled when a spend meets its create | resolved by position from WindowOutputs, the store or the database |
| Double spends between window blocks | detected when applying (marker collision or unfilled slot) | detected at the ordered commit, then take back and retry alone |
| Spend-before-create | height check when a spend meets its create | not possible: the input must be found in a *lower* block's outputs, or in the store |
| Failure handling | discard state, reload the last flush, continue sequentially | take back the blocks above the conflict, retry the failing block alone |
| Flushing | drain the window, then flush | write runs that lag the tip by a height bound, no drain |
| Changes to `ConnectBlock` | split into checks and mutation | kept mostly intact; inputs supplied by position, view mutation removed |

What PR #201 does more simply:

- No speculative entries in the UTXO store. Its entry states stay close to today's,
  and readers always see a published tip.
- Validation starts earlier, since its gate is indexing instead of applying.
- Flushes don't stall the window, which answers an open question of ours.
- Conflict handling is optimistic, which is cheap because a valid chain never
  causes conflicts.

What our design still offers:

- Double spends between window blocks are detected while applying, not at commit.
  This doesn't seem to matter in practice.
- A conceptual model, an algebra of spends and creates, that also fits
  order-independent schemes such as large-range map/reduce. That generality is not
  needed for the windowed case.

## 5. Observations and open questions

1. **Size and reviewability:** about 6k lines of core change, plus many supporting
   refactors (file I/O off `cs_main`, the block cache, net processing). It will
   need to be split into a series of PRs. The author says the last commit's design
   notes target AI-assisted iteration rather than human readers.
2. **Consensus risk:** verdicts inside the window are provisional, and the final
   verdict always comes from connecting the block alone. This keeps master's
   semantics as long as take-back is correct. The take-back/retry path and the
   lagged write-out interacting with reorgs (`OWED` erases, `KeepWritten`) are the
   parts that need the most review and fuzzing.
3. **The reported speedups differ a lot** (~14× in the blog vs ~1.2× in CI). It would
   be worth understanding why: hardware, script checks above assumevalid, the I/O
   setup, the height range.
4. **Low-end hardware:** memory is bounded by byte budgets (window, block cache,
   dbcache). Behavior with a small dbcache and few cores should be measured.
5. **The custom allocator, huge pages and the 84-byte compact entries** are
   independent of parallelism. They may be worth separating out.

## 6. Possible split into smaller parts

This split is based on the PR's commit titles and messages; the code was not read,
so the dependencies are estimates. The PR also contains earlier refactors and an
asynchronous block-processing queue (collapsed on the PR page, not analysed), which
may change the picture.

Principles:

- **Width 1 first.** Normal operation in the PR already runs as "a window of one".
  Almost all restructuring can land with the window fixed at 1, so behavior equals
  master and review focuses on refactors. Parallelism comes last, in a smaller,
  clearly scoped PR.
- **Equivalence tests at every step:** same chainstate MuHash, byte-identical undo
  files, and the same verdicts in invalid-block tests as master. For the final step,
  compare window N against window 1.
- **No unused code.** Helpers the PR introduces with "nothing uses X yet" (state
  tables, utilities, `WriteRun`) land together with their first user.

Validation impact levels:

- **None:** does not touch validation or UTXO data.
- **Indirect:** consensus rules are unchanged, but a bug could corrupt the UTXO set
  or undo data, which is effectively a consensus failure (crash consistency, cache
  semantics).
- **Direct:** changes how `ConnectBlock` gets its inputs or reaches its verdict.

Speedup ratings are qualitative estimates. There are no per-part measurements, so
each part needs its own benchmark.

| # | Part | Depends on | Expected speedup | Validation impact | Review weight |
|---|---|---|---|---|---|
| 1 | **Sorted flush batches**: write the coins database in key order | – | Low–medium: cheaper flushes (many with small dbcache, one big one with large dbcache) | None (same data, different order) | Light |
| 2 | **LevelDB tuning** (level-1 size, level-0 file limits) | – | Low–medium: fewer write stalls with small dbcache | None (but the LevelDB subtree goes through its own upstream repo) | Light, but needs its own process |
| 3 | **Transaction hashing from serialized bytes** | – | Low: less CPU in deserialization (reindex reads each block twice) | Direct but narrow: a wrong txid breaks consensus. Easy to verify with a fuzz test comparing against today's hashing | Light–medium |
| 4 | **Block storage off `cs_main`**: reserve/write/mark, preallocate in the write, block-I/O pool, pruned files removed off-lock, reorg blocks read before the lock, assertions | – | None for `-reindex-chainstate`; medium for IBD (less lock contention with net processing) | Indirect: block and undo file integrity, pruning, crash recovery | Medium |
| 5 | **Entry state transition table**, first used as assertions on today's `CCoinsViewCache` flags | – | None | Indirect, low (documents and checks the existing rules) | Light |
| 6 | **Compact coin entry, `CellPool` allocator, huge pages** | 5 (or `CCoinsViewCache` directly) | Medium with small/medium dbcache: more coins fit, so fewer database reads and flushes | Indirect: the in-memory coin encoding must round-trip exactly. Huge pages need cross-platform testing | Medium |
| 7 | **CoinsStore** (sharded, `ApplyConfirmed`, BlockApplyView), connected **sequentially** | 5, (6) | Low alone: sharding helps only once things run in parallel | Indirect, high: replaces the UTXO cache at the tip | Heavy |
| 8 | **`ConnectTip` split** into Stage, Run and Publish; worker-task utilities; window state at width 1 | 7 | None | Indirect: refactor of the critical path, same behavior | Medium–heavy |
| 9 | **`EffectsExecutor`**: undo data written asynchronously, `BlockConnected` decoupled | 8 | Low–medium: undo writes leave the critical path | Indirect: undo data must be on disk before a chainstate flush that depends on it | Medium |
| 10 | **`BlockCache` + `ByteAccount`** memory budgets | 8 | Low for reindex (read-ahead); medium for IBD | None | Light |
| 11 | **Non-blocking database writes**: `WriteRun` (state between two heads) + streaming write-out runs | 7 | Medium–high with small dbcache: flushes no longer stall block connection | Indirect, high: crash consistency, `ReplayBlocks` | Heavy |
| 12 | **Database writes lagging the tip** by a height bound (`OWED`, `KeepWritten`, reorg rules) | 11 | Medium: short-lived coins never reach disk | Indirect, high: interacts with reorgs below the written head | Heavy |
| 13 | **Inputs resolved by position** (`input_coins`) + per-block table of spent outpoints, used at width 1 | 8 | Low at width 1 (replaces the current prefetch) | **Direct, high:** changes how `ConnectBlock` sees inputs; double spends within a block are now detected by a new table (the territory of CVE-2018-17144) | Heavy |
| 14 | **Enable the window**: WindowOutputs, the "indexed" gate, batched in-order commit, `TakeBackCommit`, retry alone. Behind `-connectwindow`, first for `-reindex-chainstate` | 13, preferably 11–12 | **High: the bulk of the reported gain** (the blog's ~9 vs ~130 min) | **Direct, highest:** verdicts inside the window are provisional, and correctness depends on take-back and retry | Heaviest |
| 15 | **IBD networking**: receive pool, window-aware block requests from peers | 14 | High for IBD, if peers supply blocks fast enough | None for consensus; P2P behavior (stalling, DoS) is affected | Medium–heavy |

Dependencies:

```
1, 2, 3, 4                 independent, any time
5 ──► 6 ──► 7 ──► 8 ──► 9, 10
            │      └──► 13 ──► 14 ──► 15
            └──► 11 ──► 12 ─────┘ (preferably before 14)
```

What the order achieves:

- **1–3:** independent, quick wins that can go upstream immediately and give a
  measured baseline.
- **4–6:** low-to-medium risk infrastructure that helps sequential sync too. Part 4
  mostly matters for IBD, part 6 for low-memory nodes.
- **7–10:** restructuring at width 1. The node behaves like master, so reviewers
  check refactors, not new semantics. Little speedup alone, but everything later
  depends on it.
- **11–12:** removes flush stalls. These can go in parallel with 8–10, since they
  only need 7. They are heavy for crash and reorg safety, but also improve
  sequential sync.
- **13:** the first change that **directly** affects validation, kept separate and at
  width 1 so it can be compared with master in isolation.
- **14:** the payoff. By then it adds only the window logic, on reviewed
  foundations, and can be checked against width-1 results and fuzzed (window N vs
  window 1).
- **15:** last, because the P2P changes need their own review and testing.

Observations:

- **Speedup and risk are concentrated in step 14.** Most of the gain only appears
  there, together with the highest risk. Everything before it mainly makes 14
  smaller and easier to review. The independent gains (1–3, 6, 11–12) should be
  measured separately, to tell how much comes from parallelism and how much from
  the storage improvements. That may also explain the gap between the blog (~14×)
  and CI (~1.2×).
- **Only 13 and 14 directly affect validation.** Everything else is "indirect", and
  its safety net is randomized comparison against `CCoinsViewCache`, plus crash and
  reorg tests.
- **Optional paths:** if 11–12 turn out too heavy, 14 can still land with today's
  synchronous flushes (simpler, but block connection stalls during flushes).
  Likewise, 6 is optional for 7.

## 7. Suggested next steps

1. Build PR #201 locally and reproduce `-reindex-chainstate` timings against
   master, at small and large dbcache and with several core counts.
2. Review the commit series, focusing on the take-back/retry path, the entry state
   table, and lagged write-out across reorgs.
3. Decide whether to continue our own design or to help this PR along: review,
   benchmarks, splitting it into smaller PRs.
