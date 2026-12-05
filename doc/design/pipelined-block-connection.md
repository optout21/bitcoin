# Pipelined, windowed block connection (UTXO application and validation)

Status: exploration notes. Target: `-reindex` / `-reindex-chainstate` first; the same structure could apply to IBD.

## Summary

Today every block is connected strictly in height order, and each block's UTXO
updates and input-dependent checks run on a single thread. The proposal splits
block connection into a pipeline:

1. **Fetch**: download from peers (IBD) or read from disk (reindex), plus
   deserialization and context-free checks. Parallel.
2. **Apply UTXO changes**: blocks in a moving window of roughly 100–1000 blocks are
   applied **in parallel, in any order**. The set may temporarily hold "spent but not
   yet created" markers. When a spend meets its create, the spent coin is copied into
   the spending block's *input slot*.
3. **Validate**: once every block ≤ `h` has finished stage 2 (low-water mark
   `L ≥ h`), block `h` has all its inputs in its slots and can be fully validated
   without the UTXO set. Blocks below `L` are independent, so this is parallel too.
4. **Commit**: in height order, write undo data (the filled slots), advance the
   committed height, and flush at consistent heights. If anything fails, discard
   the in-memory state and fall back to sequential processing from the last flush.

The result has the same semantics as sequential validation. It needs no hints file
and no pre-existing undo data. Closest prior art: SwiftSync (order-independent,
hint-based), and `CoinsViewOverlay` (parallel input prefetch within one block).

## 1. Background: how it works today

- **Download (IBD):** windowed and parallel across peers. `BLOCK_DOWNLOAD_WINDOW = 1024`
  and `MAX_BLOCKS_IN_TRANSIT_PER_PEER = 16` (`src/net_processing.cpp`). A peer that
  stalls the window is disconnected. Blocks are stored as they arrive (`AcceptBlock`),
  so `blk*.dat` files are roughly in height order, with jitter up to about the window
  size.
- **Reindex:** blocks are already on disk. The indexing phase (`LoadExternalBlockFile`)
  reads and deserializes every block and parks blocks whose parent is not yet known
  in `blocks_with_unknown_parent`. Then `ActivateBestChains` connects them: `ConnectTip`
  reads and deserializes each block *again* and calls `ConnectBlock`. All of this runs
  on one thread.
- **Connection:** `Chainstate::ConnectBlock` (`src/validation.cpp`) resolves each input
  against the UTXO view at the parent block (`CCoinsViewCache`, `src/coins.cpp`), runs
  the checks, writes undo data (`WriteBlockUndo`) and updates the view (`UpdateCoins`).
  Existing parallelism exists only within a block:
  - script checks on `CCheckQueue` threads;
  - input prefetching on a thread pool (`CoinsViewOverlay`, `src/coins.h`).
- **Existing cancellation:** an entry created and spent inside one cache layer never
  reaches the parent cache (the `FRESH` flag). This is the same principle as matching
  "spend" with "create" across blocks.

### What block validation needs from the spent coin

| Check | Needs | Skipped under assumevalid? |
|---|---|---|
| `CheckTxInputs`: inputs ≥ outputs, `MoneyRange`, fee | `nValue` | no |
| coinbase ≤ subsidy + fees (`bad-cb-amount`) | fees of all txs in the block | no |
| coinbase maturity | `nHeight`, `fCoinBase` | no |
| BIP68 sequence locks | `nHeight` (and that block's MTP) | no |
| sigop cost (P2SH and witness parts) | `scriptPubKey` | no |
| scripts (taproot commits to *all* spent outputs) | `scriptPubKey`, `nValue` | yes |
| BIP30 (pre-BIP34, and height ≥ 1,983,702) | whether the outpoint currently exists | no |
| undo data | the full `Coin` | n/a |

So assumevalid only removes the script checks. Every other check here still needs
the spent coin.

## 2. The pipeline

```
 committed & validated  │        window W (100–1000 blocks)        │ not started
 ───────────────────────┼──────────────────────────────────────────┼────────────
                    L (low-water mark: all blocks ≤ L applied)    L + W
```

### Stage 0/1: Fetch and prepare (parallel, per block)

- IBD: the existing download window. Reindex: once the block index is built, every
  block's disk position is known, so a few threads can read ahead of the window.
- Deserialize, compute txids (needed for outpoints anyway), and run `CheckBlock`
  (merkle root, witness commitment, size, tx sanity). None of this depends on the
  UTXO set.

### Stage 2: Apply UTXO changes (parallel within the window)

A worker takes one block and processes its transactions **in order**, so spends
within a block resolve normally:

- **Outputs:** insert an unspent coin. The `Coin` already carries its height.
  Unspendable outputs are skipped, as in `AddCoin`.
- **Inputs:** look up the outpoint.
  - **Found** (created below `L`, or by a block in the window that was already
    applied): consume it and **copy the coin into the block's input slot**
    `(h, tx, vin)`.
  - **Not found:** insert a *spend marker* that records the slot. When the matching
    create arrives, it fills the slot and the pair cancels.

Set-level checks happen here, at match time. They concern the set, not one block:

- **Order:** the coin's height must be lower than the spend's height. This catches
  spend-before-create across blocks in the window, including within the same block.
  See §3.1 for why heights are enough.
- **Double spend:** after a match, keep a *consumed tombstone* with the spend
  position until `L` passes it. A second spend that hits the tombstone is a
  violation. A spend arriving after the tombstone is dropped stays an unfilled slot,
  and is caught in stage 3.
- **BIP30:** in the ranges where BIP30 is enforced (below BIP34 activation at 227,931,
  and from 1,983,702 up), out-of-order processing can confuse `C1 C2 S` with
  `C1 S C2`. Simplest solution: process those ranges sequentially (W = 1), since
  early blocks are small. Alternative: SwiftSync's set of coinbase txids (~7 MB).

Any violation raises an abort flag (see stage 4).

Bounded state: markers, tombstones and pending slots only exist for blocks inside
the window. Coins that are created and spent within the window never reach the
database, which is a cross-block version of `FRESH`.

### Stage 3: Validate (parallel, gated on `L ≥ h`)

Block `h` becomes eligible once every block ≤ `h` has finished stage 2.

- **Sufficient:** every coin `h` spends was created at or below `h`, so all its
  slots must now be filled.
- **Decisive:** if a slot is still empty, the input does not exist, or was already
  spent. The chain is invalid.
- **Independent:** validation reads only the block, its slots and the block index.
  It never reads the shared set, which by now reflects later blocks. Every check in
  the table in §1 can run: `CheckTxInputs`, fees and the coinbase amount, maturity,
  BIP68, sigops, and scripts (still on `CCheckQueue`, or batched across blocks).

A block could start earlier, as soon as its own slots are full, but a *missing*
input could only be concluded once `L` passes it. The strict rule is simpler and
deterministic, and costs about one window of latency.

### Stage 4: Commit (in order)

- For validated blocks below `L`, in height order: write the filled slots as
  `CBlockUndo` (rev files are appended in height order), raise the block to
  `BLOCK_VALID_SCRIPTS`, and advance the committed height.
- **Flushing at a consistent height:** the in-memory set also reflects blocks above
  `L`, so it cannot be written out as "best block = `L`". Simplest approach: stop
  admitting new blocks, let the window drain, then flush. Flushes are infrequent, so
  this costs little. An alternative is a base view at `L` plus per-block deltas.
- **Fallback when something fails:** on any stage-2 violation or stage-3 failure,
  discard the in-memory state, reload the last flushed chainstate, and connect
  sequentially from there. Invalid blocks almost never occur during reindex, so this
  path is rarely taken. The parallel path only needs to be *sound*, not precise
  about which block is to blame. The existing code then produces the exact error and
  invalidity marking.
- **Signals:** `BlockConnected` subscribers (indexes, wallet) can be notified in
  order at commit time.

## 3. Changes required

### 3.1 UTXO set: spent-but-not-yet-created entries

Today a lookup miss in `CCoinsViewCache` means "missing input", and the block fails.
In the window, a miss may just mean the creating block hasn't been applied yet. The
set therefore needs, per outpoint, one of these entry kinds:

| Kind | Payload | Created when | Removed when |
|---|---|---|---|
| **Unspent coin** (as today) | `Coin` (`CTxOut`, `nHeight`, `fCoinBase`) + `DIRTY`/`FRESH` flags | an output is applied, or the coin is fetched from the base view | spent: erased if `FRESH`, otherwise left as a spent `DIRTY` entry so the flush deletes it from the database |
| **Spend marker** (spent, not yet created) | spend height `h`; reference to the input slot `(h, tx, vin)` | an input finds no coin | the matching create arrives: the coin goes into the slot and both disappear. If the marker still exists when `L ≥ h`, the input is missing and the chain is invalid |
| **Consumed tombstone** (optional) | spend height | a create and a marker match inside the window | `L` passes the spend height |

Operation rules. Each operation touches exactly one key:

- **Spend, coin present:** consume it as today and copy the `Coin` into the slot.
  It is essential that spending a coin backed by the database leaves a spent
  `DIRTY` entry (existing behavior). Otherwise a later double spend would fetch the
  coin again from the database and succeed.
- **Spend, nothing present:** insert a marker.
- **Spend, a marker already present:** two spends of the same outpoint means a
  double spend, so raise a violation.
- **Spend, tombstone present:** double spend, raise a violation. Without tombstones,
  this case falls through to "insert a marker". That marker is never filled and is
  caught when `L` passes it. So tombstones only make detection earlier; soundness
  doesn't depend on them.
- **Create, nothing present:** insert an unspent coin (`FRESH` unless the database
  may have the key).
- **Create, marker present:** check `coin.nHeight < marker.h`. If it holds, fill the
  slot and remove the marker (optionally leaving a tombstone). Otherwise it's a
  spend-before-create violation. Heights suffice here: a block is applied
  sequentially by one worker, so a valid same-block spend always finds its coin and
  never creates a marker. A marker meeting a create from the same height is
  therefore always an ordering violation.
- **Create, unspent coin or tombstone present:** a duplicate outpoint (BIP30
  territory). In windowed mode this is a violation. `IsBIP30Repeat` and the BIP30
  ranges are handled sequentially (§2, stage 2).

Invariants:

- **Base lookups are safe.** The database holds the state at the last flush `F ≤ L`.
  Coins created in `(F, L]` are in memory, so a miss in both memory and the database
  is a genuine "not yet created, or missing".
- **Markers and tombstones never reach the database.** Flushes only happen after the
  window drains. At that point any remaining marker is already a violation and all
  tombstones have expired. Assert this at flush time.
- **Slot lifetime:** a marker refers to a slot owned by the pending-block record
  (preallocated per input during stage 1, at a stable address). That record lives
  until stage 4 commits the block.
- **Memory accounting:** markers and tombstones count toward the cache size
  (`-dbcache`).

Representation. Recommended: keep `CCoinsCacheEntry` unchanged. Each shard holds
two maps under one lock: the coin map, and a small *pending* map for markers and
tombstones. Every create checks the pending map first, so both lookups happen
atomically under the shard lock. This keeps the hot coins-cache code and the flush
path free of the new states. The alternative is a new state and slot pointer in
`CCoinsCacheEntry`, which makes every existing cache user deal with it.

### 3.2 Concurrent sharded cache

`CCoinsViewCache` is one `std::unordered_map`, and it is not safe for concurrent
modification. A single global mutex would make stage 2 sequential again. Per-entry
locks don't work, because inserts can rehash the map. Instead, the in-memory set is
split into **shards**: N independent maps, each with its own mutex. An outpoint is
assigned to a shard by `SaltedOutpointHasher` (`src/util/hasher.h`).

```cpp
struct Shard {
    std::mutex mutex;
    CCoinsMap coins;                                    // coins, as today
    std::unordered_map<COutPoint, Pending> pending;     // markers, tombstones (§3.1)
};
std::array<Shard, 256> shards;  // shard = hasher(outpoint) % shards.size()
```

- **One shard per operation:** an outpoint always maps to the same shard, so every
  operation on it (§3.1) runs under one lock. This makes "check pending, then coins"
  atomic. No operation holds two shard locks, so there are no deadlocks.
- **Low contention:** outpoints spread uniformly, and the salt prevents crafted
  collisions. With N much larger than the number of workers (for example 256 shards
  for 8–16 workers), two workers rarely want the same shard at the same time.
- **Database reads outside the lock:** on a miss, release the lock, read the
  database (`PeekCoin`-style, as in `CoinsViewOverlay`), then lock again and re-check
  before inserting.
- **Whole-set operations:** flushing and memory accounting walk all shards. Flushes
  happen only after the window drains, so no workers are running. Each shard keeps a
  usage counter, and these are summed on demand.
- **Scope:** only the in-memory cache is sharded. The chainstate LevelDB stays a
  single database, and a flush writes all shards in one batch. Shards are also not
  assigned to threads: a worker processes a whole block and touches whatever shards
  its outpoints map to.
- **Alternatives:** shards owned by threads, with requests passed between threads
  (no locks, but message queues, and one block's work spread across threads). Or a
  lock-free concurrent hash map (a heavy dependency, and the two-map atomic step
  becomes harder). Start with per-shard mutexes.

Memory ordering for slots:
1. A worker fills another block's slot under a shard lock.
2. The creating block finishes stage 2, and `L` advances (a release).
3. Stage 3 reads `L` (an acquire) before reading any slots.

So the slots need no atomics of their own.

### 3.3 Splitting `ConnectBlock`

Separate the checks (given the block and its input coins) from the view mutation,
so that the sequential path and stage 3 share one implementation. Reviewers will
scrutinize this refactor most.

### 3.4 Pipeline driver

Window management, the low-water mark, the stage 3 worker pool, in-order commit and
undo writing, drain-and-flush, and fallback to sequential processing.

## 4. Prior art

- **`CoinsViewOverlay`** (merged): parallel input prefetch within one block, with
  in-order connection. Complementary to this proposal.
- **SwiftSync** (R. Somsen, gist "SwiftSync – smarter synchronization with hints";
  BIPs 455–457; draft PR bitcoin/bitcoin#34004). A hints file says, for each output,
  whether it is unspent at a target height. Unspent outputs go straight into the
  UTXO set. Spent outputs are added to a salted 32-byte hash aggregate, and inputs
  subtract from it. Zero at the end means every spent output was spent exactly once.
  Processing is fully order-independent.
  - *assumevalid variant* (the PR): only outpoints are hashed. Scripts, maturity,
    BIP68 and order are not checked. Per-tx amount checks are replaced by
    "UTXO total ≤ issuance", which misses unclaimed fees. No undo data can be made,
    so the PR is pruned-only.
  - *non-assumevalid variant*: the full coin is hashed. At each input the spent coin
    is supplied externally (undo data, under 15% extra bandwidth), every check runs
    against it, and the aggregate proves the supplied data was correct. Cross-block
    order is checked via `nHeight`; within-block order via a per-block cache. BIP30
    is handled via a set of coinbase txids.
  - *Relation to this proposal:* the same idea of "validate against inputs that are
    proven correct later". Here the inputs come from stage 2 matching instead of being
    downloaded, and the exact UTXO set is computed, so no hints are needed. The cost
    is state proportional to the window instead of O(1).
- **Utreexo**: ranges validated in parallel from accumulator commitments at the
  range boundaries. It needs those commitments; this proposal doesn't.
- **sedited's Parallel Block Acceptance** (blog "Validation II",
  https://thecharlatan.ch/Validation-II/; benchcoin PR #201 "Utxo partial order").
  The closest prior art: a working implementation of a windowed pipeline. Detailed
  analysis: `parallel-block-acceptance.md`.
  - *Approach:* window blocks first *index* their outputs into a shared
    WindowOutputs table. A block is validated once all lower blocks are indexed,
    with its inputs resolved by position from WindowOutputs, the coin store or the
    database, and `ConnectBlock` otherwise unchanged. UTXO changes are applied
    **only in chain order**, at commit, to a sharded `CoinsStore` holding committed
    state only.
  - *Conflicts:* double spends between window blocks and BIP30 cases are invisible
    to WindowOutputs. They surface at commit, where the affected blocks are taken
    back and the failing block is retried alone, and that verdict is final.
  - *Also:* file I/O moved off `cs_main`; a database write-out that lags the tip by
    a height bound (no drain needed); a compact entry format with its own allocator.
  - *Results:* blog: `-reindex-chainstate` to 975k in ~9 min vs ~130 min on master
    (32 vcores). Benchcoin CI: ~10–20% faster.
  - *Relation to this proposal:* the same pipeline shape (window, sharded store,
    parallel validation, ordered commit, fallback). The key difference is that it
    keeps speculative state out of the UTXO set entirely: it runs indexing out of
    order rather than UTXO changes, so it needs no spent-but-not-yet-created
    markers, and its validation gate (indexed rather than applied) is earlier. It
    also already solves our open flushing question.

### Alternatives considered

- **Map/reduce over large ranges:** each range produces a residual (spend markers
  leading, creates trailing), and adjacent ranges are merged. The algebra is
  associative, but input-dependent checks must either be deferred until the merge
  or rely on existing rev files. Memory grows with range size. The windowed pipeline
  is simpler and bounded.
- **Undo-assisted `-reindex-chainstate`:** use the `rev*.dat` files that are still on
  disk as claimed inputs, validate immediately, and verify the claims when spends
  are matched. This works, but only for `-reindex-chainstate`, and it relies on undo
  data the windowed pipeline makes unnecessary.

## 5. Open questions

1. Where does reindex time go today, for both large and small `-dbcache`
   (`-debug=bench`)? This bounds the possible gain.
2. Window size: worker utilization versus marker, tombstone and slot memory. A spend
   often arrives before its create, since most coins are spent soon.
3. Concurrent set design and contention. Interaction with the dbcache size and with
   flushing.
4. Draining at flush versus a base-plus-deltas design.
5. Applicability to IBD: coupling to the download window, and stalling behavior.

## 6. Suggested next steps

1. Measure: a breakdown of reindex time, and the rates of in-window cancellation and
   marker creation on mainnet (an offline analysis over the block files is enough).
2. Prototype stage 2 with a sharded set as a standalone harness. Check that the
   final set matches the sequential chainstate's MuHash, and that the filled slots
   match the existing undo data.
3. Refactor `ConnectBlock` into checks plus mutation, then wire up stages 3 and 4
   behind an experimental flag with sequential fallback.
