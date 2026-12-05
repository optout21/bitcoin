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

- **Outputs:** insert a create entry carrying the `Coin` and the position
  `(height, tx index)`. Unspendable outputs are skipped, as in `AddCoin`.
- **Inputs:** look up the outpoint.
  - **Found** (created below `L`, or by a block in the window that was already
    applied): consume it and **copy the coin into the block's input slot**
    `(h, tx, vin)`.
  - **Not found:** insert a *spend marker* that records the slot. When the matching
    create arrives, it fills the slot and the pair cancels.

Set-level checks happen here, at match time. They concern the set, not one block:

- **Order:** create position < spend position, compared as `(height, tx index)`.
  This catches spend-before-create across blocks in the window.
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

## 3. Main engineering work

1. **A concurrent UTXO cache.** `CCoinsViewCache` is single-threaded. Stage 2 needs a
   set split into shards by outpoint hash, with a lock per shard, supporting
   create/consume/mark/tombstone. Lookups below `L` can read the database in
   parallel, as `CoinsViewOverlay` does with `PeekCoin`.
2. **Splitting `ConnectBlock`.** Separate the checks (given a block plus its input
   coins) from the view mutation, so the sequential path and stage 3 share one
   implementation. Reviewers will scrutinize this refactor most.
3. **The pipeline driver**, the window management, and the commit/flush/fallback
   logic.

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
