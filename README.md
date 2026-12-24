# rigmesh-storage

Jailed remote filesystem management and unified content-addressed storage pooling for the `rigmesh` ecosystem (PHP `^8.6`, ReactPHP, encrypted RM01 transport).

## Capabilities

1. **Jailed Remote Filesystem (`JailedFilesystemStore`, `StorageServer`, `StorageClient`)**
   - Default-closed named virtual shares (`ShareConfig`) with `read_only`, `read_write`, or `append_only` modes and byte quotas.
   - Split least-privilege scopes (`storage_read`, `storage_write`, `storage_delete`), share allowlists, per-op transfer caps, battery guardrails, and instant emergency-stop abort via `SharePolicy`.
   - Cross-OS `PathConfinement` rejecting traversal (`..`), null/control characters, Windows drive/UNC prefixes, alternate data streams (`:`), trailing dots/spaces, reserved device names (`CON`, `NUL`, `COM1`-`COM9`, `LPT1`-`LPT9`), symlinks/junctions escaping the share root, and default-denied secret/keystore files.
   - Chunked SHA-256 verified resumable uploads (`beginUpload` / `writeUploadChunk` / `commitUpload` / `abortUpload`) with cross-OS atomic replacement, range reads, and deterministic hash-based directory sync (`DirectorySyncPlanner`).
   - Host absolute paths are never included in `StorageShareDescriptor` or error messages.

2. **Unified Distributed Storage Pool (`VirtualStoragePool`, `LocalChunkStore`, `RemoteChunkStore`)**
   - Combines local and encrypted remote chunk stores into one content-addressed SHA-256 pool.
   - Supports chunk deduplication, configurable replication factor, automatic failover reads on unhealthy/missing/corrupt replicas, `rebalance()` replica healing, `evictMember()` graceful drain, and unreferenced chunk garbage collection on delete.

## RM01 Operations

- Filesystem: `storage_shares`, `storage_list`, `storage_stat`, `storage_mkdir`, `storage_rename`, `storage_delete`, `storage_read_range`, `storage_manifest`, `storage_upload_begin`, `storage_upload_chunk`, `storage_upload_commit`, `storage_upload_abort`
- Chunk Pool: `storage_chunk_put`, `storage_chunk_get`, `storage_chunk_has`, `storage_chunk_delete`, `storage_chunk_stat`

## CLI

```bash
php bin/rigmesh-storage shares
php bin/rigmesh-storage list <share_id> [path]
php bin/rigmesh-storage stat <share_id> <path>
php bin/rigmesh-storage pool-demo
```

## Status & Provenance

- Core PHP `^8.6` remote filesystem, chunked transfers, and virtual storage pool are verified offline via PHPUnit (`measured` on `linux-native` and GitHub Actions `ubuntu-latest` / `windows-latest`).
- OS-level mount bridges (FUSE3 / WinFsp / Android SAF `DocumentsProvider`) and physical multi-device throughput/battery measurements are `untested` and planned for future milestones.
