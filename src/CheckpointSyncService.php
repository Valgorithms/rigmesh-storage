<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Storage;

use InvalidArgumentException;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use RuntimeException;
use SplFileInfo;
use Throwable;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;

/**
 * Commit-marker-gated, SHA-256 chunk-deduplicated, resumable directory checkpoint sync service
 * with strict PathConfinement (including full symlink rejection) and cross-OS atomic swap.
 */
final class CheckpointSyncService
{
    public const string SYNC_PLAN_SCHEMA = 'rigmesh.storage.sync_plan.v1';
    public const int MIN_CHUNK_BYTES = 4_096;
    public const int MAX_CHUNK_BYTES = 1_048_576;
    public const int DEFAULT_CHUNK_BYTES = 262_144; // 256 KiB
    public const int DEFAULT_MAX_BATCH_BYTES = 4_194_304; // 4 MiB
    public const int MAX_BATCH_BYTES = 16_777_216; // 16 MiB
    public const string STAGE_DIR_PREFIX = '.rigmesh-stage-';
    public const string OLD_DIR_PREFIX = '.rigmesh-old-';
    private const string CHECKPOINT_ID_PATTERN = '/^[A-Za-z0-9._-]{1,64}$/';
    private const string LOWER_SHA256_PATTERN = '/^[0-9a-f]{64}$/';

    /**
     * @var array<string, array{
     *   root_path: string,
     *   chunk_store: ?LocalChunkStore,
     *   deny_sensitive: bool
     * }>
     */
    private array $roots = [];

    /**
     * @param array<string, string> $roots map of rootName => directory path
     */
    public function __construct(
        array $roots = [],
        private readonly ?LocalChunkStore $defaultChunkStore = null,
        private readonly bool $denySensitiveFiles = true,
    ) {
        foreach ($roots as $name => $path) {
            $this->registerRoot((string) $name, $path, null, $this->denySensitiveFiles);
        }
    }

    public function registerRoot(
        string $rootName,
        string $rootPath,
        ?LocalChunkStore $chunkStore = null,
        bool $denySensitiveFiles = true,
    ): void {
        $id = PathConfinement::validateShareId($rootName);
        $trimmed = rtrim($rootPath, "\\/");
        if ($trimmed === '' || is_link($trimmed)) {
            throw new RuntimeException("Sync root '{$id}' is invalid or must not be a symlink.");
        }
        $realRoot = realpath($rootPath);
        if ($realRoot === false || !is_dir($realRoot)) {
            throw new RuntimeException("Sync root '{$id}' does not exist or is not a directory.");
        }

        $this->roots[$id] = [
            'root_path' => $realRoot,
            'chunk_store' => $chunkStore,
            'deny_sensitive' => $denySensitiveFiles,
        ];
    }

    public function hasRoot(string $rootName): bool
    {
        try {
            $id = PathConfinement::validateShareId($rootName);
        } catch (InvalidArgumentException) {
            return false;
        }

        return isset($this->roots[$id]);
    }

    /**
     * @return list<string>
     */
    public function rootNames(): array
    {
        $names = array_keys($this->roots);
        sort($names);

        return $names;
    }

    /**
     * Store a verified raw chunk in the root's content-addressed LocalChunkStore.
     */
    public function putChunk(string $rootName, string $hash, string $bytes): bool
    {
        $validatedHash = self::validateLowerSha256($hash);
        if (!hash_equals($validatedHash, hash('sha256', $bytes))) {
            throw new RuntimeException('Chunk bytes do not match declared SHA-256 digest.');
        }

        $chunkStore = $this->resolveChunkStore($rootName);
        $stored = false;
        $chunkStore->putChunk($validatedHash, $bytes)->then(static function (bool $ok) use (&$stored): void {
            $stored = $ok;
        });

        return $stored;
    }

    /**
     * Walk a jailed directory deterministically, optionally gated by a commit marker file,
     * chunk every file with SHA-256 deduplication into LocalChunkStore, and return a sync plan.
     *
     * @return array{
     *   ok: true,
     *   schema: string,
     *   ready: bool,
     *   marker_present: bool,
     *   missing_marker: ?string,
     *   root: string,
     *   rel_path: string,
     *   total_bytes: int,
     *   chunk_size: int,
     *   files_count: int,
     *   unique_chunk_count: int,
     *   dedup_chunk_hits: int,
     *   files: list<array{path: string, size_bytes: int, sha256: string, chunks: list<string>}>,
     *   provenance: string
     * }
     */
    public function syncPlan(
        string $rootName,
        string $relPath,
        ?string $requiredMarker = null,
        int $chunkSize = self::DEFAULT_CHUNK_BYTES,
    ): array {
        $cfg = $this->requireRoot($rootName);
        $rootId = PathConfinement::validateShareId($rootName);
        $clampedChunkSize = max(self::MIN_CHUNK_BYTES, min(self::MAX_CHUNK_BYTES, $chunkSize));
        $normRel = $this->normalizeCheckedPath($relPath, $cfg['deny_sensitive'], allowEmpty: true);
        $targetDir = PathConfinement::resolveWithinRoot(
            $cfg['root_path'],
            $normRel,
            mustExist: true,
            denySensitiveFiles: $cfg['deny_sensitive'],
        );
        if (!is_dir($targetDir)) {
            throw new RuntimeException('Sync target path is not a directory.');
        }

        $normMarker = null;
        if ($requiredMarker !== null && $requiredMarker !== '') {
            $normMarker = $this->normalizeCheckedPath($requiredMarker, $cfg['deny_sensitive'], allowEmpty: false);
            $markerFull = PathConfinement::resolveWithinRoot(
                $targetDir,
                $normMarker,
                mustExist: false,
                denySensitiveFiles: $cfg['deny_sensitive'],
            );
            if (!is_file($markerFull)) {
                return [
                    'ok' => true,
                    'schema' => self::SYNC_PLAN_SCHEMA,
                    'ready' => false,
                    'marker_present' => false,
                    'missing_marker' => $normMarker,
                    'root' => $rootId,
                    'rel_path' => $normRel,
                    'total_bytes' => 0,
                    'chunk_size' => $clampedChunkSize,
                    'files_count' => 0,
                    'unique_chunk_count' => 0,
                    'dedup_chunk_hits' => 0,
                    'files' => [],
                    'provenance' => Provenance::Measured->value,
                ];
            }
        }

        $relativeFiles = $this->collectFilesNoSymlinks($targetDir, $cfg['deny_sensitive']);
        sort($relativeFiles, SORT_STRING);

        $chunkStore = $this->resolveChunkStore($rootId);
        $files = [];
        $totalBytes = 0;
        /** @var array<string, true> $uniqueHashes */
        $uniqueHashes = [];
        $dedupHits = 0;

        foreach ($relativeFiles as $fileRel) {
            $fullPath = PathConfinement::resolveWithinRoot(
                $targetDir,
                $fileRel,
                mustExist: true,
                denySensitiveFiles: $cfg['deny_sensitive'],
            );
            if (!is_file($fullPath)) {
                throw new RuntimeException("Expected regular file at '{$fileRel}'.");
            }

            $fh = @fopen($fullPath, 'rb');
            if ($fh === false) {
                throw new RuntimeException("Unable to open file '{$fileRel}' for chunking.");
            }

            $hashCtx = hash_init('sha256');
            $chunks = [];
            $fileSize = 0;

            try {
                while (!feof($fh)) {
                    $chunk = self::readExact($fh, $clampedChunkSize);
                    if ($chunk === '') {
                        break;
                    }
                    $chunkLen = strlen($chunk);
                    $chunkHash = hash('sha256', $chunk);
                    hash_update($hashCtx, $chunk);
                    $fileSize += $chunkLen;

                    $exists = false;
                    $chunkStore->hasChunk($chunkHash)->then(static function (bool $found) use (&$exists): void {
                        $exists = $found;
                    });
                    if ($exists) {
                        $dedupHits++;
                    } else {
                        $stored = false;
                        $chunkStore->putChunk($chunkHash, $chunk)->then(static function (bool $ok) use (&$stored): void {
                            $stored = $ok;
                        });
                        if (!$stored) {
                            throw new RuntimeException("Chunk store capacity exceeded while indexing chunk {$chunkHash}.");
                        }
                    }

                    $uniqueHashes[$chunkHash] = true;
                    $chunks[] = $chunkHash;
                }
            } finally {
                fclose($fh);
            }

            $totalBytes += $fileSize;
            $files[] = [
                'path' => $fileRel,
                'size_bytes' => $fileSize,
                'sha256' => hash_final($hashCtx),
                'chunks' => $chunks,
            ];
        }

        return [
            'ok' => true,
            'schema' => self::SYNC_PLAN_SCHEMA,
            'ready' => true,
            'marker_present' => true,
            'missing_marker' => null,
            'root' => $rootId,
            'rel_path' => $normRel,
            'total_bytes' => $totalBytes,
            'chunk_size' => $clampedChunkSize,
            'files_count' => count($files),
            'unique_chunk_count' => count($uniqueHashes),
            'dedup_chunk_hits' => $dedupHits,
            'files' => $files,
            'provenance' => Provenance::Measured->value,
        ];
    }

    /**
     * Pull a bounded batch of base64-encoded chunks keyed by lowercase SHA-256 hex digest.
     *
     * @param list<string> $hashes
     * @return array{
     *   ok: true,
     *   chunks: array<string, string>,
     *   missing: list<string>,
     *   deferred: list<string>,
     *   bytes_returned: int,
     *   provenance: string
     * }
     */
    public function pullChunks(
        string $rootName,
        array $hashes,
        int $maxBatchBytes = self::DEFAULT_MAX_BATCH_BYTES,
    ): array {
        $raw = $this->pullChunksRaw($rootName, $hashes, $maxBatchBytes);
        $encoded = [];
        foreach ($raw['chunks'] as $hash => $bytes) {
            $encoded[$hash] = base64_encode($bytes);
        }

        return [
            'ok' => true,
            'chunks' => $encoded,
            'missing' => $raw['missing'],
            'deferred' => $raw['deferred'],
            'bytes_returned' => $raw['bytes_returned'],
            'provenance' => $raw['provenance'],
        ];
    }

    /**
     * Pull a bounded batch of raw binary chunks keyed by lowercase SHA-256 hex digest.
     *
     * @param list<string> $hashes
     * @return array{
     *   ok: true,
     *   chunks: array<string, string>,
     *   missing: list<string>,
     *   deferred: list<string>,
     *   bytes_returned: int,
     *   provenance: string
     * }
     */
    public function pullChunksRaw(
        string $rootName,
        array $hashes,
        int $maxBatchBytes = self::DEFAULT_MAX_BATCH_BYTES,
    ): array {
        $chunkStore = $this->resolveChunkStore($rootName);
        if ($maxBatchBytes <= 0) {
            throw new InvalidArgumentException('maxBatchBytes must be positive.');
        }
        $clampedBatch = min(self::MAX_BATCH_BYTES, $maxBatchBytes);

        // Validate every hash up front and deduplicate preserving caller order.
        $uniqueHashes = [];
        $seen = [];
        foreach ($hashes as $hash) {
            if (!is_string($hash)) {
                throw new InvalidArgumentException('Chunk hash must be a string.');
            }
            $valid = self::validateLowerSha256($hash);
            if (!isset($seen[$valid])) {
                $seen[$valid] = true;
                $uniqueHashes[] = $valid;
            }
        }

        $chunks = [];
        $missing = [];
        $deferred = [];
        $bytesReturned = 0;
        $total = count($uniqueHashes);

        for ($i = 0; $i < $total; $i++) {
            $hash = $uniqueHashes[$i];
            $bytes = null;
            $chunkStore->getChunk($hash)->then(static function (?string $data) use (&$bytes): void {
                $bytes = $data;
            });

            if ($bytes === null) {
                $missing[] = $hash;
                continue;
            }

            $len = strlen($bytes);
            if ($bytesReturned + $len > $clampedBatch) {
                if ($bytesReturned === 0) {
                    throw new InvalidArgumentException("Chunk {$hash} ({$len} bytes) exceeds maxBatchBytes ({$clampedBatch}).");
                }
                for ($j = $i; $j < $total; $j++) {
                    $deferred[] = $uniqueHashes[$j];
                }
                break;
            }

            $chunks[$hash] = $bytes;
            $bytesReturned += $len;
        }

        return [
            'ok' => true,
            'chunks' => $chunks,
            'missing' => $missing,
            'deferred' => $deferred,
            'bytes_returned' => $bytesReturned,
            'provenance' => Provenance::Measured->value,
        ];
    }

    /**
     * Reassemble a checkpoint manifest into a hidden staging directory inside the jailed parent,
     * verify every chunk and complete file SHA-256 (and optional commit marker), then atomically
     * swap it into place with cross-OS backup+rename rollback.
     *
     * @param array<string, mixed>|list<array<string, mixed>> $manifest
     * @return array<string, mixed>
     */
    public function commitCheckpoint(
        string $rootName,
        string $relPath,
        string $checkpointId,
        array $manifest,
        ?string $requiredMarker = null,
    ): array {
        if (
            $checkpointId === '.'
            || $checkpointId === '..'
            || preg_match(self::CHECKPOINT_ID_PATTERN, $checkpointId) !== 1
        ) {
            throw new InvalidArgumentException('Invalid checkpoint ID.');
        }

        $cfg = $this->requireRoot($rootName);
        $normRel = $this->normalizeCheckedPath($relPath, $cfg['deny_sensitive'], allowEmpty: false);
        $targetDir = PathConfinement::resolveWithinRoot(
            $cfg['root_path'],
            $normRel,
            mustExist: false,
            denySensitiveFiles: $cfg['deny_sensitive'],
        );
        if (file_exists($targetDir) && !is_dir($targetDir)) {
            throw new RuntimeException('Checkpoint target exists and is not a directory.');
        }

        $normMarker = null;
        if ($requiredMarker !== null && $requiredMarker !== '') {
            $normMarker = $this->normalizeCheckedPath($requiredMarker, $cfg['deny_sensitive'], allowEmpty: false);
        }

        if (isset($manifest['ready']) && $manifest['ready'] === false) {
            return [
                'ok' => false,
                'committed' => false,
                'checkpoint_id' => $checkpointId,
                'marker_present' => (bool) ($manifest['marker_present'] ?? false),
                'missing_marker' => $manifest['missing_marker'] ?? $normMarker,
                'error' => 'Manifest is not marked ready for commit.',
                'provenance' => Provenance::Measured->value,
            ];
        }

        if (array_key_exists('files', $manifest)) {
            if (!is_array($manifest['files'])) {
                throw new InvalidArgumentException('Manifest files entry must be a list.');
            }
            $rawFiles = $manifest['files'];
        } else {
            $rawFiles = $manifest;
        }

        $entries = $this->validateManifestFiles($rawFiles, $cfg['deny_sensitive']);
        $pathsLower = [];
        foreach ($entries as $entry) {
            $pathsLower[strtolower($entry['path'])] = true;
        }

        if ($normMarker !== null && !isset($pathsLower[strtolower($normMarker)])) {
            return [
                'ok' => false,
                'committed' => false,
                'checkpoint_id' => $checkpointId,
                'marker_present' => false,
                'missing_marker' => $normMarker,
                'error' => "Required commit marker '{$normMarker}' is missing from manifest.",
                'provenance' => Provenance::Measured->value,
            ];
        }

        $chunkStore = $this->resolveChunkStore($rootName);
        $missingChunks = [];
        $seenMissing = [];
        foreach ($entries as $entry) {
            foreach ($entry['chunks'] as $chunkHash) {
                $exists = false;
                $chunkStore->hasChunk($chunkHash)->then(static function (bool $found) use (&$exists): void {
                    $exists = $found;
                });
                if (!$exists && !isset($seenMissing[$chunkHash])) {
                    $seenMissing[$chunkHash] = true;
                    $missingChunks[] = $chunkHash;
                }
            }
        }

        if ($missingChunks !== []) {
            return [
                'ok' => false,
                'committed' => false,
                'checkpoint_id' => $checkpointId,
                'missing_chunks' => $missingChunks,
                'error' => 'Checkpoint cannot commit: missing required chunks.',
                'provenance' => Provenance::Measured->value,
            ];
        }

        $parentDir = $this->ensureJailedParentDir($cfg['root_path'], $normRel, $cfg['deny_sensitive']);
        $stageDir = $parentDir . DIRECTORY_SEPARATOR . self::STAGE_DIR_PREFIX . $checkpointId . '-' . bin2hex(random_bytes(6));
        if (is_link($stageDir) || !@mkdir($stageDir, 0750, false)) {
            throw new RuntimeException('Unable to create checkpoint staging directory.');
        }

        $totalBytes = 0;
        try {
            foreach ($entries as $entry) {
                $destPath = PathConfinement::resolveWithinRoot(
                    $stageDir,
                    $entry['path'],
                    mustExist: false,
                    denySensitiveFiles: $cfg['deny_sensitive'],
                );
                $destParent = dirname($destPath);
                if (!is_dir($destParent) && !@mkdir($destParent, 0750, true) && !is_dir($destParent)) {
                    throw new RuntimeException("Unable to create staged parent directory for '{$entry['path']}'.");
                }

                $fh = @fopen($destPath, 'wb');
                if ($fh === false) {
                    throw new RuntimeException("Unable to open staged file '{$entry['path']}' for writing.");
                }

                $hashCtx = hash_init('sha256');
                $writtenTotal = 0;

                try {
                    foreach ($entry['chunks'] as $chunkHash) {
                        try {
                            $chunkBytes = null;
                            $chunkStore->getChunk($chunkHash)->then(static function (?string $data) use (&$chunkBytes): void {
                                $chunkBytes = $data;
                            });
                        } catch (Throwable $e) {
                            return [
                                'ok' => false,
                                'committed' => false,
                                'checkpoint_id' => $checkpointId,
                                'corrupt_chunks' => [$chunkHash],
                                'error' => PrivacySanitizer::sanitizeString($e->getMessage()),
                                'provenance' => Provenance::Measured->value,
                            ];
                        }

                        if ($chunkBytes === null) {
                            return [
                                'ok' => false,
                                'committed' => false,
                                'checkpoint_id' => $checkpointId,
                                'missing_chunks' => [$chunkHash],
                                'error' => "Chunk {$chunkHash} disappeared during checkpoint staging.",
                                'provenance' => Provenance::Measured->value,
                            ];
                        }

                        if (!hash_equals($chunkHash, hash('sha256', $chunkBytes))) {
                            return [
                                'ok' => false,
                                'committed' => false,
                                'checkpoint_id' => $checkpointId,
                                'corrupt_chunks' => [$chunkHash],
                                'error' => "Chunk SHA-256 verification failed for {$chunkHash}.",
                                'provenance' => Provenance::Measured->value,
                            ];
                        }

                        self::writeAll($fh, $chunkBytes);
                        hash_update($hashCtx, $chunkBytes);
                        $writtenTotal += strlen($chunkBytes);
                    }
                    fflush($fh);
                } finally {
                    fclose($fh);
                }

                $actualSha = hash_final($hashCtx);
                if ($writtenTotal !== $entry['size_bytes'] || !hash_equals($entry['sha256'], $actualSha)) {
                    return [
                        'ok' => false,
                        'committed' => false,
                        'checkpoint_id' => $checkpointId,
                        'corrupt_files' => [$entry['path']],
                        'error' => "File integrity verification failed for '{$entry['path']}'.",
                        'provenance' => Provenance::Measured->value,
                    ];
                }

                $totalBytes += $writtenTotal;
            }

            if ($normMarker !== null) {
                $stagedMarker = PathConfinement::resolveWithinRoot(
                    $stageDir,
                    $normMarker,
                    mustExist: false,
                    denySensitiveFiles: $cfg['deny_sensitive'],
                );
                if (!is_file($stagedMarker)) {
                    return [
                        'ok' => false,
                        'committed' => false,
                        'checkpoint_id' => $checkpointId,
                        'marker_present' => false,
                        'missing_marker' => $normMarker,
                        'error' => "Required commit marker '{$normMarker}' missing after staging.",
                        'provenance' => Provenance::Measured->value,
                    ];
                }
            }

            // Re-validate target immediately before swap to guard against symlink races.
            $finalTarget = PathConfinement::resolveWithinRoot(
                $cfg['root_path'],
                $normRel,
                mustExist: false,
                denySensitiveFiles: $cfg['deny_sensitive'],
            );
            if (is_link($finalTarget)) {
                throw new RuntimeException('Symlink traversal inside storage share is denied.');
            }
            if (file_exists($finalTarget) && !is_dir($finalTarget)) {
                throw new RuntimeException('Checkpoint target exists and is not a directory.');
            }

            self::atomicReplaceDirectory($stageDir, $finalTarget, $parentDir, $checkpointId);
            $stageDir = '';

            return [
                'ok' => true,
                'committed' => true,
                'checkpoint_id' => $checkpointId,
                'marker_present' => true,
                'files_count' => count($entries),
                'total_bytes' => $totalBytes,
                'provenance' => Provenance::Measured->value,
            ];
        } finally {
            if ($stageDir !== '' && is_dir($stageDir)) {
                self::removeTree($stageDir);
            }
        }
    }

    /**
     * Resolve or lazily construct the LocalChunkStore bound to a root.
     */
    private function resolveChunkStore(string $rootName): LocalChunkStore
    {
        $cfg = $this->requireRoot($rootName);
        $id = PathConfinement::validateShareId($rootName);
        if ($cfg['chunk_store'] !== null) {
            return $cfg['chunk_store'];
        }
        if ($this->defaultChunkStore !== null) {
            return $this->defaultChunkStore;
        }

        $chunkDir = $cfg['root_path'] . DIRECTORY_SEPARATOR . JailedFilesystemStore::STAGING_DIR . DIRECTORY_SEPARATOR . 'chunks';
        $capacity = PHP_INT_SIZE >= 8 ? 1_099_511_627_776 : 1_073_741_824;
        $store = new LocalChunkStore(
            peerId: "sync-{$id}",
            rootPath: $chunkDir,
            capacityBytes: $capacity,
            shareId: $id,
            displayName: "Checkpoint Chunks ({$id})",
            provenance: Provenance::Measured,
        );
        $this->roots[$id]['chunk_store'] = $store;

        return $store;
    }

    /**
     * @return array{root_path: string, chunk_store: ?LocalChunkStore, deny_sensitive: bool}
     */
    private function requireRoot(string $rootName): array
    {
        $id = PathConfinement::validateShareId($rootName);
        if (!isset($this->roots[$id])) {
            throw new RuntimeException("Unknown checkpoint sync root '{$id}'.");
        }

        return $this->roots[$id];
    }

    private function normalizeCheckedPath(string $path, bool $denySensitive, bool $allowEmpty): string
    {
        if (str_starts_with($path, '/') || str_starts_with($path, '\\')) {
            throw new InvalidArgumentException('Absolute paths are not allowed.');
        }

        $norm = PathConfinement::normalizeVirtualPath($path, $denySensitive);
        if ($norm === '') {
            if (!$allowEmpty) {
                throw new InvalidArgumentException('Path must not be empty.');
            }

            return '';
        }

        foreach (explode('/', $norm) as $segment) {
            if (self::isInternalDirName($segment)) {
                throw new InvalidArgumentException('Access to internal checkpoint staging directory is denied.');
            }
        }

        return $norm;
    }

    /**
     * Recursively collect relative POSIX paths of all regular files, explicitly rejecting any symlink.
     *
     * @return list<string>
     */
    private function collectFilesNoSymlinks(string $baseDir, bool $denySensitive, string $prefix = ''): array
    {
        $items = @scandir($baseDir);
        if ($items === false) {
            throw new RuntimeException('Unable to read sync directory.');
        }
        sort($items, SORT_STRING);

        $files = [];
        foreach ($items as $name) {
            if ($name === '.' || $name === '..') {
                continue;
            }
            $full = $baseDir . DIRECTORY_SEPARATOR . $name;
            if (is_link($full)) {
                throw new RuntimeException('Symlink detected inside sync directory; refusing traversal.');
            }
            if (self::isInternalDirName($name)) {
                continue;
            }

            $rel = $prefix === '' ? $name : "{$prefix}/{$name}";
            PathConfinement::normalizeVirtualPath($rel, $denySensitive);

            if (is_dir($full)) {
                foreach ($this->collectFilesNoSymlinks($full, $denySensitive, $rel) as $child) {
                    $files[] = $child;
                }
            } elseif (is_file($full)) {
                $files[] = $rel;
            } else {
                throw new RuntimeException("Unsupported filesystem entry encountered at '{$rel}'.");
            }
        }

        return $files;
    }

    /**
     * @param array<mixed> $rawFiles
     * @return list<array{path: string, size_bytes: int, sha256: string, chunks: list<string>}>
     */
    private function validateManifestFiles(array $rawFiles, bool $denySensitive): array
    {
        $entries = [];
        /** @var array<string, true> $seenFiles */
        $seenFiles = [];
        /** @var array<string, true> $seenDirs */
        $seenDirs = [];

        foreach ($rawFiles as $idx => $row) {
            if (!is_array($row)) {
                throw new InvalidArgumentException("Manifest entry at index {$idx} must be an object.");
            }
            if (!isset($row['path']) || !is_string($row['path'])) {
                throw new InvalidArgumentException("Manifest entry at index {$idx} requires a string path.");
            }
            $normPath = $this->normalizeCheckedPath($row['path'], $denySensitive, allowEmpty: false);
            $lowerPath = strtolower($normPath);
            if (isset($seenFiles[$lowerPath])) {
                throw new InvalidArgumentException("Duplicate manifest path '{$normPath}'.");
            }
            if (isset($seenDirs[$lowerPath])) {
                throw new InvalidArgumentException("Manifest path collision between file and directory '{$normPath}'.");
            }

            $parts = explode('/', $normPath);
            $accum = '';
            for ($p = 0, $n = count($parts) - 1; $p < $n; $p++) {
                $accum = $accum === '' ? $parts[$p] : "{$accum}/{$parts[$p]}";
                $lowerDir = strtolower($accum);
                if (isset($seenFiles[$lowerDir])) {
                    throw new InvalidArgumentException("Manifest path collision between directory and file '{$accum}'.");
                }
                $seenDirs[$lowerDir] = true;
            }
            $seenFiles[$lowerPath] = true;

            if (!isset($row['size_bytes']) || !is_int($row['size_bytes']) || $row['size_bytes'] < 0) {
                throw new InvalidArgumentException("Manifest entry '{$normPath}' requires non-negative integer size_bytes.");
            }
            if (!isset($row['sha256']) || !is_string($row['sha256'])) {
                throw new InvalidArgumentException("Manifest entry '{$normPath}' requires a SHA-256 string.");
            }
            $fileSha = self::validateLowerSha256($row['sha256']);

            if (!isset($row['chunks']) || !is_array($row['chunks']) || !array_is_list($row['chunks'])) {
                throw new InvalidArgumentException("Manifest entry '{$normPath}' requires a chunks list.");
            }
            $chunks = [];
            foreach ($row['chunks'] as $chunkHash) {
                if (!is_string($chunkHash)) {
                    throw new InvalidArgumentException("Manifest chunk hash for '{$normPath}' must be a string.");
                }
                $chunks[] = self::validateLowerSha256($chunkHash);
            }

            $entries[] = [
                'path' => $normPath,
                'size_bytes' => $row['size_bytes'],
                'sha256' => $fileSha,
                'chunks' => $chunks,
            ];
        }

        usort($entries, static fn (array $a, array $b): int => strcmp($a['path'], $b['path']));

        return $entries;
    }

    private function ensureJailedParentDir(string $rootDir, string $normRel, bool $denySensitive): string
    {
        $segments = explode('/', $normRel);
        array_pop($segments);
        $current = $rootDir;
        $built = '';

        foreach ($segments as $segment) {
            $built = $built === '' ? $segment : "{$built}/{$segment}";
            $next = PathConfinement::resolveWithinRoot($rootDir, $built, mustExist: false, denySensitiveFiles: $denySensitive);
            if (is_link($next)) {
                throw new RuntimeException('Symlink traversal inside storage share is denied.');
            }
            if (!is_dir($next)) {
                if (file_exists($next)) {
                    throw new RuntimeException("Parent path '{$built}' exists and is not a directory.");
                }
                if (!@mkdir($next, 0750, false) && !is_dir($next)) {
                    throw new RuntimeException("Unable to create parent directory '{$built}'.");
                }
            }
            $current = $next;
        }

        return $current;
    }

    private static function atomicReplaceDirectory(
        string $stageDir,
        string $targetDir,
        string $parentDir,
        string $checkpointId,
    ): void {
        $oldDir = null;
        if (is_dir($targetDir)) {
            $oldDir = $parentDir . DIRECTORY_SEPARATOR . self::OLD_DIR_PREFIX . $checkpointId . '-' . bin2hex(random_bytes(6));
            if (!@rename($targetDir, $oldDir)) {
                throw new RuntimeException('Unable to stage existing checkpoint target directory for atomic swap.');
            }
        }

        if (!@rename($stageDir, $targetDir)) {
            if ($oldDir !== null && is_dir($oldDir)) {
                @rename($oldDir, $targetDir);
            }
            throw new RuntimeException('Unable to rename staged checkpoint directory into place.');
        }

        if ($oldDir !== null && is_dir($oldDir)) {
            self::removeTree($oldDir);
        }
    }

    private static function removeTree(string $dir): void
    {
        if (is_link($dir)) {
            @unlink($dir);

            return;
        }
        if (!is_dir($dir)) {
            return;
        }

        $it = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($dir, RecursiveDirectoryIterator::SKIP_DOTS),
            RecursiveIteratorIterator::CHILD_FIRST
        );
        /** @var SplFileInfo $item */
        foreach ($it as $item) {
            if ($item->isDir() && !$item->isLink()) {
                @rmdir($item->getPathname());
            } else {
                @unlink($item->getPathname());
            }
        }
        @rmdir($dir);
    }

    /**
     * @param resource $fh
     */
    private static function readExact($fh, int $maxBytes): string
    {
        $buf = '';
        while (strlen($buf) < $maxBytes && !feof($fh)) {
            $chunk = fread($fh, $maxBytes - strlen($buf));
            if ($chunk === false) {
                throw new RuntimeException('Failed reading file during checkpoint chunking.');
            }
            if ($chunk === '') {
                break;
            }
            $buf .= $chunk;
        }

        return $buf;
    }

    /**
     * @param resource $fh
     */
    private static function writeAll($fh, string $bytes): void
    {
        $total = strlen($bytes);
        $offset = 0;
        while ($offset < $total) {
            $written = fwrite($fh, $offset === 0 ? $bytes : substr($bytes, $offset));
            if ($written === false || $written === 0) {
                throw new RuntimeException('Incomplete write while staging checkpoint file.');
            }
            $offset += $written;
        }
    }

    public static function validateLowerSha256(string $hash): string
    {
        if (preg_match(self::LOWER_SHA256_PATTERN, $hash) !== 1) {
            throw new InvalidArgumentException('Chunk/file hash must be a 64-character lowercase SHA-256 hex digest.');
        }

        return $hash;
    }

    private static function isInternalDirName(string $name): bool
    {
        $lower = strtolower($name);

        return strcasecmp($name, JailedFilesystemStore::STAGING_DIR) === 0
            || str_starts_with($lower, self::STAGE_DIR_PREFIX)
            || str_starts_with($lower, self::OLD_DIR_PREFIX);
    }
}
