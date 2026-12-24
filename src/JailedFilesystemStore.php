<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Storage;

use InvalidArgumentException;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use RuntimeException;
use SplFileInfo;
use Valgorithms\Rigmesh\Protocol\Dto\StorageEntry;
use Valgorithms\Rigmesh\Protocol\Dto\StorageShareDescriptor;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Enum\StorageEntryKind;
use Valgorithms\Rigmesh\Protocol\Enum\StorageShareMode;

/**
 * Default-closed jailed local filesystem store with cross-OS path confinement,
 * byte quotas, range reads, hash manifests, and resumable SHA-256 verified atomic uploads.
 */
final class JailedFilesystemStore
{
    public const int MAX_CHUNK_BYTES = 4_194_304; // 4 MiB
    public const string STAGING_DIR = '.rigmesh-staging';

    /** @var array<string, ShareConfig> */
    private array $shares = [];

    /**
     * @var array<string, array{
     *   upload_id: string,
     *   share_id: string,
     *   virtual_path: string,
     *   staging_path: string,
     *   expected_size: int,
     *   expected_sha256: ?string,
     *   bytes_written: int
     * }>
     */
    private array $uploads = [];

    /**
     * @param list<ShareConfig> $initialShares
     */
    public function __construct(array $initialShares = [])
    {
        foreach ($initialShares as $share) {
            $this->registerShare($share);
        }
    }

    public function registerShare(ShareConfig $config): void
    {
        $realRoot = realpath($config->rootPath);
        if ($realRoot === false || !is_dir($realRoot)) {
            throw new RuntimeException("Storage share root for '{$config->shareId}' does not exist or is not a directory.");
        }
        $this->shares[$config->shareId] = new ShareConfig(
            shareId: $config->shareId,
            rootPath: $realRoot,
            displayName: $config->displayName,
            mode: $config->mode,
            quotaBytes: max(0, $config->quotaBytes),
            denySensitiveFiles: $config->denySensitiveFiles,
        );
    }

    public function unregisterShare(string $shareId): bool
    {
        if (!isset($this->shares[$shareId])) {
            return false;
        }
        foreach (array_keys($this->uploads) as $uploadId) {
            if ($this->uploads[$uploadId]['share_id'] === $shareId) {
                $this->abortUpload($uploadId);
            }
        }
        unset($this->shares[$shareId]);

        return true;
    }

    public function shareConfig(string $shareId): ShareConfig
    {
        $id = PathConfinement::validateShareId($shareId);
        if (!isset($this->shares[$id])) {
            throw new RuntimeException("Unknown storage share '{$id}'.");
        }

        return $this->shares[$id];
    }

    /**
     * @param list<string> $allowedShareIds Optional allowlist filter (empty = all registered shares)
     * @return list<StorageShareDescriptor>
     */
    public function listShareDescriptors(
        ?string $peerId = null,
        Provenance $provenance = Provenance::Measured,
        ?OsEnvironment $osEnv = null,
        array $allowedShareIds = [],
    ): array {
        $resolvedOs = $osEnv ?? self::detectOs();
        $out = [];
        $ids = array_keys($this->shares);
        sort($ids);

        foreach ($ids as $id) {
            if ($allowedShareIds !== [] && !in_array($id, $allowedShareIds, true)) {
                continue;
            }
            $cfg = $this->shares[$id];
            $used = $this->usedBytes($id);
            $diskFree = @disk_free_space($cfg->rootPath);
            $freeOnDisk = is_float($diskFree) || is_int($diskFree) ? max(0, (int) $diskFree) : 0;
            $quota = $cfg->quotaBytes > 0 ? $cfg->quotaBytes : ($used + $freeOnDisk);
            $available = $cfg->quotaBytes > 0 ? max(0, $cfg->quotaBytes - $used) : $freeOnDisk;

            $out[] = new StorageShareDescriptor(
                shareId: $cfg->shareId,
                displayName: $cfg->displayName,
                mode: $cfg->mode,
                quotaBytes: $quota,
                usedBytes: $used,
                availableBytes: $available,
                peerId: $peerId,
                provenance: $provenance,
                osEnv: $resolvedOs,
            );
        }

        return $out;
    }

    public function usedBytes(string $shareId): int
    {
        $cfg = $this->shareConfig($shareId);
        $total = 0;

        $it = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($cfg->rootPath, RecursiveDirectoryIterator::SKIP_DOTS),
            RecursiveIteratorIterator::LEAVES_ONLY
        );

        /** @var SplFileInfo $item */
        foreach ($it as $item) {
            $rel = $this->relativeVirtualPath($cfg->rootPath, $item->getPathname());
            if ($rel === null || $this->isStagingPath($rel) || $item->isLink() || !$item->isFile()) {
                continue;
            }
            $size = $item->getSize();
            if ($size !== false && $size > 0) {
                $total += $size;
            }
        }

        return $total;
    }

    /**
     * @return list<StorageEntry>
     */
    public function list(string $shareId, string $virtualPath = ''): array
    {
        $cfg = $this->shareConfig($shareId);
        $norm = PathConfinement::normalizeVirtualPath($virtualPath, $cfg->denySensitiveFiles);
        $target = PathConfinement::resolveWithinRoot($cfg->rootPath, $norm, mustExist: true, denySensitiveFiles: $cfg->denySensitiveFiles);
        if (!is_dir($target)) {
            throw new RuntimeException('Requested path is not a directory.');
        }

        $items = @scandir($target);
        if ($items === false) {
            throw new RuntimeException('Unable to read storage directory.');
        }

        $entries = [];
        foreach ($items as $name) {
            if ($name === '.' || $name === '..') {
                continue;
            }
            if ($norm === '' && strcasecmp($name, self::STAGING_DIR) === 0) {
                continue;
            }
            $entryRel = $norm === '' ? $name : "{$norm}/{$name}";
            $full = $target . DIRECTORY_SEPARATOR . $name;
            if (is_link($full)) {
                continue;
            }
            try {
                PathConfinement::normalizeVirtualPath($entryRel, $cfg->denySensitiveFiles);
            } catch (InvalidArgumentException) {
                continue;
            }
            $isDir = is_dir($full);
            $mtime = @filemtime($full);
            $size = $isDir ? 0 : (int) (@filesize($full) ?: 0);

            $entries[] = new StorageEntry(
                path: $entryRel,
                kind: $isDir ? StorageEntryKind::Directory : StorageEntryKind::File,
                sizeBytes: $size,
                modifiedAtUnix: $mtime !== false ? $mtime : 0,
            );
        }

        usort($entries, static function (StorageEntry $a, StorageEntry $b): int {
            if ($a->kind !== $b->kind) {
                return $a->kind === StorageEntryKind::Directory ? -1 : 1;
            }

            return strcmp($a->path, $b->path);
        });

        return $entries;
    }

    public function stat(string $shareId, string $virtualPath, bool $computeHash = false): StorageEntry
    {
        $cfg = $this->shareConfig($shareId);
        $norm = PathConfinement::normalizeVirtualPath($virtualPath, $cfg->denySensitiveFiles);
        $full = PathConfinement::resolveWithinRoot($cfg->rootPath, $norm, mustExist: true, denySensitiveFiles: $cfg->denySensitiveFiles);
        $isDir = is_dir($full);
        $mtime = @filemtime($full);
        $size = $isDir ? 0 : (int) (@filesize($full) ?: 0);
        $sha = null;
        if (!$isDir && $computeHash) {
            $hash = @hash_file('sha256', $full);
            if ($hash === false) {
                throw new RuntimeException('Unable to compute file checksum.');
            }
            $sha = $hash;
        }

        return new StorageEntry(
            path: $norm,
            kind: $isDir ? StorageEntryKind::Directory : StorageEntryKind::File,
            sizeBytes: $size,
            modifiedAtUnix: $mtime !== false ? $mtime : 0,
            sha256: $sha,
        );
    }

    public function mkdir(string $shareId, string $virtualPath): StorageEntry
    {
        $cfg = $this->shareConfig($shareId);
        if ($cfg->mode === StorageShareMode::ReadOnly) {
            throw new RuntimeException('Storage share is read-only.');
        }
        $norm = PathConfinement::normalizeVirtualPath($virtualPath, $cfg->denySensitiveFiles);
        if ($norm === '') {
            return $this->stat($shareId, '');
        }
        $target = PathConfinement::resolveWithinRoot($cfg->rootPath, $norm, mustExist: false, denySensitiveFiles: $cfg->denySensitiveFiles);
        if (!is_dir($target)) {
            if (file_exists($target)) {
                throw new RuntimeException('A file already exists at that path.');
            }
            if (!@mkdir($target, 0750, true) && !is_dir($target)) {
                throw new RuntimeException('Unable to create directory.');
            }
        }

        return $this->stat($shareId, $norm);
    }

    public function rename(string $shareId, string $fromVirtualPath, string $toVirtualPath): StorageEntry
    {
        $cfg = $this->shareConfig($shareId);
        if ($cfg->mode !== StorageShareMode::ReadWrite) {
            throw new RuntimeException('Rename requires a read_write storage share.');
        }
        $fromNorm = PathConfinement::normalizeVirtualPath($fromVirtualPath, $cfg->denySensitiveFiles);
        $toNorm = PathConfinement::normalizeVirtualPath($toVirtualPath, $cfg->denySensitiveFiles);
        if ($fromNorm === '' || $toNorm === '') {
            throw new InvalidArgumentException('Cannot rename share root.');
        }
        $fromFull = PathConfinement::resolveWithinRoot($cfg->rootPath, $fromNorm, mustExist: true, denySensitiveFiles: $cfg->denySensitiveFiles);
        $toFull = PathConfinement::resolveWithinRoot($cfg->rootPath, $toNorm, mustExist: false, denySensitiveFiles: $cfg->denySensitiveFiles);
        $parent = dirname($toFull);
        if (!is_dir($parent) && !@mkdir($parent, 0750, true) && !is_dir($parent)) {
            throw new RuntimeException('Unable to create destination parent directory.');
        }

        self::atomicReplace($fromFull, $toFull);

        return $this->stat($shareId, $toNorm);
    }

    public function delete(string $shareId, string $virtualPath, bool $recursive = false): bool
    {
        $cfg = $this->shareConfig($shareId);
        if ($cfg->mode !== StorageShareMode::ReadWrite) {
            throw new RuntimeException('Delete requires a read_write storage share.');
        }
        $norm = PathConfinement::normalizeVirtualPath($virtualPath, $cfg->denySensitiveFiles);
        if ($norm === '') {
            throw new InvalidArgumentException('Cannot delete share root.');
        }
        $target = PathConfinement::resolveWithinRoot($cfg->rootPath, $norm, mustExist: false, denySensitiveFiles: $cfg->denySensitiveFiles);
        if (!file_exists($target)) {
            return false;
        }
        if (is_file($target)) {
            if (!@unlink($target)) {
                throw new RuntimeException('Unable to delete file.');
            }

            return true;
        }
        if (!$recursive) {
            if (!@rmdir($target)) {
                throw new RuntimeException('Directory is not empty or could not be removed.');
            }

            return true;
        }

        $it = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($target, RecursiveDirectoryIterator::SKIP_DOTS),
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
        if (!@rmdir($target)) {
            throw new RuntimeException('Unable to remove directory tree.');
        }

        return true;
    }

    /**
     * @return array{data: string, offset: int, length: int, total_size: int, eof: bool, chunk_sha256: string}
     */
    public function readRange(string $shareId, string $virtualPath, int $offset = 0, int $maxBytes = 1_048_576): array
    {
        if ($offset < 0 || $maxBytes < 0) {
            throw new InvalidArgumentException('Read offset and length must be non-negative.');
        }
        $clamped = min($maxBytes, self::MAX_CHUNK_BYTES);
        $cfg = $this->shareConfig($shareId);
        $norm = PathConfinement::normalizeVirtualPath($virtualPath, $cfg->denySensitiveFiles);
        $full = PathConfinement::resolveWithinRoot($cfg->rootPath, $norm, mustExist: true, denySensitiveFiles: $cfg->denySensitiveFiles);
        if (!is_file($full)) {
            throw new RuntimeException('Requested path is not a file.');
        }
        $totalSize = (int) (@filesize($full) ?: 0);
        if ($offset >= $totalSize || $clamped === 0) {
            return [
                'data' => '',
                'offset' => $offset,
                'length' => 0,
                'total_size' => $totalSize,
                'eof' => $offset >= $totalSize,
                'chunk_sha256' => hash('sha256', ''),
            ];
        }

        $fh = @fopen($full, 'rb');
        if ($fh === false) {
            throw new RuntimeException('Unable to open file for reading.');
        }
        try {
            if (fseek($fh, $offset) !== 0) {
                throw new RuntimeException('Unable to seek to requested offset.');
            }
            $data = fread($fh, $clamped);
            if ($data === false) {
                throw new RuntimeException('Unable to read requested range.');
            }
        } finally {
            fclose($fh);
        }

        $len = strlen($data);

        return [
            'data' => $data,
            'offset' => $offset,
            'length' => $len,
            'total_size' => $totalSize,
            'eof' => ($offset + $len) >= $totalSize,
            'chunk_sha256' => hash('sha256', $data),
        ];
    }

    /**
     * @return list<StorageEntry>
     */
    public function manifest(string $shareId, string $virtualPath = '', bool $includeHashes = true): array
    {
        $cfg = $this->shareConfig($shareId);
        $norm = PathConfinement::normalizeVirtualPath($virtualPath, $cfg->denySensitiveFiles);
        $base = PathConfinement::resolveWithinRoot($cfg->rootPath, $norm, mustExist: true, denySensitiveFiles: $cfg->denySensitiveFiles);
        if (!is_dir($base)) {
            throw new RuntimeException('Manifest path must be a directory.');
        }

        $entries = [];
        $it = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($base, RecursiveDirectoryIterator::SKIP_DOTS),
            RecursiveIteratorIterator::LEAVES_ONLY
        );

        /** @var SplFileInfo $item */
        foreach ($it as $item) {
            if ($item->isLink() || !$item->isFile()) {
                continue;
            }
            $rel = $this->relativeVirtualPath($cfg->rootPath, $item->getPathname());
            if ($rel === null || $this->isStagingPath($rel)) {
                continue;
            }
            try {
                PathConfinement::normalizeVirtualPath($rel, $cfg->denySensitiveFiles);
            } catch (InvalidArgumentException) {
                continue;
            }
            $size = (int) ($item->getSize() ?: 0);
            $mtime = $item->getMTime();
            $sha = null;
            if ($includeHashes) {
                $hash = @hash_file('sha256', $item->getPathname());
                if ($hash === false) {
                    throw new RuntimeException('Unable to hash file for manifest.');
                }
                $sha = $hash;
            }

            $entries[] = new StorageEntry(
                path: $rel,
                kind: StorageEntryKind::File,
                sizeBytes: $size,
                modifiedAtUnix: $mtime !== false ? $mtime : 0,
                sha256: $sha,
            );
        }

        usort($entries, static fn (StorageEntry $a, StorageEntry $b): int => strcmp($a->path, $b->path));

        return $entries;
    }

    /**
     * @return array{upload_id: string, share_id: string, path: string, expected_size: int, bytes_written: int, max_chunk_bytes: int}
     */
    public function beginUpload(
        string $shareId,
        string $virtualPath,
        int $expectedSize,
        ?string $expectedSha256 = null,
        ?string $uploadId = null,
    ): array {
        $cfg = $this->shareConfig($shareId);
        if ($cfg->mode === StorageShareMode::ReadOnly) {
            throw new RuntimeException('Storage share is read-only.');
        }
        if ($expectedSize < 0) {
            throw new InvalidArgumentException('Expected upload size must be non-negative.');
        }
        if ($expectedSha256 !== null && preg_match('/^[0-9a-f]{64}$/i', $expectedSha256) !== 1) {
            throw new InvalidArgumentException('Expected SHA-256 must be a 64-character hex digest.');
        }

        $norm = PathConfinement::normalizeVirtualPath($virtualPath, $cfg->denySensitiveFiles);
        if ($norm === '') {
            throw new InvalidArgumentException('Upload path must refer to a file.');
        }
        $target = PathConfinement::resolveWithinRoot($cfg->rootPath, $norm, mustExist: false, denySensitiveFiles: $cfg->denySensitiveFiles);
        if (is_dir($target)) {
            throw new RuntimeException('Cannot overwrite a directory with a file upload.');
        }
        if ($cfg->mode === StorageShareMode::AppendOnly && file_exists($target)) {
            throw new RuntimeException('Append-only share refuses to overwrite an existing file.');
        }

        if ($cfg->quotaBytes > 0) {
            $existingTargetSize = is_file($target) ? (int) (@filesize($target) ?: 0) : 0;
            $projected = ($this->usedBytes($shareId) - $existingTargetSize) + $expectedSize;
            if ($projected > $cfg->quotaBytes) {
                throw new RuntimeException('Upload exceeds storage share quota.');
            }
        }

        $id = $uploadId ?? ('upl_' . bin2hex(random_bytes(8)));
        if (preg_match('/^[a-zA-Z0-9_-]{4,64}$/', $id) !== 1) {
            throw new InvalidArgumentException('Invalid upload ID.');
        }

        $stagingDir = $cfg->rootPath . DIRECTORY_SEPARATOR . self::STAGING_DIR;
        if (!is_dir($stagingDir) && !@mkdir($stagingDir, 0750, true) && !is_dir($stagingDir)) {
            throw new RuntimeException('Unable to create upload staging directory.');
        }

        $stagingPath = $stagingDir . DIRECTORY_SEPARATOR . $id . '.part';
        if (isset($this->uploads[$id])) {
            $existing = $this->uploads[$id];
            if ($existing['share_id'] !== $shareId || $existing['virtual_path'] !== $norm) {
                throw new RuntimeException('Upload ID already bound to a different target.');
            }

            return [
                'upload_id' => $id,
                'share_id' => $shareId,
                'path' => $norm,
                'expected_size' => $existing['expected_size'],
                'bytes_written' => $existing['bytes_written'],
                'max_chunk_bytes' => self::MAX_CHUNK_BYTES,
            ];
        }

        $fh = @fopen($stagingPath, 'wb');
        if ($fh === false) {
            throw new RuntimeException('Unable to create staging file.');
        }
        fclose($fh);

        $this->uploads[$id] = [
            'upload_id' => $id,
            'share_id' => $shareId,
            'virtual_path' => $norm,
            'staging_path' => $stagingPath,
            'expected_size' => $expectedSize,
            'expected_sha256' => $expectedSha256 !== null ? strtolower($expectedSha256) : null,
            'bytes_written' => 0,
        ];

        return [
            'upload_id' => $id,
            'share_id' => $shareId,
            'path' => $norm,
            'expected_size' => $expectedSize,
            'bytes_written' => 0,
            'max_chunk_bytes' => self::MAX_CHUNK_BYTES,
        ];
    }

    /**
     * @return array{upload_id: string, offset: int, bytes_written: int, chunk_sha256: string}
     */
    public function writeUploadChunk(string $uploadId, int $offset, string $bytes, ?string $chunkSha256 = null): array
    {
        if (!isset($this->uploads[$uploadId])) {
            throw new RuntimeException('Unknown or expired upload ID.');
        }
        $len = strlen($bytes);
        if ($len > self::MAX_CHUNK_BYTES) {
            throw new InvalidArgumentException('Upload chunk exceeds maximum allowed size.');
        }
        $computed = hash('sha256', $bytes);
        if ($chunkSha256 !== null && !hash_equals(strtolower($chunkSha256), $computed)) {
            throw new RuntimeException('Chunk SHA-256 verification failed.');
        }

        $state = $this->uploads[$uploadId];
        if ($offset !== $state['bytes_written']) {
            throw new RuntimeException("Unexpected chunk offset {$offset}; expected {$state['bytes_written']}.");
        }
        if ($offset + $len > $state['expected_size']) {
            throw new RuntimeException('Upload data exceeds declared expected size.');
        }

        $fh = @fopen($state['staging_path'], 'ab');
        if ($fh === false) {
            throw new RuntimeException('Unable to open staging file for chunk write.');
        }
        try {
            $written = fwrite($fh, $bytes);
            if ($written !== $len) {
                throw new RuntimeException('Incomplete write to staging file.');
            }
            fflush($fh);
        } finally {
            fclose($fh);
        }

        $this->uploads[$uploadId]['bytes_written'] += $len;

        return [
            'upload_id' => $uploadId,
            'offset' => $offset,
            'bytes_written' => $this->uploads[$uploadId]['bytes_written'],
            'chunk_sha256' => $computed,
        ];
    }

    public function commitUpload(string $uploadId): StorageEntry
    {
        if (!isset($this->uploads[$uploadId])) {
            throw new RuntimeException('Unknown or expired upload ID.');
        }
        $state = $this->uploads[$uploadId];
        $cfg = $this->shareConfig($state['share_id']);
        if ($state['bytes_written'] !== $state['expected_size']) {
            throw new RuntimeException('Upload is incomplete; cannot commit.');
        }

        $computed = @hash_file('sha256', $state['staging_path']);
        if ($computed === false) {
            throw new RuntimeException('Unable to verify staged upload checksum.');
        }
        if ($state['expected_sha256'] !== null && !hash_equals($state['expected_sha256'], strtolower($computed))) {
            $this->abortUpload($uploadId);
            throw new RuntimeException('Uploaded file SHA-256 verification failed.');
        }

        $target = PathConfinement::resolveWithinRoot($cfg->rootPath, $state['virtual_path'], mustExist: false, denySensitiveFiles: $cfg->denySensitiveFiles);
        if ($cfg->mode === StorageShareMode::AppendOnly && file_exists($target)) {
            $this->abortUpload($uploadId);
            throw new RuntimeException('Append-only share refuses to overwrite an existing file.');
        }

        $parent = dirname($target);
        if (!is_dir($parent) && !@mkdir($parent, 0750, true) && !is_dir($parent)) {
            throw new RuntimeException('Unable to create destination directory.');
        }

        self::atomicReplace($state['staging_path'], $target);
        unset($this->uploads[$uploadId]);

        return $this->stat($cfg->shareId, $state['virtual_path'], computeHash: true);
    }

    public function abortUpload(string $uploadId): bool
    {
        if (!isset($this->uploads[$uploadId])) {
            return false;
        }
        $path = $this->uploads[$uploadId]['staging_path'];
        unset($this->uploads[$uploadId]);
        if (is_file($path)) {
            @unlink($path);
        }

        return true;
    }

    public function abortAllUploads(): int
    {
        $count = 0;
        foreach (array_keys($this->uploads) as $id) {
            if ($this->abortUpload($id)) {
                $count++;
            }
        }

        return $count;
    }

    public function activeUploadCount(): int
    {
        return count($this->uploads);
    }

    /**
     * Cross-OS atomic file replacement (always expects closed source/target handles).
     */
    public static function atomicReplace(string $sourcePath, string $targetPath): void
    {
        if (PHP_OS_FAMILY !== 'Windows') {
            if (!@rename($sourcePath, $targetPath)) {
                throw new RuntimeException('Unable to atomically move file into place.');
            }

            return;
        }

        $backup = null;
        if (file_exists($targetPath)) {
            $backup = $targetPath . '.rigmesh-bak-' . bin2hex(random_bytes(4));
            if (!@rename($targetPath, $backup)) {
                throw new RuntimeException('Unable to stage existing target file for replacement.');
            }
        }

        if (!@rename($sourcePath, $targetPath)) {
            if ($backup !== null && file_exists($backup)) {
                @rename($backup, $targetPath);
            }
            throw new RuntimeException('Unable to move file into destination.');
        }

        if ($backup !== null && file_exists($backup)) {
            @unlink($backup);
        }
    }

    private function relativeVirtualPath(string $rootPath, string $fullPath): ?string
    {
        $root = rtrim(str_replace('\\', '/', $rootPath), '/') . '/';
        $norm = str_replace('\\', '/', $fullPath);
        if (PHP_OS_FAMILY === 'Windows') {
            if (strncasecmp($norm, $root, strlen($root)) !== 0) {
                return null;
            }
        } elseif (!str_starts_with($norm, $root)) {
            return null;
        }

        return substr($norm, strlen($root));
    }

    private function isStagingPath(string $rel): bool
    {
        $first = explode('/', $rel, 2)[0];

        return strcasecmp($first, self::STAGING_DIR) === 0;
    }

    private static function detectOs(): OsEnvironment
    {
        return match (PHP_OS_FAMILY) {
            'Windows' => OsEnvironment::Windows,
            'Linux' => OsEnvironment::LinuxNative,
            default => OsEnvironment::Unknown,
        };
    }
}
