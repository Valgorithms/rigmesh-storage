<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Storage;

use InvalidArgumentException;
use React\Promise\PromiseInterface;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use RuntimeException;
use SplFileInfo;
use Valgorithms\Rigmesh\Protocol\Dto\StorageShareDescriptor;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Enum\StorageShareMode;
use Valgorithms\Rigmesh\Protocol\HostDomain;

use function React\Promise\resolve;

/**
 * Content-addressed SHA-256 disk chunk store enforcing a capacity limit and verifying integrity on write and read.
 */
final class LocalChunkStore implements ChunkStoreInterface
{
    private readonly string $rootPath;
    private bool $healthy = true;

    public function __construct(
        private readonly string $peerId,
        string $rootPath,
        private readonly int $capacityBytes,
        private readonly string $shareId = 'pool-chunks',
        private readonly string $displayName = 'Local Chunk Store',
        private readonly Provenance $provenance = Provenance::Measured,
        private readonly ?OsEnvironment $osEnv = null,
        ?string $hostDomain = null,
    ) {
        if ($capacityBytes <= 0) {
            throw new InvalidArgumentException('Chunk store capacity must be positive.');
        }
        if (!is_dir($rootPath) && !@mkdir($rootPath, 0750, true) && !is_dir($rootPath)) {
            throw new RuntimeException('Unable to create local chunk store directory.');
        }
        $real = realpath($rootPath);
        if ($real === false) {
            throw new RuntimeException('Unable to resolve local chunk store root.');
        }
        $this->rootPath = $real;
        $this->hostDomain = HostDomain::normalize($hostDomain);
    }

    private readonly ?string $hostDomain;

    public function peerId(): string
    {
        return $this->peerId;
    }

    public function capacityBytes(): int
    {
        return $this->capacityBytes;
    }

    public function usedBytes(): int
    {
        $total = 0;
        $it = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($this->rootPath, RecursiveDirectoryIterator::SKIP_DOTS),
            RecursiveIteratorIterator::LEAVES_ONLY
        );
        /** @var SplFileInfo $item */
        foreach ($it as $item) {
            if ($item->isFile() && !$item->isLink() && str_ends_with($item->getFilename(), '.chunk')) {
                $size = $item->getSize();
                if ($size !== false && $size > 0) {
                    $total += $size;
                }
            }
        }

        return $total;
    }

    public function availableBytes(): int
    {
        return max(0, $this->capacityBytes - $this->usedBytes());
    }

    public function isHealthy(): bool
    {
        return $this->healthy;
    }

    public function setHealthy(bool $healthy): void
    {
        $this->healthy = $healthy;
    }

    public function isLocal(): bool
    {
        return true;
    }

    public function putChunk(string $chunkId, string $bytes): PromiseInterface
    {
        $id = self::validateChunkId($chunkId);
        if (!hash_equals($id, hash('sha256', $bytes))) {
            throw new RuntimeException('Chunk bytes do not match SHA-256 chunk ID.');
        }

        $path = $this->chunkPath($id);
        if (is_file($path)) {
            return resolve(true);
        }

        $len = strlen($bytes);
        if ($this->usedBytes() + $len > $this->capacityBytes) {
            return resolve(false);
        }

        $dir = dirname($path);
        if (!is_dir($dir) && !@mkdir($dir, 0750, true) && !is_dir($dir)) {
            throw new RuntimeException('Unable to create chunk shard directory.');
        }

        $tmp = $path . '.tmp-' . bin2hex(random_bytes(4));
        $fh = @fopen($tmp, 'wb');
        if ($fh === false) {
            throw new RuntimeException('Unable to write chunk temp file.');
        }
        try {
            $written = fwrite($fh, $bytes);
            if ($written !== $len) {
                throw new RuntimeException('Incomplete chunk write.');
            }
            fflush($fh);
        } finally {
            fclose($fh);
        }

        JailedFilesystemStore::atomicReplace($tmp, $path);

        return resolve(true);
    }

    public function getChunk(string $chunkId): PromiseInterface
    {
        $id = self::validateChunkId($chunkId);
        $path = $this->chunkPath($id);
        if (!is_file($path)) {
            return resolve(null);
        }

        $bytes = @file_get_contents($path);
        if ($bytes === false) {
            return resolve(null);
        }
        if (!hash_equals($id, hash('sha256', $bytes))) {
            throw new RuntimeException("Local chunk integrity check failed for {$id}.");
        }

        return resolve($bytes);
    }

    public function hasChunk(string $chunkId): PromiseInterface
    {
        $id = self::validateChunkId($chunkId);

        return resolve(is_file($this->chunkPath($id)));
    }

    public function deleteChunk(string $chunkId): PromiseInterface
    {
        $id = self::validateChunkId($chunkId);
        $path = $this->chunkPath($id);
        if (!is_file($path)) {
            return resolve(false);
        }

        return resolve(@unlink($path));
    }

    public function listChunkIds(): PromiseInterface
    {
        $ids = [];
        $it = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($this->rootPath, RecursiveDirectoryIterator::SKIP_DOTS),
            RecursiveIteratorIterator::LEAVES_ONLY
        );
        /** @var SplFileInfo $item */
        foreach ($it as $item) {
            $name = $item->getFilename();
            if ($item->isFile() && !$item->isLink() && str_ends_with($name, '.chunk')) {
                $id = substr($name, 0, -6);
                if (preg_match('/^[0-9a-f]{64}$/', $id) === 1) {
                    $ids[] = $id;
                }
            }
        }
        sort($ids);

        return resolve($ids);
    }

    public function descriptor(): StorageShareDescriptor
    {
        $used = $this->usedBytes();
        $os = $this->osEnv ?? match (PHP_OS_FAMILY) {
            'Windows' => OsEnvironment::Windows,
            'Linux' => OsEnvironment::LinuxNative,
            default => OsEnvironment::Unknown,
        };

        return new StorageShareDescriptor(
            shareId: $this->shareId,
            displayName: $this->displayName,
            mode: StorageShareMode::ReadWrite,
            quotaBytes: $this->capacityBytes,
            usedBytes: $used,
            availableBytes: max(0, $this->capacityBytes - $used),
            peerId: $this->peerId,
            provenance: $this->provenance,
            osEnv: $os,
            hostDomain: $this->hostDomain,
        );
    }

    public static function validateChunkId(string $chunkId): string
    {
        $lower = strtolower($chunkId);
        if (preg_match('/^[0-9a-f]{64}$/', $lower) !== 1) {
            throw new InvalidArgumentException('Chunk ID must be a 64-character lowercase SHA-256 hex digest.');
        }

        return $lower;
    }

    private function chunkPath(string $chunkId): string
    {
        $prefix = substr($chunkId, 0, 2);

        return $this->rootPath . DIRECTORY_SEPARATOR . $prefix . DIRECTORY_SEPARATOR . $chunkId . '.chunk';
    }
}
