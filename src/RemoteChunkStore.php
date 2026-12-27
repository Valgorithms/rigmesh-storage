<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Storage;

use React\Promise\PromiseInterface;
use RuntimeException;
use Throwable;
use Valgorithms\Rigmesh\Protocol\Dto\StorageShareDescriptor;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Enum\StorageShareMode;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\HostDomain;
use Valgorithms\Rigmesh\Transport\TransportInterface;

/**
 * Remote content-addressed chunk store backed by any encrypted rigmesh TransportInterface.
 */
final class RemoteChunkStore implements ChunkStoreInterface
{
    private bool $healthy = true;
    private int $cachedUsedBytes;

    public function __construct(
        private readonly string $peerId,
        private readonly TransportInterface $transport,
        private readonly int $capacityBytes,
        int $initialUsedBytes = 0,
        private readonly string $shareId = 'pool-chunks',
        private readonly string $displayName = 'Remote Chunk Store',
        private readonly Provenance $provenance = Provenance::Measured,
        private readonly OsEnvironment $osEnv = OsEnvironment::Unknown,
        ?string $hostDomain = null,
    ) {
        $this->cachedUsedBytes = max(0, $initialUsedBytes);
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
        return $this->cachedUsedBytes;
    }

    public function availableBytes(): int
    {
        return max(0, $this->capacityBytes - $this->cachedUsedBytes);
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
        return false;
    }

    public function putChunk(string $chunkId, string $bytes): PromiseInterface
    {
        $id = LocalChunkStore::validateChunkId($chunkId);

        return $this->transport->sendFrame(new Frame([
            'op' => 'storage_chunk_put',
            'share_id' => $this->shareId,
            'chunk_id' => $id,
            'transfer_bytes' => strlen($bytes),
        ], $bytes))->then(
            function (Frame $reply): bool {
                if (isset($reply->header['error'])) {
                    throw new RuntimeException((string) $reply->header['error']);
                }
                if (isset($reply->header['used_bytes'])) {
                    $this->cachedUsedBytes = max(0, (int) $reply->header['used_bytes']);
                }
                $this->healthy = true;

                return (bool) ($reply->header['stored'] ?? false);
            },
            function (Throwable $e): never {
                $this->healthy = false;
                throw $e;
            }
        );
    }

    public function getChunk(string $chunkId): PromiseInterface
    {
        $id = LocalChunkStore::validateChunkId($chunkId);

        return $this->transport->sendFrame(new Frame([
            'op' => 'storage_chunk_get',
            'share_id' => $this->shareId,
            'chunk_id' => $id,
        ]))->then(
            function (Frame $reply) use ($id): ?string {
                if (isset($reply->header['error'])) {
                    throw new RuntimeException((string) $reply->header['error']);
                }
                $this->healthy = true;
                if (!($reply->header['found'] ?? false)) {
                    return null;
                }
                if (!hash_equals($id, hash('sha256', $reply->payload))) {
                    throw new RuntimeException("Remote chunk SHA-256 mismatch for {$id}.");
                }

                return $reply->payload;
            },
            function (Throwable $e): never {
                $this->healthy = false;
                throw $e;
            }
        );
    }

    public function hasChunk(string $chunkId): PromiseInterface
    {
        $id = LocalChunkStore::validateChunkId($chunkId);

        return $this->transport->sendFrame(new Frame([
            'op' => 'storage_chunk_has',
            'share_id' => $this->shareId,
            'chunk_id' => $id,
        ]))->then(
            function (Frame $reply): bool {
                if (isset($reply->header['error'])) {
                    throw new RuntimeException((string) $reply->header['error']);
                }
                $this->healthy = true;

                return (bool) ($reply->header['found'] ?? false);
            },
            function (Throwable $e): never {
                $this->healthy = false;
                throw $e;
            }
        );
    }

    public function deleteChunk(string $chunkId): PromiseInterface
    {
        $id = LocalChunkStore::validateChunkId($chunkId);

        return $this->transport->sendFrame(new Frame([
            'op' => 'storage_chunk_delete',
            'share_id' => $this->shareId,
            'chunk_id' => $id,
        ]))->then(
            function (Frame $reply): bool {
                if (isset($reply->header['error'])) {
                    throw new RuntimeException((string) $reply->header['error']);
                }
                if (isset($reply->header['used_bytes'])) {
                    $this->cachedUsedBytes = max(0, (int) $reply->header['used_bytes']);
                }
                $this->healthy = true;

                return (bool) ($reply->header['deleted'] ?? false);
            },
            function (Throwable $e): never {
                $this->healthy = false;
                throw $e;
            }
        );
    }

    public function listChunkIds(): PromiseInterface
    {
        return $this->transport->sendFrame(new Frame([
            'op' => 'storage_chunk_stat',
            'share_id' => $this->shareId,
            'include_ids' => true,
        ]))->then(
            function (Frame $reply): array {
                if (isset($reply->header['error'])) {
                    throw new RuntimeException((string) $reply->header['error']);
                }
                if (isset($reply->header['used_bytes'])) {
                    $this->cachedUsedBytes = max(0, (int) $reply->header['used_bytes']);
                }
                $this->healthy = true;
                $raw = $reply->header['chunk_ids'] ?? [];
                if (!is_array($raw)) {
                    return [];
                }

                return array_values(array_map(static fn (mixed $v): string => (string) $v, $raw));
            },
            function (Throwable $e): never {
                $this->healthy = false;
                throw $e;
            }
        );
    }

    public function descriptor(): StorageShareDescriptor
    {
        return new StorageShareDescriptor(
            shareId: $this->shareId,
            displayName: $this->displayName,
            mode: StorageShareMode::ReadWrite,
            quotaBytes: $this->capacityBytes,
            usedBytes: $this->cachedUsedBytes,
            availableBytes: $this->availableBytes(),
            peerId: $this->peerId,
            provenance: $this->provenance,
            osEnv: $this->osEnv,
            hostDomain: $this->hostDomain,
        );
    }
}
