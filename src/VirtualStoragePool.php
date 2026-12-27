<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Storage;

use InvalidArgumentException;
use React\Promise\PromiseInterface;
use RuntimeException;
use Throwable;
use Valgorithms\Rigmesh\Protocol\Dto\StorageChunkDescriptor;
use Valgorithms\Rigmesh\Protocol\Dto\StoragePoolDescriptor;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\HostDomain;

use function React\Promise\reject;
use function React\Promise\resolve;

/**
 * Unified content-addressed storage pool combining local and encrypted remote chunk stores.
 * Supports SHA-256 deduplication, configurable replication, failover reads, rebalancing,
 * member eviction, and garbage collection on delete.
 */
final class VirtualStoragePool
{
    public readonly int $chunkSizeBytes;
    public readonly int $replicationFactor;

    /** @var array<string, ChunkStoreInterface> */
    private array $members = [];

    /**
     * @var array<string, array{
     *   key: string,
     *   size_bytes: int,
     *   sha256: string,
     *   chunks: list<StorageChunkDescriptor>,
     *   updated_at_unix: int
     * }>
     */
    private array $objects = [];

    /** @var array<string, list<string>> chunkId => list<peerId> */
    private array $chunkLocations = [];

    /**
     * @param list<ChunkStoreInterface> $members
     */
    public function __construct(
        public readonly string $poolId,
        public readonly string $displayName,
        array $members = [],
        int $chunkSizeBytes = 1_048_576,
        int $replicationFactor = 1,
        private readonly Provenance $provenance = Provenance::Measured,
        private readonly ?OsEnvironment $osEnv = null,
        private readonly bool $enforceDistinctHostDomains = true,
    ) {
        $this->chunkSizeBytes = max(4_096, min(JailedFilesystemStore::MAX_CHUNK_BYTES, $chunkSizeBytes));
        $this->replicationFactor = max(1, $replicationFactor);

        foreach ($members as $member) {
            $this->addMember($member);
        }
    }

    public function addMember(ChunkStoreInterface $member): void
    {
        $this->members[$member->peerId()] = $member;
    }

    public function removeMember(string $peerId): bool
    {
        if (!isset($this->members[$peerId])) {
            return false;
        }
        unset($this->members[$peerId]);

        return true;
    }

    /**
     * @return list<ChunkStoreInterface>
     */
    public function members(): array
    {
        return array_values($this->members);
    }

    public function descriptor(): StoragePoolDescriptor
    {
        $total = 0;
        $used = 0;
        $available = 0;
        $descs = [];
        /** @var array<string, array{quota: int, used: int}> $domainTotals */
        $domainTotals = [];

        foreach ($this->members as $member) {
            $d = $member->descriptor();
            $descs[] = $d;
            $domain = HostDomain::effectiveDomain($d->hostDomain, $member->peerId());
            if (!isset($domainTotals[$domain])) {
                $domainTotals[$domain] = ['quota' => 0, 'used' => 0];
            }
            $domainTotals[$domain]['quota'] = max($domainTotals[$domain]['quota'], $d->quotaBytes);
            $domainTotals[$domain]['used'] += $d->usedBytes;
        }

        foreach ($domainTotals as $dt) {
            $cappedUsed = min($dt['quota'], $dt['used']);
            $total += $dt['quota'];
            $used += $cappedUsed;
            $available += max(0, $dt['quota'] - $cappedUsed);
        }

        $os = $this->osEnv ?? match (PHP_OS_FAMILY) {
            'Windows' => OsEnvironment::Windows,
            'Linux' => OsEnvironment::LinuxNative,
            default => OsEnvironment::Unknown,
        };

        return new StoragePoolDescriptor(
            poolId: $this->poolId,
            displayName: $this->displayName,
            totalCapacityBytes: $total,
            usedBytes: $used,
            availableBytes: $available,
            replicationFactor: $this->replicationFactor,
            chunkCount: count($this->chunkLocations),
            objectCount: count($this->objects),
            members: $descs,
            provenance: $this->provenance,
            osEnv: $os,
        );
    }

    /**
     * @return PromiseInterface<array<string, mixed>>
     */
    public function putObject(string $virtualKey, string $data, ?int $replicationFactor = null): PromiseInterface
    {
        $key = PathConfinement::normalizeVirtualPath($virtualKey, denySensitiveFiles: true);
        if ($key === '') {
            throw new InvalidArgumentException('Object virtual key must not be empty.');
        }

        $targetReplicas = max(1, $replicationFactor ?? $this->replicationFactor);
        $totalSize = strlen($data);
        $objectSha = hash('sha256', $data);

        $chunkSpecs = [];
        if ($totalSize > 0) {
            for ($offset = 0; $offset < $totalSize; $offset += $this->chunkSizeBytes) {
                $slice = substr($data, $offset, $this->chunkSizeBytes);
                $sha = hash('sha256', $slice);
                $chunkSpecs[] = [
                    'chunk_id' => $sha,
                    'offset' => $offset,
                    'bytes' => $slice,
                ];
            }
        }

        /** @var list<StorageChunkDescriptor> $descriptors */
        $descriptors = [];
        $dedupHits = 0;
        $promise = resolve(null);

        foreach ($chunkSpecs as $spec) {
            $promise = $promise->then(function () use ($spec, $targetReplicas, &$descriptors, &$dedupHits): PromiseInterface {
                $chunkId = $spec['chunk_id'];
                $existing = $this->healthyLocations($chunkId);
                if (count($existing) >= $targetReplicas) {
                    $dedupHits++;
                    $descriptors[] = new StorageChunkDescriptor(
                        chunkId: $chunkId,
                        offsetBytes: $spec['offset'],
                        lengthBytes: strlen($spec['bytes']),
                        sha256: $chunkId,
                        replicaPeerIds: $this->chunkLocations[$chunkId] ?? $existing,
                    );

                    return resolve(null);
                }

                if ($existing !== []) {
                    $dedupHits++;
                }

                return $this->storeChunkReplicas($chunkId, $spec['bytes'], $targetReplicas, $existing)
                    ->then(function (array $replicas) use ($spec, $chunkId, &$descriptors): void {
                        if ($replicas === []) {
                            throw new RuntimeException("Insufficient healthy storage pool capacity for chunk {$chunkId}.");
                        }
                        $merged = array_values(array_unique([...($this->chunkLocations[$chunkId] ?? []), ...$replicas]));
                        $this->chunkLocations[$chunkId] = $merged;
                        $descriptors[] = new StorageChunkDescriptor(
                            chunkId: $chunkId,
                            offsetBytes: $spec['offset'],
                            lengthBytes: strlen($spec['bytes']),
                            sha256: $chunkId,
                            replicaPeerIds: $merged,
                        );
                    });
            });
        }

        return $promise->then(function () use ($key, $totalSize, $objectSha, &$descriptors, &$dedupHits): array {
            $record = [
                'key' => $key,
                'size_bytes' => $totalSize,
                'sha256' => $objectSha,
                'chunks' => $descriptors,
                'updated_at_unix' => time(),
            ];
            $this->objects[$key] = $record;

            return [
                'key' => $key,
                'size_bytes' => $totalSize,
                'sha256' => $objectSha,
                'chunk_count' => count($descriptors),
                'dedup_hits' => $dedupHits,
                'chunks' => array_map(static fn (StorageChunkDescriptor $c): array => $c->toArray(), $descriptors),
            ];
        });
    }

    /**
     * @return PromiseInterface<string>
     */
    public function getObject(string $virtualKey): PromiseInterface
    {
        $key = PathConfinement::normalizeVirtualPath($virtualKey, denySensitiveFiles: true);
        if (!isset($this->objects[$key])) {
            return reject(new RuntimeException("Pooled object '{$key}' not found."));
        }

        $meta = $this->objects[$key];
        $buffer = '';
        $promise = resolve(null);

        foreach ($meta['chunks'] as $chunk) {
            $promise = $promise->then(function () use ($chunk, &$buffer): PromiseInterface {
                return $this->fetchChunkWithFailover($chunk->chunkId)->then(static function (string $bytes) use (&$buffer): void {
                    $buffer .= $bytes;
                });
            });
        }

        return $promise->then(static function () use ($meta, &$buffer): string {
            if (!hash_equals($meta['sha256'], hash('sha256', $buffer))) {
                throw new RuntimeException("Pooled object '{$meta['key']}' failed full SHA-256 verification.");
            }

            return $buffer;
        });
    }

    /**
     * @return PromiseInterface<bool>
     */
    public function deleteObject(string $virtualKey): PromiseInterface
    {
        $key = PathConfinement::normalizeVirtualPath($virtualKey, denySensitiveFiles: true);
        if (!isset($this->objects[$key])) {
            return resolve(false);
        }

        $removedChunks = $this->objects[$key]['chunks'];
        unset($this->objects[$key]);

        $referenced = $this->allReferencedChunkIds();
        $gcTargets = [];
        foreach ($removedChunks as $chunk) {
            if (!isset($referenced[$chunk->chunkId])) {
                $gcTargets[$chunk->chunkId] = $this->chunkLocations[$chunk->chunkId] ?? $chunk->replicaPeerIds;
            }
        }

        $promise = resolve(null);
        foreach ($gcTargets as $chunkId => $peerIds) {
            foreach ($peerIds as $peerId) {
                $member = $this->members[$peerId] ?? null;
                if ($member === null || !$member->isHealthy()) {
                    continue;
                }
                $promise = $promise->then(static function () use ($member, $chunkId): PromiseInterface {
                    return $member->deleteChunk($chunkId)->then(
                        static fn (): null => null,
                        static fn (): null => null,
                    );
                });
            }
            unset($this->chunkLocations[$chunkId]);
        }

        return $promise->then(static fn (): bool => true);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function statObject(string $virtualKey): ?array
    {
        $key = PathConfinement::normalizeVirtualPath($virtualKey, denySensitiveFiles: true);
        if (!isset($this->objects[$key])) {
            return null;
        }
        $rec = $this->objects[$key];

        return [
            'key' => $rec['key'],
            'size_bytes' => $rec['size_bytes'],
            'sha256' => $rec['sha256'],
            'chunk_count' => count($rec['chunks']),
            'updated_at_unix' => $rec['updated_at_unix'],
            'chunks' => array_map(static fn (StorageChunkDescriptor $c): array => $c->toArray(), $rec['chunks']),
        ];
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function listObjects(): array
    {
        $keys = array_keys($this->objects);
        sort($keys);
        $out = [];
        foreach ($keys as $key) {
            $stat = $this->statObject($key);
            if ($stat !== null) {
                $out[] = $stat;
            }
        }

        return $out;
    }

    /**
     * Heal under-replicated chunks across healthy members up to the pool's replication factor.
     *
     * @return PromiseInterface<array{migrated_chunks: int, healed_replicas: int, degraded_chunks: int}>
     */
    public function rebalance(): PromiseInterface
    {
        $migrated = 0;
        $healed = 0;
        $degraded = 0;
        $chunkIds = array_keys($this->chunkLocations);
        sort($chunkIds);

        $promise = resolve(null);
        foreach ($chunkIds as $chunkId) {
            $promise = $promise->then(function () use ($chunkId, &$migrated, &$healed, &$degraded): PromiseInterface {
                $healthy = $this->healthyLocations($chunkId);
                if (count($healthy) >= $this->replicationFactor) {
                    return resolve(null);
                }
                if ($healthy === []) {
                    $degraded++;

                    return resolve(null);
                }

                $needed = $this->replicationFactor - count($healthy);
                $candidates = $this->rankedMembersExcluding($healthy);
                if ($candidates === []) {
                    $degraded++;

                    return resolve(null);
                }

                return $this->fetchChunkWithFailover($chunkId)->then(
                    function (string $bytes) use ($chunkId, $healthy, $candidates, $needed, &$migrated, &$healed, &$degraded): PromiseInterface {
                        /** @var array<string, true> $usedDomains */
                        $usedDomains = [];
                        foreach ($healthy as $existingPeerId) {
                            $existingMember = $this->members[$existingPeerId] ?? null;
                            if ($existingMember !== null) {
                                $usedDomains[$this->memberEffectiveDomain($existingMember)] = true;
                            }
                        }
                        $copied = 0;
                        $p = resolve(null);
                        foreach ($candidates as $target) {
                            $p = $p->then(function () use ($target, $chunkId, $bytes, $needed, &$copied, &$migrated, &$healed, &$usedDomains): PromiseInterface {
                                if ($copied >= $needed) {
                                    return resolve(null);
                                }
                                $domain = $this->memberEffectiveDomain($target);
                                if ($this->enforceDistinctHostDomains && isset($usedDomains[$domain])) {
                                    return resolve(null);
                                }

                                return $target->putChunk($chunkId, $bytes)->then(
                                    function (bool $stored) use ($target, $domain, $chunkId, &$copied, &$migrated, &$healed, &$usedDomains): void {
                                        if ($stored) {
                                            $copied++;
                                            $healed++;
                                            $migrated++;
                                            $usedDomains[$domain] = true;
                                            $this->recordChunkLocation($chunkId, $target->peerId());
                                        }
                                    },
                                    static fn (): null => null,
                                );
                            });
                        }

                        return $p->then(function () use ($copied, $needed, &$degraded): void {
                            if ($copied < $needed) {
                                $degraded++;
                            }
                        });
                    },
                    static function () use (&$degraded): void {
                        $degraded++;
                    }
                );
            });
        }

        return $promise->then(function () use (&$migrated, &$healed, &$degraded): array {
            $this->refreshObjectReplicaLists();

            return [
                'migrated_chunks' => $migrated,
                'healed_replicas' => $healed,
                'degraded_chunks' => $degraded,
            ];
        });
    }

    /**
     * Gracefully drain all chunks off a peer to other healthy members before removing it from the pool.
     *
     * @return PromiseInterface<array{evicted_chunks: int, migrated_chunks: int, lost_chunks: int}>
     */
    public function evictMember(string $peerId): PromiseInterface
    {
        $source = $this->members[$peerId] ?? null;
        if ($source === null) {
            return resolve(['evicted_chunks' => 0, 'migrated_chunks' => 0, 'lost_chunks' => 0]);
        }

        $evicted = 0;
        $migrated = 0;
        $lost = 0;
        $chunkIds = array_keys($this->chunkLocations);
        sort($chunkIds);

        $promise = resolve(null);
        foreach ($chunkIds as $chunkId) {
            $locs = $this->chunkLocations[$chunkId] ?? [];
            if (!in_array($peerId, $locs, true)) {
                continue;
            }
            $evicted++;

            $promise = $promise->then(function () use ($peerId, $source, $chunkId, &$migrated, &$lost): PromiseInterface {
                $others = array_values(array_filter(
                    $this->healthyLocations($chunkId),
                    static fn (string $id): bool => $id !== $peerId
                ));
                if ($others !== []) {
                    return $this->dropLocationAndDelete($source, $peerId, $chunkId);
                }

                $candidates = $this->rankedMembersExcluding([$peerId]);
                $sourceDomain = $this->memberEffectiveDomain($source);
                usort($candidates, function (ChunkStoreInterface $a, ChunkStoreInterface $b) use ($sourceDomain): int {
                    $sameA = $this->memberEffectiveDomain($a) === $sourceDomain ? 1 : 0;
                    $sameB = $this->memberEffectiveDomain($b) === $sourceDomain ? 1 : 0;

                    return $sameA <=> $sameB;
                });
                if ($candidates === []) {
                    $lost++;

                    return resolve(null);
                }

                return $this->fetchChunkWithFailover($chunkId)->then(
                    function (string $bytes) use ($source, $peerId, $chunkId, $candidates, &$migrated, &$lost): PromiseInterface {
                        $placed = false;
                        $p = resolve(null);
                        foreach ($candidates as $target) {
                            $p = $p->then(function () use ($target, $chunkId, $bytes, &$placed): PromiseInterface {
                                if ($placed) {
                                    return resolve(null);
                                }

                                return $target->putChunk($chunkId, $bytes)->then(
                                    function (bool $stored) use ($target, $chunkId, &$placed): void {
                                        if ($stored) {
                                            $placed = true;
                                            $this->recordChunkLocation($chunkId, $target->peerId());
                                        }
                                    },
                                    static fn (): null => null,
                                );
                            });
                        }

                        return $p->then(function () use ($source, $peerId, $chunkId, &$placed, &$migrated, &$lost): PromiseInterface {
                            if (!$placed) {
                                $lost++;

                                return resolve(null);
                            }
                            $migrated++;

                            return $this->dropLocationAndDelete($source, $peerId, $chunkId);
                        });
                    },
                    static function () use (&$lost): void {
                        $lost++;
                    }
                );
            });
        }

        return $promise->then(function () use ($peerId, &$evicted, &$migrated, &$lost): array {
            unset($this->members[$peerId]);
            $this->refreshObjectReplicaLists();

            return [
                'evicted_chunks' => $evicted,
                'migrated_chunks' => $migrated,
                'lost_chunks' => $lost,
            ];
        });
    }

    /**
     * @return array<string, mixed>
     */
    public function exportIndex(): array
    {
        $objects = [];
        foreach ($this->objects as $key => $meta) {
            $objects[$key] = [
                'key' => $meta['key'],
                'size_bytes' => $meta['size_bytes'],
                'sha256' => $meta['sha256'],
                'updated_at_unix' => $meta['updated_at_unix'],
                'chunks' => array_map(static fn (StorageChunkDescriptor $c): array => $c->toArray(), $meta['chunks']),
            ];
        }

        return [
            'schema' => 'rigmesh.storage.pool_index.v1',
            'pool_id' => $this->poolId,
            'objects' => $objects,
            'chunk_locations' => $this->chunkLocations,
        ];
    }

    /**
     * @param array<string, mixed> $index
     */
    public function importIndex(array $index): void
    {
        $this->objects = [];
        $this->chunkLocations = [];

        $rawObjects = $index['objects'] ?? [];
        if (is_array($rawObjects)) {
            foreach ($rawObjects as $key => $row) {
                if (!is_array($row)) {
                    continue;
                }
                $chunks = [];
                if (is_array($row['chunks'] ?? null)) {
                    foreach ($row['chunks'] as $chunkRow) {
                        if (is_array($chunkRow)) {
                            $chunks[] = StorageChunkDescriptor::fromArray($chunkRow);
                        }
                    }
                }
                $k = (string) ($row['key'] ?? $key);
                $this->objects[$k] = [
                    'key' => $k,
                    'size_bytes' => (int) ($row['size_bytes'] ?? 0),
                    'sha256' => (string) ($row['sha256'] ?? ''),
                    'chunks' => $chunks,
                    'updated_at_unix' => (int) ($row['updated_at_unix'] ?? 0),
                ];
            }
        }

        $rawLocs = $index['chunk_locations'] ?? [];
        if (is_array($rawLocs)) {
            foreach ($rawLocs as $chunkId => $peers) {
                if (is_array($peers)) {
                    $this->chunkLocations[(string) $chunkId] = array_values(array_map(static fn (mixed $p): string => (string) $p, $peers));
                }
            }
        }
    }

    /**
     * @param list<string> $existingPeerIds
     * @return PromiseInterface<list<string>>
     */
    private function storeChunkReplicas(string $chunkId, string $bytes, int $targetReplicas, array $existingPeerIds): PromiseInterface
    {
        $placed = $existingPeerIds;
        /** @var array<string, true> $usedDomains */
        $usedDomains = [];
        foreach ($existingPeerIds as $existingPeerId) {
            $existingMember = $this->members[$existingPeerId] ?? null;
            if ($existingMember !== null) {
                $usedDomains[$this->memberEffectiveDomain($existingMember)] = true;
            }
        }
        $candidates = $this->rankedMembersExcluding($existingPeerIds);
        $promise = resolve(null);

        foreach ($candidates as $member) {
            $promise = $promise->then(function () use ($member, $chunkId, $bytes, $targetReplicas, &$placed, &$usedDomains): PromiseInterface {
                if (count($placed) >= $targetReplicas) {
                    return resolve(null);
                }
                $domain = $this->memberEffectiveDomain($member);
                if ($this->enforceDistinctHostDomains && isset($usedDomains[$domain])) {
                    return resolve(null);
                }

                return $member->putChunk($chunkId, $bytes)->then(
                    static function (bool $stored) use ($member, $domain, &$placed, &$usedDomains): void {
                        if ($stored) {
                            $placed[] = $member->peerId();
                            $usedDomains[$domain] = true;
                        }
                    },
                    static fn (): null => null,
                );
            });
        }

        return $promise->then(static function () use (&$placed): array {
            return array_values(array_unique($placed));
        });
    }

    private function memberEffectiveDomain(ChunkStoreInterface $member): string
    {
        return HostDomain::effectiveDomain($member->descriptor()->hostDomain, $member->peerId());
    }

    /**
     * @return PromiseInterface<string>
     */
    private function fetchChunkWithFailover(string $chunkId): PromiseInterface
    {
        $peerIds = $this->healthyLocations($chunkId);
        $attempt = function (int $idx) use (&$attempt, $peerIds, $chunkId): PromiseInterface {
            if ($idx >= count($peerIds)) {
                return reject(new RuntimeException("No healthy replica available for chunk {$chunkId}."));
            }
            $member = $this->members[$peerIds[$idx]];

            return $member->getChunk($chunkId)->then(
                static function (?string $bytes) use (&$attempt, $idx, $chunkId): PromiseInterface {
                    if ($bytes !== null && hash_equals($chunkId, hash('sha256', $bytes))) {
                        return resolve($bytes);
                    }

                    return $attempt($idx + 1);
                },
                static function (Throwable $_) use (&$attempt, $idx): PromiseInterface {
                    return $attempt($idx + 1);
                }
            );
        };

        return $attempt(0);
    }

    /**
     * @return list<string>
     */
    private function healthyLocations(string $chunkId): array
    {
        $out = [];
        foreach ($this->chunkLocations[$chunkId] ?? [] as $peerId) {
            $member = $this->members[$peerId] ?? null;
            if ($member !== null && $member->isHealthy()) {
                $out[] = $peerId;
            }
        }

        return $out;
    }

    /**
     * @param list<string> $excludePeerIds
     * @return list<ChunkStoreInterface>
     */
    private function rankedMembersExcluding(array $excludePeerIds): array
    {
        $candidates = [];
        foreach ($this->members as $peerId => $member) {
            if (!$member->isHealthy() || in_array($peerId, $excludePeerIds, true)) {
                continue;
            }
            $candidates[] = $member;
        }
        usort($candidates, static function (ChunkStoreInterface $a, ChunkStoreInterface $b): int {
            $cmp = $b->availableBytes() <=> $a->availableBytes();
            if ($cmp !== 0) {
                return $cmp;
            }

            return strcmp($a->peerId(), $b->peerId());
        });

        return $candidates;
    }

    /**
     * @return array<string, true>
     */
    private function allReferencedChunkIds(): array
    {
        $refs = [];
        foreach ($this->objects as $meta) {
            foreach ($meta['chunks'] as $chunk) {
                $refs[$chunk->chunkId] = true;
            }
        }

        return $refs;
    }

    private function recordChunkLocation(string $chunkId, string $peerId): void
    {
        $existing = $this->chunkLocations[$chunkId] ?? [];
        if (!in_array($peerId, $existing, true)) {
            $existing[] = $peerId;
            $this->chunkLocations[$chunkId] = $existing;
        }
    }

    /**
     * @return PromiseInterface<null>
     */
    private function dropLocationAndDelete(ChunkStoreInterface $source, string $peerId, string $chunkId): PromiseInterface
    {
        $this->chunkLocations[$chunkId] = array_values(array_filter(
            $this->chunkLocations[$chunkId] ?? [],
            static fn (string $id): bool => $id !== $peerId
        ));

        return $source->deleteChunk($chunkId)->then(
            static fn (): null => null,
            static fn (): null => null,
        );
    }

    private function refreshObjectReplicaLists(): void
    {
        foreach ($this->objects as $key => $meta) {
            $updated = [];
            foreach ($meta['chunks'] as $chunk) {
                $updated[] = new StorageChunkDescriptor(
                    chunkId: $chunk->chunkId,
                    offsetBytes: $chunk->offsetBytes,
                    lengthBytes: $chunk->lengthBytes,
                    sha256: $chunk->sha256,
                    replicaPeerIds: $this->chunkLocations[$chunk->chunkId] ?? [],
                );
            }
            $this->objects[$key]['chunks'] = $updated;
        }
    }
}
