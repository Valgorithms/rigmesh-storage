<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Storage;

use React\Promise\PromiseInterface;
use Valgorithms\Rigmesh\Protocol\Dto\StorageShareDescriptor;

interface ChunkStoreInterface
{
    public function peerId(): string;

    public function capacityBytes(): int;

    public function usedBytes(): int;

    public function availableBytes(): int;

    public function isHealthy(): bool;

    public function setHealthy(bool $healthy): void;

    public function isLocal(): bool;

    /**
     * @return PromiseInterface<bool>
     */
    public function putChunk(string $chunkId, string $bytes): PromiseInterface;

    /**
     * @return PromiseInterface<?string>
     */
    public function getChunk(string $chunkId): PromiseInterface;

    /**
     * @return PromiseInterface<bool>
     */
    public function hasChunk(string $chunkId): PromiseInterface;

    /**
     * @return PromiseInterface<bool>
     */
    public function deleteChunk(string $chunkId): PromiseInterface;

    /**
     * @return PromiseInterface<list<string>>
     */
    public function listChunkIds(): PromiseInterface;

    public function descriptor(): StorageShareDescriptor;
}
