<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Storage;

use InvalidArgumentException;
use React\EventLoop\LoopInterface;
use React\Promise\PromiseInterface;
use RuntimeException;
use Throwable;
use Valgorithms\Rigmesh\Protocol\Dto\StorageEntry;
use Valgorithms\Rigmesh\Protocol\Dto\StorageShareDescriptor;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Transport\TcpTransportServer;

use function React\Promise\resolve;

/**
 * Policy-guarded RM01 server handler for jailed filesystem operations and content-addressed chunk pooling.
 * Default-closed: listen() refuses to bind unless SharePolicy explicitly enables networking.
 */
final class StorageServer
{
    private ?TcpTransportServer $server = null;

    public function __construct(
        private readonly JailedFilesystemStore $store,
        private readonly SharePolicy $policy,
        private readonly TrustStore $trustStore,
        private readonly ?LocalChunkStore $chunkStore = null,
        private readonly ?string $localPeerId = null,
        private readonly ?CheckpointSyncService $checkpointSync = null,
    ) {
    }

    public function listen(DeviceIdentity $identity, string $uri = '127.0.0.1:0', ?LoopInterface $loop = null): string
    {
        if (!$this->policy->networkEnabled) {
            throw new RuntimeException('Cannot start storage network listener: SharePolicy disables network sharing.');
        }

        $server = new TcpTransportServer(
            identity: $identity,
            trustStore: $this->trustStore,
            handler: fn (Frame $frame, string $peerId): Frame|PromiseInterface => $this->handleFrame($frame, $peerId),
            loop: $loop,
        );
        $address = $server->listen($uri);
        $this->server = $server;

        return $address;
    }

    public function address(): ?string
    {
        return $this->server?->address();
    }

    public function close(): void
    {
        $this->store->abortAllUploads();
        if ($this->server !== null) {
            $this->server->close();
            $this->server = null;
        }
    }

    /**
     * @return Frame|PromiseInterface<Frame>
     */
    public function handleFrame(Frame $frame, string $remotePeerId): Frame|PromiseInterface
    {
        if ($this->policy->isEmergencyStopped()) {
            $this->store->abortAllUploads();

            return new Frame(['error' => 'Emergency stop is active on this machine.']);
        }

        $peer = $this->trustStore->get($remotePeerId);
        if ($peer === null) {
            return new Frame(['error' => 'untrusted peer']);
        }

        $op = (string) ($frame->header['op'] ?? '');
        $scope = self::scopeForOp($op);
        if ($scope === null) {
            return new Frame(['error' => "unsupported storage op: {$op}"]);
        }

        $context = [];
        if ($op !== 'storage_shares') {
            if (isset($frame->header['share_id'])) {
                $context['share_id'] = (string) $frame->header['share_id'];
            } elseif (
                ($op === 'storage.sync_plan' || $op === 'storage.pull_chunks' || $op === 'storage.commit_checkpoint')
                && isset($frame->header['root'])
            ) {
                $context['share_id'] = (string) $frame->header['root'];
            }
        }
        if (isset($frame->header['transfer_bytes'])) {
            $context['transfer_bytes'] = max(0, (int) $frame->header['transfer_bytes']);
        } elseif ($op === 'storage_upload_begin') {
            $context['transfer_bytes'] = max(0, (int) ($frame->header['expected_size'] ?? 0));
        } elseif ($op === 'storage_upload_chunk' || $op === 'storage_chunk_put') {
            $context['transfer_bytes'] = strlen($frame->payload);
        } elseif ($op === 'storage_read_range') {
            $context['transfer_bytes'] = max(0, (int) ($frame->header['length'] ?? 1_048_576));
        } elseif ($op === 'storage.pull_chunks') {
            $context['transfer_bytes'] = max(0, (int) ($frame->header['max_batch_bytes'] ?? CheckpointSyncService::DEFAULT_MAX_BATCH_BYTES));
        }
        if (isset($frame->header['on_battery'])) {
            $context['on_battery'] = (bool) $frame->header['on_battery'];
        }

        $decision = $this->policy->authorize($peer, $scope, $context);
        if (!$decision->allowed) {
            return new Frame(['error' => PrivacySanitizer::sanitizeString($decision->reason)]);
        }

        try {
            return $this->dispatchOp($op, $frame);
        } catch (Throwable $e) {
            return new Frame(['error' => PrivacySanitizer::sanitizeString($e->getMessage())]);
        }
    }

    /**
     * @return Frame|PromiseInterface<Frame>
     */
    private function dispatchOp(string $op, Frame $frame): Frame|PromiseInterface
    {
        $h = $frame->header;

        if ($op === 'storage_shares') {
            $descs = $this->store->listShareDescriptors(
                peerId: $this->localPeerId,
                allowedShareIds: $this->policy->allowedStorageShares,
            );

            return new Frame([
                'ok' => true,
                'shares' => array_map(static fn (StorageShareDescriptor $d): array => $d->toArray(), $descs),
            ]);
        }

        if ($op === 'storage_list') {
            $entries = $this->store->list((string) ($h['share_id'] ?? ''), (string) ($h['path'] ?? ''));

            return new Frame([
                'ok' => true,
                'entries' => array_map(static fn (StorageEntry $e): array => $e->toArray(), $entries),
            ]);
        }

        if ($op === 'storage_stat') {
            $entry = $this->store->stat(
                (string) ($h['share_id'] ?? ''),
                (string) ($h['path'] ?? ''),
                (bool) ($h['include_hash'] ?? false),
            );

            return new Frame(['ok' => true, 'entry' => $entry->toArray()]);
        }

        if ($op === 'storage_mkdir') {
            $entry = $this->store->mkdir((string) ($h['share_id'] ?? ''), (string) ($h['path'] ?? ''));

            return new Frame(['ok' => true, 'entry' => $entry->toArray()]);
        }

        if ($op === 'storage_rename') {
            $entry = $this->store->rename(
                (string) ($h['share_id'] ?? ''),
                (string) ($h['from_path'] ?? ''),
                (string) ($h['to_path'] ?? ''),
            );

            return new Frame(['ok' => true, 'entry' => $entry->toArray()]);
        }

        if ($op === 'storage_delete') {
            $deleted = $this->store->delete(
                (string) ($h['share_id'] ?? ''),
                (string) ($h['path'] ?? ''),
                (bool) ($h['recursive'] ?? false),
            );

            return new Frame(['ok' => true, 'deleted' => $deleted]);
        }

        if ($op === 'storage_read_range') {
            $range = $this->store->readRange(
                (string) ($h['share_id'] ?? ''),
                (string) ($h['path'] ?? ''),
                max(0, (int) ($h['offset'] ?? 0)),
                max(0, (int) ($h['length'] ?? 1_048_576)),
            );

            return new Frame([
                'ok' => true,
                'offset' => $range['offset'],
                'length' => $range['length'],
                'total_size' => $range['total_size'],
                'eof' => $range['eof'],
                'chunk_sha256' => $range['chunk_sha256'],
            ], $range['data']);
        }

        if ($op === 'storage_manifest') {
            $entries = $this->store->manifest(
                (string) ($h['share_id'] ?? ''),
                (string) ($h['path'] ?? ''),
                (bool) ($h['include_hashes'] ?? true),
            );

            return new Frame([
                'ok' => true,
                'entries' => array_map(static fn (StorageEntry $e): array => $e->toArray(), $entries),
            ]);
        }

        if ($op === 'storage_upload_begin') {
            $meta = $this->store->beginUpload(
                (string) ($h['share_id'] ?? ''),
                (string) ($h['path'] ?? ''),
                max(0, (int) ($h['expected_size'] ?? 0)),
                isset($h['expected_sha256']) ? (string) $h['expected_sha256'] : null,
                isset($h['upload_id']) ? (string) $h['upload_id'] : null,
            );

            return new Frame(['ok' => true, ...$meta]);
        }

        if ($op === 'storage_upload_chunk') {
            $res = $this->store->writeUploadChunk(
                (string) ($h['upload_id'] ?? ''),
                max(0, (int) ($h['offset'] ?? 0)),
                $frame->payload,
                isset($h['chunk_sha256']) ? (string) $h['chunk_sha256'] : null,
            );

            return new Frame(['ok' => true, ...$res]);
        }

        if ($op === 'storage_upload_commit') {
            $entry = $this->store->commitUpload((string) ($h['upload_id'] ?? ''));

            return new Frame(['ok' => true, 'entry' => $entry->toArray()]);
        }

        if ($op === 'storage_upload_abort') {
            $aborted = $this->store->abortUpload((string) ($h['upload_id'] ?? ''));

            return new Frame(['ok' => true, 'aborted' => $aborted]);
        }

        if ($op === 'storage.sync_plan') {
            if ($this->checkpointSync === null) {
                return new Frame(['error' => 'Checkpoint sync service is not enabled on this node.']);
            }
            $rootName = (string) ($h['root'] ?? ($h['share_id'] ?? ''));
            $relPath = (string) ($h['rel_path'] ?? ($h['path'] ?? ''));
            $marker = isset($h['required_marker']) && $h['required_marker'] !== '' ? (string) $h['required_marker'] : null;
            $chunkSize = isset($h['chunk_size']) ? (int) $h['chunk_size'] : CheckpointSyncService::DEFAULT_CHUNK_BYTES;
            $plan = $this->checkpointSync->syncPlan($rootName, $relPath, $marker, $chunkSize);
            $encoded = json_encode($plan, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
            if (strlen($encoded) > 200_000) {
                $filesJson = json_encode($plan['files'], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
                unset($plan['files']);
                $plan['files_in_payload'] = true;

                return new Frame($plan, $filesJson);
            }

            return new Frame($plan);
        }

        if ($op === 'storage.pull_chunks') {
            if ($this->checkpointSync === null) {
                return new Frame(['error' => 'Checkpoint sync service is not enabled on this node.']);
            }
            $rootName = (string) ($h['root'] ?? ($h['share_id'] ?? ''));
            $rawHashes = $h['hashes'] ?? ($frame->payload !== '' ? json_decode($frame->payload, true, 16, JSON_THROW_ON_ERROR) : []);
            if (!is_array($rawHashes) || !array_is_list($rawHashes)) {
                throw new InvalidArgumentException('hashes must be a list of 64-character lowercase SHA-256 digests.');
            }
            $maxBatchBytes = isset($h['max_batch_bytes']) ? (int) $h['max_batch_bytes'] : CheckpointSyncService::DEFAULT_MAX_BATCH_BYTES;
            $res = $this->checkpointSync->pullChunksRaw($rootName, $rawHashes, $maxBatchBytes);
            $payload = '';
            $index = [];
            $offset = 0;
            foreach ($res['chunks'] as $hash => $bytes) {
                $len = strlen($bytes);
                $index[] = ['hash' => $hash, 'offset' => $offset, 'length' => $len];
                $payload .= $bytes;
                $offset += $len;
            }

            return new Frame([
                'ok' => true,
                'encoding' => 'rm01.chunk_batch.v1',
                'chunks_index' => $index,
                'missing' => $res['missing'],
                'deferred' => $res['deferred'],
                'bytes_returned' => $res['bytes_returned'],
                'provenance' => $res['provenance'],
            ], $payload);
        }

        if ($op === 'storage.commit_checkpoint') {
            if ($this->checkpointSync === null) {
                return new Frame(['error' => 'Checkpoint sync service is not enabled on this node.']);
            }
            $rootName = (string) ($h['root'] ?? ($h['share_id'] ?? ''));
            $relPath = (string) ($h['rel_path'] ?? ($h['path'] ?? ''));
            $checkpointId = (string) ($h['checkpoint_id'] ?? '');
            $marker = isset($h['required_marker']) && $h['required_marker'] !== '' ? (string) $h['required_marker'] : null;
            $manifest = isset($h['manifest']) && is_array($h['manifest'])
                ? $h['manifest']
                : ($frame->payload !== '' ? json_decode($frame->payload, true, 64, JSON_THROW_ON_ERROR) : null);
            if (!is_array($manifest)) {
                throw new InvalidArgumentException('Checkpoint manifest is required.');
            }

            return new Frame($this->checkpointSync->commitCheckpoint($rootName, $relPath, $checkpointId, $manifest, $marker));
        }

        // Chunk-pool ops require an attached LocalChunkStore
        if ($this->chunkStore === null) {
            return new Frame(['error' => 'Chunk store is not enabled on this node.']);
        }

        if ($op === 'storage_chunk_put') {
            $chunkId = (string) ($h['chunk_id'] ?? '');

            return $this->chunkStore->putChunk($chunkId, $frame->payload)->then(
                fn (bool $stored): Frame => new Frame([
                    'ok' => true,
                    'stored' => $stored,
                    'used_bytes' => $this->chunkStore->usedBytes(),
                    'available_bytes' => $this->chunkStore->availableBytes(),
                ])
            );
        }

        if ($op === 'storage_chunk_get') {
            $chunkId = (string) ($h['chunk_id'] ?? '');

            return $this->chunkStore->getChunk($chunkId)->then(
                static fn (?string $bytes): Frame => $bytes === null
                    ? new Frame(['ok' => true, 'found' => false])
                    : new Frame(['ok' => true, 'found' => true, 'length' => strlen($bytes)], $bytes)
            );
        }

        if ($op === 'storage_chunk_has') {
            $chunkId = (string) ($h['chunk_id'] ?? '');

            return $this->chunkStore->hasChunk($chunkId)->then(
                static fn (bool $found): Frame => new Frame(['ok' => true, 'found' => $found])
            );
        }

        if ($op === 'storage_chunk_delete') {
            $chunkId = (string) ($h['chunk_id'] ?? '');

            return $this->chunkStore->deleteChunk($chunkId)->then(
                fn (bool $deleted): Frame => new Frame([
                    'ok' => true,
                    'deleted' => $deleted,
                    'used_bytes' => $this->chunkStore->usedBytes(),
                    'available_bytes' => $this->chunkStore->availableBytes(),
                ])
            );
        }

        $includeIds = (bool) ($h['include_ids'] ?? false);
        if (!$includeIds) {
            return resolve(new Frame([
                'ok' => true,
                'capacity_bytes' => $this->chunkStore->capacityBytes(),
                'used_bytes' => $this->chunkStore->usedBytes(),
                'available_bytes' => $this->chunkStore->availableBytes(),
            ]));
        }

        return $this->chunkStore->listChunkIds()->then(
            fn (array $ids): Frame => new Frame([
                'ok' => true,
                'capacity_bytes' => $this->chunkStore->capacityBytes(),
                'used_bytes' => $this->chunkStore->usedBytes(),
                'available_bytes' => $this->chunkStore->availableBytes(),
                'chunk_ids' => $ids,
            ])
        );
    }

    private static function scopeForOp(string $op): ?CapabilityScope
    {
        return match ($op) {
            'storage_shares',
            'storage_list',
            'storage_stat',
            'storage_read_range',
            'storage_manifest',
            'storage_chunk_get',
            'storage_chunk_has',
            'storage_chunk_stat',
            'storage.sync_plan',
            'storage.pull_chunks' => CapabilityScope::StorageRead,
            'storage_mkdir',
            'storage_rename',
            'storage_upload_begin',
            'storage_upload_chunk',
            'storage_upload_commit',
            'storage_upload_abort',
            'storage_chunk_put',
            'storage.commit_checkpoint' => CapabilityScope::StorageWrite,
            'storage_delete',
            'storage_chunk_delete' => CapabilityScope::StorageDelete,
            default => null,
        };
    }
}
