<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Storage;

use React\Promise\PromiseInterface;
use RuntimeException;
use Valgorithms\Rigmesh\Protocol\Dto\StorageEntry;
use Valgorithms\Rigmesh\Protocol\Dto\StorageShareDescriptor;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Transport\TransportInterface;

use function React\Promise\resolve;

/**
 * Async RM01 client for jailed remote filesystem management, chunked SHA-256 verified transfers,
 * and deterministic directory synchronization over any rigmesh TransportInterface.
 */
final class StorageClient
{
    public readonly int $chunkSizeBytes;

    public function __construct(
        private readonly TransportInterface $transport,
        int $chunkSizeBytes = 1_048_576,
    ) {
        $this->chunkSizeBytes = max(4_096, min(JailedFilesystemStore::MAX_CHUNK_BYTES, $chunkSizeBytes));
    }

    /**
     * @return PromiseInterface<list<StorageShareDescriptor>>
     */
    public function shares(): PromiseInterface
    {
        return $this->call(new Frame(['op' => 'storage_shares']))->then(static function (Frame $reply): array {
            $out = [];
            $rows = $reply->header['shares'] ?? [];
            if (is_array($rows)) {
                foreach ($rows as $row) {
                    if (is_array($row)) {
                        $out[] = StorageShareDescriptor::fromArray($row);
                    }
                }
            }

            return $out;
        });
    }

    /**
     * @return PromiseInterface<list<StorageEntry>>
     */
    public function list(string $shareId, string $virtualPath = ''): PromiseInterface
    {
        return $this->call(new Frame([
            'op' => 'storage_list',
            'share_id' => $shareId,
            'path' => $virtualPath,
        ]))->then(static function (Frame $reply): array {
            $out = [];
            $rows = $reply->header['entries'] ?? [];
            if (is_array($rows)) {
                foreach ($rows as $row) {
                    if (is_array($row)) {
                        $out[] = StorageEntry::fromArray($row);
                    }
                }
            }

            return $out;
        });
    }

    /**
     * @return PromiseInterface<StorageEntry>
     */
    public function stat(string $shareId, string $virtualPath, bool $includeHash = false): PromiseInterface
    {
        return $this->call(new Frame([
            'op' => 'storage_stat',
            'share_id' => $shareId,
            'path' => $virtualPath,
            'include_hash' => $includeHash,
        ]))->then(static fn (Frame $reply): StorageEntry => StorageEntry::fromArray((array) ($reply->header['entry'] ?? [])));
    }

    /**
     * @return PromiseInterface<StorageEntry>
     */
    public function mkdir(string $shareId, string $virtualPath): PromiseInterface
    {
        return $this->call(new Frame([
            'op' => 'storage_mkdir',
            'share_id' => $shareId,
            'path' => $virtualPath,
        ]))->then(static fn (Frame $reply): StorageEntry => StorageEntry::fromArray((array) ($reply->header['entry'] ?? [])));
    }

    /**
     * @return PromiseInterface<StorageEntry>
     */
    public function rename(string $shareId, string $fromPath, string $toPath): PromiseInterface
    {
        return $this->call(new Frame([
            'op' => 'storage_rename',
            'share_id' => $shareId,
            'from_path' => $fromPath,
            'to_path' => $toPath,
        ]))->then(static fn (Frame $reply): StorageEntry => StorageEntry::fromArray((array) ($reply->header['entry'] ?? [])));
    }

    /**
     * @return PromiseInterface<bool>
     */
    public function delete(string $shareId, string $virtualPath, bool $recursive = false): PromiseInterface
    {
        return $this->call(new Frame([
            'op' => 'storage_delete',
            'share_id' => $shareId,
            'path' => $virtualPath,
            'recursive' => $recursive,
        ]))->then(static fn (Frame $reply): bool => (bool) ($reply->header['deleted'] ?? false));
    }

    /**
     * @return PromiseInterface<list<StorageEntry>>
     */
    public function manifest(string $shareId, string $virtualPath = '', bool $includeHashes = true): PromiseInterface
    {
        return $this->call(new Frame([
            'op' => 'storage_manifest',
            'share_id' => $shareId,
            'path' => $virtualPath,
            'include_hashes' => $includeHashes,
        ]))->then(static function (Frame $reply): array {
            $out = [];
            $rows = $reply->header['entries'] ?? [];
            if (is_array($rows)) {
                foreach ($rows as $row) {
                    if (is_array($row)) {
                        $out[] = StorageEntry::fromArray($row);
                    }
                }
            }

            return $out;
        });
    }

    /**
     * @return PromiseInterface<string>
     */
    public function downloadBytes(string $shareId, string $virtualPath): PromiseInterface
    {
        $buffer = '';
        $step = function (int $offset) use (&$step, &$buffer, $shareId, $virtualPath): PromiseInterface {
            return $this->call(new Frame([
                'op' => 'storage_read_range',
                'share_id' => $shareId,
                'path' => $virtualPath,
                'offset' => $offset,
                'length' => $this->chunkSizeBytes,
            ]))->then(static function (Frame $reply) use (&$step, &$buffer, $offset): PromiseInterface {
                $expectedHash = (string) ($reply->header['chunk_sha256'] ?? '');
                if ($expectedHash !== '' && !hash_equals(strtolower($expectedHash), hash('sha256', $reply->payload))) {
                    throw new RuntimeException('Downloaded chunk failed SHA-256 verification.');
                }
                $buffer .= $reply->payload;
                $eof = (bool) ($reply->header['eof'] ?? true);
                if ($eof || $reply->payload === '') {
                    return resolve($buffer);
                }

                return $step($offset + strlen($reply->payload));
            });
        };

        return $step(0);
    }

    /**
     * @return PromiseInterface<int>
     */
    public function downloadFile(string $shareId, string $virtualPath, string $localDestinationPath): PromiseInterface
    {
        return $this->downloadBytes($shareId, $virtualPath)->then(static function (string $bytes) use ($localDestinationPath): int {
            $dir = dirname($localDestinationPath);
            if (!is_dir($dir) && !@mkdir($dir, 0750, true) && !is_dir($dir)) {
                throw new RuntimeException('Unable to create local destination directory.');
            }
            $tmp = $localDestinationPath . '.tmp-' . bin2hex(random_bytes(4));
            $fh = @fopen($tmp, 'wb');
            if ($fh === false) {
                throw new RuntimeException('Unable to create local temp file.');
            }
            try {
                $written = fwrite($fh, $bytes);
                if ($written !== strlen($bytes)) {
                    throw new RuntimeException('Incomplete local write.');
                }
                fflush($fh);
            } finally {
                fclose($fh);
            }
            JailedFilesystemStore::atomicReplace($tmp, $localDestinationPath);

            return strlen($bytes);
        });
    }

    /**
     * @return PromiseInterface<StorageEntry>
     */
    public function uploadBytes(string $shareId, string $virtualPath, string $bytes, ?string $uploadId = null): PromiseInterface
    {
        $total = strlen($bytes);
        $fileSha = hash('sha256', $bytes);

        return $this->call(new Frame([
            'op' => 'storage_upload_begin',
            'share_id' => $shareId,
            'path' => $virtualPath,
            'expected_size' => $total,
            'expected_sha256' => $fileSha,
            ...($uploadId !== null ? ['upload_id' => $uploadId] : []),
        ]))->then(function (Frame $beginReply) use ($shareId, $bytes, $total): PromiseInterface {
            $id = (string) ($beginReply->header['upload_id'] ?? '');
            $offset = max(0, (int) ($beginReply->header['bytes_written'] ?? 0));
            $maxChunk = max(1, min($this->chunkSizeBytes, (int) ($beginReply->header['max_chunk_bytes'] ?? $this->chunkSizeBytes)));

            $sendNext = function (int $pos) use (&$sendNext, $shareId, $id, $bytes, $total, $maxChunk): PromiseInterface {
                if ($pos >= $total) {
                    return $this->call(new Frame([
                        'op' => 'storage_upload_commit',
                        'share_id' => $shareId,
                        'upload_id' => $id,
                    ]))->then(static fn (Frame $commit): StorageEntry => StorageEntry::fromArray((array) ($commit->header['entry'] ?? [])));
                }
                $slice = substr($bytes, $pos, $maxChunk);
                $chunkHash = hash('sha256', $slice);

                return $this->call(new Frame([
                    'op' => 'storage_upload_chunk',
                    'share_id' => $shareId,
                    'upload_id' => $id,
                    'offset' => $pos,
                    'chunk_sha256' => $chunkHash,
                    'transfer_bytes' => strlen($slice),
                ], $slice))->then(static fn (): PromiseInterface => $sendNext($pos + strlen($slice)));
            };

            return $sendNext($offset);
        });
    }

    /**
     * @return PromiseInterface<StorageEntry>
     */
    public function uploadFile(string $shareId, string $virtualPath, string $localSourcePath, ?string $uploadId = null): PromiseInterface
    {
        if (!is_file($localSourcePath)) {
            throw new RuntimeException('Local source file does not exist.');
        }
        $bytes = @file_get_contents($localSourcePath);
        if ($bytes === false) {
            throw new RuntimeException('Unable to read local source file.');
        }

        return $this->uploadBytes($shareId, $virtualPath, $bytes, $uploadId);
    }

    /**
     * Sync a local directory into a remote jailed share using SHA-256 manifests.
     *
     * @return PromiseInterface<array{uploaded: list<string>, skipped: list<string>, deleted: list<string>, total_transfer_bytes: int}>
     */
    public function syncDirectoryToRemote(
        string $localDir,
        string $shareId,
        bool $deleteExtraneous = false,
        ?DirectorySyncPlanner $planner = null,
    ): PromiseInterface {
        $localStore = new JailedFilesystemStore([
            new ShareConfig('local-sync', $localDir, 'Local Sync Source'),
        ]);
        $sourceManifest = $localStore->manifest('local-sync', '', includeHashes: true);
        $syncPlanner = $planner ?? new DirectorySyncPlanner();

        return $this->manifest($shareId, '', includeHashes: true)->then(
            function (array $targetManifest) use ($syncPlanner, $sourceManifest, $deleteExtraneous, $localDir, $shareId): PromiseInterface {
                $plan = $syncPlanner->plan($sourceManifest, $targetManifest, $deleteExtraneous);
                $promise = resolve(null);

                foreach ($plan['upload'] as $relPath) {
                    $localFile = PathConfinement::resolveWithinRoot($localDir, $relPath, mustExist: true);
                    $promise = $promise->then(fn (): PromiseInterface => $this->uploadFile($shareId, $relPath, $localFile));
                }

                foreach ($plan['delete'] as $relPath) {
                    $promise = $promise->then(fn (): PromiseInterface => $this->delete($shareId, $relPath));
                }

                return $promise->then(static fn (): array => [
                    'uploaded' => $plan['upload'],
                    'skipped' => $plan['skip'],
                    'deleted' => $plan['delete'],
                    'total_transfer_bytes' => $plan['total_transfer_bytes'],
                ]);
            }
        );
    }

    /**
     * @return PromiseInterface<Frame>
     */
    private function call(Frame $frame): PromiseInterface
    {
        return $this->transport->sendFrame($frame)->then(static function (Frame $reply): Frame {
            if (isset($reply->header['error'])) {
                throw new RuntimeException((string) $reply->header['error']);
            }

            return $reply;
        });
    }
}
