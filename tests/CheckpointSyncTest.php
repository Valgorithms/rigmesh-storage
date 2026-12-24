<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Storage\Tests;

use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use React\EventLoop\StreamSelectLoop;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use RuntimeException;
use SplFileInfo;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Storage\CheckpointSyncService;
use Valgorithms\Rigmesh\Storage\JailedFilesystemStore;
use Valgorithms\Rigmesh\Storage\LocalChunkStore;
use Valgorithms\Rigmesh\Storage\StorageServer;
use Valgorithms\Rigmesh\Transport\TcpTransportClient;

final class CheckpointSyncTest extends TestCase
{
    /** @var list<string> */
    private array $tempDirs = [];

    protected function tearDown(): void
    {
        foreach ($this->tempDirs as $dir) {
            self::removeDir($dir);
        }
        $this->tempDirs = [];
    }

    public function testLargeOver16MiBPlanDedupMultiBatchPullAndAtomicCommit(): void
    {
        $srcRoot = $this->makeTempDir();
        $dstRoot = $this->makeTempDir();
        $srcChunksDir = $this->makeTempDir();
        $dstChunksDir = $this->makeTempDir();

        $slotDir = $srcRoot . DIRECTORY_SEPARATOR . 'world-save';
        mkdir($slotDir . DIRECTORY_SEPARATOR . 'sub', 0750, true);

        // Build deterministic 18 MiB payload: 64 unique 256 KiB blocks (16 MiB) + 8 repeated blocks (2 MiB).
        $blockSize = 262_144;
        $largeFile = $slotDir . DIRECTORY_SEPARATOR . 'world.bin';
        $expectedLargeHashCtx = hash_init('sha256');
        $fh = fopen($largeFile, 'wb');
        self::assertNotFalse($fh);
        $repeatBlock = '';
        $expectedBytes = 0;
        for ($i = 0; $i < 64; $i++) {
            $seed = hash('sha256', "rigmesh-block-{$i}", true);
            $block = str_repeat($seed, intdiv($blockSize, 32));
            if ($i === 0) {
                $repeatBlock = $block;
            }
            fwrite($fh, $block);
            hash_update($expectedLargeHashCtx, $block);
            $expectedBytes += strlen($block);
        }
        for ($j = 0; $j < 8; $j++) {
            fwrite($fh, $repeatBlock);
            hash_update($expectedLargeHashCtx, $repeatBlock);
            $expectedBytes += strlen($repeatBlock);
        }
        fclose($fh);
        $expectedLargeSha = hash_final($expectedLargeHashCtx);
        self::assertSame(18 * 1024 * 1024, $expectedBytes);

        // Add nested duplicate/small/zero-byte files and commit marker.
        file_put_contents($slotDir . DIRECTORY_SEPARATOR . 'sub' . DIRECTORY_SEPARATOR . 'meta.json', '{"slot":1}');
        file_put_contents($slotDir . DIRECTORY_SEPARATOR . 'sub' . DIRECTORY_SEPARATOR . 'empty.flag', '');
        file_put_contents($slotDir . DIRECTORY_SEPARATOR . 'save_complete.txt', 'ok');

        // Pre-populate destination target to verify atomic replacement removes stale files.
        $dstTarget = $dstRoot . DIRECTORY_SEPARATOR . 'world-save';
        mkdir($dstTarget, 0750, true);
        file_put_contents($dstTarget . DIRECTORY_SEPARATOR . 'stale.txt', 'old-state');

        $srcStore = new LocalChunkStore('src-peer', $srcChunksDir, 64 * 1024 * 1024);
        $dstStore = new LocalChunkStore('dst-peer', $dstChunksDir, 64 * 1024 * 1024);

        $srcService = new CheckpointSyncService(['saves' => $srcRoot], $srcStore);
        $dstService = new CheckpointSyncService(['saves' => $dstRoot], $dstStore);

        $plan = $srcService->syncPlan('saves', 'world-save', 'save_complete.txt', $blockSize);
        self::assertTrue($plan['ok']);
        self::assertSame('rigmesh.storage.sync_plan.v1', $plan['schema']);
        self::assertTrue($plan['ready']);
        self::assertTrue($plan['marker_present']);
        self::assertSame('measured', $plan['provenance']);
        self::assertSame($blockSize, $plan['chunk_size']);
        self::assertSame(4, $plan['files_count']);
        self::assertSame($expectedBytes + 10 + 2, $plan['total_bytes']);
        self::assertSame(['save_complete.txt', 'sub/empty.flag', 'sub/meta.json', 'world.bin'], array_column($plan['files'], 'path'));
        // 64 unique 256 KiB blocks + 2 tiny unique blocks (meta.json, save_complete.txt) = 66 unique chunks, 8 dedup hits.
        self::assertSame(66, $plan['unique_chunk_count']);
        self::assertSame(8, $plan['dedup_chunk_hits']);

        // Collect all chunk hashes and also verify pullChunks deduplicates duplicate inputs.
        $allHashes = [];
        foreach ($plan['files'] as $f) {
            foreach ($f['chunks'] as $ch) {
                $allHashes[] = $ch;
            }
        }
        $fakeMissing = str_repeat('a', 64);
        $pending = [...$allHashes, $fakeMissing];
        $maxBatchBytes = 4 * 1024 * 1024;
        $batches = 0;
        $pulledCount = 0;
        $missingSeen = [];

        while ($pending !== []) {
            $batch = $srcService->pullChunks('saves', $pending, $maxBatchBytes);
            self::assertTrue($batch['ok']);
            self::assertLessThanOrEqual($maxBatchBytes, $batch['bytes_returned']);
            foreach ($batch['chunks'] as $hash => $b64) {
                $raw = base64_decode($b64, true);
                self::assertNotFalse($raw);
                self::assertSame($hash, hash('sha256', $raw));
                self::assertTrue($dstService->putChunk('saves', $hash, $raw));
                $pulledCount++;
            }
            $missingSeen = [...$missingSeen, ...$batch['missing']];
            $pending = $batch['deferred'];
            $batches++;
            self::assertLessThan(20, $batches, 'Batch loop must terminate cleanly.');
        }

        // 16 MiB unique chunks at 4 MiB/batch => >= 5 batches.
        self::assertGreaterThanOrEqual(5, $batches);
        self::assertSame(66, $pulledCount);
        self::assertSame([$fakeMissing], $missingSeen);

        $commit = $dstService->commitCheckpoint('saves', 'world-save', 'ckpt-001', $plan, 'save_complete.txt');
        self::assertTrue($commit['ok']);
        self::assertTrue($commit['committed']);
        self::assertSame('ckpt-001', $commit['checkpoint_id']);
        self::assertSame(4, $commit['files_count']);
        self::assertSame($plan['total_bytes'], $commit['total_bytes']);
        self::assertSame('measured', $commit['provenance']);

        // Byte-exact verification and stale file removed.
        self::assertFileDoesNotExist($dstTarget . DIRECTORY_SEPARATOR . 'stale.txt');
        self::assertSame($expectedLargeSha, hash_file('sha256', $dstTarget . DIRECTORY_SEPARATOR . 'world.bin'));
        self::assertSame($expectedBytes, filesize($dstTarget . DIRECTORY_SEPARATOR . 'world.bin'));
        self::assertSame('{"slot":1}', file_get_contents($dstTarget . DIRECTORY_SEPARATOR . 'sub' . DIRECTORY_SEPARATOR . 'meta.json'));
        self::assertSame('', file_get_contents($dstTarget . DIRECTORY_SEPARATOR . 'sub' . DIRECTORY_SEPARATOR . 'empty.flag'));
        self::assertSame('ok', file_get_contents($dstTarget . DIRECTORY_SEPARATOR . 'save_complete.txt'));

        // No leftover staging or backup directories.
        $entries = scandir($dstRoot);
        self::assertSame(['.', '..', 'world-save'], $entries);
    }

    public function testMissingCommitMarkerGatesPlanAndRefusesCommit(): void
    {
        $srcRoot = $this->makeTempDir();
        $dstRoot = $this->makeTempDir();
        $slotDir = $srcRoot . DIRECTORY_SEPARATOR . 'save-slot';
        mkdir($slotDir, 0750, true);
        file_put_contents($slotDir . DIRECTORY_SEPARATOR . 'partial.dat', 'half-written');

        $dstTarget = $dstRoot . DIRECTORY_SEPARATOR . 'save-slot';
        mkdir($dstTarget, 0750, true);
        file_put_contents($dstTarget . DIRECTORY_SEPARATOR . 'good.dat', 'original-good');

        $srcService = new CheckpointSyncService(['saves' => $srcRoot]);
        $dstService = new CheckpointSyncService(['saves' => $dstRoot]);

        $gated = $srcService->syncPlan('saves', 'save-slot', 'save_complete.txt');
        self::assertTrue($gated['ok']);
        self::assertFalse($gated['ready']);
        self::assertFalse($gated['marker_present']);
        self::assertSame('save_complete.txt', $gated['missing_marker']);
        self::assertSame([], $gated['files']);
        self::assertSame(0, $gated['total_bytes']);

        // Refuses commit when marker is absent in manifest.
        $planNoMarker = $srcService->syncPlan('saves', 'save-slot', null);
        self::assertTrue($planNoMarker['ready']);
        $refused = $dstService->commitCheckpoint('saves', 'save-slot', 'ckpt-nomarker', $planNoMarker, 'save_complete.txt');
        self::assertFalse($refused['ok']);
        self::assertFalse($refused['committed']);
        self::assertFalse($refused['marker_present']);
        self::assertSame('save_complete.txt', $refused['missing_marker']);

        // Also refuses when plan explicitly has ready=false.
        $refusedGated = $dstService->commitCheckpoint('saves', 'save-slot', 'ckpt-gated', $gated, 'save_complete.txt');
        self::assertFalse($refusedGated['ok']);
        self::assertFalse($refusedGated['committed']);

        // Existing destination completely intact.
        self::assertSame('original-good', file_get_contents($dstTarget . DIRECTORY_SEPARATOR . 'good.dat'));
        self::assertFileDoesNotExist($dstTarget . DIRECTORY_SEPARATOR . 'partial.dat');
    }

    public function testMissingAndCorruptChunksRefuseCommitWithoutTornTarget(): void
    {
        $srcRoot = $this->makeTempDir();
        $dstRoot = $this->makeTempDir();
        $chunkDir = $this->makeTempDir();

        $slotDir = $srcRoot . DIRECTORY_SEPARATOR . 'slot';
        mkdir($slotDir, 0750, true);
        file_put_contents($slotDir . DIRECTORY_SEPARATOR . 'a.txt', 'alpha-content');
        file_put_contents($slotDir . DIRECTORY_SEPARATOR . 'save_complete.txt', 'done');

        $dstTarget = $dstRoot . DIRECTORY_SEPARATOR . 'slot';
        mkdir($dstTarget, 0750, true);
        file_put_contents($dstTarget . DIRECTORY_SEPARATOR . 'keep.txt', 'intact');

        $srcStore = new LocalChunkStore('src', $chunkDir, 10 * 1024 * 1024);
        $dstStore = new LocalChunkStore('dst', $this->makeTempDir(), 10 * 1024 * 1024);
        $srcService = new CheckpointSyncService(['saves' => $srcRoot], $srcStore);
        $dstService = new CheckpointSyncService(['saves' => $dstRoot], $dstStore);

        $plan = $srcService->syncPlan('saves', 'slot', 'save_complete.txt');
        self::assertTrue($plan['ready']);

        // 1. Missing chunks reported for resumable sync.
        $missingRes = $dstService->commitCheckpoint('saves', 'slot', 'ckpt-miss', $plan, 'save_complete.txt');
        self::assertFalse($missingRes['ok']);
        self::assertFalse($missingRes['committed']);
        self::assertCount(2, $missingRes['missing_chunks']);
        self::assertSame('intact', file_get_contents($dstTarget . DIRECTORY_SEPARATOR . 'keep.txt'));

        // 2. Tampered file digest in manifest refuses commit and cleans up staging.
        $allHashes = [];
        foreach ($plan['files'] as $f) {
            foreach ($f['chunks'] as $ch) {
                $allHashes[] = $ch;
            }
        }
        $pulled = $srcService->pullChunks('saves', $allHashes);
        foreach ($pulled['chunks'] as $h => $b64) {
            $dstService->putChunk('saves', $h, base64_decode($b64, true) ?: '');
        }
        $badManifest = $plan;
        $badManifest['files'][0]['sha256'] = str_repeat('f', 64);
        $badFileRes = $dstService->commitCheckpoint('saves', 'slot', 'ckpt-badsha', $badManifest, 'save_complete.txt');
        self::assertFalse($badFileRes['ok']);
        self::assertFalse($badFileRes['committed']);
        self::assertSame(['a.txt'], $badFileRes['corrupt_files']);
        self::assertSame('intact', file_get_contents($dstTarget . DIRECTORY_SEPARATOR . 'keep.txt'));
        self::assertSame(['.', '..', 'slot'], scandir($dstRoot));

        // 3. Corrupt chunk bytes on disk detected and rejected without touching target.
        $corruptStoreDir = $this->makeTempDir();
        $corruptStore = new LocalChunkStore('corrupt', $corruptStoreDir, 10 * 1024 * 1024);
        $corruptService = new CheckpointSyncService(['saves' => $dstRoot], $corruptStore);
        foreach ($pulled['chunks'] as $h => $b64) {
            $corruptService->putChunk('saves', $h, base64_decode($b64, true) ?: '');
        }
        $firstHash = $plan['files'][0]['chunks'][0];
        $chunkPath = $corruptStoreDir . DIRECTORY_SEPARATOR . substr($firstHash, 0, 2) . DIRECTORY_SEPARATOR . $firstHash . '.chunk';
        file_put_contents($chunkPath, 'tampered-bytes');

        $corruptRes = $corruptService->commitCheckpoint('saves', 'slot', 'ckpt-corrupt', $plan, 'save_complete.txt');
        self::assertFalse($corruptRes['ok']);
        self::assertFalse($corruptRes['committed']);
        self::assertSame([$firstHash], $corruptRes['corrupt_chunks']);
        self::assertSame('intact', file_get_contents($dstTarget . DIRECTORY_SEPARATOR . 'keep.txt'));
        self::assertSame(['.', '..', 'slot'], scandir($dstRoot));
    }

    public function testSymlinkEscapesAndInvalidInputsAreRejected(): void
    {
        $root = $this->makeTempDir();
        $outside = $this->makeTempDir();
        file_put_contents($outside . DIRECTORY_SEPARATOR . 'secret.txt', 'nope');

        $slot = $root . DIRECTORY_SEPARATOR . 'slot';
        mkdir($slot, 0750, true);
        file_put_contents($slot . DIRECTORY_SEPARATOR . 'save_complete.txt', 'ok');

        $service = new CheckpointSyncService(['saves' => $root]);

        // Bad paths, hashes, and checkpoint IDs.
        foreach (['../outside', '/etc/passwd', "bad\0path", 'C:\\Windows'] as $badPath) {
            try {
                $service->syncPlan('saves', $badPath);
                self::fail("Expected rejection for relPath '{$badPath}'");
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }

        foreach ([strtoupper(str_repeat('a', 64)), 'not-a-hash', str_repeat('a', 63)] as $badHash) {
            try {
                $service->pullChunks('saves', [$badHash]);
                self::fail("Expected rejection for hash '{$badHash}'");
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }

        foreach (['.', '..', '../escape', 'bad id', str_repeat('x', 65), ''] as $badId) {
            try {
                $service->commitCheckpoint('saves', 'slot', $badId, ['files' => []]);
                self::fail("Expected rejection for checkpointId '{$badId}'");
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }

        $fileLink = $slot . DIRECTORY_SEPARATOR . 'leak.txt';
        if (!@symlink($outside . DIRECTORY_SEPARATOR . 'secret.txt', $fileLink)) {
            self::markTestSkipped('OS does not permit creating symlinks in this environment.');
        }

        try {
            $service->syncPlan('saves', 'slot', 'save_complete.txt');
            self::fail('Expected file symlink inside sync directory to be rejected.');
        } catch (RuntimeException $e) {
            self::assertStringContainsString('Symlink', $e->getMessage());
        }
        @unlink($fileLink);

        // Parent directory symlink escape.
        $parentLink = $root . DIRECTORY_SEPARATOR . 'link-parent';
        self::assertTrue(@symlink($outside, $parentLink));
        try {
            $service->syncPlan('saves', 'link-parent');
            self::fail('Expected symlinked target dir to be rejected.');
        } catch (RuntimeException $e) {
            self::assertStringContainsString('Symlink', $e->getMessage());
        }
        try {
            $service->commitCheckpoint('saves', 'link-parent/sub', 'ckpt-sym', ['files' => []]);
            self::fail('Expected symlinked parent dir in commitCheckpoint to be rejected.');
        } catch (RuntimeException $e) {
            self::assertStringContainsString('Symlink', $e->getMessage());
        }
        @unlink($parentLink);

        // Symlinked marker file.
        @unlink($slot . DIRECTORY_SEPARATOR . 'save_complete.txt');
        self::assertTrue(@symlink($outside . DIRECTORY_SEPARATOR . 'secret.txt', $slot . DIRECTORY_SEPARATOR . 'save_complete.txt'));
        try {
            $service->syncPlan('saves', 'slot', 'save_complete.txt');
            self::fail('Expected symlinked commit marker to be rejected.');
        } catch (RuntimeException $e) {
            self::assertStringContainsString('Symlink', $e->getMessage());
        }
    }

    public function testStorageServerCheckpointSyncOpsOverEncryptedTransport(): void
    {
        $loop = new StreamSelectLoop();
        $srcRoot = $this->makeTempDir();
        $dstRoot = $this->makeTempDir();
        $slot = $srcRoot . DIRECTORY_SEPARATOR . 'slot-1';
        mkdir($slot, 0750, true);
        // 5 MiB payload crosses 4 MiB default batch cap over RM01.
        $payload = random_bytes(5 * 1024 * 1024);
        file_put_contents($slot . DIRECTORY_SEPARATOR . 'big.bin', $payload);
        file_put_contents($slot . DIRECTORY_SEPARATOR . 'save_complete.txt', 'ok');

        $dstStore = new LocalChunkStore('dst', $this->makeTempDir(), 32 * 1024 * 1024);
        $syncService = new CheckpointSyncService(
            ['src' => $srcRoot, 'dst' => $dstRoot],
        );
        $syncService->registerRoot('dst', $dstRoot, $dstStore);

        $serverId = DeviceIdentity::generate();
        $roId = DeviceIdentity::generate();
        $rwId = DeviceIdentity::generate();

        $serverTrust = new TrustStore();
        $serverTrust->trust($roId->publicKey, 'ro', [CapabilityScope::StorageRead]);
        $serverTrust->trust($rwId->publicKey, 'rw', [CapabilityScope::StorageRead, CapabilityScope::StorageWrite]);

        $clientTrust = new TrustStore();
        $clientTrust->trust($serverId->publicKey, 'srv', [CapabilityScope::StorageRead]);

        $policy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::StorageRead, CapabilityScope::StorageWrite],
        );

        $server = new StorageServer(new JailedFilesystemStore(), $policy, $serverTrust, null, $serverId->peerId, $syncService);
        $uri = $server->listen($serverId, '127.0.0.1:0', $loop);

        $roClient = new TcpTransportClient($uri, $roId, $clientTrust, 5.0, $loop);
        $rwClient = new TcpTransportClient($uri, $rwId, $clientTrust, 5.0, $loop);

        $send = static function (TcpTransportClient $client, Frame $frame) use ($loop): array {
            $out = null;
            $err = null;
            $timer = $loop->addTimer(5.0, static fn () => $loop->stop());
            $client->sendFrame($frame)->then(
                static function (Frame $r) use (&$out, $loop): void {
                    $out = $r;
                    $loop->stop();
                },
                static function (\Throwable $e) use (&$err, $loop): void {
                    $err = $e->getMessage();
                    $loop->stop();
                },
            );
            $loop->run();
            $loop->cancelTimer($timer);

            return ['frame' => $out, 'error' => $err];
        };

        $planReply = $send($roClient, new Frame([
            'op' => 'storage.sync_plan',
            'root' => 'src',
            'rel_path' => 'slot-1',
            'required_marker' => 'save_complete.txt',
        ]));
        self::assertNull($planReply['error']);
        $planHeader = $planReply['frame']?->header ?? [];
        self::assertTrue($planHeader['ok'] ?? false);
        self::assertTrue($planHeader['ready'] ?? false);

        $hashes = [];
        foreach ($planHeader['files'] as $f) {
            foreach ($f['chunks'] as $h) {
                $hashes[] = $h;
            }
        }

        // Pull in 2 MiB batches over encrypted RM01 binary payloads.
        $pending = $hashes;
        $batches = 0;
        while ($pending !== []) {
            $pullReply = $send($roClient, new Frame([
                'op' => 'storage.pull_chunks',
                'root' => 'src',
                'hashes' => $pending,
                'max_batch_bytes' => 2 * 1024 * 1024,
            ]));
            self::assertNull($pullReply['error']);
            $frame = $pullReply['frame'];
            self::assertNotNull($frame);
            self::assertSame('rm01.chunk_batch.v1', $frame->header['encoding'] ?? null);
            foreach ($frame->header['chunks_index'] as $idx) {
                $bytes = substr($frame->payload, $idx['offset'], $idx['length']);
                self::assertSame($idx['hash'], hash('sha256', $bytes));
                self::assertTrue($syncService->putChunk('dst', $idx['hash'], $bytes));
            }
            $pending = $frame->header['deferred'];
            $batches++;
        }
        self::assertGreaterThanOrEqual(3, $batches);

        // Read-only peer cannot commit checkpoint.
        $denied = $send($roClient, new Frame([
            'op' => 'storage.commit_checkpoint',
            'root' => 'dst',
            'rel_path' => 'restored',
            'checkpoint_id' => 'ckpt-net',
            'required_marker' => 'save_complete.txt',
            'manifest' => ['files' => $planHeader['files']],
        ]));
        self::assertStringContainsString('storage_write', (string) ($denied['error'] ?? $denied['frame']?->header['error'] ?? ''));

        // Write peer commits checkpoint cleanly.
        $committed = $send($rwClient, new Frame([
            'op' => 'storage.commit_checkpoint',
            'root' => 'dst',
            'rel_path' => 'restored',
            'checkpoint_id' => 'ckpt-net',
            'required_marker' => 'save_complete.txt',
            'manifest' => ['files' => $planHeader['files']],
        ]));
        self::assertNull($committed['error']);
        self::assertTrue($committed['frame']?->header['committed'] ?? false);
        self::assertSame(hash('sha256', $payload), hash_file('sha256', $dstRoot . DIRECTORY_SEPARATOR . 'restored' . DIRECTORY_SEPARATOR . 'big.bin'));

        $server->close();
    }

    private function makeTempDir(): string
    {
        $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-ckpt-test-' . bin2hex(random_bytes(5));
        if (!@mkdir($dir, 0750, true) && !is_dir($dir)) {
            self::fail("Failed to create temp dir: {$dir}");
        }
        $this->tempDirs[] = $dir;

        return $dir;
    }

    private static function removeDir(string $dir): void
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
}
