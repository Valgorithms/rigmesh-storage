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
use Valgorithms\Rigmesh\Protocol\Dto\StorageEntry;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Enum\StorageEntryKind;
use Valgorithms\Rigmesh\Protocol\Enum\StorageShareMode;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Storage\DirectorySyncPlanner;
use Valgorithms\Rigmesh\Storage\JailedFilesystemStore;
use Valgorithms\Rigmesh\Storage\LocalChunkStore;
use Valgorithms\Rigmesh\Storage\PathConfinement;
use Valgorithms\Rigmesh\Storage\RemoteChunkStore;
use Valgorithms\Rigmesh\Storage\ShareConfig;
use Valgorithms\Rigmesh\Storage\StorageClient;
use Valgorithms\Rigmesh\Storage\StorageServer;
use Valgorithms\Rigmesh\Storage\VirtualStoragePool;
use Valgorithms\Rigmesh\Transport\TcpTransportClient;

final class StorageTest extends TestCase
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

    public function testPathConfinementRejectsUnsafeAndSensitivePaths(): void
    {
        self::assertSame('', PathConfinement::normalizeVirtualPath(''));
        self::assertSame('models/weights.bin', PathConfinement::normalizeVirtualPath('/models\\weights.bin/'));

        $badPaths = [
            '../secret.txt',
            'models/../../etc/passwd',
            'models/./file.bin',
            "bad\0name.txt",
            "bad\nname.txt",
            'C:\\Windows\\System32\\cmd.exe',
            'D:/data/file.txt',
            '\\\\server\\share\\file.txt',
            '//server/share/file.txt',
            'file.txt:ads',
            'trailingdot.',
            'trailingspace ',
            'CON',
            'nul.txt',
            'COM1',
            'lpt9.log',
            '.rigmesh-staging/upl_1.part',
            '.git/config',
            '.env',
            'keys/.env.local',
            'certs/server.key',
            'certs/client.pem',
            'android/release.keystore',
            'ssh/id_ed25519',
        ];

        foreach ($badPaths as $bad) {
            try {
                PathConfinement::normalizeVirtualPath($bad);
                self::fail("Expected rejection for path '{$bad}'");
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }

        // Valid when denySensitiveFiles is explicitly disabled
        self::assertSame('certs/server.key', PathConfinement::normalizeVirtualPath('certs/server.key', denySensitiveFiles: false));
    }

    public function testSymlinkEscapeIsRejected(): void
    {
        $root = $this->makeTempDir();
        $outside = $this->makeTempDir();
        file_put_contents($outside . DIRECTORY_SEPARATOR . 'outside.txt', 'secret');
        $linkPath = $root . DIRECTORY_SEPARATOR . 'escape-link';

        if (!@symlink($outside, $linkPath)) {
            self::markTestSkipped('OS does not permit creating symlinks in this environment.');
        }

        $this->expectException(RuntimeException::class);
        PathConfinement::resolveWithinRoot($root, 'escape-link/outside.txt');
    }

    public function testJailedFilesystemStoreModesQuotaChunkedUploadResumeAndAbort(): void
    {
        $roRoot = $this->makeTempDir();
        $rwRoot = $this->makeTempDir();
        $aoRoot = $this->makeTempDir();
        file_put_contents($roRoot . DIRECTORY_SEPARATOR . 'readme.txt', 'hello');

        $store = new JailedFilesystemStore([
            new ShareConfig('ro', $roRoot, 'Read Only Share', StorageShareMode::ReadOnly, quotaBytes: 1_024),
            new ShareConfig('rw', $rwRoot, 'Read Write Share', StorageShareMode::ReadWrite, quotaBytes: 4_096),
            new ShareConfig('ao', $aoRoot, 'Append Only Share', StorageShareMode::AppendOnly, quotaBytes: 4_096),
        ]);

        // Descriptors never expose local filesystem paths
        $descs = $store->listShareDescriptors('peer-local');
        self::assertCount(3, $descs);
        foreach ($descs as $d) {
            $arr = $d->toArray();
            self::assertArrayNotHasKey('root_path', $arr);
            self::assertStringNotContainsString($rwRoot, json_encode($arr) ?: '');
        }

        // Read-only denies writes
        try {
            $store->mkdir('ro', 'sub');
            self::fail('Expected read-only denial.');
        } catch (RuntimeException) {
            $this->addToAssertionCount(1);
        }

        // Append-only allows initial create, refuses overwrite/delete
        $uAo = $store->beginUpload('ao', 'log.txt', 5, hash('sha256', 'first'));
        $store->writeUploadChunk($uAo['upload_id'], 0, 'first');
        $store->commitUpload($uAo['upload_id']);
        try {
            $store->beginUpload('ao', 'log.txt', 6, hash('sha256', 'second'));
            self::fail('Expected append-only overwrite refusal.');
        } catch (RuntimeException) {
            $this->addToAssertionCount(1);
        }
        try {
            $store->delete('ao', 'log.txt');
            self::fail('Expected append-only delete refusal.');
        } catch (RuntimeException) {
            $this->addToAssertionCount(1);
        }

        // RW lifecycle + quota enforcement
        $store->mkdir('rw', 'assets/sub');
        $data = str_repeat('0123456789ABCDEF', 16); // 256 bytes
        $begin = $store->beginUpload('rw', 'assets/sub/data.bin', strlen($data), hash('sha256', $data), 'upl_resume_01');
        $store->writeUploadChunk($begin['upload_id'], 0, substr($data, 0, 128), hash('sha256', substr($data, 0, 128)));

        // Corrupt chunk rejected without advancing bytes_written
        try {
            $store->writeUploadChunk($begin['upload_id'], 128, substr($data, 128), str_repeat('0', 64));
            self::fail('Expected corrupt chunk rejection.');
        } catch (RuntimeException) {
            $this->addToAssertionCount(1);
        }

        // Idempotent resume reports bytes_written=128
        $resumed = $store->beginUpload('rw', 'assets/sub/data.bin', strlen($data), hash('sha256', $data), 'upl_resume_01');
        self::assertSame(128, $resumed['bytes_written']);
        $store->writeUploadChunk($resumed['upload_id'], 128, substr($data, 128));
        $committed = $store->commitUpload($resumed['upload_id']);
        self::assertSame(256, $committed->sizeBytes);
        self::assertSame(hash('sha256', $data), $committed->sha256);

        // Staging dir hidden from listing and usedBytes
        $rootList = $store->list('rw');
        self::assertCount(1, $rootList);
        self::assertSame('assets', $rootList[0]->path);
        self::assertSame(256, $store->usedBytes('rw'));

        // Rename, range read, delete
        $renamed = $store->rename('rw', 'assets/sub/data.bin', 'assets/renamed.bin');
        self::assertSame('assets/renamed.bin', $renamed->path);
        $range = $store->readRange('rw', 'assets/renamed.bin', 16, 32);
        self::assertSame(substr($data, 16, 32), $range['data']);
        self::assertFalse($range['eof']);
        self::assertTrue($store->delete('rw', 'assets/renamed.bin'));

        // Quota cap
        try {
            $store->beginUpload('rw', 'too-big.bin', 8_192);
            self::fail('Expected quota rejection.');
        } catch (RuntimeException $e) {
            self::assertStringContainsString('quota', $e->getMessage());
        }

        // abortAllUploads clears staged files
        $store->beginUpload('rw', 'aborted.bin', 100);
        self::assertSame(1, $store->activeUploadCount());
        self::assertSame(1, $store->abortAllUploads());
        self::assertSame(0, $store->activeUploadCount());
    }

    public function testDirectorySyncPlannerComputesDelta(): void
    {
        $planner = new DirectorySyncPlanner();
        $src = [
            new StorageEntry('same.txt', StorageEntryKind::File, 5, 1, hash('sha256', 'hello')),
            new StorageEntry('changed.txt', StorageEntryKind::File, 5, 2, hash('sha256', 'new!!')),
            new StorageEntry('added.txt', StorageEntryKind::File, 3, 2, hash('sha256', 'add')),
        ];
        $dst = [
            new StorageEntry('same.txt', StorageEntryKind::File, 5, 1, hash('sha256', 'hello')),
            new StorageEntry('changed.txt', StorageEntryKind::File, 5, 1, hash('sha256', 'old!!')),
            new StorageEntry('extra.txt', StorageEntryKind::File, 4, 1, hash('sha256', 'drop')),
        ];

        $plan = $planner->plan($src, $dst, deleteExtraneous: true);
        self::assertSame(['added.txt', 'changed.txt'], $plan['upload']);
        self::assertSame(['same.txt'], $plan['skip']);
        self::assertSame(['extra.txt'], $plan['delete']);
        self::assertSame(8, $plan['total_transfer_bytes']);
    }

    public function testEncryptedStorageServerAndClientTransferSyncAndKillSwitch(): void
    {
        $loop = new StreamSelectLoop();
        $shareDir = $this->makeTempDir();
        $localSyncDir = $this->makeTempDir();
        $downloadPath = $this->makeTempDir() . DIRECTORY_SEPARATOR . 'downloaded.bin';

        file_put_contents($localSyncDir . DIRECTORY_SEPARATOR . 'a.txt', 'alpha');
        mkdir($localSyncDir . DIRECTORY_SEPARATOR . 'nested', 0750, true);
        file_put_contents($localSyncDir . DIRECTORY_SEPARATOR . 'nested' . DIRECTORY_SEPARATOR . 'b.txt', 'bravo');

        $serverId = DeviceIdentity::generate();
        $roClientId = DeviceIdentity::generate();
        $rwClientId = DeviceIdentity::generate();

        $serverTrust = new TrustStore();
        $serverTrust->trust($roClientId->publicKey, 'ro-peer', [CapabilityScope::StorageRead]);
        $serverTrust->trust($rwClientId->publicKey, 'rw-peer', [
            CapabilityScope::StorageRead,
            CapabilityScope::StorageWrite,
            CapabilityScope::StorageDelete,
        ]);

        $clientTrust = new TrustStore();
        $clientTrust->trust($serverId->publicKey, 'srv-peer', [CapabilityScope::StorageRead]);

        $store = new JailedFilesystemStore([
            new ShareConfig('shared', $shareDir, 'Shared Dir', StorageShareMode::ReadWrite, quotaBytes: 1_048_576),
        ]);
        $policy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::StorageRead, CapabilityScope::StorageWrite, CapabilityScope::StorageDelete],
            allowedStorageShares: ['shared'],
            maxTransferBytesPerOp: 1_048_576,
        );

        $server = new StorageServer($store, $policy, $serverTrust, null, $serverId->peerId);
        $uri = $server->listen($serverId, '127.0.0.1:0', $loop);

        $roTransport = new TcpTransportClient($uri, $roClientId, $clientTrust, 5.0, $loop);
        $rwTransport = new TcpTransportClient($uri, $rwClientId, $clientTrust, 5.0, $loop);

        $roClient = new StorageClient($roTransport, chunkSizeBytes: 4_096);
        $rwClient = new StorageClient($rwTransport, chunkSizeBytes: 4_096);

        $multiChunkPayload = random_bytes(10_500); // 3 chunks at 4096 B
        $results = [];

        $rwClient->uploadBytes('shared', 'big/payload.bin', $multiChunkPayload)
            ->then(function ($entry) use (&$results, $roClient, $downloadPath, $rwClient, $localSyncDir, $policy, $server, $loop): void {
                $results['uploaded_size'] = $entry->sizeBytes;

                // Read-only peer can download and verify, cannot delete
                $roClient->downloadFile('shared', 'big/payload.bin', $downloadPath)
                    ->then(static function (int $bytes) use (&$results, $roClient): \React\Promise\PromiseInterface {
                        $results['downloaded_bytes'] = $bytes;

                        return $roClient->delete('shared', 'big/payload.bin')->then(
                            static function () use (&$results): void {
                                $results['ro_delete_error'] = '';
                            },
                            static function (\Throwable $e) use (&$results): void {
                                $results['ro_delete_error'] = $e->getMessage();
                            }
                        );
                    })
                    ->then(static fn () => $rwClient->syncDirectoryToRemote($localSyncDir, 'shared', deleteExtraneous: false))
                    ->then(static function (array $sync1) use (&$results, $rwClient, $localSyncDir): \React\Promise\PromiseInterface {
                        $results['sync1'] = $sync1;
                        // Second sync skips unchanged files
                        return $rwClient->syncDirectoryToRemote($localSyncDir, 'shared', deleteExtraneous: true);
                    })
                    ->then(static function (array $sync2) use (&$results, $policy, $roClient, $server, $loop): void {
                        $results['sync2'] = $sync2;
                        // Emergency stop immediately blocks reads
                        $policy->triggerEmergencyStop();
                        $roClient->shares()->then(
                            static function () use (&$results, $server, $loop): void {
                                $results['stop_error'] = '';
                                $server->close();
                                $loop->stop();
                            },
                            static function (\Throwable $e) use (&$results, $server, $loop): void {
                                $results['stop_error'] = $e->getMessage();
                                $server->close();
                                $loop->stop();
                            }
                        );
                    });
            });

        $loop->addTimer(5.0, static function () use ($server, $loop): void {
            $server->close();
            $loop->stop();
        });
        $loop->run();

        self::assertSame(10_500, $results['uploaded_size'] ?? null);
        self::assertSame(10_500, $results['downloaded_bytes'] ?? null);
        self::assertSame($multiChunkPayload, file_get_contents($downloadPath));
        self::assertStringContainsString('storage_delete', $results['ro_delete_error'] ?? '');
        self::assertSame(['a.txt', 'nested/b.txt'], $results['sync1']['uploaded'] ?? null);
        self::assertSame(['a.txt', 'nested/b.txt'], $results['sync2']['skipped'] ?? null);
        self::assertSame(['big/payload.bin'], $results['sync2']['deleted'] ?? null);
        self::assertStringContainsString('Emergency stop', $results['stop_error'] ?? '');
    }

    public function testVirtualStoragePoolDedupReplicationFailoverRebalanceEvictAndGc(): void
    {
        $loop = new StreamSelectLoop();
        $localChunkDir = $this->makeTempDir();
        $peer1ChunkDir = $this->makeTempDir();
        $peer2ChunkDir = $this->makeTempDir();

        $coordId = DeviceIdentity::generate();
        $p1Id = DeviceIdentity::generate();
        $p2Id = DeviceIdentity::generate();

        $trustForServer = new TrustStore();
        $trustForServer->trust($coordId->publicKey, 'coord', [
            CapabilityScope::StorageRead,
            CapabilityScope::StorageWrite,
            CapabilityScope::StorageDelete,
        ]);

        $trustForClient = new TrustStore();
        $trustForClient->trust($p1Id->publicKey, 'peer-1', [CapabilityScope::StorageRead]);
        $trustForClient->trust($p2Id->publicKey, 'peer-2', [CapabilityScope::StorageRead]);

        $serverPolicy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::StorageRead, CapabilityScope::StorageWrite, CapabilityScope::StorageDelete],
        );

        $srv1 = new StorageServer(new JailedFilesystemStore(), $serverPolicy, $trustForServer, new LocalChunkStore($p1Id->peerId, $peer1ChunkDir, 65_536), $p1Id->peerId);
        $srv2 = new StorageServer(new JailedFilesystemStore(), $serverPolicy, $trustForServer, new LocalChunkStore($p2Id->peerId, $peer2ChunkDir, 65_536), $p2Id->peerId);

        $uri1 = $srv1->listen($p1Id, '127.0.0.1:0', $loop);
        $uri2 = $srv2->listen($p2Id, '127.0.0.1:0', $loop);

        $localMember = new LocalChunkStore('local-coord', $localChunkDir, 65_536, 'pool-chunks', 'Local Node');
        $remote1 = new RemoteChunkStore($p1Id->peerId, new TcpTransportClient($uri1, $coordId, $trustForClient, 5.0, $loop), 65_536, 0, 'pool-chunks', 'Peer 1');
        $remote2 = new RemoteChunkStore($p2Id->peerId, new TcpTransportClient($uri2, $coordId, $trustForClient, 5.0, $loop), 65_536, 0, 'pool-chunks', 'Peer 2');

        $pool = new VirtualStoragePool(
            poolId: 'pool-distributed',
            displayName: 'Pooled Test Storage',
            members: [$localMember, $remote1, $remote2],
            chunkSizeBytes: 4_096,
            replicationFactor: 2,
            provenance: Provenance::Simulated,
            osEnv: OsEnvironment::LinuxNative,
        );

        self::assertSame(196_608, $pool->descriptor()->totalCapacityBytes);

        $payload = str_repeat('CHUNK-DATA-BLOCK-', 550); // 9,350 B (3 chunks)
        $out = [];

        $pool->putObject('models/v1.bin', $payload)
            ->then(function (array $meta1) use (&$out, $pool, $payload): \React\Promise\PromiseInterface {
                $out['put1'] = $meta1;

                // Deduplicate identical second object
                return $pool->putObject('models/v1-copy.bin', $payload);
            })
            ->then(function (array $meta2) use (&$out, $localMember, $pool): \React\Promise\PromiseInterface {
                $out['put2'] = $meta2;

                // Simulate local node going offline -> failover read from surviving peer
                $localMember->setHealthy(false);

                return $pool->getObject('models/v1.bin');
            })
            ->then(function (string $fetched) use (&$out, $pool): \React\Promise\PromiseInterface {
                $out['failover_bytes'] = $fetched;

                // Heal under-replicated chunks across remaining healthy members
                return $pool->rebalance();
            })
            ->then(function (array $rebalance) use (&$out, $pool, $p1Id): \React\Promise\PromiseInterface {
                $out['rebalance'] = $rebalance;

                // Evict peer-1 and verify data stays readable
                return $pool->evictMember($p1Id->peerId);
            })
            ->then(function (array $evict) use (&$out, $pool): \React\Promise\PromiseInterface {
                $out['evict'] = $evict;

                return $pool->getObject('models/v1-copy.bin');
            })
            ->then(function (string $afterEvict) use (&$out, $pool): \React\Promise\PromiseInterface {
                $out['after_evict_bytes'] = $afterEvict;

                // Delete first object (chunks still referenced by copy) then second (GC triggers)
                return $pool->deleteObject('models/v1.bin')
                    ->then(static fn (): \React\Promise\PromiseInterface => $pool->deleteObject('models/v1-copy.bin'));
            })
            ->then(static function () use (&$out, $pool, $srv1, $srv2, $loop): void {
                $out['final_desc'] = $pool->descriptor()->toArray();
                $srv1->close();
                $srv2->close();
                $loop->stop();
            });

        $loop->addTimer(6.0, static function () use ($srv1, $srv2, $loop): void {
            $srv1->close();
            $srv2->close();
            $loop->stop();
        });
        $loop->run();

        self::assertSame(3, $out['put1']['chunk_count'] ?? null);
        self::assertSame(3, $out['put2']['dedup_hits'] ?? null);
        self::assertSame($payload, $out['failover_bytes'] ?? null);
        self::assertGreaterThan(0, $out['rebalance']['healed_replicas'] ?? 0);
        self::assertGreaterThan(0, $out['evict']['evicted_chunks'] ?? 0);
        self::assertSame(0, $out['evict']['lost_chunks'] ?? -1);
        self::assertSame($payload, $out['after_evict_bytes'] ?? null);
        self::assertSame(0, $out['final_desc']['chunk_count'] ?? -1);
        self::assertSame(0, $out['final_desc']['object_count'] ?? -1);
    }

    private function makeTempDir(): string
    {
        $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-storage-test-' . bin2hex(random_bytes(5));
        if (!@mkdir($dir, 0750, true) && !is_dir($dir)) {
            self::fail("Failed to create temp dir: {$dir}");
        }
        $this->tempDirs[] = $dir;

        return $dir;
    }

    private static function removeDir(string $dir): void
    {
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
