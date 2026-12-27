<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Storage\Tests;

use PHPUnit\Framework\TestCase;
use Valgorithms\Rigmesh\Storage\LocalChunkStore;
use Valgorithms\Rigmesh\Storage\VirtualStoragePool;

final class StorageHostDomainTest extends TestCase
{
    private string $tmpDir;

    protected function setUp(): void
    {
        $this->tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-storage-domain-' . bin2hex(random_bytes(4));
        mkdir($this->tmpDir, 0750, true);
    }

    protected function tearDown(): void
    {
        if (!is_dir($this->tmpDir)) {
            return;
        }
        $it = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($this->tmpDir, \RecursiveDirectoryIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::CHILD_FIRST,
        );
        foreach ($it as $item) {
            $item->isDir() ? @rmdir($item->getPathname()) : @unlink($item->getPathname());
        }
        @rmdir($this->tmpDir);
    }

    public function testDescriptorDeduplicatesQuotaAndPlacesReplicasAcrossDistinctDomains(): void
    {
        $host = new LocalChunkStore('peer_host', $this->tmpDir . '/host', 1_000_000, hostDomain: 'host-alpha');
        $vm = new LocalChunkStore('peer_vm', $this->tmpDir . '/vm', 800_000, hostDomain: 'HOST-ALPHA');
        $beta = new LocalChunkStore('peer_beta', $this->tmpDir . '/beta', 500_000, hostDomain: 'host-beta');

        $pool = new VirtualStoragePool('store-pool', 'Pool', [$host, $vm, $beta], replicationFactor: 2);
        // host-alpha counts max(1_000_000, 800_000) = 1_000_000; host-beta counts 500_000.
        self::assertSame(1_500_000, $pool->descriptor()->totalCapacityBytes);

        $res = null;
        $pool->putObject('data.bin', str_repeat('X', 8192))->then(static function (array $r) use (&$res): void {
            $res = $r;
        });
        self::assertNotNull($res);
        $replicas = $res['chunks'][0]['replica_peer_ids'];
        self::assertCount(2, $replicas);
        self::assertContains('peer_host', $replicas);
        self::assertContains('peer_beta', $replicas);
        self::assertNotContains('peer_vm', $replicas);

        // Rebalance must not place an extra replica onto same-domain peer_vm.
        $pool->removeMember('peer_beta');
        $reb = null;
        $pool->rebalance()->then(static function (array $r) use (&$reb): void {
            $reb = $r;
        });
        self::assertNotNull($reb);
        self::assertSame(0, $reb['healed_replicas']);
        self::assertSame(1, $reb['degraded_chunks']);
    }

    public function testReplicationCapsAtOneOnSingleHostDomainUnlessDisabled(): void
    {
        $host = new LocalChunkStore('peer_host', $this->tmpDir . '/s-host', 1_000_000, hostDomain: 'host-alpha');
        $vm = new LocalChunkStore('peer_vm', $this->tmpDir . '/s-vm', 1_000_000, hostDomain: 'host-alpha');

        $strictPool = new VirtualStoragePool('s-strict', 'Strict', [$host, $vm], replicationFactor: 2, enforceDistinctHostDomains: true);
        $strictRes = null;
        $strictPool->putObject('a.bin', str_repeat('Y', 4096))->then(static function (array $r) use (&$strictRes): void {
            $strictRes = $r;
        });
        self::assertNotNull($strictRes);
        self::assertCount(1, $strictRes['chunks'][0]['replica_peer_ids']);

        $relaxedPool = new VirtualStoragePool('s-relaxed', 'Relaxed', [$host, $vm], replicationFactor: 2, enforceDistinctHostDomains: false);
        $relaxedRes = null;
        $relaxedPool->putObject('b.bin', str_repeat('Z', 4096))->then(static function (array $r) use (&$relaxedRes): void {
            $relaxedRes = $r;
        });
        self::assertNotNull($relaxedRes);
        self::assertCount(2, $relaxedRes['chunks'][0]['replica_peer_ids']);
    }
}
