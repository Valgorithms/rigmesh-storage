<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Storage;

use Valgorithms\Rigmesh\Protocol\Dto\StorageEntry;
use Valgorithms\Rigmesh\Protocol\Enum\StorageEntryKind;

/**
 * Computes a deterministic upload/skip/delete delta plan from source and target file manifests.
 */
final class DirectorySyncPlanner
{
    /**
     * @param list<StorageEntry> $sourceManifest
     * @param list<StorageEntry> $targetManifest
     * @return array{upload: list<string>, skip: list<string>, delete: list<string>, total_transfer_bytes: int}
     */
    public function plan(array $sourceManifest, array $targetManifest, bool $deleteExtraneous = false): array
    {
        /** @var array<string, StorageEntry> $srcFiles */
        $srcFiles = [];
        foreach ($sourceManifest as $entry) {
            if ($entry->kind === StorageEntryKind::File) {
                $srcFiles[$entry->path] = $entry;
            }
        }

        /** @var array<string, StorageEntry> $dstFiles */
        $dstFiles = [];
        foreach ($targetManifest as $entry) {
            if ($entry->kind === StorageEntryKind::File) {
                $dstFiles[$entry->path] = $entry;
            }
        }

        ksort($srcFiles);
        ksort($dstFiles);

        $upload = [];
        $skip = [];
        $delete = [];
        $totalBytes = 0;

        foreach ($srcFiles as $path => $src) {
            $dst = $dstFiles[$path] ?? null;
            if (
                $dst !== null
                && $dst->sizeBytes === $src->sizeBytes
                && $src->sha256 !== null
                && $dst->sha256 !== null
                && hash_equals(strtolower($src->sha256), strtolower($dst->sha256))
            ) {
                $skip[] = $path;
            } else {
                $upload[] = $path;
                $totalBytes += $src->sizeBytes;
            }
        }

        if ($deleteExtraneous) {
            foreach ($dstFiles as $path => $dst) {
                if (!isset($srcFiles[$path])) {
                    $delete[] = $path;
                }
            }
        }

        return [
            'upload' => $upload,
            'skip' => $skip,
            'delete' => $delete,
            'total_transfer_bytes' => $totalBytes,
        ];
    }
}
